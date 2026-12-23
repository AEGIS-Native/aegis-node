// Windows x64 private beta shell. Installs the pinned host, Worker and
// measuring tool, runs one explicit Connect and the long-lived run host.
using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
[assembly: AssemblyVersion("2.3.0.0")]
[assembly: AssemblyTitle("AEGIS Node Private Beta")]

// A refusal whose message is plain text for the owner. Anything else is not shown.
sealed class Refused : InvalidOperationException {
    public Refused(string why) : base(why) {}
}

// One Connect attempt: its host process and the owner's cancel.
sealed class Attempt {
    public Process Process;
    public void Cancel() { try { Process.StandardInput.Close(); } catch (Exception) {} }
    public bool Exited() { try { return Process.HasExited; } catch (Exception) { return true; } }
    public void Kill() { try { if (!Process.HasExited) Process.Kill(); } catch (Exception) {} }
}

// One run host process. It is created outside every job object and inherits
// only its three stdio pipes (PROC_THREAD_ATTRIBUTE_HANDLE_LIST).
sealed class RunProcess : IDisposable {
    readonly object gate = new object();
    IntPtr process;
    FileStream input;
    StreamReader outputReader;
    bool exited, inputClosed, disposed;
    /// The end of what the host wrote for support (its last step). Shown to nobody by itself.
    string note = "";
    public string Note { get { lock (gate) return note; } }

    public RunProcess(IntPtr processHandle, IntPtr inputWrite, IntPtr outputRead, IntPtr errorRead,
            Action<string> onLine, Action<int> onEnd) {
        process = processHandle;
        input = new FileStream(new SafeFileHandle(inputWrite, true), FileAccess.Write);
        var stdout = new FileStream(new SafeFileHandle(outputRead, true), FileAccess.Read);
        var stderr = new FileStream(new SafeFileHandle(errorRead, true), FileAccess.Read);
        outputReader = new StreamReader(stdout, new UTF8Encoding(false), false, 4096);
        var discard = new Thread(delegate() {
            try { byte[] buf = new byte[1024]; int n; while ((n = stderr.Read(buf, 0, buf.Length)) > 0) { string s = Encoding.ASCII.GetString(buf, 0, n); lock (gate) { note += s; if (note.Length > 400) note = note.Substring(note.Length - 400); } } } catch (Exception) {}
            try { stderr.Dispose(); } catch (Exception) {}
        }) { IsBackground = true, Name = "AEGIS Node run error" };
        discard.Start();
        var reader = new Thread(delegate() {
            try {
                string line;
                while ((line = outputReader.ReadLine()) != null) onLine(line);
            } catch (Exception) {}
            int code = -1;
            try {
                if (WinProcess.WaitForSingleObject(process, 0xFFFFFFFFu) == 0)
                    WinProcess.GetExitCodeProcess(process, out code);
            } catch (Exception) {}
            lock (gate) { exited = true; }
            try { outputReader.Dispose(); } catch (Exception) {}
            try { stdout.Dispose(); } catch (Exception) {}
            CloseInput();
            onEnd(code);
        }) { IsBackground = true, Name = "AEGIS Node run output" };
        reader.Start();
    }

    public void Stop() { CloseInput(); }

    void CloseInput() {
        bool close = false;
        lock (gate) {
            if (!inputClosed) { inputClosed = true; close = true; }
        }
        if (close) { try { if (input != null) input.Dispose(); } catch (Exception) {} }
    }

    public void Kill() {
        lock (gate) {
            if (exited || disposed || process == IntPtr.Zero) return;
            try { WinProcess.TerminateProcess(process, 1); } catch (Exception) {}
        }
    }

    public bool WaitExit(int ms) {
        lock (gate) { if (exited) return true; }
        try { return WinProcess.WaitForSingleObject(process, (uint)ms) == 0; } catch (Exception) { return true; }
    }

    public void Dispose() {
        IntPtr handle = IntPtr.Zero;
        lock (gate) {
            if (disposed) return;
            disposed = true;
            if (exited && process != IntPtr.Zero) { handle = process; process = IntPtr.Zero; }
        }
        if (handle != IntPtr.Zero) { try { WinProcess.CloseHandle(handle); } catch (Exception) {} }
        CloseInput();
        try { if (outputReader != null) outputReader.Dispose(); } catch (Exception) {}
    }
}

static class WinProcess {
    const uint PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002;
    const uint CREATE_NO_WINDOW = 0x08000000;
    const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;
    const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    const int STARTF_USESTDHANDLES = 0x00000100;

    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool bInheritHandle;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfo {
        public int cb;
        public IntPtr lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfoEx {
        public StartupInfo StartupInfo;
        public IntPtr lpAttributeList;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInformation {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe,
        ref SecurityAttributes lpPipeAttributes, uint nSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount,
        int dwFlags, ref IntPtr lpSize);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags,
        IntPtr attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);
    [DllImport("kernel32.dll")]
    static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
        ref StartupInfoEx lpStartupInfo, out ProcessInformation lpProcessInformation);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetExitCodeProcess(IntPtr hProcess, out int lpExitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool CloseHandle(IntPtr hObject);

    static string Quote(string value) { return "\"" + value + "\""; }

    public static RunProcess Start(string exe, string args, string workingDirectory,
            Action<string> onLine, Action<int> onEnd) {
        IntPtr hInRead = IntPtr.Zero, hInWrite = IntPtr.Zero, hOutRead = IntPtr.Zero, hOutWrite = IntPtr.Zero,
            hErrRead = IntPtr.Zero, hErrWrite = IntPtr.Zero, attrList = IntPtr.Zero, handleArray = IntPtr.Zero;
        bool attrInit = false;
        try {
            var sa = new SecurityAttributes {
                nLength = Marshal.SizeOf(typeof(SecurityAttributes)),
                lpSecurityDescriptor = IntPtr.Zero, bInheritHandle = true
            };
            if (!CreatePipe(out hInRead, out hInWrite, ref sa, 0)) throw new InvalidOperationException("stdin pipe");
            if (!CreatePipe(out hOutRead, out hOutWrite, ref sa, 0)) throw new InvalidOperationException("stdout pipe");
            if (!CreatePipe(out hErrRead, out hErrWrite, ref sa, 0)) throw new InvalidOperationException("stderr pipe");
            // Our own ends stay ours: another program started meanwhile must not hold
            // the write end, or closing it would no longer mean Stop.
            foreach (IntPtr own in new[] { hInWrite, hOutRead, hErrRead })
                if (!SetHandleInformation(own, 1, 0)) throw new InvalidOperationException("private pipe");
            IntPtr size = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
            if (size == IntPtr.Zero) throw new InvalidOperationException("attribute size");
            attrList = Marshal.AllocHGlobal(size);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref size))
                throw new InvalidOperationException("attribute list");
            attrInit = true;
            handleArray = Marshal.AllocHGlobal(IntPtr.Size * 3);
            Marshal.WriteIntPtr(handleArray, 0, hInRead);
            Marshal.WriteIntPtr(handleArray, IntPtr.Size, hOutWrite);
            Marshal.WriteIntPtr(handleArray, IntPtr.Size * 2, hErrWrite);
            if (!UpdateProcThreadAttribute(attrList, 0, new IntPtr((int)PROC_THREAD_ATTRIBUTE_HANDLE_LIST),
                    handleArray, new IntPtr(IntPtr.Size * 3), IntPtr.Zero, IntPtr.Zero))
                throw new InvalidOperationException("handle list");
            var si = new StartupInfoEx();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(StartupInfoEx));
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = hInRead;
            si.StartupInfo.hStdOutput = hOutWrite;
            si.StartupInfo.hStdError = hErrWrite;
            si.lpAttributeList = attrList;
            var pi = new ProcessInformation();
            string cmd = Quote(exe) + (args.Length == 0 ? "" : " " + args);
            var line = new StringBuilder(cmd, cmd.Length + 1);
            // Windows itself may have put this window into a job (compatibility assistant, some launchers).
            // The measurement needs a host outside of it; a job that does not let go is reported by the host.
            const uint flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
            if (!CreateProcessW(exe, line, IntPtr.Zero, IntPtr.Zero, true, flags | CREATE_BREAKAWAY_FROM_JOB,
                    IntPtr.Zero, workingDirectory, ref si, out pi)) {
                line = new StringBuilder(cmd, cmd.Length + 1);
                if (!CreateProcessW(exe, line, IntPtr.Zero, IntPtr.Zero, true, flags,
                        IntPtr.Zero, workingDirectory, ref si, out pi))
                    throw new InvalidOperationException("start failed");
            }
            CloseHandle(pi.hThread);
            CloseHandle(hInRead); hInRead = IntPtr.Zero;
            CloseHandle(hOutWrite); hOutWrite = IntPtr.Zero;
            CloseHandle(hErrWrite); hErrWrite = IntPtr.Zero;
            IntPtr pInput = hInWrite, pOutput = hOutRead, pError = hErrRead;
            hInWrite = IntPtr.Zero; hOutRead = IntPtr.Zero; hErrRead = IntPtr.Zero;
            return new RunProcess(pi.hProcess, pInput, pOutput, pError, onLine, onEnd);
        } finally {
            if (attrInit) DeleteProcThreadAttributeList(attrList);
            if (handleArray != IntPtr.Zero) Marshal.FreeHGlobal(handleArray);
            if (attrList != IntPtr.Zero) Marshal.FreeHGlobal(attrList);
            if (hInRead != IntPtr.Zero) CloseHandle(hInRead);
            if (hInWrite != IntPtr.Zero) CloseHandle(hInWrite);
            if (hOutRead != IntPtr.Zero) CloseHandle(hOutRead);
            if (hOutWrite != IntPtr.Zero) CloseHandle(hOutWrite);
            if (hErrRead != IntPtr.Zero) CloseHandle(hErrRead);
            if (hErrWrite != IntPtr.Zero) CloseHandle(hErrWrite);
        }
    }
}

sealed class LocalNode : IDisposable {
    const string Host = "aegis-node-windows-host.exe";
    const string Tool = "qualify_cpu.exe";
    const string Worker = "aegis-node-cpu-worker.exe";
    const string Manifest = "BUILD-MANIFEST.json";
    const string Origin = "aegis-node-origin.txt";
    const string Record = "aegis-shell.txt";
    const string RecordTemp = "aegis-shell.tmp";
    const string WorkerFile = @"worker\aegis-node-cpu-worker.exe";
    const string WorkerHash = RuntimePins.Worker;
    static readonly string[] Roots = {"key", "receipt", "ledger", "worker", "qualification"};
    static readonly string[] RootFiles = {Host, Tool, Manifest, Origin};
    static readonly string[] Files = {Host, Tool, WorkerFile, Manifest, Origin};
    static readonly string[] Pins = {RuntimePins.Host, RuntimePins.Tool, WorkerHash, RuntimePins.Manifest, ShellPins.Origin};
    readonly string home;
    string root;
    string Stage {get {return home+".partial";}}
    public bool Pending {get {return Directory.Exists(Stage);}}
    public bool Installed { get { return Directory.Exists(root); } }
    public bool HostPresent { get { return File.Exists(At(Host)); } }
    readonly SecurityIdentifier owner = WindowsIdentity.GetCurrent().User;
    public static void Check(bool ok, string why) { if (!ok) throw new Refused(why); }
    string At(string name) { return Path.Combine(root,name); }

    [StructLayout(LayoutKind.Sequential)]
    struct FileInfoNative {
        public uint attributes,ct1,ct2,at1,at2,wt1,wt2,volume,high,low,links,index1,index2;
    }
    [DllImport("kernel32.dll")] static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoNative info);
    public LocalNode(string parent) {
        Check(Environment.Is64BitProcess && Path.IsPathRooted(parent) && parent.Length > 3 &&
              parent[1] == ':' && Path.GetFullPath(parent) == parent, "Use a local Windows x64 profile.");
        DriveInfo disk = new DriveInfo(Path.GetPathRoot(parent));
        Check(disk.DriveType == DriveType.Fixed && disk.DriveFormat == "NTFS", "A fixed NTFS drive is required.");
        root = home = Path.Combine(parent,"AEGIS-Node-Private-2.3");
        Parents();
    }
    void Parents() {
        for (var dir = Directory.GetParent(root); dir != null; dir = dir.Parent)
            Check(dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint)==0,"Linked or unavailable profile.");
    }
    void MakePrivate(string path) {
        var acl = new DirectorySecurity();
        acl.SetOwner(owner);
        acl.SetAccessRuleProtection(true,false);
        acl.AddAccessRule(new FileSystemAccessRule(owner,FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        Check(!Directory.Exists(path) && !File.Exists(path),"Existing folder preserved.");
        Directory.CreateDirectory(path,acl);
        VerifyDir(path);
    }
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct StreamEntry {
        public long Length;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=296)] public string Name;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr FindFirstStreamW(string path,int level,out StreamEntry data,int flags);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool FindNextStreamW(IntPtr handle,out StreamEntry data);
    [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr handle);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    static void CheckStreams(string path) {
        StreamEntry data;
        var h=FindFirstStreamW(path,0,out data,0);
        if(h==new IntPtr(-1)) {
            Check(Marshal.GetLastWin32Error()==38,"Cannot inspect NTFS streams.");
            return;
        }
        try {
            do {Check(data.Name=="::$DATA","Extra NTFS data preserved.");}
            while(FindNextStreamW(h,out data));
            Check(Marshal.GetLastWin32Error()==38,"Incomplete NTFS inspection.");
        } finally {FindClose(h);}
    }
    // OPEN_REPARSE_POINT, OPEN_EXISTING, read-only sharing. Check the
    // handle before reading any bytes, including when a link was swapped in.
    FileStream OpenLocal(string path, bool deleting=false) {
        var handle=CreateFileW(path,deleting?0x80010000u:0x80000000u,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
        try {
            FileInfoNative info;
            Check(!handle.IsInvalid && GetFileInformationByHandle(handle,out info) &&
                  (info.attributes&0x410)==0 && info.links==1 && info.high==0 && info.low<16000000,
                  "Missing, linked or unexpected file.");
            CheckStreams(path);
            var file=new FileStream(handle,FileAccess.Read);
            Check(Private(file.GetAccessControl()),"Non-private file preserved.");
            return file;
        } catch {handle.Dispose();throw;}
    }
    // The measurement's own files: record.json, report-1..64.json and their
    // atomic .new siblings (windows_qualification.rs::owned_name).
    static bool OwnedQualifier(string name) {
        if(name=="record.json" || name=="record.json.new")return true;
        string baseName=name;
        if(baseName.EndsWith(".new",StringComparison.Ordinal))baseName=baseName.Substring(0,baseName.Length-4);
        if(!baseName.StartsWith("report-",StringComparison.Ordinal) ||
           !baseName.EndsWith(".json",StringComparison.Ordinal))return false;
        string n=baseName.Substring(7,baseName.Length-12);
        if(n.Length<1 || n.Length>2)return false;
        foreach(char c in n)if(c<'0' || c>'9')return false;
        int value=int.Parse(n,System.Globalization.CultureInfo.InvariantCulture);
        return value>=1 && value<=64;
    }
    void VerifyDir(string path) {
        Check((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory,"Unsafe folder.");
        CheckStreams(path);
        var acl = Directory.GetAccessControl(path);
        Check(acl.AreAccessRulesProtected && owner.Equals(acl.GetOwner(typeof(SecurityIdentifier))),"Private folder required.");
        Check(Private(acl),"Unsafe access rule.");
    }
    // The host's own rule (windows_acl.rs): this user owns it, and nobody but this user and the system may use it.
    // What the shell makes names the user alone; what the host makes names both.
    static readonly SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
    bool Private(FileSystemSecurity acl) {
        bool mine=false;
        foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
            if(rule.AccessControlType!=AccessControlType.Allow || rule.FileSystemRights!=FileSystemRights.FullControl)return false;
            if(owner.Equals(rule.IdentityReference))mine=true;
            else if(!system.Equals(rule.IdentityReference))return false;
        }
        return mine && owner.Equals(acl.GetOwner(typeof(SecurityIdentifier)));
    }
    static string Hash(Stream f) {
        using (var h=SHA256.Create()) return BitConverter.ToString(h.ComputeHash(f)).Replace("-","").ToLowerInvariant();
    }
    // hostData: after Connect the key, receipt and ledger folders hold data that
    // only the connect host reads or writes. Before any Connect they must be empty.
    public void Verify(bool hostData) {
        Parents();
        VerifyDir(root);
        var allowed = Roots.Concat(RootFiles).Concat(new[]{Record, RecordTemp}).ToArray();
        var entries = Directory.GetFileSystemEntries(root);
        foreach (var entry in entries) {
            string name = Path.GetFileName(entry);
            Check(allowed.Contains(name),"Unexpected files. Preserving installation.");
        }
        Check(entries.Any(e => Path.GetFileName(e) == Record),"Setup record missing. Preserving installation.");
        foreach (var dir in Roots) {
            VerifyDir(At(dir));
            var children = Directory.GetFileSystemEntries(At(dir));
            if (dir == "worker") Check(children.Length==1 && Path.GetFileName(children[0])==Worker,"Unexpected data. Preserving installation.");
            else if (dir == "qualification") {
                foreach (var child in children) {
                    string name=Path.GetFileName(child);
                    Check(hostData && OwnedQualifier(name) &&
                          (File.GetAttributes(child)&(FileAttributes.Directory|FileAttributes.ReparsePoint))==0,
                          "Unexpected data. Preserving installation.");
                }
            }
            else Check(hostData || children.Length==0,"Unexpected data. Preserving installation.");
        }
        for(int i=0;i<Files.Length;i++) {
            var p=At(Files[i]);
            Check((File.GetAttributes(p)&FileAttributes.ReparsePoint)==0,"Linked file refused.");
            using(var f=OpenLocal(p))Check(Hash(f)==Pins[i],"Changed file. Preserving installation.");
        }
        ReadRecord();
    }
    // The staging sibling is never opened as an installation. Resume cleanup
    // only for package bytes or a byte-exact prefix from interrupted extraction.
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h,int kind,ref int value,uint size);
    static void DeleteVerified(SafeFileHandle h) {
        int remove=1;
        Check(SetFileInformationByHandle(h,4,ref remove,4),"Cleanup interrupted. Retry Remove.");
    }
    SafeFileHandle HoldDirectory(string path) {
        // BACKUP_SEMANTICS | OPEN_REPARSE_POINT. No delete sharing, so a held
        // directory cannot be renamed out from under its validated children.
        var h=CreateFileW(path,0x80010000,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
        try {
            FileInfoNative info;
            Check(!h.IsInvalid && GetFileInformationByHandle(h,out info) &&
                  (info.attributes&0x410)==0x10,"Unsafe cleanup directory.");
            VerifyDir(path);
            return h;
        } catch {h.Dispose();throw;}
    }
    // What the host left inside a private folder: the names it writes, and one folder per agreement. Everything is
    // opened and checked first (no link, one name, only this owner may use it); it is deleted later by its open handle.
    void AddTree(string at,string path,List<SafeFileHandle> dirs,List<FileStream> files,Dictionary<string,string[]> seen) {
        foreach(var entry in seen[path]) {
            Check(OwnFiles.Is(entry.Substring(at.Length+1)),"Unrecognized content. Folder preserved.");
            if((File.GetAttributes(entry)&FileAttributes.Directory)==0){files.Add(OpenLocal(entry,true));continue;}
            var h=CreateFileW(entry,0x80010000,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            try {
                FileInfoNative info;
                Check(!h.IsInvalid && GetFileInformationByHandle(h,out info) && (info.attributes&0x410)==0x10,"Unsafe cleanup directory.");
                Check(Private(Directory.GetAccessControl(entry)),"Unsafe access rule.");
            } catch {h.Dispose();throw;}
            dirs.Add(h);
            seen.Add(entry,Directory.GetFileSystemEntries(entry));
            AddTree(at,entry,dirs,files,seen);
        }
    }
    // all: the owner agreed that the key and the records of a connection go too. Without `delete` everything is opened and
    // checked and nothing changes: so a refusal comes while the installation still stands whole.
    void Clear(string at,bool all,bool delete) {
        Parents();
        Check(all || !Known(at),"This PC may be known to AEGIS Hub. Its key and records are kept, so nothing was deleted.");
        var dirs=new List<SafeFileHandle>();
        var files=new List<FileStream>();
        var seen=new Dictionary<string,string[]>();
        try {
            dirs.Add(HoldDirectory(at));
            var top=Directory.GetFileSystemEntries(at);
            seen.Add(at,top);
            var allowed=Roots.Concat(RootFiles).Concat(new[]{Record, RecordTemp}).ToArray();
            foreach(var entry in top)
                Check(allowed.Contains(Path.GetFileName(entry)),"Unrecognized content. Folder preserved.");
            foreach(var dir in Roots) {
                var path=Path.Combine(at,dir);
                if(!top.Contains(path))continue;
                dirs.Add(HoldDirectory(path));
                var children=Directory.GetFileSystemEntries(path);
                seen.Add(path,children);
                foreach(var entry in children)
                    Check((dir=="worker" && Path.GetFileName(entry)==Worker) || dir=="key" || dir=="receipt" || dir=="ledger" ||
                          (dir=="qualification" && OwnedQualifier(Path.GetFileName(entry))),
                          "User data preserved. Nothing was deleted.");
            }
            foreach(var dir in new[]{"key","receipt","ledger"}) {
                string path=Path.Combine(at,dir);
                if(seen.ContainsKey(path))AddTree(at,path,dirs,files,seen);
            }
            string qualDir=Path.Combine(at,"qualification");
            if(seen.ContainsKey(qualDir))
                foreach(var path in seen[qualDir])files.Add(OpenLocal(path,true));
            for(int i=0;i<Files.Length;i++){
                string path=Path.Combine(at,Files[i]);
                string[] entries;
                if(!seen.TryGetValue(Path.GetDirectoryName(path),out entries) || !entries.Contains(path))continue;
                files.Add(OpenLocal(path,true)); // also a changed or half written one: this name in this private folder is ours
            }
            // The record goes last: an interrupted Remove still knows what it was removing.
            foreach(var name in new[]{RecordTemp, Record}) {
                string path=Path.Combine(at,name);
                if(!top.Contains(path))continue;
                files.Add(OpenLocal(path,true));
            }
            foreach(var pair in seen)
                Check(new HashSet<string>(pair.Value).SetEquals(Directory.GetFileSystemEntries(pair.Key)),
                    "Cleanup contents changed. Preserving files.");
            if(!delete)return;
            // Never reopen a deletion target by name. A later arrival can only
            // make removing the nonempty directory fail, never become a target.
            foreach(var f in files){DeleteVerified(f.SafeFileHandle);f.Dispose();}
            for(int i=dirs.Count-1;i>=0;i--){DeleteVerified(dirs[i]);dirs[i].Dispose();}
        } finally {
            foreach(var f in files)f.Dispose();
            foreach(var d in dirs)d.Dispose();
        }
    }
    static string ResourceText(string name) {
        using (var s=Assembly.GetExecutingAssembly().GetManifestResourceStream(name)) {
            Check(s!=null,"This copy of AEGIS Node is damaged. Install a current build.");
            using (var r=new StreamReader(s,Encoding.UTF8)) return r.ReadToEnd();
        }
    }
    void WriteRecord(Dictionary<string,string> fields, bool replace) {
        string temp=At(RecordTemp);
        File.WriteAllText(temp,ShellRecord.Format(fields),new UTF8Encoding(false));
        if(replace)File.Replace(temp,At(Record),null);
        else File.Move(temp,At(Record));
    }
    // The stored pairing record. Null when the file is absent.
    public Dictionary<string,string> ReadRecord() {
        if(!File.Exists(At(Record)))return null;
        using (var f=OpenLocal(At(Record)))
        using (var r=new StreamReader(f,new UTF8Encoding(false))) {
            var map=ShellRecord.Parse(r.ReadToEnd());
            Check(map!=null,"Setup record unreadable. Preserving installation.");
            return map;
        }
    }
    public void Install(DateTime startedUtc) {
        Check(!Installed && !Pending,"Remove the previous installation first.");
        Check(ShellOrigin.Valid(ResourceText(Origin)),"This build has no valid AEGIS Hub address. Install a current build.");
        root=Stage;
        try { Extract(startedUtc); Directory.Move(Stage,home); }
        finally {root=home;}
    }
    void Extract(DateTime startedUtc) {
        Parents();
        MakePrivate(root);
        foreach (var d in Roots) MakePrivate(At(d));
        for(int i=0;i<Files.Length;i++) {
            using(var source=Assembly.GetExecutingAssembly().GetManifestResourceStream(Path.GetFileName(Files[i]))) {
                Check(source!=null && Hash(source)==Pins[i],"Damaged package.");
                source.Position=0;
                using(var dest=new FileStream(At(Files[i]),FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    source.CopyTo(dest);
            }
        }
        WriteRecord(new Dictionary<string,string>{{ShellRecord.Slot,ShellRecord.NewSlot()},{ShellRecord.Started,ShellRecord.Time(startedUtc)}},false);
        Verify(false);
    }
    // The connection record is the only file that changes after install.
    public void SaveConnected(Dictionary<string,string> fields) {
        Verify(true);
        // The slot names this device's protected key: always the installed one.
        fields[ShellRecord.Slot]=ReadRecord()[ShellRecord.Slot];
        WriteRecord(fields,true);
    }
    static string Quote(string value) { return "\""+value+"\""; }
    // One explicit Connect. Owner and agent are empty for the first connection:
    // the owner chooses the agent in the browser. Lines from the host go to
    // onLine on a background thread; onEnd runs once after the host exits.
    public Attempt StartConnect(long cpuUs,long expiresMs,int maxLeases,Action<string> onLine,Action<int> onEnd) {
        Verify(true);
        using (var host=OpenLocal(At(Host))) {
            Check(Hash(host)==Pins[0],"Changed connect host. Preserving installation.");
            string args=string.Join(" ",new[]{"connect",Quote(At("key")),Quote(At("receipt")),Quote(At("ledger")),
                Quote(At("worker")),ReadRecord()[ShellRecord.Slot],WorkerHash,"\"\"","\"\"","\"AEGIS Node on this PC\"",
                cpuUs.ToString(System.Globalization.CultureInfo.InvariantCulture),
                expiresMs.ToString(System.Globalization.CultureInfo.InvariantCulture),
                maxLeases.ToString(System.Globalization.CultureInfo.InvariantCulture)});
            var start=new ProcessStartInfo(At(Host),args) {
                WorkingDirectory=root, UseShellExecute=false, CreateNoWindow=true,
                RedirectStandardInput=true, RedirectStandardOutput=true, RedirectStandardError=true
            };
            start.EnvironmentVariables["PATH"]=Environment.SystemDirectory;
            var p=Process.Start(start);
            p.ErrorDataReceived+=delegate{};
            p.BeginErrorReadLine();
            var reader=new Thread(delegate(){
                try {string line; while((line=p.StandardOutput.ReadLine())!=null)onLine(line);} catch(Exception){}
                int code=-1;
                try {p.WaitForExit(); code=p.ExitCode;} catch(Exception){}
                onEnd(code);
            }){IsBackground=true,Name="AEGIS Node connect output"};
            reader.Start();
            return new Attempt{Process=p};
        }
    }
    // One long-lived run host after Connected. It is created outside every job
    // object and inherits only its three stdio pipes. The owner has already
    // agreed in the shell; the host shows no window and takes no more consent.
    public RunProcess StartRun(long cpuUs,long expiresMs,long memoryBytes,Action<string> onLine,Action<int> onEnd) {
        Verify(true);
        using (var host=OpenLocal(At(Host))) {
            Check(Hash(host)==Pins[0],"Changed run host. Preserving installation.");
        }
        var map=ReadRecord();
        Check(ShellRecord.IsConnected(map),"This PC is not connected to AEGIS Hub.");
        string args=string.Join(" ",new[]{"run",Quote(At("key")),Quote(At("receipt")),Quote(At("ledger")),
            Quote(At("worker")),map[ShellRecord.Slot],WorkerHash,Quote(map[ShellRecord.Owner]),
            Quote(map[ShellRecord.Agent]),Quote("AEGIS Node on this PC"),Quote(At("qualification")),
            cpuUs.ToString(System.Globalization.CultureInfo.InvariantCulture),
            expiresMs.ToString(System.Globalization.CultureInfo.InvariantCulture),
            memoryBytes.ToString(System.Globalization.CultureInfo.InvariantCulture)});
        return WinProcess.Start(At(Host),args,root,onLine,onEnd);
    }
    /// The Hub may know this PC: it is connected, or a connection was begun, or the setup record that would say so is
    /// gone while a key is there. Also while such a Remove is unfinished.
    public bool KnownToHub { get { return Known(Installed?home:Stage); } }
    bool Known(string at) {
        Func<string,bool> any=dir=>Directory.Exists(Path.Combine(at,dir)) && Directory.GetFileSystemEntries(Path.Combine(at,dir)).Length>0;
        if(any("receipt") || any("ledger"))return true;
        string record=Path.Combine(at,Record);
        if(!File.Exists(record))return any("key");
        using(var f=OpenLocal(record))
        using(var r=new StreamReader(f,new UTF8Encoding(false))) {
            var map=ShellRecord.Parse(r.ReadToEnd());
            return map==null ? any("key") : ShellRecord.IsConnected(map);
        }
    }
    /// withConnection: the owner was told that the key and the records of the connection go too, and agreed.
    public void Remove(bool withConnection) {
        if(Installed) {
            Check(!Pending,"Conflicting private folders. Nothing was deleted.");
            // No Verify: a missing or changed program file is the very reason to remove.
            Clear(home,withConnection,false);
            Directory.Move(home,Stage);
        }
        Clear(Stage,withConnection,true);
        Check(!Installed && !Pending,"Folder still exists.");
    }
    public void Dispose() {}
}
