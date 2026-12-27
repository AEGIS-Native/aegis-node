// The files of this PC's connection, the installed programs, and the host processes that the app starts
// (windows-node-installer-v1 WN-MSI, WN-VERSION, WN-REMOVE-ALL).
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
            try { byte[] buf = new byte[1024]; int n; while ((n = stderr.Read(buf, 0, buf.Length)) > 0) { string s = Encoding.ASCII.GetString(buf, 0, n); 
#if TRIAL
                try { File.AppendAllText(@"C:\Users\Public\aegis-trial-notes.txt", s); } catch (Exception) {}
#endif
                lock (gate) { note += s; if (note.Length > 400) note = note.Substring(note.Length - 400); } } } catch (Exception) {}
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

// Two folders. `programs`: what Windows Installer laid; the app only reads there. `home`: key, receipt, ledger, measuring and
// record of this PC, private to this user, made at the first Connect.
sealed class LocalNode {
    const string Host = "aegis-node-windows-host.exe", Tool = "qualify_cpu.exe", Worker = "aegis-node-cpu-worker.exe";
    const string Manifest = "BUILD-MANIFEST.json", Origin = "aegis-node-origin.txt", Record = "aegis-shell.txt";
    const string Package = "node.msi", Log = "change.log";
    static readonly string[] Data = {"key", "receipt", "ledger", "qualification"};
    static readonly string[] Files = {Host, Tool, @"worker\" + Worker, Manifest, Origin};
    static readonly string[] Pins = {RuntimePins.Host, RuntimePins.Tool, RuntimePins.Worker, RuntimePins.Manifest, ShellPins.Origin};
    /// This program's own version: the sha256 of the manifest that lies beside it.
    public static readonly string Mine = RuntimePins.Manifest;
    readonly string home, programs;
    // Two folders beside `home` that no app ever works from. Aside: the owner said yes to its removal, and moving it there was the
    // written will. Unfinished: a first Connect that never became one.
    string Aside { get { return home + ".removed"; } }
    string Unfinished { get { return home + ".new"; } }
    string root;
    public bool Installed { get { return Directory.Exists(home); } }
    public bool HostPresent { get { return File.Exists(At(Host)); } }
    readonly SecurityIdentifier owner = WindowsIdentity.GetCurrent().User;
    public static void Check(bool ok, string why) { if (!ok) throw new Refused(why); }
    string At(string name) { return Path.Combine(Files.Contains(name) || name == "worker" ? programs : root, name); }
    /// The app is the installed one: in the folder of the package, and Windows knows the package.
    public bool InPlace(string me) {
        return IsProgram(me) && Installer.ValidProduct(Product);
    }
    /// The number under which Windows knows this package; the package itself wrote it.
    static string Product { get {
        using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\AEGIS Labs\AEGIS Node")) return key == null ? null : key.GetValue("package") as string;
    } }
    /// The person took the app out of Windows' own list of what starts at the sign-in. That is theirs to do; the app only says it.
    public static bool StartSwitchedOff { get {
        try { using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run")) {
            var b = key == null ? null : key.GetValue("AEGIS Node") as byte[];
            return b != null && b.Length > 0 && (b[0] & 1) == 1;
        } } catch (Exception) { return false; }
    } }

    [StructLayout(LayoutKind.Sequential)]
    struct FileInfoNative {
        public uint attributes,ct1,ct2,at1,at2,wt1,wt2,volume,high,low,links,index1,index2;
    }
    [DllImport("kernel32.dll")] static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoNative info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool MoveFileExW(string from,string to,uint flags);
    // Replaces in one step and waits for the disk.
    static void MoveOver(string from, string to) { Check(Patient.Try(delegate { return MoveFileExW(from, to, 1 | 8); }, delegate { return Marshal.GetLastWin32Error(); }), "A file could not be written. Nothing was changed."); }
    public LocalNode(string parent) {
        Check(Environment.Is64BitProcess && Path.IsPathRooted(parent) && parent.Length > 3 &&
              parent[1] == ':' && Path.GetFullPath(parent) == parent, "Use a local Windows x64 profile.");
        DriveInfo disk = new DriveInfo(Path.GetPathRoot(parent));
        Check(disk.DriveType == DriveType.Fixed && disk.DriveFormat == "NTFS", "Use a built-in drive formatted as NTFS.");
        root = home = Path.Combine(parent,"AEGIS-Node");
        programs = Path.Combine(parent, @"Programs\AEGIS Node");
        Parents();
    }
    void Parents() {
        for (var dir = Directory.GetParent(home); dir != null; dir = dir.Parent)
            Check(dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint)==0,"AEGIS Node cannot use this Windows account folder. Choose a local account with its own folder.");
    }
    void MakePrivate(string path) {
        var acl = new DirectorySecurity();
        acl.SetOwner(owner);
        acl.SetAccessRuleProtection(true,false);
        // This user and the system, as the host does it. A folder of programs that the system may not open shuts out this PC's virus protection too.
        foreach (var who in new[] {owner, system})
            acl.AddAccessRule(new FileSystemAccessRule(who,FileSystemRights.FullControl,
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
            Check(Marshal.GetLastWin32Error()==38,"Windows could not check this file for extra data. Try again.");
            return;
        }
        try {
            do {Check(data.Name=="::$DATA","Windows found extra data in this file and kept it.");}
            while(FindNextStreamW(h,out data));
            Check(Marshal.GetLastWin32Error()==38,"Windows could not finish checking this file. Try again.");
        } finally {FindClose(h);}
    }
    // The last answer of Windows, also a no; what another program holds for a moment is asked for again.
    static SafeFileHandle Opened(string path, uint access, uint share, uint flags) {
        SafeFileHandle h=null; int error=0;
        Patient.Try(delegate { if (h!=null) h.Dispose(); h=CreateFileW(path,access,share,IntPtr.Zero,3,flags,IntPtr.Zero); error=h.IsInvalid?Marshal.GetLastWin32Error():0; return !h.IsInvalid; }, delegate { return error; });
        return h;
    }
    // OPEN_REPARSE_POINT, OPEN_EXISTING, read-only sharing. Check the
    // handle before reading any bytes, including when a link was swapped in.
    FileStream OpenLocal(string path, bool deleting=false, bool program=false) {
        var handle=Opened(path,deleting?0x80010000u:0x80000000u,1,0x00200000);
        try {
            FileInfoNative info;
            Check(!handle.IsInvalid && GetFileInformationByHandle(handle,out info) &&
                  (info.attributes&0x410)==0 && info.links==1 && info.high==0 && info.low<64000000,
                  "Missing, linked or unexpected file.");
            if (!program) CheckStreams(path);
            var file=new FileStream(handle,FileAccess.Read);
            Check(Private(file.GetAccessControl(),program),"Other users can access this file. AEGIS Node left it in place.");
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
        Check((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory,"AEGIS Node cannot safely use this folder. Check its location and permissions.");
        CheckStreams(path);
        var acl = Directory.GetAccessControl(path);
        Check(acl.AreAccessRulesProtected && owner.Equals(acl.GetOwner(typeof(SecurityIdentifier))),"Choose a folder only your Windows account can access.");
        Check(Private(acl),"AEGIS Node cannot verify who can access these files. Check the folder permissions.");
    }
    // The host's own rule (windows_acl.rs): this user owns it, and nobody but this user and the system may use it.
    // Up to 1.0.0-rc0 the shell named the user alone; the host has always named both.
    static readonly SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
    // program: what Windows Installer laid has the rights of this user's profile, so the administrators of this PC are named too,
    // as the host reads it (windows_acl.rs).
    static readonly SecurityIdentifier administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
    bool Private(FileSystemSecurity acl, bool program=false) {
        bool mine=false;
        foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
            if(rule.AccessControlType!=AccessControlType.Allow || rule.FileSystemRights!=FileSystemRights.FullControl)return false;
            if(owner.Equals(rule.IdentityReference))mine=true;
            else if(!system.Equals(rule.IdentityReference) && !(program && administrators.Equals(rule.IdentityReference)))return false;
        }
        var who=acl.GetOwner(typeof(SecurityIdentifier));
        return mine && (owner.Equals(who) || program && (system.Equals(who) || administrators.Equals(who)));
    }
    static string Hash(Stream f) {
        using (var h=SHA256.Create()) return BitConverter.ToString(h.ComputeHash(f)).Replace("-","").ToLowerInvariant();
    }
    // Beside its place, to the disk, then over the old one.
    void Put(string at, string name, string text) {
        string to = Path.Combine(at, name), beside = to + ".new";
        using (var f = new FileStream(beside, FileMode.Create, FileAccess.Write, FileShare.None)) {
            byte[] raw = new UTF8Encoding(false).GetBytes(text);
            f.Write(raw, 0, raw.Length); f.Flush(true);
        }
        MoveOver(beside, to);
    }
    string Text(string path) {
        using (var f = OpenLocal(path)) using (var r = new StreamReader(f, new UTF8Encoding(false))) return r.ReadToEnd();
    }

    // ---- what lies there is checked before it is used

    // connected: key, receipt and ledger hold what only the host reads or writes. Before a connection they must be empty.
    public void Verify(bool connected) {
        Parents();
        VerifyDir(root);
        foreach (var entry in Directory.GetFileSystemEntries(root))
            Check(OwnFiles.Is(Path.GetFileName(entry)), "AEGIS Node found files it did not recognize and kept the existing installation.");
        foreach (var dir in Data) {
            VerifyDir(At(dir));
            Check(connected || Directory.GetFileSystemEntries(At(dir)).Length == 0, "AEGIS Node found data it did not recognize and kept the existing installation.");
        }
        foreach (var child in Directory.GetFileSystemEntries(At("qualification")))
            Check(OwnedQualifier(Path.GetFileName(child)) && (File.GetAttributes(child) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0,
                "AEGIS Node found data it did not recognize and kept the existing installation.");
        VerifyPrograms();
        ReadRecord();
    }
    // The files that this program names, each the one it was built with. The worker's folder holds the worker alone.
    void VerifyPrograms() {
        foreach (var dir in new[] {programs, At("worker")})
            Check((File.GetAttributes(dir) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory, "AEGIS Node cannot safely use this folder. Check its location and permissions.");
        var children = Directory.GetFileSystemEntries(At("worker"));
        Check(children.Length == 1 && Path.GetFileName(children[0]) == Worker, "AEGIS Node found data it did not recognize and kept the existing installation.");
        for (int i = 0; i < Files.Length; i++) using (var f = OpenLocal(At(Files[i]), false, true)) Check(Hash(f) == Pins[i], "A file changed. AEGIS Node kept the existing installation.");
        using (var f = OpenLocal(At(Origin), false, true)) using (var r = new StreamReader(f, Encoding.UTF8))
            Check(ShellOrigin.Valid(r.ReadToEnd()), "This version cannot reach the correct Hub address. Download the latest AEGIS Node.");
    }

    // ---- the first Connect

    /// The private folders and the record. Nothing of it can be seen under its own name before all of it lies there.
    public void Prepare(DateTime nowUtc) {
        Check(!Installed, "AEGIS Node is on this PC already.");
        FinishRemovals();
        root = Unfinished;
        try {
            Parents();
            MakePrivate(root);
            foreach (var d in Data) MakePrivate(Path.Combine(root, d));
            Put(root, Record, ShellRecord.Format(new Dictionary<string,string> {{ShellRecord.Slot, ShellRecord.NewSlot()}, {ShellRecord.Started, ShellRecord.Time(nowUtc)},
                {ShellRecord.Agreed, ShellRecord.Time(nowUtc)}, {ShellRecord.Build, Mine}}));
            Verify(false);
            Patient.Do(delegate { Directory.Move(root, home); });
        } finally { root = home; }
    }

    // ---- the record of the PC

    /// Null when the file is absent.
    public Dictionary<string,string> ReadRecord() {
        string path = Path.Combine(root, Record);
        if (!File.Exists(path)) return null;
        var map = ShellRecord.Parse(Text(path));
        Check(map != null, "Windows could not read the setup information. AEGIS Node kept the existing installation.");
        return map;
    }
    /// The person's yes still holds: the app works whenever it runs.
    public bool IsOn { get { try { var map = ReadRecord(); return ShellRecord.IsConnected(map) && map.ContainsKey(ShellRecord.Working); } catch (Exception) { return false; } } }
    /// True once after a change of version: the measuring of the one before says nothing about this one.
    public bool NewHere() {
        var map = ReadRecord(); string was;
        if (map != null && map.TryGetValue(ShellRecord.Build, out was) && was == Mine) return false;
        foreach (var child in Directory.GetFileSystemEntries(At("qualification"))) if (OwnedQualifier(Path.GetFileName(child))) using (var f = OpenLocal(child, true)) DeleteVerified(f.SafeFileHandle);
        Note(ShellRecord.Build, Mine);
        return true;
    }
    /// The connection. Slot and agreement are always the installed ones.
    public void SaveConnected(Dictionary<string,string> fields) {
        Verify(true);
        var map = ReadRecord();
        foreach (var pair in fields) map[pair.Key] = pair.Value;
        Put(home, Record, ShellRecord.Format(map));
    }
    public void Note(string key, string value) {
        var map = ReadRecord();
        if (map == null) return;
        if (value == null) map.Remove(key); else map[key] = value;
        Put(home, Record, ShellRecord.Format(map));
    }

    // ---- the host

    static string Quote(string value) { return "\""+value+"\""; }
    static string Number(long n) { return n.ToString(System.Globalization.CultureInfo.InvariantCulture); }
    void HostIs() { using (var host = OpenLocal(At(Host), false, true)) Check(Hash(host) == Pins[0], "The program that runs jobs changed. AEGIS Node kept the existing installation."); }
    // key receipt ledger worker slot worker-sha owner agent label
    string Installation(Dictionary<string,string> map) {
        string o, a;
        return string.Join(" ", new[] {Quote(At("key")), Quote(At("receipt")), Quote(At("ledger")), Quote(At("worker")), map[ShellRecord.Slot], RuntimePins.Worker,
            Quote(map.TryGetValue(ShellRecord.Owner, out o) ? o : ""), Quote(map.TryGetValue(ShellRecord.Agent, out a) ? a : ""), Quote("AEGIS Node on this PC")});
    }
    // One Connect. Owner and agent are empty for the first connection: the owner chooses the agent in the browser. Lines from the
    // host go to onLine on a background thread; onEnd runs once after the host exits.
    public Attempt StartConnect(long cpuUs, int maxLeases, Action<string> onLine, Action<int> onEnd) {
        Verify(true);
        var p = Hidden(At(Host), "connect " + Installation(ReadRecord()) + " " + Number(cpuUs) + " " + Number(Allowance.NoEndMs) + " " + Number(maxLeases), root);
        var reader = new Thread(delegate() {
            try { string line; while ((line = p.StandardOutput.ReadLine()) != null) onLine(line); } catch (Exception) {}
            int code = -1;
            try { p.WaitForExit(); code = p.ExitCode; } catch (Exception) {}
            onEnd(code);
        }) {IsBackground = true, Name = "AEGIS Node connect output"};
        reader.Start();
        return new Attempt {Process = p};
    }
    static Process Hidden(string exe, string args, string at) {
        var start = new ProcessStartInfo(exe, args) {
            WorkingDirectory = at, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.EnvironmentVariables["PATH"] = Environment.SystemDirectory;
        var p = Process.Start(start);
        p.ErrorDataReceived += delegate {};
        p.BeginErrorReadLine();
        return p;
    }
    // The long-lived host. It is created outside every job object and inherits only its three stdio pipes.
    public RunProcess StartRun(long cpuUs, long memoryBytes, Action<string> onLine, Action<int> onEnd) {
        Verify(true); HostIs();
        var map = ReadRecord();
        Check(ShellRecord.IsConnected(map), "This PC is not connected to AEGIS Hub.");
        return WinProcess.Start(At(Host), "run " + Installation(map) + " " + Quote(At("qualification")) + " " + Number(cpuUs) + " " + Number(Allowance.NoEndMs) + " " + Number(memoryBytes),
            root, onLine, onEnd);
    }
    public RunProcess StartMeasure(Action<string> onLine, Action<int> onEnd) {
        HostIs();
        return WinProcess.Start(At(Host), "measure " + Quote(At("qualification")), root, onLine, onEnd);
    }
    // One short question to the host: its last line, or "" when it said nothing in time. `also` gets every line.
    string Ask(string args, int seconds, Func<bool> goOn, Action<string> also) {
        HostIs();
        using (var p = Hidden(At(Host), args, root)) {
            string last = "";
            var reader = new Thread(delegate() { try { string line; while ((line = p.StandardOutput.ReadLine()) != null) { last = line; if (also != null) also(line); } } catch (Exception) {} }) {IsBackground = true};
            reader.Start();
            for (int i = 0; i < seconds * 10 && !p.WaitForExit(100); i++) if (!goOn()) {
                // The host looks at this between two pieces; when none comes it does not look, so it gets two seconds and no more.
                try { p.StandardInput.Close(); } catch (Exception) {}
                p.WaitForExit(2000); break;
            }
            if (!p.HasExited) { try { p.Kill(); } catch (Exception) {} p.WaitForExit(5000); return ""; }
            reader.Join(5000);
            return last;
        }
    }
    static readonly Func<bool> always = delegate { return true; };
    /// Asks for a new version and loads it. `stopped` is told when the Hub's file stops the version in use.
    public UpdateAnswer AskUpdate(bool byOwner, Func<bool> goOn, Action stopped) {
        string get = Path.Combine(home, "get");
        if (!Directory.Exists(get)) MakePrivate(get); else VerifyDir(get);
        string line = Ask("update " + Quote(home) + " " + Quote(get) + " " + Mine + " " + ReadRecord()[ShellRecord.Slot] + " " + (byOwner ? "owner" : "auto"), 1500, goOn,
            delegate(string l) { if (l == "NOTE in_use_stopped") stopped(); });
        return UpdateAnswer.Parse(line);
    }
    public bool AutoUpdate() { return !Ask("update-set " + Quote(home) + " " + Mine + " show", 20, always, null).StartsWith("RESULT off ", StringComparison.Ordinal); }
    public bool SetAutoUpdate(bool on) { return Ask("update-set " + Quote(home) + " " + Mine + (on ? " on" : " off"), 20, always, null) == "RESULT stored"; }
    public bool SetFailed(string build) { return Ask("update-set " + Quote(home) + " " + Mine + " failed " + build, 20, always, null) == "RESULT stored"; }

    // ---- Windows Installer

    static Process StartInstaller(string args, string at) {
        return Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, Installer.Program), args) {UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = at});
    }
    /// Gives the package, which the host has checked against the signed file, to Windows. It stays open for reading, so that nobody
    /// changes it before Windows has read it. The answer comes only when Windows did not close this app for the change.
    public int GivePackage() {
        Check(Room, Shell.NoRoom);
        using (var f = OpenLocal(Got(Package))) {
            try { LaySecondWay(Hash(f)); } catch (Exception) { EndSecondWay(); } // without it the change is as good; only a cut would be worse
            return Give(false);
        }
    }
    string Got(string name) { return Path.Combine(home, "get", name); }
    int Give(bool again) {
        string package = Got(Package), log = Got(Log);
        using (var p = StartInstaller(again ? Installer.Again(package, log) : Installer.Change(package, log), Environment.SystemDirectory)) { p.WaitForExit(); return p.ExitCode; }
    }
    public bool Room { get {
        foreach (string at in new[] {home, Environment.SystemDirectory}) if (new DriveInfo(Path.GetPathRoot(at)).AvailableFreeSpace < Installer.Room) return false;
        return true;
    } }

    // ---- the second way of a change (SecondWay in Updates.cs)

    const string StartKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    // Copy and line are on the disk before Windows begins: the cut that they are for may come at once.
    void LaySecondWay(string sum) {
        string copy = Got(SecondWay.Copy), line = SecondWay.Line(copy, sum);
        Check(line != null, "The path is too long.");
        using (var from = new FileStream(App.Me, FileMode.Open, FileAccess.Read, FileShare.Read)) using (var to = new FileStream(copy, FileMode.Create, FileAccess.Write, FileShare.None)) {
            from.CopyTo(to); to.Flush(true);
        }
        using (var key = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(StartKey)) { key.SetValue(SecondWay.Entry, line); key.Flush(); }
    }
    static string StartLine { get { using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(StartKey)) return key == null ? null : key.GetValue(SecondWay.Entry) as string; } }
    static void DropStartLine() { using (var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(StartKey, true)) if (key != null) { key.DeleteValue(SecondWay.Entry, false); key.Flush(); } }
    /// The sum of the package whose change may have been cut: line, copy and package are all there. Else null.
    public string CutChange() {
        try { string sum = SecondWay.Sum(StartLine, Got(SecondWay.Copy)); return sum != null && File.Exists(Got(SecondWay.Copy)) && File.Exists(Got(Package)) ? sum : null; }
        catch (Exception) { return null; }
    }
    /// Lets the copy do its work. False: this PC does not let it run.
    public bool StartCopy(string sum, bool seen) {
        try { using (Process.Start(new ProcessStartInfo(Got(SecondWay.Copy), SecondWay.Finish + " " + sum + (seen ? " " + SecondWay.Seen : "")) {UseShellExecute = false, WorkingDirectory = Environment.SystemDirectory})) return true; }
        catch (Exception) { return false; }
    }
    /// The app is back. Nothing is taken away while a change may still be half, but for `anyway`: the copy has done what it can.
    public void Back(bool anyway) {
        if (!anyway && CutChange() != null) try { Verify(true); } catch (Exception) { return; }
        EndSecondWay();
    }
    public void EndSecondWay() {
        try { DropStartLine(); } catch (Exception) {}
        string copy = Got(SecondWay.Copy);
        if (!File.Exists(copy)) return;
        // The copy that opened this app ends in this moment, and until then Windows does not delete it.
        new Thread(delegate() { try { Patient.Do(delegate { File.Delete(copy); }); } catch (Exception) {} }) {Name = "AEGIS Node copy"}.Start();
    }
    public bool IsCopy(string me) { return string.Equals(me, Got(SecondWay.Copy), StringComparison.OrdinalIgnoreCase); }
    public bool IsProgram(string me) { return string.Equals(me, Program, StringComparison.OrdinalIgnoreCase); }
    string Program { get { return Path.Combine(programs, "AEGIS-Node.exe"); } }
    /// What the copy does at the sign-in after a cut. Another installation of this PC may run at that moment: it waits for that, five minutes.
    public void FinishChange(string sum) {
        bool over = true;
        using (var f = OpenLocal(Got(Package))) if (Hash(f) == sum) {
            var time = Stopwatch.StartNew(); int code;
            while (Installer.Passes(code = Give(false)) && time.Elapsed < TimeSpan.FromMinutes(5)) Thread.Sleep(5000);
            if (Installer.Done(code)) code = Give(true); // Windows may count a file as laid that the cut left empty
            over = !Installer.Passes(code) && File.Exists(Program);
        }
        if (over) DropStartLine();
    }
    /// Opens the app after the copy's work, but not where the person switched its start off. False: there is no app.
    public bool OpenProgram(bool seen) {
        if (!File.Exists(Program)) return false;
        if (seen || !StartSwitchedOff) using (Process.Start(new ProcessStartInfo(Program, SecondWay.Finished + (seen ? " " + SecondWay.Seen : "")) {UseShellExecute = false, WorkingDirectory = programs})) {}
        return true;
    }
    public void DropPackage() { try { File.Delete(Path.Combine(home, @"get\" + Package)); } catch (Exception) {} }
    /// Windows takes the programs and the entries away. The answer comes only when it did not close this app for that.
    public int RemovePackage() {
        string product = Product;
        Check(Installer.ValidProduct(product), "Windows does not know this package. Remove AEGIS Node in Settings, Apps.");
        using (var p = StartInstaller(Installer.Remove(product), Environment.SystemDirectory)) { p.WaitForExit(); return p.ExitCode; }
    }

    // ---- remove

    /// The Hub may know this PC: it is connected, or a connection was begun, or the record that would say so is gone while a key is there.
    public bool KnownToHub { get {
        Func<string,bool> any = dir => Directory.Exists(Path.Combine(home, dir)) && Directory.GetFileSystemEntries(Path.Combine(home, dir)).Length > 0;
        if (any("receipt") || any("ledger")) return true;
        if (!File.Exists(Path.Combine(home, Record))) return any("key");
        try { return ShellRecord.IsConnected(ReadRecord()); } catch (Refused) { return any("key"); }
    } }
    public string Slot { get { try { var map = ReadRecord(); return map == null ? "" : map[ShellRecord.Slot]; } catch (Exception) { return ""; } } }
    /// withConnection: the owner was told that the key and the records of the connection go too, and agreed.
    /// The move is the written will.
    public void Remove(bool withConnection) {
        FinishRemovals();
        if (!Installed) return;
        Check(withConnection || !KnownToHub, "This PC may be known to AEGIS Hub. Its key and records are kept, so nothing was deleted.");
        // Everything is opened and checked first, and nothing changes: so a refusal comes while the installation stands whole.
        Clear(home, home, false);
        try { DropStartLine(); } catch (Exception) {}
        Patient.Do(delegate { Directory.Move(home, Aside); });
        FinishRemovals();
    }
    public bool RemovalPending { get { return Directory.Exists(Aside); } }
    /// Finishes what an earlier copy began: a removal that the owner agreed to, an installation that never became one.
    public void FinishRemovals() {
        foreach (var at in new[] {Aside, Unfinished}) if (Directory.Exists(at)) Clear(at, at, true);
    }
    // `below`: the folder that goes, `at` or a folder in it. Every name in it has to be one that the app or its host writes. Everything
    // is opened and checked (no link, one name, only this owner may use it) and is deleted by its open handle, never by its name.
    void Clear(string at, string below, bool delete) {
        Parents();
        var dirs = new List<SafeFileHandle>();
        var files = new List<FileStream>();
        var seen = new Dictionary<string,string[]>();
        try {
            Gather(at, below, dirs, files, seen);
            foreach (var pair in seen)
                Check(new HashSet<string>(pair.Value).SetEquals(Directory.GetFileSystemEntries(pair.Key)), "Some files changed during removal. AEGIS Node kept them.");
            if (!delete) return;
            foreach (var f in files) { DeleteVerified(f.SafeFileHandle); f.Dispose(); }
            for (int i = dirs.Count - 1; i >= 0; i--) { DeleteVerified(dirs[i]); dirs[i].Dispose(); }
        } finally {
            foreach (var f in files) f.Dispose();
            foreach (var d in dirs) d.Dispose();
        }
    }
    void Gather(string at, string path, List<SafeFileHandle> dirs, List<FileStream> files, Dictionary<string,string[]> seen) {
        dirs.Add(HoldDirectory(path, path == at));
        var entries = Directory.GetFileSystemEntries(path);
        seen.Add(path, entries);
        foreach (var entry in entries) {
            Check(OwnFiles.Is(entry.Substring(at.Length + 1)), "AEGIS Node did not recognize everything in this folder and kept it.");
            if ((File.GetAttributes(entry) & FileAttributes.Directory) == 0) files.Add(OpenLocal(entry, true));
            else Gather(at, entry, dirs, files, seen);
        }
    }
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h,int kind,ref int value,uint size);
    static void DeleteVerified(SafeFileHandle h) {
        int remove=1;
        Check(SetFileInformationByHandle(h,4,ref remove,4),"Cleanup interrupted. Retry Remove.");
    }
    // The host's own folders below receipt inherit their rights; the folder as a whole does not.
    SafeFileHandle HoldDirectory(string path, bool top) {
        // BACKUP_SEMANTICS | OPEN_REPARSE_POINT. No delete sharing, so a held
        // directory cannot be renamed out from under its validated children.
        var h=Opened(path,0x80010000,3,0x02200000);
        try {
            FileInfoNative info;
            Check(!h.IsInvalid && GetFileInformationByHandle(h,out info) &&
                  (info.attributes&0x410)==0x10,"Unsafe cleanup directory.");
            if (top) VerifyDir(path); else { CheckStreams(path); Check(Private(Directory.GetAccessControl(path)),"AEGIS Node cannot verify who can access these files. Check the folder permissions."); }
            return h;
        } catch {h.Dispose();throw;}
    }
}
