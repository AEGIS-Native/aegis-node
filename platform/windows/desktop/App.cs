// The app begins here (windows-node-installer-v1 WN-MSI, WN-ON, WN-REMOVE-ALL). Windows Installer lays the programs
// and takes them away. The app copies nothing, unpacks nothing and writes no entry, but for the second way of a change (Updates.cs).
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;

// Held by the one app that is open. A copy that ended without letting go has let go.
sealed class Held : IDisposable {
    readonly Mutex mutex;
    Held(Mutex m) { mutex = m; }
    static string Name(string what) { return @"Global\AEGIS-Node-" + what + "-" + WindowsIdentity.GetCurrent().User.Value; }
    public static Held Open(int ms) {
        var m = new Mutex(false, Name("Open"));
        bool got;
        try { got = m.WaitOne(ms); } catch (AbandonedMutexException) { got = true; }
        if (got) return new Held(m);
        m.Dispose(); return null;
    }
    public void Dispose() { mutex.ReleaseMutex(); mutex.Dispose(); }
    /// What another copy asks the open app to do: show its window.
    public static EventWaitHandle Show() { return new EventWaitHandle(false, EventResetMode.AutoReset, Name("Show")); }
}

static class App {
    public static string Me { get { return Assembly.GetExecutingAssembly().Location; } }
    static void Say(string text, MessageBoxIcon icon) { MessageBox.Show(text, "AEGIS Node", MessageBoxButtons.OK, icon); }

    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    // "": a person opened it. --signed-in: Windows did, at the sign-in. --after-change seen|beside: the package was changed.
    // --finish SUM [seen]: this is the copy, at the sign-in after a change that was cut. --finished [seen]: the copy opened the app.
    [STAThread] static int Main(string[] args) {
        string what = args.Length > 0 ? args[0] : "";
        bool loud = what != "--signed-in" && what != SecondWay.Finish;
        SetProcessDPIAware();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try {
            var node = new LocalNode(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
            bool seen = args.Length > 0 && args[args.Length - 1] == SecondWay.Seen;
            if (what == SecondWay.Finish) return node.IsCopy(Me) && args.Length > 1 ? Finish(node, args[1], seen) : 1;
            if ((what == "" || what == "--signed-in") && node.IsProgram(Me)) {
                string cut = node.CutChange();
                if (cut != null && node.StartCopy(cut, what == "")) return 0;
            }
            LocalNode.Check(node.InPlace(Me), "AEGIS Node works only where Windows installed it. Open it from the Start menu.");
            using (var open = Held.Open(what == "--after-change" || what == SecondWay.Finished ? 30000 : 0)) {
                if (open == null) { if (what == "") using (var show = Held.Show()) show.Set(); return 0; }
                // What a person agreed to remove goes first, whatever comes next; and what a cut left of a first connection
                // that never exchanged anything is as if it had not begun.
                node.FinishRemovals();
                if (node.Installed && !node.KnownToHub) node.Remove(false);
                if (node.Installed) node.Back(what == SecondWay.Finished);
                bool beside = what != "" && !seen;
                if (beside && what != "--after-change" && !node.IsOn) return 0; // Off is Off
                using (var window = new Desktop(node, beside)) Application.Run(window);
                return 0;
            }
        } catch (Refused r) { if (loud) Say(r.Message, MessageBoxIcon.Warning); return 1; }
        catch (Exception) { if (loud) Say(Shell.Describe(Shell.CannotStart, "").Sentence, MessageBoxIcon.Warning); return 1; }
    }
    // Whoever opens the app meanwhile finds it held and asks for the window: they get it when the app opens.
    static int Finish(LocalNode node, string sum, bool seen) {
        using (var show = Held.Show()) {
            using (var open = Held.Open(0)) {
                if (open == null) { if (seen) show.Set(); return 0; }
                try { node.FinishChange(sum); } catch (Exception) {} // the app itself is opened all the same
            }
            return node.OpenProgram(seen || show.WaitOne(0)) ? 0 : 1;
        }
    }
}
