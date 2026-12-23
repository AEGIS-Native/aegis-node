using System;
using System.IO;
using System.Drawing;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Windows.Forms;
using System.Security.Principal;

sealed class Desktop : Form {
    const int AttemptMinutes = 10;
    readonly LocalNode node;
    readonly Label heading = new Label(), state = new Label(), detail = new Label(), footer = new Label();
    readonly Button main = new Button(), remove = new Button();
    readonly NotifyIcon tray = new NotifyIcon();
    readonly ContextMenuStrip menu = new ContextMenuStrip();
    readonly ToolStripMenuItem openItem, stopItem, exitItem;
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer {Interval = 750};
    string key = Shell.NotInstalled;
    string handle = "", timing = "";
    DateTime pairStarted = DateTime.UtcNow;
    // Not the time of day: the window itself may just have told the owner to set the clock.
    Stopwatch attemptTime, stopTime;
    Attempt attempt;
    RunState runState;
    RunProcess run;
    bool stopRequested, killIssued;
    bool resultSeen, timedOut, exiting;

    public Desktop(LocalNode n) {
        node = n;
        Text = "AEGIS Node";
        // Laid out for 100 percent and enlarged once, here; the fonts are in points and grow by themselves. Windows Forms'
        // own scaling enlarged the sentence's box more than once at 150 percent, and the sentence ran out of the window.
        AutoScaleMode = AutoScaleMode.None;
        using (var g = CreateGraphics()) scale = g.DpiX / 96f;
        Font = new Font("Segoe UI", 10); BackColor = Color.White; ForeColor = Color.FromArgb(22, 40, 55);
        ClientSize = new Size(Px(560), Px(340)); FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false; StartPosition = FormStartPosition.CenterScreen;
        Add(heading, "AEGIS NODE    /    WINDOWS x64", 28, 22, 500, 24);
        Add(state, "", 26, 54, 510, 86); state.Font = new Font("Segoe UI", 14, FontStyle.Bold);
        Add(detail, "", 29, 146, 500, 50);
        Add(main, "", 28, 236, 230, 42); main.Click += delegate { OnMain(); };
        Add(remove, "Remove", 278, 236, 140, 42); remove.Click += delegate { OnRemove(); };
        Add(footer, "", 29, 306, 500, 24);
        footer.ForeColor = Color.FromArgb(90, 105, 120);

        openItem = new ToolStripMenuItem("Open", null, delegate { ShowWindow(); });
        stopItem = new ToolStripMenuItem("Stop", null, delegate { OnStop(); });
        exitItem = new ToolStripMenuItem("Exit", null, delegate { ExitApp(); });
        menu.Items.Add(openItem); menu.Items.Add(stopItem); menu.Items.Add(exitItem);
        tray.Icon = SystemIcons.Application; tray.ContextMenuStrip = menu; tray.Visible = true;
        tray.DoubleClick += delegate { ShowWindow(); };

        timer.Tick += delegate { Tick(); };
        timer.Start();
        key = InitialKey();
        Apply();
    }

    readonly float scale;
    int Px(int at100) { return (int)Math.Round(at100 * scale); }
    void Add(Control c, string text, int x, int y, int w, int h) {
        c.Text = text; c.SetBounds(Px(x), Px(y), Px(w), Px(h)); Controls.Add(c);
    }

    static string Field(Dictionary<string, string> map, string name) {
        string v;
        return map != null && map.TryGetValue(name, out v) ? v : "";
    }

    // The window state at start, read from the installation and its record.
    string InitialKey() {
        if (node.Pending) return Shell.CleanupPending;
        if (!node.Installed) return Shell.NotInstalled;
        if (!node.HostPresent) return Shell.HostMissing;
        try { node.Verify(true); }
        catch (Exception) { return Shell.InstallationUnverified; }
        var map = node.ReadRecord();
        DateTime started;
        if (ShellRecord.TryTime(Field(map, ShellRecord.Started), out started)) pairStarted = started;
        if (!ShellRecord.IsConnected(map)) return Shell.Ready;
        handle = Field(map, ShellRecord.Handle);
        long seconds;
        timing = long.TryParse(Field(map, ShellRecord.Duration), NumberStyles.None,
            CultureInfo.InvariantCulture, out seconds) ? "Connected in " + Timing.Elapsed(seconds) : "";
        return Shell.Connected;
    }

    ShellView Current() {
        return runState != null ? Shell.DescribeRun(runState) : Shell.Describe(key, handle);
    }

    void Apply() {
        ShellView v = Current();
        state.Text = v.Sentence;
        detail.Text = runState == null && key == Shell.Connected ? timing :
            key == Shell.Ready ? Allowance.Summary(Allowance.EndsUtc(DateTime.UtcNow)) : "";
        // A main button that goes away must not hand the keyboard to Remove.
        bool offer = v.Main != MainAction.None, had = main.Focused;
        if (had && !offer) ActiveControl = null;
        main.Visible = offer;
        if (offer && ActiveControl == null) ActiveControl = main;
        main.Text = v.Main == MainAction.Install ? "Install" : v.Main == MainAction.Start ? "Start" :
            v.Main == MainAction.Stop ? "Stop" : v.ConnectAgain ? "Connect again" : "Connect to AEGIS Hub";
        remove.Enabled = (node.Installed || node.Pending) && attempt == null && run == null;
        stopItem.Enabled = v.Main == MainAction.Stop;
        tray.Text = v.Tooltip;
        footer.Text = v.Code.Length > 0 ? "Code for AEGIS support: " + v.Code : "This build runs small jobs only after you press Start.";
    }

    void Warn(string text) {
        MessageBox.Show(this, text, "AEGIS Node", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }

    void OnMain() {
        MainAction action = Current().Main;
        if (action == MainAction.Install) DoInstall();
        else if (action == MainAction.Connect) DoConnect();
        else if (action == MainAction.Start) DoStart();
        else if (action == MainAction.Stop) OnStop();
        Apply();
    }

    void DoInstall() {
        DateTime started = DateTime.UtcNow;
        try {
            node.Install(started);
            pairStarted = started; handle = ""; timing = ""; runState = null;
            key = Shell.Ready;
        } catch (Refused r) { Warn(r.Message); key = InitialKey(); }
        catch (Exception) {
            Warn("AEGIS Node could not be installed. Nothing was connected. Ask AEGIS for help.");
            key = InitialKey();
        }
    }

    void DoConnect() {
        if (!node.HostPresent) { key = Shell.HostMissing; return; }
        DateTime now = DateTime.UtcNow;
        if (MessageBox.Show(this, Allowance.Consent(Allowance.EndsUtc(now)), "AEGIS Node",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;
        try {
            attemptTime = Stopwatch.StartNew(); resultSeen = false; timedOut = false; handle = "";
            attempt = node.StartConnect(Allowance.CpuUs, Allowance.ExpiresMs(now), Allowance.MaxLeases,
                OnHostLine, OnHostEnded);
            key = Shell.WaitingBrowser;
        } catch (Refused) { key = Shell.InstallationUnverified; }
        catch (Exception) { key = Shell.HostCrashed; }
    }

    // Start asks once for agreement, then launches the long-lived run host.
    void DoStart() {
        if (run != null) return;
        if (!node.HostPresent) { runState = null; key = Shell.HostMissing; return; }
        DateTime now = DateTime.UtcNow;
        if (MessageBox.Show(this, Allowance.RunConsent(Allowance.EndsUtc(now)), "AEGIS Node",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) {
            var refused = new RunState();
            refused.SetResult(Shell.ConsentRefused);
            runState = refused;
            return;
        }
        try {
            stopRequested = false; killIssued = false;
            var started = new RunState();
            RunProcess process = node.StartRun(Allowance.CpuUs, Allowance.ExpiresMs(now), Allowance.MemoryBytes,
                delegate(string line) { OnRunLine(started, line); },
                delegate(int code) { OnRunEnded(started, code); });
            stopRequested = false; killIssued = false;
            runState = started;
            run = process;
        } catch (Refused) {
            var failed = new RunState();
            failed.SetResult(Shell.InstallationUnverified);
            runState = failed;
        } catch (Exception) {
            var failed = new RunState();
            failed.SetResult(Shell.Uncertain);
            runState = failed;
        }
    }

    // Host output arrives on a background thread; the window changes on its own thread.
    void OnHostLine(string line) {
        try { if (!IsDisposed) BeginInvoke(new MethodInvoker(delegate { HandleLine(line); })); }
        catch (Exception) {}
    }

    void OnHostEnded(int code) {
        try { if (!IsDisposed) BeginInvoke(new MethodInvoker(delegate { HostEnded(); })); }
        catch (Exception) {}
    }

    void HandleLine(string line) {
        string st = HostOutput.State(line);
        if (st != null) {
            if (!resultSeen) key = st;
            Apply();
            return;
        }
        ResultLine r = HostOutput.Result(line);
        resultSeen = true;
        if (r == null) key = Shell.Uncertain;
        else if (r.Code == "connected") { handle = r.Handle; key = SaveConnection(r); }
        else key = r.Code;
        Apply();
    }

    // The public identifiers and times only; no credential is read or stored.
    string SaveConnection(ResultLine r) {
        DateTime now = DateTime.UtcNow;
        long seconds = Timing.Seconds(pairStarted, now);
        var fields = new Dictionary<string, string> {
            {ShellRecord.Started, ShellRecord.Time(pairStarted)},
            {ShellRecord.Connected, ShellRecord.Time(now)},
            {ShellRecord.Duration, seconds.ToString(CultureInfo.InvariantCulture)},
            {ShellRecord.Owner, r.Owner},
            {ShellRecord.Agent, r.Agent},
            {ShellRecord.Handle, r.Handle},
        };
        try {
            node.SaveConnected(fields);
            timing = "Connected in " + Timing.Elapsed(seconds);
            return Shell.Connected;
        } catch (Exception) { return Shell.SaveFailed; }
    }

    void HostEnded() {
        attempt = null;
        if (!resultSeen) key = Shell.HostCrashed;
        Apply();
    }

    void OnRunLine(RunState runView, string line) {
        try { if (!IsDisposed) BeginInvoke(new MethodInvoker(delegate { HandleRunLine(runView, line); })); }
        catch (Exception) {}
    }

    void OnRunEnded(RunState runView, int code) {
        try { if (!IsDisposed) BeginInvoke(new MethodInvoker(delegate { HandleRunEnded(runView, code); })); }
        catch (Exception) {}
    }

    void HandleRunLine(RunState runView, string line) {
        if (!object.ReferenceEquals(runState, runView)) return;
        if (runView.Apply(line)) Apply();
    }

    // Stop closes stdin. When the process ends, Paused is shown; a loss without
    // Stop is uncertain. Residue from an older process changes nothing.
    void HandleRunEnded(RunState runView, int code) {
        if (!object.ReferenceEquals(runState, runView)) return;
        RunProcess ended = run;
        run = null;
        if (ended != null) ended.Dispose();
        if (stopRequested) runView.SetResult(Shell.Stopped);
        else if (!runView.Result) runView.SetResult(Shell.Uncertain);
        Apply();
    }

    void Tick() {
        if (attempt != null && !resultSeen && !timedOut &&
                attemptTime.Elapsed > TimeSpan.FromMinutes(AttemptMinutes)) {
            timedOut = true;
            attempt.Cancel();
            key = Shell.Timeout;
            Apply();
        }
        if (run != null && stopRequested && !killIssued &&
                stopTime.Elapsed >= TimeSpan.FromSeconds(5)) {
            killIssued = true;
            run.Kill();
        }
    }

    // Stop while waiting closes the host input (cancel before the exchange).
    // Once the exchange has begun the host reports its real result instead.
    // For a run host, closing stdin asks it to stop; after 5 s it is killed.
    void OnStop() {
        if (attempt != null) attempt.Cancel();
        else if (run != null) {
            if (!stopRequested) {
                stopRequested = true; stopTime = Stopwatch.StartNew(); killIssued = false;
            }
            run.Stop();
        }
        else if (key == Shell.Connected && runState == null) key = Shell.Stopped;
        Apply();
    }

    void OnRemove() {
        if (run != null || attempt != null) return;
        try {
            bool known = node.KnownToHub;
            if (MessageBox.Show(this, known ? Shell.RemoveConnected : Shell.RemoveFresh,
                    "Remove AEGIS Node", MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            node.Remove(known);
            key = Shell.NotInstalled; handle = ""; timing = ""; runState = null;
            stopRequested = false; killIssued = false;
            Apply();
            if (known) MessageBox.Show(this, Shell.RemovedConnected, "AEGIS Node", MessageBoxButtons.OK, MessageBoxIcon.Information);
        } catch (Refused r) { Warn(r.Message); key = InitialKey(); }
        catch (Exception) {
            Warn("AEGIS Node could not be removed. Nothing else was changed. Ask AEGIS for help.");
            key = InitialKey();
        }
        Apply();
    }

    // Exit stops the Node first. A run host gets Stop (stdin closed); after 5 s
    // without an end it is killed. A connect exchange is never killed: the
    // window waits for its real result instead.
    void ExitApp() {
        if (run != null) {
            stopRequested = true; stopTime = Stopwatch.StartNew();
            run.Stop();
            if (!run.WaitExit(5000)) {
                killIssued = true;
                run.Kill();
                if (!run.WaitExit(3000)) {
                    Warn(Shell.Describe(Shell.ExitWait, "").Sentence);
                    return;
                }
            }
        }
        if (attempt != null) {
            attempt.Cancel();
            if (!attempt.Exited() && !WaitExit(attempt, 3000)) {
                Warn(Shell.Describe(Shell.ExitWait, "").Sentence);
                return;
            }
        }
        exiting = true;
        Application.Exit();
    }

    static bool WaitExit(Attempt a, int ms) {
        try { return a.Process.WaitForExit(ms); } catch (Exception) { return true; }
    }

    void ShowWindow() {
        Show(); WindowState = FormWindowState.Normal; Activate();
    }

    protected override void OnFormClosing(FormClosingEventArgs e) {
        if (e.CloseReason == CloseReason.UserClosing && !exiting) {
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnFormClosing(e);
    }

    protected override void Dispose(bool disposing) {
        if (disposing) { timer.Dispose(); tray.Visible = false; tray.Dispose(); menu.Dispose(); }
        base.Dispose(disposing);
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [STAThread] static int Main() {
        SetProcessDPIAware();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        bool owns;
        using (var gate = new System.Threading.Mutex(true, @"Global\AEGIS-Node-Shell-" + WindowsIdentity.GetCurrent().User.Value, out owns)) {
            if (!owns) {
                MessageBox.Show(Shell.Describe(Shell.AlreadyOpen, "").Sentence, "AEGIS Node", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 1;
            }
            try {
                string parent = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                using (var node = new LocalNode(parent))
                using (var window = new Desktop(node)) Application.Run(window);
                return 0;
            } catch (Refused r) {
                MessageBox.Show(r.Message, "AEGIS Node", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            } catch (Exception) {
                MessageBox.Show("AEGIS Node cannot run on this PC. Ask AEGIS for help.", "AEGIS Node", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }
        }
    }
}
