// The one window and the icon beside the clock (windows-node-v1 WN-ONE, WN-SHELL; windows-node-installer-v1 WN-VERSION, WN-ON, WN-REMOVE-ALL). It decides
// nothing about a job: it starts the host, shows what the host says, and stops it by closing its input.
using System;
using System.IO;
using System.Drawing;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

sealed class Desktop : Form {
    const int AttemptMinutes = 10;
    readonly LocalNode node;
    readonly Label heading = new Label(), state = new Label(), detail = new Label(), footer = new Label();
    readonly Button main = new Button(), remove = new Button();
    readonly NotifyIcon tray = new NotifyIcon();
    readonly ContextMenuStrip menu = new ContextMenuStrip();
    readonly ToolStripMenuItem openItem, stopItem, updateItem, exitItem;
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer {Interval = 750};
    readonly EventWaitHandle showWord = Held.Show();
    readonly Random chance = new Random();
    readonly bool beside;          // opened by Windows, or after a change with its window closed: only the icon
    string key, handle = "", timing = "", news = "";
    DateTime pairStarted = DateTime.UtcNow;
    // Not the time of day: the window itself may just have told the owner to set the clock.
    Stopwatch attemptTime, stopTime;
    Attempt attempt;
    RunState runState;
    RunProcess run, measure;
    int measureStep;
    bool startAfterMeasure;        // connected while the measuring still runs: the work begins when it ends
    string endedWith;              // a connection that brought nothing: what is said once everything of it is gone
    bool stopRequested, killIssued;
    bool resultSeen, timedOut, exiting;
    // The work ended by itself: when it begins again, and how often in a row that was so.
    TimeSpan? goOnAt; int endings; Stopwatch ran;
    // The new version, from the question to the change by Windows.
    readonly Stopwatch open = Stopwatch.StartNew();
    TimeSpan askAt; bool asking, autoUpdate = true; int laters;
    readonly Noes noes = new Noes();
    volatile bool letGo;           // Remove: what is being loaded is let go
    readonly ManualResetEvent loaded = new ManualResetEvent(true);
    string changing;               // Updating or Removing: Windows Installer has the word
    volatile bool leaving;
    UpdateAnswer ready;

    public Desktop(LocalNode n, bool besideTheClock) {
        node = n; beside = besideTheClock;
        Text = "AEGIS Node";
        // Laid out for 100 percent and enlarged once, here; the fonts are in points and grow by themselves. Windows Forms'
        // own scaling enlarged the sentence's box more than once at 150 percent, and the sentence ran out of the window.
        AutoScaleMode = AutoScaleMode.None;
        using (var g = CreateGraphics()) scale = g.DpiX / 96f;
        Font = new Font("Segoe UI", 10); BackColor = Color.White; ForeColor = Color.FromArgb(22, 40, 55);
        ClientSize = new Size(Px(560), Px(360)); FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false; StartPosition = FormStartPosition.CenterScreen;
        Add(heading, "AEGIS NODE", 28, 22, 500, 24);
        Add(state, "", 26, 54, 510, 86); state.Font = new Font("Segoe UI", 14, FontStyle.Bold);
        Add(detail, "", 29, 142, 505, 104);
        Add(main, "", 28, 260, 230, 42); main.Click += delegate { OnMain(); };
        Add(remove, "Remove", 278, 260, 140, 42); remove.Click += delegate { OnRemove(); };
        Add(footer, "", 29, 326, 500, 24);
        footer.ForeColor = Color.FromArgb(90, 105, 120);

        openItem = new ToolStripMenuItem("Open", null, delegate { ShowWindow(); });
        stopItem = new ToolStripMenuItem("Stop", null, delegate { OnStop(); });
        updateItem = new ToolStripMenuItem("New versions come by themselves", null, delegate { OnAutoUpdate(); }) {Checked = true};
        exitItem = new ToolStripMenuItem("Exit", null, delegate { ExitApp(); });
        menu.Items.Add(openItem); menu.Items.Add(stopItem); menu.Items.Add(updateItem); menu.Items.Add(exitItem);
        tray.Icon = SystemIcons.Application; tray.ContextMenuStrip = menu; tray.Visible = true;
        tray.DoubleClick += delegate { ShowWindow(); };

        askAt = AskTimes.First(chance.NextDouble());
        timer.Tick += delegate { Tick(); };
        key = InitialKey();
        timer.Start();
        var made = Handle; // so that lines from the host find the window before it is shown
        if (key == Shell.Connected) Begin();
        Apply();
    }
    // Once on, always on: what the person switched on goes on, after a restart and after a change of version.
    void Begin() {
        if (node.NewHere()) { news = string.Format(CultureInfo.InvariantCulture, Shell.Updated, ShellPins.Version); node.DropPackage(); Balloon(news); }
        Behind(delegate { bool on = node.AutoUpdate(); return delegate { autoUpdate = on; Apply(); }; });
        if (node.IsOn) DoStart();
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

    // What the app says when it is opened.
    string InitialKey() {
        if (!node.HostPresent) return Shell.HostMissing;
        if (!node.Installed) return Shell.NotInstalled;
        try { node.Verify(true); }
        catch (Exception) { return Shell.InstallationUnverified; }
        var map = node.ReadRecord();
        DateTime started;
        if (ShellRecord.TryTime(Field(map, ShellRecord.Started), out started)) pairStarted = started;
        if (!ShellRecord.IsConnected(map)) return Shell.SetupIncomplete;
        handle = Field(map, ShellRecord.Handle);
        long seconds;
        timing = long.TryParse(Field(map, ShellRecord.Duration), NumberStyles.None,
            CultureInfo.InvariantCulture, out seconds) ? "Connected in " + Timing.Elapsed(seconds) + ". " : "";
        return Shell.Connected;
    }

    ShellView Current() {
        if (changing != null) return Shell.Describe(changing, "");
        return runState != null ? Shell.DescribeRun(runState) : Shell.Describe(key, handle);
    }
    void Apply() {
        ShellView v = Current();
        state.Text = v.Sentence;
        string text = "";
        if (runState == null && v.Main == MainAction.Connect) text = Allowance.Words;
        else if (runState == null && key == Shell.WaitingBrowser && measureStep > 0) text = "Meanwhile AEGIS measures this PC, step " + measureStep.ToString(CultureInfo.InvariantCulture) + " of 5.";
        else if (goOnAt != null) text = Shell.TriesAgain;
        else if (changing == null && node.Installed && (runState != null || key == Shell.Connected)) text = timing + Allowance.Holds;
        if (key == Shell.Connected && LocalNode.StartSwitchedOff) text += "\n" + Shell.StartsNoMore;
        detail.Text = news.Length > 0 && v.Main != MainAction.Connect ? news + "\n" + text : text;
        // A main button that goes away must not hand the keyboard to Remove.
        bool offer = v.Main != MainAction.None && endedWith == null, had = main.Focused;
        if (had && !offer) ActiveControl = null;
        main.Visible = offer;
        if (offer && ActiveControl == null) ActiveControl = main;
        main.Text = v.Main == MainAction.Start ? "Start" : v.Main == MainAction.Stop ? "Stop" : "Connect this PC";
        remove.Visible = key != Shell.WaitingBrowser && key != Shell.Finishing && endedWith == null;
        remove.Enabled = remove.Visible && changing == null;
        stopItem.Enabled = v.Main == MainAction.Stop || goOnAt != null;
        updateItem.Visible = node.Installed && key == Shell.Connected; updateItem.Checked = autoUpdate;
        tray.Text = v.Tooltip;
        footer.Text = v.Code.Length > 0 ? "Code for AEGIS support: " + v.Code + "     " + ShellPins.Version : "Version " + ShellPins.Version;
    }

    void Warn(string text) {
        MessageBox.Show(this, text, "AEGIS Node", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
    void Balloon(string text) { try { tray.ShowBalloonTip(8000, "AEGIS Node", text, ToolTipIcon.Info); } catch (Exception) {} }

    // Something slow, behind the window: what it returns is done by the window itself.
    void Behind(Func<Action> work) {
        new Thread(delegate() {
            Action then;
            try { then = work(); } catch (Exception) { then = null; }
            if (then != null && !leaving) Later(then);
        }) {IsBackground = true, Name = "AEGIS Node work"}.Start();
    }
    void Later(Action what) { try { if (!IsDisposed) BeginInvoke(new MethodInvoker(delegate { try { what(); } catch (Refused r) { Warn(r.Message); } catch (IOException) {} })); } catch (Exception) {} }

    void OnMain() {
        MainAction action = Current().Main;
        news = "";
        if (action == MainAction.Connect) DoConnect();
        else if (action == MainAction.Start) DoStart();
        else if (action == MainAction.Stop) OnStop();
        Apply();
    }

    // ---- one button: the browser and the measuring

    void DoConnect() {
        if (attempt != null || measure != null || endedWith != null) return;
        DateTime now = DateTime.UtcNow;
        try { node.Prepare(now); }
        catch (Refused r) { Warn(r.Message); return; }
        // What it was stands small behind it: without the number nobody can help, and mostly the next press goes through.
        catch (Exception e) { Warn("AEGIS Node could not begin on this PC. Nothing was connected. Press Connect this PC once more. (" + (Marshal.GetHRForException(e) & 0xFFFF).ToString(CultureInfo.InvariantCulture) + ")"); return; }
        pairStarted = now; handle = ""; timing = ""; runState = null; measureStep = 0; startAfterMeasure = false;
        try {
            attemptTime = Stopwatch.StartNew(); resultSeen = false; timedOut = false;
            attempt = node.StartConnect(Allowance.CpuUs, Allowance.MaxLeases, OnHostLine, OnHostEnded);
            key = Shell.WaitingBrowser;
        } catch (Refused) { key = Shell.InstallationUnverified; endedWith = Shell.NotConnected; ClearAttempt(); return; }
        catch (Exception) { endedWith = Shell.NotConnected; ClearAttempt(); return; }
        // Without it the host measures later, before the first job.
        try { StartMeasure(); } catch (Exception) { measure = null; }
    }
    void StartMeasure() {
        RunProcess mine = null;
        mine = node.StartMeasure(delegate(string line) { Later(delegate { if (measure == mine) MeasureLine(line); }); },
            delegate(int code) { Later(delegate { if (measure == mine) MeasureEnded(); }); });
        measure = mine;
    }
    void MeasureLine(string line) {
        RunLine l = RunParser.Parse(line);
        if (l == null || l.State != "measuring") return;
        measureStep = l.Measure;
        if (runState != null) runState.Apply(line);
        Apply();
    }
    // Whatever it brought: the host reads the record itself, and measures again when there is none.
    void MeasureEnded() {
        if (measure != null) measure.Dispose();
        measure = null; measureStep = 0;
        if (endedWith != null) { ClearAttempt(); return; }
        if (startAfterMeasure) { startAfterMeasure = false; runState = null; DoStart(); }
        Apply();
    }

    // Host output arrives on a background thread; the window changes on its own thread.
    void OnHostLine(string line) { Later(delegate { HandleLine(line); }); }
    void OnHostEnded(int code) { Later(delegate { HostEnded(); }); }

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
        else key = timedOut ? Shell.Timeout : r.Code;
        if (key == Shell.Connected) Connected();
        Apply();
    }

    // The public identifiers and times only; no credential is read or stored.
    string SaveConnection(ResultLine r) {
        DateTime now = DateTime.UtcNow;
        long seconds = Timing.Seconds(pairStarted, now);
        try {
            node.SaveConnected(new Dictionary<string, string> {
                {ShellRecord.Connected, ShellRecord.Time(now)}, {ShellRecord.Duration, seconds.ToString(CultureInfo.InvariantCulture)},
                {ShellRecord.Owner, r.Owner}, {ShellRecord.Agent, r.Agent}, {ShellRecord.Handle, r.Handle}});
            timing = "Connected in " + Timing.Elapsed(seconds) + ". ";
            return Shell.Connected;
        } catch (Exception) { return Shell.SaveFailed; }
    }
    // The press was the agreement: the work begins as soon as this PC is measured.
    void Connected() {
        if (exiting) { if (measure != null) measure.Stop(); leaving = true; Application.Exit(); return; }
        ShowWindow();
        if (measure == null) { DoStart(); return; }
        node.Note(ShellRecord.Working, "yes");
        startAfterMeasure = true;
        runState = new RunState();
        runState.Apply("STATE measuring " + Math.Max(1, measureStep).ToString(CultureInfo.InvariantCulture));
    }

    void HostEnded() {
        attempt = null;
        if (!resultSeen) key = Shell.HostCrashed;
        if (key != Shell.Connected && !node.KnownToHub) {
            // Nothing was exchanged: the measuring ends too, and then nothing of the attempt stays here.
            endedWith = key;
            if (measure == null) ClearAttempt(); else measure.Stop();
        } else if (key != Shell.Connected && measure != null) measure.Stop();
        Apply();
    }
    void ClearAttempt() {
        string said = endedWith; endedWith = null;
        try { node.Remove(false); key = Shell.Describe(said, "").Main == MainAction.Connect ? said : Shell.NotConnected; }
        catch (Exception) { key = Shell.SetupIncomplete; }
        Apply();
        if (exiting) Application.Exit();
    }

    // ---- work

    void DoStart() {
        if (run != null || changing != null) return;
        goOnAt = null;
        if (!node.HostPresent) { runState = null; key = Shell.HostMissing; return; }
        key = Shell.Connected;
        try {
            stopRequested = false; killIssued = false;
            var started = new RunState();
            RunProcess process = node.StartRun(Allowance.CpuUs, Allowance.MemoryBytes,
                delegate(string line) { Later(delegate { HandleRunLine(started, line); }); },
                delegate(int code) { Later(delegate { HandleRunEnded(started); }); });
            runState = started;
            run = process; ran = Stopwatch.StartNew();
            node.Note(ShellRecord.Working, "yes");
        } catch (Refused) { Failed(Shell.InstallationUnverified); }
        catch (Exception) { Failed(Shell.Uncertain); }
    }
    void Failed(string code) { runState = new RunState(); runState.SetResult(code); }

    void HandleRunLine(RunState runView, string line) {
        if (!object.ReferenceEquals(runState, runView)) return;
        if (!runView.Apply(line)) return;
        Apply();
    }

    // Stop closes stdin. When the process ends, Paused is shown; a loss without Stop is uncertain. Residue from an older process
    // changes nothing.
    void HandleRunEnded(RunState runView) {
        if (!object.ReferenceEquals(runState, runView)) return;
        RunProcess ended = run;
        run = null;
        if (ended != null) ended.Dispose();
        if (changing == Shell.Updating) { Give(); return; }
        if (stopRequested) runView.SetResult(Shell.Stopped);
        else {
            if (!runView.Result) runView.SetResult(Shell.Uncertain);
            // Nobody stopped it: the yes still holds.
            if (ran.Elapsed > TimeSpan.FromMinutes(30)) endings = 0;
            if (!GoOn.Never(runView.Code)) goOnAt = open.Elapsed + GoOn.After(endings++);
        }
        Apply();
    }

    void Tick() {
        if (showWord.WaitOne(0)) ShowWindow();
        if (attempt != null && !resultSeen && !timedOut && attemptTime.Elapsed > TimeSpan.FromMinutes(AttemptMinutes)) {
            timedOut = true;
            attempt.Cancel();
        }
        if (run != null && stopRequested && !killIssued && stopTime.Elapsed >= TimeSpan.FromSeconds(5)) {
            killIssued = true;
            run.Kill();
        }
        if (key != Shell.Connected || asked || changing != null || exiting || attempt != null) return;
        if (goOnAt != null && open.Elapsed >= goOnAt.Value) { runState = null; DoStart(); Apply(); }
        if (ready != null) { if (Quiet()) Change(); }
        else if (!asking && autoUpdate && open.Elapsed >= askAt) AskForNew();
    }

    // Stop while waiting closes the host input (cancel before the exchange). Once the exchange has begun the host reports its real
    // result instead. For a run host, closing stdin asks it to stop; after 5 s it is killed.
    void OnStop() {
        if (attempt != null) attempt.Cancel();
        else if (goOnAt != null) { goOnAt = null; node.Note(ShellRecord.Working, null); Failed(Shell.Stopped); }
        else if (startAfterMeasure) {
            startAfterMeasure = false; node.Note(ShellRecord.Working, null);
            if (measure != null) measure.Stop();
            Failed(Shell.Stopped);
        } else if (run != null) {
            node.Note(ShellRecord.Working, null);
            if (!stopRequested) { stopRequested = true; stopTime = Stopwatch.StartNew(); killIssued = false; }
            run.Stop();
        }
        Apply();
    }

    // ---- a new version

    void OnAutoUpdate() {
        bool on = !autoUpdate;
        Behind(delegate { bool done = node.SetAutoUpdate(on); return delegate { if (done) { autoUpdate = on; if (on) askAt = open.Elapsed; } Apply(); }; });
    }
    void AskForNew() {
        asking = true; loaded.Reset();
        Behind(delegate {
            bool stopped = false, room = true; UpdateAnswer a = null;
            try { room = node.Room; if (room) a = node.AskUpdate(false, delegate { return !leaving && !letGo; }, delegate { stopped = true; }); }
            catch (Exception) {} // whatever it was: it is asked again at the usual time
            finally { loaded.Set(); }
            return delegate {
                asking = false; ready = key == Shell.Connected && a != null && a.Word == "update" ? a : null;
                askAt = open.Elapsed + (room ? AskTimes.Later(chance.NextDouble()) : AskTimes.Again(chance.NextDouble(), 0));
                if (!room || news == Shell.NoRoom) { news = room ? "" : Shell.NoRoom; Apply(); }
                if (stopped && ready == null) { news = Shell.InUseStopped; Apply(); }
            };
        });
    }
    // Between two jobs, and never into a measuring.
    bool Quiet() {
        if (measure != null || startAfterMeasure || attempt != null || stopRequested && run != null) return false;
        return run == null || runState.State == "ready" || runState.State == "gave_way" || runState.State == "not_accepting" && runState.Code != "computer_too_busy_to_measure";
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern int RegisterApplicationRestart(string args, int flags);
    [DllImport("kernel32.dll")] static extern int UnregisterApplicationRestart();
    void Change() {
        changing = Shell.Updating;
        Apply();
        if (run != null) { stopRequested = true; stopTime = Stopwatch.StartNew(); killIssued = false; run.Stop(); }
        else Give();
    }
    // The host has ended. Windows closes this app, changes the files and opens it again, all three or none. This app comes back to
    // the next line only when Windows did not close it.
    void Give() {
        string how = Visible ? "--after-change seen" : "--after-change beside";
        RegisterApplicationRestart(how, 1 | 2 | 8); // not after a crash, a hang or a restart of the PC: the sign-in opens it then
        Behind(delegate {
            int code;
            try { code = node.GivePackage(); } catch (Exception) { code = 1602; } // it could not be given: that says nothing about the version
            return delegate { Given(code, how); };
        });
    }
    void Given(int code, string how) {
        UnregisterApplicationRestart();
        if (Installer.Done(code)) {
            leaving = true; exiting = true;
            using (Process.Start(new ProcessStartInfo(App.Me, how) {UseShellExecute = false})) {}
            Application.Exit();
            return;
        }
        if (Installer.Passes(code)) askAt = open.Elapsed + AskTimes.Again(chance.NextDouble(), laters++);
        else {
            string build = ready.Build; laters = 0;
            if (noes.Third(build)) Behind(delegate { node.SetFailed(build); return null; });
            else askAt = open.Elapsed + AskTimes.Again(chance.NextDouble(), 0);
        }
        node.EndSecondWay(); node.DropPackage();
        ready = null; changing = null; stopRequested = false; runState = null;
        if (node.IsOn) DoStart();
        Apply();
    }

    // ---- remove, exit, window

    bool asked;
    // The host ends: it is asked to, and after 5 s it is killed. False: it did not end even then.
    bool EndWork() {
        startAfterMeasure = false;
        if (measure != null) { measure.Stop(); if (!measure.WaitExit(5000)) { measure.Kill(); if (!measure.WaitExit(3000)) return Told(); } }
        if (run != null) {
            stopRequested = true; stopTime = Stopwatch.StartNew();
            run.Stop();
            if (!run.WaitExit(5000)) { killIssued = true; run.Kill(); if (!run.WaitExit(3000)) return Told(); }
        }
        return true;
    }
    bool Told() { Warn(Shell.Describe(Shell.ExitWait, "").Sentence); return false; }

    void OnRemove() {
        if (attempt != null || endedWith != null || changing != null || asked) return;
        try {
            bool known = node.Installed && node.KnownToHub, sure;
            asked = true;
            try { sure = MessageBox.Show(this, known ? Shell.RemoveConnected : Shell.RemoveFresh, "Remove AEGIS Node", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes; }
            finally { asked = false; }
            // While the question stood there the work went on, and a version may have begun to change.
            if (!sure || changing != null) return;
            letGo = true; loaded.WaitOne(8000);
            if (!EndWork()) return;
            // The key and the records first, by the app that knows them; then Windows takes away what it laid, this app too.
            node.Remove(true);
            ready = null; goOnAt = null; news = ""; run = measure = null; runState = null; handle = ""; timing = "";
            key = Shell.NotInstalled; changing = Shell.Removing;
            UnregisterApplicationRestart();
            Behind(delegate {
                int code; try { code = node.RemovePackage(); } catch (Exception) { code = -1; }
                return delegate {
                    if (Installer.Done(code)) { leaving = true; exiting = true; Application.Exit(); return; }
                    changing = null; Apply(); Warn(Shell.ProgramsStay);
                };
            });
        } catch (Refused r) { Warn(r.Message); }
        catch (Exception) { Warn(Shell.RemoveLater); }
        finally { letGo = false; }
        Apply();
    }

    // Exit ends the app until the next sign-in or until a person opens it; it is not Off. It stops the Node first. A run host gets Stop (stdin closed); after 5 s without an end it is killed. A connect exchange is
    // never killed: the window waits for its real result instead.
    void ExitApp() {
        if (changing != null) return;
        if (attempt != null) {
            attempt.Cancel();
            if (!attempt.Exited() && !WaitExit(attempt, 3000)) { Warn(Shell.Describe(Shell.ExitWait, "").Sentence); return; }
            exiting = true; Hide();
            if (attempt != null || endedWith != null) return; // what it left behind goes first; ClearAttempt ends the app
        }
        if (!EndWork()) return;
        leaving = true; exiting = true;
        Application.Exit();
    }

    static bool WaitExit(Attempt a, int ms) {
        try { return a.Process.WaitForExit(ms); } catch (Exception) { return true; }
    }

    void ShowWindow() {
        Show(); WindowState = FormWindowState.Normal; Activate();
    }
    // Opened beside the clock: the window comes when a person asks for it.
    protected override void SetVisibleCore(bool value) {
        if (beside && !shownOnce && value) { shownOnce = true; if (!IsHandleCreated) CreateHandle(); value = false; }
        base.SetVisibleCore(value);
    }
    bool shownOnce;

    protected override void OnFormClosing(FormClosingEventArgs e) {
        if (e.CloseReason == CloseReason.UserClosing && !exiting) {
            // Nothing runs and nothing is on this PC: closing is leaving.
            if (attempt == null && measure == null && endedWith == null && !node.Installed && changing == null) { exiting = true; base.OnFormClosing(e); return; }
            e.Cancel = true;
            Hide();
            if (key == Shell.Connected && Field(node.ReadRecord(), ShellRecord.Told) != "yes") { Balloon(Shell.GoesOnBeside); node.Note(ShellRecord.Told, "yes"); }
            return;
        }
        base.OnFormClosing(e);
    }

    // Windows closes the app: at the sign-out, or because it changes or removes the package. The work ends, the yes stays.
    protected override void WndProc(ref Message m) {
        base.WndProc(ref m);
        if (m.Msg != 0x16 || m.WParam == IntPtr.Zero || leaving) return;
        leaving = true; exiting = true;
        if (attempt != null) attempt.Cancel();
        if (measure != null) measure.Stop();
        if (run != null) { run.Stop(); if (!run.WaitExit(3000)) run.Kill(); }
        Application.Exit();
    }

    protected override void Dispose(bool disposing) {
        if (disposing) { leaving = true; timer.Dispose(); tray.Visible = false; tray.Dispose(); menu.Dispose(); showWord.Dispose(); }
        base.Dispose(disposing);
    }
}
