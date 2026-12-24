// Windows shell contract: one plain sentence per state and code, the connect
// and run host line parsers, the stored pairing record, timing and consent
// text. Pure code: no window, process, file or credential is touched here.
using System;
using System.Collections.Generic;
using System.Globalization;

sealed class ResultLine {
    public string Code, Owner, Agent, Handle;
}

enum MainAction { None, Connect, Start, Stop }

sealed class ShellView {
    // Code: for AEGIS support only, shown small and only when something needs help; never part of the sentence.
    public string Sentence, Tooltip, Code = "";
    public MainAction Main;
}

// One parsed line of the frozen run contract (WINDOWS_RUN_CONTRACT_V1).
sealed class RunLine {
    public string Raw, State, Code;
    public bool IsResult;
    public int Measure;
}

static class RunParser {
    public const int MaxCode = 64;

    static string Clean(string line) { return line == null ? "" : line.TrimEnd('\r'); }

    static bool ValidCode(string s) {
        if (s == null || s.Length == 0 || s.Length > MaxCode) return false;
        foreach (char c in s)
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return false;
        return true;
    }

    // Every contract line parses; a broken or foreign line returns null.
    public static RunLine Parse(string line) {
        line = Clean(line);
        if (line.StartsWith("STATE ", StringComparison.Ordinal)) return ParseState(line);
        if (line.StartsWith("RESULT ", StringComparison.Ordinal)) return ParseResult(line);
        return null;
    }

    static RunLine ParseState(string line) {
        if (line == "STATE ready") return new RunLine { Raw = line, State = "ready" };
        if (line == "STATE working") return new RunLine { Raw = line, State = "working" };
        if (line == "STATE gave_way") return new RunLine { Raw = line, State = "gave_way" };
        if (line.StartsWith("STATE measuring ", StringComparison.Ordinal) && line.Length == 17) {
            char n = line[16];
            if (n >= '1' && n <= '5')
                return new RunLine { Raw = line, State = "measuring", Measure = n - '0' };
            return null;
        }
        string[] parts = line.Split(' ');
        if (parts.Length == 3 && parts[0] == "STATE" && parts[1] == "not_accepting" && ValidCode(parts[2]))
            return new RunLine { Raw = line, State = "not_accepting", Code = parts[2] };
        return null;
    }

    static RunLine ParseResult(string line) {
        string[] parts = line.Split(' ');
        if (parts.Length != 2 || parts[0] != "RESULT" || !ValidCode(parts[1])) return null;
        return new RunLine { Raw = line, IsResult = true, State = "result", Code = parts[1] };
    }
}

// The shell's view of one run process: ignores repeated, broken and foreign
// lines, and ignores anything after the final RESULT line.
sealed class RunState {
    public string State = "starting", Code = "", LastRaw = "";
    public int Measure;
    public bool Result;

    public bool Apply(string line) {
        if (Result) return false;
        RunLine p = RunParser.Parse(line);
        if (p == null) return false;
        if (p.Raw == LastRaw) return false;
        LastRaw = p.Raw;
        Measure = 0;
        Code = "";
        if (p.IsResult) { Result = true; State = "result"; Code = p.Code; }
        else { State = p.State; Code = p.Code ?? ""; Measure = p.Measure; }
        return true;
    }

    // A result decided by the shell (Stop, consent refused, lost host).
    public void SetResult(string code) {
        Result = true; State = "result"; Code = code; Measure = 0; LastRaw = "RESULT " + code;
    }
}

static class HostOutput {
    public const string WaitingBrowser = "waiting_browser", Finishing = "finishing";
    static readonly HashSet<string> resultCodes = new HashSet<string> {
        "cancelled", "not_connected", "setup_incomplete", "already_connected", "uncertain", "installation_unverified", "clock_wrong"
    };

    static string Clean(string line) { return line == null ? "" : line.TrimEnd('\r'); }

    // The connect STATE code, or null for any other line.
    public static string State(string line) {
        line = Clean(line);
        if (line == "STATE " + WaitingBrowser) return WaitingBrowser;
        if (line == "STATE " + Finishing) return Finishing;
        return null;
    }

    // Exactly one connect RESULT line: `RESULT connected owner= agent= handle=<rest>`
    // or `RESULT <code>` for the known non-connected codes. Anything else is null.
    public static ResultLine Result(string line) {
        line = Clean(line);
        if (!line.StartsWith("RESULT ", StringComparison.Ordinal)) return null;
        string[] parts = line.Split(new[] { ' ' }, 5);
        if (parts.Length < 2) return null;
        if (parts[1] == "connected") {
            if (parts.Length != 5) return null;
            string owner = Value(parts[2], "owner="), agent = Value(parts[3], "agent=");
            if (owner == null || agent == null || !parts[4].StartsWith("handle=", StringComparison.Ordinal)) return null;
            return new ResultLine { Code = "connected", Owner = owner, Agent = agent, Handle = parts[4].Substring(7) };
        }
        if (parts.Length != 2 || !resultCodes.Contains(parts[1])) return null;
        return new ResultLine { Code = parts[1] };
    }

    static string Value(string field, string key) {
        if (!field.StartsWith(key, StringComparison.Ordinal)) return null;
        string v = field.Substring(key.Length);
        return v.Length == 0 ? null : v;
    }
}

static class Shell {
    public const string NotInstalled = "not_installed", Updating = "updating", Removing = "removing", CannotStart = "cannot_start", WaitingBrowser = "waiting_browser",
        Finishing = "finishing", Connected = "connected", Stopped = "stopped", Cancelled = "cancelled",
        NotConnected = "not_connected", SetupIncomplete = "setup_incomplete", AlreadyConnected = "already_connected",
        ClockWrong = "clock_wrong", Uncertain = "uncertain", InstallationUnverified = "installation_unverified", HostMissing = "host_missing",
        HostCrashed = "host_crashed", Timeout = "timeout", AlreadyOpen = "already_open", SaveFailed = "save_failed",
        CleanupPending = "cleanup_pending", ExitWait = "exit_wait", ConsentRefused = "consent_refused";

    public const string
        RemoveFresh = "Remove AEGIS Node from this PC?",
        GoesOnBeside = "AEGIS goes on beside the clock, and again after every restart of this PC. Stop ends it.",
        Updated = "AEGIS Node was updated to {0}.",
        TriesAgain = "AEGIS tries again by itself. Stop ends that.",
        StartsNoMore = "You switched AEGIS Node off in the startup apps of Windows, so after a restart it begins only when you open it.",
        NoRoom = "This PC has less than 100 MB of free disk space, so no new version can come. It comes by itself when there is room.",
        InUseStopped = "AEGIS stopped this version. A repaired one comes by itself.",
        RemoveConnected = "Remove AEGIS Node from this PC, with its key and its records? This PC is then no longer connected, and a job whose result was not sent yet is lost. This cannot be undone.\n\n" +
            "One step stays that only you can do: remove this PC on AEGIS Hub too (Command Center, Overview, Node resource capacity).",
        RemoveLater = "AEGIS Node could not be removed yet: a part of it still runs or is held by another program. Nothing was changed. Wait a minute, then press Remove again.",
        ProgramsStay = "The connection of this PC is gone. Its programs could not be removed: do that in Windows, Settings, Apps, AEGIS Node.";

    // Every connect/local shell code.
    public static readonly string[] Codes = {
        WaitingBrowser, Finishing, Connected, Cancelled, NotConnected, SetupIncomplete, AlreadyConnected,
        Uncertain, InstallationUnverified, HostMissing, HostCrashed, Timeout, AlreadyOpen, SaveFailed, ClockWrong
    };

    // Every STATE and every CODE of the frozen run contract.
    public static readonly string[] RunStates = { "measuring", "ready", "working", "gave_way", "not_accepting" };
    public static readonly string[] RunCodes = {
        "stopped",
        "not_measured", "qualification_expired", "qualification_failed",
        "qualification_failed_stop_too_slow", "qualification_failed_limit_not_enforced",
        "qualification_failed_foreground_impact", "qualification_failed_yield_too_slow",
        "qualification_measurement_failed", "no_permission", "hub_refused", "hub_build_unknown",
        "hub_build_stopped", "hub_platform_mismatch", "hub_qualification_missing",
        "hub_qualification_failed", "hub_qualification_expired", "hub_owner_stop", "hub_owner_paused", "hub_device_removed",
        "unit_below_measured_minimum",
        "computer_too_busy_to_measure", "package_not_its_manifest", "qualification_dir_unverified",
        "measurement_failed", "measurement_not_accepted", "measure_inside_job_refused",
        "measured_pass", "hub_unreachable", "hub_report_refused", "on_battery",
        "allowance_used", "recovery_required", "clock_wrong",
        "not_connected", "consent_refused", "installation_unverified", "uncertain"
    };

    sealed class Entry {
        public readonly string Sentence, Label;
        public readonly MainAction Main;
        public readonly bool Coded;
        public Entry(string sentence, string label, MainAction main, bool coded) {
            Sentence = sentence; Label = label; Main = main; Coded = coded;
        }
    }

    static readonly Dictionary<string, Entry> table = new Dictionary<string, Entry> {
        {NotInstalled, new Entry("Let this PC do small jobs for AEGIS while you do not need it.", "Not connected", MainAction.Connect, false)},
        {Updating, new Entry("A new version is put in place. This takes some seconds; nothing is needed from you.", "Updating", MainAction.None, false)},
        {Removing, new Entry("Windows takes AEGIS Node away now. This window closes by itself.", "Removing", MainAction.None, false)},
        {CannotStart, new Entry("AEGIS Node cannot start on this PC. Remove it in Windows, Settings, Apps, and get a new one from AEGIS Hub.", "Cannot start", MainAction.None, true)},
        {WaitingBrowser, new Entry("Waiting for your browser. Choose your agent on AEGIS Hub and press Allow there.", "Waiting for browser", MainAction.Stop, false)},
        {Finishing, new Entry("Finishing the connection. Keep this PC on; this takes a moment.", "Finishing", MainAction.None, false)},
        {Connected, new Entry("Connected to AEGIS Hub. Press Start to let AEGIS run small jobs on this PC.", "Connected", MainAction.Start, false)},
        {Stopped, new Entry("Paused. AEGIS is not using this PC now. Press Start to let it work again.", "Paused", MainAction.Start, false)},
        {Cancelled, new Entry("Cancelled. Nothing was connected, and nothing stays on this PC.", "Cancelled", MainAction.Connect, false)},
        {NotConnected, new Entry("Could not connect to AEGIS Hub, and nothing stays on this PC. Check the internet connection, then try again.", "Not connected", MainAction.Connect, true)},
        {ClockWrong, new Entry("This PC's clock is more than two minutes wrong. Turn on Set time automatically in Windows, then AEGIS can go on.", "Clock is wrong", MainAction.Connect, true)},
        {SetupIncomplete, new Entry("Setup did not finish, so nothing is connected. Ask AEGIS for help; your data was kept.", "Setup incomplete", MainAction.None, true)},
        {AlreadyConnected, new Entry("This PC is already connected to AEGIS Hub. Nothing was changed.", "Already connected", MainAction.None, true)},
        {Uncertain, new Entry("The result is not certain. Nothing new was started. Ask AEGIS for help before you try again.", "Result not certain", MainAction.None, true)},
        {InstallationUnverified, new Entry("The installed files could not be checked, so nothing was started. Install AEGIS Node again over this one; your connection stays.", "Needs reinstall", MainAction.None, true)},
        {HostMissing, new Entry("A required part of AEGIS Node is missing. Install AEGIS Node again over this one; your connection stays.", "Needs reinstall", MainAction.None, true)},
        {HostCrashed, new Entry("The process stopped without an answer. Nothing new was confirmed. Ask AEGIS for help before you try again.", "Connection stopped", MainAction.None, true)},
        {Timeout, new Entry("Nobody answered in the browser, so it was stopped. Nothing was connected, and nothing stays on this PC.", "Timed out", MainAction.Connect, true)},
        {AlreadyOpen, new Entry("AEGIS Node is busy with a start or a removal. Open it again in a moment.", "Already open", MainAction.None, true)},
        {SaveFailed, new Entry("Connected, but this window could not save the connection details. Ask AEGIS for help.", "Save failed", MainAction.None, true)},
        {CleanupPending, new Entry("An earlier removal could not be finished. Restart this PC, then open AEGIS Node again.", "Cleanup pending", MainAction.None, true)},
        {ExitWait, new Entry("Something is still finishing. Try again in a moment.", "Finishing", MainAction.None, false)},

        // Run states (WINDOWS_RUN_CONTRACT_V1).
        {"measuring", new Entry("Measuring this PC so AEGIS knows what is safe for it (step {0} of 5).", "Measuring", MainAction.Stop, false)},
        {"ready", new Entry("Connected and ready. AEGIS will take a small job when this PC is free.", "Ready", MainAction.Stop, false)},
        {"working", new Entry("AEGIS is running a small job on this PC. Stop always works.", "Working", MainAction.Stop, false)},
        {"gave_way", new Entry("You are using this PC, so AEGIS waits. It goes on by itself.", "Waiting for you", MainAction.Stop, false)},
        {"not_accepting", new Entry("Connected, but AEGIS cannot take a job right now.", "Not accepting", MainAction.Stop, true)},

        // Run codes: Blocked::code, measure codes, retry codes and RESULT codes.
        {"not_measured", new Entry("This PC has not been checked yet. Press Stop, then Start, and AEGIS checks it again.", "Not checked", MainAction.Start, true)},
        {"qualification_expired", new Entry("The check of this PC is too old. Press Stop, then Start, and AEGIS checks it again.", "Check expired", MainAction.Start, true)},
        {"qualification_failed", new Entry("This PC did not pass its check. AEGIS cannot run jobs on it now.", "Check failed", MainAction.Start, true)},
        {"qualification_failed_stop_too_slow", new Entry("This PC could not stop a test job fast enough, so AEGIS cannot run jobs here.", "Stop too slow", MainAction.Start, true)},
        {"qualification_failed_limit_not_enforced", new Entry("A test job used more than its limit, so AEGIS cannot run jobs on this PC.", "Limit not held", MainAction.Start, true)},
        {"qualification_failed_foreground_impact", new Entry("A test job slowed this PC too much, so AEGIS cannot run jobs here.", "Slows this PC", MainAction.Start, true)},
        {"qualification_failed_yield_too_slow", new Entry("A test job did not give way fast enough, so AEGIS cannot run jobs here.", "Gives way slowly", MainAction.Start, true)},
        {"qualification_measurement_failed", new Entry("The check of this PC could not finish. Press Stop, then Start, and AEGIS checks it again.", "Check unfinished", MainAction.Start, true)},
        {"no_permission", new Entry("AEGIS Hub has not allowed this build to run jobs yet. Ask AEGIS for help.", "No permission", MainAction.Start, true)},
        {"hub_refused", new Entry("AEGIS Hub refused this PC for jobs. Ask AEGIS for help.", "Hub refused", MainAction.Start, true)},
        {"hub_build_unknown", new Entry("AEGIS Hub does not know this build yet. Ask AEGIS for help.", "Build unknown", MainAction.Start, true)},
        {"hub_build_stopped", new Entry("AEGIS Hub has stopped jobs for this build. Ask AEGIS for help.", "Build stopped", MainAction.Start, true)},
        {"hub_platform_mismatch", new Entry("AEGIS Hub does not allow this build for Windows. Ask AEGIS for help.", "Wrong platform", MainAction.Start, true)},
        {"hub_qualification_missing", new Entry("AEGIS Hub has no check of this PC yet. Press Stop, then Start, to send it.", "Check missing", MainAction.Start, true)},
        {"hub_qualification_failed", new Entry("AEGIS Hub says this PC did not pass its check. Ask AEGIS for help.", "Hub: check failed", MainAction.Start, true)},
        {"hub_qualification_expired", new Entry("AEGIS Hub says this PC's check is too old. Press Stop, then Start, and AEGIS checks it again.", "Hub: check old", MainAction.Start, true)},
        {"hub_device_removed", new Entry("AEGIS Hub does not know this PC any more: it was removed or replaced there. Press Remove, then connect this PC again.", "Removed on the Hub", MainAction.Start, true)},
        {"hub_owner_stop", new Entry("Your agent is stopped on AEGIS Hub. Let it work again there, and AEGIS goes on here by itself.", "Stopped by you", MainAction.Start, true)},
        {"hub_owner_paused", new Entry("Your agent is paused on AEGIS Hub. End the pause there, and AEGIS goes on here by itself.", "Paused", MainAction.Start, true)},
        {"unit_below_measured_minimum", new Entry("The job is too small for this PC's safe limit. AEGIS waits for a larger job.", "Job too small", MainAction.Start, true)},
        {"computer_too_busy_to_measure", new Entry("This PC is busy right now. AEGIS measures it later by itself.", "PC busy", MainAction.Start, true)},
        {"package_not_its_manifest", new Entry("The program files do not match this build. Ask AEGIS for help.", "Files changed", MainAction.Start, true)},
        {"qualification_dir_unverified", new Entry("The private check folder cannot be used. Ask AEGIS for help.", "Check folder", MainAction.Start, true)},
        {"measurement_failed", new Entry("Checking this PC did not work. Press Stop, then Start, and AEGIS checks it again.", "Check failed", MainAction.Start, true)},
        {"measurement_not_accepted", new Entry("The check of this PC could not be used. Press Stop, then Start, and AEGIS checks it again.", "Check unreadable", MainAction.Start, true)},
        {"measure_inside_job_refused", new Entry("The check cannot run inside another job. Ask AEGIS for help.", "Check blocked", MainAction.Start, true)},
        {"measured_pass", new Entry("This PC passed its check and can take small jobs safely.", "Check passed", MainAction.Start, true)},
        {"hub_report_refused", new Entry("AEGIS Hub did not take this computer's report. AEGIS asks again by itself.", "Report not taken", MainAction.Start, true)},
        {"hub_unreachable", new Entry("Cannot reach AEGIS Hub right now. AEGIS asks again by itself.", "Hub unreachable", MainAction.Start, true)},
        {"allowance_used", new Entry("AEGIS has used its share of this PC for today. It goes on by itself at {0}.", "Used for today", MainAction.Start, true)},
        {"recovery_required", new Entry("AEGIS has to finish its last job before it takes another. Ask AEGIS for help if this stays.", "Last job unfinished", MainAction.Start, true)},
        {"on_battery", new Entry("This PC is on battery. AEGIS waits until it is plugged in.", "On battery", MainAction.Start, true)},
        {"consent_refused", new Entry("You did not agree, so AEGIS did not start. Press Start if you agree.", "Not agreed", MainAction.Start, true)},
    };

    // A key that is not in the table is shown as an uncertain result.
    public static ShellView Describe(string key, string handle) {
        if (!table.ContainsKey(key)) key = Uncertain;
        Entry e = table[key];
        string sentence = e.Sentence, label = e.Label;
        if (key == "measuring") sentence = string.Format(CultureInfo.InvariantCulture, e.Sentence, 1);
        if (key == "allowance_used") sentence = string.Format(CultureInfo.InvariantCulture, e.Sentence, Allowance.NextDay(DateTime.UtcNow));
        if (key == Connected) {
            string name = HandleName(handle);
            if (name != null) {
                sentence = "Connected as @" + name + ". Press Start to let AEGIS run small jobs on this PC.";
                label = "Connected as @" + name;
            }
        }
        return new ShellView {
            Sentence = sentence,
            Code = e.Coded ? key : "",
            Tooltip = Clip("AEGIS Node: " + label),
            Main = e.Main,
        };
    }

    const string Unknown = "The result is not certain. Ask AEGIS for help before you try again.";

    // The sentence for one run process line. An unknown code is shown as "not certain"; the code itself is kept for support.
    public static ShellView DescribeRun(RunState run) { return DescribeRun(run, DateTime.UtcNow); }
    public static ShellView DescribeRun(RunState run, DateTime nowUtc) {
        if (run == null) return Describe(Uncertain, "");
        MainAction main = run.Result ? MainAction.Start : MainAction.Stop;
        if (!run.Result && run.State == "starting")
            return new ShellView { Sentence = "Starting AEGIS on this PC. Keep this PC on for a moment.", Tooltip = Clip("AEGIS Node: Starting"), Main = main };
        string code = run.Result || run.State == "not_accepting" ? run.Code ?? "" : run.State;
        Entry e;
        if (!table.TryGetValue(code, out e))
            return new ShellView { Sentence = Unknown, Tooltip = Clip("AEGIS Node: Not certain"), Main = main, Code = code };
        return new ShellView {
            Sentence = code == "measuring" ? string.Format(CultureInfo.InvariantCulture, e.Sentence, run.Measure)
                : code == "allowance_used" ? string.Format(CultureInfo.InvariantCulture, e.Sentence, Allowance.NextDay(nowUtc)) : e.Sentence,
            Tooltip = Clip("AEGIS Node: " + e.Label), Main = main, Code = e.Coded ? code : "",
        };
    }

    public static string HandleName(string handle) {
        if (handle == null) return null;
        string t = handle.Trim();
        if (t.StartsWith("@", StringComparison.Ordinal)) t = t.Substring(1).Trim();
        return t.Length == 0 ? null : t;
    }

    // NotifyIcon.Text is limited to 63 characters.
    static string Clip(string text) { return text.Length <= 63 ? text : text.Substring(0, 63); }
}

static class Allowance {
    public const long CpuUs = 3600000000L;
    // 64 MiB, the fixed worker's existing memory pin.
    public const long MemoryBytes = 67108864L;
    public const int MaxLeases = 1;
    // The person's yes has no end by a date: it holds until Stop or Remove (Founder 3544). The host's words want a number: the last one they know.
    public const long NoEndMs = 9007199254740991L;

    static string Share { get { return string.Format(CultureInfo.InvariantCulture, "up to {0} minutes of processor time a day", CpuUs / 60000000L); } }
    // The whole agreement, read above the one button before it is pressed.
    public static string Words { get {
        return "You agree to: " + Share + ", until you press Stop or Remove. AEGIS gives way as soon as you use this PC, begins again after a restart, and gets new versions by itself.\n" +
            "The press opens your browser, where you choose your agent. At the same moment AEGIS begins to measure this PC; for about three minutes that uses the processor.";
    } }
    public static string Holds { get { return "Your agreement: " + Share + ", until you press Stop or Remove."; } }
    // The day of the agreement is the UTC day; a person reads when it begins by the clock on this PC.
    public static string NextDay(DateTime nowUtc) {
        return nowUtc.Date.AddDays(1).ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture);
    }
}

static class Timing {
    public static long Seconds(DateTime start, DateTime end) {
        double s = Math.Floor((end - start).TotalSeconds);
        return s < 0 ? 0 : (long)s;
    }

    public static string Elapsed(long seconds) {
        return (seconds / 60).ToString(CultureInfo.InvariantCulture) + ":" +
            (seconds % 60).ToString("00", CultureInfo.InvariantCulture);
    }
}

// The one local file: pairing start, connection time, duration and the public
// identifiers. Never a credential.
static class ShellRecord {
    public const string Started = "pair_started_at", Connected = "pair_connected_at", Duration = "pair_duration_s",
        Owner = "owner", Agent = "agent", Handle = "handle", Slot = "device_slot",
        // When the person agreed; the build that worked here last; "yes" while the person lets it work; "yes" once the person was told where it goes.
        Agreed = "agreed_at", Build = "build", Working = "working", Told = "told_beside_clock";
    const string TimeFormat = "yyyy-MM-ddTHH:mm:ssZ";
    static readonly string[] keys = { Slot, Started, Agreed, Build, Connected, Duration, Owner, Agent, Handle, Working, Told };

    // This PC's own device slot: 32 random bytes drawn once at Install, as 64
    // lower-case hex. An identifier, not a key; it never comes from the build.
    public static bool ValidSlot(string text) {
        if (text == null || text.Length != 64) return false;
        bool nonzero = false;
        foreach (char c in text) {
            if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return false;
            if (c != '0') nonzero = true;
        }
        return nonzero;
    }
    public static string NewSlot() {
        var bytes = new byte[32];
        using (var random = System.Security.Cryptography.RandomNumberGenerator.Create()) random.GetBytes(bytes);
        string text = BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
        if (!ValidSlot(text)) throw new InvalidOperationException("random source");
        return text;
    }

    public static string Time(DateTime utc) { return utc.ToString(TimeFormat, CultureInfo.InvariantCulture); }

    public static bool TryTime(string text, out DateTime utc) {
        return DateTime.TryParseExact(text ?? "", TimeFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out utc);
    }

    public static string Format(Dictionary<string, string> fields) {
        var lines = new List<string>();
        foreach (string key in keys)
            if (fields.ContainsKey(key)) lines.Add(key + "=" + fields[key]);
        return string.Join("\n", lines.ToArray()) + "\n";
    }

    // Null for unknown keys, duplicates, missing separators, bad times, or a
    // connected record without its owner, agent and duration.
    public static Dictionary<string, string> Parse(string text) {
        var map = new Dictionary<string, string>();
        foreach (string raw in (text ?? "").Split('\n')) {
            string line = raw.TrimEnd('\r');
            if (line.Length == 0) continue;
            int eq = line.IndexOf('=');
            if (eq <= 0) return null;
            string key = line.Substring(0, eq), value = line.Substring(eq + 1);
            if (Array.IndexOf(keys, key) < 0 || map.ContainsKey(key)) return null;
            if (value.Length == 0 && key != Handle) return null;
            map[key] = value;
        }
        DateTime t;
        if (!map.ContainsKey(Slot) || !ValidSlot(map[Slot])) return null;
        if (!map.ContainsKey(Started) || !TryTime(map[Started], out t)) return null;
        if (!map.ContainsKey(Agreed) || !TryTime(map[Agreed], out t)) return null;
        if (map.ContainsKey(Build) && !UpdateAnswer.Hash(map[Build])) return null;
        foreach (string yes in new[] { Working, Told }) if (map.ContainsKey(yes) && map[yes] != "yes") return null;
        bool anyConnected = map.ContainsKey(Connected) || map.ContainsKey(Owner) || map.ContainsKey(Agent) || map.ContainsKey(Duration);
        if (anyConnected && (!IsConnected(map) || !map.ContainsKey(Connected) || !TryTime(map[Connected], out t))) return null;
        return map;
    }

    public static bool IsConnected(Dictionary<string, string> map) {
        return map != null && map.ContainsKey(Connected) && map.ContainsKey(Owner) &&
            map.ContainsKey(Agent) && map.ContainsKey(Duration);
    }
}

static class OwnFiles {
    // Every name in the app's folder: what the app itself puts there (Node.cs), and below key, receipt and ledger what the host
    // writes (windows_credential.rs, windows_owner_consent.rs, windows_snapshot.rs, return_journal.rs), below qualification
    // windows_qualification.rs. Remove takes these and nothing else. A record name is at most 256 letters there, then .next.
    static readonly System.Text.RegularExpressions.Regex names = new System.Text.RegularExpressions.Regex(
        @"\A(?:key|receipt|ledger|qualification|get|get\\(?:node\.msi|change\.log|again\.exe)|(?:aegis-shell\.txt|update\.json)(?:\.new)?" +
        @"|qualification\\(?:record|report-[0-9]{1,2})\.json(?:\.new)?" +
        @"|(?:key|receipt)\\enrollment\.(?:intent|sealed|next)" +
        @"|receipt\\owner-consent-v1(?:\\(?:control\.lock|installation\.identity|generation-[0-9]{20}(?:\\(?:enrollment\.(?:intent|sealed|next)|owner\.stop))?))?" +
        @"|ledger\\(?:(?:device|event)\.(?:lock|state|next)|cpu-window-[0-9]+-[0-9]+\.state(?:\.next)?|return-[A-Za-z0-9_.-]{1,254}))\z",
        System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    public static bool Is(string below) { return below != null && names.IsMatch(below); }
}

static class ShellOrigin {
    // The Hub address: one https line with no spaces.
    public static bool Valid(string text) {
        if (text == null) return false;
        string t = text.TrimEnd('\r', '\n');
        if (t.IndexOf('\n') >= 0 || t.IndexOf('\r') >= 0) return false;
        if (!t.StartsWith("https://", StringComparison.Ordinal) || t.Length <= 8) return false;
        return t.IndexOfAny(new[] { ' ', '\t' }) < 0;
    }
}
