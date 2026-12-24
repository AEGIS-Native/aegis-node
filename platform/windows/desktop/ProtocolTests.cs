// Compile only as an independent test entry point, never part of the kit:
//   mcs -out:ProtocolTests.exe ProtocolTests.cs Status.cs && mono ProtocolTests.exe
// Status.cs has no window, process or file access, so these run headless.
using System;
using System.Collections.Generic;
using System.Globalization;
static class ProtocolTests {
    static int cases;
    static void Check(bool ok, string name) {
        cases++;
        if (!ok) throw new Exception("Contract failed: " + name);
    }
    // States that need no help carry no code; every other one does, beside the sentence and never in it.
    static readonly string[] calm = { "waiting_browser", "finishing", "connected", "stopped", "cancelled", "measuring", "ready", "working", "gave_way" };
    static bool CodeRight(ShellView v, string key) {
        return v.Code == (Array.IndexOf(calm, key) >= 0 ? "" : key) && v.Sentence.IndexOf("code", StringComparison.OrdinalIgnoreCase) < 0 && v.Sentence.IndexOf('_') < 0 && v.Sentence.IndexOf('{') < 0;
    }
    static RunState ResultState(string code) {
        var state = new RunState();
        Check(state.Apply("RESULT " + code), "result applies " + code);
        return state;
    }
    static ShellView ViewFor(string key) {
        if (Array.IndexOf(Shell.RunCodes, key) >= 0) return Shell.DescribeRun(ResultState(key));
        if (key == "measuring") {
            var state = new RunState();
            Check(state.Apply("STATE measuring 1"), "measuring view");
            return Shell.DescribeRun(state);
        }
        if (key == "ready" || key == "working" || key == "gave_way") {
            var state = new RunState();
            Check(state.Apply("STATE " + key), "state view " + key);
            return Shell.DescribeRun(state);
        }
        return Shell.Describe(key, "");
    }
    static void Main() {
        var at = new DateTime(2026, 12, 24, 18, 0, 0, DateTimeKind.Utc);

        // Every host and shell code has one plain sentence; the code stands beside it.
        foreach (string code in Shell.Codes) {
            string s = Shell.Describe(code, "").Sentence;
            Check(CodeRight(Shell.Describe(code, ""), code), "code beside the sentence " + code);
            Check(s.IndexOf('\\') < 0 && s.IndexOf("C:", StringComparison.Ordinal) < 0 &&
                s.IndexOf("sha", StringComparison.OrdinalIgnoreCase) < 0, "no path or hash " + code);
            Check(s.Length < 160, "sentence length " + code);
            Check(Shell.Describe(code, "").Tooltip.Length < 64, "tray length " + code);
        }
        Check(Shell.Describe(Shell.NotInstalled, "").Code == "", "local state has no code");

        // Every STATE and every contract CODE has its own sentence, in bounds.
        var keys = new List<string>();
        keys.AddRange(Shell.Codes);
        keys.AddRange(Shell.RunCodes);
        keys.AddRange(Shell.RunStates);
        var seenKeys = new HashSet<string>();
        var seenSentences = new HashSet<string>();
        foreach (string keyName in keys) {
            if (!seenKeys.Add(keyName)) continue;
            ShellView v = ViewFor(keyName);
            Check(CodeRight(v, keyName), "code beside the run sentence " + keyName);
            Check(v.Sentence.Length < 160, "run sentence length " + keyName);
            Check(v.Tooltip.Length < 64, "run tray length " + keyName);
            Check(seenSentences.Add(v.Sentence), "own sentence " + keyName);
        }
        foreach (string local in new[] {Shell.NotInstalled, Shell.Updating, Shell.Removing, Shell.ExitWait}) {
            ShellView v = Shell.Describe(local, "");
            Check(v.Sentence.Length < 160 && v.Tooltip.Length < 64, "local sentence bounds " + local);
            Check(v.Code == "", "local state has no code " + local);
        }

        // The one button is offered where nothing is on this PC, and nowhere else.
        var press = new List<string>();
        foreach (string code in Shell.Codes)
            if (Shell.Describe(code, "").Main == MainAction.Connect) press.Add(code);
        Check(press.Count == 4 && press.Contains("clock_wrong") && press.Contains("cancelled") && press.Contains("not_connected") && press.Contains("timeout"), "connect codes");
        foreach (string code in new[] {"cancelled", "not_connected", "timeout"}) Check(Shell.Describe(code, "").Sentence.Contains("nothing stays on this PC"), "says that nothing stays: " + code);

        // The main button per state.
        Check(Shell.Describe(Shell.NotInstalled, "").Main == MainAction.Connect, "the first page offers Connect");
        Check(Shell.Describe(Shell.Updating, "").Main == MainAction.None, "nothing to press while a version changes");
        Check(Shell.Describe(Shell.Removing, "").Main == MainAction.None, "nothing to press while Windows takes it away");
        Check(Shell.Describe(Shell.WaitingBrowser, "").Main == MainAction.Stop, "waiting offers Stop");
        Check(Shell.Describe(Shell.Finishing, "").Main == MainAction.None, "finishing has no Stop");
        Check(Shell.Describe(Shell.Connected, "").Main == MainAction.Start, "connected offers Start");
        Check(Shell.Describe(Shell.Stopped, "").Main == MainAction.Start, "paused offers Start");
        Check(Shell.Describe(Shell.HostMissing, "").Main == MainAction.None, "host missing offers no Connect");

        // Unknown keys are shown as an uncertain result, never as success.
        Check(Shell.Describe("connected_maybe", "").Code == "uncertain", "unknown key is uncertain");

        // Connected sentence names the handle, without doubling the @.
        Check(Shell.Describe(Shell.Connected, "@Ana B").Sentence.StartsWith("Connected as @Ana B.", StringComparison.Ordinal), "connected as handle");
        Check(Shell.Describe(Shell.Connected, "Ana").Sentence.StartsWith("Connected as @Ana.", StringComparison.Ordinal), "handle gets one @");
        Check(Shell.Describe(Shell.Connected, "").Sentence.StartsWith("Connected to AEGIS Hub.", StringComparison.Ordinal), "connected without handle");
        Check(Shell.Describe(Shell.Connected, "@").Tooltip == "AEGIS Node: Connected", "empty handle has no name");

        // Tooltip is limited to 63 characters (under 64).
        Check(Shell.Describe(Shell.Connected, new string('x', 200)).Tooltip.Length < 64, "tooltip length");

        // RESULT connected keeps spaces in the handle; the ids have none.
        ResultLine r = HostOutput.Result("RESULT connected owner=own_1 agent=agt_2 handle=Ana B Ltd");
        Check(r != null && r.Code == "connected" && r.Owner == "own_1" && r.Agent == "agt_2" && r.Handle == "Ana B Ltd", "parse connected with spaces");
        Check(HostOutput.Result("RESULT connected owner=own_1 agent=agt_2 handle=Ana\r").Handle == "Ana", "CR is trimmed");
        Check(HostOutput.Result("RESULT connected owner=own_1 agent=agt_2 handle=") != null, "empty handle is allowed");
        Check(HostOutput.Result("RESULT connected owner=own_1 handle=x") == null, "connected without agent is refused");
        Check(HostOutput.Result("RESULT connected owner= agent=agt_2 handle=x") == null, "empty owner is refused");
        Check(HostOutput.Result("RESULT connected owner=own_1 agent=agt_2 extra=x") == null, "unknown field is refused");
        Check(HostOutput.Result("RESULT succeeded") == null, "unknown result code is refused");
        Check(HostOutput.Result("RESULT cancelled now") == null, "code with extra text is refused");
        Check(HostOutput.Result("RESULT cancelled").Code == "cancelled", "cancelled parses");
        Check(HostOutput.Result("RESULT installation_unverified").Code == "installation_unverified", "installation_unverified parses");
        Check(HostOutput.Result("STATE finishing") == null, "STATE is not a RESULT");

        // STATE lines.
        Check(HostOutput.State("STATE waiting_browser") == "waiting_browser", "waiting state");
        Check(HostOutput.State("STATE finishing\r") == "finishing", "finishing state with CR");
        Check(HostOutput.State("STATE other") == null, "unknown state is refused");
        Check(HostOutput.State(null) == null, "null line is refused");

        // Every run contract line parses.
        for (int n = 1; n <= 5; n++) {
            RunLine p = RunParser.Parse("STATE measuring " + n.ToString(CultureInfo.InvariantCulture));
            Check(p != null && !p.IsResult && p.State == "measuring" && p.Measure == n && p.Code == null, "parse measuring " + n);
        }
        RunLine ready = RunParser.Parse("STATE ready");
        Check(ready != null && !ready.IsResult && ready.State == "ready" && ready.Measure == 0 && ready.Code == null, "parse STATE ready");
        Check(RunParser.Parse("STATE ready\r").Raw == "STATE ready", "CR is trimmed on run lines");
        RunLine working = RunParser.Parse("STATE working");
        Check(working != null && !working.IsResult && working.State == "working", "parse STATE working");
        RunLine gave = RunParser.Parse("STATE gave_way");
        Check(gave != null && !gave.IsResult && gave.State == "gave_way", "parse STATE gave_way");
        var blocked = new[] {
            "not_measured", "qualification_expired", "qualification_failed",
            "qualification_failed_stop_too_slow", "qualification_failed_limit_not_enforced",
            "qualification_failed_foreground_impact", "qualification_failed_yield_too_slow",
            "qualification_measurement_failed", "no_permission", "hub_refused", "hub_build_unknown",
            "hub_build_stopped", "hub_platform_mismatch", "hub_qualification_missing",
            "hub_qualification_failed", "hub_qualification_expired", "hub_owner_stop", "hub_owner_paused", "hub_device_removed",
            "unit_below_measured_minimum"
        };
        var measures = new[] {
            "computer_too_busy_to_measure", "package_not_its_manifest", "qualification_dir_unverified",
            "measurement_failed", "measurement_not_accepted", "measure_inside_job_refused"
        };
        var notAccepting = new List<string>();
        notAccepting.AddRange(blocked);
        notAccepting.AddRange(measures);
        notAccepting.Add("hub_unreachable");
        notAccepting.Add("hub_report_refused");
        notAccepting.Add("on_battery");
        notAccepting.Add("allowance_used");
        notAccepting.Add("recovery_required");
        notAccepting.Add("clock_wrong");
        foreach (string code in notAccepting) {
            RunLine p = RunParser.Parse("STATE not_accepting " + code);
            Check(p != null && !p.IsResult && p.State == "not_accepting" && p.Code == code, "parse not_accepting " + code);
        }
        foreach (string code in Shell.RunCodes) {
            RunLine p = RunParser.Parse("RESULT " + code);
            Check(p != null && p.IsResult && p.State == "result" && p.Code == code && p.Raw == "RESULT " + code, "parse RESULT " + code);
        }
        Check(RunParser.Parse("RESULT " + new string('a', RunParser.MaxCode)) != null, "max code length parses");

        // Broken and foreign lines are refused.
        var badLines = new[] {
            null, "", "hello", "STATE", "STATE ", "STATE  ready", "STATE ready ", "STATE other",
            "STATE measuring", "STATE measuring 0", "STATE measuring 6", "STATE measuring 10",
            "STATE measuring 1 extra", "STATE measuring 1x", "STATE not_accepting", "STATE not_accepting ",
            "STATE not_accepting bad-code", "STATE not_accepting " + new string('a', 65),
            "RESULT", "RESULT ", "RESULT two codes", "RESULT STOPPED", "RESULT bad-code",
            "RESULT " + new string('a', 65), "result stopped"
        };
        foreach (string line in badLines)
            Check(RunParser.Parse(line) == null, "broken line refused: " + (line ?? "null"));

        // A run view ignores repeated, broken and foreign lines and lines after RESULT.
        var run = new RunState();
        Check(run.State == "starting" && !run.Result && Shell.DescribeRun(run).Main == MainAction.Stop, "run starts");
        Check(run.Apply("STATE measuring 1"), "measuring 1 applies");
        ShellView measuring = Shell.DescribeRun(run);
        Check(measuring.Sentence.Contains("(step 1 of 5)"), "measuring sentence");
        Check(measuring.Main == MainAction.Stop, "measuring offers Stop");
        string before = measuring.Sentence;
        Check(!run.Apply("STATE measuring 1"), "repeated line ignored");
        Check(Shell.DescribeRun(run).Sentence == before && run.State == "measuring" && run.Measure == 1, "repeat changes nothing");
        foreach (string line in badLines) {
            if (line == null) continue;
            Check(!run.Apply(line), "broken line changes nothing: " + line);
        }
        Check(Shell.DescribeRun(run).Sentence == before && run.State == "measuring" && run.Measure == 1, "broken lines leave view");
        Check(run.Apply("STATE gave_way"), "gave_way applies");
        ShellView gaveView = Shell.DescribeRun(run);
        Check(gaveView.Sentence == "You are using this PC, so AEGIS waits. It goes on by itself.", "gave_way sentence");
        Check(gaveView.Main == MainAction.Stop, "gave_way offers Stop");
        Check(run.Apply("STATE not_accepting computer_too_busy_to_measure"), "not_accepting applies");
        ShellView busy = Shell.DescribeRun(run);
        Check(busy.Sentence == "This PC is busy right now. AEGIS measures it later by itself." && busy.Code == "computer_too_busy_to_measure", "busy sentence");
        Check(busy.Main == MainAction.Stop, "not accepting offers Stop");

        // Unknown codes are shown as not certain with the received code at the end.
        var unknown = new RunState();
        Check(unknown.Apply("STATE not_accepting brand_new_code"), "unknown state code applies");
        ShellView unknownView = Shell.DescribeRun(unknown);
        Check(unknownView.Sentence.Contains("not certain") &&
            unknownView.Code == "brand_new_code", "unknown state code sentence");
        Check(unknownView.Tooltip.Contains("Not certain"), "unknown state code tray");
        var unknownResult = new RunState();
        Check(unknownResult.Apply("RESULT brand_new_code"), "unknown result code applies");
        ShellView unknownResultView = Shell.DescribeRun(unknownResult);
        Check(unknownResultView.Sentence.Contains("not certain") &&
            unknownResultView.Code == "brand_new_code" &&
            unknownResultView.Main == MainAction.Start, "unknown result code sentence");
        string longCode = new string('a', 64);
        ShellView longView = Shell.DescribeRun(ResultState(longCode));
        Check(longView.Sentence.Length < 160 &&
            longView.Code == longCode, "long unknown code");

        // RESULT is the last line; Paused is shown and Start is offered again.
        var ended = new RunState();
        Check(ended.Apply("STATE ready"), "ready applies");
        Check(ended.Apply("RESULT stopped"), "RESULT stopped applies");
        Check(ended.Result && ended.State == "result" && ended.Code == "stopped", "stopped state");
        ShellView paused = Shell.DescribeRun(ended);
        Check(paused.Sentence.StartsWith("Paused.", StringComparison.Ordinal) && paused.Main == MainAction.Start, "stopped shows Paused");
        Check(paused.Tooltip == "AEGIS Node: Paused", "tray says Paused");
        Check(!ended.Apply("RESULT stopped") && !ended.Apply("STATE working") && !ended.Apply("garbage"), "lines after RESULT ignored");
        Check(ended.Result && ended.State == "result" && ended.Code == "stopped", "state kept after ignored lines");
        var refused = new RunState();
        refused.SetResult(Shell.ConsentRefused);
        Check(Shell.DescribeRun(refused).Main == MainAction.Start &&
            Shell.DescribeRun(refused).Code == "consent_refused", "consent refused");

        // Timing: pair start to connected, shown as m:ss.
        Check(Timing.Elapsed(125) == "2:05", "m:ss 2:05");
        Check(Timing.Elapsed(0) == "0:00", "m:ss zero");
        Check(Timing.Elapsed(3600) == "60:00", "m:ss hour");
        Check(Timing.Seconds(at, at.AddSeconds(90.9)) == 90, "seconds floor");
        Check(Timing.Seconds(at, at.AddSeconds(-5)) == 0, "negative clamps to zero");

        // Stored record: round trip, strict fields, connected needs its ids and duration.
        foreach (string ours in new[] { "key\\enrollment.intent", "key\\enrollment.sealed", "key\\enrollment.next", "receipt\\enrollment.sealed", "receipt\\owner-consent-v1",
                "receipt\\owner-consent-v1\\control.lock", "receipt\\owner-consent-v1\\installation.identity", "receipt\\owner-consent-v1\\generation-00000000000000000001",
                "receipt\\owner-consent-v1\\generation-00000000000000000001\\enrollment.sealed", "receipt\\owner-consent-v1\\generation-00000000000000000012\\owner.stop",
                "ledger\\device.lock", "ledger\\device.state", "ledger\\event.next", "ledger\\cpu-window-1798026803466-1800618768993.state", "ledger\\cpu-window-1-2.state.next",
                "ledger\\return-lease_3bdededb8ca69c94-1-1.json", "ledger\\return-lease_3bdededb8ca69c94-1-1.json.receipt", "ledger\\return-given-up-ab12" })
            Check(OwnFiles.Is(ours), "the host's own: " + ours);
        foreach (string ours in new[] { "key", "receipt", "ledger", "get", "get\\node.msi", "get\\change.log", "get\\again.exe", "aegis-shell.txt", "aegis-shell.txt.new", "update.json", "update.json.new",
                "qualification", "qualification\\record.json", "qualification\\report-12.json.new" })
            Check(OwnFiles.Is(ours), "the app's own: " + ours);
        foreach (string other in new[] { null, "", "photo.jpg", "AEGIS-Node.exe", "get\\x.msi", "get\\again.exe.new", "again.exe", "get\\node.zip", "builds", "versions", "qualification\\x", "qualification\\report-123.json", "key\\notes.txt", "key\\enrollment.sealed.bak", "key\\device.state", "receipt\\owner-consent-v2", "receipt\\owner-consent-v1\\generation-1",
                "receipt\\owner-consent-v1\\generation-00000000000000000001\\photo.jpg", "receipt\\owner-consent-v1\\generation-00000000000000000001\\enrollment.sealed\\x", "ledger\\return-a\\b",
                "ledger\\diary.txt", "ledger\\Device.State", "ledger\\device.state\n", "..\\key\\enrollment.sealed" })
            Check(!OwnFiles.Is(other), "not the host's: " + (other ?? "null"));
        string slot = ShellRecord.NewSlot(), slotLine = "device_slot=" + slot + "\nagreed_at=" + ShellRecord.Time(at) + "\n";
        Check(ShellRecord.ValidSlot(slot) && ShellRecord.NewSlot() != slot, "each install draws its own slot");
        foreach (string bad in new[] { null, "", new string('0', 64), new string('1', 63), new string('A', 64), new string('g', 64) })
            Check(!ShellRecord.ValidSlot(bad), "bad slot is refused");
        Check(ShellRecord.Parse("pair_started_at=" + ShellRecord.Time(at) + "\n") == null, "a record without its slot is refused");
        var fields = new Dictionary<string, string> {
            {ShellRecord.Slot, slot}, {ShellRecord.Agreed, ShellRecord.Time(at)}, {ShellRecord.Build, new string('c', 64)}, {ShellRecord.Working, "yes"},
            {ShellRecord.Started, ShellRecord.Time(at)},
            {ShellRecord.Connected, ShellRecord.Time(at.AddSeconds(95))},
            {ShellRecord.Duration, "95"},
            {ShellRecord.Owner, "own_1"},
            {ShellRecord.Agent, "agt_2"},
            {ShellRecord.Handle, "Ana B"},
        };
        var back = ShellRecord.Parse(ShellRecord.Format(fields));
        Check(back != null && back[ShellRecord.Handle] == "Ana B" && back[ShellRecord.Duration] == "95" && back[ShellRecord.Slot] == slot, "record round trip");
        Check(ShellRecord.IsConnected(back) && back[ShellRecord.Working] == "yes", "record with ids is connected");
        foreach (string bad in new[] {"0", "-1", "x", "", "1800000000000"}) Check(ShellRecord.Parse("device_slot=" + slot + "\nagreed_at=" + bad + "\npair_started_at=" + ShellRecord.Time(at) + "\n") == null, "bad agreement " + bad);
        Check(ShellRecord.Parse("device_slot=" + slot + "\npair_started_at=" + ShellRecord.Time(at) + "\n") == null, "no agreement, no record");
        Check(ShellRecord.Parse(slotLine + "build=x\npair_started_at=" + ShellRecord.Time(at) + "\n") == null, "a build is a hash");
        Check(ShellRecord.Parse(slotLine + "pair_started_at=" + ShellRecord.Time(at) + "\nworking=no\n") == null, "working is yes or not there");
        Check(ShellRecord.Parse(slotLine + "pair_started_at=" + ShellRecord.Time(at) + "\nsecret=x\n") == null, "unknown key is refused");
        Check(ShellRecord.Parse(slotLine + "pair_started_at=" + ShellRecord.Time(at) + "\npair_started_at=" + ShellRecord.Time(at) + "\n") == null, "duplicate key is refused");
        Check(ShellRecord.Parse(slotLine + "pair_started_at=not-a-time\n") == null, "bad time is refused");
        Check(ShellRecord.Parse(slotLine + "pair_started_at=" + ShellRecord.Time(at) + "\nowner=own_1\n") == null, "owner without connection is refused");
        Check(ShellRecord.Parse(slotLine + "pair_started_at=" + ShellRecord.Time(at) + "\nowner=\n") == null, "empty owner is refused");
        Check(ShellRecord.Parse(slotLine + "pair_started_at=" + ShellRecord.Time(at) + "\n") != null, "a fresh install record is read");
        Check(!ShellRecord.IsConnected(ShellRecord.Parse(slotLine + "pair_started_at=" + ShellRecord.Time(at) + "\n")), "start only is not connected");

        // The whole agreement stands above the button.
        string words = Allowance.Words;
        foreach (string part in new[] {"You agree to", "60 minutes of processor time a day", "until you press Stop or Remove", "gives way", "after a restart", "new versions by itself", "opens your browser", "measure this PC", "about three minutes", "uses the processor"})
            Check(words.Contains(part), "the words above the button name: " + part);
        Check(words.Length < 420 && !words.Contains("UTC") && !words.Contains("CPU"), "plain and short");
        Check(Allowance.Holds.Contains("until you press Stop or Remove"), "how long it holds is named again");
        // The host reads the number of its words as a whole number below 2^53.
        Check(Allowance.NoEndMs == (1L << 53) - 1, "no end by a date");
        // What only the person can take away stands in the question before Remove, and no old file is named there.
        Check(Shell.RemoveConnected.Contains("remove this PC on AEGIS Hub too") && !Shell.RemoveFresh.Contains("downloaded"), "Remove says what stays");
        // A used-up day is one plain sentence and goes on by itself.
        var used = new RunState();
        Check(used.Apply("STATE not_accepting allowance_used"), "allowance_used applies");
        ShellView usedView = Shell.DescribeRun(used);
        Check(usedView.Sentence == "AEGIS has used its share of this PC for today. It goes on by itself at " + new DateTime(2026, 12, 24, 0, 0, 0, DateTimeKind.Utc).ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture) + ".", "allowance_used sentence");
        Check(usedView.Main == MainAction.Stop, "allowance_used offers Stop");

        // Only what comes again by itself in windows_run.rs may say so.
        foreach (string code in new[] { "not_measured", "qualification_expired", "qualification_measurement_failed", "measurement_failed", "measurement_not_accepted", "hub_qualification_missing", "hub_qualification_expired" })
            Check(!ViewFor(code).Sentence.Contains("by itself") && ViewFor(code).Sentence.Contains("Press Stop, then Start"), "no empty promise: " + code);

        // A sentence never names the button that is not there: while the host runs the button is Stop.
        foreach (string code in notAccepting) {
            string text = ViewFor(code).Sentence.Replace("Press Stop, then Start", "");
            Check(!text.Contains("Press Start") && !text.Contains("Press Connect"), "names a button that is there: " + code);
        }

        // The Hub address is one https line.
        Check(ShellOrigin.Valid("https://hub.example.test/\n"), "one https line is valid");
        Check(!ShellOrigin.Valid("http://hub.example.test/"), "http is refused");
        Check(!ShellOrigin.Valid("https://a.test/\nhttps://b.test/"), "two lines are refused");
        Check(!ShellOrigin.Valid("https://a b.test/"), "space is refused");
        Check(!ShellOrigin.Valid(""), "empty is refused");

        Console.WriteLine("Shell contract PASS (" + cases + " cases)");
    }
}
