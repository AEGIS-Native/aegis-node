// Compile only as an independent test entry point, never part of the package:
//   mcs -out:UpdatesTests.exe UpdatesTests.cs Updates.cs && mono UpdatesTests.exe
using System;
static class UpdatesTests {
    static int cases;
    static void Check(bool ok, string name) { cases++; if (!ok) throw new Exception("Contract failed: " + name); }
    static string H(char c) { return new string(c, 64); }
    static void Main() {
        Check(UpdateAnswer.Parse("RESULT newest - -").Word == "newest", "newest");
        var u = UpdateAnswer.Parse("RESULT update " + H('b') + " 1.0.2\r"); Check(u != null && u.Build == H('b') && u.Name == "1.0.2", "update");
        foreach (string bad in new[] { null, "", "RESULT update - -", "RESULT update " + H('b'), "RESULT nothing - -", "RESULT update " + H('b') + " a/b", "RESULT update " + H('B') + " 1.0.2", "STATE newest - -" })
            Check(UpdateAnswer.Parse(bad) == null, "no answer: " + bad);
        // Windows opens an app again after a change only when it ran for 60 seconds.
        Check(AskTimes.First(0).TotalSeconds == 70 && AskTimes.First(1).TotalSeconds == 180 && AskTimes.Later(0).TotalHours == 6 && AskTimes.Later(1).TotalHours == 5, "when it asks");
        Check(AskTimes.Again(0, 0).TotalMinutes == 20 && AskTimes.Again(1, 0).TotalMinutes == 40 && AskTimes.Again(0, 3).TotalMinutes == 160 && AskTimes.Again(0, 5).TotalHours == 6 && AskTimes.Again(1, 99).TotalHours == 5, "what passes is asked again, later each time");
        // An ended work begins again, unless only the person can bring it back.
        Check(GoOn.After(0).TotalMinutes == 1 && GoOn.After(1).TotalMinutes == 5 && GoOn.After(2).TotalMinutes == 30 && GoOn.After(9999).TotalMinutes == 30, "when the work begins again");
        foreach (string code in new[] { "hub_device_removed", "installation_unverified", "package_not_its_manifest", "consent_refused" }) Check(GoOn.Never(code), "only the person: " + code);
        foreach (string code in new[] { "uncertain", "hub_unreachable", "stopped", null }) Check(!GoOn.Never(code), "by itself: " + code);
        // What Windows Installer answers.
        foreach (int code in new[] { 0, 3010, 1641 }) Check(Installer.Done(code) && !Installer.Passes(code), "done: " + code);
        foreach (int code in new[] { 1618, 1601, 1602, 1604 }) Check(Installer.Passes(code) && !Installer.Done(code), "passes: " + code);
        foreach (int code in new[] { 1603, 1619, 1620, 1625, 1638, -1 }) Check(!Installer.Passes(code) && !Installer.Done(code), "this version does not go here: " + code);
        Check(Installer.Change("C:\\a b\\node.msi", "C:\\a b\\change.log") == "/i \"C:\\a b\\node.msi\" /qn /norestart /l* \"C:\\a b\\change.log\"", "the words of a change");
        Check(Installer.Again("C:\\a b\\node.msi", "C:\\a b\\change.log") == "/i \"C:\\a b\\node.msi\" REINSTALL=ALL REINSTALLMODE=amus /qn /norestart /l* \"C:\\a b\\change.log\"", "the words that lay every file once more");
        // The start line of the second way: what was written is read again, and nothing else is taken for it.
        string copy = "C:\\Users\\a b\\AppData\\Local\\AEGIS-Node\\get\\again.exe", start = SecondWay.Line(copy, H('d'));
        Check(start == "\"" + copy + "\" --finish " + H('d') && SecondWay.Sum(start, copy) == H('d'), "the start line and back");
        foreach (string bad in new[] { null, "", H('d'), start + " ", start.ToUpperInvariant(), start.Replace("again", "other"), start.Replace("--finish", "--finish seen"), "\"" + copy + "\" --finish " + H('D') })
            Check(SecondWay.Sum(bad, copy) == null, "not our line: " + bad);
        Check(SecondWay.Line(copy, "x") == null && SecondWay.Line("C:\\a\"b.exe", H('d')) == null, "no line from half words");
        Check(SecondWay.Line(new string('a', 183), H('d')).Length == 259 && SecondWay.Line(new string('a', 184), H('d')).Length == 260 && SecondWay.Line(new string('a', 185), H('d')) == null, "260 letters and no more");
        // One no, two noes: the version is tried again. The third in a row counts; another version begins at one.
        var noes = new Noes();
        Check(!noes.Third("b") && !noes.Third("b") && noes.Third("b"), "the third no counts");
        Check(!noes.Third("b") && !noes.Third("b") && !noes.Third("c") && !noes.Third("b") && !noes.Third("b") && noes.Third("b"), "in a row, for one version");
        Check(Installer.ValidProduct("{0123ABCD-0000-5000-8000-000000000000}") && !Installer.ValidProduct("0123ABCD-0000-5000-8000-000000000000") && !Installer.ValidProduct("{x} /qn EVIL=1") && !Installer.ValidProduct(null), "a product is one code and nothing else");
        // A scanner holds what was just written: the same move again until it lets go, and never for any other reason.
        foreach (int code in new[] { 5, 32, 33 }) {
            int moves = 0, waits = 0; Patient.Do(delegate { if (++moves < 4) throw new System.IO.IOException("held", unchecked((int)0x80070000) | code); }, delegate { waits++; });
            Check(moves == 4 && waits == 3, "held " + code);
        }
        int once = 0; try { Patient.Do(delegate { once++; throw new System.IO.IOException("full", unchecked((int)0x80070070)); }, delegate {}); } catch (System.IO.IOException) {} Check(once == 1, "a full disk is a no at once");
        int all = 0; Check(!Patient.Try(delegate { all++; return false; }, delegate { return 32; }, delegate {}) && all == Patient.Tries, "and it ends");
        Console.WriteLine("Updates contract PASS (" + cases + " cases)");
    }
}
