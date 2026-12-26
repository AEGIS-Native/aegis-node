// When the app asks for a new version, what the host answers, and how Windows Installer is told (windows-node-installer-v1
// WN-VERSION). Pure code: no window, process or file is touched here.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

// The one line that the host answers to `update`.
sealed class UpdateAnswer {
    public string Word, Build, Name;
    static readonly HashSet<string> words = new HashSet<string> { "update", "newest", "turned_off", "stopped", "failed_here", "later",
        "no_answer", "refused", "not_written", "state_unreadable", "state_not_written", "no_version_in_use" };
    public static UpdateAnswer Parse(string line) {
        string[] w = (line ?? "").TrimEnd('\r').Split(' ');
        if (w.Length != 4 || w[0] != "RESULT" || !words.Contains(w[1])) return null;
        if (w[1] == "update" && (!Hash(w[2]) || !Name32(w[3]))) return null;
        return new UpdateAnswer { Word = w[1], Build = w[2], Name = w[3] };
    }
    public static bool Hash(string s) {
        if (s == null || s.Length != 64) return false;
        foreach (char c in s) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        return true;
    }
    static bool Name32(string s) {
        if (s.Length < 1 || s.Length > 32) return false;
        foreach (char c in s)
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) return false;
        return true;
    }
}

// When the app asks for a new version. No clock of the PC: the time since the app was opened.
static class AskTimes {
    // Windows starts an app again after a change only when it ran for 60 seconds; and not all PCs of one morning in the same second.
#if TRIAL
    public static TimeSpan First(double chance) { return TimeSpan.FromSeconds(65); }
#else
    public static TimeSpan First(double chance) { return TimeSpan.FromSeconds(70 + 110 * chance); }
#endif
    public static TimeSpan Later(double chance) { return TimeSpan.FromMinutes(360 - 60 * chance); }
    // The change did not come about for a reason that may pass. `before`: how often in a row that has been so already.
    public static TimeSpan Again(double chance, int before) { return TimeSpan.FromMinutes(Math.Min(360 - 60 * chance, (20 + 20 * chance) * (1 << Math.Min(before, 5)))); }
}

// The work ended although nobody stopped it. The person's yes still holds, so it begins again: soon, then twice an hour.
static class GoOn {
    /// Only the person can bring these back.
    public static bool Never(string code) { return code == "hub_device_removed" || code == "installation_unverified" || code == "package_not_its_manifest" || code == "consent_refused"; }
    public static TimeSpan After(int before) { return TimeSpan.FromMinutes(before == 0 ? 1 : before == 1 ? 5 : 30); }
}

// Windows Installer, the program of Windows that lays, changes and removes the package.
static class Installer {
    public const string Program = "msiexec.exe";
    /// Without a window, never a restart of the PC. Windows closes the app where a file is in use and opens it again.
    public static string Change(string package, string log) { return "/i \"" + package + "\" /qn /norestart /l* \"" + log + "\""; }
    /// Every file, entry and start line of a package that is there already, once more, whatever Windows believes of them.
    public static string Again(string package, string log) { return "/i \"" + package + "\" REINSTALL=ALL REINSTALLMODE=amus /qn /norestart /l* \"" + log + "\""; }
    public static string Remove(string product) { return "/x " + product + " /qn /norestart"; }
    /// 0 done; 3010 and 1641 done, the last old file goes at the next restart of the PC.
    public static bool Done(int code) { return code == 0 || code == 3010 || code == 1641; }
    /// Another installation runs, or a file is held: that passes and says nothing about the version.
    public static bool Passes(int code) { return code == 1618 || code == 1601 || code == 1602 || code == 1604; }
    /// What a change needs on the disk, many times its own size: Windows keeps the package, the old files and the new ones for a while.
    public const long Room = 100000000;
    public static bool ValidProduct(string s) { Guid g; return s != null && Guid.TryParseExact(s, "B", out g); }
}

// A no of Windows that is none of the passing ones can still pass (a full disk, a scanner). The third in a row for the same version counts.
sealed class Noes {
    string build; int n;
    public bool Third(string of) {
        if (of != build) { build = of; n = 0; }
        if (++n < 3) return false;
        build = null; return true;
    }
}

// The second way of a change: while Windows changes the package, a copy of the app and one start line of this user lie ready. If the change
// is cut, the next sign-in runs the copy, and it lets Windows do the change again. Here only the words of that line.
static class SecondWay {
    public const string Copy = "again.exe", Entry = "AEGIS Node change", Finish = "--finish", Finished = "--finished", Seen = "seen";
    /// Windows takes no start line of more than 260 letters. Null: it does not fit.
    public static string Line(string copy, string sum) {
        string s = "\"" + copy + "\" " + Finish + " " + sum;
        return s.Length <= 260 && UpdateAnswer.Hash(sum) && copy.IndexOf('"') < 0 ? s : null;
    }
    /// The SHA-256 of the package in a line that the app wrote for this copy; null for anything else.
    public static string Sum(string line, string copy) {
        if (line == null || line.Length < 64) return null;
        string sum = line.Substring(line.Length - 64);
        return Line(copy, sum) == line ? sum : null;
    }
}

// A virus scanner opens what was just written, for some seconds, and until it lets go Windows moves neither the file nor its folder.
// That is no fault: the same move again. Any other no is a no at once.
static class Patient {
    public const int Tries = 60, PauseMs = 250;
    /// 5 access denied, 32 and 33 held by another program.
    public static bool Held(int error) { return error == 5 || error == 32 || error == 33; }
    public static bool Held(Exception e) { return (e is IOException || e is UnauthorizedAccessException) && Held(Marshal.GetHRForException(e) & 0xFFFF); }
    public static bool Try(Func<bool> move, Func<int> error, Action<int> wait = null) {
        for (int i = 1; ; i++) {
            if (move()) return true;
            if (i >= Tries || !Held(error())) return false;
            if (wait == null) Thread.Sleep(PauseMs); else wait(PauseMs);
        }
    }
    public static void Do(Action move, Action<int> wait = null) {
        for (int i = 1; ; i++) {
            try { move(); return; } catch (Exception e) { if (i >= Tries || !Held(e)) throw; }
            if (wait == null) Thread.Sleep(PauseMs); else wait(PauseMs);
        }
    }
}
