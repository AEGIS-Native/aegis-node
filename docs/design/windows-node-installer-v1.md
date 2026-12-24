# AEGIS Node on Windows as an installer package

Status: page for the build that waits for nothing but the signature (Founder 3550; ATLAS MAIL-6AB6DEA7). Owner FORGE. The rules of store, job, run and measuring stay in `windows-node-v1.md`; this page takes the place of WN-PLACE, WN-ZIP and WN-UPDATE there, and of the entries in WN-SHELL and WN-REMOVE, on the day its build lands. Nothing unsigned goes to a stranger. The Founder may try it when he wants.

Files: `platform/windows/desktop/`, `platform/windows/installer/`, `platform/fixed-worker/`, `connect_adapter/src/windows_update.rs`, `connect_adapter/src/node_update.rs`, `connect_adapter/src/bin/windows_host.rs`

Who receives it: a person with a Windows PC who wants to give what it does not use, and the mission whose work is done there. What they do with it: install once, press Connect once. Why one server can not do it: the work of a mission is done and checked on computers of different people.

## Why an installer
The app put itself in its place: it copied itself, unpacked three programs and wrote its own entries. Microsoft Defender took exactly that act for malware once (`Behavior:Win32/DefenseEvasion.A!ml`), and the final form on one of seven fresh PCs that gave a result (`Trojan:Win32/Wacatac.C!ml`). Both are guesses of a machine. An installer is not a trick against them: Windows lays files, removes them and rolls back a change that was cut, and the app has less to do and less to get wrong. That is right also where no scanner looks.

## The rules
WN-MSI: One package of the kind Windows Installer knows, for this one user, without an administrator. It holds four programs as plain files, the manifest and the address of the Hub, a Start menu entry, the line in the list of installed apps and the start at sign-in. It runs no code of ours while it installs: no custom action. The programs lie in a folder of their own; key, receipt, ledger and record lie where they lie today and belong to the PC, not to the package. The app copies nothing, unpacks nothing and writes no entry. It refuses to run from another folder than the one the package made. Refuses: an older version over a newer one. Target: from the opened package to the window with "Connect this PC", under 30 s.
WN-VERSION: The yes of the first day covers new versions; nothing is asked again. The app looks as today (`node-release-v1.md`: signed file, size, SHA-256, share_percent), fetches the new package beside its records and checks it before anything opens it. It never changes in the middle of a run or a measuring: it waits until nothing runs, says one line, gives the package to Windows and ends. Windows replaces all files or none. The app is back by itself, still connected and still on. SECOND WAY, only if the first is taken by a scanner or does not come back by itself: Windows installs it at the next sign-in. Refuses: a package whose hash is not in the signed file, a package of another maker, a change while a job holds the PC.
WN-ON: Once on, always on (Founder 3544). After a restart the app begins with the sign-in of this user, as an icon and without a window, and goes on where it was. Off is Off, also after a restart and after a new version. Whoever switches it off in Windows' own list of startup apps is obeyed, and the app says so when it is opened. Before anybody has signed in it does nothing, and the page of the download says that.
WN-REMOVE-ALL: Remove, from the window or from Windows' list, takes away the programs, the entries and the start at sign-in. A job that runs is stopped and given back first. From the window, key and records go too, after the yes of today. From Windows' list only what the package laid can go, for no code of ours runs there; so the app says it where it can, and the page of the download says it: key and records then stay in one named folder. In both ways one line says what stays outside this PC: the connection at the Hub, and where to end it. Target: after Remove from the window no file, no entry and no process of ours.
WN-WORK: A PC does real work of a mission or none. The first kind is a WebAssembly program of a mission, the same that the browser and the phone get, in the program slot with its limits; the machine that runs it lies in the worker's file, not in the host. Work that needs a Linux comes with the small virtual machine of `node-pool-s2-v1.md`. Where no mission needs it, the window says "No mission needs this computer right now", and the PC does nothing. No fixed calculation to look busy.

## What stays as long as nobody has signed it
| What the person meets | When | What we can do |
|---|---|---|
| The blue page "Windows protected your PC" | when a package from the internet is opened | say it before the click; it ends with the signature and the good name that grows with it |
| Smart App Control, on some Windows 11 PCs | it can refuse an unsigned program outright, with no way on | nothing; such a PC keeps the browser. Not seen by us yet: whether it treats a package the same |
| A guess of Defender | at any opening, also hours later | count it, name it, never go around it, never tell a person to switch it off |
| Nobody can see who made it | always | the SHA-256 on the page of the download |
The signature ends the last row at once. For the first three it is what Windows asks for, not a promise that they never come again.

## Order
1. This page. 2. The package from our Linux build, and the app without a place of its own. 3. One PC: install, connect, a job, sign out and in, restart, a new version, Remove, both ways. 4. Fresh PCs, each with a build of its own, opened again after ten minutes and after a day; what happens is counted and is no condition for going on. Every PC through the ledger of REX. On the day of the signature: the package and the four programs in it are signed, and step 3 is walked once more.

## How it is proven
On a PC: each target above, seen and timed. A package with one byte changed, a package of an older version, and a signed file that names another hash: each refused, each seen red once. The power cut in the middle of a change: after it the old version or the new one works, never a half. A new version while a job runs: the job ends first. Remove while a job runs: the job is back at the Hub. Off, then restart: it stays off. The first act (install) and the later one (an app that gives a package to Windows) are counted apart.

## Known limits
- Windows rolls back a change that fails, not a program that is bad. Today the new version proves itself beside the old one; with the package it can not. What is left: `share_percent` begins small, and every package is walked before it is offered. A version that does not start can not fetch its successor; then the person installs again by hand, and key and connection are still there.
- How the app comes back after a change without code of ours in the package is not tried. If Windows does not do it, the second way of WN-VERSION is the way.
- The owner's agreement ends after at most 30 days today (WN-CLOCK), and Founder 3544 says once on, always on. Until that is one rule for all kinds of Node, the app says some days before that one press is needed.
- Seen so far: an empty package of this shape is built on our Linux server with msitools 0.103. No PC has installed it.
- Another program of the same user can change files in this user's folders. That was so before, and an installation for the whole PC would need an administrator.
