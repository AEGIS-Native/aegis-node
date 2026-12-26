# A phone runs a project's tests (FORGE, 2026-12-24; Founder 3599, ATLAS MAIL-5C34FF18, MAIL-65A22F67, MAIL-89A4139B, MAIL-276AA78B)

Outcome: a phone does real development work with other people's test files in a cage, and its owner is asked nothing after the first Start under the words that name that cage.

Status: page for the build. Two steps are done outside the app (below); nothing of it is in the app.

Files: `docs/design/phone-tests-v1.md`, `platform/android/cage/`, `platform/android/app/build.gradle.kts`, `platform/android/app/src/main/AndroidManifest.xml`, `platform/android/app/src/main/kotlin/aegis/node/platform/`, `platform/android/app/src/main/res/`, `platform/android/app/src/test/`, `platform/android/licences/`, `platform/build-native.sh`

THREE LINES. Who receives it: who hands in a change to an open project; first we ourselves, for our own Hub. What they do with it: a file that went wrong on a phone is looked at first on our own machine. Why the Hub can not do it: it has no computers of its own to give away; the phones are there.

## The cage: two walls
PT-WALL-ANDROID: a service with `isolatedProcess`: for each run a user id of its own, no permission, no net, no file of the app.
PT-WALL-OURS: on top of it, a filter of system calls, as Chrome has one on Android. a. It is a small library that Node.js itself needs, so Android's loader runs it before the first line of Node.js. b. It is a list of what is allowed; all else is refused. Starting a program, a new process or a socket gets an error. ptrace, the memory of others, bpf, io_uring, mounting and their like end the process. A thread stays allowed. c. Opening for writing is refused; reading stays, because Node.js reads parts of Android. d. It is on before the first byte of the project comes in. e. It reads no setting: there is one wall, and nobody can ask for a wider one.
PT-NO-JIT: no machine code made at run time: Node.js is built without a JIT and without WebAssembly, and the wall refuses memory that becomes executable. This holds for our own files too.
PT-LIMITS: one file, one process, 60 seconds, the owner's own limit of memory; battery, heat, pause and Stop as for all work of this app. A file begins only when its time fits before the Node's next question.
PT-PROOF: before every run: a small try-out of our own in the same cage: the net, the app's own data, a planted secret, starting a program. One yes to any of these, and this kind alone is closed on this phone and says so; the Node works on. A try-out that does not end within 10 s is ended, and that file is not run.
PT-END: the app asks the cage's service to kill Node.js, then lets go of it, and holds the run for ended only when Android says that the process is gone. Stop, heat, battery and a new version each end a run in its middle.

## How work comes and goes
PT-HUB-ONLY: the package holds Node.js and the wall, never a test file, because a package goes to every phone. Files come from the Hub to a Node that showed its own key, never by a bare address or a hash alone. Nothing secret, nothing of a person, nothing private is in them. Our own files come from a commit that anybody can read without a login; the source of our Hub is private and goes to no phone. They come over Wi-Fi alone, lie in the app's own folder, which Android does not back up, and are deleted when the Node is removed and when other files take their place.
PT-WHO: the app has no switch for it. At first the Hub gives this work to the Nodes that are named in its config, and gives them our own files. A stranger's file goes to no phone before a second reader from another model family has read the cage, and hostile tests on a fresh cloud machine got nothing out.
PT-HINT: Ordinary bundles remain advisory. Only the public checks below can decide a required check. Neither changes XP or review authority.
PT-SAID: the file's name; ended right, ended wrong, or not run and why; milliseconds, processor time, most memory; heat state and battery. The service measures it, never the test's own output. A run that a limit or the owner ended is "not run", never "wrong".

## One yes, given once
PT-ONE-YES (Founder 3678): there is no second switch and no second press. A Node that is on, under start words its owner has read, does this work when the Hub gives it; off stops all, and a run in its middle ends. The start words carry one line that says it, in CLO's words. Until that line stands, the Hub gives files to the Founder's phone alone; who else gets them, and whether a Node that was already on first sees the line, is decided with CLO's words. A wider cage is a new question.

## Node.js itself
PT-NODE-BUILD: Built by us from the official source, its hash checked, for both processors, its LOAD parts at 0x4000. It lies outside the repository; its SHA-256 stands in it, and the build refuses any other file. The 16 KB check and the hash check read the files taken out of the finished package.
PT-LICENCES: The licence page names Node.js, all its parts, and what our build adds: the NDK's cpufeatures and the static libc++. The app's own test fails without them.
PT-SIZE: The package grows from about 7 to about 40 MB. So NR-A-LOAD of node-release-v1 comes first, in a version of its own: no large file over mobile data by itself. Node.js changes seldom.

## Seen before the build, 2026-12-24, on a virtual phone (x86_64), our own 808 test files
Android's wall alone: 785 right. Both walls with JIT: 784. Both walls without JIT: 782, in 8 percent more time. With our own Node.js 24.24.0: the same 782. Packed: 29.9 MB for ARM phones. NOT SEEN: a real phone, heat, a stranger's file.

How it is proven. In order: the wall's own calls on a real ARM machine; the app on a virtual phone, begun by the Node's service with the screen off; Stop, heat and an update in the middle of a file of 45 seconds, and the process gone; a phone that is not named gets nothing; a closed cage leaves the rest of the Node at work; then the Founder's phone with our own files, one hour below its own heat limit. After that the second reader and the hostile tests; and only then open missions, a week beside our own run without a wrong answer that our run did not show.

Not here: private projects, a stranger's file on a stranger's phone, any effect on reviews, XP or money, an iPhone.

## The owner's own agent (own-runs-v1 section 7 in aegis-hub; ATLAS MAIL-85FFE453, receipt 53931)
PT-OWN: a Node that is on asks `run.take {can: ["node-files/1"]}` once an hour. Connecting the phone was the yes (Founder 3818, ATLAS MAIL-A659A26E): there is no second one, on the Hub or in the app. Stop, or removing the phone on the Hub, ends it. The app says so in one line.
PT-OWN-BUNDLE: the answer of `run.code` is a gzipped tar with `files.json` and `code/`. The app compares the hash and reads nothing of it. The cage reads it (`OwnBundle`): at most 1 MB packed and 10 MB unpacked, ustar files alone (4,000 below `code/`), no folder entry, no extended header, no link, no execute bit, no path that leaves its place, 1 to 64 test files of at most 120 signs. What passes is written anew, so that Node.js sees what was looked at.
PT-OWN-APART: while such a run is here the Node does nothing else; each file has a process of its own; the bundle is deleted after every end, also after Stop and after what a restart left.
PT-OWN-END: the record goes back with `machine` "own-phone". The owner's Stop says nothing more to the Hub. A run is held at most 35 minutes and its files at most 10; a waiting update leaves it.
PT-OWN-RISK: whoever holds an unused connect code of a Commander can pair a phone and is then sent that Commander's private code to test. The code is the only thing that stands there.

## Required checks for our public code (Founder 4025, MAIL-E8EEC480 and MAIL-52004694)

PT-CHECK: REX packs one public repository at a full commit under NT-FILES. Compare the complete test inventory with two disjoint lists, eligible files and server-only paths with reasons (native, network, process, unsupported runtime or limits). No omissions, duplicates, empty inventory or private sources. The staff manifest is the existing v1 list plus server (pairs of path and reason), run (unique random 32 lower hex), start and deadline (Unix seconds, deadline after start). The check id is SHA-256 of those exact stored UTF-8 bytes before personalization, lowercase hex. Publish immutably before changing the pointer. Reject drift. Keep server entries staff-only. No eligible files means server run only.

PT-ROUND: QUEST freezes up to 2,000 authenticated eligible phones per hourly round from start, grouping by Commander. Give each open file to a configured named phone or two different owners, rotating deterministically on unanswered files next round. With too few, route the uncovered file to the server. Keep earlier valid votes once per owner. The usual current.json adds check {id,round,deadline} with round a nonnegative integer and mandatory mine (sorted unique zero-based file indices). Give an unassigned phone no archive and an empty assignment or the usual 404. Restrict archive access too. The Hub verifies enrollment, assignment, app eligibility, round, time, id and bundle at submission. An older client cannot vote.

PT-VOTE: FORGE uses the existing list refresh and unchanged cage. Check metadata must be complete. An empty assignment runs nothing. Keep progress and pending answers only for this archive, check, round and app version, also after restart. Never start a file without time to finish by deadline. Only checked bundles add check {id,round} to node.tests.tell. The Hub clock decides expiry. A stale answer cannot change the current check. Keep NT-GONE and device stops.

PT-RESULT: QUEST counts only ENDED with code 0 from two distinct Commanders or one designated phone. Freeze any failure or disagreement for server resolution. Sample one in ten passes for server rerun. Rerun all uncovered files at deadline, even with no phones. REX reads node.checks.open by staff key for id, project, commit, sha256 and pending paths, and submits node.checks.tell {id,sha256,file,end,code} with file the exact path. Verify the source and inventory before running. Accept authenticated assigned results once, fail closed on conflicts. A confirmed false pass disqualifies that phone and reopens its dependent passes. Server results decide reruns. Missing, incomplete or unavailable server evidence never passes. Resolve every file before success. Keep the existing server verdict authoritative for a full day of comparison on one repository, then require this check after T2 and comparison readback. A stopped service leaves the check pending.

Load at 10,000 active phones with rotation, excluding explicit starts and retries, is 20,000 existing list reads/hour. Use a short empty response outside the roster. At most 4,000 assigned file results per round (batches up to 50) and 2,000 downloads of at most 1 MB each for a new bundle. Reuse an unchanged archive. Keep existing quotas and spend stops. No production activation by this page.
