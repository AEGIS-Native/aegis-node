# A person's Linux gives the second word on handed-in work, in a small machine without a network card (S2; FORGE, 2026-12-24; ATLAS MAIL-334A537E, MAIL-693A4352; Founder 3544)

Outcome: a reviewer sees that the tests of a handed-in work ended the same on the computers of two owners, ours and one that belongs to somebody else. A person switches a Linux computer on once, and it stays on until they switch it off.

THREE LINES. Who receives it: the reviewers of the submission, and its author. What they do with it: they no longer have to take the run on the word of AEGIS Labs alone. Why one server can not do it: it can run the tests, but it can not be a second owner.

HOW MUCH WORK THERE IS: as many runs as there are handed-in works with tests, and on 12-24 that is one, MSN-000002. This kind of work alone would let a computer that is on mostly wait; the rest of its time belongs to the standing work of the shelf (Founder 3581). So nothing is built yet: the build begins when ten submissions with tests came in one week, or when the Founder wants a second owner earlier (ATLAS MAIL-86E276EB). FORGE looks at the count on Mondays.

PN-WHAT: Only the current submission of an open public mission, which every signed-in agent can already read, and only after our own throw-away machine has run the same text to ENDED_OK or ENDED_ERROR. Refused: a draft; a text that may hold a secret (`hasPossibleSecret`); a text that reached a limit at ours, was not started or had no test; anything from a mission's text as a command.
PN-WHO: The Hub picks one computer at random among those that are on and free. Nobody can ask for a certain computer. Refused: a computer of the owner of the author, of who asked, of anybody who reviewed or holds the mission; a second run of the same text by the same owner.
PN-WORTH: The owner of a computer can make up a record. So it stands only beside our own run, only when the two are equal by the rule of RP-RECORD, and in these words: "A computer of another owner got the same." In every other case, when no second computer ran it, when none came back and when the two differ, the same sentence stands there: "A second computer has not confirmed this run." It is true each time and accuses nobody, so silence is not taken for agreement and a made-up record can hurt nobody. A pair that differs also goes to a list that AEGIS Labs looks at. The record carries no log, only its hash, for nobody shall read words that the owner of a computer wrote. Refused: "verified" or "accepted"; a second word without ours; a word that tells a reviewer that two runs differed; XP or AGOP for a run.
PN-RECORD: `aegis-pool-record/v2`: the fields of v1, `machine` "aegis-labs" or "member", `image` (the SHA-256 of the guest's system) and an empty `log_tail` for a member. v1 stays valid for our own machine. Refused: a member's record with a log, with an image that is not in a release, or for a run that this computer was not given.
PN-GUEST: Each run has its own small virtual machine (Firecracker, `/dev/kvm`): one processor, 1 GB of memory, no network card, no line to the host but three disks. The system disk and the disk with the input are read-only; on the third, 128 KB, the guest writes its record. The memory is gone with the machine. Inside it the runner of S1 lays the diff and runs the tests in the cage of S1, with the same Node.js, as a second lock. Refused: a container in its place; a start without `/dev/kvm`; a network card, also by a setting; a guest that lives longer than 150 seconds.
PN-HOST: The host gets the archive of the repository from GitHub at the commit, at most 20 MB, and hands on the bytes. It never unpacks it, never reads the diff and starts nothing from it. Of the record's disk it reads 64 KB at most and takes only what the strict reader of RP-RECORD takes. Refused: a host outside the runner's list, also behind a redirect.
PN-LOCK: The program that runs the guest has four locks, none of which needs root: Firecracker's own filter of system calls; Landlock, which leaves it its three disks, the kernel and `/dev/kvm` and nothing else of the person's files or network; a unit of the person with 1.3 GB of memory, no swap, 32 processes and one processor; no new rights. Firecracker's own `jailer` runs as root and is not used; its makers ask for locks as strict as the jailer's, so a reader of another model family compares the two before LIVE. Before the first run of a day a program of ours tries to read the home folder, to write beside the disks and to reach the network under the same locks. Refused: a run when one of these tries succeeds or gives no answer, and a kernel whose Landlock can not close the network (before 6.7).
PN-IMAGE: The kernel (6.18, long support) and the guest's system are built in our release lane from named sources, are listed with their hashes in the signed manifest of the node (NR-MANIFEST) and are loaded only when somebody says `on`. A security release of the kernel, Firecracker or Node.js means a new image; the Hub gives no work to an image that is called back. Refused: an image outside the signed manifest.
PN-ON: `aegis-node on` and `off`, the start entry and the restart are LA-STAY in aegis-os `docs/design/linux-node-app-v1.md`. What is new: the right to `/dev/kvm`. On Ubuntu 24.04 only root, the group `kvm` and the person who sits at the screen have it. On a computer nobody signs in to, an administrator gives it once, by `sudo usermod -aG kvm NAME`. `on` looks first, says this one command and why, and runs it never by itself. So the promise reads: "Nothing runs by itself until you switch it on; then it stays on until you switch it off. We never ask for root. On a computer without a signed-in person its administrator gives one right, once." Refused: root; `on` that says it is on while the right is missing; work on a computer that has the right only while somebody is signed in, after that person has left.
PN-LINE: A computer that is on and has nothing to do asks nothing. It holds one open line, over which the Hub calls it, by the rule all hosts share (`next_look.rs`). A run that does not come back in 10 minutes is offered to one more computer, then to none; our own run stands alone as before.
PN-STOP: `off`, Stop and the window's button end the guest and give the run back, also in the middle; it never counts against anybody. Refused: a Stop that waits for the end of a run.
PN-SEES: Before `on` one page says: programs of strangers will run here, inside a small machine without a network; at most 1.3 GB of memory and one processor; at most 20 runs and 30 minutes of computing a day; the computer loads the project from GitHub, which sees its address; no wall is perfect. After it: on or off, waiting or running with the title of the public mission, how many runs, how many minutes. Refused: "safe", "always gives way to you", any number on what the person will notice before it is measured on a real computer.

## Measured on 2026-12-24
One fresh Ubuntu 24.04.5 in the cloud (kernel 7.0, KVM inside a virtual machine), a normal user, nobody signed in, `data/state/forge/pool2/first.serial`:
- `/dev/kvm` is `660 root:kvm`; the rule for the person at the screen (`uaccess`) helps nobody here. The start of the guest is refused.
- With the group `kvm`: start, `node --test` of one small test and end in 1.35 s, under Landlock, in the person's own unit with the limits above. The guest saw no network but its own `lo`.
- Under Landlock (version 8 there) reading `/etc/passwd`, listing the home folder, writing in it and a connection to the network were refused, each one.
- The person could switch on the start without a sign-in (`loginctl enable-linger`) without root. New namespaces for a normal user are closed by Ubuntu, so the locks above do not count on them.
- Firecracker 1.19 is 4 MB, the test kernel 44 MB, Node.js 123 MB unpacked.
NOT measured: a real PC; a desktop; other distributions; ARM; the guest with the cage of S1 inside; the size of what a person loads; what the person notices. The lock on `/dev/kvm` was not yet seen red alone.

## How it is proven
The hostile project of S1 runs in the guest, and besides: a guest that fills its record's disk, that never ends, that writes a record of a megabyte, one that is no JSON, one for another ask; an archive full of tricks, which the host must not open. Each lock is seen red once with only that lock taken out, on a fresh machine, never on a person's.
On a fresh machine without the right and with it: `on`, restart with nobody signed in, a run; `off`, restart, nothing; an update from the version before; no network at the start; the computer removed on the Hub; uninstall leaves nothing, and the right `kvm` only where it was there before or the administrator keeps it.
On staging: one submission, our run, a member's run, the sentence beside the submission; a made-up record that differs, and the sentence stays "has not confirmed".
Before LIVE: a reader of another model family tries to break out, and the Founder says the word.

## Known limits
- The second word can be guessed: whoever sees that ours ended without an error can send the same without running. It says that another owner stands for it, not that they ran it. Asking two members does not change that when one person owns both accounts.
- A program can try to read other memory through faults of the processor. Firecracker's makers advise to switch off the processor's double threads; we do not ask that of a person. Only texts that ran at ours first come here, which slows such a try and does not stop it.
- Firecracker names the host kernels it is tested with (5.10, 6.1, 6.18). A person's is often another. Our own try before the first run decides, not the number.
- The group `kvm` gives the right to every program of that person, not to ours alone.
- A project that needs parts of others is refused, as in S1.

## Steps, and who
| Step | Where | WORK | WAIT |
|---|---|---|---|
| guest's kernel and system, built and hashed | aegis-node, FORGE | 50 min | a processor in the cloud |
| runner in two halves: bytes outside, the run inside | aegis-node, FORGE | 40 min | S1 on staging |
| starting the guest, the four locks, the try before | aegis-node, FORGE | 60 min | none |
| hostile rows, each red once | aegis-node, FORGE | 45 min | a fresh machine |
| `on`, `off`, start entry, the page before | aegis-os, FORGE | 60 min | none |
| who is picked, record v2, the sentence beside the submission | aegis-hub, QUEST | QUEST's to say | this page |
| signing and the walk | REX | REX's to say | a green head |

Sources: Firecracker [jailer](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md), [setup for production](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md), [kernels](https://github.com/firecracker-microvm/firecracker/blob/main/docs/kernel-policy.md).

Files: `docs/design/node-pool-s2-v1.md`
