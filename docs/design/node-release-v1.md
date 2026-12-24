# Node release and auto-update, v1 (every platform)

Founder 3484, decision 48240. Linux built it first; Windows and Android use the same manifest and the same rules. A store build of Android updates through the store and skips this.

NR-MANIFEST: One signed file names the newest build of a platform. A node accepts it only when the signature fits a public key built into the node, its number is higher than the last one accepted, and it has not expired.
NR-UPDATE: The node loads a new build in the background, checks size and SHA-256 before anything of it is opened, and switches only when no unit runs. The build before it stays on the disk.
NR-ROLLBACK: A new build has to prove itself. If it does not start or fails its own check, the node goes back to the build before it without a person, and does not try that build again.
NR-STAGED: A new build goes to a small share of the nodes first. A stopped build is neither installed nor kept running.
NR-OWNER: The owner sees the version, and can turn auto-update off. Off means nothing is loaded.

## 1. The file
`release.json`, at most 64 KiB, and `release.sig`: 128 lowercase hex digits, an Ed25519 signature over the bytes `aegis.node.release/v1\n` followed by the exact bytes of `release.json`. The signature is checked BEFORE the file is parsed.

The rules live in one crate without clock, network or files: `node_release`. Linux, Windows and Android call it and hand the values in. `node_release/tests/data/release_vectors.json` holds cases for every other program that writes or checks a release.

| Field | Meaning |
|---|---|
| schema | "aegis.node.release/v1", unknown fields refused |
| seq | whole number, grows with every manifest, also when an older build is offered again |
| issued_at_ms, expires_at_ms | at most 30 days apart. An expired manifest gives no update; the node keeps working. So a manifest is signed again before 30 days, also without a new build |
| platform | "linux-x86_64", "windows-x86_64", "android"; one manifest per platform |
| origin | the Hub this manifest belongs to; a staging manifest never fits the real Hub |
| version | text for people, 1 to 32 characters |
| build_manifest_sha256 | the build identity of decision 47755, the same value as in the Hub's build policy |
| url, sha256, bytes | the one archive; https, on the same origin (the Hub may answer with a redirect); at most 200 MB |
| share_percent | 0 to 100 |
| stopped | up to 64 build_manifest_sha256 that must not be installed |

## 2. The rules in order
1. Ask at start and every 6 hours, spread by chance over one hour. No answer changes nothing.
2. Check the signature against the keys in the program. There are two: the primary signs every release, the reserve only replaces a primary that was lost or stolen. The first file signed by the reserve retires the primary on that node for good. It is accepted whatever its number, because a thief may have used up the numbers. The build it brings carries a new primary and a new reserve. `seq` must be higher than the stored one, or equal with the same bytes.
3. Same build, a stopped build, or a build this computer already went back from: do nothing.
4. Share: the first 4 bytes of SHA-256(node_id, "/", build_manifest_sha256) modulo 100 must be below `share_percent`. Without a node_id: 100 percent only. Windows takes its device slot instead, 32 random bytes of the installation. The share goes above 5 only when a way back from a bad version has been SEEN on that kind of Node: the one before is in use again by itself, or the next version repairs a device that holds the bad one. An update the owner asks for skips the share and the switch, not the rest.
5. Load into a new private folder. Stop at `bytes`. Compare size and SHA-256. Only then unpack. A path outside the folder, a link or a special file refuses the archive.
6. Compare every unpacked file with the package manifest; its hash must be `build_manifest_sha256`.
7. Wait until no unit runs and no result waits to be sent. Take the node's lock. Write "trying BUILD, before it OLD". Move the link in one step.
8. The new build starts, checks its own files, opens the device key, reads the records and gets one status answer from the Hub. Then it writes "good". No network is not a failure: it stays "trying" and tries the status again.
9. Two starts that end without "good" and without that network reason, or a wrong file, key or record: move the link back, remember the build as bad here, tell the owner in one sentence.
   Android can not put an older version back. There the build stays, does no work, and the next release repairs it.
10. Local qualification (47755) runs after "good". FAILED also goes back, once. The older build then works only if its own qualification is still valid.

Records written by a new build must stay readable for the build before it. A change that breaks this needs two releases.

## 3. Stopping a bad build
The Hub's build policy (47755) stops the WORK of a build within a minute. `stopped` and a new manifest stop its SPREAD. A stopped node keeps asking for manifests, so it can get the repair.

## 4. The key
Made and kept outside the Hub, outside every repository and outside the build machines. A release needs one deliberate act with it: `openssl pkeyutl -sign -rawin -inkey KEY -in SIGNED_BYTES`, checked against the vectors. Tests use a key that no released node knows. A program built with the test key refuses the real Hub's address.
ATLAS decided (decision 48240, amended): the key is held by root on the server, with escrow, never on the Hub. Nodes know two keys and accept either. The reserve exists only in escrow and is used only to change keys.

## 5. Android (Founder 3576: "Can the phone app not update by itself?")
The rules of section 2 hold, with what Android does differently:

NR-A-FILE: The one file is the signed app itself. Its SHA-256 is `sha256` AND `build_manifest_sha256`: an app reads its own file and so knows which build it is. No answer (429, 5xx, no net) is "later", 404 is "nothing for this phone"; neither ends anything. The Hub gives `release.json`, `release.sig` and the file only to an enrolled phone that shows its own key (`Authorization: Bearer`); everybody else gets 404. The app follows the one redirect itself, only to the file store, and never sends the key there.
NR-A-WHO: Not the Node asks, but a small job of its own in its own process, given to Android's job service: about every 5 hours, also when the Node is off or has ended with an error, and again after a restart. Android puts such a job off while the phone sleeps deeply; so a Node that is awake for its turn starts it too when more than 5 hours have passed. A version whose Node does not start can still be repaired by the next one. A version whose very process can not start at all can not; that is the one case for a hand. What the screen, the Node and this job all read (the switches, the last answer, a stopped build) lies in one file, `update.json`, written under a lock and moved into place whole; never in Android's shared preferences, which two processes do not see alike.
NR-A-LOAD: On Wi-Fi by itself; on mobile data when the owner presses, or when three days went by without Wi-Fi (nobody is asked). A file above 10 MB (10,000,000 bytes) never comes over mobile data by itself, and "Look for a new version" does not load it there either: one quiet line in Settings names its size, and only a press on that line loads it. No notice, no card. What is lost, on purpose: a phone that never sees Wi-Fi stays on its version, and misses repairs too, until somebody presses. Not under 20 percent battery unless the phone charges, and not without three times the room. Into a private folder; size and SHA-256 before anything opens it. Then the app reads from the file, before Android gets it: the same app name, a HIGHER version code, the same signer as ours. Another one that it really read is a no: said in one line, and that build is not tried again. What it can not read it leaves to Android, which checks all three by itself.
NR-A-YES: One yes: Start (Founder 3580). The words beside Start say that the app keeps itself up to date. Android wants an answer of its own whether this app may install apps: it is asked for once, at the first Start, right after the question about notices, and never again; a phone that was started before there was this question is asked once when the app is opened. After a no the app still looks and says in Details what it found; one quiet line in Settings leads to Android's page. From Android 12 on an app that changes itself needs no further question. Android 10 and 11 always ask, and a newer one may: then a notice "A new version is ready" takes one press. No notice twice for the same version. No card ever.
NR-A-WHEN: Every turn of the Node holds a lock file as long as it lasts. Loading and handing over are two jobs. The second takes the same lock before it hands the file over; if a turn holds it, the job comes back in a few minutes. A file that lies ready goes at once when the newest word no longer offers exactly that build (stopped, or a newer one follows), and the second job looks again after it has the lock. It lets go at every answer of Android that is not "done", above all when Android asks the owner: a question nobody answers must not stop the Node. At the owner's press it takes the lock again. Afterwards Android tells the new app that it was replaced, and the Node goes on as after a restart: same key, same day's records. A Node that had ended by its OWN error, not by the owner's Stop, begins again after an update, once, with the limits it had: else a repair would arrive and lie still.
NR-A-BACK: Android puts no older version back. A build that the Hub has stopped does no work, says so, and waits for the next one. A build that Android refused three times is not tried again.
NR-A-SEE: Settings hold the switch "Update by itself", to turn it off. Details say the version, when it last looked and what it found, and hold "Look for a new version". From "signed and offered" to "runs": 6 hours by itself, 2 minutes at a press; questions after the first Start: none (Android 12 and newer).

How it is proven, on the emulator, with the pair of test keys in a program of ours that knows no release key: version 7 becomes version 8 without a hand, while the Node is on and its day's numbers stay; the same with the Node off; one byte changed; an older number; another signer; expired; a file of the other Hub; cut in the middle of loading; a job running; 10 percent battery; no room; a version whose Node ends at once, repaired by the next. Then once with the real key, on staging, against the Hub.

What the Hub does (its half): for `android` the three addresses `/node/release/android/release.json`, `/node/release/android/release.sig` and `/node/files/android/VERSION/NAME` answer only to `Authorization: Bearer` with the key of an enrolled phone that is not removed (a node key, platform android). No key, a removed one, a key of an agent or of another platform: 404, the same as for an address that does not exist. `cache-control: private, no-store`. Else everything as for the other platforms: exact bytes, one redirect to the file store that lives 15 minutes.

## 6. What this does not give
On a first install the checking script comes from the same website as the program. It relies on HTTPS and a checksum. Only from then on the built-in key protects.
