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

## 5. What this does not give
On a first install the checking script comes from the same website as the program. It relies on HTTPS and a checksum. Only from then on the built-in key protects.
