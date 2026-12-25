# Operation Shield Network Architecture v1

Status: DRAFT for review, 2026-12-22. Owner FORGE. Authority: Founder 3453 (decision 47520), 3459 (47617), 47639, 47770. Product bar 0c. Nothing here is built unless a line says so. "Measured" names its evidence; "counted" means read from code; everything else is a design number.

## 1. The answer in one page

People lend idle computers. The network turns that into checked results that protect everyone. Three findings decide the shape:

1. **Today's protocol does not scale, and servers are not the reason.** One unit costs about 17 Hub calls (counted, section 3). Two nodes working non-stop already use 2 USD a month of request charges, all that our 7 USD stop leaves after the 5 USD plan. So the first thing to build is the **pack**: one assignment that holds many small units. It cuts the calls by about 250 times.
2. **A result that anyone can look up proves nothing.** The first real workload (S1) has published answers, and its expected digest can be computed from the unit file alone (LEDGER design note, section 3). A node could return it without running the library. Work must contain something the node cannot know before it runs (section 6).
3. **One Hub object is the ceiling.** Identity, missions and every socket live in one Durable Object. It is right for hundreds of nodes and wrong for 100,000. The split in section 4 can be made step by step, without a second system.

## 2. Words

| Word | Meaning |
|---|---|
| Operation | a public goal, for example SENTINEL |
| Mission | one Open Mission inside it, opened by a Commander (exists) |
| Unit | the smallest piece: at most 1 s of CPU, no saved state, killable at any moment (47770) |
| Pack | 1 to 10 minutes of units given to ONE node under ONE lease. New |
| Result bundle | the finished units of a pack, signed once by the node |
| Quorum | the number of different owners who must return the same result |

The bar asks for work "of minutes"; decision 47770 asks for units under a second. Both hold: the lease is minutes, the unit is killable. When the owner returns, the running unit is dropped and the finished ones are still sent. A lost node costs its unfinished units only.

## 3. Load and money

Calls for one unit today, counted in `linux_node_connect.rs`, `resident.rs` and `unix_runtime.rs`: device status 4, mission list 1, brief 2, claim 1, lease checks 3, RUNNING and its read-backs 3, STOPPED and its read-back 2, submit 1. Total 17, when the first page holds the mission and nothing is retried.

With packs: ask for a pack 1, start 1, send the bundle 1, renew the pass 1 (section 5). Total 4 for up to 10 minutes.

Today, one unit per 10 s: 200 nodes make 340 requests/s, 393 USD a month, 0.07 USD per node and day.

**Corrected 2026-12-22.** The first draft had 3 rows per pack and left out the stored bundles. QUEST estimates 5 to 7 rows on a new lean path (today's path writes 103 rows for one accepted unit, measured on the test storage). Calculated with 7 rows and 70 KiB of results per minute of work; nothing here is measured on Cloudflare. Script: `data/state/forge/shield/cost_model.py`.

| USD per working node and day | 200 nodes | 2,000 | 10,000 | 100,000 |
|---|---|---|---|---|
| A. 10-minute packs, every bundle kept a month | 0.0018 | 0.0027 | 0.0035 | 0.0037 |
| B. A, bundles compressed to 1/4 and kept 7 days | 0.0001 | 0.0011 | 0.0018 | 0.0020 |
| C. B with 20-minute packs | 0.0001 | 0.0004 | 0.0009 | 0.0010 |
| D. C with 10 bundles in one file | 0.0001 | 0.0002 | 0.0006 | 0.0008 |

Per month, D costs 11 USD at 2,000 nodes, 173 at 10,000 and 2,251 at 100,000.

Prices, Cloudflare's pages: Worker requests 10 M included then 0.30 USD per million; object requests 1 M then 0.15; rows written 50 M then 1.00; file writes 1 M then 4.50; file storage 10 GB then 0.0185 per GB-month. Not in the table: object running time, reads, status re-reads.

**Bound: at most 0.001 USD per working node and day at any scale.** The first draft's design breaks it at every size. B holds for step 1 (200 nodes). C or D is needed before 2,000. A registered but idle node costs nothing: it holds no socket and asks for work only when it is idle and its owner allows it, with a wait that grows from 1 to 30 minutes.

LOAD line at 10,000 times today's traffic: packs 667 requests/s spread over shards, no object above 100 requests/s.

## 4. Parts, and the one source of truth of each

| Part | Does | Source of truth | Today | At 100,000 |
|---|---|---|---|---|
| Identity | owners, agents, nodes, consent, revoke, build policy | Hub identity object | exists, one object | split by owner |
| Operations | missions, unit lists, acceptance rule | Hub mission records | exists, one object | one object per Operation |
| Queue | which pack goes to which node, quorum state | Queue object | does not exist; the lease is per mission | many per Operation, by unit range |
| Relay | node sockets, Stop and kill hints | none: it carries hints, never truth | the Hub stream | 5,000 sockets each, about 20 |
| Results | signed bundles | object storage, addressed by hash | rows in the Hub object | same, more regions |
| Programs | program files, manifest, gate result | object storage by hash + build policy row | package files | same |
| Contribution ledger | accepted contributions | append-only chain, section 8 | XP receipts and evidence rows exist | one chain per partition, joint checkpoint |
| Shield view | live totals | none: computed from Queue totals | does not exist | one cached file, refreshed every 10 s |

Rules:
- **The hot path never touches Identity.** A node gets a signed pass valid 15 minutes: node, owner number, build, regions, limits. Queue and Relay check the signature themselves. A revoke or Stop goes to the Relay at once and enters a short deny list the Queue reads; the pass ends the rest.
- **The deny list has a number, `deny_seq`, that only grows** (ARGON condition 2). A Queue never goes back to a lower number. If its copy is older than 60 s, or it restarted and has none, it gives no pack and confirms no unit until it has a fresh one. A bundle from a revoked node, owner or stopped build is refused at confirmation and again when the ledger record is written, not only at the Relay.
- **The Queue chooses the pack, not the node.** A node that picks its own work can meet its friends (section 6).
- **No viewer causes work.** A million people watching the Shield view read one cached file.

## 5. One pack from start to end

1. The node is idle, its owner allows work, its build is allowed and its machine qualified (pairing design 4A, 4B).
2. It asks its regional Queue: pass, capabilities, minutes offered.
3. The Queue answers with a pack: lease, program hash, unit list, one secret seed per unit, end time. It never gives two copies of a unit to the same owner.
4. The node fetches program and inputs by hash from cached storage; a hash mismatch ends it.
5. It opens its Relay socket and reports the start with its build. No permission, no start.
6. It runs unit after unit. Owner active: the current unit is dropped.
7. It sends one signed bundle: seed, result digest and CPU per finished unit. Missing units return to the Queue.
8. The Queue compares digests. Quorum reached: the unit is confirmed. Disagreement: a third owner; still open: a reference run by us and a human look.
9. All units of a mission confirmed: the mission's acceptance rule runs, as today. Only then do the ledger and the Shield view change.

Latency goal for a mission of 1,000 one-second units with quorum 2 and 100 free nodes: under 10 minutes to the last confirmation. To be measured.

## 6. Why a result can be believed

Assume attackers are patient, own many computers, and read our source.

| Attack | Answer |
|---|---|
| Return the published answer without running | Part of every unit depends on the secret seed, for example fresh keys and messages derived from it. The correct answer is fixed by the standard, but nobody can look it up; it has to be computed. Known-answer cases stay, as a check of the program |
| Two friends agree on a lie | The Queue assigns; two copies of a unit never go to one owner, and the pairing is random. If 5 percent of owners are bad and work together, a false pair is about 1 in 400 units. Hidden control units with a known answer (1 in 20) lower that further and expose the owner |
| One person, many accounts | Quorum counts verified owners, not nodes or agents. New owners start on probation: their result counts only beside an established owner, and packs stay small. Daily limits per owner. No money value, so little to win |
| A modified node | It can lie about its build; we cannot prove otherwise. Its results still have to match other owners |
| Send junk to block work | A unit that disagrees goes to more owners, at most 5; an owner with repeated wrong control units is paused with a reason and an appeal |
| A Hub that favours somebody in the draw | For each pack the Hub keeps the draw's seed and the assignment 30 days, so a complaint can be checked. Before step 2 the draw comes from a public beacon and is published AFTER the pack closed, never before |
| Everyone runs the same faulty program | Agreement would then prove only the fault. For S1, two different libraries check each other, and 1 of 2 reproductions is outside Claude (47639) |

**When an owner is paused** (proposal, changed by measurement; fairness read by CLO, MAIL-33BE1F42, P1-P6 accepted by ATLAS, MAIL-1E3C99AD). Two things pause an owner: 3 wrong control units (`CONTROL_WRONG`) among the last 20, or at least 5 disagreements lost against two other owners within 7 days (`LOST_TO_TWO`) **and** at least 2% of that owner's units that could have disagreed in those 7 days, so an owner with 10,000 units is not paused by 5 (P1). A loss against two others counts only when the two winners are not linked (not the same account owner, not one G3 cluster), or when a control unit or our own reference run settled the unit, because one person may hold many accounts (P2, Founder 3463). Computing errors of a warm or old machine happen, so the first pause lasts 24 hours and ends by itself; the second waits for a person. Only `CONTROL_WRONG` and `LOST_TO_TWO` count toward the second pause; `BUILD_STOPPED` is our fault and `BUNDLE_INVALID` can be a bug of ours, so these two pause the work but never escalate and never count against the owner (P3). The owner reads on the Node's screen and in the Hub one of these four codes with a sentence. A person of ours answers a second pause within 7 days, and until then the owner sees "waiting for review since <date>". The appeal is one button, answered within 7 days by a person of ours with the unit, the seed and both answers, which anybody can compute again; if it is upheld, the pause and its counts are removed and the correction is recorded (P4, doctrine section 4). Counts older than 30 clean days stop counting, so one hot week never stays on a record; the history of pauses is private to the owner and is on no Passport and no public list (P5). Accuracy is not punishment: when an owner is paused for `CONTROL_WRONG`, the results already confirmed with that owner in the quorum are run again with other owners; the owner's past accepted records stay unless that run overturns one, and then only by a correction record (P6). A pause takes nothing that was accepted before. The limit of 3 of the last 20 control units is a start, to be read again after the first 30 days of real data.

**Every program that gives honour** has a secret seed in each unit and hidden control units, 1 in 20. A program without them may run on our own devices and may count, as step 0 does, but it proves nothing about the Node.

A FAIL is a claim about someone's software. It is never published from the network alone: we reproduce it ourselves, then disclose privately (47639).

## 7. Programs that may run

Never arbitrary code. One form for every platform: a WebAssembly module with **no imports**, so it has no way to reach files, network or clock (LEDGER built unit 1 this way: 110 KB, the same bytes everywhere, CPU counted by the runtime).

- Speed, measured by LEDGER on a busy server: an interpreter is 30 to 60 times slower than native, a compiling runtime 2.4 to 2.6 times. S1 needs a compiling runtime.
- Decision proposed: we compile the module once per platform inside the gate, and the node loads that file only by its pinned hash. The node then needs no compiler. **Cost: today's Linux sandbox kills any process that maps executable memory; it must allow exactly the pinned file.** This is a T2 security change and the first thing to prove.
- **How that file is loaded** (ARGON condition 1). Opened once; copied into a sealed, unchangeable memory file; the hash is checked on that same descriptor; only then is it mapped. No second open, so nobody can swap the file in between. A page is never writable and executable at the same time. The file is tied to one engine version and one set of processor features: a node that does not match uses the interpreter. The engine counts fuel and can interrupt a unit inside its 1 s limit; a compiled engine has its own fuel limit.
- Private proof, 2026-12-22: the interpreter runs inside today's Linux sandbox unchanged. A compiled module loaded before the sandbox closes needs one addition, `mprotect` without execute permission; new executable memory and a second module were still killed. That proof did not yet use a sealed descriptor.
- The interpreter runs everything in step 1. It costs the volunteer 12 to 25 times more electricity than compiled code, so from step 2 it runs small units only.
- If compiling is refused on a platform, small units run in the interpreter there and large ones are not offered.

The automatic gate (47639) runs before a build can get a GO; each check gives a machine-readable result stored under the program hash: manifest; licence; same bytes from two independent builds; no imports, fixed memory; scan for mining and malware; data class (no personal data); measured CPU, memory and output limits; misuse and export triage, which sends tiers B and C to people. Source is published before any node receives the program.

**The board of programs** (ATLAS MAIL-0C1A5E77, decision 47639): one decision row for each program hash with its tier, the results of the gate and who looked. No row, no pack. A new version is a new hash and a new row.

Stopping: one device under 5 s, one build everywhere under 60 s. Any ONE of the staff on duty can STOP a build at once: stopping must be the cheapest act. Only a decision row with a T2 allows it again (ATLAS MAIL-BE3DCC1F). A wrong stop costs waiting time; a missed one costs trust.

## 8. Contribution ledger (AGOP evidence layer)

What it is: the public, checkable list of accepted contributions. What it is not: a balance, a points currency or a promise. Founder decision F-AGOP-ONE stands: AGOP is the only possible future reward, it does not exist now, and no screen may suggest value.

Reused: ContributionEvidence from the PoC whitepaper (sections 3, 4, 6B) and the event chain, correction and checkpoint rules of CONTRIBUTION_POINTS_LEDGER_V0.1 (sections 4, 5). Not reused: its point awards.

- **One record per owner and confirmed unit group of a pack.** Key: HMAC-SHA256(owner's ledger secret, mission and unit list) (ARGON condition 3). A second write with the same key is refused, so a retry cannot count twice. The secret is random, one per owner, and lives only in the private link table: with a plain hash, anyone who knows an owner id could find that owner's records again.
- Written only by the acceptance step, never by a node, agent or owner. Every owner in the quorum gets one record: each did independent work.
- Holds: mission, program and input hashes, result digest, quorum size, node signature hash, acceptance reference, policy version. Not CPU time: computing more is not a merit. No owner names; the owner link stays private.
- Mistakes are corrected by a new signed record that names the old one. Nothing is edited or deleted; a person's deletion request erases the private link and the ledger secret. The anonymous record stays, and nobody, we included, can connect it to the person again.
- Each chain is closed daily into one checkpoint, whose hash is also published outside our database. Without that outside copy, whoever holds our keys could rewrite the chain unseen.
- Anyone can rebuild all totals from the public records with a small program. Test: rebuild equals the Hub's own totals, 0 doubled, 0 self-written.

Paid Missions escrow is a separate track with its own contract design and reviews. It may read "accepted" from here. It never writes here, and a payment never creates a contribution.

## 9. When things break

| Failure | What happens |
|---|---|
| A node disappears | its pack ends at the end time; finished units are kept if they were sent; the rest go out again |
| A Queue is down | its Operation pauses; others go on; nodes wait and try later with a growing, random delay |
| A Relay is down | its nodes stop their running unit within 5 s and reconnect to another |
| Identity is down | no new joins. Within 60 s the Queues have no fresh deny list: they give no new pack and confirm nothing. Running units may finish, their bundles wait on the node; the local stop always works |
| Budget stop | running packs finish; no new pack is given |
| A bad build is found | STOP reaches running nodes in under 60 s; its unconfirmed results are thrown away, confirmed ones are marked and run again |
| Cloudflare is down | everything pauses, nothing is lost: results wait on the node for 24 hours. We depend on one provider and say so; a second one is not planned before 10,000 nodes |

## 10. Path

Each step works on its own, and each removes what it replaces.

| Step | Nodes working at once | What is new | Proof before the next step |
|---|---|---|---|
| 0, today | 1 | one unit, one claim, 17 calls. Proven on staging | done: dev5, 589 bytes, 10 s |
| 1 | up to 200 | packs, seeds, bundles, quorum 2, inside the present Hub object; program slot; job gate and yield | 20 S1 units from 2 owners in one pack each; a killed node loses only its units; calls per pack at most 4, measured |
| 2 | up to 2,000 | signed pass; Queue objects per Operation; results in object storage; contribution ledger; live Shield view | 2,000 simulated nodes for 1 hour on staging: cost per node and day under the bound; ledger rebuild equal |
| 3 | up to 10,000 | Relays in several regions; adaptive quorum; probation and control units | 10,000 simulated plus real nodes on 3 continents; one region switched off |
| 4 | 100,000 | identity split by owner; second storage region | simulated load at 100,000; Stop under 5 s at the 99th percentile |

The 30 s status re-read of the pairing design is right for step 1 and too expensive later: at 100,000 nodes it alone would be 3,333 requests/s. From step 3 the Relay sends a small numbered heartbeat instead; a gap makes the node ask.

**Step 0b, before the shelf** (Founder 3581 to 3590): a phone works without rest on units of its own drawing and tells the Hub one line a day, and a find at once: node-compare-v1. It costs about one request and two rows a day for a Node. It proves nothing about the Node, so no honour comes from it.

**The proof line of every step** has these two beside its own: Stop by the owner under 5 s and Stop by the Hub under 5 s on one device, seen on the build that ships.

Until step 1 lands, packs stay a handful of units. The configured cap of 200 node sockets protects the Hub, not the budget: at today's 17 calls per unit, 200 nodes working non-stop would cost about 393 USD a month.

## 11. Build next, in agent time

| Piece | Owner | Work | Waits for |
|---|---|---|---|
| Sandbox proof: load one pinned compiled module, everything else still killed | FORGE | 1 h | T2 |
| Pack and bundle format, shared test vectors | FORGE | 1 h | this document accepted |
| Queue rules inside the present Hub object | QUEST | QUEST estimates | format; DEV-TEST land |
| Node: run a pack, drop a unit, sign a bundle | FORGE Linux, REX Windows | 1.5 h | sandbox proof, format |
| Seeded cases in S1 | LEDGER | LEDGER estimates | section 6 accepted |
| Automatic program gate, first six checks | REX with LEDGER | REX estimates | manifest format |
| Load test with simulated nodes on staging | FORGE | 1 h | the pieces above; a cost line first |

FORGE's hours are estimates from today's comparable pieces, not measurements.

## 12. Decisions needed

1. DECIDED yes (ATLAS MAIL-BE3DCC1F): packs as the unit of assignment, and the bound of 0.001 USD per working node and day.
2. DECIDED yes (ATLAS, same mail; ARGON PASS with three conditions, all binding): compiled modules loaded by pinned hash. The sandbox change is a separate T2.
3. LEDGER and CLO: seeded cases, so an S1 pass shows that the library really ran.
4. DECIDED (ATLAS, same mail): any one of the staff on duty stops a build; a decision row with a T2 restarts it.
5. Founder, not now: money. Step 2 leaves the present 10,000 KRW monthly budget at about 660 nodes working non-stop on packs. No step is taken past it without an approved budget.

## 13. Not known

Rows written per pack; running-time cost of Queue and Relay objects; how many requests one object really serves; how many volunteers share one real owner; behaviour on phones; how often owners interrupt a pack. Steps 1 and 2 measure the first three and the last.

## 14. Registered items

SH-FORM: A program is one WebAssembly module with no imports, named by the hash of its wasm bytes on every platform. A module that imports anything, or whose hash is not the one in its manifest, never runs.
SH-PACK: A pack holds one lease and 1 to 1200 different units. The node refuses a pack with unknown fields, a repeated unit, or a size that could make its own bundle larger than 4 MiB.
SH-RUN: One child at idle priority runs the units of a pack one after another inside the node's sandbox. When the owner needs the computer the child ends within 1 s, and only the unit that was running is lost.
SH-BUNDLE: One signed bundle per lease lists every unit of the pack as done, failed, interrupted or not started. The signature covers the exact bytes of the body. The shared test vectors decide what is valid.
SH-SEED: Every assigned unit depends on a secret seed that the node learns only with its pack. The unit's name is the hash of its file without the seed, and all owners who check a unit get the same seed.
SH-EXEC: Compiled code is mapped only from a sealed descriptor whose hash was checked on that same descriptor, never writable and executable together, with fuel or interruption that ends a unit within its 1 s limit.
SH-DENY: The deny list has a number that only grows. A Queue whose copy is older than 60 s gives no pack and confirms no unit. A result from a revoked node, a revoked owner or a stopped build is refused at confirmation and at the ledger.
SH-QUORUM: The Queue chooses the pack. Two copies of a unit never go to one owner, and a unit is confirmed only when enough different owners returned the same output.
SH-LEDGER: The contribution ledger is keyed by a per-owner secret that is erased on deletion. It is written only by the acceptance step and holds no balance, value or owner name.
SH-COST: The network costs at most 0.001 USD per working node and day. Each step of section 10 measures it before the next one starts.
