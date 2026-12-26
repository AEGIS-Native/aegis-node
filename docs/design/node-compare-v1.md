# A phone that never rests: the loop and its first work, COMPARE (v1)

Status: FORGE, 2026-12-24, for version 8 of the phone. Authority: Founder 3580 to 3590. What stands on the shelf and in which order: the staff page NODE_NONSTOP_V1. What the network becomes: shield-network-architecture-v1.

## 1. The loop

A Node that is on begins the next unit when one ends: no pause between two units but the owner's limits. The Hub is asked as before (after 1, 2, 4, then every 5 minutes); a mission's own need goes first, then the daily look at a page. What was a rest between two questions is now work. Without the net it works on, and the line of the day goes when the net is back. It does not work when the Hub called this version back, when the phone's first check has not passed, when the Hub says that this Node was removed, or when nothing of worth is left; then it says so and rests.

## 2. One unit

A unit is 32 random bytes of the phone's own drawing (from the system, never from a clock) and one of six targets: ML-KEM-512, 768, 1024 and ML-DSA-44, 65, 87. From the bytes the program makes fresh keys, messages and broken inputs: 16 cases of ML-KEM or 2 of ML-DSA. Three independent libraries compute the same unit, one after another, each in the program slot (no imports, fixed memory, fuel). The field `fresh_hash` of the three answers must be the same. The rest of an answer holds the library's name and is never compared. A unit counts only when all three came to their end with one fresh case, no trap and no unsupported operation, and agree.

Measured on our server, 2026-12-24, processor time of one program for one unit of 32 or 8 cases: ML-KEM 110 to 330 ms, ML-DSA 100 to 560 ms; opening a program under 50 ms; 1.4 MB of memory. No phone has been measured.

## 3. When they do not agree

The phone computes the same unit a second time from the beginning. Different answers in the two rounds: the phone itself miscounted; that is counted as `odd`, and three in a day end the work until the next day, with a sentence. Only two finished answers that differ are a difference. When a library ends without an answer (a trap, no fuel left, no memory) that says nothing about the others: with fewer than two finished answers, or two that agree, the unit is dropped, the child ends, and it is trouble as below, never a find. The same three answers twice: a FIND. It goes to the Hub at once with target, seed and the three answers, again at each turn until the Hub has taken it, and is kept through a restart. Two of three against one is a hint which library is at fault, no proof. We run it again on our own machine, then tell the makers privately. The screen says only that a difference was found and is being checked by AEGIS Labs: no library, no seed. Three finds in a day end the work until the next day like three `odd` ones: a phone that finds so much is looked at first.

A child that cannot start or ends without a unit is trouble of the phone or of ours, no result: the work rests 10 minutes, then an hour each time until a unit is finished, and the screen says that the check could not run.

## 4. The end is written before the beginning

100 million cases of ML-KEM and 10 million of ML-DSA, for a size and a set of three program files, all Nodes together. After N cases without a fault, a fault that random cases meet is rarer than 3 in N with 95 percent confidence; more of the same tells little. The Hub adds the lines and answers with the targets that are done; a phone that reached the number alone stops too. A new version of a library is a new target. Never a unit to look busy.

## 5. Child, heat, stop

One child process with the limits every child has: no new privileges, processor time, at most 60 seconds, 64 MiB watched by the parent, ended with its parent. It opens the three programs of a family, then computes units until its time is nearly over, and ends by itself. After each unit it writes one line to its pipe; the parent reads nothing else and believes no line of another form. Speed: the parent sends the share of time (100, 50 or 25 percent) through the pipe that exists already; after each program the child rests as long as that share asks. The battery's temperature alone decides: full below 40.0, half from 40.0, a quarter from 43.0, stop at 45.0. Our choice; no source for phones was found. The system's own word (status 2 a quarter, 3 stop) still counts when it is stricter. Stop, heat, the battery floor and a call back end the child at once, also in the middle of a program; that unit is lost and nothing else. Measured goal: under 5 seconds from the press to no process.

The owner's daily limit, when there is one, counts this work.

## 6. What leaves the phone

For each day one line to the Hub, with the Node's own credential: version of the app, hash of the set of programs, and for each target the cases and the odd ones. And a FIND. While the Hub has ended this work, the phone asks once a day with a line without counts whether it goes on. The line of the day that runs is told after the first minute of work, then when the Hub's `again_s` wants it again (three hours when it says nothing; never under 15 minutes or over a day), and when a person opens the app, at most every ten minutes; the later line takes the place of the earlier one, and the last word comes when the day is over. So the mission's page on the Hub shows what the phone shows (Founder 3596). The Hub's answer names the Open Mission that this work belongs to: number, title and the path of its page; the phone shows them and opens that page of its own Hub, nothing else. No list of units, no temperature, no battery, no time of day. The counts are the Node's own word: they are shown as counted, never as proven, and no honour comes from them. That begins with packs, seeds and hidden control units.

## 7. The screen

"At work" means that a unit is being computed. The line: "Checks post-quantum cryptography: 48,210 cases today, all agree." The shield turns as at work while units are being finished and as in waiting when none came for 20 seconds; its form and its motion are not changed in version 8. Under it: "For mission MSN-000123: its title", with a link. That mission counts as one of the month from the moment the Hub took cases for it. The work is seen also while the net is away. Heat, battery, a call back and every limit of the owner stand before it. Resting has its true reason beside it.

## 8. The words beside Start

SUPERSEDED for the screen (Founder 3678, CLO MAIL-CAD14AA3, MAIL-9B800B50, MAIL-7BDBA6A7; in aegis-node main from ed22e6b3): there is no switch and no second press. The words are two sentences above Start and four lines behind "Read all", written in phone-tests-v1 (PT-ONE-YES) and kept in the app's strings `card_start_1`, `card_start_2`, `sentence_ready`, `sentence_ready_charging`. A yes is given once: a Node that is on contributes, Stop ends everything. The number of the words (START_TEXT, 2 today) goes up when they say something new, and then its owner reads them and presses Start under them; it was not raised for the Founder's own phone, which shows the new words as text and is asked nothing.

What leaves the phone is what line 2 of those words says: results, app version, the limits its owner set, kind of phone (the word Android that pairing tells), heat and battery level. Every request that the app makes itself carries a bare User-Agent, "AEGIS-Node/<version>": no phone model and no Android version (CLO MAIL-7BDBA6A7). The one page of the Hub that the phone opens for its look is a page of a browser: the browser's own User-Agent, the time, the screen size and the speed of the network are counted there, and Privacy names it ("How the Hub measures its own pages"). The picture and the record of that look stay on the phone (SeeLooks). A day with a find or a miscount never says that all agree.

## 9. How it is proven

A walk build with a planted fault (a seed whose first byte is 0 changes the third answer) and a planted miscount (first byte 1, first round only); neither exists in a build for people.
1. Six targets, thousands of units, all agree; the counts on the screen are the lines of the child.
2. The planted fault: found, computed twice, one report with the right seed, once; also after the app was killed before the report, and without the net.
3. The planted miscount: odd, no report; three of them: rest until the next day.
4. Stop in the middle of the longest unit: no process after 5 seconds. Heat 40, 43, 45: the measured share of the processor is half, a quarter, none.
5. Screen off for 30 minutes on battery: units at the same speed; percent an hour and temperature written down, on a real phone.
6. The day changes, the number is reached, the version is called back: it rests with the true sentence.
7. The bytes that left the phone in one day of the loop.
8. A Node that is on and within its limits: a unit runs at least 95 percent of the time, and the first one begins within 60 seconds after the first check.
9. The number on the mission's page is the phone's number of the moment it was told.

## 10. Registered items

NC-LOOP: A Node that is on and allowed to work begins the next unit when one ends. It rests only by the owner's limits, Stop, a call back, or because nothing of worth is left, and says which.
NC-AGREE: A unit counts only when three independent libraries finished it and their `fresh_hash` is the same. A difference is computed a second time before it is called one.
NC-FIND: A difference that comes twice reaches the Hub once, with its seed, also after a restart or a time without net. The screen names no library.
NC-END: Every target has its number written before it starts, and leaves when it is reached.
NC-HEAT: Below 40.0 degrees of the battery full speed, half from 40.0, a quarter from 43.0, none from 45.0; the system's own word counts when it is stricter.
NC-WORD: What the Node counted itself is shown as counted, never as proven, and earns nothing.

## 11. Automatic pickup (Founder 3969–3975, supersedes the order in section 1)

NC-JOBS: Between foreground turns give the owner's run first place. Refresh authenticated node.work.note jobs and the test bundle every 30 minutes while eligible, including after 401/404. A new supported mission id or test bundle goes first. Rotate finite jobs at child boundaries. Empty jobs means rest. Ignore unsupported programs and kinds. COMPARE fills gaps only until a runnable codes job arrives, then retires across restarts. Preserve limits, first check, start words, recall and Stop.

NC-CODES: Use only the bundled slot/1 constant-weight program by digest and the existing monitored child. Accept 1–20 bounded cells per codes job. Count completed units by UTC day and cell, up to 6,000,000 each. Persist the best improvement per cell pending a Hub answer (at most 20). A repeated code is harmless. No more than eight code notes per UTC day. Hub checks the words, an agent submits a find to the mission, independent review precedes acceptance and World credit to the Commander. A public name requires the Commander’s explicit consent. External sending requires separate approval. No automatic external submission.

NC-SCREEN: Name the mission taken, the current job and who uses the result. Show separate daily counts in English and Korean. On staging start with COMPARE, open a new codes mission without touching the phone, observe the name and the first completed unit within one hour and check the Hub receipt. Then close the mission, restart and verify no return to COMPARE.
