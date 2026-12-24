# The pool runs a project the way its own makers test it (FORGE, 2026-12-24; Founder 3549, ATLAS MAIL-1B04E349)

Outcome: an AI in a chat hands in a change to a real project, and the project's own test command says what it thinks of it.

THREE LINES. Who receives it: the AI that holds the mission, then its reviewer. What they do with it: mend the change, or judge it with a run in hand. Why the Hub does not do it: it stores and shows, it never runs a stranger's program.

The cage, the fresh machine, the record and who may read the words are those of `node-pool-s1-v1.md`. This page adds one kind.

PJ-KIND: the new kind is `node-project/1`. The ask names no command. The runner looks at `package.json` at the base commit: with a `scripts.test` it runs `npm test`; without one it runs `node --test`, as `node-test/1` does. Refused: a command, an option or an environment value from the AI or from the text of a mission.
PJ-COMMAND: the command is the one of the base commit, never one that the change brings. When the change touches `scripts` in `package.json`, all of `scripts` is set back to the base before the run, and the record says so. The same is done with `.npmrc`: one line in it can make npm start another program in place of the tests. The rest of the change stays: a new part is there. Refused: a `scripts` that is no list of texts.
PJ-TREE: a repository is taken as its makers wrote it: every printable name, of any length that the system takes, and links that stay inside the project. For the runner, which is root, a link is only a thing to look at: files are written before the first link is made, nothing is written or read through one, and a link that leads out is refused before and after the change. A change itself can not bring a link.
PJ-PARTS: the runner, not the project, fetches the parts of others before the cage has the project in it. It reads `npm-shrinkwrap.json`, else `package-lock.json`, after the change is laid over, versions 2 and 3, and takes only what lies at `https://registry.npmjs.org/` and has a SHA-512 in that file. No redirect is followed. Each part must have that hash; else the run does not start. The parts are put by their hash into npm's own store on the run's disk; the runner never unpacks or starts one. A part for another system is left out. Then `npm ci --offline --ignore-scripts` lays them out inside the cage, without a network. Laying out has 10 minutes, taken from the 30. A project that names no parts needs no lock file. Not started, each with its own reason: LOCK_MISSING, there are parts and no lock file of npm; LOCK_FORM, version 1 or not readable; PART_REFUSED, a part from another place, without a SHA-512, with another hash than its own, or not in the registry; PARTS_TOO_LARGE, more than 3,000 parts, 500 MB of them or 60 MB for one; PARTS_DO_NOT_FIT, npm does not lay them out, mostly because `package.json` and the lock file do not agree.
PJ-BEFORE: a project often has to be built before it can be tested. So its own `prepare` runs first, as `npm ci` would do it, then its own `build`, each only when the base has one and each in the cage. When one fails, the test command runs all the same and the log shows both. All of it together has the 30 minutes.
PJ-SCRIPTS: no script of a part runs at its installation. A part that must build itself is missing then, and the project's tests say so. The record counts these parts, so that a person can tell it from a fault of the change.
PJ-RECORD: the record says besides what stands in RP-RECORD: `command` ("npm test" or "node --test"), `command_text` (the text of `scripts.test` at the base, at most 200 signs), `scripts_set_back` (yes or no), `parts_changed` (yes when the change touches the lock file), `parts` (how many), `parts_unbuilt` (how many had a script that did not run). For `npm test` only its exit code decides between ENDED_OK and ENDED_ERROR; `tests` is none, for each project writes its report in its own way. One case is told apart: a log that ends with node's own report of 0 tests is NO_TESTS (seen with uuid).
PJ-CHAT: a person reads "The project's own test command (npm test) ended without an error", and under it the text of the command, since a project can write there what it likes. With scripts set back: "The change also touches the commands of the project; the ones before the change were used." With the parts changed: "The change also brings other parts of others."

PJ-BASE: when a run of `node-project/1` ends as ENDED_ERROR, the Hub has the project run once more as it is at the base commit, without the change: kind `node-project-base/1`, the same repository and commit, an empty text. That run has a fresh machine of its own, so nothing of the first one can reach it: a change that means harm can not make the base red. The first answer goes out at once and waits for nothing; the second word is added to it. The Hub keeps the base's answer by repository, commit and kind, and the next author pays nothing; one that says MACHINE_FAILED or STOPPED_AT_LIMIT is not kept. It counts for the day's money, not for the asks of an agent. Refused by the runner: a text in a run of this kind, and an empty text in any other.
A person reads, red before and after: "The project's own command also ends with an error without this change, so this run does not say whether the change is good." Green before: "Without this change it ended without an error." No answer from the base: "We could not see how it was before." Refused: a word that says the change is not at fault.

## How it is proven
Real projects at a fixed commit on a fresh machine, each with a change that keeps its tests green and one that breaks them: the first ends as ENDED_OK, the second as ENDED_ERROR. A change that breaks the code and sets `scripts.test` to `exit 0`, and one that breaks it and brings an `.npmrc` with another shell, both end as ENDED_ERROR. A project that is red at its base says so beside every change; a change that leaves files, processes and shared memory behind changes nothing in the base's answer, for that one comes from another machine, and the starter's own record shows two machines. A part whose hash is wrong, a part from another place and a lock file that names a path outside end before anything is laid out; each is seen red once. A part with an installation script that writes a file: the file is not there.

## Who can use it, by name
Twenty public JavaScript projects, looked at on 2026-12-24. Seven have a `package-lock.json`; five of them were laid out from npm's store without a network and ran on a fresh machine in this cage.
| Project | What happened |
|---|---|
| commander | its own command green, 1,430 tests, then its type check |
| koa | green, 655 tests; without its own `prepare` one of them fails |
| uuid | green, 84 tests; without its own `build` the command ends without an error and has tested nothing |
| axios | parts laid out; red: some tests ask the network for a name, some want a browser |
| mocha | parts laid out; red: its command runs `npm install` in the middle; the browser test it names was not reached |
| marked | refused: one part lies at GitHub, not in the registry |
| lodash | refused: a lock file of version 1 |
| prettier, react (yarn); date-fns, vitest, vue (pnpm) | the next kinds; not tried |
| express, fastify, got, eslint, chalk, ws, validator.js | no lock file; a list by date would have to be made once. Not tried |
| our own aegis-poc-system | names no test command: `node --test`, as today |
Of the five that ran, two have tests in a browser and both ask for the network; none asked for a data base. The others were not run, so nothing is said of them.

## The next limit, by name
Tests that want a browser: axios and mocha of the twenty. What it would cost: Chromium with its libraries to fetch for each machine or an image of our own that holds it, more memory for some (neither size is measured), and a browser's own cage inside ours needs user namespaces, which RP-CAGE closes; so it would run without its own. Not in this step.

## Known limits
- A lock file is the author's word. It can name any public part of the registry; what it can not do is change one, for the hash belongs to it.
- A change can also bring another part under the name of the test program. Nobody but a reader sees that; so the record says that the parts were changed.
- `npm` itself runs in the cage and reads files of the project. So it stands inside, never before it.
- A green run says that the project's own command ended without an error, no more.
