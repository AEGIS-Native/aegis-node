# SEE: a phone opens a page and says what stood there, and when (FORGE, 2026-12-24; Founder 3551, ATLAS MAIL-4E65F7F9)

Outcome: whoever builds a public page reads how it really comes up on a phone in somebody's hand: what stood there after how long, what did not load, and a picture.

Status: page for the build. Step 0 below decides the shape before anything else is built; what stands under "Not yet seen" is a guess until then.

Files: `docs/design/phone-see-v1.md`, `platform/android/app/src/main/AndroidManifest.xml`, `platform/android/app/src/main/kotlin/aegis/node/platform/See.kt`, `platform/android/app/src/main/kotlin/aegis/node/platform/SeeRecord.kt`, `platform/android/app/src/test/`

THREE LINES. Who receives it: the people who build the page; first QUEST and ARGON, for our own Hub. What they do with it: mend what is slow or missing on that phone. Why the Hub can not do it: on 2026-12-24 our server had Open Missions whole in 0.35 to 0.44 s, and the Founder's phone showed parts of it for seconds. The chip, the carrier and the distance are in no server.

## The rules
PS-ASK: a run is a kind of its own, `see-page/1`, and names one address. The address is https, and its host stands in a list inside the app: at first the Hub alone (in a trial build the staging Hub). The list grows only with a new version of the app, and only by a maker who asked for it; so a Hub that somebody took over can not send phones anywhere else. Refused: another host, a port, a name with a password in it, an address longer than 500 signs, a word about what to press or to type.
PS-WINDOW: the page opens in a window that nobody sees, on a display that exists only in the app's memory and has the phone's own size and density. The person's screen shows nothing of it and can never be in the picture. The window is really drawn: a page that is only loaded and not shown is told so by the browser and waits with its drawing, and every time measured on it would be false. When the window can not be drawn, the run ends as NOT_SEEN and gives no time.
PS-CLEAN: the page runs in a process of its own with a data folder of its own, which is deleted before and after each run: no cookie, no sign-in, nothing kept from the visit before, and nothing of the person's browser. Refused by the window: place, camera, microphone, files, downloads, a second window, an app that the page wants to open, a certificate that is not good. The page gets no way to call the app. The main page may move at most three times and only inside the list.
PS-TIME: the times come from what is drawn, not from what the page says about itself. They count from the moment the address is given to the browser. `first_ms`: the first picture that is not one plain color. `stood_ms`: the last change of the picture before 2 seconds without one. Changes under one in a hundred of the picture do not count, so a blinking sign does not matter; a page that still moves after 30 seconds is `still_moving`, with no `stood_ms`. The browser is warm, and its store is empty: the first visit of a stranger. One visit is one number, so nobody writes "the page takes 2 s" from one run.
PS-RECORD: a run ends in one record: `v` "aegis-see-record/1", `ask_id`, the address asked and the one it ended at, `outcome` (SEEN, NOT_REACHED, NOT_SEEN, LEFT_THE_LIST, STOPPED_BY_OWNER, STOPPED_AT_LIMIT), the HTTP status, `first_ms`, `stood_ms`, `still_moving`, at most 20 addresses that did not load, each with its reason and cut at its question mark, bytes received, the phone's maker, model and Android version, the version of the browser, the size of the window, "Wi-Fi" or "mobile data", whether the person was using the phone, and the picture's SHA-256. The picture is of the first screen, at most 400 KB. Not in it: a name, an account, a place, the carrier's name, the phone's own address on the net, any identifier of the phone.
PS-ASKED-FIRST: before the first run of this kind the person reads, in the app: "Your phone may open public pages of AEGIS and tell us how fast they came. The page sees your internet address, like every page you open. At most 20 MB a day on mobile data." One switch, and once on it stays on (Founder 3544). A setting allows Wi-Fi only.
PS-GIVES-WAY: the rules of every work on the phone hold (battery, heat, Stop). One page at a time, never beside another job, at most 45 seconds and 10 MB. Stop takes the window away at once. A run waits while the screen is off, if step 0 shows that nothing is drawn then.
PS-ANSWER: the record and the picture go to who asked, and to nobody else. They are shown as "seen on one phone", with its model. They are evidence and no verdict: a slow phone does not fail a mission.

## Where ATLAS's page is still wrong, by reading
- "On his phone first" was partly a person who was signed in: the Hub's own tabs and lists of a Commander. SEE signs in nowhere, so it sees what a visitor sees and misses that class. For our own Hub the Hub's own tab measures it (QUEST's half), on every phone, also the iPhone. SEE is worth most where that is not possible: when a page does not come at all, or looks wrong.
- It is the engine of Chrome, not the person's Chrome: the same drawing, no Samsung browser, no bar at the top. A fault of another browser stays unseen.
- One phone is no country. A number for "how fast is it in Korea" needs several phones, and says how many.

## Order
0. On REX's emulator, before the rest: does a page on a display in memory draw while the app is in the background, does the page itself say "visible", and what happens with the screen off? If it does not draw, the shape falls, and SEE works only while the app is open.
1. The window, the times and the record, started by a trial build itself. 2. QUEST: how a run comes to a phone and how record and picture go back. 3. The switch and its words (ARGON looks at them). 4. The Founder's phone sees the Hub.

## How it is proven
A page of ours that draws its parts after 1, 3 and 6 seconds: `first_ms` and `stood_ms` are true within 0.3 s, against a video of the emulator. A page with one picture that is not there: named. A page that turns for ever: `still_moving`. An address outside the list, a page that leads there, a page that opens a second window, asks for the place or starts a download: each refused, each seen red once with its lock out. A page that stores a cookie: gone at the next visit. The person's screen in the picture: impossible to find, tried with an app open over it. Stop in the middle: the window is gone within a second. Then the Hub's Open Missions on a real phone, beside our server's number.

## Known limits
- The picture of a public page can hold what the page writes for this visitor, for example the city it guesses from the internet address. So the pages of a host are looked at for that before it joins the list, our own Hub's too.
- Asking one phone for a picture of a page is a visit like any other. Many phones at one page in one minute would be an attack; the list and one visit per ask keep it away, and the Hub counts asks by host.
- The times hold the phone's load at that moment. "The person was using it" is said, not measured out.

## Not yet seen
That a display in memory needs no permission and draws from a service: it is the way Flutter shows a browser inside an app that is open; nobody has seen it from our service. What a phone does with it when the screen is off differs by version of Android. Both are step 0.
