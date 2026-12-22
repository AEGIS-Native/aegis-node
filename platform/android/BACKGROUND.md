# Android: when the node works

The node is one foreground service that the owner starts with a tap and stops with a tap, in the app or in the notification. It is not a scheduled job.

1. **Before any work** the app watches the temperature for one minute after its process starts. Then every start of a turn needs: the battery above the owner's limit and the built-in one (stop at 20 percent, again from 30), the phone not hot, enough free memory, no power saver unless the owner allows it, and the cable when the owner chose "Only on the charger". The cable counts, not the charging current: a phone that holds its charge at 80 percent is on the charger.
2. **Checks.** It asks the Hub at once after a job, else after 1, 2, 4 and at most 5 minutes. While something local stands in the way it asks nothing.
3. **What the owner reads** is written by the engine when it happens (`AndroidBackground.terminal`). RUNNING is said only when the worker starts after a claim.
4. **After a restart** of the phone, an update of the app, or when Android ended the process, a node that was working goes on only if its owner turned on "Start again after a restart" (`StartAgain.kt`). It is off until then. Stop stays Stop. Android delivers the restart signal after the first unlock. If Android refuses the start, a notice asks for one tap.
5. **New limits** saved while it works stop the service and start it again with them.

Measured on Android 14 in a virtual phone on 2026-12-22: jobs, update over the installed app, charge held at 90 percent with status "not charging", restart with the choice on and after Stop. Not measured: Android 10 to 13 and 15, a long night of Doze, the process ended by Android.
