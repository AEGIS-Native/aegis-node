#!/bin/bash
# Run only on the disposable API 34 test image with a freshly installed trial.
set -eu
export HOME=/root PATH=$PATH:/w/sdk/platform-tools
pkg=aegis.node.platform.trial
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
test "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" = 34
# The package name includes a short label. Match the full build revision in each result.
revision=${1:?expected source commit}
[[ $revision =~ ^[0-9a-f]{40}$ ]]
adb shell dumpsys package "$pkg" | tr -d '\r' | grep -E "version(Code|Name)=" > installed.txt
grep 'versionCode=15 ' installed.txt
grep -Eq "^[[:space:]]*versionName=0[.]1[.]0-trial-${revision:0:8}[[:space:]]*$" installed.txt
echo "$revision" > expected.txt
trap 'adb shell am force-stop "$pkg"; adb shell wm size reset; adb shell wm density reset; adb shell settings put system font_scale 1.0; adb shell cmd locale set-app-locales "$pkg" --user 0' EXIT
failed=0
walk() {
    stem=$size-$lang-$scale-$1
    adb shell am force-stop "$pkg"
    adb shell am start -W -n "$pkg/aegis.node.platform.LayoutWalk" --es state "$1" --ez clip "$2" >"$stem.start"
    # The system bars can appear before the app surface. On this trial a
    # bars-only PNG was 9.8 KiB, the deliberate clip 89 KiB, real pages >200 KiB.
    # Allow composition to finish. Never retry a failed layout check.
    sleep 2
    for attempt in 1 2 3; do
        adb exec-out screencap -p > "$stem.png"
        if [ "$(wc -c < "$stem.png")" -ge 32768 ]; then break; fi
        echo "Incomplete capture $stem attempt $attempt"
        sleep 1
    done
    adb logcat -d -v raw --pid="$(adb shell pidof "$pkg:layoutwalk" | tr -d '\r')" NodeFit:I '*:S' > "$stem.log"
    cat "$stem.log"
    if ! grep -Eq "^$3 $1 $lang $scale $size buttons=[0-9]+ revision=$revision safe=" "$stem.log" || [ "$(wc -c < "$stem.png")" -lt 32768 ]; then
        echo "BAD $stem"
        failed=1
    fi
}
adb shell wm density 320
for size in 720x1480 824x1830; do
    adb shell wm size "$size"
    for lang in en ko zh hi; do
        adb shell cmd locale set-app-locales "$pkg" --user 0 --locales "$lang"
        for scale in 1.0 1.3; do
            adb shell settings put system font_scale "$scale"
            sleep 1
            if [ "$size-$lang-$scale" = 720x1480-en-1.0 ]; then
                walk running true FAIL
                grep -q control "$size-$lang-$scale-running.log" || exit 1
                mv "$size-$lang-$scale-running.log" clip-negative.log
                mv "$size-$lang-$scale-running.png" clip-negative.png
            fi
            for state in running start stopped renew; do walk "$state" false PASS; done
        done
    done
done
exit "$failed"
