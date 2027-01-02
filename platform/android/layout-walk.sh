#!/bin/bash
# Run only on the disposable API 34 test image with a freshly installed trial.
set -eu
export HOME=/root PATH=$PATH:/w/sdk/platform-tools
pkg=aegis.node.platform.trial
revision=${1:?expected source commit}
[[ $revision =~ ^[0-9a-f]{40}$ ]] || exit 2
shift
expected=71
sizes=(824x1830 720x1480)
states=(running start stopped renew)
mode=all
if (( $# )); then
    [[ $1 == --short-016 ]] || exit 2
    shift
    expected=9
    sizes=(720x1480)
    states=(running)
    case "$#:${1-}" in
        0:) ;;
        1:--list) mode=list ;;
        2:--case|2:--verify) mode=${1#--}; [[ -n $2 ]] || exit 2 ;;
        *) echo "Usage: $0 REVISION [--short-016 [--list | --case NAME | --verify DIR]]" >&2; exit 2 ;;
    esac
fi

# Generate the same ordered plan for listing, launching and collecting batches.
names=()
plan=()
add() {
    local name=$size-$lang-$scale-$1
    if [[ $2 == true ]]; then name=clip-negative; fi
    names+=("$name")
    plan+=("$size $lang $scale $1 $2 $3")
}
for size in "${sizes[@]}"; do
    for lang in ko en zh hi; do
        for scale in 1.0 1.3; do
            if [[ $size-$lang-$scale == 824x1830-ko-1.0 ]]; then
                for state in sample older arrival return guide fits; do add "$state" false PASS; done
            fi
            if [[ $size-$lang-$scale == 720x1480-en-1.0 ]]; then add running true FAIL; fi
            for state in "${states[@]}"; do add "$state" false PASS; done
        done
    done
done
(( ${#names[@]} == expected )) || exit 1
if [[ $mode == list ]]; then printf '%s\n' "${names[@]}"; exit 0; fi

select_case() {
    local i
    for i in "${!names[@]}"; do
        if [[ $1 == "${names[i]}" ]]; then
            stem=$1
            read -r size lang scale state clip verdict <<< "${plan[i]}"
            return 0
        fi
    done
    echo "Unknown case: $1" >&2
    return 2
}
valid_pair() {
    local base=$1 line
    [[ -f $base.log && -f $base.png && $(wc -c < "$base.png") -ge 32768 ]] || return 1
    line=$(grep -E '^(PASS|FAIL) ' "$base.log") || return 1
    [[ $line != *$'\n'* && $line == "$verdict $state $lang $scale $size "* ]] || return 1
    local prefix="$verdict $state $lang $scale $size "
    [[ ${line#"$prefix"} =~ ^buttons=[0-9]+\ revision=$revision\ safe= ]] || return 1
    [[ $clip == false || $line =~ control[0-9]+ ]]
}

# One fresh subdirectory per batch. Never merge by filename (would hide retries).
if [[ $mode == verify ]]; then
    shopt -s nullglob dotglob
    [[ -d $2 ]] || exit 1
    batches=("$2"/*)
    invalid=0
    seen=()
    for dir in "${batches[@]}"; do
        if [[ ! -d $dir || -L $dir ]]; then echo "BAD $dir" >&2; invalid=1; continue; fi
        logs=("$dir"/*.log)
        pictures=("$dir"/*.png)
        if (( ${#logs[@]} != 1 || ${#pictures[@]} != 1 )); then
            echo "BAD $dir" >&2
            invalid=1
            continue
        fi
        base=${logs[0]%.log}
        if ! select_case "${base##*/}" ||
           [[ -L $base.log || -L $base.png ]] || ! valid_pair "$base"; then
            echo "BAD $base" >&2
            invalid=1
            continue
        fi
        [[ " ${seen[*]} " != *" $stem "* ]] || { echo "Duplicate $stem" >&2; invalid=1; continue; }
        seen+=("$stem")
    done
    echo "Verified ${#seen[@]}/$expected revision=$revision"
    (( invalid == 0 && ${#seen[@]} == expected )) || exit 1
    exit 0
fi
if [[ $mode == case ]]; then
    select_case "$2"
    names=("$stem")
    expected=1
    [[ ! -e $stem.log && ! -e $stem.png && ! -e $stem.start ]] || exit 1
fi
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
test "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" = 34
adb shell dumpsys package "$pkg" | tr -d '\r' | grep -E "version(Code|Name)=" > installed.txt
grep 'versionCode=16 ' installed.txt
grep -Eq "^[[:space:]]*versionName=0[.]1[.]0-trial-${revision:0:8}[[:space:]]*$" installed.txt
echo "$revision" > expected.txt
trap 'adb shell am force-stop "$pkg"; adb shell wm size reset; adb shell wm density reset; adb shell settings put system font_scale 1.0; adb shell cmd locale set-app-locales "$pkg" --user 0' EXIT
failed=0
results=0
walk() {
    adb shell am force-stop "$pkg"
    adb shell am start -W -n "$pkg/aegis.node.platform.LayoutWalk" --es state "$1" --ez clip "$2" >"$stem.start"
    # The system bars can appear before the app surface. On this trial a
    # bars-only PNG was 9.8 KiB, the deliberate clip 89 KiB, real pages >200 KiB.
    # Allow composition to finish. Never retry a failed layout check.
    # Wait for this cold process to finish its one check before capturing.
    # No second launch, and a FAIL ends the wait just as a PASS does.
    pid=$(adb shell pidof "$pkg:layoutwalk" | tr -d '\r')
    [[ $pid =~ ^[0-9]+$ ]] || exit 1
    for tick in {1..20}; do
        adb logcat -d -v raw --pid="$pid" NodeFit:I '*:S' > "$stem.log"
        if grep -Eq "^(PASS|FAIL) $1 " "$stem.log"; then break; fi
        sleep 1
    done
    sleep 1
    for attempt in 1 2 3; do
        adb exec-out screencap -p > "$stem.png"
        if [ "$(wc -c < "$stem.png")" -ge 32768 ]; then break; fi
        echo "Incomplete capture $stem attempt $attempt"
        sleep 1
    done
    cat "$stem.log"
    if valid_pair "$stem"; then
        results=$((results + 1))
    else
        echo "BAD $stem"
        failed=1
    fi
}
adb shell wm density 320
previous_size= previous_lang= previous_scale=
for name in "${names[@]}"; do
    if [[ $mode != case ]]; then select_case "$name"; fi
    if [[ $size != "$previous_size" ]]; then adb shell wm size "$size"; fi
    if [[ $size-$lang != "$previous_lang" ]]; then
        adb shell cmd locale set-app-locales "$pkg" --user 0 --locales "$lang"
    fi
    if [[ $size-$lang-$scale != "$previous_scale" ]]; then
        adb shell settings put system font_scale "$scale"
        sleep 1
    fi
    previous_size=$size previous_lang=$size-$lang previous_scale=$size-$lang-$scale
    walk "$state" "$clip"
done
if (( results != expected )); then
    echo "Expected $expected valid results, got $results" >&2
    exit 1
fi
exit "$failed"
