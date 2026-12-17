#!/usr/bin/env bash
# run_campaign.sh. The overnight campaign: four measurement steps in sequence,
# unattended after the first ten minutes.
#
# Part of the artefact package for the peer substitution experiments against
# com.google.android.mosey (Quick Share AirDrop interoperability).
#
# 1. branch_probe.py, three rounds. Build 39073 added a network-scoping gate on
#    mDNS, a scoped advertiser and an explicit outbound bind, and each one logs a
#    distinct line. This reads the phone's own log and reports which branches the
#    handset takes. Two minutes, and it uses the Mac's Finder as the trigger, so
#    no Apple handset is needed.
# 2. second_handset_suite.py. Every measurement against this handset, as a
#    matched baseline for the second device. YOU MUST BE PRESENT for about eight
#    minutes: phase 3 raises a prompt on the phone and you tap Accept once. Then
#    go to bed.
# 3. window_test.py, quiet arm, cap raised, to find the endpoint's ceiling. The
#    earliest quiet rounds were censored at a 241 s cap; the later unattended
#    run raised the cap to one hour and the endpoint was still bound at it.
# 4. run_all.py, for the port allocation statistics. Every allocation is read
#    from the phone's own log, so a high port cannot hide from it.
#
# Keeps the Mac awake with caffeinate and the phone awake with svc power stayon,
# and restores that setting afterwards. Feeds newlines to anything that asks, so
# nothing blocks. Each step's return code is kept independently, so a failure in
# one does not lose the others.
#
# SAFETY
#   Step 2 puts a consent prompt on the handset's screen and somebody must tap
#   Accept. Steps 1, 3 and 4 measure without offering anything. Every step
#   drives a handset over a cable and expects it to be one you own or hold
#   written authorisation to test.
#
# REQUIREMENTS
#   bash, python3, adb, and caffeinate (optional, macOS). The four scripts it
#   drives must be reachable: branch_probe.py, second_handset_suite.py and
#   run_all.py beside this script, together with heartbeat.py, inbound_ask.py
#   and a payload.jpg. window_test.py lives in ../04_exposure_window and is
#   resolved there automatically; set WINDOW_TEST to override. No root on the
#   laptop.
#
#   Hardware: the Android handset on the cable all night, unlocked, with Quick
#   Share open on Receive, and a Mac.
#
# USAGE
#   bash run_campaign.sh [--no-suite] [--rounds N] [--ceiling S] [--probes N]
#
#     bash run_campaign.sh                   all four steps
#     bash run_campaign.sh --no-suite        skip step 2, the only attended one
#     bash run_campaign.sh --rounds 200      shorter campaign
#     bash run_campaign.sh --no-suite --rounds 200 --ceiling 1800 --probes 3
#
#   --no-suite   skip step 2 and go straight to the long unattended runs. Off by
#                default. Use it when nobody can be present to tap Accept, and
#                accept that the matched single-handset baseline is then missing.
#   --rounds N   rounds for step 4. Default 300, which is a night's work and the
#                sample size the port allocation figures need. Lower it for a
#                shorter run, at the cost of a wider bound on the miss rate.
#   --ceiling S  cap in seconds for step 3's quiet arm. Default 1800. Raise it
#                when the arm keeps hitting the cap, since a capped life is a
#                lower bound and not a measurement.
#   --probes N   rounds for step 1. Default 3, which separates a branch that
#                always fires from one that fires sometimes.
#
# OUTPUT
#   A timestamped folder beside this script holding master.log and one log per
#   step. Each driven script also writes its own result folder alongside, and
#   the closing block lists them and names the four things to look for.

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

DO_SUITE=1
ROUNDS=300
CEILING=1800
PROBES=3
while [ $# -gt 0 ]; do
  case "$1" in
    --no-suite) DO_SUITE=0 ;;
    --rounds)   ROUNDS="$2"; shift ;;
    --ceiling)  CEILING="$2"; shift ;;
    --probes)   PROBES="$2"; shift ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
  shift
done

# window_test.py lives with the exposure-window tools in the artefact layout,
# so it is resolved there first and beside this script second. Set WINDOW_TEST
# in the environment to override both.
WINDOW_TEST="${WINDOW_TEST:-}"
if [ -z "$WINDOW_TEST" ]; then
  if   [ -f "$HERE/../04_exposure_window/window_test.py" ]; then
    WINDOW_TEST="$HERE/../04_exposure_window/window_test.py"
  elif [ -f "$HERE/window_test.py" ]; then
    WINDOW_TEST="$HERE/window_test.py"
  else
    WINDOW_TEST="window_test.py"
  fi
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$HERE/campaign_$STAMP"
mkdir -p "$OUT"
MASTER="$OUT/master.log"

log(){ echo "$@" | tee -a "$MASTER"; }
hr(){ log "======================================================================"; }

hr
log "OVERNIGHT CAMPAIGN   $STAMP"
hr
log "started      $(date)"
log "output       $OUT"
log "suite        $([ "$DO_SUITE" = 1 ] && echo yes || echo skipped)"
log "ceiling cap  ${CEILING}s"
log "campaign     $ROUNDS rounds"
log ""

command -v adb >/dev/null 2>&1 || { log "no adb on PATH. Stopping."; exit 2; }
adb get-state >/dev/null 2>&1 || { log "no phone over adb. Plug it in, unlock it, and run this again."; exit 2; }
log "phone        $(adb shell getprop ro.product.model 2>/dev/null | tr -d '\r')"
log "mosey        $(adb shell dumpsys package com.google.android.mosey 2>/dev/null | awk -F= '/versionCode=/{print "versionCode="$2; exit}' | tr -d '\r')"

# Without stay_on_while_plugged_in the screen locks part way through and every
# later round simply reports no endpoint: data is lost, and nothing is corrupted.
#
# The operator's own value is read and kept BEFORE anything is written, and it
# is that saved value which is restored at the end. An earlier version of this
# script finished with "svc power stayon false", which writes 0 rather than the
# value the operator had, so a handset that started at 2 was silently left at 0.
STAYON_ORIG="$(adb shell settings get global stay_on_while_plugged_in 2>/dev/null | tr -d '\r')"
adb shell svc power stayon usb >/dev/null 2>&1
STAYON="$(adb shell settings get global stay_on_while_plugged_in 2>/dev/null | tr -d '\r')"
if [ -n "${STAYON:-}" ] && [ "${STAYON:-0}" != "0" ] && [ "${STAYON:-0}" != "null" ]; then
  log "phone will stay awake while charging  (stay_on_while_plugged_in=$STAYON)"
  log "             so your 30 minute screen timeout will not fire. Do not unplug."
else
  log "COULD NOT KEEP THE PHONE AWAKE. stay_on_while_plugged_in=${STAYON:-unset}"
  log "             Set it by hand: Developer options -> Stay awake, then rerun."
  log "             Without it the screen locks after 30 minutes and later rounds"
  log "             simply report no endpoint, so data is lost and nothing is"
  log "             corrupted."
fi
BATT="$(adb shell dumpsys battery 2>/dev/null | awk -F': ' '/^  level/{print $2; exit}' | tr -d '\r')"
log "battery      ${BATT:-unknown}%, and it must stay on the cable all night"
CAF=""
command -v caffeinate >/dev/null 2>&1 && CAF="caffeinate -dimsu" && log "the Mac will not sleep"
log ""

log "BEFORE YOU START, on the phone:"
log "   Quick Share open, Receive tapped, left on that screen"
log "   screen timeout as long as it goes"
log "   no other Apple device nearby with an AirDrop sheet open"
log "   the Mac's Ethernet unplugged"
log ""
if [ "$DO_SUITE" = 1 ]; then
  log "STAY FOR ABOUT TEN MINUTES. Step 2 phase 3 puts a prompt on the phone and"
  log "you tap Accept once. After that, go to bed."
  log ""
fi
read -r -p "Press Enter to begin. " _

RC1=0; RC2=0; RC3=0; RC4=0
T0=$(date +%s)

# Each step is piped through `yes ""` so that any prompt is answered and nothing
# blocks overnight, and its return code is taken from PIPESTATUS[1], the python3
# process, rather than from tee at the end of the pipeline.
hr; log "STEP 1 of 4.  Which code paths build 39073 takes.  three minutes"
hr
yes "" | $CAF python3 -u branch_probe.py --rounds "$PROBES" --auto-trigger 2>&1 \
         | tee -a "$MASTER" "$OUT/step1_branch_probe.log" >/dev/null
RC1=${PIPESTATUS[1]}
log "step 1 finished, rc=$RC1, at $(date)"
log ""
sleep 20

if [ "$DO_SUITE" = 1 ]; then
  hr; log "STEP 2 of 4.  The full suite on this handset.  about 20 minutes"
  hr
  log "phase 3 will tell you to tap Accept. That is the only thing you do."
  yes "" | $CAF python3 -u second_handset_suite.py 2>&1 \
           | tee -a "$MASTER" "$OUT/step2_suite.log" >/dev/null
  RC2=${PIPESTATUS[1]}
  log "step 2 finished, rc=$RC2, at $(date)"
  log "you can go to bed now."
  log ""
  sleep 30
fi

hr; log "STEP 3 of 4.  The endpoint's true ceiling, quiet arm, cap ${CEILING}s"
hr
log "nothing touches the endpoint. Everything is read over the cable."
yes "" | $CAF python3 -u "$WINDOW_TEST" --arms quiet --per-arm 2 \
         --max-life "$CEILING" --gap 30 2>&1 \
         | tee -a "$MASTER" "$OUT/step3_ceiling.log" >/dev/null
RC3=${PIPESTATUS[1]}
log "step 3 finished, rc=$RC3, at $(date)"
log ""
sleep 30

hr; log "STEP 4 of 4.  $ROUNDS rounds, for the port allocation statistics"
hr
yes "" | $CAF python3 -u run_all.py --rounds "$ROUNDS" --auto-trigger --gap 25 2>&1 \
         | tee -a "$MASTER" "$OUT/step4_campaign.log" >/dev/null
RC4=${PIPESTATUS[1]}
log "step 4 finished, rc=$RC4, at $(date)"

# Put the operator's own value back. "svc power stayon false" is issued first,
# because it writes 0, and only then is the saved value written over the top.
# Order matters: reversing these two lines is what left handsets at 0.
adb shell svc power stayon false >/dev/null 2>&1
if [ -n "${STAYON_ORIG:-}" ] && [ "${STAYON_ORIG}" != "null" ]; then
  adb shell settings put global stay_on_while_plugged_in "$STAYON_ORIG" >/dev/null 2>&1 \
    && log "" && log "phone's stay-awake setting put back to $STAYON_ORIG"
else
  log ""
  log "phone's stay-awake setting could not be read at the start, so it was"
  log "left disabled. Set it by hand if you had it on: Developer options -> Stay awake."
fi

T1=$(date +%s)
hr
log "ALL DONE.  total $(printf '%dh%02dm' $(( (T1-T0)/3600 )) $(( ((T1-T0)%3600)/60 )))"
hr
log "  step 1 branch probe  rc=$RC1   $OUT/step1_branch_probe.log"
log "  step 2 suite         rc=$RC2   $OUT/step2_suite.log"
log "  step 3 ceiling       rc=$RC3   $OUT/step3_ceiling.log"
log "  step 4 campaign      rc=$RC4   $OUT/step4_campaign.log"
log ""
log "The result folders each script made are alongside this one:"
ls -dt "$HERE"/branch_probe_*.json "$HERE"/handset2_* "$HERE"/window_test_*.json \
       "$HERE"/runall_* 2>/dev/null | head -8 | tee -a "$MASTER"
log ""
log "THE FOUR THINGS TO LOOK FOR IN THE MORNING"
log "  step 1: the marker table. Whether 'hop:tracking-on' appears, which tells"
log "          us this radio reports channel hopping, and whether"
log "          'out:bound-linklocal' appears, which tells us the new outbound"
log "          bind is live on this device."
log "  step 2: phase 3's 'scan matches log', and whether it delivered."
log "  step 3: the quiet 'life' figure. Anything under ${CEILING}s is the real"
log "          ceiling. If it hits the cap, the endpoint outlives half an hour."
log "  step 4: the PORT ALLOCATION block at the end. Whether any port landed"
log "          outside 32700-47000, and the upper bound on the miss rate."
log ""
log "Keep $OUT and the folders listed above with the run record."
