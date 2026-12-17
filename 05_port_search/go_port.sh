#!/usr/bin/env bash
# Runs the unprivileged network search for the target's sharing port alongside
# the device-side ground truth, and compares the two.
#
# Method:
#   Two measurements run side by side for the same five minutes. hunt.py sweeps
#   for the listening port from the ordinary Wi-Fi network with no privileges
#   on the target and no cable; a background loop reads the true port from the
#   target over USB, polling once a second and appending "<epoch seconds>
#   <port>" to truth.txt whenever the value changes. Both sides carry Unix
#   timestamps, so the sweep record and the socket's real lifetime can be
#   aligned to the second afterwards rather than compared by hand. Comparing
#   them determines whether the port is discoverable without a cable and
#   without root.
#
#   Both outcomes are results. A correctly parameterised sweep that cannot find
#   the port is a measured bound on reachability, not a failed run, and PART 5
#   says so. What it distinguishes from that, and must not be confused with it,
#   is a run in which hardly any sweep completed: that one says nothing either
#   way and has to be repeated.
#
#   Sweep parameters matter here, and runs made with different ones are not
#   comparable. The target does not refuse connections to closed ports, it
#   drops them silently, so each batch of connection attempts runs to its full
#   timeout and a pass costs the number of batches times the timeout rather
#   than anything proportional to the number of ports. Parameters must be
#   chosen so that a full pass completes well inside the roughly 28 second
#   window during which the socket is reachable; a pass that takes longer steps
#   over the socket, and its null result means nothing. This script invokes
#   hunt.py at its defaults, which put the interval in three batches and cost
#   at most 7.5 seconds a pass. See hunt.py's own docstring for why the
#   interval is 32,768 to 47,000 and for the earlier parameterisation that made
#   a pass take 88 seconds.
#
#   The parts run in order: 0 checks every prerequisite, 1 records the Apple
#   device's identity for the apparatus table, 2 records whether the network
#   carries IPv6, 3 verifies that host and target are on the same subnet, 4
#   runs the two measurements, and 5 prints the comparison.
#
# SAFETY:
#   Both halves of the measurement are observational. The sweep opens TCP
#   connections and sends no payload; the ground truth loop only reads the
#   target's own socket table and log over adb. No setting is changed on either
#   machine and nothing is installed or deleted. Note that "adb root" is
#   attempted once in PART 0 to get a socket table that names owning processes;
#   where it is refused the run continues and reads the port from the log
#   instead. A sweep of several thousand ports is conspicuous and may be
#   indistinguishable from a hostile scan to anyone watching the network. Run
#   this only against a device you own or are explicitly authorised to test, on
#   a network you control.
#
# REQUIREMENTS:
#   macOS or Linux host with bash, python3 and the Android platform tools (adb)
#   on PATH, and hunt.py in the same directory as this script. The target
#   connected over USB with USB debugging authorised, and on the same Wi-Fi
#   network as the host. An Apple device in radio range to act as the trigger.
#   Root on the target is preferred but not required: without it the port is
#   read from the device log instead, which is a weaker source because it
#   depends on the application logging the value. Each prerequisite is checked
#   before the measurement starts, and a missing one stops the run with the
#   exact command needed to correct it.
#
#   IMPORTANT ON macOS: the terminal application must hold Local Network
#   permission. If that permission is denied, every connection attempt fails
#   silently and the run produces a false negative rather than an error.
#
# USAGE:
#   bash go_port.sh
#
#   No flags. It prompts twice: once in PART 1 for the Apple device's model
#   name, OS version and model number, which may all be left blank, and once in
#   PART 4 to confirm the target is ready. The measurement itself then takes
#   about five minutes and needs no further input. While it runs, do the thing
#   under test twice: from the Apple device, AirDrop one photo to the target and
#   accept it, wait about a minute, and repeat. Each attempt is a fresh socket
#   on a fresh port.
#
#   To drive the sweep alone, without the ground truth or the apparatus record:
#
#       python3 hunt.py --host 10.20.33.216 --lo 32768 --hi 47000 \
#               --seconds 300 --batch 6000 --timeout 2.5 --out hunt.json
#
# OUTPUT:
#   A directory port_<timestamp>/ beside this script, containing log.txt (the
#   full transcript), hunt.json (the sweep record), truth.txt (the device-side
#   port readings with timestamps) and the apparatus files pixel.txt,
#   apple_device.txt, ipv6.txt and addresses.txt.

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$HERE/port_${STAMP}"
mkdir -p "$OUT"
LOG="$OUT/log.txt"
say() { echo "$@" | tee -a "$LOG"; }
hr()  { say "----------------------------------------------------------------------"; }
stop(){ say ""; say "STOPPED. $*"; say ""; say "Fix that one thing and run this again. Nothing else is needed."; exit 2; }

# Host platform. Several checks below differ between macOS and Linux, most
# importantly ping's flags and the way the default interface and its address
# are discovered.
case "$(uname -s)" in Darwin) MAC=1 ;; *) MAC=0 ;; esac

# The -W option to ping takes milliseconds on macOS and seconds on Linux, and
# -t bounds the whole run on macOS only. The two forms are not interchangeable,
# and using the wrong one makes every reachability check meaningless.
ping1() {
  if [ "$MAC" = "1" ]; then ping -c 1 -W 1500 -t 3 "$1" >/dev/null 2>&1
  else                      ping -c 1 -W 2 "$1" >/dev/null 2>&1; fi
}

say "======================================================================"
say "THE PORT QUESTION.   $STAMP"
say "======================================================================"
say "running on: $(uname -s -r)"
say ""

# ======================================================================
say "PART 0 of 5.  Checking everything before we start."
hr

# ---- python interpreter and the sweep script --------------------------
if ! command -v python3 >/dev/null 2>&1; then
  say "python3 is not installed."
  say ""
  say "  COPY AND RUN THIS, then run me again:"
  say "      xcode-select --install"
  stop "no python3."
fi
say "  python3                : $(python3 -V 2>&1)"

[ -f "$HERE/hunt.py" ] || stop "hunt.py is missing from $HERE. Unzip the folder again."

# ---- adb, used only for the device-side ground truth -------------------
if ! command -v adb >/dev/null 2>&1; then
  say "  adb                    : NOT INSTALLED"
  say ""
  say "  adb is the tool that talks to an Android phone over USB."
  say ""
  if [ "$MAC" = "1" ]; then
    if command -v brew >/dev/null 2>&1; then
      say "  COPY AND RUN THIS, then run me again:"
      say "      brew install --cask android-platform-tools"
    else
      say "  You do not have Homebrew either. COPY AND RUN THESE TWO, in order:"
      say "      /bin/bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\""
      say "      brew install --cask android-platform-tools"
      say ""
      say "  The first one asks for your Mac password. That is normal."
    fi
  else
    say "      sudo dnf install android-tools     (or: sudo apt install adb)"
  fi
  stop "no adb."
fi
# macOS quarantines anything downloaded as a Homebrew cask, so the first
# invocation of adb is blocked by Gatekeeper and returns no version string.
# This resembles a broken installation but is not one, so detect the condition
# and print the command that clears the quarantine attribute.
ADBV="$(adb version 2>&1 | head -1)"
if [ -z "$ADBV" ] || ! echo "$ADBV" | grep -qi version; then
  say "  adb                    : INSTALLED BUT BLOCKED BY macOS"
  say ""
  say "  macOS quarantines anything Homebrew downloads, so the first run of"
  say "  adb is refused. This is not a broken install."
  say ""
  say "  COPY AND RUN THIS ONE LINE, then run me again:"
  say "      xattr -dr com.apple.quarantine \"\$(brew --prefix)/Caskroom/android-platform-tools\""
  say ""
  say "  If it still complains, do it by hand instead:"
  say "      System Settings > Privacy & Security, scroll down, find the line"
  say "      about adb being blocked, and click 'Open Anyway'."
  stop "adb is quarantined by macOS."
fi
say "  adb                    : $ADBV"

# ---- the target device, and its build identifiers ---------------------
STATE="$(adb get-state 2>&1 | tr -d '\r')"
if [ "$STATE" = "unauthorized" ]; then
  say "  phone                  : PLUGGED IN BUT NOT TRUSTED"
  say ""
  say "  LOOK AT THE PHONE'S SCREEN NOW. There is a box asking"
  say "  'Allow USB debugging?'. Tick 'Always allow' and tap ALLOW."
  stop "the phone has not trusted this Mac yet."
fi
if [ "$STATE" != "device" ]; then
  say "  phone                  : NOT FOUND  (adb says: $STATE)"
  say ""
  say "  Check, in this order:"
  say "    1. the USB cable is in, and it is a DATA cable not a charge-only one"
  say "    2. the phone is unlocked"
  say "    3. Settings > System > Developer options > USB debugging is ON"
  say "    4. if a box appears on the phone, tap ALLOW"
  stop "no phone on adb."
fi
MODEL="$(adb shell getprop ro.product.model 2>/dev/null | tr -d '\r')"
REL="$(adb shell getprop ro.build.version.release 2>/dev/null | tr -d '\r')"
FING="$(adb shell getprop ro.build.fingerprint 2>/dev/null | tr -d '\r')"
say "  phone                  : $MODEL, Android $REL"
{ echo "model=$MODEL"; echo "android=$REL"; echo "fingerprint=$FING"; } > "$OUT/pixel.txt"

# ---- root on the target, with a fallback if there is none --------------
# With root, the true port is read from the target's socket table, which names
# the owning process. Without it, the port is recovered from the device log
# instead: a weaker source, since it depends on the application logging the
# value, but sufficient for comparison with the sweep.
ROOTOK=0
if adb shell su -c 'id' 2>/dev/null | grep -q 'uid=0'; then
  ROOTOK=1
elif adb root >/dev/null 2>&1; then
  sleep 3; adb wait-for-device >/dev/null 2>&1
  adb shell id 2>/dev/null | grep -q 'uid=0' && ROOTOK=1
fi
if [ "$ROOTOK" = "1" ]; then
  say "  root on the phone      : yes"
else
  say "  root on the phone      : NO. Not fatal."
  say "                           We will read the port from the phone's log"
  say "                           instead. Slightly weaker, still usable."
fi

# ---- the sharing package under test, and its version ------------------
if adb shell pm list packages 2>/dev/null | grep -q mosey; then
  MV="$(adb shell dumpsys package com.google.android.mosey 2>/dev/null | awk -F= '/versionName=/{print $2; exit}' | tr -d '\r')"
  say "  sharing app            : present, version ${MV:-unknown}"
  echo "mosey_version=${MV:-unknown}" >> "$OUT/pixel.txt"
else
  say "  sharing app            : NOT FOUND on this phone. Carrying on anyway."
fi
say ""

# ======================================================================
hr
say "PART 1 of 5.  The Apple device you will send from."
say ""
say "  On the iPad:  Settings > General > About"
say "  Read 'Model Name', 'Software Version' and 'Model Number'."
say "  Type each one and press Enter. If you do not know one, just press Enter."
say ""
read -r -p "  model name    : " A_MODEL
read -r -p "  OS version    : " A_OS
read -r -p "  model number  : " A_NUM
{ echo "model_name=${A_MODEL:-unrecorded}"; echo "os_version=${A_OS:-unrecorded}"
  echo "model_number=${A_NUM:-unrecorded}"; echo "recorded_at=$(date +%Y-%m-%dT%H:%M:%S%z)"
} > "$OUT/apple_device.txt"
say "  saved. That closes the last missing piece of the apparatus table."
say ""

# ======================================================================
hr
say "PART 2 of 5.  Does this network carry IPv6."
say ""
PV6="$(adb shell ip -6 addr show wlan0 scope global 2>/dev/null | awk '/inet6/{split($2,a,"/");print a[1]}' | tr -d '\r' | head -1)"
if [ "$MAC" = "1" ]; then
  LV6="$(ifconfig 2>/dev/null | awk '/inet6 [23]/{print $2}' | grep -v '%' | head -2 | tr '\n' ' ')"
else
  LV6="$(ip -6 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/");print a[1]}' | head -2 | tr '\n' ' ')"
fi
say "  phone : ${PV6:-NONE}"
say "  laptop: ${LV6:-NONE}"
if [ -z "$PV6" ]; then
  say "  >>> The phone has no global IPv6, so the outbound attack cannot work"
  say "  >>> on this network. That is settled and does not need retesting."
else
  say "  >>> Both have IPv6. The outbound attack is possible here in principle."
fi
{ echo "phone_v6=${PV6:-none}"; echo "laptop_v6=${LV6:-none}"; } > "$OUT/ipv6.txt"
say ""

# ======================================================================
hr
say "PART 3 of 5.  Are the Mac and the phone on the same Wi-Fi."
say ""
PHONE_IP=""
for d in wlan0 wlan1 wlan2; do
  PHONE_IP="$(adb shell ip -f inet addr show $d 2>/dev/null | awk '$1=="inet"{split($2,b,"/");print b[1];exit}' | tr -d '\r')"
  [ -n "$PHONE_IP" ] && break
done
if [ "$MAC" = "1" ]; then
  IFC="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
  LAPTOP_IP="$(ipconfig getifaddr "${IFC:-en0}" 2>/dev/null)"
  [ -z "$LAPTOP_IP" ] && LAPTOP_IP="$(ipconfig getifaddr en0 2>/dev/null)"
else
  IFC="$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')"
  LAPTOP_IP="$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1);exit}}')"
fi
say "  phone : ${PHONE_IP:-NONE}"
say "  laptop: ${LAPTOP_IP:-NONE}   (interface ${IFC:-unknown})"
if [ -z "$PHONE_IP" ]; then
  say ""
  say "  The phone has no Wi-Fi address. On the phone, connect it to the same"
  say "  Wi-Fi network this Mac is on, then run me again."
  stop "phone not on Wi-Fi."
fi
if [ -z "$LAPTOP_IP" ]; then
  say ""
  say "  This Mac has no Wi-Fi address. Connect it to Wi-Fi and run me again."
  stop "Mac not on Wi-Fi."
fi
if [ "${PHONE_IP%.*}" != "${LAPTOP_IP%.*}" ]; then
  say ""
  say "  >>> THESE ARE DIFFERENT NETWORKS. The Mac cannot reach the phone."
  say "  >>> Put both on the same Wi-Fi network and run me again."
  stop "different networks."
fi
if ping1 "$PHONE_IP"; then
  say "  the Mac can reach the phone: yes"
else
  say "  the Mac can reach the phone: no reply to ping."
  say "  >>> That may just mean ping is blocked. Carrying on."
fi
{ echo "phone_ip=$PHONE_IP"; echo "laptop_ip=$LAPTOP_IP"; echo "iface=${IFC:-unknown}"; } > "$OUT/addresses.txt"
say ""

# ======================================================================
hr
say "PART 4 of 5.  READ THIS ONCE, THEN IT RUNS ITSELF."
say ""
if [ "$MAC" = "1" ]; then
  say "  >>> macOS MAY POP UP A BOX saying this app wants to find devices on"
  say "  >>> your local network. YOU MUST CLICK ALLOW. If you click Deny, the"
  say "  >>> whole experiment silently finds nothing and the run is wasted."
  say "  >>> If you already denied it once: System Settings > Privacy &"
  say "  >>> Security > Local Network, and switch iTerm on."
  say ""
fi
say "  While it runs, two things happen side by side:"
say "    A. an ordinary program with no root and no cable knocks on every port"
say "       the phone could be using, whenever the phone is reachable"
say "    B. we read the real port over the cable, so we can check ourselves"
say ""
say "  WHAT YOU DO, and this is the whole job:"
say "    1. on the PIXEL, open Quick Share and set Receiving to EVERYONE"
say "    2. from the IPAD, AirDrop one photo to the Pixel"
say "    3. tap ACCEPT on the Pixel"
say "    4. wait about a minute, then do 2 and 3 AGAIN"
say ""
say "  That is two attempts in one run. It takes about five minutes and then"
say "  it finishes by itself. You do not have to press anything else."
say ""
read -r -p "  Press Enter when Quick Share is open on the Pixel and set to Everyone. "
say ""

# ---- device-side ground truth, read over USB while the sweep runs ---------
# The reference the network-side sweep is compared against. Polls once a second
# and appends a line "<epoch seconds> <port>" to truth.txt whenever the observed
# port changes, so the file is a timeline and not a single reading. Two sources,
# in order of preference: with root, ss -ltnp filtered to the sharing package,
# which names the owning process; without it, the last "listening on port" line
# in the device log, which is weaker because it depends on the application
# logging the value. The 320 second budget deliberately exceeds hunt.py's 300 so
# that the ground truth still covers the last sweep. Runs in a subshell in the
# background; the caller waits on TRUTH_PID after hunt.py returns.
( end=$(( $(date +%s) + 320 )); prev=""
  while [ "$(date +%s)" -lt $end ]; do
    p=""
    if [ "$ROOTOK" = "1" ]; then
      p="$(adb shell su -c 'ss -ltnp' 2>/dev/null | grep -i mosey \
           | awk '{for(i=1;i<=NF;i++) if($i ~ /^[*0-9.\[\]:]+:[0-9]+$/){n=split($i,a,":");print a[n];exit}}' | head -1 | tr -d '\r')"
    fi
    [ -z "$p" ] && p="$(adb shell logcat -d 2>/dev/null | grep -oiE 'listening on port:? *[0-9]+' | tail -1 | grep -oE '[0-9]+$')"
    [ -n "$p" ] && [ "$p" != "$prev" ] && { echo "$(date +%s) $p" >> "$OUT/truth.txt"; prev="$p"; }
    sleep 1
  done ) &
TRUTH_PID=$!

python3 "$HERE/hunt.py" --host "$PHONE_IP" --seconds 300 --out "$OUT/hunt.json" 2>&1 | tee -a "$LOG"
wait $TRUTH_PID 2>/dev/null

# ======================================================================
say ""
hr
say "PART 5 of 5.  THE ANSWER."
say ""
# The comparison. TRUE_PORTS is every distinct port the cable saw; FOUND is what
# the unprivileged sweep reached, preferring ports seen in two or more sweeps
# and falling back to those seen once. SPRINTS and TOTAL are what make a
# negative interpretable: a run with almost no sweeps has no coverage and
# therefore no verdict, which is the case the block below separates out.
TRUE_PORTS="$(awk '{print $2}' "$OUT/truth.txt" 2>/dev/null | sort -u | tr '\n' ' ')"
read -r FOUND SPRINTS TOTAL <<EOF
$(python3 -c "
import json,sys
try: d=json.load(open('$OUT/hunt.json'))
except Exception: print('- 0 0'); sys.exit(0)
f=d.get('ports_seen_twice_or_more') or d.get('ports_seen_once') or []
sp=sum(1 for s in d.get('sweeps',[]) if s.get('why')=='sprint')
print((','.join(map(str,f)) or '-'), sp, len(d.get('sweeps',[])))
" 2>/dev/null)
EOF
FOUND_LIST="$(echo "${FOUND:-}" | tr ',' ' ')"
[ "${FOUND:-}" = "-" ] && FOUND_LIST=""

say "  real port(s), read over the cable : ${TRUE_PORTS:-none seen}"
say "  port(s) an ordinary user reached  : ${FOUND_LIST:-none}"
say "  sweeps run in total               : ${TOTAL:-0}"
say "  of which inside an open window    : ${SPRINTS:-0}"
say ""
HIT=no
for t in $TRUE_PORTS; do for f in $FOUND_LIST; do [ "$t" = "$f" ] && HIT=yes; done; done

if [ "$HIT" = "yes" ]; then
  say "  >>> AN ORDINARY USER FOUND THE PORT."
  say "  >>> The attack needs no cable and no root. This is the best outcome"
  say "  >>> and it shows the port is discoverable without privileged access."
elif [ "${TOTAL:-0}" -lt 3 ]; then
  say "  >>> Hardly any sweep ran, so this run says NOTHING either way."
  say "  >>> Most likely the Mac could not reach the phone at all. On macOS,"
  say "  >>> check System Settings > Privacy & Security > Local Network."
elif [ -z "$TRUE_PORTS" ]; then
  say "  >>> The phone never opened a sharing socket, so there was nothing to"
  say "  >>> find. Check receiving was set to EVERYONE and the transfer was"
  say "  >>> accepted, then run this again."
elif [ -n "$FOUND_LIST" ]; then
  say "  >>> Something answered, but not the sharing port. Worth a look."
else
  say "  >>> The phone opened a socket, sweeps ran, and an ordinary user still"
  say "  >>> could not reach it. THAT IS A REAL RESULT, not a failure. It is a"
  say "  >>> measured bound on the issue and should be recorded."
fi
say ""
say "  Keep this one folder with the run record:"
say "      $OUT"
say ""
say "  Or, to zip it in one go, copy and run:"
say "      cd \"$HERE\" && zip -r \"port_${STAMP}.zip\" \"port_${STAMP}\""
say "======================================================================"
