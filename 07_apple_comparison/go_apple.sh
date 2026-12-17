#!/usr/bin/env bash
# Operator wrapper that runs the matched Apple AirDrop control measurement:
# a five minute mDNS capture and repeated TCP port sweep against an Apple
# device held in the state the Android receiver was in.
#
# The script checks its prerequisites, asks for the control device's address,
# refuses to continue if that address is not on this host's own subnet, prints
# the operator sequence once, and then hands off to apple_watch.py for the
# duration of the run before packaging the results. Its purpose is to make the
# conditions of the measurement reproducible by a second operator: the same
# host, the same network, the same sweeper and the same device state as the
# Android experiment. Everything the run depends on is checked or recorded
# before the capture starts, because once it starts the operator's attention is
# on the device rather than on the terminal.
#
# MATCHED CONDITIONS
#   The comparison is only worth anything if both sides are measured the same
#   way, so the script enforces or records what it can and instructs the
#   operator on the rest.
#
#     Enforced:  both hosts on the same /24, checked before the run and fatal
#                if it fails, because a sweep across subnets measures the
#                route rather than the device.
#     Checked:   the control device answers a ping. A device that does not is
#                almost always asleep or locked, and a run against a sleeping
#                device says nothing either way. The operator is warned and
#                may continue deliberately.
#     Recorded:  both addresses, into addresses.txt, so the apparatus of the
#                run is in the run folder rather than in somebody's memory.
#     Instructed: the AirDrop pane open, set to Everyone, and left open for
#                the whole five minutes, with real transfers made and accepted
#                during the run. That is the state the Android receiver was in
#                when it accepted a file from an unknown sender, and a probe
#                against an idle device is not the same measurement.
#
#   The Apple device is referred to throughout as the control device. Record
#   its make, model and OS version in the apparatus notes for the run; this
#   script does not capture them and they should not be inferred from it.
#   Several prompts say "iPad" for historical reasons.
#
# SAFETY
#   Passive multicast capture plus a TCP connect scan, both performed by
#   apple_watch.py. Nothing is attacked. No application-layer request is sent,
#   no mDNS query is transmitted, and no authentication is attempted. This
#   script itself sends one ICMP echo request. The AirDrop prompts that appear
#   during the run come from the operator's own use of the share sheet, not
#   from this tooling. Run it only against a device you own or have written
#   authorisation to test.
#
# REQUIREMENTS
#   bash, python3 (3.8 or later), ping, and optionally zip for the packaging
#   step. apple_watch.py must sit in the same directory as this script. macOS
#   or Linux. No root privileges anywhere. Hardware: one Apple device running
#   AirDrop on the same Wi-Fi network as this host, a second device to send
#   files to and from so that transfers really are in progress, and an operator
#   to drive the share sheet. No Android device is needed for this measurement.
#   On macOS the terminal application needs the Local Network permission; if it
#   is denied the capture receives nothing and the discovery half of the run is
#   void rather than negative.
#
# USAGE
#     bash go_apple.sh
#
#   No arguments and no flags. PART 1 prompts for the control device's address
#   on the ordinary Wi-Fi network; enter it explicitly, because the offered
#   default is a leftover from the reference apparatus and will not be correct
#   on another network. PART 2 prompts for confirmation that the device is
#   awake. The run itself is then unattended for five minutes, and total
#   elapsed time including the prompts is about seven minutes.
#
#   The underlying tool can also be driven directly, which is what to do when
#   the sweep parameters need to change:
#
#     python3 apple_watch.py --ipad 192.0.2.10 --seconds 300 \
#                            --batch 6000 --timeout 1.5 --out apple.json
#
# OUTPUT
#   A timestamped directory apple_<YYYYmmdd-HHMMSS>/ created beside this
#   script, containing:
#     log.txt        the full transcript, including the tool's own output
#     addresses.txt  the two addresses used, as the apparatus record
#     apple.json     the decoded mDNS records, the per-sweep results, and the
#                    integrity fields that say whether the capture ever worked
#   The final lines print the folder path and the exact zip command for it.

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$HERE/apple_${STAMP}"
mkdir -p "$OUT"
LOG="$OUT/log.txt"
say() { echo "$@" | tee -a "$LOG"; }
hr()  { say "----------------------------------------------------------------------"; }
stop(){ say ""; say "STOPPED. $*"; say ""; say "Fix that one thing and run this again."; exit 2; }

case "$(uname -s)" in Darwin) MAC=1 ;; *) MAC=0 ;; esac
# One echo request, one second of patience. The BSD and Linux ping flags differ:
# on macOS -W is milliseconds and -t is the overall deadline in seconds, on
# Linux -W is the reply timeout in seconds.
ping1(){ if [ "$MAC" = "1" ]; then ping -c 1 -W 1500 -t 3 "$1" >/dev/null 2>&1
         else ping -c 1 -W 2 "$1" >/dev/null 2>&1; fi; }

say "======================================================================"
say "IS APPLE'S AIRDROP ON YOUR ORDINARY WI-FI?   $STAMP"
say "======================================================================"
say "running on: $(uname -s -m)"
say ""

# ------------------------------------------------- part 0: prerequisites
hr
say "PART 0 of 3.  Checks."
command -v python3 >/dev/null 2>&1 || stop "no python3. Run: xcode-select --install"
say "  python3 : $(python3 -V 2>&1)"
[ -f "$HERE/apple_watch.py" ] || stop "apple_watch.py is missing from $HERE"

# This host's own address on the interface that carries the default route. It
# is needed for the subnet check below and is recorded as part of the
# apparatus, so a run can be reconstructed from its folder alone.
if [ "$MAC" = "1" ]; then
  IFC="$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
  MYIP="$(ipconfig getifaddr "${IFC:-en0}" 2>/dev/null)"
  [ -z "$MYIP" ] && MYIP="$(ipconfig getifaddr en0 2>/dev/null)"
else
  IFC="$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')"
  MYIP="$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1);exit}}')"
fi
[ -n "$MYIP" ] || stop "this Mac has no Wi-Fi address. Connect to Wi-Fi."
say "  this Mac: $MYIP on ${IFC:-?}"
say ""

# ------------------------------------------- part 1: target device address
# Both hosts must be on the same subnet, or the sweep measures the route rather
# than the device, and the comparison with the Android experiment no longer
# holds. A device that does not answer a ping is most likely asleep or locked,
# which would also make the run say nothing, so the operator is warned before
# continuing.
hr
say "PART 1 of 3.  Which iPad."
say ""
say "  Enter the iPad's address on the ordinary Wi-Fi network. To find it:"
say "  on the iPad, Settings > Wi-Fi > tap the (i) next to the network,"
say "  and read 'IP Address'."
say ""
read -r -p "  iPad address [192.168.1.10]: " IPAD
IPAD="${IPAD:-192.168.1.10}"
say "  using: $IPAD"
if [ "${IPAD%.*}" != "${MYIP%.*}" ]; then
  say ""
  say "  >>> That is a different network from this Mac. Put both on the same"
  say "  >>> Wi-Fi, or check the address again."
  stop "different networks."
fi
if ping1 "$IPAD"; then
  say "  the Mac can reach the iPad: yes"
else
  say "  the Mac can reach the iPad: no ping reply."
  say "  >>> Wake the iPad and unlock it, then run this again. A sleeping iPad"
  say "  >>> answers nothing and the whole run would say nothing."
  read -r -p "  Press Enter to carry on anyway, or Ctrl-C to stop. "
fi
echo "ipad=$IPAD" > "$OUT/addresses.txt"
echo "mac=$MYIP"  >> "$OUT/addresses.txt"
say ""

# ------------------------------------------ part 2: operator instructions
# The measurement is only valid if the device is kept in the state being
# tested: awake, unlocked, and with the AirDrop share sheet open, with real
# transfers happening during the run. These instructions are printed before the
# run rather than during it, because the operator's attention is on the device
# once the capture starts.
hr
say "PART 2 of 3.  WHAT YOU DO.  Read this once, then it runs itself."
say ""
if [ "$MAC" = "1" ]; then
  # Denied Local Network permission is the failure mode that most looks like a
  # result: the socket opens, nothing arrives, and the run reads as a negative
  # unless the operator knows to check. apple_watch.py records whether it ever
  # heard a packet so the case stays distinguishable afterwards.
  say "  >>> macOS MAY ASK whether this app can find devices on your local"
  say "  >>> network. CLICK ALLOW. If you click Deny, it finds nothing and"
  say "  >>> the run is wasted. Already denied it? System Settings >"
  say "  >>> Privacy & Security > Local Network, and switch iTerm on."
  say ""
fi
say "  For the next five minutes, keep the iPad AWAKE and UNLOCKED, and:"
say ""
say "    1. on the IPAD, open a photo and tap Share, then AirDrop."
say "       LEAVE THAT SHEET OPEN. This is the whole point: it is the state"
say "       the Android device was in when it accepted an unknown sender."
say "    2. send one photo to the Pixel and accept it on the Pixel"
say "    3. re-open the sheet and do it again a minute later"
say "    4. between transfers, just leave the AirDrop sheet showing"
say ""
say "  The Pixel does NOT need to be plugged into this Mac for this one."
say ""
read -r -p "  Press Enter when the iPad is awake and you are ready. "
say ""

# -------------------------------------- part 3: capture and port sweep
# 300 seconds at the tool's default batch and timeout yields about 31 sweeps of
# 24,618 ports each, which is the reference configuration for this measurement.
# A run made with other sweep parameters is not comparable with it.
hr
say "PART 3 of 3.  Running. Five minutes. It stops by itself."
say ""
python3 "$HERE/apple_watch.py" --ipad "$IPAD" --seconds 300 \
        --out "$OUT/apple.json" 2>&1 | tee -a "$LOG"

say ""
say "======================================================================"
say "Retain this folder:"
say "    $OUT"
say ""
say "To zip it, copy and run:"
say "    cd \"$HERE\" && zip -r \"apple_${STAMP}.zip\" \"apple_${STAMP}\""
say "======================================================================"
