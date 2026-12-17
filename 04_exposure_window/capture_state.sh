#!/usr/bin/env bash
# Captures, in one session and in the same seconds, the handset state that
# establishes how the AirDrop receive listener is bound.
#
# Method:
#   Three facts have to be observed together for the wildcard-bind claim to
#   hold, because separately each has an innocent explanation: the listening
#   socket is bound to the wildcard address, so a connection to any of the
#   handset's addresses reaches it; the peer-to-peer interface mosey0 carries a
#   link-local IPv6 address and nothing else; and the ordinary interface wlan0
#   carries a routable address at the same moment. This script therefore
#   snapshots all three at once rather than one at a time. It reads the idle
#   state, clears the log ring buffer, waits for the operator to open and then
#   cancel an AirDrop share sheet on a nearby Apple device, takes six snapshots
#   of ip addr show wlan0, ip addr show mosey0 and ss -ltn at twelve-second
#   intervals, and finally greps the handset's own log for the port-bind and
#   interface lines. Twelve seconds by six covers about a minute, which spans
#   the interval in which mosey0 is torn down while the socket stays bound.
#
#   Sampling rate and measurement arm: this is a coarse, network-quiet capture.
#   Every reading is taken through the debug cable with adb, so the script puts
#   no packets on the Wi-Fi network and cannot itself shorten the listener's
#   life, which is the same discipline as the quiet arm of window_test.py. It
#   samples once every twelve seconds, which is enough to show that the socket
#   outlives the interface but far too coarse to measure a lifetime. Use
#   window_test.py, which samples the socket table every 2.5 seconds, for that,
#   and overnight.py for the one-hour ceiling.
#
# SAFETY:
#   This script changes no setting on the handset and installs and deletes
#   nothing. Every adb call reads state, with one exception: adb logcat -c
#   clears the log ring buffer before the trigger, so that the port-bind line
#   found afterwards is known to belong to this session and not to an earlier
#   one. Any unsaved log the operator wanted is discarded by that call. Run
#   this only against a device you own or are explicitly authorised to test.
#
# REQUIREMENTS:
#   bash and the Android platform tools (adb) on PATH. The handset connected
#   over USB with USB debugging authorised, unlocked, with Quick Share open and
#   receiving set to Everyone. One Apple device in radio range to act as the
#   trigger. No root is needed on either machine: ss -ltn is read as the shell
#   user, which is why the socket table shows ports without owning processes.
#
# USAGE:
#   bash capture_state.sh
#
#   No flags. It prompts once, at the point where the operator must open the
#   AirDrop share sheet on the Apple device, wait five seconds, cancel it and
#   put the device down. A whole run takes about three minutes and writes a
#   directory state_<timestamp>/ beside this script containing state.txt, the
#   full transcript. Example of the line that matters in that transcript, where
#   the bare asterisk in the local address column is the finding:
#
#       LISTEN 0 0  [::ffff:192.168.0.115]:64660   *:*
#       LISTEN 0 0           *:36729               *:*

set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/state_$(date +%Y%m%d-%H%M%S)"; mkdir -p "$OUT"
LOG="$OUT/state.txt"
say(){ echo "$@" | tee -a "$LOG"; }
# snap LABEL CMD...: run CMD on the handset and record it under a heading
# stamped with SECONDS, the shell's own count since this script started, so
# that readings taken in the same look can be correlated afterwards. adb emits
# CRLF line endings, so tr -d '\r' is required or every captured line ends in a
# stray carriage return.
snap(){ say ""; say "===== $1   t+${SECONDS}s ====="; shift; adb shell "$@" 2>&1 | tr -d '\r' | tee -a "$LOG"; }

adb get-state >/dev/null 2>&1 || { echo "no phone over adb."; exit 2; }

say "======================================================================"
say "STATE CAPTURE  $(date -u '+%Y-%m-%d %H:%M:%SZ')"
say "======================================================================"
say "phone: $(adb shell getprop ro.product.model 2>/dev/null | tr -d '\r')"
say "build: $(adb shell getprop ro.build.fingerprint 2>/dev/null | tr -d '\r')"

say ""
say "---------------------------------------------------------------- IDLE"
snap "wlan0, idle"            ip addr show wlan0
snap "mosey0, idle"           ip addr show mosey0
snap "listening sockets, idle" ss -ltn
snap "ephemeral port range"   cat /proc/sys/net/ipv4/ip_local_port_range

# Clear the ring buffer so that the port-bind line recovered at the end belongs
# to this session and cannot be a stale line from an earlier trigger.
adb logcat -c
say ""
say "Open the AirDrop share sheet on the iPhone or iPad now, wait five"
say "seconds, cancel it, and put the device down."
read -r -p "Press Enter the moment you have cancelled it. " _

# Six looks twelve seconds apart. mosey0 is destroyed at about t+30 s while the
# listening socket is still bound, so this cadence brackets that transition
# without any reading being taken while the previous one is still running.
for i in 1 2 3 4 5 6; do
  say ""
  say "-------------------------------------------- DURING SESSION, look $i"
  snap "wlan0"             ip addr show wlan0
  snap "mosey0"            ip addr show mosey0
  snap "listening sockets" ss -ltn
  [ "$i" -lt 6 ] && sleep 12
done

say ""
say "---------------------------------------------------- WHAT THE LOG SAID"
# The handset's own log records the bind. "Server is now listening on port" is
# matched by the looser 'listening on port' pattern below so that a wording
# change between releases does not silently produce an empty section.
adb logcat -d 2>/dev/null | grep -Ei 'listening on port|mosey0|START_RECEIVE|AWAITING' \
  | tail -40 | tee -a "$LOG"

say ""
say "======================================================================"
say "Everything is in $OUT"
say "Look for a LISTEN line with a * in the local address column. That"
say "asterisk is the finding. Compare it against the two interface dumps"
say "taken in the same second."
say "======================================================================"
