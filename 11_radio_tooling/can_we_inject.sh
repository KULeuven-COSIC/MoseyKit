#!/usr/bin/env bash
# can_we_inject.sh. The precheck that decides whether injection is possible at
# all: can this machine put a frame from a chosen address on the air, and can a
# second adapter hear it?
#
# Part of the artefact package for the monitor-mode radio route against
# com.google.android.mosey (Quick Share AirDrop interoperability). This route
# was built and then judged not worth completing, and nothing in this component
# produced a number in the paper. Read 11_radio_tooling/README.md first.
#
# This is the one tool in the component worth running before any other. Every
# result the radio route ever reported above the radio layer depended on frames
# actually leaving the adapter, and for a week they were not: across eight
# captures the driver refused 639,795 of 640,821 transmit attempts, 99.84 per
# cent, while the log filled with "send MIF" and the runs were written up as
# though the handset had refused the attack. It had never heard it.
#
# Method:
#   Two adapters, tested in both directions, with no handset and no Apple
#   device involved. One transmits a burst of inert action frames while the
#   other captures, and then the roles are swapped, so that a card which can
#   transmit but not receive is distinguished from one that can do neither.
#
#   The verdict rests on three independent measurements taken together, because
#   any one of them alone is misleading.
#
#     what the kernel accepted   the send() return, per socket regime
#     what the driver counted    /sys/class/net/<if>/statistics/tx_packets
#     what was heard on the air  a capture on the other card, and on itself
#
#   Four socket regimes are tried at the same rate and count, because the two
#   injectors in this study used different ones and one of them can stall while
#   the other does not: one socket held open at 24 frames per second, which is
#   what `owl` does; a fresh socket per frame, which is what the election
#   injector does; one socket with an 8 MB send buffer; and one socket with no
#   pacing at all, which measures how deep the transmit queue is. A regime that
#   returns EAGAIN where another does not localises the fault to the socket
#   rather than the radio, and is fixable.
#
#   On the way it records the fact no transcript of the radio work recorded at
#   the time: which driver, firmware and USB link speed each adapter actually
#   has, and which adapters share a controller.
#
# SAFETY
#   This script transmits. What it transmits is inert by construction: a
#   vendor-specific action frame addressed to a locally administered address
#   nobody owns, carrying a private OUI and deliberately NOT the AWDL BSSID, at
#   1 dBm. No Apple or Android device will act on it, no prompt appears on any
#   screen, and nothing is offered to anybody. It is still a transmission on a
#   licensed band, so run it on a channel your regulatory domain permits.
#
#   It also reconfigures both adapters: monitor mode, a fixed channel, a fixed
#   address and reduced power, and it asks NetworkManager to stop managing
#   them. It kills any running `owl`, which is deliberate, because a leftover
#   `owl` is the usual reason a new one cannot open awdl0.
#
# REQUIREMENTS
#   Linux, bash, root. External binaries: iw, ip, tcpdump, python3, ethtool,
#   and optionally lsusb, rfkill, nmcli and dmesg, whose absence costs
#   diagnostics rather than the verdict. Two wireless adapters whose drivers
#   accept monitor mode, ideally on separate USB controllers.
#
#   Hardware: tier 4 for the adapters, but no handset, no Apple device, no
#   `owl` and no target application are needed, which is what makes this the
#   cheapest check in the component.
#
# USAGE
#   sudo bash can_we_inject.sh [cardA cardB]
#
#     sudo bash can_we_inject.sh                    find two USB adapters itself
#     sudo bash can_we_inject.sh wlan1 wlan2        name them explicitly
#
#   It takes about 100 seconds. With no arguments it uses the first two USB
#   wireless adapters it finds and stops if there are fewer than two.
#
#   The channel and the address are fixed at the top of the script, at channel
#   44 and 02:02:02:02:02:02, and the regulatory domain is set to BE. Change
#   all three to suit your own domain before running it; unlike
#   03_election/session.py, which reads AWDL_REGDOM, this script hard-codes the
#   domain and was left as it stands under the package's no-behaviour-change
#   rule.
#
# OUTPUT
#   Everything is written to /tmp/inject_diag/, holding report.txt with the
#   whole transcript, two captures and one verdict file per direction, the
#   per-regime transmit results as JSON, and the two helper scripts it
#   generates. The closing block prints one of four verdicts: both cards
#   transmit, only one does, or neither does, together with the per-regime
#   table and a named next step for each failure mode.

set -u
OURMAC="02:02:02:02:02:02"
CHAN=44
OUT=/tmp/inject_diag
rm -rf "$OUT" 2>/dev/null; mkdir -p "$OUT"
exec > >(tee -a "$OUT/report.txt") 2>&1
T_START=$(date +%s)

[ "$(id -u)" = 0 ] || { echo "run me with sudo"; exit 1; }
for t in iw ip tcpdump python3 ethtool; do
  command -v "$t" >/dev/null || { echo "missing tool: $t"; exit 1; }
done

line(){ printf -- '------------------------------------------------------------\n'; }
say(){ printf '%s\n' "$*"; }

# ---------------------------------------------------------------- 0. pick cards
if [ $# -ge 2 ]; then
  A="$1"; B="$2"
else
  CARDS=()
  for p in /sys/class/net/*/phy80211; do
    [ -e "$p" ] || continue
    d=$(basename "$(dirname "$p")")
    readlink -f "/sys/class/net/$d" | grep -q '/usb' && CARDS+=("$d")
  done
  if [ "${#CARDS[@]}" -lt 2 ]; then
    say "Found ${#CARDS[@]} USB wireless adapter(s): ${CARDS[*]:-none}"
    say "I need two. Plug both in, or name them yourself:"
    say "    sudo bash $0 <cardA> <cardB>"
    exit 1
  fi
  A="${CARDS[0]}"; B="${CARDS[1]}"
fi

say "=============================================================="
say " CAN WE INJECT?    $(date '+%Y-%m-%d %H:%M:%S')"
say " card A = $A        card B = $B"
say "=============================================================="

# ---------------------------------------------------------------- 1. inventory
line; say "[1] WHAT THESE TWO STICKS ACTUALLY ARE   (the week's missing fact)"
for i in "$A" "$B"; do
  drv=$(ethtool -i "$i" 2>/dev/null | awk -F': ' '/^driver/{print $2}')
  bus=$(ethtool -i "$i" 2>/dev/null | awk -F': ' '/^bus-info/{print $2}')
  fw=$( ethtool -i "$i" 2>/dev/null | awk -F': ' '/^firmware/{print $2}')
  hw=$(cat "/sys/class/net/$i/address" 2>/dev/null)
  phy=$(cat "/sys/class/net/$i/phy80211/name" 2>/dev/null)
  ud=$(readlink -f "/sys/class/net/$i/device" 2>/dev/null | sed 's#/[^/]*$##')
  spd=$( [ -r "$ud/speed" ] && cat "$ud/speed" )
  vid=$([ -r "$ud/idVendor" ] && cat "$ud/idVendor"); pid=$([ -r "$ud/idProduct" ] && cat "$ud/idProduct")
  say "  $i"
  say "     driver    : ${drv:-UNKNOWN}          firmware: ${fw:-unknown}"
  say "     usb id    : ${vid:-?}:${pid:-?}   path ${bus:-?}   link ${spd:-?} Mbit/s"
  say "     phy / mac : ${phy:-?} / ${hw:-?}"
  say "     can it inject? (driver-declared monitor/injection support)"
  iw phy "${phy:-none}" info 2>/dev/null | sed -n '/Supported interface modes/,/^\s*[A-Za-z]/p' | sed 's/^/        /' | head -12
done
say ""; say "  lsusb:"; lsusb 2>/dev/null | sed 's/^/     /'
say ""; say "  USB tree (which sticks share a controller and at what speed):"
lsusb -t 2>/dev/null | sed 's/^/     /'

# ---------------------------------------------------------------- 2. clear decks
line; say "[2] CLEARING THE DECKS"
if pgrep -x owl >/dev/null; then
  say "  *** a stale owl was ALREADY RUNNING (pid $(pgrep -x owl | tr '\n' ' ')). Killing it."
  say "      A leftover owl is the usual reason a new one cannot open awdl0."
  pkill -x owl; sleep 1
else
  say "  no owl running (good)"
fi
[ -e /sys/class/net/awdl0 ] && say "  NOTE: awdl0 still exists -- a dead owl left its tap behind"
rfkill unblock all 2>/dev/null
iw reg set BE 2>/dev/null; sleep 1
for i in "$A" "$B"; do
  if nmcli device set "$i" managed no 2>/dev/null; then
    say "  NetworkManager told to leave $i alone (stops it re-randomising the MAC)"
  else
    say "  could not tell NetworkManager to release $i -- if NM is running it may"
    say "     overwrite $OURMAC with a random address, which is what happened at 17:56"
  fi
done
dmesg -c >/dev/null 2>&1 || true

# ---------------------------------------------------------------- 3. helpers
setup_tx(){
  local i="$1"
  ip link set "$i" down
  iw dev "$i" set monitor active 2>/dev/null || iw dev "$i" set type monitor 2>/dev/null
  ip link set "$i" address "$OURMAC" 2>/dev/null
  ip link set "$i" up
  iw dev "$i" set channel "$CHAN" 2>/dev/null
  iw dev "$i" set txpower fixed 100 2>/dev/null \
    || iw phy "$(cat /sys/class/net/$i/phy80211/name)" set txpower fixed 100 2>/dev/null
}
setup_rx(){
  local i="$1"
  ip link set "$i" down
  iw dev "$i" set type monitor 2>/dev/null || iw dev "$i" set monitor none 2>/dev/null
  ip link set "$i" up
  iw dev "$i" set channel "$CHAN" 2>/dev/null
}
txcount(){ cat "/sys/class/net/$1/statistics/tx_packets" 2>/dev/null || echo 0; }

run_direction(){
  local TX="$1" RX="$2" TAG="$3"
  line; say "[$TAG] TRANSMIT ON $TX, LISTEN ON $RX"
  setup_rx "$RX"; setup_tx "$TX"; sleep 1

  local got; got=$(cat "/sys/class/net/$TX/address")
  if [ "$got" = "$OURMAC" ]; then
    say "  MAC on $TX : $got   (as asked)"
  else
    say "  MAC on $TX : $got"
    say "     *** NOT $OURMAC. Something reset it. Nothing below is valid ***"
  fi
  say "  $TX : $(iw dev "$TX" info 2>/dev/null | awk '/type|channel|txpower/{$1=$1;printf "%s; ",$0}')"
  say "  $RX : $(iw dev "$RX" info 2>/dev/null | awk '/type|channel/{$1=$1;printf "%s; ",$0}')"

  tcpdump -i "$RX" -w "$OUT/${TAG}_heard_by_other.pcap" -s 0 -U -p 2>"$OUT/${TAG}_rx.err" & local PRX=$!
  tcpdump -i "$TX" -w "$OUT/${TAG}_heard_by_self.pcap"  -s 0 -U -p 2>"$OUT/${TAG}_tx.err" & local PTX=$!
  sleep 2
  kill -0 $PRX 2>/dev/null || say "  !! the capture on $RX died: $(tr -d '\n' < "$OUT/${TAG}_rx.err")"
  kill -0 $PTX 2>/dev/null || say "  !! the capture on $TX died: $(tr -d '\n' < "$OUT/${TAG}_tx.err")"

  local T0 T1; T0=$(txcount "$TX")
  python3 "$OUT/inject.py" "$TX" "$OUT/${TAG}_tx.json"
  T1=$(txcount "$TX")
  say "  the driver's own transmit counter moved by $((T1-T0)) packets"
  echo "$((T1-T0))" > "$OUT/${TAG}_drvtx.txt"

  sleep 2
  kill $PRX $PTX 2>/dev/null; wait $PRX $PTX 2>/dev/null
  python3 "$OUT/count.py" "$OUT/${TAG}_heard_by_other.pcap" "$OUT/${TAG}_heard_by_self.pcap" \
          "$OUT/${TAG}_tx.json" "$OUT/${TAG}_verdict.json"
}

# ------------------------------------------------------------- 4. the injector
cat > "$OUT/inject.py" <<'PY'
import socket, struct, sys, time, json, errno

IFACE, OUTJ = sys.argv[1], sys.argv[2]
SRC = bytes.fromhex("020202020202")
DST = bytes.fromhex("020202020203")   # locally administered, nobody owns it
BSS = bytes.fromhex("020202020203")   # deliberately NOT the AWDL BSSID
RT  = struct.pack("<BBHI", 0, 0, 8, 0)

def frame(n):
    """Build inert action frame number n: private OUI, not the AWDL BSSID."""
    hdr = (b"\xd0\x00" + b"\x00\x00" + DST + SRC + BSS
           + struct.pack("<H", (n & 0x0FFF) << 4))
    body = (b"\x7f" + b"\x02\x02\x02"                 # vendor action, private OUI
            + b"INJECTDIAG" + struct.pack("<I", n) + b"\x00" * 24)
    return RT + hdr + body

def mksock(sndbuf=None):
    """Open one non-blocking raw socket on the interface, optionally resized."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    if sndbuf:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sndbuf)
    s.bind((IFACE, 0))
    s.setblocking(False)
    return s

def burst(factory, n, gap, reopen):
    """Send n frames under one socket regime and tally what the kernel did.

    factory makes a socket; reopen says whether to make a fresh one per frame,
    which is the difference between the two injectors in this study. Returns
    the counts of accepted, EAGAIN and other refusals, and the first error.
    """
    ok = eagain = other = 0
    firsterr = None
    s = None
    try:
        if not reopen:
            s = factory()
        for i in range(n):
            if reopen:
                s = factory()
            try:
                s.send(frame(i)); ok += 1
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    eagain += 1
                else:
                    other += 1
                if firsterr is None:
                    firsterr = "%s (errno %s)" % (e.strerror, e.errno)
            if reopen:
                s.close(); s = None
            if gap:
                time.sleep(gap)
    except OSError as e:
        return dict(ok=ok, eagain=eagain, other=other,
                    first_error="could not even open the socket: %s" % e)
    finally:
        if s is not None:
            s.close()
    return dict(ok=ok, eagain=eagain, other=other, first_error=firsterr)

N, GAP = 300, 1 / 24.0        # 300 frames at 24/s = 12.5 s, exactly owl's rate
res = {}
print("  test A  ONE socket held open, 24 frames/s, %d frames  <- this is owl" % N)
res["A_one_socket"] = burst(lambda: mksock(), N, GAP, False)
time.sleep(1)
print("  test B  a NEW socket every frame, same rate, same count  <- this is matrix.py")
res["B_fresh_socket"] = burst(lambda: mksock(), N, GAP, True)
time.sleep(1)
print("  test C  ONE socket but an 8 MB send buffer, same rate, same count")
res["C_one_socket_bigbuf"] = burst(lambda: mksock(8 * 1024 * 1024), N, GAP, False)
time.sleep(1)
print("  test D  ONE socket, no pacing at all, 1000 frames  <- how deep is the pipe")
res["D_flat_out"] = burst(lambda: mksock(), 1000, 0, False)

print("  ............................................................")
for k, v in res.items():
    print("     %-22s accepted %4d   EAGAIN %4d   other %3d   %s"
          % (k, v["ok"], v["eagain"], v["other"], v["first_error"] or ""))
json.dump(res, open(OUTJ, "w"), indent=1)
PY

# --------------------------------------------------------- 5. the pcap counter
cat > "$OUT/count.py" <<'PY'
import struct, sys, json, os
SRC, MAGIC = bytes.fromhex("020202020202"), b"INJECTDIAG"

def count(path):
    """Count frames in one capture, and how many carry the injected marker.

    Returns (matching, total), or (None, None) when the capture is missing or
    too short to hold a header, which is how a failed capture is told apart
    from a capture that heard nothing.
    """
    if not os.path.exists(path) or os.path.getsize(path) < 25:
        return None, None
    n = tot = 0
    with open(path, "rb") as f:
        h = f.read(24)
        en = "<" if h[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        dlt = struct.unpack(en + "I", h[20:24])[0]
        while True:
            ph = f.read(16)
            if len(ph) < 16: break
            cl = struct.unpack(en + "IIII", ph)[2]
            d = f.read(cl)
            if len(d) < cl: break
            tot += 1
            if dlt == 127:
                if len(d) < 8: continue
                d = d[struct.unpack("<H", d[2:4])[0]:]
            if len(d) >= 16 and d[10:16] == SRC and MAGIC in d:
                n += 1
    return n, tot

ho, to = count(sys.argv[1])
hs, ts = count(sys.argv[2])
tx = json.load(open(sys.argv[3]))
att = sum(v["ok"] + v["eagain"] + v["other"] for v in tx.values())
acc = sum(v["ok"] for v in tx.values())
json.dump(dict(attempted=att, accepted_by_kernel=acc,
               heard_by_other_card=ho, frames_in_other_capture=to,
               heard_by_self=hs, frames_in_self_capture=ts),
          open(sys.argv[4], "w"), indent=1)
print("  ............................................................")
print("  frames the kernel ACCEPTED from us   : %d of %d attempted" % (acc, att))
print("  frames the OTHER card actually heard : %s   (that capture held %s frames of all kinds)"
      % ("CAPTURE FAILED" if ho is None else ho, "-" if to is None else to))
print("  frames this card heard from ITSELF   : %s   (that capture held %s frames of all kinds)"
      % ("CAPTURE FAILED" if hs is None else hs, "-" if ts is None else ts))
PY

run_direction "$A" "$B" "AtoB"
run_direction "$B" "$A" "BtoA"

# ---------------------------------------------------------------- 6. verdict
line; say "[6] KERNEL MESSAGES DURING THE TEST (usb resets, firmware complaints)"
dmesg 2>/dev/null | tail -40 | grep -iE 'usb|mt76|rtl|80211|reset|firmware|error' | tail -15 | sed 's/^/  /'
say "  (nothing listed above means nothing was logged, which is good)"

line
python3 - "$OUT" "$A" "$B" <<'PY'
import json, os, sys
OUT, A, B = sys.argv[1], sys.argv[2], sys.argv[3]

def load(tag):
    """Read one direction's verdict, per-regime results and driver counter."""
    v = json.load(open(os.path.join(OUT, tag + "_verdict.json")))
    x = json.load(open(os.path.join(OUT, tag + "_tx.json")))
    try:
        d = int(open(os.path.join(OUT, tag + "_drvtx.txt")).read().strip())
    except Exception:
        d = -1
    return v, x, d

try:
    vab, xab, dab = load("AtoB")
    vba, xba, dba = load("BtoA")
except Exception as e:
    print("VERDICT: the test itself did not finish (%s)." % e)
    print("Keep /tmp/inject_diag as it is: the partial transcript still says")
    print("which step stopped, and rerunning discards it.")
    raise SystemExit(1)

def radiated(v):
    """True when either capture heard the frames, which is the only proof."""
    return (v["heard_by_other_card"] or 0) > 0 or (v["heard_by_self"] or 0) > 0

ab, ba = radiated(vab), radiated(vba)
print("=" * 62)
if ab and ba:
    print("VERDICT: YES. BOTH CARDS PUT FRAMES FROM 02:02:02:02:02:02 ON THE AIR.")
    print("         The radios are fine. Whatever is wrong is above the radio.")
elif ab:
    print("VERDICT: YES, BUT ONLY %s CAN TRANSMIT." % A)
    print("         Make %s the transmitter and %s the sniffer." % (A, B))
elif ba:
    print("VERDICT: YES, BUT ONLY %s CAN TRANSMIT." % B)
    print("         Make %s the transmitter and %s the sniffer." % (B, A))
else:
    print("VERDICT: NO. NEITHER CARD PUT A SINGLE FRAME ON THE AIR.")
    print("         This is hardware or driver. owl is not the problem.")
print("=" * 62)

for tag, x, v, d in (("%s  ->  %s" % (A, B), xab, vab, dab),
                     ("%s  ->  %s" % (B, A), xba, vba, dba)):
    a = x["A_one_socket"]; b = x["B_fresh_socket"]
    c = x["C_one_socket_bigbuf"]; f = x["D_flat_out"]
    print("\n  %s" % tag)
    print("     one socket, 24/s   (owl's way)      : %4d accepted, %4d refused EAGAIN" % (a["ok"], a["eagain"]))
    print("     fresh socket each  (matrix.py's way): %4d accepted, %4d refused EAGAIN" % (b["ok"], b["eagain"]))
    print("     one socket, 8 MB buffer             : %4d accepted, %4d refused EAGAIN" % (c["ok"], c["eagain"]))
    print("     one socket, flat out                : %4d accepted, %4d refused EAGAIN" % (f["ok"], f["eagain"]))
    print("     driver's transmit counter moved by  : %s packets" % (d if d >= 0 else "unknown"))
    print("     heard on the air                    : %s by the other card, %s by itself"
          % (v["heard_by_other_card"], v["heard_by_self"]))
    if a["eagain"] and not b["eagain"]:
        print("     >> the socket is the problem, not the radio. Holding one socket open")
        print("        jams it; opening a fresh one does not. owl is fixable.")
    if a["eagain"] and not c["eagain"]:
        print("     >> an 8 MB send buffer removes the stall completely. Raise")
        print("        net.core.wmem_max and net.core.wmem_default and rerun owl.")
    if a["eagain"] and b["eagain"] and c["eagain"]:
        print("     >> every regime jams. The card is not completing transmits at all.")
        print("        That is the driver or the USB link. Move the stick to another")
        print("        port on a different controller and rerun this script.")
    if a["ok"] > 200 and not v["heard_by_other_card"] and not v["heard_by_self"]:
        print("     >> the kernel accepted the frames and NOTHING reached the air.")
        print("        The driver is silently swallowing injection on this card.")
    if (v["heard_by_self"] or 0) > 0 and (v["heard_by_other_card"] or 0) == 0:
        print("     >> it transmits, but the other card cannot hear it. Check the")
        print("        other card's channel, or move the aerials further apart.")
print()
PY
line
say "Ran in $(( $(date +%s) - T_START )) seconds."
say "Everything is in /tmp/inject_diag/, including the two captures."
