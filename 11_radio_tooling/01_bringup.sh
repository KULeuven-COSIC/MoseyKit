#!/usr/bin/env bash
# 01_bringup.sh. Brings two monitor-mode adapters up as the transport for the
# radio route: one carrying the AWDL data path, one reserved for injection.
#
# Part of the artefact package for the monitor-mode radio route against
# com.google.android.mosey (Quick Share AirDrop interoperability). This route
# was built and then judged not worth completing; nothing in this component
# produced a number in the paper. Read 11_radio_tooling/README.md first.
#
# Method:
#   Two adapters, two roles, because one adapter cannot both hold a
#   synchronised data path and transmit forged frames at will.
#
#     DATA    a MediaTek mt76 adapter, put into monitor mode and handed to the
#             open AWDL implementation `owl`, which presents the data path as
#             the ordinary Linux interface awdl0 so the kernel's own TCP/IP
#             stack can answer on it.
#     INJECT  a second adapter (an Alfa AWUS1900, rtl8814au) reserved for
#             inject_service.py, which only ever transmits and never needs a
#             link-layer acknowledgement.
#
#   The data adapter's address is forced to OUR_MAC and the link-local IPv6
#   address is then pinned to the RFC 4291 modified EUI-64 form of that
#   address, because `owl` does not assign an address itself: the kernel does,
#   by stateless autoconfiguration, and that yields the expected address only
#   while addr_gen_mode is 0. A distribution that has left stable-privacy
#   addressing in place therefore produces an interface at an address no peer
#   was ever told about, which is why the address is set and then checked.
#
#   Every step is idempotent. Running the script again after a failure is the
#   intended recovery.
#
# SAFETY
#   This script does not transmit any AWDL frame itself, but it starts `owl`,
#   which does, and it prepares the adapter that inject_service.py transmits
#   from. It therefore reduces the transmit power on both adapters to 100 mBm,
#   which is 1 dBm, and stops if no command to reduce it is accepted. That stop
#   is correct and must not be worked around: the default on these cards is up
#   to 30 dBm, about a thousand times the power, and at full power the
#   injection reaches every Apple device on the floor, none of which has
#   consented to anything. Run this only in a room with no third-party Apple
#   device close enough to hear it.
#
# REQUIREMENTS
#   Linux, bash, root. External binaries: iw, ip, sysctl, pkill, python3 (an
#   inline heredoc derives the link-local address), and `owl` on PATH. Two
#   wireless adapters whose drivers accept monitor mode, one of which accepts
#   active monitor mode if the data path is to acknowledge anything.
#
#   Hardware: tier 4. Two USB adapters on separate controllers, a handset with
#   Quick Share open, and an Apple device with its share sheet open.
#
# USAGE
#   sudo ./01_bringup.sh <data_iface> <inject_iface> [our_mac] [channel] [regdom]
#
#     sudo ./01_bringup.sh wlan1 wlan2
#     sudo ./01_bringup.sh wlan1 wlan2 02:02:02:02:02:02 44 XX
#
#   Positional arguments, in order:
#     data_iface     required. The adapter that carries the data path.
#     inject_iface   required. The adapter reserved for injection.
#     our_mac        default 02:02:02:02:02:02, a locally administered address
#                    no real device holds, which is what makes the forged
#                    frames identifiable in a capture and in the handset's log.
#     channel        default 44.
#     regdom         default BE. Pass your own ISO 3166-1 alpha-2 code. Unlike
#                    03_election/session.py, which reads AWDL_REGDOM and
#                    defaults to the world domain 00, this script hard-codes a
#                    national default; it was left as it stands under the
#                    package's no-behaviour-change rule and is recorded in
#                    _PARAMETERS.md as a known issue.
#
# OUTPUT
#   A running `owl` logging to /tmp/owl.log, the awdl0 interface up with one
#   pinned link-local address, and a closing block naming the attacker's AWDL
#   address, the injection interface and channel, whether active monitor mode
#   was accepted, and the two commands that test the data path. Exits non-zero
#   with a named reason at the first step that cannot be completed.

set -u

DATA_IF="${1:?data interface, e.g. wlan1 (the mt76)}"
INJ_IF="${2:?inject interface, e.g. wlan2 (the Alfa)}"
OUR_MAC="${3:-02:02:02:02:02:02}"
CHAN="${4:-44}"
REGDOM="${5:-BE}"

# fe80:: prefix with the modified EUI-64 of OUR_MAC. For 02:02:02:02:02:02 that
# is fe80::2:2ff:fe02:202, which is the address the handset has already dialled
# in earlier runs, so it must not be allowed to drift.
OUR_V6="$(python3 - "$OUR_MAC" <<'PY'
import sys, ipaddress
m=[int(x,16) for x in sys.argv[1].split(':')]
b=bytes([0xfe,0x80,0,0,0,0,0,0, m[0]^0x02, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]])
print(ipaddress.IPv6Address(b))
PY
)"

say()  { printf '\n=== %s\n' "$*"; }
fail() { printf '\n!!! %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "run me with sudo"

say "regulatory domain -> $REGDOM"
iw reg set "$REGDOM"
sleep 1
iw reg get | head -5

# ---------------------------------------------------------------- inject side
say "injection interface $INJ_IF -> monitor, channel $CHAN, 1 dBm"
ip link set "$INJ_IF" down
iw dev "$INJ_IF" set type monitor || fail "$INJ_IF will not go monitor"
ip link set "$INJ_IF" up
iw dev "$INJ_IF" set channel "$CHAN" || fail "$INJ_IF will not take channel $CHAN"
if ! iw dev "$INJ_IF" set txpower fixed 100; then
  iw phy "$(cat /sys/class/net/$INJ_IF/phy80211/name 2>/dev/null)" \
     set txpower fixed 100 \
  || fail "could not reduce the transmit power on $INJ_IF.

  This is not cosmetic, and it used to print '(continuing)' and carry on.
  100 mBm is 1 dBm; the default on this card is up to 30 dBm, about a
  thousand times the power, and the injector is about to transmit. At full
  power we reach the whole floor and take over AirDrop for every Apple
  device on it, none of whom have consented to anything.

  Try a different USB port, then run this again."
fi
ACT_TX="$(iw dev "$INJ_IF" info | sed -n "s/.*txpower \([0-9.-]*\).*/\1/p")"
echo "  injection power now: ${ACT_TX:-unknown} dBm"
iw dev "$INJ_IF" info | sed 's/^/  /'

# ------------------------------------------------------------------ data side
say "data interface $DATA_IF -> monitor, ACTIVE if the driver allows it"
ip link set "$DATA_IF" down
ip link set "$DATA_IF" address "$OUR_MAC" || fail "cannot set MAC on $DATA_IF"

ACTIVE=no
if iw dev "$DATA_IF" set monitor active 2>/dev/null; then
  ACTIVE=yes
else
  iw dev "$DATA_IF" set type monitor || fail "$DATA_IF will not go monitor"
fi
ip link set "$DATA_IF" up
iw dev "$DATA_IF" set channel "$CHAN" || fail "$DATA_IF will not take channel $CHAN"
if ! iw dev "$DATA_IF" set txpower fixed 100; then
  iw phy "$(cat /sys/class/net/$DATA_IF/phy80211/name 2>/dev/null)" \
     set txpower fixed 100 \
  || fail "could not reduce the transmit power on $DATA_IF. See above."
fi
ACT_TX2="$(iw dev "$DATA_IF" info | sed -n "s/.*txpower \([0-9.-]*\).*/\1/p")"
echo "  data power now: ${ACT_TX2:-unknown} dBm"
echo "  active monitor: $ACTIVE"
echo "  MAC now: $(cat /sys/class/net/$DATA_IF/address)"
# A driver that resets the address when the interface type changes leaves the
# data path at an address no peer was told about, so stop here rather than
# bringing up something unreachable.
[ "$(cat /sys/class/net/$DATA_IF/address)" = "$OUR_MAC" ] \
  || fail "the driver reset the address when the interface type changed. Set the address after the type change, or use an adapter whose driver preserves it"

# ---------------------------------------------------------------------- sysctl
# `owl`'s open_tun() does not assign an IPv6 address on Linux: the kernel does,
# by stateless autoconfiguration from the tap's link-layer address. That yields
# the RFC 4291 modified EUI-64 address only while addr_gen_mode is 0, and both
# systemd and NetworkManager commonly set stable-privacy, which is 2 or 3.
say "forcing EUI-64 address generation for new interfaces"
sysctl -w net.ipv6.conf.default.addr_gen_mode=0
sysctl -w net.ipv6.conf.all.disable_ipv6=0
sysctl -w net.ipv6.conf.default.disable_ipv6=0
sysctl -w net.ipv6.conf.default.accept_dad=0

# ------------------------------------------------------------------------ OWL
# The card was put into monitor mode above, so -N is correct here. `owl`'s
# set_monitor_mode() in daemon/netutils.c always sets NL80211_MNTR_FLAG_ACTIVE
# and aborts start-up when the driver rejects it, and -N skips that call
# altogether. `owl`'s own warning against -N addresses the case where the card
# was not already in monitor mode, which is not the case here.
say "starting owl on $DATA_IF (channel $CHAN)"
pkill -x owl 2>/dev/null; sleep 1
( owl -i "$DATA_IF" -c "$CHAN" -N -vv >/tmp/owl.log 2>&1 & )
sleep 4

grep -q "WLAN device" /tmp/owl.log || { tail -30 /tmp/owl.log; fail "owl did not start; see /tmp/owl.log"; }
grep -i "addr $OUR_MAC\|addr 2:2:2:2:2:2" /tmp/owl.log || echo "  (check owl's reported addr by hand)"

say "awdl0 state"
ip link show awdl0 | sed 's/^/  /'
ip -6 addr show dev awdl0 | sed 's/^/  /'

HAVE="$(ip -6 -o addr show dev awdl0 scope link | awk '{print $4}' | cut -d/ -f1)"
if [ "$HAVE" != "$OUR_V6" ]; then
  echo "  fixing address: have '$HAVE', want '$OUR_V6'"
  ip -6 addr flush dev awdl0
  ip -6 addr add "${OUR_V6}/64" dev awdl0 scope link nodad
fi
ip -6 addr show dev awdl0 | sed 's/^/  /'

cat <<EOF

--------------------------------------------------------------------------
Transport is up.

  attacker AWDL address : ${OUR_V6}%awdl0
  injection interface   : ${INJ_IF} (channel ${CHAN})
  active monitor on data: ${ACTIVE}
  owl log               : /tmp/owl.log   (SIGUSR1 owl for stats)

NEXT: start the injector, then run the GO/NO-GO test:

  # 1. get the Pixel's current AWDL MAC (it rotates on every daemon restart)
  adb logcat -d | grep -o 'Starting mosey0 at [0-9a-f:]\\{17\\}' | tail -1

  # 2. GO/NO-GO -- does the attacker have a reachable address on the data path?
  ping6 -c 5 -i 0.3 -I awdl0 fe80::<pixel-eui64>

  # 3. definitive L4 version (also the prerequisite for the inbound variant)
  PORT=\$(adb logcat -d | grep -o 'listening on port: [0-9]*' | tail -1 | grep -o '[0-9]*')
  nc -6 -vz "fe80::<pixel-eui64>%awdl0" "\$PORT"
--------------------------------------------------------------------------
EOF
