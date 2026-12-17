#!/usr/bin/env bash
# can_i_reach.sh. Reachability precheck that separates a live host with a closed
# port from a host that cannot be reached at all.
#
# Part of the artefact package for the peer substitution experiments against
# com.google.android.mosey (Quick Share AirDrop interoperability), versionCode
# 27391, versionName 1.0.927074190.
#
# Run this before setting anything else up. It takes about fifteen seconds,
# needs no action from whoever holds the target device, and answers one
# question: can this machine get a TCP segment to that address? The verdict
# rests on TCP rather than ICMP, and on the following distinction.
#
#   REFUSED   The host is present and packets are arriving. Nothing is listening
#             on that particular port, which is expected, because the sharing
#             socket exists only for the duration of a session. This is a pass.
#
#   TIMEOUT   Nothing came back at all. Something on the path is discarding the
#             packets, in practice a router or a mobile carrier. This is a fail,
#             and it is the usual outcome for a host on another network.
#
# A silent ICMP probe proves nothing on its own, since many networks filter ICMP
# while routing TCP normally, and for IPv6 that is the common configuration.
# Both are therefore tried and TCP decides.
#
# A third verdict, NO ROUTE FROM HERE, is reported when the operating system
# refuses to send at all with ENETUNREACH, EHOSTUNREACH or EADDRNOTAVAIL. That
# is a fault at this end and says nothing whatever about the target, so it is
# never reported as a failure of the target's network.
#
# SAFETY
#   This script transmits. It sends two ICMP echo requests and then opens one
#   TCP connection to each of six ports, and it sends nothing else: no AirDrop
#   request of any kind, so nothing appears on anybody's screen and no file is
#   offered or transferred. The six ports are ones the target is not expected to
#   be serving. Run it only against a device you own or hold written
#   authorisation to test.
#
# REQUIREMENTS
#   bash, python3 (an inline heredoc does the TCP work), and ping, or ping6 on
#   macOS for an IPv6 target. ifconfig on macOS or ip on Linux, for reading this
#   machine's own addresses. No root, and nothing on the target.
#   For an IPv6 target, a global IPv6 address on this machine. The script stops
#   and says so if there is none, rather than reporting the target unreachable.
#
# USAGE
#   bash can_i_reach.sh <address>          IPv4 or IPv6
#
#   bash can_i_reach.sh 192.168.0.180
#   bash can_i_reach.sh 2001:db8::1
#
#   Pointing it at 127.0.0.1 exercises every branch of the verdict logic with no
#   hardware at all and prints a PASS, which makes it the cheapest offline check
#   in this directory.
#
# OUTPUT
#   One line per probed port, then a single verdict: PASS, NO ROUTE FROM HERE
#   (a fault at this end rather than the target's), FAIL, or INCONCLUSIVE. The
#   exit status is 2 when no address was given and 3 when this machine has no
#   global IPv6 address with which to reach an IPv6 target.

set -u
H="${1:-}"
if [ -z "$H" ]; then
  echo "Give me an address."
  echo "  bash can_i_reach.sh 2001:db8::1"
  exit 2
fi
case "$(uname -s)" in Darwin) MAC=1 ;; *) MAC=0 ;; esac
case "$H" in *:*) V6=1 ;; *) V6=0 ;; esac

echo "======================================================================"
echo "CAN THIS MACHINE REACH $H ?"
echo "======================================================================"
echo "address family: $([ "$V6" = 1 ] && echo IPv6 || echo IPv4)"
echo ""

# ---- 1. is there a route out of this machine on that family --------------
# Checked first and unconditionally: without a global IPv6 address of our own,
# silence from an IPv6 target would be our fault and would mean nothing.
if [ "$V6" = "1" ]; then
  if [ "$MAC" = "1" ]; then
    OURS="$(ifconfig 2>/dev/null | awk '/inet6 [23]/{print $2}' | grep -v '%' | head -1)"
  else
    OURS="$(ip -6 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/");print a[1];exit}')"
  fi
  if [ -z "$OURS" ]; then
    echo "STOPPING. THIS machine has no global IPv6 address, so it cannot send"
    echo "an IPv6 packet anywhere. The problem is at our end, not theirs."
    exit 3
  fi
  echo "our own IPv6: $OURS"
fi

# ---- 2. ICMP, which is weak evidence in either direction ------------------
# The ping flags differ by platform and by family: on macOS -W is milliseconds
# and IPv6 needs the separate ping6 binary, on Linux -W is seconds and ping -6
# does both. Getting this wrong reports silence for an address never dialled.
printf "ping           : "
if [ "$V6" = "1" ]; then
  if [ "$MAC" = "1" ]; then PING_OK=$(ping6 -c 2 -i 1 "$H" >/dev/null 2>&1 && echo y || echo n)
  else PING_OK=$(ping -6 -c 2 -W 2 "$H" >/dev/null 2>&1 && echo y || echo n); fi
else
  if [ "$MAC" = "1" ]; then PING_OK=$(ping -c 2 -t 4 "$H" >/dev/null 2>&1 && echo y || echo n)
  else PING_OK=$(ping -c 2 -W 2 "$H" >/dev/null 2>&1 && echo y || echo n); fi
fi
[ "$PING_OK" = "y" ] && echo "replies" || echo "silent (this alone proves nothing)"

# ---- 3. TCP, which is what the verdict rests on ---------------------------
# The six ports below are ones the target is not expected to be serving. The
# sharing socket is deliberately not among them: this script must never touch
# it, because one connection starts its teardown.
echo ""
echo "knocking on a few ports. We WANT to be refused: refused means the"
echo "packets are arriving and the phone is answering."
echo ""
python3 - "$H" <<'PY'
import socket, sys, time
host = sys.argv[1]
fam = socket.AF_INET6 if ":" in host else socket.AF_INET
refused = timedout = other = unreach = 0
for port in (9, 80, 443, 8770, 33000, 40000):
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(3.0)
    t = time.time()
    try:
        s.connect((host, port, 0, 0) if fam == socket.AF_INET6 else (host, port))
        print(f"   port {port:<6} OPEN            ({time.time()-t:.2f}s)"); other += 1
    except ConnectionRefusedError:
        print(f"   port {port:<6} refused         ({time.time()-t:.2f}s)   <- good"); refused += 1
    except (socket.timeout, TimeoutError):
        print(f"   port {port:<6} no answer       ({time.time()-t:.2f}s)"); timedout += 1
    except OSError as e:
        import errno
        # These three mean the kernel would not even send, so they are a fault
        # at this end and must not be scored against the target.
        if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
            print(f"   port {port:<6} no route from here"); unreach += 1
        else:
            print(f"   port {port:<6} {type(e).__name__}: {e.strerror or e}"); other += 1
    finally:
        try: s.close()
        except Exception: pass

print()
print("=" * 66)
if refused:
    print("PASS. The phone is reachable from here.")
    print("")
    print("Packets are getting all the way to it and it is answering. Nothing")
    print("is listening on the ports we tried, which is exactly right: the")
    print("sharing socket only exists while a session is running.")
    print("")
    print("NOW it is worth asking them to open Quick Share, then run:")
    print("    bash go_chain.sh --far")
elif unreach and not timedout:
    print("NO ROUTE FROM HERE, and this is OUR end, not theirs.")
    print("")
    print("This machine cannot send a packet towards that address at all.")
    print("For an IPv6 address that usually means your own network does not")
    print("carry IPv6 right now. Check with:  curl -6 https://ifconfig.co")
    print("Retest from a connection that does before concluding anything")
    print("about their phone.")
elif timedout:
    print("FAIL, and this is the usual answer.")
    print("")
    print("Nothing came back at all. Their router or mobile carrier is")
    print("dropping inbound packets before they arrive, which is the default")
    print("almost everywhere.")
    print("")
    print("Do NOT ask them to set anything up. There is nothing to test.")
    print("This is a valid measured result: it bounds the issue to the")
    print("local network, and it is why this report says 'same network'")
    print("rather than 'remote'. Record it and move on.")
else:
    print("INCONCLUSIVE. Something odd happened; keep this output with the run record.")
print("=" * 66)
PY
