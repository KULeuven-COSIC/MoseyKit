#!/usr/bin/env python3
"""Establish whether this machine's own IPv6 works before judging a target's.

When a probe sent to a handset goes silent there are two explanations, and they
are not distinguishable from the silence alone: the target's network is
discarding the packets, or this machine never had a usable IPv6 path in the
first place. This tool separates them in that order. Part 1 enumerates the
global IPv6 addresses configured on this machine and then opens a TCP
connection to three public resolvers that answer from anywhere with working
IPv6. If none of them answers, the tool exits without saying anything at all
about the target, because at that point nothing it could say would mean
anything. Only once its own end is proven does Part 2 ping the target and knock
on six ports it is not expected to be serving, and a refusal or a reset counts
as a pass, since only the target host itself can generate one.

The distinction matters for the reported result. A firewall that drops inbound
IPv6 at the target's router bounds the attack to networks which permit inbound
traffic, and that bound is a measurement worth recording rather than a failed
run.

SAFETY
    This tool transmits, but only ICMP echo requests and TCP connection
    attempts, and it never sends an AirDrop request, so it puts nothing on
    anybody's screen. The six ports it knocks on are ports the target is not
    expected to be serving, and it opens at most one connection to each. Aim it
    only at a host you own or hold written authorisation to test. Note that
    Part 1 contacts three third-party public resolvers, which will see this
    machine's address.

REQUIREMENTS
    Python 3.8 or later, standard library only. External binaries: ifconfig,
    for reading this machine's own addresses, and ping6. No root. A global IPv6
    address on this machine, without which Part 1 stops and says so.

USAGE
    python3 v6_selftest.py                 check this machine's end only
    python3 v6_selftest.py <target>        check this end, then the target

    python3 v6_selftest.py 2001:db8::1

    The target must be a global IPv6 address; the tool refuses anything that
    does not parse as one. Exit status is 0 when the checks complete, and 3
    when this machine has no global IPv6 address or reaches none of the three
    known hosts, in which case no verdict about the target is printed.
"""
import socket, subprocess, sys, time

# Hosts that answer a TCP connection over IPv6 from anywhere with working IPv6.
KNOWN = [
    ("Google public DNS",  "2001:4860:4860::8888", 53),
    ("Cloudflare DNS",     "2606:4700:4700::1111", 443),
    ("Quad9 DNS",          "2620:fe::fe",          443),
]


def sh(a, t=10):
    """Run a command and return its standard output.

    Args:
        a: argument vector, run without a shell.
        t: seconds to wait before giving up.

    Returns:
        Standard output as a string, or an empty string if the command timed
        out, is not installed, or otherwise failed. Never raises, because every
        caller treats absent output as "could not tell".
    """
    try:
        return subprocess.run(a, capture_output=True, text=True, timeout=t).stdout
    except Exception:
        return ""


def our_v6():
    """List this machine's own global IPv6 addresses, parsed from ifconfig.

    Only addresses whose first character is 2 or 3 are kept, which is the
    global unicast range, and any address carrying a "%zone" suffix is skipped
    because that marks it link-local. An address is classed as temporary when
    ifconfig calls it temporary or does not call it secured, which is the
    macOS spelling for a privacy address.

    Returns:
        A list of (interface, address, is_temporary) triples, empty when this
        machine holds no global IPv6 address at all.
    """
    out, cur, found = sh(["ifconfig"]), None, []
    for line in out.splitlines():
        if line and not line[0].isspace():
            cur = line.split(":")[0]
        s = line.strip()
        if s.startswith("inet6 ") and "%" not in s.split()[1]:
            a = s.split()[1]
            if a[0] in "23":
                found.append((cur, a, "temporary" in s or "secured" not in s))
    return found


def tcp(addr, port, timeout=4.0):
    """Open one IPv6 TCP connection and classify the outcome.

    The classification is the whole point of the tool: OPEN, refused and reset
    all prove that packets reached the host and it answered, whereas timeout
    proves only that nothing came back.

    Args:
        addr: IPv6 address to dial.
        port: TCP port to dial.
        timeout: seconds allowed for the connection attempt.

    Returns:
        A (verdict, seconds) pair. The verdict is "OPEN", "refused", "reset",
        "timeout", or the operating system's error string for anything else.
    """
    t = time.time()
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((addr, port, 0, 0))
        return "OPEN", time.time() - t
    except ConnectionRefusedError:
        return "refused", time.time() - t
    except ConnectionResetError:
        return "reset", time.time() - t
    except (socket.timeout, TimeoutError):
        return "timeout", time.time() - t
    except OSError as e:
        return "%s" % (e.strerror or e), time.time() - t
    finally:
        try:
            s.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Part 1. This machine's own end, which is checked first and unconditionally.
# ---------------------------------------------------------------------------
print("=" * 70)
print("PART 1.  Does THIS machine have working IPv6 at all?")
print("=" * 70)
mine = our_v6()
if not mine:
    print("  NO global IPv6 address on this machine.")
    print()
    print("  This machine cannot send an IPv6 packet anywhere, so any silence")
    print("  from a target is OUR end and says nothing about theirs.")
    print("  Many campus and enterprise networks hand out no IPv6. Move to a")
    print("  network or a phone hotspot that does and run this again.")
    sys.exit(3)
for iface, a, temp in mine:
    print("  %-6s %s%s" % (iface, a, "   (temporary)" if temp else ""))

print()
ok = 0
for name, addr, port in KNOWN:
    v, s = tcp(addr, port)
    print("  %-20s [%s]:%-4d  %-9s %.2fs" % (name, addr, port, v, s))
    if v in ("OPEN", "refused", "reset"):
        ok += 1
print()
if ok == 0:
    print("  Our IPv6 reaches NOTHING on the internet, even hosts that always")
    print("  answer. The problem is this machine or this network, not the target.")
    sys.exit(3)
print("  Our IPv6 works: %d of %d known hosts answered." % (ok, len(KNOWN)))

if len(sys.argv) < 2:
    print("\n  Pass the target's address to test it:")
    print("     python3 v6_selftest.py 2001:db8::1")
    sys.exit(0)

tgt = sys.argv[1]
try:
    socket.inet_pton(socket.AF_INET6, tgt)
except OSError:
    sys.exit("\n%r is not a valid IPv6 address. It needs its double colon." % tgt)

# ---------------------------------------------------------------------------
# Part 2. The target, reached only because Part 1 proved our own end works.
# A refusal or a reset is the pass condition: only the target host itself can
# generate one, so either proves the packets arrived.
# ---------------------------------------------------------------------------
print()
print("=" * 70)
print("PART 2.  The target: %s" % tgt)
print("=" * 70)
p = sh(["ping6", "-c", "2", "-i", "1", tgt], t=12)
print("  ping6: %s" % ("replies" if "bytes from" in p else "silent (proves nothing on its own)"))
print()
res = []
for port in (9, 80, 443, 8770, 33000, 40000):
    v, s = tcp(tgt, port, 4.0)
    print("  port %-6d %-12s %.2fs%s" % (port, v, s, "   <- good" if v in ("refused", "reset") else ""))
    res.append(v)
print()
print("=" * 70)
if any(v in ("refused", "reset", "OPEN") for v in res):
    print("PASS. Packets are arriving at their phone and it is answering.")
    print()
    print("Their network permits inbound IPv6. Now run the attack, with an Apple")
    print("device beside their phone and Quick Share set to receive from everyone:")
    print()
    print("   python3 chain.py --host %s \\" % tgt)
    print("           --file payload.jpg --name \"NOT-A-REAL-DEVICE-1\"")
else:
    print("FAIL, and this is the usual answer.")
    print()
    print("Our own IPv6 is proven working by PART 1, so the packets are being")
    print("dropped on their side, almost certainly by their router's default")
    print("inbound firewall. Nothing on their phone can change that.")
    print()
    print("This is a real result: it bounds the attack to networks that permit")
    print("inbound traffic, and it makes that firewall the mitigation. Record it.")
print("=" * 70)
