#!/usr/bin/env python3
"""
Measures whether an unprivileged peer on the same Wi-Fi network can locate the
ephemeral TCP port the target opens for a sharing session, using no root on
either machine and no cable to the target.

Method:
    Two searches run at once, both from an ordinary user account. A port sweep
    makes non-blocking connect() calls across the ephemeral range, and an mDNS
    listener sits passively on the multicast group in case the port is
    advertised there, in which case no sweep would be needed at all. Every
    sweep is timestamped against the wall clock so that its coverage can be
    checked afterwards against the independently measured lifetime of the
    socket, rather than assumed.

    THE STARTING GUN.  The socket is reachable for only about 28 seconds, so
    when a sweep runs matters more than how fast it is. Two properties of the
    target supply the timing. It leaves the infrastructure Wi-Fi network when a
    transfer begins and rejoins it roughly half a minute before the socket
    closes, and that rejoining is observable to any peer on the same network as
    a change in ICMP reachability. This script therefore polls liveness
    continuously and, on the transition from absent to present, sprints: it
    sweeps back to back for the next 45 seconds. That is what makes a sweep
    overlap a socket which is only open for tens of seconds, instead of landing
    in the gaps by luck. Two fallbacks keep a run from being wasted when the
    gun never fires. A sweep runs at least every 15 seconds regardless, because
    the reachability transition can be shorter than the polling interval; and
    if ICMP has never once succeeded by 20 seconds in, the network is assumed
    to be filtering it and sweeping proceeds on the timer, because silence from
    ping is not evidence that the target is absent.

    SWEEP COST.  The target does not answer connection attempts to closed ports
    with a TCP reset; it drops them silently. A batch therefore always runs to
    its full timeout instead of completing early, so the cost of a pass is the
    number of batches multiplied by the timeout and not the number of ports.
    Large batches with a short timeout are the only workable choice: the
    defaults put the whole interval in three batches of 6,000 at 2.5 seconds,
    an upper bound of 7.5 seconds per pass, and the reference campaign measured
    4.6 to 8.1 seconds. Small batches with a long timeout take longer than the
    socket exists and step straight over it.

    THE INTERVAL SEARCHED.  The defaults sweep 32,768 to 47,000. The lower
    bound is the target kernel's configured ip_local_port_range, which is a
    configuration fact rather than an inference and can be read with
    "adb shell cat /proc/sys/net/ipv4/ip_local_port_range"; the range it
    reports is 32,768 to 60,999, or 28,232 ports. The upper bound is a measured
    property, not the kernel's: across more than 200 observed allocations every
    assigned port fell below 47,000, and the consecutive allocation campaign
    ranged from 32,799 to 46,819. Every assigned port was also odd, which
    halves the interval again, giving 7,116 candidates in the odd values of
    32,768 to 47,000 and a 12.8-bit search. This script sweeps the whole
    interval rather than the odd half of it, because skipping the even ports
    would make the run unable to falsify the odd-only observation it depends
    on; the 12.8-bit figure is the attacker's cost once that observation is
    accepted, and the honest thing is to keep quoting the kernel's own 28,232
    ports as the defender's entitlement alongside it.

    GROUND TRUTH.  This script never touches the debug cable, which is the
    point: it must be able to do everything an unprivileged network peer can
    do and nothing more. The comparison is made by the wrapper, go_port.sh,
    which runs a loop over adb in parallel with this sweep, reading the true
    port from the target's own socket table where root is available and from
    the target's log otherwise, and appending "<epoch seconds> <port>" to
    truth.txt whenever it changes. Both sides carry Unix timestamps: every
    sweep here records an "epoch" field alongside its relative "t", so a sweep
    and a socket lifetime can be aligned afterwards to the second. A port
    reported by both sides is a port an ordinary user found. A run in which the
    sweeps were correctly parameterised and still found nothing is a measured
    bound on reachability and should be reported as one; a run in which hardly
    any sweep completed says nothing either way, and the summary distinguishes
    the two rather than leaving it to the reader.

Methodological note, and why the first attempt's null result was discarded:
    An earlier version of this file is still present in the working tree, under
    8_port/ and 12_diagnose/. It produced a null result which meant nothing,
    and the reason is worth recording, because a reviewer who understands why
    the first attempt failed has grounds to trust the second.

    That version swept 32,768 to 50,000 in batches of 800 at a 4.0 second
    timeout. Against a target that drops rather than refuses, that is 22
    batches at a full 4.0 seconds each: 88 seconds for one pass, against a
    socket reachable for about 28. A pass could not fit inside the window, so
    finding nothing was the expected outcome whether or not the port was
    reachable, and the run had no power to detect what it was looking for. It
    also had no starting gun at all, so its sweeps were not even aligned with
    the window, and it kept no per-sweep records, so that could not be checked
    after the fact.

    The failure was one of scheduling and parameterisation, not of capability.
    The corrections are the ones described above: sweep on the reassociation
    transition; size the batch so a pass costs a handful of seconds rather than
    a minute and a half; narrow the interval to the measured one; and record
    every sweep with its duration, its reason and a wall-clock timestamp, so
    that a negative can be shown to have had the coverage to be meaningful.
    Note that the difference is not the concurrency primitive, which was
    selectors in both versions; the superseded file imports ThreadPoolExecutor
    but never uses it.

SAFETY:
    Strictly observational. It opens TCP connections and sends no payload of
    any kind, transmits nothing at all on the mDNS socket, changes no setting
    anywhere, and requires no privileges on either machine. Note that a sweep
    of several thousand ports is conspicuous on a network and may be
    indistinguishable from a hostile scan to anyone watching. Run it only
    against a device you own or are explicitly authorised to test, and only on
    a network you control: sweeping ports on a third party's device or network
    may be unlawful.

REQUIREMENTS:
    Python 3.8 or later on macOS or Linux, standard library only (selectors,
    struct, threading, resource). External command: ping. No root on either
    machine and no USB connection to the target. The host must be on the same
    Wi-Fi network as the target. UDP port 5353 must be bindable for the
    optional mDNS listener; if it is not, the condition is reported and
    sweeping continues without it.

    On macOS the terminal application must hold Local Network permission
    (System Settings > Privacy and Security > Local Network). Denied, every
    connection attempt fails silently and the run yields a false negative
    rather than an error, which is the most dangerous failure mode this tool
    has.

USAGE:
    python3 hunt.py --host ADDR [--lo N] [--hi N] [--seconds N]
                    [--batch N] [--timeout S] [--out FILE]

    The defaults, which are the reference configuration:

        python3 hunt.py --host 10.20.33.216 --lo 32768 --hi 47000 \
                --seconds 300 --batch 6000 --timeout 2.5 --out hunt.json

    Ordinarily run through the wrapper, which collects the ground truth over
    the cable at the same time and compares the two at the end:

        bash go_port.sh

    While it runs, trigger repeatedly from the Apple device: open the AirDrop
    sheet, cancel, wait, repeat. Each trigger is a fresh socket on a fresh
    port. Five minutes covers two or three attempts comfortably.

OUTPUT:
    Progress lines on stdout, each timestamped relative to the start of the
    run, and a JSON record at the path given by --out. The record holds every
    sweep with its duration, reason and results, every observed change in
    target reachability, any captured mDNS records with their port candidates,
    and the ports that answered, split into those seen in two or more sweeps
    and those seen only once. Treat a port seen once with suspicion and a port
    seen twice or more as found. Runs made with different sweep parameters are
    not comparable, so batch and timeout are recorded in the file alongside the
    results.
"""

import argparse
import json
import platform
import selectors
import socket
import struct
import subprocess
import sys
import threading
import time

T0 = time.time()
LOCK = threading.Lock()
HITS = []
MDNS = []
SWEEPS = []
REACH = []
STOP = threading.Event()
IS_MAC = platform.system() == "Darwin"


def now():
    """Return seconds elapsed since the run started, rounded to 0.1 s.

    Returns:
        Float offset from the module-level start time T0.
    """
    return round(time.time() - T0, 1)


def say(msg):
    """Print one progress line prefixed with the elapsed time.

    Args:
        msg: Text to print.

    Returns:
        None.
    """
    print(f"[t+{now():>6.1f}s] {msg}", flush=True)


# --------------------------------------------------------------------------
# Reachability probing. The target's return to the network is the trigger for
# a sweep, so this check must behave identically on both host platforms. Note
# that the -W option to ping takes milliseconds on macOS and seconds on Linux,
# and that -t bounds the whole run on macOS only. The two forms are not
# interchangeable, and using the wrong one makes every check meaningless.
# --------------------------------------------------------------------------
def alive(host):
    """Return True if the target replies to a single ICMP echo request.

    Args:
        host: IPv4 address of the target device.

    Returns:
        True if a reply arrived within the timeout, otherwise False. A False
        result may also mean that the network filters ICMP, so on its own it
        is not evidence that the target is absent.
    """
    cmd = (["ping", "-c", "1", "-W", "900", "-t", "2", host] if IS_MAC
           else ["ping", "-c", "1", "-W", "1", host])
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=3).returncode == 0
    except Exception:                            # noqa: BLE001
        return False


# --------------------------------------------------------------------------
# Passive mDNS capture. Requires no privileges. If the target advertises its
# port in a multicast DNS record, no port sweep is needed to find it.
# --------------------------------------------------------------------------
def mdns_listener(host):
    """Capture mDNS records that may carry the target's listening port.

    Joins the 224.0.0.251 multicast group on UDP port 5353 and keeps records
    that either originate from the target address or mention one of the
    sharing service names. Each captured record is scanned for 16-bit values
    in the ephemeral port range, which are retained as port candidates. Sends
    nothing itself. If the socket cannot be bound, the condition is reported
    and the function returns, leaving the port sweep to run on its own.

    Args:
        host: IPv4 address of the target device.

    Returns:
        None. Captured records are appended to the module-level MDNS list.
        Runs until the module-level STOP event is set.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except (AttributeError, OSError):
            pass
        s.bind(("", 5353))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     struct.pack("4sl", socket.inet_aton("224.0.0.251"),
                                 socket.INADDR_ANY))
        s.settimeout(1.0)
    except Exception as e:                       # noqa: BLE001
        say(f"mDNS listener could not start: {e}. Sweeping only.")
        return

    say("mDNS listener running.")
    seen = set()
    while not STOP.is_set():
        try:
            data, addr = s.recvfrom(9000)
        except socket.timeout:
            continue
        except Exception:                        # noqa: BLE001
            continue
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        low = txt.lower()
        if not (addr[0] == host or "airdrop" in low or "quickshare" in low
                or "nearby" in low or "mosey" in low):
            continue
        key = (addr[0], txt[:120])
        if key in seen:
            continue
        seen.add(key)
        cands = sorted({(data[i] << 8) | data[i + 1]
                        for i in range(len(data) - 1)
                        if 32000 <= ((data[i] << 8) | data[i + 1]) <= 61000})
        with LOCK:
            MDNS.append({"t": now(), "epoch": time.time(), "from": addr[0],
                         "text": txt[:400], "port_candidates": cands[:40]})
        say(f"mDNS from {addr[0]}: {txt[:110]}")
    s.close()


# --------------------------------------------------------------------------
# The sweep. Connections are non-blocking, started together and waited on as a
# single set, so a batch costs one timeout rather than one timeout per port.
# --------------------------------------------------------------------------
def raise_fd_limit(want):
    """Raise the soft file descriptor limit towards the requested value.

    Each port attempted in a batch consumes one descriptor, so the usable
    batch size is bounded by RLIMIT_NOFILE.

    Args:
        want: Number of descriptors the caller would like to have available.

    Returns:
        The soft limit in force after the attempt, or 256 if the limit could
        not be read or adjusted.
    """
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = want if hard == resource.RLIM_INFINITY else min(want, hard)
        if soft < target:
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            except ValueError:
                pass
        return resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except Exception:                            # noqa: BLE001
        return 256


def knock_batch(host, ports, timeout):
    """Attempt a non-blocking connection to every port in one batch.

    All sockets are created and connected first, then waited on together with
    a selector, so the batch costs a single timeout rather than one timeout
    per port. A port counts as open only if SO_ERROR is clear once its socket
    becomes writable. Because the target drops attempts to closed ports rather
    than refusing them, a batch containing no open port always runs for the
    full timeout.

    Args:
        host: IPv4 address of the target device.
        ports: Iterable of TCP port numbers to attempt in this batch.
        timeout: Seconds allowed for the batch as a whole.

    Returns:
        List of port numbers that accepted a connection.
    """
    sel = selectors.DefaultSelector()
    socks = {}
    for p in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setblocking(False)
            try:
                s.connect((host, p))
            except BlockingIOError:
                pass
            except Exception:                    # noqa: BLE001
                s.close()
                continue
            sel.register(s, selectors.EVENT_WRITE)
            socks[s] = p
        except OSError:
            break                                # no descriptors left

    found = []
    deadline = time.time() + timeout
    while socks and time.time() < deadline:
        for key, _ in sel.select(timeout=min(0.4, max(0.05, deadline - time.time()))):
            s = key.fileobj
            if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                try:
                    ok = s.getsockname() != s.getpeername()
                except Exception:                # noqa: BLE001
                    ok = True
                if ok:
                    found.append(socks[s])
            sel.unregister(s)
            s.close()
            del socks[s]

    for s in list(socks):
        try:
            sel.unregister(s)
            s.close()
        except Exception:                        # noqa: BLE001
            pass
    sel.close()
    return found


def sweep(host, lo, hi, batch, timeout):
    """Sweep a port range in consecutive batches.

    Args:
        host: IPv4 address of the target device.
        lo: First port of the range, inclusive.
        hi: Last port of the range, inclusive.
        batch: Number of ports attempted concurrently.
        timeout: Seconds allowed for each batch.

    Returns:
        Sorted list of the unique ports that accepted a connection during the
        pass. The pass returns early if the module-level STOP event is set.
    """
    found = []
    p = lo
    while p <= hi and not STOP.is_set():
        found.extend(knock_batch(host, range(p, min(p + batch, hi + 1)), timeout))
        p += batch
    return sorted(set(found))


def record(found, dur, why):
    """Record one completed sweep together with any ports it found.

    Args:
        found: Ports that answered during the sweep.
        dur: Duration of the sweep in seconds.
        why: Reason the sweep ran, one of "baseline", "sprint" or
            "opportunistic".

    Returns:
        None. Entries are appended to the module-level SWEEPS and HITS lists.
    """
    with LOCK:
        SWEEPS.append({"t": now(), "epoch": time.time(),
                       "seconds": round(dur, 1), "why": why,
                       "found": found})
        for p in found:
            HITS.append({"t": now(), "epoch": time.time(), "port": p})


def main():
    """Parse arguments, run the measurement and write the JSON record.

    Starts the mDNS listener, takes a baseline sweep while the target is idle,
    then sweeps whenever the target is reachable: continuously for 45 seconds
    after the target rejoins the network, and at least every 15 seconds
    otherwise. Warns if the configured batch size and timeout imply a sweep
    duration comparable with the lifetime of the socket, since such a run
    cannot support a negative conclusion.

    Returns:
        Process exit status, 0 on completion.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True,
                    help="the target's IPv4 address on the ordinary Wi-Fi "
                         "network. Required, and the only argument with no "
                         "sensible default. Read it with 'adb shell ip -f inet "
                         "addr show wlan0', or let go_port.sh supply it. It "
                         "must be the infrastructure address, not a "
                         "peer-to-peer or link-local one: the point of the "
                         "measurement is reachability from an ordinary network "
                         "peer.")
    ap.add_argument("--lo", type=int, default=32768,
                    help="first port of the interval to sweep, inclusive. "
                         "Default 32768, the bottom of the target kernel's "
                         "configured ip_local_port_range. Do not raise it "
                         "without a measurement to justify the narrowing: "
                         "unlike --hi, this bound is a configuration fact and "
                         "moving it discards ports the kernel really can "
                         "assign.")
    ap.add_argument("--hi", type=int, default=47000,
                    help="last port of the interval to sweep, inclusive. "
                         "Default 47000, which is a measured bound and not the "
                         "kernel's: across more than 200 observed allocations "
                         "every assigned port fell below it. Raise it to 60999 "
                         "to sweep the kernel's whole entitlement, which costs "
                         "twice the batches and so twice the seconds per pass; "
                         "do that when the question is what the kernel may do "
                         "rather than what it was measured to do.")
    ap.add_argument("--seconds", type=int, default=300,
                    help="how long the whole run lasts, in seconds. Default "
                         "300, which comfortably covers two or three triggers "
                         "from the Apple device. Raise it if the operator needs "
                         "longer between attempts. This is a budget, not a "
                         "deadline for finding anything: the run always plays "
                         "out its full length so that the sweep record can be "
                         "checked against the socket's measured lifetime.")
    ap.add_argument("--batch", type=int, default=6000,
                    help="ports attempted concurrently in one batch. Default "
                         "6000. Because the target drops attempts to closed "
                         "ports rather than refusing them, a batch always runs "
                         "to the full --timeout, so a pass costs roughly "
                         "ceil(range/batch) * timeout and LARGER is FASTER. "
                         "This is the parameter most often got backwards. It is "
                         "capped in practice by RLIMIT_NOFILE, which the script "
                         "raises itself and then reduces the batch to match; "
                         "lower it only if that fails on a restricted host.")
    ap.add_argument("--timeout", type=float, default=2.5,
                    help="seconds allowed for each batch as a whole. Default "
                         "2.5. With the default batch that is three batches and "
                         "an upper bound of 7.5 seconds per pass, against a "
                         "socket reachable for about 28. Raising it makes a "
                         "pass longer than the window and destroys the run's "
                         "power to detect anything, which is exactly how an "
                         "earlier version produced a meaningless null result. "
                         "Lower it only on a fast local network, and only if "
                         "known-open ports are still being found.")
    ap.add_argument("--out", default="hunt.json",
                    help="path for the JSON record. Default hunt.json in the "
                         "working directory. go_port.sh directs it into the "
                         "run's own output folder next to truth.txt, so that "
                         "the sweep record and the ground truth it is compared "
                         "against stay together.")
    a = ap.parse_args()

    # Each port in a batch holds one descriptor for the length of the batch, so
    # the usable batch size is bounded by RLIMIT_NOFILE. Ask for the batch plus
    # headroom for the mDNS socket and the interpreter's own files, then reduce
    # the batch to whatever was actually granted rather than failing with
    # "too many open files" part-way through a pass.
    lim = raise_fd_limit(a.batch + 128)
    if lim < a.batch + 128:
        a.batch = max(256, int(lim) - 128)
    # Ceiling division: a pass costs this many batches, each running the full
    # timeout, because closed ports are dropped rather than refused.
    nb = -(-(a.hi - a.lo + 1) // a.batch)

    say("=" * 66)
    say("CAN AN ORDINARY USER FIND THE PORT?")
    say("=" * 66)
    say(f"system: {platform.system()}   descriptors available: {int(lim)}")
    say(f"target {a.host}, ports {a.lo}-{a.hi}, {a.seconds}s")
    say(f"{a.batch} at a time = {nb} batches, {a.timeout}s each")
    say(f"so one full sweep is about {nb * a.timeout:.0f}s. The window is ~28s.")
    if nb * a.timeout > 25:
        say("WARNING: a sweep is nearly as long as the window. Lower --batch")
        say("         is not the fix; raise it, or narrow --lo/--hi.")
    say("No root is used anywhere in this script. That is the whole point.")
    say("")

    threading.Thread(target=mdns_listener, args=(a.host,), daemon=True).start()

    # Baseline pass taken while the target is idle. Any port answering here is
    # open independently of a sharing session, so it is excluded from the
    # result by comparison rather than reported as a finding.
    say("baseline sweep, phone idle...")
    t0 = time.time()
    base = sweep(a.host, a.lo, a.hi, a.batch, a.timeout)
    record(base, time.time() - t0, "baseline")
    say(f"baseline: {base if base else 'nothing open'} ({time.time()-t0:.1f}s)")
    say("")
    say("Now waiting for the phone to LEAVE the network and come back.")
    say("That is the starting gun. Do the transfer whenever you like.")
    say("")

    # Reachability at the start is the reference for the transition that fires
    # the starting gun. ever_up records whether ICMP has ever worked at all,
    # which is what distinguishes "the target is away" from "this network
    # filters ping" further down.
    was = alive(a.host)
    ever_up = was
    say(f"phone reachable right now: {'yes' if was else 'no'}")
    if not was:
        say("(if ping stays silent the whole time, we sweep on a timer instead,")
        say(" because some networks block ping and that is not the phone's fault)")
    with LOCK:
        REACH.append({"t": now(), "epoch": time.time(), "alive": was})

    deadline = time.time() + a.seconds
    sprinting = 0.0
    last_idle = time.time()
    while time.time() < deadline and not STOP.is_set():
        up = alive(a.host)
        ever_up = ever_up or up
        if up != was:
            with LOCK:
                REACH.append({"t": now(), "epoch": time.time(), "alive": up})
            if up:
                say(">>> THE PHONE IS BACK ON THE NETWORK. Sprinting.")
                sprinting = time.time() + 45
            else:
                say("    phone has left the network (transfer starting)")
            was = up

        # Sweep continuously while the window is believed to be open, and in
        # any case at least every 15 seconds: the reachability transition can
        # be shorter than the polling interval, and a run must never finish
        # with no coverage at all.
        # If ICMP has never once succeeded, the network is filtering it. Sweep
        # on the timer regardless, because silence from ping is not evidence
        # that the target is absent.
        if not ever_up and (time.time() - T0) > 20:
            up = True
        due = (time.time() - last_idle) > 15
        if up and (time.time() < sprinting or due):
            why = "sprint" if time.time() < sprinting else "opportunistic"
            t0 = time.time()
            found = sweep(a.host, a.lo, a.hi, a.batch, a.timeout)
            dur = time.time() - t0
            record(found, dur, why)
            last_idle = time.time()
            if found:
                say(f"  >>> PORT(S) {found} ANSWERED  ({why}, {dur:.1f}s)")
            elif why == "sprint":
                say(f"  sprint sweep: nothing ({dur:.1f}s)")
        else:
            time.sleep(0.4)

    STOP.set()
    time.sleep(1.2)

    from collections import Counter
    c = Counter(h["port"] for h in HITS)
    firm = sorted(p for p, n in c.items() if n >= 2)
    once = sorted(p for p, n in c.items() if n == 1)

    out = {"host": a.host, "range": [a.lo, a.hi], "system": platform.system(),
           "batch": a.batch, "timeout": a.timeout,
           "sweep_seconds": [s["seconds"] for s in SWEEPS],
           "sweeps": SWEEPS, "reachability": REACH,
           "ports_seen_twice_or_more": firm, "ports_seen_once": once,
           "open_ports_seen": HITS, "mdns": MDNS}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)

    sprints = [s for s in SWEEPS if s["why"] == "sprint"]
    say("")
    say("-" * 66)
    say(f"sweeps done: {len(SWEEPS)}, of which {len(sprints)} inside a window")
    if SWEEPS:
        say(f"seconds per sweep: {min(s['seconds'] for s in SWEEPS)} to "
            f"{max(s['seconds'] for s in SWEEPS)}")
    if not sprints and len(SWEEPS) < 3:
        say("")
        say("THE PHONE NEVER LEFT AND REJOINED THE NETWORK, and barely any")
        say("sweep ran at all. This run says NOTHING either way. Do the")
        say("transfer while it is running, and try again.")
    elif firm:
        say(f"PORTS THAT ANSWERED MORE THAN ONCE: {firm}")
        say("An ordinary user reached a listening socket on the phone with no")
        say("root, no cable and no special hardware.")
    elif once:
        say(f"seen once only, treat with suspicion: {once}")
    else:
        say("Nothing answered during any window. If the sweeps above were")
        say("short compared with 28 seconds, that is now a real bound.")
    if MDNS:
        say(f"mDNS records captured: {len(MDNS)}")
    say(f"written to {a.out}")
    say("-" * 66)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        STOP.set()
        print("\nstopped by hand")
