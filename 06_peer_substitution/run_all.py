#!/usr/bin/env python3
"""run_all.py. Instrumented measurement counterpart to chain.py: it reads the
session port from the handset's own log over the cable instead of scanning for
it, and then measures which addresses the receive endpoint answers on and for
how long.

Part of the artefact package for the peer substitution experiments against
com.google.android.mosey (Quick Share AirDrop interoperability). Because the
port comes from the handset rather than from a sweep, this tool is ground truth
against which chain.py's unprivileged port search is checked; it is an
instrument, not an attack, and the cable it uses is what disqualifies it as one.

Phase 0 records the handset model, build fingerprint and configured ephemeral
port range, checks that both machines are on the same subnet and warns about a
docking interface that would otherwise route traffic off the Wi-Fi. Phase 1
records idle interface and socket state. Each round then clears any endpoint
left alive from an earlier round, triggers a session, waits for the port to
appear in the log, waits for wlan0 to return after the session evicts it, and
probes every address family the handset holds every two seconds with a TCP
connection plus a full TLS handshake, recording the first and last answer per
family until the socket closes. The summary prints per-family reachability,
min, max, mean and median of the reachable window, and the distribution of the
allocated ports.

SAFETY
    This tool transmits: it opens TCP connections and completes TLS handshakes
    against the handset's receive endpoint. With --deliver it also forks
    inbound_ask.py, which puts a consent prompt on the handset's screen under
    the name given by --name. Without --deliver nothing is offered and no
    prompt appears. Run it only against a handset you own or hold written
    authorisation to test.

    Note that probing is not free: one TCP connection starts the endpoint's
    teardown, so the window this tool measures is the contacted window and not
    the untouched one. Measure the untouched lifetime with the quiet arm of
    window_test.py, which reads the socket table over the cable and sends
    nothing.

REQUIREMENTS
    Python 3.8 or later, standard library only, plus heartbeat.py beside this
    file; without it the progress display degrades silently to nothing and no
    measurement changes. External binaries: adb, and on macOS networksetup,
    ipconfig, ping, ping6, and osascript for --auto-trigger. A payload.jpg
    beside this file is needed only for --deliver.

    No root on either machine, but ADB debugging must be authorised on the
    handset. macOS-only in practice, because wifi_iface() and mac_v4() shell out
    to networksetup and ipconfig.

    Hardware: the Android handset over ADB, plus either an Apple device to open
    and cancel an AirDrop share sheet, or a Mac with AirDrop for --auto-trigger.

USAGE
    python3 run_all.py [options]           or  bash run_all.sh [options]

    python3 run_all.py --rounds 3 --gap 25 --name "NOT-A-REAL-DEVICE-1"
    python3 run_all.py --rounds 5 --deliver
    python3 run_all.py --watch --auto-trigger

    Run it through run_all.sh when the working directory is not this one, so
    that the payload and heartbeat.py resolve.

OUTPUT
    A timestamped folder runall_YYYYmmdd-HHMMSS beside this file, holding
    phase0_checks.json, phase1_idle.json and results.json, plus the printed
    summary. results.json is rewritten after every round, so an interrupted
    campaign keeps everything it measured.
"""
import argparse, json, os, re, socket, ssl, subprocess, sys, time

# One clock for the whole run. heartbeat.py lives beside this file; if it is
# missing every call below degrades to silence and nothing measured changes.
try:
    from heartbeat import elapsed, tick, untick, bar, hold, watch, TTY
except Exception:
    TTY = False
    elapsed = lambda: "--:--"
    bar = lambda *a, **k: ""
    tick = lambda *a, **k: None
    untick = lambda: None

    def hold(seconds, label, until=None, poll=1.0, every=5.0):
        """Silent stand-in for heartbeat.hold, used when the import failed.

        Args:
            seconds: maximum time to wait.
            label: accepted and ignored; there is no display.
            until: predicate polled every `poll` seconds; its truthy value is
                returned. Exceptions from it count as falsey.
            poll: seconds between predicate calls.
            every: accepted and ignored.

        Returns:
            The predicate's truthy value, or None if the time ran out.
        """
        t0, got = time.time(), None
        while time.time() - t0 < seconds:
            if until is not None:
                try:
                    got = until()
                except Exception:
                    got = None
                if got:
                    return got
            time.sleep(poll)
        return got

    def watch(label, total, poll=2.5, done=None, every=15.0):
        """Silent stand-in for heartbeat.watch, used when the import failed.

        Args:
            label: accepted and ignored; there is no display.
            total: cap in seconds.
            poll: seconds between predicate calls.
            done: predicate polled every `poll` seconds; a truthy value ends
                the wait and exceptions from it are ignored.
            every: accepted and ignored.

        Returns:
            The seconds elapsed, as a float.
        """
        t0 = time.time()
        while time.time() - t0 < total:
            if done is not None:
                try:
                    if done():
                        break
                except Exception:
                    pass
            time.sleep(poll)
        return time.time() - t0



PORT_RE = re.compile(r"Server is now listening on port:\s*(\d+)")
HERE = os.path.dirname(os.path.abspath(__file__))
ADB_TIMEOUT = 12
CTIMEOUT = 1.0
PASS_GAP = 2.0
MAX_WINDOW = 200.0
WAIT_FOR_PORT = 150.0   # a stalled round must not burn ten minutes


def sh(args, timeout=ADB_TIMEOUT):
    """Run a command and return its standard output with carriage returns
    stripped, which adb inserts on every line.

    Args:
        args: argument vector, run without a shell.
        timeout: seconds to wait before giving up.

    Returns:
        Standard output as a string, or an empty string if the command timed
        out. Callers treat an empty string as "could not tell", never as "no".

    Raises:
        SystemExit if args[0] is not installed, because every caller here needs
        the binary it asked for.
    """
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "").replace("\r", "")
    except subprocess.TimeoutExpired:
        return ""
    except FileNotFoundError:
        sys.exit("%s is not on your PATH." % args[0])


def wifi_iface():
    """Return the name of this Mac's Wi-Fi interface.

    Returns:
        The BSD device name, for example "en0", read from networksetup. Falls
        back to "en0" when the hardware port cannot be identified.
    """
    lines = sh(["networksetup", "-listallhardwareports"]).splitlines()
    for i, l in enumerate(lines):
        if "Hardware Port: Wi-Fi" in l or "Hardware Port: AirPort" in l:
            for nxt in lines[i + 1:i + 3]:
                if nxt.startswith("Device:"):
                    return nxt.split()[1]
    return "en0"


def mac_v4(iface):
    """Return this Mac's own IPv4 address on one interface.

    Args:
        iface: BSD device name.

    Returns:
        The address as a string, or an empty string when the interface holds
        none. An empty result during a round means this Mac left the network,
        which invalidates everything measured in that round.
    """
    return sh(["ipconfig", "getifaddr", iface]).strip()


def phone_addrs():
    """Read every address the handset currently holds on wlan0.

    Returns:
        A dict keyed by family label: "IPv4", "IPv6 link-local", "IPv6 global
        temp" and "IPv6 global". Empty while the handset is off Wi-Fi, which is
        the normal state during a sharing session.
    """
    out = {}
    v4 = sh(["adb", "shell", "ip", "-4", "addr", "show", "wlan0"])
    m = re.search(r"\binet\s+([0-9]+(?:\.[0-9]+){3})", v4)
    if m:
        out["IPv4"] = m.group(1)
    v6 = sh(["adb", "shell", "ip", "-6", "addr", "show", "wlan0"])
    for addr, rest in re.findall(r"\binet6\s+([0-9A-Fa-f:]+)/\d+\s+(.*)", v6):
        r = rest.lower()
        if "scope link" in r:
            out["IPv6 link-local"] = addr
        elif "temporary" in r:
            out["IPv6 global temp"] = addr
        elif "scope global" in r:
            out["IPv6 global"] = addr
    return out


def open_mac_airdrop():
    """Open this Mac's own Finder AirDrop window, as the session trigger.

    A Mac's AirDrop window is a valid trigger on its own, measured at 1.69 s
    from keystroke to the handset binding its port, so no Apple handset and
    nobody present is needed for a long campaign.

    Returns:
        True if the AppleScript ran. False usually means Terminal has not been
        granted the Accessibility permission that synthetic keystrokes need.
    """
    script = ('tell application "Finder" to activate\n'
              'delay 0.6\n'
              'tell application "System Events" to keystroke "r" '
              'using {command down, shift down}')
    p = subprocess.run(["osascript", "-e", script], capture_output=True, text=True)
    return p.returncode == 0


def close_mac_airdrop():
    """Close the Finder window opened by open_mac_airdrop.

    Cancelling the sheet is required: while it is open the handset holds no
    Wi-Fi address at all, so there is nothing to dial.

    Returns:
        None. Failures are ignored, since the window may already be closed.
    """
    subprocess.run(["osascript", "-e",
                    'tell application "Finder" to close every window'],
                   capture_output=True)


def sockets():
    """Return the handset's listening socket table.

    Returns:
        The output of `ss -ltn` run on the handset, or an empty string when the
        adb read failed. This runs without su, so no root is needed.
    """
    return sh(["adb", "shell", "ss", "-ltn"])


def port_bound(port, s=None):
    """Report whether the handset is still listening on a port.

    Args:
        port: the port to look for.
        s: a socket table already read, to avoid a second adb call. Read fresh
            when None.

    Returns:
        True if the port appears in the table. An unreadable table also returns
        True, because a failed read means unknown, and unknown must not be
        recorded as an endpoint that has closed.
    """
    s = sockets() if s is None else s
    if not s.strip():
        return True          # adb read failed. Unknown is not the same as gone.
    return re.search(r":%d\b" % port, s) is not None


def ping_once(addr, iface):
    """Send one ICMP echo request to the handset and report whether it replied.

    This is host reachability, measured separately from any port, so that a
    silent port can be distinguished from a handset that is off the network.

    Args:
        addr: address to ping. A link-local IPv6 address is scoped with iface.
        iface: this Mac's interface, used as the IPv6 zone.

    Returns:
        True if a reply arrived within the timeout.
    """
    if ":" in addr:
        t = addr + ("%" + iface if addr.lower().startswith("fe80") else "")
        return "bytes from" in sh(["ping6", "-c", "1", "-i", "1", t], timeout=6)
    return "bytes from" in sh(["ping", "-c", "1", "-W", "1000", "-t", "2", addr],
                              timeout=6)


def live_endpoints():
    """Wildcard listeners in the ephemeral range, i.e. candidate Mosey sockets.

    Returns:
        A sorted list of ports bound to the wildcard address between 32768 and
        60999, or None when the socket table could not be read at all. None is
        deliberately distinct from the empty list: unknown is not gone.
    """
    s = sockets()
    if not s.strip():
        return None                      # adb read failed, unknown
    return sorted({int(m) for m in re.findall(r"\*:(\d+)\b", s)
                   if 32768 <= int(m) <= 60999})


def clear_endpoint(iface, timeout=90):
    """An endpoint left alive from a previous phase stops a new one from opening.

    Mosey will not open a second endpoint while one is alive, and an untouched
    endpoint has been observed surviving at least 241 s, so a round that starts
    with one still up reports "no session" through no fault of the handset. One
    TCP connection starts the teardown, so this touches every live endpoint and
    then waits for the socket table to empty.

    Args:
        iface: this Mac's interface, passed through to probe().
        timeout: seconds to wait for the endpoints to close.

    Returns:
        The seconds taken, as a float; 0.0 when nothing was listening in the
        first place; and -1.0 when the endpoints were still up at the deadline,
        or the handset held no IPv4 address to dial, or the socket table could
        not be read five times running.
    """
    live = live_endpoints()
    if not live:
        return 0.0
    a = phone_addrs().get("IPv4")
    if not a:
        return -1.0
    for p in live:
        # FIXED: this call passed tls=False, which probe() below does not
        # accept, so it raised TypeError at the start of any round that began
        # with a live endpoint. The keyword is dropped to match the definition.
        probe(a, p, iface)
    t0 = time.time()
    misses = 0
    while time.time() - t0 < timeout:
        cur = live_endpoints()
        if cur is None:
            misses += 1
            if misses > 4:
                return -1.0
        elif not cur:
            return round(time.time() - t0, 1)
        time.sleep(2.0)
    return -1.0


def probe(addr, port, iface):
    """Open one TCP connection to an endpoint and complete a TLS handshake.

    The handshake is part of the probe because a bare TCP connection cannot
    tell the sharing socket apart from any other listener; only the endpoint
    that speaks TLS is a candidate.

    Args:
        addr: handset address to dial. A link-local IPv6 address is scoped with
            iface.
        port: the session port.
        iface: this Mac's interface, used as the IPv6 zone.

    Returns:
        A (verdict, detail, seconds) triple. The verdict is "ANSWERS" when the
        handshake completed, "refused", "reset" or "timeout" for the
        corresponding transport outcomes, "TCP only" when TCP opened but TLS
        did not, and "error" for anything else.
    """
    host = addr + ("%" + iface if addr.lower().startswith("fe80") else "")
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    s = None
    t = time.time()
    try:
        sa = socket.getaddrinfo(host, port, fam, socket.SOCK_STREAM)[0][4]
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(CTIMEOUT)
        s.connect(sa)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        w = ctx.wrap_socket(s)
        v = w.version()
        w.close()
        return "ANSWERS", "TLS %s" % v, time.time() - t
    except ConnectionRefusedError:
        return "refused", "nothing listening here", time.time() - t
    except ConnectionResetError:
        return "reset", "answered with a reset", time.time() - t
    except (socket.timeout, TimeoutError):
        return "timeout", "no answer", time.time() - t
    except ssl.SSLError as e:
        return "TCP only", "TLS failed: %s" % e, time.time() - t
    except OSError as e:
        return "error", str(e), time.time() - t
    finally:
        try:
            if s: s.close()
        except Exception:
            pass


# --------------------------------------------------------------- phase 0
def checks(out):
    """Record the rig's identity and refuse to run on a misconfigured one.

    Args:
        out: the run's output directory, where phase0_checks.json is written.

    Returns:
        An (iface, meta) pair: this Mac's Wi-Fi interface, and the metadata
        dict recorded for the run.

    Raises:
        SystemExit when no handset is attached, when this Mac holds no address
        on its Wi-Fi interface, when no address can be read from the handset,
        or when the operator declines to continue across different subnets.
    """
    print("=" * 74)
    print("PHASE 0.  Checks.")
    print("=" * 74)
    if not sh(["adb", "get-state"]).strip():
        sys.exit("no phone over adb.\n\n"
                 "This script reads the port over the cable, which is a\n"
                 "measuring instrument. For a target with no cable, use the\n"
                 "attack path, which finds the port by scanning:\n\n"
                 "    bash can_i_reach.sh <their address>     # 15 s, first\n"
                 "    python3 chain.py --host <their address> \\\n"
                 "            --file payload.jpg --name \"NOT-A-REAL-DEVICE-1\"\n\n"
                 "chain.py takes an IPv4 or an IPv6 address and needs no cable,\n"
                 "no root and nothing on the target.")
    iface = wifi_iface()
    ours = mac_v4(iface)
    if not ours:
        sys.exit("this Mac has no address on %s. Join the Wi-Fi." % iface)
    addrs = phone_addrs()
    if not addrs:
        sys.exit("could not read any address from the phone.")
    model = sh(["adb", "shell", "getprop", "ro.product.model"]).strip()
    build = sh(["adb", "shell", "getprop", "ro.build.fingerprint"]).strip()
    prange = sh(["adb", "shell", "cat",
                 "/proc/sys/net/ipv4/ip_local_port_range"]).strip()
    print("  phone            : %s" % model)
    print("  build            : %s" % build)
    print("  ephemeral range  : %s" % prange)
    print("  our %-12s : %s" % (iface, ours))
    for k, v in sorted(addrs.items()):
        print("  phone %-14s : %s" % (k, v))
    same = addrs.get("IPv4", "").rsplit(".", 1)[0] == ours.rsplit(".", 1)[0]
    print("  same subnet      : %s" % ("yes" if same else "NO"))
    if not same:
        print("\n  The Mac and the phone are on different networks. Every result")
        print("  below will be about that, and not about Mosey.")
        if input("  type yes to carry on anyway: ").strip().lower() != "yes":
            sys.exit("stopped.")
    # A docking interface with its own address routes traffic off the Wi-Fi and
    # silently changes which address the handset sees the probe arrive from.
    for e in ("en1", "en2", "en3", "en4", "en5", "en6", "en7"):
        if e != iface and mac_v4(e):
            print("  NOTE: %s also has an address (%s). Unplug the dock." % (e, mac_v4(e)))
    meta = {"model": model, "build": build, "port_range": prange,
            "iface": iface, "our_addr": ours, "phone_addrs_idle": addrs,
            "same_subnet": same}
    json.dump(meta, open(os.path.join(out, "phase0_checks.json"), "w"), indent=1)
    return iface, meta


# --------------------------------------------------------------- phase 1
def idle_state(out, meta):
    """Record what the handset looks like with no sharing session running.

    This is the baseline for the wildcard-bind claim: which sockets are
    listening, and whether the mosey0 interface exists at all when idle.

    Args:
        out: the run's output directory, where phase1_idle.json is written.
        meta: the phase 0 metadata, accepted for symmetry with the other phases
            and not otherwise used.

    Returns:
        None.
    """
    print("\n" + "=" * 74)
    print("PHASE 1.  What the phone looks like with nothing happening.")
    print("=" * 74)
    rec = {"wlan0": sh(["adb", "shell", "ip", "addr", "show", "wlan0"]),
           "mosey0": sh(["adb", "shell", "ip", "addr", "show", "mosey0"]),
           "sockets": sockets()}
    for line in rec["sockets"].splitlines():
        if "LISTEN" in line:
            print("  %s" % line.strip())
    print("\n  mosey0 exists now: %s"
          % ("no" if "does not exist" in rec["mosey0"] else "yes"))
    json.dump(rec, open(os.path.join(out, "phase1_idle.json"), "w"), indent=1)


# --------------------------------------------------------------- phase 2
def one_round(n, iface, out, deliver, name, auto=False):
    """Run one measurement round: trigger a session and time its endpoint.

    Args:
        n: the round number, used only in labels.
        iface: this Mac's Wi-Fi interface.
        out: the run's output directory, accepted for symmetry and unused here.
        deliver: when true, fork inbound_ask.py once the endpoint answers.
        name: the sender name passed to inbound_ask.py.
        auto: when true, drive this Mac's own AirDrop window as the trigger
            instead of asking the operator to open one.

    Returns:
        A dict recording the round: its port, how long wlan0 stayed away, the
        first and last answer per address family, the full per-probe log, and
        the delivery result when --deliver was set. None when no endpoint
        appeared at all, in which case the round is discarded rather than
        counted as a failure.
    """
    print("\n" + "=" * 74)
    print("ROUND %d" % n)
    print("=" * 74)
    c = clear_endpoint(iface)
    if c != 0:
        print("  cleared a live endpoint first: %s"
              % ("%.1fs" % c if c > 0 else "COULD NOT CLEAR"))
    sh(["adb", "logcat", "-c"])
    if auto:
        if open_mac_airdrop():
            print("  triggered from this Mac's own AirDrop window.")
        else:
            print("  automation refused. Grant Terminal Accessibility permission,")
            print("  or trigger by hand with Cmd-Shift-R.")
    else:
        print("  Trigger it: Cmd-Shift-R on this Mac, or the iPad's share sheet,")
        print("  then close it again. Nothing else to do.")
    print("  (waiting for the endpoint, Ctrl-C to stop)")

    def look():
        """Read the handset's log once and return the session port if present.

        Returns:
            The port as an int, or None while the line has not appeared yet.
        """
        m = PORT_RE.search(sh(["adb", "logcat", "-d"]))
        return int(m.group(1)) if m else None

    port = hold(WAIT_FOR_PORT, "round %d, reading the log for the port" % n,
                until=look, poll=1.0)
    if not port:
        print("  no endpoint appeared. Skipping this round.")
        return None
    t0 = time.time()
    print("  endpoint bound on port %d" % port)
    if auto:
        close_mac_airdrop()

    t_back = None
    closed = {"early": False}

    def rejoined():
        """Report whether wlan0 is back, or the endpoint closed before it was.

        The handset holds no Wi-Fi address while the session runs, so there is
        nothing to dial until it rejoins. If the port closes first the round has
        no measurable window at all.

        Returns:
            "back" once the handset holds an address again, "closed" if the
            endpoint went away first, and None while neither has happened.
        """
        if phone_addrs():
            return "back"
        if not port_bound(port):
            closed["early"] = True
            return "closed"
        return None

    r = hold(240, "round %d, waiting for wlan0 to rejoin" % n,
             until=rejoined, poll=1.0)
    if r == "closed":
        print("  the port closed before the phone rejoined. Cancel the sheet"
              " sooner.")
        return {"round": n, "port": port, "wlan0_back": None, "log": []}
    if r == "back":
        t_back = time.time() - t0
    print("  wlan0 came back at t+%.1fs" % (t_back or -1))

    log, first, last, seen = [], {}, {}, set()
    our0 = mac_v4(iface)
    print("  our own %s: %s" % (iface, our0 or "NONE"))
    # This loop prints a line per address per pass, so it needs no heartbeat.
    while time.time() - t0 < MAX_WINDOW:
        el = time.time() - t0
        addrs = phone_addrs()
        sk = sockets()
        bound = port_bound(port, sk)
        ours = mac_v4(iface)
        if ours != our0:
            print("  %7.1fs  !! OUR OWN ADDRESS CHANGED %s -> %s. This Mac left"
                  " the network, so anything below is our end."
                  % (el, our0 or "none", ours or "none"))
            our0 = ours
        alive = ping_once(addrs["IPv4"], iface) if addrs.get("IPv4") else None
        if alive is False:
            print("  %7.1fs  host ping: NO REPLY to %s  (our %s = %s)"
                  % (el, addrs["IPv4"], iface, ours or "none"))
        for label, addr in sorted(addrs.items()):
            seen.add(label)
            v, d, took = probe(addr, port, iface)
            log.append({"t": round(el, 2), "family": label, "addr": addr,
                        "verdict": v, "detail": d, "port_bound": bound,
                        "host_ping": alive, "our_addr": ours})
            if v == "ANSWERS":
                first.setdefault(label, round(el, 2))
                last[label] = round(el, 2)
            print("  %7.1fs  %-18s %-40s %-9s %s" % (el, label, addr, v, d))
        if not bound and first:
            print("  the endpoint closed. Round done.")
            break
        if not addrs:
            print("  %7.1fs  phone holds no address (still evicted)" % el)
        time.sleep(PASS_GAP)

    res = {"round": n, "port": port, "wlan0_back": t_back,
           "first_answer": first, "last_answer": last, "log": log}

    if deliver and first:
        label = "IPv4" if "IPv4" in first else sorted(first)[0]
        addr = [e["addr"] for e in log if e["family"] == label][0]
        print("\n  DELIVERING on %s (%s). TAP ACCEPT ON THE PIXEL." % (label, addr))
        p = subprocess.run([sys.executable, os.path.join(HERE, "inbound_ask.py"),
                            "--host", addr, "--iface", iface, "--port", str(port),
                            "--file", os.path.join(HERE, "payload.jpg"),
                            "--name", name, "--wait", "90"],
                           capture_output=True, text=True)
        print(p.stdout[-3000:])
        res["deliver"] = {"family": label, "addr": addr, "rc": p.returncode,
                          "stdout": p.stdout}
        res["delivered"] = (p.returncode == 0)
        print("  delivered: %s" % res["delivered"])
    return res


def main():
    """Parse the command line, run the phases and print the campaign summary.

    Returns:
        None. Ctrl-C ends the rounds and still prints the summary, so an
        interrupted campaign keeps the rounds it completed.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3,
                    help="how many measurement rounds to run. Default 3, "
                         "enough for a sanity check. Raise it to a few hundred "
                         "for the port allocation statistics, where the "
                         "sample size is the whole point. Ignored when "
                         "--watch is set.")
    ap.add_argument("--deliver", action="store_true",
                    help="also fork inbound_ask.py once the endpoint answers, "
                         "which raises a consent prompt on the handset that "
                         "somebody must accept. Off by default, so that a long "
                         "unattended campaign measures without touching "
                         "anybody's screen. Needs payload.jpg beside this file.")
    ap.add_argument("--watch", action="store_true",
                    help="never stop, take every window that appears. Off by "
                         "default. Set it to leave the rig collecting sessions "
                         "indefinitely; --rounds is then ignored and Ctrl-C "
                         "ends the run with the summary intact.")
    ap.add_argument("--name", default="NOT-A-REAL-DEVICE-1",
                    help="sender name passed to inbound_ask.py, and therefore "
                         "the name shown on the consent prompt. Used only with "
                         "--deliver. Default NOT-A-REAL-DEVICE-1, the name in "
                         "every photograph in the paper.")
    ap.add_argument("--auto-trigger", action="store_true",
                    help="open and close this Mac's own AirDrop window each "
                         "round, so a long campaign needs nobody present. Off "
                         "by default, which asks the operator to trigger by "
                         "hand. Needs Terminal to hold the Accessibility "
                         "permission, without which the AppleScript is refused.")
    ap.add_argument("--gap", type=float, default=25.0,
                    help="seconds to settle between rounds. Default 25. Raise "
                         "it if rounds start reporting no session, which means "
                         "the previous endpoint had not finished tearing down.")
    a = ap.parse_args()

    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = os.path.join(HERE, "runall_%s" % stamp)
    os.makedirs(out, exist_ok=True)
    if a.rounds > 30 or a.watch:
        sh(["adb", "shell", "svc", "power", "stayon", "usb"])
        print("long campaign: told the phone to stay awake while charging.")
    iface, meta = checks(out)
    idle_state(out, meta)

    rounds, n = [], 0
    try:
        while a.watch or n < a.rounds:
            n += 1
            r = one_round(n, iface, out, a.deliver, a.name, a.auto_trigger)
            if r:
                rounds.append(r)
                # Rewritten after every round, so an interrupted campaign keeps
                # everything it has already measured.
                json.dump({"meta": meta, "rounds": rounds},
                          open(os.path.join(out, "results.json"), "w"), indent=1)
            if a.watch or n < a.rounds:
                print("  settling for %.0fs before the next round." % a.gap)
                hold(a.gap, "pause between rounds")
    except KeyboardInterrupt:
        print("\nstopped by hand.")

    print("\n" + "=" * 74)
    print("SUMMARY   %d rounds" % len(rounds))
    print("=" * 74)
    print("  %-6s %-8s %-11s %-12s %-9s %s"
          % ("round", "port", "off-network", "answered on", "window", "delivered"))
    fams = set()
    for r in rounds:
        for k in r.get("first_answer", {}):
            fams.add(k)
    for r in rounds:
        fa = r.get("first_answer", {}) or {}
        la = r.get("last_answer", {}) or {}
        win = ""
        if fa:
            k = "IPv4" if "IPv4" in fa else sorted(fa)[0]
            win = "%.1fs" % (la[k] - fa[k])
        print("  %-6d %-8s %-11s %-12s %-9s %s"
              % (r["round"], r["port"],
                 ("%.1fs" % r["wlan0_back"]) if r.get("wlan0_back") else "-",
                 ",".join(sorted(fa)) or "nothing", win,
                 r.get("delivered", "-")))
    if fams:
        print("\n  families the endpoint answered on, across all rounds:")
        for f in sorted(fams):
            print("     %s" % f)
    wins = []
    for r in rounds:
        fa, la = r.get("first_answer", {}) or {}, r.get("last_answer", {}) or {}
        if fa:
            k = "IPv4" if "IPv4" in fa else sorted(fa)[0]
            wins.append(la[k] - fa[k])
    if wins:
        import statistics as stats
        s = sorted(wins)
        print("\n  reachable window, n=%d" % len(wins))
        print("     min %.1f s   max %.1f s   mean %.1f s   median %.1f s%s"
              % (min(s), max(s), stats.mean(s), stats.median(s),
                 ("   sd %.1f s" % stats.stdev(s)) if len(s) > 1 else ""))
        offs = [r["wlan0_back"] for r in rounds if r.get("wlan0_back")]
        if offs:
            o = sorted(offs)
            print("  off the network, n=%d: min %.1f  max %.1f  mean %.1f  median %.1f"
                  % (len(o), min(o), max(o), stats.mean(o), stats.median(o)))
    # Zero pings answered means the handset was unreachable at the network
    # level, so nothing measured above is about Mosey at all.
    pings = [e for r in rounds for e in r.get("log", []) if e.get("host_ping") is not None]
    if pings:
        ok = sum(1 for e in pings if e["host_ping"])
        print("  the phone answered a plain ping in %d of %d checks" % (ok, len(pings)))
        if ok == 0:
            print("  ZERO pings answered. The phone was unreachable at the network")
            print("  level, so nothing above says anything about Mosey. Treat the")
            print("  run as void and try the office router instead of the hotspot.")
    ports = [r["port"] for r in rounds if r.get("port")]
    if ports:
        import math
        # Three different ranges, and they answer three different questions:
        # lo_cfg/hi_cfg is what the kernel is entitled to use, the observed span
        # is what it was measured to use, and SLO/SHI is the window the attack
        # scripts actually sweep. A port outside SLO/SHI would have been missed
        # by the scanner, which is why it is counted and reported separately.
        lo_cfg, hi_cfg = 32768, 60999
        pr = (meta.get("port_range") or "").split()
        if len(pr) == 2:
            lo_cfg, hi_cfg = int(pr[0]), int(pr[1])
        SLO, SHI = 32700, 47000
        inside = [p for p in ports if SLO <= p <= SHI]
        outside = [p for p in ports if not (SLO <= p <= SHI)]
        print("\n  PORT ALLOCATION, n=%d" % len(ports))
        print("     distinct            %d of %d" % (len(set(ports)), len(ports)))
        print("     observed span       %d to %d  (%.2f bits)"
              % (min(ports), max(ports), math.log2(max(ports) - min(ports) + 1)))
        print("     configured range    %d to %d  (%.2f bits)"
              % (lo_cfg, hi_cfg, math.log2(hi_cfg - lo_cfg + 1)))
        print("     inside 32700-47000  %d of %d" % (len(inside), len(ports)))
        if outside:
            print("     OUTSIDE the swept window: %s" % outside)
            print("     Those sessions would have been missed by a scanner")
            print("     covering 32700-47000 alone. This is a real finding.")
        else:
            print("     outside             none, so the 95%% upper bound on the")
            print("                         miss rate is about %.1f%%" % (300.0 / len(ports)))
    json.dump({"meta": meta, "rounds": rounds},
              open(os.path.join(out, "results.json"), "w"), indent=1)
    print("\n  everything is in %s" % out)


if __name__ == "__main__":
    main()
