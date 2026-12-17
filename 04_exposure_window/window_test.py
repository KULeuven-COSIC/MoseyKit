#!/usr/bin/env python3
"""Measures how long the handset's AirDrop receive endpoint stays bound, and
whether observing it shortens that life.

Method:
    Three arms, an identical trigger in every round, interleaved round by round
    rather than run in blocks, so that drift in the handset's state over the
    sitting falls equally on all three. Each round opens an endpoint by putting
    this Mac briefly on the peer-to-peer link as a browsing AirDrop peer, reads
    the freshly bound port out of the handset's log, and then watches that port
    until it closes or the cap is reached.

    The arms differ only in what is sent at the endpoint while it is watched:

      quiet   Nothing at all. The endpoint is observed only by reading the
              handset's own socket table over the debug cable with adb, which
              puts no packets on the Wi-Fi network, so this arm cannot perturb
              what it measures. It is the reference arm.
      tcp     A bare TCP connect every 2.5 seconds, closed immediately. No TLS,
              no HTTP, no application data of any kind.
      tls     A TCP connect plus a full TLS handshake every 2.5 seconds.

    The socket table is sampled once per loop iteration in every arm, and the
    loop sleeps GAP seconds, so the sampling interval is 2.5 seconds and the
    contact arms send exactly one probe per sample. That single figure governs
    both the resolution of the lifetime measurement and the probe rate, which
    is why the two are equal by construction and not by coincidence.

    The comparison is the point. If the quiet arm lives markedly longer than
    the contact arms, then contact selects a shorter retirement path and any
    lifetime figure taken while probing is a property of the instrument rather
    than of the handset. If all three agree, then any spread between recorded
    figures comes from how each session ended and not from what was sent. The
    tcp and tls arms exist as a pair so that the two hypotheses can be
    separated: if tls were shorter than tcp, application data would be doing
    the work; observed equality says the first connection alone is sufficient.

    Every arm's result is right-censored at --max-life. A lifetime at or just
    below the cap is a lower bound and must be reported as one, never as a
    measured lifetime. The quiet arm has never been observed to close on its
    own at any cap tried, so use overnight.py, whose default cap is one hour,
    rather than raising this script's cap into the hours.

SAFETY:
    No setting on the handset is changed and nothing is installed or deleted.
    The only device-side write is adb logcat -c at the start of each round, so
    that the port line read afterwards belongs to that round; any unsaved log
    is discarded by it. On the host, each round opens and then closes Finder
    windows through AppleScript. The tcp and tls arms open TCP connections to
    the handset and send no payload of any kind. Run this only against a device
    you own or are explicitly authorised to test, on a network you control.

REQUIREMENTS:
    Python 3.8 or later on macOS, standard library, and heartbeat.py beside
    this file; if heartbeat.py is missing, silent fallbacks defined below take
    over and nothing measured changes. External commands: adb, networksetup,
    ipconfig and osascript. The macOS terminal application must hold
    Accessibility permission or the trigger keystroke is refused and the round
    is discarded rather than scored. No root anywhere.

    Apparatus: the handset over USB with USB debugging authorised, unlocked,
    Quick Share open and receiving set to Everyone. No handheld Apple device is
    needed, because this Mac triggers itself.

USAGE:
    python3 window_test.py [--per-arm N] [--gap S] [--max-life S] [--arms LIST]

    Full three-arm sitting, the defaults, about twenty minutes:

        python3 window_test.py --per-arm 5 --gap 25 --max-life 240 \
                --arms quiet,tcp,tls

    Quiet arm alone with the cap raised, to push the censoring bound out:

        python3 window_test.py --arms quiet --per-arm 2 --max-life 1800

    Each round prints one summary line and the whole run is written to
    window_test_<timestamp>.json beside this script, rewritten after every
    round so that an interrupted sitting keeps everything it had measured.
"""
import argparse, json, os, re, socket, ssl, statistics as st, subprocess, sys, time

# One clock for the whole run. heartbeat.py lives beside this file; if it is
# missing, the fallbacks below take over. They keep the same signatures and the
# same poll semantics and only drop the display, so nothing measured changes.
try:
    from heartbeat import elapsed, tick, untick, bar, hold, watch, TTY
except Exception:
    TTY = False
    elapsed = lambda: "--:--"
    bar = lambda *a, **k: ""
    tick = lambda *a, **k: None
    untick = lambda: None

    def hold(seconds, label, until=None, poll=1.0, every=5.0):
        """Silent stand-in for heartbeat.hold: wait, ending early on until().

        Args:
            seconds: Maximum time to wait.
            label: Ignored; accepted so the signature matches.
            until: Predicate polled every `poll` seconds; a truthy value ends
                the wait. Exceptions from it are treated as falsey.
            poll: Seconds between evaluations of until().
            every: Ignored; accepted so the signature matches.

        Returns:
            The truthy value from until(), or None if the time ran out.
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
        """Silent stand-in for heartbeat.watch: count up while done() is falsey.

        Args:
            label: Ignored; accepted so the signature matches.
            total: Cap in seconds. Reaching it censors the observation.
            poll: Seconds between evaluations of done().
            done: Predicate polled every `poll` seconds; a truthy value stops
                the count. Exceptions from it are ignored and counting goes on.
            every: Ignored; accepted so the signature matches.

        Returns:
            Float seconds elapsed.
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
# Seconds between socket-table samples, and therefore also between probes in
# the contact arms. 2.5 s is short enough to time a 44 s retirement to better
# than 6 per cent and long enough that consecutive adb reads never overlap.
GAP = 2.5
MAX_LIFE = 240.0          # module default; --max-life overwrites this in main()


def sh(a, t=12):
    """Run a command and return its standard output as text.

    Args:
        a: Argument list, passed without a shell.
        t: Timeout in seconds. A timeout yields empty output rather than an
            error, so one slow adb call costs a single sample and not the run.

    Returns:
        Standard output with carriage returns stripped, since adb emits CRLF,
        or an empty string if the command timed out.

    Raises:
        SystemExit: if the executable is not on PATH, naming it.
    """
    try:
        return (subprocess.run(a, capture_output=True, text=True,
                               timeout=t).stdout or "").replace("\r", "")
    except subprocess.TimeoutExpired:
        return ""
    except FileNotFoundError:
        sys.exit("%s is not on your PATH." % a[0])


def wifi_iface():
    """Return the BSD name of this Mac's Wi-Fi interface.

    Parses networksetup -listallhardwareports, whose output pairs a "Hardware
    Port:" line with a "Device:" line one or two lines below it. Both the
    modern "Wi-Fi" and the older "AirPort" labels are accepted.

    Returns:
        Interface name such as "en0", falling back to "en0" if no Wi-Fi port
        was found.
    """
    ls = sh(["networksetup", "-listallhardwareports"]).splitlines()
    for i, l in enumerate(ls):
        if "Hardware Port: Wi-Fi" in l or "Hardware Port: AirPort" in l:
            for n in ls[i + 1:i + 3]:
                if n.startswith("Device:"):
                    return n.split()[1]
    return "en0"


def phone_v4():
    """Return the handset's current IPv4 address on wlan0, or None.

    Read fresh on every sample rather than once per round, because the handset
    leaves its infrastructure association when the peer-to-peer interface comes
    up and rejoins part-way through the endpoint's life. None therefore means
    "off the network at this instant", which is the state the contact arms must
    not probe through, and the moment it becomes non-None is recorded as
    wlan0_back.

    Returns:
        Dotted-quad string, or None if wlan0 currently has no IPv4 address.
    """
    m = re.search(r"\binet\s+([0-9]+(?:\.[0-9]+){3})",
                  sh(["adb", "shell", "ip", "-4", "addr", "show", "wlan0"]))
    return m.group(1) if m else None


def bound(port):
    """Report whether the handset still has a listening socket on `port`.

    This is the quiet arm's entire instrument: it reads the handset's own
    socket table over the debug cable and puts nothing on the Wi-Fi network.

    Args:
        port: TCP port number to look for.

    Returns:
        True if ss -ltn shows the port, False otherwise. A failed or empty adb
        read returns False and so is indistinguishable from a closed socket,
        which truncates that round's lifetime; overnight.py treats an
        unreadable table as unknown instead, and is the version to trust for a
        ceiling measurement.
    """
    return re.search(r":%d\b" % port,
                     sh(["adb", "shell", "ss", "-ltn"])) is not None


def knock(addr, port, tls):
    """Send one probe at the endpoint, the contact arms' stimulus.

    Args:
        addr: Handset's current IPv4 address.
        port: The endpoint's TCP port.
        tls: False for the tcp arm, a bare connect closed at once. True for the
            tls arm, a connect followed by a full handshake. Certificate
            verification is disabled because the handset presents a
            self-signed session certificate and the arm is testing whether a
            handshake occurs at all, not whom it authenticates.

    Returns:
        "tcp-open" or "tls-open" on success, otherwise the exception class name
        such as "TimeoutError" or "ConnectionRefusedError". Only a value ending
        in "-open" counts towards the answering window. Never raises: a probe
        that fails is data, not an error.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # One second. Long enough for a handset on the same subnet, and short
    # enough that a probe cannot outlast the 2.5 s sampling interval and push
    # the next socket-table read late.
    s.settimeout(1.0)
    try:
        s.connect((addr, port))
        if not tls:
            return "tcp-open"
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        w = ctx.wrap_socket(s)
        w.version()
        w.close()
        return "tls-open"
    except Exception as e:
        return type(e).__name__
    finally:
        try:
            s.close()
        except Exception:
            pass


def trigger():
    """Open Finder's AirDrop window, putting this Mac on the peer-to-peer link.

    Sends Cmd-Shift-R with Finder frontmost. The 0.6 second delay is required:
    the keystroke is dropped if it arrives before Finder has taken focus.

    Returns:
        True if osascript accepted the keystroke, False if it was refused,
        which almost always means the terminal application lacks Accessibility
        permission. The caller discards the round rather than scoring it.
    """
    script = ('tell application "Finder" to activate\n'
              'delay 0.6\n'
              'tell application "System Events" to keystroke "r" '
              'using {command down, shift down}')
    return subprocess.run(["osascript", "-e", script],
                          capture_output=True).returncode == 0


def untrigger():
    """Close every Finder window, taking this Mac back off the link.

    Called immediately after the port is read, so that the lifetime being
    measured is that of an endpoint whose trigger has already gone away. That
    is the situation the paper describes: the Apple bystander opens AirDrop,
    leaves, and the listener stays.

    Returns:
        None. Failures are ignored.
    """
    subprocess.run(["osascript", "-e",
                    'tell application "Finder" to close every window'],
                   capture_output=True)


def one_round(arm, iface):
    """Run one round of one arm: trigger, read the port, watch it retire.

    Clears the log, triggers, waits up to 120 seconds for Mosey's own report of
    the port it bound, removes the trigger, and then samples the socket table
    every GAP seconds until the port closes or --max-life is reached. In the
    contact arms one probe is sent per sample, but only while the handset has
    an IPv4 address: probing across the interval when it is off the
    infrastructure network would time out rather than measure anything.

    Args:
        arm: One of "quiet", "tcp" or "tls".
        iface: This Mac's Wi-Fi interface name. Accepted for symmetry with the
            other tools in this directory and not used in the measurement.

    Returns:
        Dict with the arm, the port, the observed life in seconds, wlan0_back
        (seconds from the port appearing until the handset regained an IPv4
        address), the number of probes sent, and window (seconds between the
        first and last probe that was answered, None in the quiet arm). Returns
        None if the trigger was refused or no endpoint appeared, so that a
        round which failed for a host-side reason is discarded rather than
        recorded as a short lifetime.
    """
    sh(["adb", "logcat", "-c"])
    if not trigger():
        print("    automation refused. Grant Terminal Accessibility permission.")
        return None
    def look():
        m = PORT_RE.search(sh(["adb", "logcat", "-d"]))
        return int(m.group(1)) if m else None

    port = hold(120, "%s arm, reading the log for the port" % arm,
                until=look, poll=0.8)
    if not port:
        untrigger()
        print("    no endpoint appeared.")
        return None
    t0 = time.time()
    untrigger()

    back = None
    probes = 0
    first_ok = last_ok = None
    last_tick = -1e9
    while time.time() - t0 < MAX_LIFE:
        el = time.time() - t0
        if not bound(port):
            break
        if TTY or time.time() - last_tick >= 15.0:
            last_tick = time.time()
            tick("%s arm, port %d still bound" % (arm, port),
                 "%s  alive %5.0fs of %.0fs cap  %d probes"
                 % (bar(el, MAX_LIFE), el, MAX_LIFE, probes))
        v4 = phone_v4()
        if v4 and back is None:
            back = el
        if v4 and arm != "quiet":
            r = knock(v4, port, arm == "tls")
            probes += 1
            if r.endswith("-open"):
                if first_ok is None:
                    first_ok = el
                last_ok = el
        time.sleep(GAP)
    untick()
    life = time.time() - t0
    win = (last_ok - first_ok) if (first_ok is not None and last_ok is not None) else None
    print("    port %-6d life %6.1fs   wlan0 back %5s   probes %-3d   window %s"
          % (port, life, ("%.1f" % back) if back else "-", probes,
             ("%.1fs" % win) if win else "-"))
    return {"arm": arm, "port": port, "life": round(life, 2),
            "wlan0_back": round(back, 2) if back else None,
            "probes": probes,
            "window": round(win, 2) if win is not None else None}


def main():
    """Run the interleaved arms, write the record, and print the comparison.

    Returns:
        None. Writes window_test_<timestamp>.json beside this script after
        every round, so an interrupted sitting keeps its completed rounds.
        Ctrl-C stops the rounds and still prints the summary.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-arm", type=int, default=5,
                    help="rounds of each arm, interleaved. Default 5, which is "
                         "about 20 minutes for three arms at the default cap "
                         "and is enough to separate a 44 s arm from a censored "
                         "one. Raise it only to tighten the contact arms' "
                         "spread; the quiet arm gains nothing from repetition "
                         "while every one of its rounds is censored.")
    ap.add_argument("--gap", type=float, default=25.0,
                    help="settling pause between rounds, in seconds. Default "
                         "25. Mosey will not open a second endpoint while one "
                         "is still alive, so the previous round's socket must "
                         "have retired before the next trigger or the round "
                         "reports no endpoint and is discarded. 25 s suffices "
                         "after a contact arm, which retires the socket in "
                         "about 44 s from its first probe. It does NOT suffice "
                         "after a quiet round, whose socket may still be open: "
                         "run the quiet arm alone, or use overnight.py, which "
                         "retires the old endpoint deliberately.")
    ap.add_argument("--max-life", type=float, default=240.0,
                    help="give up watching a socket after this many seconds. "
                         "Default 240. Every result at or just below this "
                         "value is right-censored and is a lower bound, not a "
                         "lifetime. The contact arms finish near 44 s and are "
                         "never censored at the default. The quiet arm is "
                         "censored at every cap tried so far, so raise this "
                         "only to push that bound out, and prefer overnight.py "
                         "with its one-hour default for the ceiling.")
    ap.add_argument("--arms", default="quiet,tcp,tls",
                    help="comma separated subset of quiet,tcp,tls. Default all "
                         "three. Cut it to one arm when the sitting is aimed "
                         "at that arm alone, for example --arms quiet with a "
                         "raised cap. The quiet-minus-tls comparison printed "
                         "at the end needs both of those arms present.")
    a = ap.parse_args()
    global MAX_LIFE
    MAX_LIFE = a.max_life

    if not sh(["adb", "get-state"]).strip():
        sys.exit("no phone over adb.")
    iface = wifi_iface()
    print("=" * 74)
    print("DOES PROBING SHORTEN THE WINDOW?   %d rounds per arm" % a.per_arm)
    print("=" * 74)
    print("Pixel: Quick Share open, receive from everyone. Then leave everything.")
    input("Press Enter to start. ")

    arms = [x.strip() for x in a.arms.split(",") if x.strip()]
    out = []
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(HERE, "window_test_%s.json" % stamp)
    try:
        for i in range(a.per_arm):
            for arm in arms:
                print("\n  round %d, arm '%s'" % (i + 1, arm))
                r = one_round(arm, iface)
                if r:
                    out.append(r)
                    json.dump(out, open(path, "w"), indent=1)
                print("    settling %.0fs" % a.gap)
                hold(a.gap, "pause between rounds")
    except KeyboardInterrupt:
        print("\nstopped by hand.")

    print("\n" + "=" * 74)
    print("RESULT")
    print("=" * 74)
    print("  %-7s %-4s %-9s %-9s %-9s %s"
          % ("arm", "n", "min life", "max life", "mean", "median"))
    means = {}
    for arm in arms:
        v = [r["life"] for r in out if r["arm"] == arm]
        if not v:
            continue
        means[arm] = st.mean(v)
        cens = sum(1 for x in v if x >= MAX_LIFE - 2)
        print("  %-7s %-4d %-9.1f %-9.1f %-9.1f %.1f%s"
              % (arm, len(v), min(v), max(v), st.mean(v), st.median(v),
                 ("   %d of %d hit the %.0fs cap, so this is a lower bound"
                  % (cens, len(v), MAX_LIFE)) if cens else ""))
    if "quiet" in means and "tls" in means:
        d = means["quiet"] - means["tls"]
        print("\n  quiet minus tls = %+.1f s" % d)
        if d > 10:
            print("  Probing shortens the endpoint's life. The 23 s window we")
            print("  measured is a floor set by our own instrument, and a gentler")
            print("  attacker gets longer.")
        elif d < -10:
            print("  Probing lengthens it, which would be surprising. Check the log.")
        else:
            print("  No material difference. The 94 s against 23 s gap therefore")
            print("  comes from how the session ended, not from what we sent.")
    print("\n  record: %s" % path)


if __name__ == "__main__":
    main()
