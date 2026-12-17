#!/usr/bin/env python3
"""branch_probe.py. Determine by measurement which of Mosey build 39073's new
scoping mechanisms actually fire on a given handset.

Part of the artefact package for the peer substitution experiments against
com.google.android.mosey (Quick Share AirDrop interoperability).

Build 39073 added three scoping mechanisms and each one writes a distinct line
to the handset's log. Reading those lines during one live session settles by
measurement what static reading leaves open: which Network the mDNS browser is
scoped to, whether the advertiser is scoped, whether the outbound socket binds
mosey0's link-local address, and whether this radio reports channel hopping. The
marker table at the top of this file is the whole instrument; each entry is
tagged "old" for a string present in both builds or "new" for one that exists
only in 39073, so a missing "new" marker is itself a result.

Two modes, because the two halves of the build change on opposite paths.

  receive   the handset advertises and opens its listener. This is the attack
            surface, and it is what the Mac's own AirDrop window triggers.
  send      the handset goes looking for AirDrop peers. This is the only way the
            new network-scoping code runs at all, so it needs somebody to open
            the share sheet on the handset once.

A round in which no fresh session started is discarded rather than reported,
because Mosey will not open a second endpoint while one is alive and the old
port would otherwise be mistaken for a new one.

SAFETY
    In receive mode this tool transmits only TCP connections, used to retire a
    leftover listener, and it never sends /Ask or /Upload, so nothing appears on
    anybody's screen and no file is offered. It reads the handset's log over the
    cable. Run it only against a handset you own or hold written authorisation
    to test.

REQUIREMENTS
    Python 3.8 or later, standard library only, plus heartbeat.py beside this
    file; without it the waits go quiet and nothing measured changes. External
    binaries: adb, and macOS osascript for --auto-trigger. No root on either
    machine, but ADB debugging must be authorised.

    Hardware: the Android handset over ADB running build 39073, plus either a
    Mac with AirDrop or an Apple handset. Send mode additionally needs somebody
    to open the share sheet on the handset itself.

USAGE
    python3 branch_probe.py [options]

    python3 branch_probe.py --rounds 3 --auto-trigger      the receive side
    python3 branch_probe.py --mode send --rounds 1         the discovery side
    python3 branch_probe.py --mode both --auto-trigger --wait 150 \\
        --watch 120 --iface en0

    Cable in, handset unlocked, Quick Share open on Receive. Run it, then
    trigger a session from the Apple device when it asks.

OUTPUT
    A folder branch_probe_YYYYmmdd-HHMMSS in the working directory, holding one
    raw logcat capture per round and results.json, plus a printed marker table
    per round and a summary naming the markers seen in every usable round and
    those seen in only some. When no marker matched at all, the raw log is
    summarised instead, because a blank table on its own teaches nothing.
"""
import argparse, json, re, socket, subprocess, sys, time

# heartbeat.py sits beside this file. Without it the waits go quiet and nothing
# measured changes.
try:
    from heartbeat import elapsed, tick, untick, bar, hold, TTY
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
                returned, and exceptions from it count as falsey.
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


def out(m):
    """Print one line with the run's elapsed clock in front of it.

    Args:
        m: the message.

    Returns:
        None.
    """
    print("[%s] %s" % (elapsed(), m), flush=True)

# Every string the application logs on the paths that changed between builds.
# "new" marks a string that exists only in 39073.
MARKERS = [
    # discovery, the new gate
    ("new", "gate:browse-blocked",   "Bypassing discoverServices because ACCESS_LOCAL_NETWORK is missing"),
    ("new", "gate:register-blocked", "Bypassing registerService because ACCESS_LOCAL_NETWORK is missing"),
    ("new", "gate:resolve-blocked",  "Bypassing resolveService because ACCESS_LOCAL_NETWORK is missing"),
    ("new", "gate:no-tethering",     "Tethering module not found"),
    # discovery, which network
    ("old", "browse:start",          "startDiscovery() starting"),
    ("old", "browse:ok",             "Started nsd discover service successfully"),
    ("old", "browse:fail",           "Failed to start nsd discover service"),
    ("new", "browse:enqueue-fail",   "Failed to enqueue NSD discoverServices request"),
    ("new", "hop:tracking-on",       "Channel hopping is supported, track sta network changes while discovering"),
    ("new", "hop:tracking-off",      "Channel hopping is supported, stop tracking STA network changes"),
    ("new", "hop:notify-daemon",     "Channel hopping is supported, notify daemon with necessary events"),
    ("new", "hop:sta-monitor",       "Monitoring STA network changes during discovery to better support concurrency"),
    ("new", "hop:sta-job",           "staNetworkJob:"),
    ("new", "hop:awaiting",          "awaiting Wi-Fi Aware/Direct/AP to turn down and STA to not be connecting"),
    # advertising
    ("old", "advert:start",          "startNsdAdvertising() called"),
    ("old", "advert:rotate",         "Rotating service name to:"),
    ("old", "advert:already",        "already advertising, skipped"),
    ("old", "advert:no-http",        "Failed to prepare HTTP server, exiting startNsdAdvertising()"),
    # the listener, which is the thing the attack dials
    ("old", "listen:port",           "Server is now listening on port"),
    ("new", "listen:start",          "Mosey invoking StartListening"),
    ("new", "listen:stop",           "Mosey invoking StopListening"),
    # outbound socket, the new explicit bind
    ("new", "out:bound-linklocal",   "Explicitly bound attemptSocket to local IPv6 link-local address"),
    ("new", "out:resolved",          "Resolved IPv6 address to:"),
    ("new", "out:no-mosey0",         "Network interface 'mosey0' not found"),
    ("old", "out:connecting",        "Attempting to connect to:"),
    # the receive path
    ("old", "ask:request",           "Ask request from"),
    ("old", "ask:body",              "ASK request body from"),
    ("new", "ask:send-failed",       "Failed to send ASK response"),
    ("old", "discover:null-name",    "Failing discover request: deviceName is null"),
    # radio teardown, the DBS story
    ("old", "wifi:sta-null",         "STA channel is null"),
    ("old", "wifi:same-band",        "running on the same band"),
    ("old", "wifi:no-dbs",           "DBS is not supported"),
    ("old", "wifi:channels",         "Preferred channels"),
]


def sh(cmd, t=25):
    """Run a shell command line and return its standard output.

    Args:
        cmd: the command line, run through a shell because several callers pipe
            into grep.
        t: seconds to wait before giving up.

    Returns:
        Standard output as a string, or an empty string on any failure. Never
        raises: callers treat an empty result as "could not tell".
    """
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True,
                              timeout=t).stdout
    except Exception:
        return ""


def sockets():
    """Return the handset's listening socket table.

    Returns:
        The output of `ss -ltn` run on the handset, or an empty string when the
        adb read failed. Run without su, so no root is needed.
    """
    return sh("adb shell ss -ltn 2>/dev/null")


def live_ports():
    """Wildcard listeners in the ephemeral range, i.e. candidate Mosey sockets.

    Returns:
        A sorted list of ports bound to the wildcard address between 32768 and
        60999, or None when the socket table could not be read. None is
        deliberately distinct from the empty list: unknown is not gone.
    """
    s = sockets()
    if not s.strip():
        return None
    return sorted({int(m) for m in re.findall(r"\*:(\d+)\b", s)
                   if 32768 <= int(m) <= 60999})


def addrs():
    """Read every address the handset currently holds on wlan0.

    Returns:
        A dict keyed by family label: "IPv4", "IPv6 link-local", "IPv6 global
        temp" and "IPv6 global". Empty while the handset is off Wi-Fi, which is
        the normal state during a sharing session.
    """
    out = {}
    v4 = sh("adb shell ip -4 addr show wlan0")
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", v4)
    if m:
        out["IPv4"] = m.group(1)
    v6 = sh("adb shell ip -6 addr show wlan0")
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
    """Finder's own AirDrop window, the same trigger run_all.py uses.

    Returns:
        True if the AppleScript ran. False usually means Terminal has not been
        granted the Accessibility permission that synthetic keystrokes need.
    """
    script = ('tell application "Finder" to activate\n'
              'delay 0.6\n'
              'tell application "System Events" to keystroke "r" '
              'using {command down, shift down}')
    return subprocess.run(["osascript", "-e", script],
                          capture_output=True, text=True).returncode == 0


def close_mac_airdrop():
    """Close the Finder window opened by open_mac_airdrop.

    Returns:
        None. Failures are ignored, since the window may already be closed.
    """
    subprocess.run(["osascript", "-e",
                    'tell application "Finder" to close every window'],
                   capture_output=True)


def identity():
    """Read the installed Mosey build's version from the handset.

    Returns:
        A (versionCode, versionName) pair of strings, each "?" when the value
        could not be read. Recorded with every run, because the marker table is
        meaningful only against a known build.
    """
    d = sh("adb shell dumpsys package com.google.android.mosey | grep -E 'versionName|versionCode'")
    vn = re.search(r"versionName=(\S+)", d)
    vc = re.search(r"versionCode=(\d+)", d)
    return (vc.group(1) if vc else "?"), (vn.group(1) if vn else "?")


def touch(addr, port, iface="en0"):
    """One TCP connect, closed at once. This is what starts an endpoint's teardown.

    Args:
        addr: handset address to dial. A link-local IPv6 address is scoped with
            iface.
        port: the port to touch.
        iface: this Mac's interface, used as the IPv6 zone.

    Returns:
        True if the connection was established, False otherwise.
    """
    host = addr + ("%" + iface if addr.lower().startswith("fe80") else "")
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    try:
        sa = socket.getaddrinfo(host, port, fam, socket.SOCK_STREAM)[0][4]
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(sa)
        s.close()
        return True
    except Exception:
        return False


def wait_for_wifi(timeout=180):
    """After a session the handset is off Wi-Fi for 45 to 83 s. Wait it out.

    Args:
        timeout: seconds to wait for an IPv4 address to reappear.

    Returns:
        The handset's IPv4 address once it has one, or None if it never
        returned within the budget.
    """
    a = addrs().get("IPv4")
    if a:
        return a
    got = hold(timeout, "waiting for the handset to rejoin Wi-Fi",
               until=lambda: addrs().get("IPv4"), poll=1.5)
    if got:
        out("   back on Wi-Fi at %s" % got)
    else:
        out("   still no IPv4 address after %.0f s" % timeout)
    return got


def clear_endpoint(iface="en0", timeout=300):
    """Retire a listener left over from an earlier round.

    One connect is not enough. The window arms probed every 2.5 s and saw the
    endpoint go in about 28 s, while a single connect left one up for over two
    minutes. So this knocks continuously, the way the tcp arm did, and reports
    how long it took.

    Args:
        iface: this Mac's interface, passed through to touch().
        timeout: seconds to keep knocking before giving up.

    Returns:
        True when the handset is known to have no listener, False when one is
        still there after the budget, None when adb could not tell us. Unknown
        is not the same as gone, and the caller treats the three differently.
    """
    live = live_ports()
    if live is None:
        out("   could not read the socket table, so the endpoint state is unknown")
        return None
    if not live:
        return True
    out("   %s is still listening, knocking until it closes" % live)
    t0, knocks, last = time.time(), 0, -1e9
    while time.time() - t0 < timeout:
        every = addrs()
        if every:
            for p in live:
                for a in every.values():
                    if touch(a, p, iface):
                        knocks += 1
                        break
        cur = live_ports()
        if cur is not None and not cur:
            out("   closed after %.0f s and %d knocks" % (time.time() - t0, knocks))
            return True
        if cur:
            live = cur
        if TTY or time.time() - last >= 15.0:
            last = time.time()
            tick("knocking %s until it closes" % (live,),
                 "%s  %4.0fs, %d knocks"
                 % (bar(time.time() - t0, timeout), time.time() - t0, knocks))
        time.sleep(2.5)
    untick()
    out("   %s STILL listening after %.0f s and %d knocks. That is itself a"
        " result worth keeping." % (live_ports(), timeout, knocks))
    return False


# Log lines mentioning any of these are counted as belonging to the sharing
# subsystem, which is what makes the fallback dump readable.
MOSEY_HINT = re.compile(r"mosey|nsd|airdrop|nearby|quickshare|awdl|wifiaware",
                        re.IGNORECASE)


def tag_of(line):
    """The tag field of a logcat line, best effort. Empty when it does not parse.

    Args:
        line: one line of logcat threadtime output.

    Returns:
        The tag, for example "MoseyService", or an empty string when the line
        does not match the expected shape. Pure, so it can be exercised offline
        against a stored log.
    """
    m = re.match(r"\s*\S+\s+\S+\s+\d+\s+\d+\s+[VDIWEF]\s+([^:]+):", line)
    return m.group(1).strip() if m else ""


def capture(seconds, label, poll=3.0):
    """Watch the log for `seconds`, reporting each marker the first time it lands.

    Args:
        seconds: how long to keep watching.
        label: description shown on the progress line.
        poll: seconds between reads of the log.

    Returns:
        A (first_seen, hits, log) triple: the elapsed time at which each marker
        first appeared, the matching lines per marker, and the raw log. A blank
        marker table is close to useless on its own, so the raw log is handed
        back for the fallback dump below.
    """
    t0, seen, first, log = time.time(), {}, {}, ""
    printed = set()
    while time.time() - t0 < seconds:
        log = sh("adb logcat -d", 120)
        for era, key, needle in MARKERS:
            if key in seen:
                continue
            hits = [l.strip() for l in log.splitlines() if needle in l]
            if hits:
                seen[key] = hits
                first[key] = round(time.time() - t0, 1)
                if key not in printed:
                    printed.add(key)
                    out("   +%5.1fs  %-24s %s"
                        % (first[key], key,
                           re.sub(r"^.*?: ", "", hits[0])[:58]))
        rel = sum(1 for l in log.splitlines() if MOSEY_HINT.search(l))
        tick(label, "%s  %4.0fs left, %d markers, %d relevant lines"
             % (bar(time.time() - t0, seconds),
                seconds - (time.time() - t0), len(seen), rel))
        time.sleep(poll)
    untick()
    return first, seen, log


def fallback_dump(log, n=30):
    """When nothing matched, show what the phone did say.

    Without this a failed round is a blank table, from which nothing can be
    learnt: a blank table cannot distinguish "the branch did not fire" from
    "Mosey never woke up" or "the marker string changed in this build".

    Args:
        log: the raw logcat capture.
        n: how many of the relevant lines to print verbatim, most recent last.

    Returns:
        None. Everything is written to standard output.
    """
    rel = [l.rstrip() for l in log.splitlines() if MOSEY_HINT.search(l)]
    out("   NO MARKER MATCHED. %d of %d log lines mention this subsystem at all."
        % (len(rel), len(log.splitlines())))
    tags = {}
    for l in rel:
        t = tag_of(l)
        if t:
            tags[t] = tags.get(t, 0) + 1
    if tags:
        out("   which components spoke, most talkative first:")
        for t, c in sorted(tags.items(), key=lambda kv: -kv[1])[:12]:
            out("      %5d  %s" % (c, t))
    if rel:
        out("   the last %d of those lines, verbatim:" % min(n, len(rel)))
        for l in rel[-n:]:
            out("      | %s" % l[:150])
    else:
        out("   the log holds nothing about sharing at all, so Mosey never woke up.")


def one_round(n, mode, wait, auto, prev, iface, outdir, watch=120.0):
    """One session. mode is 'receive' or 'send'.

    'receive' makes the handset advertise and open its listener, which is the
    attack surface. 'send' makes the handset go looking for AirDrop peers, which
    is the only way to exercise the discovery and outbound code that changed in
    this build.

    Args:
        n: the round number, used in labels and in the capture's filename.
        mode: "receive" or "send".
        wait: seconds to wait for a new endpoint to appear, receive mode only.
        auto: drive this Mac's own AirDrop window as the trigger.
        prev: the port from the previous round, which a new endpoint must not
            equal, so that a stale listener cannot be counted twice.
        iface: this Mac's interface, passed through to the knocking.
        outdir: directory for the round's raw logcat capture.
        watch: seconds the send round watches the log for markers.

    Returns:
        A dict recording the round: its mode, whether it was usable, the port,
        the handset's addresses, the markers seen with up to three matching
        lines each, the new-build markers that were absent, and why the round
        was discarded when it was.
    """
    print("\n" + "=" * 70)
    out("ROUND %d, %s" % (n, mode))
    rec = {"round": n, "mode": mode, "valid": False, "port": None,
           "addresses": {}, "seen": {}, "why_invalid": None}

    wait_for_wifi()
    # Both sides get a clean slate. A send round run with a listener still up
    # produced no Mosey activity at all, so the safe assumption is that Mosey
    # serialises and will not go looking while it is still answering.
    state = clear_endpoint(iface)
    if state is False:
        if mode == "receive":
            rec["why_invalid"] = ("an endpoint was still listening, so no new one "
                                  "could open")
            out("   SKIPPING: %s" % rec["why_invalid"])
            return rec
        out("   a listener is still up. Carrying on anyway, and if nothing is"
            " logged that is the likely reason.")

    before = live_ports() or []
    rec["addresses"] = addrs()
    sh("adb logcat -c")
    time.sleep(0.5)

    if mode == "send":
        out("   ON THE PHONE, now: share any photo, choose Quick Share, and LEAVE")
        out("   the peer list on screen for the whole watch. Do not press anything")
        out("   here. Markers appear below as they land.")
        first, seen, log = capture(watch, "watching for the discovery path")
        rec["first_seen"] = first
        rec["seen"] = {k: v[:3] for k, v in seen.items()}
        rec["valid"] = bool(seen)
        open("%s/round%d_%s_logcat.txt" % (outdir, n, mode), "w").write(log)
        absent = [k for e, k, _ in MARKERS if e == "new" and k not in seen]
        rec["new_markers_absent"] = absent
        print()
        if seen:
            out("   %d markers landed. Absent from the new set: %s"
                % (len(seen), ", ".join(absent) or "none"))
        else:
            fallback_dump(log)
        out("   %d log lines captured" % len(log.splitlines()))
        return rec
    if auto:
        out("   opening the Mac's own AirDrop window as the trigger")
        if not open_mac_airdrop():
            out("   the AppleScript trigger failed. Grant Terminal the")
            out("   Accessibility permission, or drop --auto-trigger.")
    else:
        out("   open the AirDrop share sheet on the Apple device now, wait five")
        out("   seconds, cancel it, and put the device down")

    port = None
    if mode == "receive":
        def fresh():
            """Return a listener that was not there before this round started.

            A port is only fresh if it is absent from the pre-round socket
            table and is not the port the previous round used, so that a
            leftover endpoint can never be reported as a new session.

            Returns:
                The newest qualifying port, or None while there is none.
            """
            cur = live_ports()
            if not cur:
                return None
            new_ports = [p for p in cur if p not in before and p != prev]
            return new_ports[-1] if new_ports else None

        port = hold(wait, "waiting for a NEW endpoint to appear",
                    until=fresh, poll=1.0)
        if port is None:
            cur = live_ports()
            rec["why_invalid"] = ("no new endpoint in %.0f s. Live now: %s, "
                                  "before: %s, previous round: %s"
                                  % (wait, cur, before, prev))
            out("   SKIPPING: %s" % rec["why_invalid"])
            if auto:
                close_mac_airdrop()
            return rec
        rec["port"] = port
        out("   NEW endpoint on port %d" % port)

    hold(8, "letting the handset finish logging")
    if auto and mode == "receive":
        close_mac_airdrop()
    log = sh("adb logcat -d", 120)
    open("%s/round%d_%s_logcat.txt" % (outdir, n, mode), "w").write(log)

    seen = {}
    for era, key, needle in MARKERS:
        hits = [l.strip() for l in log.splitlines() if needle in l]
        if hits:
            seen[key] = hits
    rec["seen"] = {k: v[:3] for k, v in seen.items()}
    rec["valid"] = True

    print()
    out("   %-24s %-5s %s" % ("marker", "era", "first line seen"))
    out("   " + "-" * 62)
    for era, key, needle in MARKERS:
        if key in seen:
            line = re.sub(r"^.*?: ", "", seen[key][0])[:66]
            out("   %-24s %-5s %s" % (key, era, line))
    absent = [k for e, k, _ in MARKERS if e == "new" and k not in seen]
    rec["new_markers_absent"] = absent
    print()
    if not seen:
        fallback_dump(log)
    out("   new-build markers not seen: %s" % (", ".join(absent) or "none"))
    out("   %d log lines captured" % len(log.splitlines()))
    return rec


def main():
    """Parse the command line, run the rounds and summarise the markers.

    Returns:
        None.

    Raises:
        SystemExit when adb sees no device.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3,
                    help="how many rounds of the chosen mode to run. Default 3, "
                         "which distinguishes a branch that always fires from "
                         "one that fires sometimes. In --mode both this counts "
                         "the receive rounds only; the send round always runs "
                         "exactly once.")
    ap.add_argument("--wait", type=float, default=150.0,
                    help="seconds a receive round waits for a NEW endpoint to "
                         "appear. Default 150. It must exceed the time the "
                         "handset spends off Wi-Fi after the previous session, "
                         "measured at 45 to 83 s, or rounds will be discarded "
                         "for no reason.")
    ap.add_argument("--watch", type=float, default=120.0,
                    help="how long the send round watches the log. Bringing the "
                         "radio up and scanning is slow, so do not cut this short. "
                         "Default 120. Raise it if send rounds come back with no "
                         "markers at all.")
    ap.add_argument("--iface", default="en0",
                    help="this Mac's interface, used only to scope a link-local "
                         "IPv6 address when knocking a leftover endpoint down. "
                         "Default en0, the usual macOS Wi-Fi interface.")
    ap.add_argument("--auto-trigger", action="store_true",
                    help="use the Mac's own Finder AirDrop window as the trigger, "
                         "so no Apple handset and no hands are needed. Off by "
                         "default. It applies to receive rounds only, since a "
                         "send round is by definition driven from the handset. "
                         "Needs Terminal to hold the Accessibility permission.")
    ap.add_argument("--mode", default="receive",
                    choices=["receive", "send", "both"],
                    help="receive exercises the listener, send exercises the "
                         "discovery and outbound code that changed in this build. "
                         "Default receive, which is the attack surface and needs "
                         "nobody present with --auto-trigger. Use send or both "
                         "when the question is about the new scoping gate, and "
                         "be ready to drive the handset by hand.")
    a = ap.parse_args()
    if not sh("adb devices").strip():
        sys.exit("adb sees no device")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    outdir = "branch_probe_%s" % stamp
    import os
    os.makedirs(outdir, exist_ok=True)

    vc, vn = identity()
    out("Mosey versionCode=%s versionName=%s" % (vc, vn))
    out("phone addresses: %s" % json.dumps(addrs()))
    out("output folder: %s" % outdir)

    # In 'both' the send round goes first. It is the one that exercises the code
    # this build changed, and it must not be starved by a leftover listener.
    modes = ([("receive", a.rounds)] if a.mode == "receive"
             else [("send", a.rounds)] if a.mode == "send"
             else [("send", 1), ("receive", a.rounds)])

    rounds, prev, n = [], None, 0
    for mode, count in modes:
        for _ in range(count):
            n += 1
            r = one_round(n, mode, a.wait, a.auto_trigger, prev, a.iface,
                          outdir, a.watch)
            rounds.append(r)
            if r.get("port"):
                prev = r["port"]

    good = [r for r in rounds if r["valid"]]
    json.dump({"versionCode": vc, "versionName": vn, "rounds": rounds},
              open("%s/results.json" % outdir, "w"), indent=2)

    print("\n" + "#" * 70)
    out("%d of %d rounds produced a session" % (len(good), len(rounds)))
    for r in rounds:
        if not r["valid"]:
            out("   round %d (%s) was not usable: %s"
                % (r["round"], r["mode"], r["why_invalid"]))
    # A marker seen in every usable round is a branch this handset always
    # takes; one seen in only some is conditional, and that distinction is the
    # result this tool exists to produce.
    if good:
        always = set.intersection(*[set(r["seen"]) for r in good])
        ever = set().union(*[set(r["seen"]) for r in good])
        out("seen in EVERY usable round: %s" % (", ".join(sorted(always)) or "nothing"))
        out("seen in at least one:       %s" % (", ".join(sorted(ever - always)) or "nothing"))
    out("everything written to %s" % outdir)


if __name__ == "__main__":
    main()
