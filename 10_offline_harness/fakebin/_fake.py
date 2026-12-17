#!/usr/bin/env python3
"""Stand in for adb, iw, ip, tcpdump and ethtool, so that the scripts under
test can run their real command paths with no hardware present.

METHOD
    ``adb``, ``iw``, ``ip``, ``tcpdump`` and ``ethtool`` all resolve to this
    one file on the harness PATH, and it decides which tool to imitate from
    the name it was invoked as. What each answers is read from the JSON file
    named by HARNESS_SCENARIO, so a test states the world it wants and the
    script under test meets that world through its ordinary code path,
    unmodified.

    The fake ``tcpdump`` copies a capture from the scenario's queue instead
    of listening, so a "30 second listen" replays a listen that actually
    happened. The fake ``adb`` answers shell commands by substring match
    against the scenario. The fake ``iw`` models the read-back paths, which
    is how a scenario expresses a driver that accepts a command and then
    ignores it.

    Every invocation is appended to $HARNESS_STATE/calls.log, which is what
    lets a test assert on what the script under test actually asked the
    system to do. That is the only way to catch the class of defect where one
    call among several does not receive a path it should have.

    Nothing here touches a radio, a handset or a network, and there is no
    code path in this file that can.

REQUIREMENTS
    Python 3, standard library only. No root. Not invoked directly: it is
    reached through the five names once fakebin is first on PATH, which
    harness.py arranges.

    Environment: HARNESS_SCENARIO, the JSON scenario, default none meaning
    every handler takes its default. HARNESS_STATE, the directory for the
    call log and the between-invocation counters.

OUTPUT
    Whatever the imitated tool would have printed, on stdout, with the exit
    status the scenario asks for. Side effects are the call log, the counter
    files and the state file under HARNESS_STATE, and any capture the fake
    tcpdump was asked to write.
"""
import json
import os
import shutil
import signal
import struct
import sys
import time

STATE = os.environ.get("HARNESS_STATE", "/tmp/awdl_harness/state")
SCEN = os.environ.get("HARNESS_SCENARIO", "")


def scenario():
    """Load the JSON scenario that decides how this invocation behaves.

    Returns:
        The scenario dict, or an empty dict if HARNESS_SCENARIO is unset or
        names a file that is not there. An empty scenario means every handler
        falls back to its default, which is the benign case.
    """
    if SCEN and os.path.exists(SCEN):
        with open(SCEN) as f:
            return json.load(f)
    return {}


def log_call(argv):
    """Append this invocation to the harness call log.

    Args:
        argv: the tool name followed by its arguments.

    Returns:
        None. A write failure is ignored: the log is an observation aid, and
        losing a line must not change what the tool under test sees.
    """
    try:
        with open(os.path.join(STATE, "calls.log"), "a") as f:
            f.write("\t".join(argv) + "\n")
    except OSError:
        pass


def bump(key):
    """Return how many times this key has been used, and record the use.

    Args:
        key: the counter name, one per behaviour that varies with the call
            number, for example which capture the fake tcpdump hands back.

    Returns:
        The count BEFORE this call, so the first call sees 0. That is what
        lets a scenario say "drop monitor mode after the third info call".
    """
    p = os.path.join(STATE, "counter_%s" % key)
    n = 0
    try:
        n = int(open(p).read().strip())
    except (OSError, ValueError):
        n = 0
    try:
        with open(p, "w") as f:
            f.write(str(n + 1))
    except OSError:
        pass
    return n


def out(text, rc=0):
    """Write the reply and exit, ending this invocation.

    Args:
        text: what the real tool would have printed.
        rc: the exit status. Default 0.

    Raises:
        SystemExit: always. The handlers below are written as a chain of
        guards precisely because each match ends the process here.
    """
    sys.stdout.write(text)
    sys.exit(rc)


EMPTY_PCAP = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 127)


# --------------------------------------------------------------------- iw
def _flags_path():
    """Path to the small JSON file holding state between invocations.

    Returns:
        The path. Each fake tool is a separate short-lived process, so
        anything one invocation must remember for the next, such as the
        channel that was set, lives in this file.
    """
    return os.path.join(os.environ.get("HARNESS_STATE", "/tmp"), "flags.json")


def state_get(k):
    """Read one value remembered from an earlier invocation.

    Args:
        k: the key.

    Returns:
        The stored value, or None if it was never set or the file is
        unreadable.
    """
    try:
        with open(_flags_path()) as f:
            return json.load(f).get(k)
    except Exception:
        return None


def state_set(k, v):
    """Remember one value for later invocations.

    Args:
        k: the key.
        v: the value, which must be JSON-serialisable.

    Returns:
        None. Failures are ignored: this is scenario bookkeeping, and a
        read-only state directory should degrade rather than raise.
    """
    try:
        with open(_flags_path()) as f:
            d = json.load(f)
    except Exception:
        d = {}
    d[k] = v
    try:
        os.makedirs(os.path.dirname(_flags_path()), exist_ok=True)
        with open(_flags_path(), "w") as f:
            json.dump(d, f)
    except Exception:
        pass


def do_iw(a, sc):
    """Answer as iw would, according to the scenario.

    Covers interface enumeration, channel set and read-back, monitor mode,
    transmit power set and read-back, and the regulatory domain. The
    read-back paths are the important ones: they are how a scenario models a
    driver that accepts a command and then ignores it, which is the one case
    a check on the exit status alone cannot see.

    Args:
        a: the arguments iw was invoked with.
        sc: the scenario dict.

    Raises:
        SystemExit: always, through out() or sys.exit.
    """
    if a[:1] == ["dev"] and len(a) == 1:
        names = sc.get("interfaces", [{"name": "wlan0", "driver": "mt76x2u"}])
        body = "".join("phy#0\n\tInterface %s\n\t\ttype monitor\n" % i["name"]
                       for i in names)
        out(body)
    if len(a) >= 5 and a[0] == "dev" and a[2] == "set" and a[3] == "channel":
        stuck = sc.get("channel_stuck_on")
        if sc.get("channel_set_fails"):
            sys.stderr.write("command failed: Device or resource busy (-16)\n")
            sys.exit(240)
        state_set("channel", stuck if stuck else int(a[4]))
        out("")
    if len(a) >= 3 and a[0] == "dev" and a[2] == "info":
        mon = sc.get("monitor_mode", True)
        # A scenario may drop monitor mode after the first N info calls, which
        # is how the "the adapter fell out of monitor mode mid-sweep" path is
        # reached without a driver that actually does it.
        drop_after = sc.get("monitor_drops_after")
        n = bump("iw_info")
        if drop_after is not None and n >= drop_after:
            mon = False
        # The power the radio says it is actually using. session.py reads this
        # back after asking for the power to be turned down, so a scenario can
        # model the driver that accepts the command and then ignores it, which
        # is the one case a check on the exit status alone cannot see.
        # Default 1.00 dBm: what "txpower fixed 100" (100 mBm) should give.
        pwr = sc.get("txpower_dbm")
        if pwr is None:
            # The read-back lags the command on the MediaTek adapter: on
            # 12 August it read 20 dBm immediately after a set that had been
            # accepted, and 3 dBm on the next run with nothing in between.
            # txpower_lag_reads models that.
            lag = int(sc.get("txpower_lag_reads") or 0)
            r = bump("iw_txread")
            pwr = 1.00 if (state_get("txpower_set") and r >= lag) else 20.00
        ch = state_get("channel")
        if sc.get("channel_never_reported"):
            ch = None
        chline = ""
        if ch is not None:
            mhz = (2407 + 5 * ch if 1 <= ch <= 13 else
                   2484 if ch == 14 else 5000 + 5 * ch)
            chline = "\tchannel %d (%d MHz), width: 20 MHz\n" % (ch, mhz)
        out("Interface %s\n\ttype %s\n%s\ttxpower %.2f dBm\n"
            % (a[1], "monitor" if mon else "managed", chline, pwr))
    if a[:1] == ["phy"] or (len(a) >= 4 and a[0] == "dev" and a[2] == "set"
                            and a[3] == "txpower"):
        if not sc.get("txpower_ok", True):
            sys.stderr.write("command failed: Operation not supported (-95)\n")
            sys.exit(161)
        state_set("txpower_set", True)
        out("")
    if a[:2] == ["reg", "get"]:
        out("global\ncountry BE: DFS-ETSI\n")
    out("")


# --------------------------------------------------------------------- ip
def do_ip(a, sc):
    """Answer as ip would: silently, with success.

    Every ip call the scripts under test make is a state change with no
    output, so an empty successful reply is a faithful stand-in.

    Args:
        a: the arguments ip was invoked with.
        sc: the scenario dict, unused.

    Raises:
        SystemExit: always, through out().
    """
    out("")


# ---------------------------------------------------------------- ethtool
def do_ethtool(a, sc):
    """Answer as ethtool would, reporting the driver named in the scenario.

    Args:
        a: the arguments ethtool was invoked with.
        sc: the scenario dict, whose "interfaces" entry maps interface names
            to driver names.

    Raises:
        SystemExit: always, through out().
    """
    if a[:1] == ["-i"] and len(a) > 1:
        drivers = {i["name"]: i.get("driver", "mt76x2u")
                   for i in sc.get("interfaces",
                                   [{"name": "wlan0", "driver": "mt76x2u"}])}
        out("driver: %s\nversion: harness\n" % drivers.get(a[1], "mt76x2u"))
    out("")


# ---------------------------------------------------------------- tcpdump
def _retune(src, dst, mhz):
    """Copy a pcap, rewriting each radiotap channel field to a given frequency.

    Lets one recorded capture stand in for the same traffic heard on another
    channel, so that a sweep across channels can be replayed from a single
    capture.

    Args:
        src: the capture to read.
        dst: the capture to write.
        mhz: the centre frequency to stamp into each radiotap header.

    Returns:
        None. A file too short to hold a pcap header is copied verbatim.
    """
    import struct as _s
    d = open(src, "rb").read()
    if len(d) < 24:
        shutil.copyfile(src, dst); return
    end = "<" if _s.unpack("<I", d[:4])[0] in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    outb = bytearray(d[:24]); off = 24
    while off + 16 <= len(d):
        hdr = d[off:off + 16]
        ts, us, cap, orig = _s.unpack(end + "IIII", hdr)
        raw = bytearray(d[off + 16:off + 16 + cap])
        off += 16 + cap
        if len(raw) >= 8:
            rl = _s.unpack_from("<H", raw, 2)[0]
            if 8 <= rl <= len(raw):
                pres = _s.unpack_from("<I", raw, 4)[0]
                p, o, w = pres, 8, pres
                while (w >> 31) & 1 and o + 4 <= rl:
                    w = _s.unpack_from("<I", raw, o)[0]; o += 4
                for bit, size, al in ((0, 8, 8), (1, 1, 1), (2, 1, 1), (3, 4, 2)):
                    if not (p >> bit) & 1:
                        continue
                    o += (-o) % al
                    if bit == 3 and o + 2 <= rl:
                        _s.pack_into("<H", raw, o, mhz)
                        break
                    o += size
        outb += hdr + bytes(raw)
    open(dst, "wb").write(bytes(outb))


def do_tcpdump(a, sc):
    """Write one pcap from the scenario's queue, then exit.

    Writing happens with SIGINT ignored, because the caller sleeps for a
    capped time and then interrupts us, and a half-written capture would be a
    harness artefact rather than a finding.
    """
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    target = None
    for i, tok in enumerate(a):
        if tok == "-w" and i + 1 < len(a):
            target = a[i + 1]
    if not target:
        sys.exit(0)
    queue = sc.get("tcpdump_pcaps", [])
    n = bump("tcpdump")
    src = None
    if queue:
        src = queue[n] if n < len(queue) else queue[-1]
    try:
        if src and src != "EMPTY" and os.path.exists(src):
            shutil.copyfile(src, target)
        else:
            with open(target, "wb") as f:
                f.write(EMPTY_PCAP)
    finally:
        pass
    time.sleep(0.02)
    sys.exit(0)


# -------------------------------------------------------------------- adb
def do_adb(a, sc):
    """Answer as adb would, according to the scenario.

    Covers device enumeration, version, logcat both streaming and cleared,
    and shell commands matched by substring against the scenario's
    "adb_shell" map. A streaming logcat writes the scenario's log file and
    then stays alive, so that the caller's own teardown path is exercised
    rather than skipped.

    Args:
        a: the arguments adb was invoked with. A leading "-s SERIAL" is
            stripped, because the scripts under test may or may not pass one
            and the answer is the same either way.
        sc: the scenario dict.

    Raises:
        SystemExit: always, through out() or sys.exit.
    """
    while a and a[0] == "-s":
        a = a[2:]
    if a[:1] == ["devices"]:
        n = sc.get("adb_devices", 1)
        body = "List of devices attached\n"
        for i in range(n):
            body += "HARNESS%03d\tdevice\n" % i
        out(body)
    if a[:1] == ["version"]:
        out("Android Debug Bridge version 1.0.41 (harness)\n")
    if a[:2] == ["logcat", "-c"]:
        out("")
    if a[:1] == ["logcat"] and "-d" not in a:
        src = sc.get("logcat")
        if src and os.path.exists(src):
            with open(src, "rb") as f:
                shutil.copyfileobj(f, sys.stdout.buffer)
            sys.stdout.buffer.flush()
        # Stay alive so the caller's own teardown path is exercised.
        try:
            time.sleep(float(sc.get("logcat_hold_s", 8)))
        except KeyboardInterrupt:
            pass
        sys.exit(0)
    if a[:1] == ["shell"]:
        cmd = " ".join(a[1:])
        for pat, reply in (sc.get("adb_shell") or {}).items():
            if pat in cmd:
                out(reply if isinstance(reply, str) else "\n".join(reply))
        # Root probe. Scripts that attribute a socket to an application first
        # ask "su -c id" and stop unless the answer contains uid=0, because
        # without root an open listener and a closed one look identical. The
        # scenario key "no_root" makes the fake handset refuse, which is how
        # the refusal path is exercised.
        if "su" in a[1:2] + a[2:3] and cmd.rstrip().endswith(" id"):
            if sc.get("no_root"):
                out("su: permission denied\n")
            out("uid=0(root) gid=0(root) context=u:r:su:s0\n")
        # Process lookup. "no_mosey" is the scenario in which the module under
        # test must report that there is nothing to watch, so the answer is an
        # empty process list rather than an error.
        if cmd.startswith("pidof") or " pidof " in cmd:
            if sc.get("no_mosey"):
                out("")
            out("%s\n" % sc.get("mosey_pid", 4711))
        if cmd.startswith("getprop"):
            out("harness-value\n")
        out("")
    out("")


def main():
    """Dispatch on the name this file was invoked as.

    ``adb``, ``iw``, ``ip``, ``tcpdump`` and ``ethtool`` all resolve to this
    file, so the basename of argv[0] is what selects the handler. Anything
    else replies successfully with no output.

    Raises:
        SystemExit: always, through the selected handler.
    """
    name = os.path.basename(sys.argv[0])
    argv = sys.argv[1:]
    log_call([name] + argv)
    sc = scenario()
    {"iw": do_iw, "ip": do_ip, "ethtool": do_ethtool,
     "tcpdump": do_tcpdump, "adb": do_adb}.get(name, lambda a, s: out(""))(argv, sc)


if __name__ == "__main__":
    main()
