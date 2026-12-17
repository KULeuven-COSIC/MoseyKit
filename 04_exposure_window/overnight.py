#!/usr/bin/env python3
"""Unattended four-arm measurement of the handset's AirDrop receive endpoint: how
long an untouched endpoint stays bound, how reliably a nearby Apple device
opens one, which ports the kernel assigns, and what the socket table looks like
when nothing has triggered it.

Method:
    One run, started before the operator sleeps, answering four questions that
    each need more repetitions than a supervised sitting can supply. Everything
    is observed through the debug cable with adb. The trigger is this Mac
    putting itself briefly on the peer-to-peer link as a browsing AirDrop peer,
    so no handheld Apple device has to be attended to overnight.

    ARM 1, THE CEILING.  --ceiling-rounds rounds, default 3, each capped at
    --cap seconds, default 3600. Each round retires any endpoint left over from
    the previous round, triggers a fresh one, reads its port out of the
    handset's log, and then samples the handset's socket table every 3.0
    seconds until the port closes or the cap is reached. Nothing whatever is
    sent at the socket while it is watched, and the record for each round
    carries probes: 0 to say so. This is the network-quiet arm: reading the
    socket table over the cable puts no packets on the Wi-Fi network, so the
    arm cannot perturb the lifetime it measures. The reason for a cap of an
    hour is that every earlier probe-free observation was right-censored at the
    watcher's own limit, five at a 240 second cap and two at a 200 second cap,
    and the socket had never once been seen to close on its own. Any round
    reported as STILL BOUND at the cap remains a lower bound and must be
    written up as one.

    ARM 2, THE TRIGGER AT SCALE.  Runs for the remainder of the night. Each
    round retires the previous endpoint, triggers, and polls the handset's log
    every 0.8 seconds for up to 75 seconds for Mosey's own report of the port
    it has bound. A round takes roughly 60 to 95 seconds, most of it spent
    retiring the previous socket, so a full night yields a few hundred rounds.
    The output is one ratio out of a large N, which is the only kind of
    reliability figure worth printing, together with the distribution of the
    time from keystroke to listening socket.

    ARM 3, THE PORT DISTRIBUTION.  Free, and collected from arms 1 and 2: every
    port either arm observes is appended to ports_seen. The question is whether
    the kernel's assignments really do concentrate in the lower part of its
    published ephemeral range, or whether the narrow search window used
    elsewhere was chosen after the fact by looking at the ports. Hundreds of
    allocations settle it; the report prints the observed proportion below HALF
    against the proportion uniform assignment would give, and refuses to draw a
    conclusion from fewer than 30 ports.

    ARM 4, THE IDLE BASELINE.  Free, and collected between rounds of arm 2:
    every fifth round records the set of wildcard listeners before that round's
    trigger. Read this arm sceptically. A socket from the previous round can
    outlive the gap between rounds, in which case the sample is not looking at
    an idle handset at all, and the run says so in the log when it happens.

    The visibility timer is measured without being asked for. If the handset's
    receiving setting reverts from Everyone while the operator is asleep, the
    trigger stops producing ports and nothing else changes. After four failures
    in a row the run records how long ago the last success was, in
    meta.first_dry_spell_minutes_since_ok, and deliberately keeps going to see
    whether it comes back.

    Wildcard listeners already present at preflight are recorded as BASELINE
    and excluded for the whole run. The handset carries at least one long-lived
    wildcard listener of its own in the ephemeral range, and counting it made
    the retire step wait for a socket that was never going to close.

    Note the division of labour with the other tools here. This script runs the
    quiet arm only. Its knock() sends a single TCP connect, and only ever to
    retire a leftover endpoint between rounds, because Mosey will not open a
    second endpoint while one is alive. The contact arms, which probe every 2.5
    seconds with TCP or with a full TLS handshake and measure the roughly 44
    second retirement that contact selects, are in window_test.py.

SAFETY:
    This script changes settings on the handset and puts them back.

    Changed for the duration of the run: system screen_off_timeout is set to
    2147483647; global stay_on_while_plugged_in is set to 7, the bitmask for AC
    plus USB plus wireless charging; svc power stayon is set true; and doze is
    disabled with dumpsys deviceidle disable. The screen is woken with
    KEYCODE_WAKEUP. On the host, caffeinate -dimsu is started to keep the Mac
    awake. Nothing is installed and nothing is deleted. The only other
    device-side write is adb logcat -c at the start of each trigger, so that
    the port line read afterwards belongs to that round.

    Restored on the way out: the two saved settings are written back to the
    values read at startup, doze is re-enabled with dumpsys deviceidle enable,
    and the caffeinate child is terminated. restore() is registered with atexit
    and is also called explicitly from the finally block, so it runs after a
    normal finish, after Ctrl-C, after an unhandled exception, and after SIGTERM
    or SIGHUP, whose handlers exit through atexit. A DONE_RESTORE guard makes
    the repeated call a no-op, and restore() must stay safe to call twice.

    The order inside restore() is load-bearing and must not be rearranged.
    "svc power stayon false" itself writes stay_on_while_plugged_in=0, so it has
    to run BEFORE the saved value is written back. Reversing those two lines
    silently clobbers the operator's real setting with 0 and leaves the handset
    changed after a run that reported success. The same ordering appears in the
    finally block of check_awake() for the same reason.

    SIGKILL, a flat battery, or the cable being pulled are the cases restore()
    cannot cover. If the log does not end with a "restored:" line, check the two
    settings by hand:

        adb shell settings get global stay_on_while_plugged_in
        adb shell settings get system screen_off_timeout

    Run this only against a device you own or are explicitly authorised to
    test, on a network you control.

REQUIREMENTS:
    Python 3.8 or later on macOS, standard library only. External commands: adb
    and caffeinate. The macOS terminal application must hold Accessibility
    permission or every trigger keystroke is refused and the run measures
    nothing. No root anywhere: settings put needs only ADB authorisation.

    Apparatus, and all of it matters for an unattended run: the handset on the
    cable, unlocked, with the screen lock off or set very long; USB debugging
    authorised; Quick Share open and receiving set to Everyone; the Mac's lid
    OPEN, because a closed lid on battery sleeps regardless of caffeinate; and
    nothing else talking to the handset over adb.

USAGE:
    Four commands, in order, the first two before going to bed:

        python3 overnight.py --check-awake
        python3 overnight.py --dry-run
        python3 overnight.py --hours 8
        tail -60 overnight_*/run.log

    --check-awake takes 90 seconds. It sets the screen timeout to 15 seconds,
    holds the screen on, and watches: a display still on after 90 seconds
    against a 15 second timeout is being held. It prints PASS or FAIL, restores
    the timeout, and exits 0 on PASS or 2 on FAIL. Do not touch the handset
    during those 90 seconds or the finger is what is being tested.

    --dry-run is one ceiling round at a 90 second cap followed by four minutes
    of trigger rounds, so about four to eight minutes in total depending on how
    long the leftover endpoint takes to retire. It exercises every phase and
    restores everything, and it still needs the handset attached.

    A full run of --hours 8 with the defaults spends about three hours on arm 1
    (three rounds, each about one hour plus a minute of setting up) and the
    remainder, a little under five hours, on arm 2, finishing five minutes
    before the budget expires. If --cap is large and --hours small, the ceiling
    rounds are cut back so that arm 2 always gets a share of the night, and the
    log says so with a "ceiling cut from N rounds to M" line.

OUTPUT:
    A directory overnight_<YYYYmmdd-HHMMSS>/ beside this script, holding:

        run.log        the full transcript, every line also printed to stdout
        results.json   the machine-readable record, rewritten after every
                       round, so an interrupted run keeps everything it had

    results.json carries meta (handset model, Android release, build, Mosey
    version, wlan0 address, baseline wildcard listeners, cap, start stamp),
    ceiling (one entry per arm-1 round with port, open_after, life, capped),
    trigger (one entry per arm-2 round with port, seconds, why, retire),
    idle (the arm-4 samples), and ports_seen (arm 3).

READING THE LOG IN THE MORNING:
    A run that finished cleanly ends with these, in this order:

        out of budget, writing the report.
        ==== RESULT ====                (and the four numbered sections)
        record: <the output directory>
        restored: screen_off_timeout=<n>  stay_on_while_plugged_in=<n>  (wanted ...)

    The "restored:" line is the last thing written and is the proof that the
    handset was put back; check that the values it reports match the ones it
    says it wanted. A --dry-run ends the same way but without the "out of
    budget" line, which belongs to the timed path only. Cut short instead if:

      - "stopped by hand." appears before the RESULT banner. Ctrl-C. The report
        and the restore still ran and the completed rounds are good data.
      - the RESULT banner is present but "out of budget" is not. Arm 1 consumed
        the budget and arm 2 was skipped, so the trigger ratio is missing or
        thin. Lower --cap or --ceiling-rounds, or raise --hours.
      - neither the RESULT banner nor a "restored:" line is present. The process
        was killed outright, the Mac slept, or the cable came out. results.json
        is still valid up to its last flushed entry, but the handset's settings
        were not restored: check them by hand as shown under SAFETY.

    Two lines in the body deserve attention rather than alarm. "!! four in a
    row." means the trigger stopped producing ports, which is what a reverted
    visibility setting looks like; the run continues on purpose and the elapsed
    time it records is itself a measurement. "!! stay-on-while-plugged did not
    take." in the preamble means the screen may have slept, so treat any later
    dry spell as unexplained rather than as a visibility timer.
"""
import argparse, atexit, json, os, re, signal, socket, ssl, statistics as st
import subprocess, sys, time

PORT_RE = re.compile(r"Server is now listening on port:\s*(\d+)")
# The handset's own ip_local_port_range, read from
# /proc/sys/net/ipv4/ip_local_port_range. This is what the kernel is entitled
# to hand out, and it bounds which wildcard listeners are treated as candidate
# endpoints rather than as unrelated services.
LO, HI  = 32768, 60999
# Upper edge of the interval the off-link sweeps actually search. Arm 3 exists
# to test whether that narrowing is justified by the allocations or was chosen
# after seeing them, so this constant is a hypothesis under test here, not an
# assumption: the report prints the observed proportion below it against the
# proportion uniform assignment over LO..HI would give.
HALF    = 47000
HERE    = os.path.dirname(os.path.abspath(__file__))

OUT     = None
LOG     = None
CAF     = None                  # the caffeinate child, terminated by restore()
SAVED   = {}                    # handset settings read at startup, put back by restore()
R       = {"ceiling": [], "trigger": [], "idle": [], "meta": {}}


# ----------------------------------------------------------------- plumbing
def sh(a, t=20):
    """Run a command and return its standard output as text.

    Args:
        a: Argument list, passed without a shell.
        t: Timeout in seconds. The default of 20 is deliberately generous,
            because dumpsys can be slow on a busy handset. A timeout yields
            empty output rather than an error, so one slow call costs a single
            sample and never the night.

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


def say(m=""):
    """Print one wall-clock-stamped line to stdout and to run.log.

    Every line the operator reads in the morning comes through here, so the
    timestamp is local time rather than an offset: a dry spell has to be
    relatable to when it happened.

    Args:
        m: Text to record. Empty produces a blank separator line.

    Returns:
        None. A closed or unwritable log file is swallowed, so the run is never
        stopped by its own logging.
    """
    line = "%s  %s" % (time.strftime("%H:%M:%S"), m) if m else ""
    print(line, flush=True)
    try:
        if LOG and not LOG.closed:
            LOG.write(line + "\n")
            LOG.flush()
    except (ValueError, OSError):
        pass


def flush():
    """Write the whole result record to results.json, overwriting it.

    Called after every round rather than at the end, so that a run killed
    outright still leaves everything measured up to its last completed round.

    Returns:
        None. Does nothing before the output directory has been created.
    """
    if OUT:
        json.dump(R, open(os.path.join(OUT, "results.json"), "w"), indent=1)


# -------------------------------------------------------------------- phone
def adb(*a, t=20):
    """Run one command in the handset's shell.

    Args:
        *a: Argument words of the shell command, for example
            ("settings", "get", "global", "stay_on_while_plugged_in").
        t: Timeout in seconds, raised by callers that invoke dumpsys.

    Returns:
        Standard output with carriage returns stripped, empty on timeout.
    """
    return sh(["adb", "shell"] + list(a), t=t)


def setting(scope, key):
    """Read one Android setting.

    Args:
        scope: Settings namespace, "system" or "global".
        key: Setting name, for example "screen_off_timeout".

    Returns:
        The value as a string. Android returns the literal text "null" for a
        setting that has never been written, and callers must treat that as
        "nothing to restore" rather than writing it back.
    """
    return adb("settings", "get", scope, key).strip()


def put(scope, key, val):
    """Write one Android setting.

    Args:
        scope: Settings namespace, "system" or "global".
        key: Setting name.
        val: Value; coerced to a string.

    Returns:
        None. The write is not verified here; keep_awake() and restore() read
        the value back themselves and report what they actually got.
    """
    adb("settings", "put", scope, key, str(val))


def sockets():
    """Return the handset's listening TCP socket table as raw text.

    This is the whole instrument for the quiet arm. It is read over the debug
    cable, so it puts no packets on the Wi-Fi network and cannot shorten the
    lifetime being measured. Run without su, so the table names ports but not
    the processes that own them, which is why candidate endpoints are
    identified by the wildcard bind and the baseline exclusion instead.

    Returns:
        Output of ss -ltn, or an empty string if the read failed.
    """
    return adb("ss", "-ltn")


# Wildcard listeners already present at preflight, before anything was
# triggered. Populated once by preflight() and excluded for the whole run.
BASELINE = set()


def all_wildcards():
    """Return every wildcard-bound listening port inside the ephemeral range.

    Matches the local address column of ss -ltn against "*:<port>", which is
    the bind that makes the endpoint reachable through any of the handset's
    addresses and is the central claim being measured.

    Returns:
        Set of integer ports, or None if the socket table could not be read.
        None means unknown and is deliberately distinct from the empty set,
        which means read successfully and nothing is listening.
    """
    s = sockets()
    if not s.strip():
        return None
    return {int(m) for m in re.findall(r"\*:(\d+)\b", s) if LO <= int(m) <= HI}


def live_endpoints():
    """Return the wildcard listeners that this run is responsible for.

    The handset carries at least one long-lived wildcard listener of its own
    inside the ephemeral range, so counting every wildcard port made the retire
    step wait for a socket that was never going to close. Anything present
    before the first trigger is captured as BASELINE by preflight() and
    excluded for the whole run.

    Returns:
        Sorted list of integer ports that are wildcard-bound, inside
        LO..HI, and not in BASELINE. None if the socket table could not be
        read, which callers must treat as unknown rather than as empty.
    """
    w = all_wildcards()
    if w is None:
        return None
    return sorted(w - BASELINE)


def bound(port):
    """Report whether the handset still has a listening socket on `port`.

    The sampling primitive of the ceiling arm, called every 3.0 seconds for up
    to an hour per round.

    Args:
        port: TCP port number to look for.

    Returns:
        True if the port is present in ss -ltn, False if it is not. An
        unreadable socket table returns True, not False: a failed adb read must
        never be mistaken for a closed socket, because that would end the round
        early and report a lifetime shorter than the one that occurred. Erring
        towards True can only ever extend a round to its cap, which is visible
        in the result as a censored observation rather than silently wrong.
    """
    s = sockets()
    if not s.strip():
        return True             # a failed read is unknown, never "gone"
    return re.search(r":%d\b" % port, s) is not None


def phone_v4():
    """Return the handset's current IPv4 address on wlan0, or None.

    Read fresh at each use rather than once per round, because the handset
    leaves its infrastructure association while the peer-to-peer interface is
    up and rejoins part-way through the endpoint's life. None therefore means
    "off the network at this instant", and clear_endpoint() cannot retire a
    socket while that holds.

    Returns:
        Dotted-quad string, or None if wlan0 currently has no IPv4 address.
    """
    m = re.search(r"\binet\s+([0-9]+(?:\.[0-9]+){3})",
                  adb("ip", "-4", "addr", "show", "wlan0"))
    return m.group(1) if m else None


def keep_awake():
    """Hold the handset's screen on and doze off for the duration of the run.

    Saves screen_off_timeout and stay_on_while_plugged_in into SAVED before
    changing anything, so that restore() has the operator's real values to put
    back. Reads both settings and the display state back afterwards and reports
    what it actually got, because a silently ineffective hold means the screen
    sleeps at 03:00 and the rest of the night measures nothing.

    Returns:
        True if stay_on_while_plugged_in took a non-zero value and the display
        does not read as off. False otherwise, having printed the manual
        remedy. The caller does not abort on False: a run with a warning in its
        log is more useful than no run, and the warning is what stops a later
        dry spell being misread as a visibility timeout.
    """
    SAVED["screen_off_timeout"] = setting("system", "screen_off_timeout")
    SAVED["stay_on_while_plugged_in"] = setting("global", "stay_on_while_plugged_in")
    put("system", "screen_off_timeout", 2147483647)
    # stay_on_while_plugged_in is a bitmask: 1 AC, 2 USB, 4 wireless. 7 sets all
    # three so that the result does not depend on which way the cable is
    # supplying power.
    put("global", "stay_on_while_plugged_in", 7)
    adb("svc", "power", "stayon", "true")
    for arg in (["dumpsys", "deviceidle", "disable"],
                ["dumpsys", "deviceidle", "disable", "all"]):
        adb(*arg)
    adb("input", "keyevent", "224")                    # KEYCODE_WAKEUP
    got_t = setting("system", "screen_off_timeout")
    got_s = setting("global", "stay_on_while_plugged_in")
    say("screen timeout now %s, stay-on-while-plugged %s" % (got_t, got_s))
    on, src = screen_state()
    say("display reads %s via %s" % (on, src))
    ok = got_s not in ("0", "null", "") and on is not False
    if not ok:
        say("!! stay-on-while-plugged did not take. The screen may sleep.")
        say("!! Set Developer options > Stay awake by hand before you go to bed.")
    return ok


DONE_RESTORE = False


def restore():
    """Put every changed handset setting back and release the host.

    Writes the values saved by keep_awake() back, re-enables doze, and
    terminates the caffeinate child. Registered with atexit and also called
    explicitly from main()'s finally block, so it runs after a normal finish,
    after Ctrl-C, after an unhandled exception, and after SIGTERM or SIGHUP,
    whose handlers exit through atexit.

    The DONE_RESTORE guard makes the second call a no-op. It must not be
    weakened: without it the second call would run "svc power stayon false"
    again after the settings had already been restored, which is precisely the
    write that clobbers stay_on_while_plugged_in with 0.

    A setting whose saved value is empty or the literal "null" is left alone,
    because Android reports "null" for a setting that was never written and
    writing that string back would create a bogus value.

    Returns:
        None. Every failure is caught and reported rather than raised, since
        this runs during interpreter shutdown where an exception would be
        printed without context and would lose the log line telling the
        operator to check the settings by hand.
    """
    global CAF, DONE_RESTORE
    if DONE_RESTORE:
        return
    DONE_RESTORE = True
    try:
        # ORDER MATTERS, and this line must stay above the loop below.
        # "svc power stayon false" writes stay_on_while_plugged_in=0 itself, so
        # running it after the saved value has been put back would overwrite
        # the operator's real setting with 0 and leave the handset changed by a
        # run that reported success.
        adb("svc", "power", "stayon", "false")
        for k, v in SAVED.items():
            if v and v != "null":
                scope = "system" if k == "screen_off_timeout" else "global"
                put(scope, k, v)
        adb("dumpsys", "deviceidle", "enable")
        say("restored: screen_off_timeout=%s  stay_on_while_plugged_in=%s  (wanted %s)"
            % (setting("system", "screen_off_timeout"),
               setting("global", "stay_on_while_plugged_in"), SAVED))
    except Exception as e:
        say("restore hit %s. Check Developer options by hand." % type(e).__name__)
    if CAF:
        try:
            CAF.terminate()
        except Exception:
            pass
        CAF = None


def wake_screen():
    """Send KEYCODE_WAKEUP to the handset.

    Called at the top of every round. The screen hold should make this
    unnecessary, but a handset that has slipped through it anyway would
    otherwise produce a whole night of failed triggers, and one key event per
    round is a cheap insurance against that.

    Returns:
        None.
    """
    adb("input", "keyevent", "224")



def screen_state():
    """Report whether the handset's display is on, and which source said so.

    Android moves these strings between releases, so four sources are tried in
    order and the first that answers wins, rather than trusting any one of
    them: deviceidle's own screen flag, "Display Power: state=" and
    "mWakefulness=" from dumpsys power, and "mScreenState=" from dumpsys
    display. Naming the source in the return value is what lets the operator
    tell an off display from a build on which none of the four answered.

    Returns:
        Tuple (state, source). state is True for on, False for off, or None if
        no source answered on this build. source is the human-readable name of
        whichever was used. A None state is not evidence of anything and
        check_awake() refuses to draw a conclusion from it.
    """
    d = adb("dumpsys", "deviceidle", "get", "screen").strip().lower()
    if d in ("true", "false"):
        return (d == "true"), "deviceidle get screen"
    p = adb("dumpsys", "power", t=25)
    m = re.search(r"Display Power:\s*state=(\w+)", p)
    if m:
        return m.group(1).upper() == "ON", "Display Power state"
    m = re.search(r"mWakefulness=(\w+)", p)
    if m:
        return m.group(1).lower() == "awake", "mWakefulness"
    m = re.search(r"mScreenState=(\w+)", adb("dumpsys", "display", t=25))
    if m:
        return m.group(1).upper() == "ON", "mScreenState"
    return None, "no source answered"


def check_awake(seconds=90, short_timeout_ms=15000):
    """Prove the stay-awake works, in 90 seconds, by making it fight a short timeout.

    Android's Display settings stop at 30 minutes, so testing that path
    directly would take half an hour. The setting actually relied on is
    Developer options > Stay awake, which ignores the timeout altogether while
    charging. So the timeout is set to 15 seconds and the display watched for
    90: a display still on after 90 seconds against a 15 second timeout is
    being held on, by exactly the mechanism the overnight run depends on.

    Args:
        seconds: How long to watch, sampling the display state every 5
            seconds. 90 is six times the short timeout, which is enough that a
            display which was going to sleep has had several chances to.
        short_timeout_ms: The deliberately short screen timeout to fight, in
            milliseconds. Lower it only if 15 seconds is somehow being honoured
            on the build under test.

    Returns:
        True if the display never read as off across the whole watch, False if
        it went off in any sample or if the setting did not take or the display
        state could not be read at all. main() turns this into exit status 0 or
        2, so it can be used as a gate in a shell script.

    Note:
        Both settings this touches are read before the change and put back in
        the finally block, in the same order restore() uses and for the same
        reason. Do not touch the handset during the watch, or what is being
        tested is the operator's finger.
    """
    say("=" * 72)
    say("STAY-AWAKE CHECK.  %d s watch against a %d s screen timeout"
        % (seconds, short_timeout_ms // 1000))
    say("=" * 72)
    before_t = setting("system", "screen_off_timeout")
    before_s = setting("global", "stay_on_while_plugged_in")
    say("as found: screen_off_timeout=%s  stay_on_while_plugged_in=%s"
        % (before_t, before_s))
    st0, src = screen_state()
    say("display reads %s via %s" % (st0, src))
    if st0 is None:
        say("!! cannot read the display state on this build, so this check cannot")
        say("!! prove anything. Watch the phone by eye for two minutes instead.")
        return False

    try:
        put("global", "stay_on_while_plugged_in", 7)
        adb("svc", "power", "stayon", "true")
        put("system", "screen_off_timeout", short_timeout_ms)
        got = setting("global", "stay_on_while_plugged_in").strip()
        say("set: stay_on_while_plugged_in=%s (7 means AC, USB and wireless)" % got)
        if got in ("0", "null", ""):
            say("!! it did not take. Turn on Developer options > Stay awake by hand.")
            return False
        adb("input", "keyevent", "224")
        time.sleep(2)
        say("hands off the phone now. Watching for %d s." % seconds)
        t0 = time.time()
        offs = 0
        n = 0
        while time.time() - t0 < seconds:
            on, _ = screen_state()
            n += 1
            if on is False:
                offs += 1
            el = time.time() - t0
            if n % 3 == 1:
                say("   %5.0f s   display %s" % (el, "ON" if on else "OFF"))
            time.sleep(5)
        say("")
        if offs == 0:
            say("PASS.  %d samples over %d s, the display never went off, against a"
                % (n, seconds))
            say("       %d s timeout. The hold is real and the overnight run is safe."
                % (short_timeout_ms // 1000))
            return True
        say("FAIL.  the display went off in %d of %d samples." % (offs, n))
        say("       Turn on Developer options > Stay awake, plug the cable in, and")
        say("       run this check again before you start the night.")
        return False
    finally:
        # ORDER MATTERS, exactly as in restore(). "svc power stayon false"
        # writes stay_on_while_plugged_in=0 itself, so it has to run before the
        # old value is put back or it wipes the restore and leaves the
        # operator's setting on 0 after a check that reported PASS.
        adb("svc", "power", "stayon", "false")
        if before_t and before_t != "null":
            put("system", "screen_off_timeout", before_t)
        if before_s and before_s != "null":
            put("global", "stay_on_while_plugged_in", before_s)
        say("restored: screen_off_timeout=%s  stay_on_while_plugged_in=%s"
            % (setting("system", "screen_off_timeout"),
               setting("global", "stay_on_while_plugged_in")))


# ---------------------------------------------------------------------- mac
def caffeinate():
    """Start a caffeinate child that keeps the Mac awake for the run.

    The -dimsu flags hold the display, the idle timer, the disk, the system
    itself, and user activity. This does not defeat a closed lid on battery,
    which is why the operator is told to leave the lid open.

    Returns:
        None. Sets the module-level CAF, which restore() terminates. A missing
        caffeinate is reported and the run continues, since the handset-side
        measurement is unaffected until the Mac actually sleeps.
    """
    global CAF
    try:
        CAF = subprocess.Popen(["caffeinate", "-dimsu"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        say("caffeinate holding the Mac awake, pid %d" % CAF.pid)
    except FileNotFoundError:
        say("caffeinate missing. The Mac may sleep and the triggers stop.")


def trigger_on():
    """Open Finder's AirDrop window, putting this Mac on the peer-to-peer link.

    This is the trigger under test in arm 2 and the way an endpoint is opened
    in arm 1. Sends Cmd-Shift-R with Finder frontmost; the 0.6 second delay is
    required, because the keystroke is dropped if it arrives before Finder has
    taken focus.

    Returns:
        True if osascript accepted the keystroke, False if it was refused,
        which almost always means the terminal application lacks Accessibility
        permission. A refusal is recorded as the round's reason rather than
        being counted as the handset failing to answer.
    """
    s = ('tell application "Finder" to activate\ndelay 0.6\n'
         'tell application "System Events" to keystroke "r" '
         'using {command down, shift down}')
    return subprocess.run(["osascript", "-e", s],
                          capture_output=True).returncode == 0


def trigger_off():
    """Close every Finder window, taking this Mac back off the link.

    Called as soon as the port has been read, so that the lifetime measured in
    arm 1 is that of an endpoint whose trigger has already gone away: the
    situation where the Apple bystander opens AirDrop, leaves, and the listener
    stays.

    Returns:
        None. Failures are ignored.
    """
    subprocess.run(["osascript", "-e",
                    'tell application "Finder" to close every window'],
                   capture_output=True)


# ------------------------------------------------------------------- probing
def knock(addr, port, tls=False, timeout=1.2):
    """Open one connection to the endpoint. Used only to retire a socket.

    This is the one thing in this script that puts a packet on the Wi-Fi
    network, and it is never used while a lifetime is being measured. Its only
    caller is clear_endpoint(), which uses a single connect to start the
    retirement of a leftover socket so that the next round can open a fresh
    one. The ceiling arm records probes: 0 because of that separation. The
    repeated-contact arms are in window_test.py.

    Args:
        addr: Handset's current IPv4 address.
        port: The endpoint's TCP port.
        tls: False for a bare connect, True to follow it with a full TLS
            handshake. Certificate verification is disabled because the handset
            presents a self-signed session certificate and nothing here
            authenticates it.
        timeout: Seconds. 1.2 is ample on the same subnet and short enough that
            retiring several leftover sockets cannot stall a round.

    Returns:
        "tcp-open" or "tls-open" on success, otherwise the exception class
        name. Never raises.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((addr, port))
        if not tls:
            return "tcp-open"
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        w = c.wrap_socket(s)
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


def clear_endpoint(timeout=75):
    """Retire any endpoint left over from the previous round.

    Mosey will not open a second endpoint while one is alive, so without this
    every round after the first reports "no endpoint" and the night is wasted.
    One TCP connect starts the teardown and the socket goes about 43 seconds
    later; the loop then waits for it to actually disappear, polling every 2.0
    seconds, rather than assuming a fixed delay.

    Args:
        timeout: Seconds to wait for the socket to go. 75 covers the observed
            43 to 45 second retirement with room for a slow round. Raise it
            only if the log shows sockets routinely still up at the deadline.

    Returns:
        Float seconds the retirement took; 0.0 if there was nothing to retire;
        -1.0 if it could not be done, which covers three distinct cases that
        are all "carry on anyway": the handset had no IPv4 address to connect
        to, the socket table became unreadable more than five times, or the
        socket was still up at the deadline. The caller records the value and
        proceeds, so a -1.0 in results.json marks a round whose starting state
        was not clean.
    """
    live = live_endpoints()
    if not live:
        return 0.0
    a = phone_v4()
    if not a:
        say("   no wlan0 address, cannot retire %s" % live)
        return -1.0
    for p in live:
        knock(a, p)
    t0 = time.time()
    say("   retiring %s" % live)
    misses = 0
    while time.time() - t0 < timeout:
        cur = live_endpoints()
        if cur is None:
            misses += 1
            if misses > 5:
                return -1.0
        elif not cur:
            return round(time.time() - t0, 1)
        time.sleep(2.0)
    say("   %s still up after %.0f s, carrying on anyway" % (live_endpoints(), timeout))
    return -1.0


def wait_for_port(seconds=75):
    """Trigger, then read the port Mosey binds out of the handset's log.

    Clears the log ring buffer first, so that the port line found afterwards
    belongs to this round and cannot be a stale line from an earlier trigger.
    Polls adb logcat -d every 0.8 seconds, which is fine enough to resolve a
    median time-to-socket of about two seconds. The trigger is removed before
    returning, whether or not a port was found.

    Args:
        seconds: Deadline. 75 is far beyond the observed range, so a negative
            result means the trigger did not reach the handset rather than that
            the handset was slow.

    Returns:
        Tuple (port, seconds, why). port is the integer port or None; seconds
        is the elapsed time from the keystroke; why is "ok", "no port in the
        log", or "automation refused". The three reasons are kept apart on
        purpose: "automation refused" is a fault on this Mac and must not be
        counted against the handset's trigger reliability.
    """
    sh(["adb", "logcat", "-c"])
    if not trigger_on():
        return None, None, "automation refused"
    t0 = time.time()
    port = None
    while time.time() - t0 < seconds:
        m = PORT_RE.search(sh(["adb", "logcat", "-d"]))
        if m:
            port = int(m.group(1))
            break
        time.sleep(0.8)
    dt = time.time() - t0
    trigger_off()
    if port is None:
        return None, dt, "no port in the log"
    return port, dt, "ok"


# ------------------------------------------------------------------- phase 1
def phase_ceiling(rounds, cap):
    """Arm 1. Measure how long an untouched endpoint stays bound.

    Each round wakes the screen, retires any leftover endpoint, triggers a
    fresh one, reads its port, and then samples the socket table every 3.0
    seconds until the port closes or the cap is reached. Nothing is sent at the
    socket while it is watched, and a progress line is printed every 120
    seconds so that an hour-long round can be told from a hung one. A 20 second
    settle follows each round.

    Args:
        rounds: Number of rounds. main() may reduce this so that arm 2 still
            gets a share of the night.
        cap: Seconds to watch before giving up on a round.

    Returns:
        None. Appends one entry per round to R["ceiling"] and flushes after
        each. An entry with capped: True is right-censored: it says the
        endpoint outlived the cap, not that it lived exactly that long, and
        must be reported as a lower bound. A round in which no endpoint
        appeared is recorded with port None and its reason, and is not counted
        as a short lifetime.
    """
    say("=" * 72)
    say("PHASE 1.  THE CEILING.  %d rounds, cap %.0f s, nothing sent at the socket"
        % (rounds, cap))
    say("=" * 72)
    for i in range(rounds):
        wake_screen()
        rt = clear_endpoint()
        say(" round %d: retired the old endpoint in %s s" % (i + 1, rt))
        port, dt, why = wait_for_port()
        if port is None:
            say(" round %d: %s after %.0f s. Skipping." % (i + 1, why, dt or 0))
            R["ceiling"].append({"round": i + 1, "port": None, "why": why})
            flush()
            continue
        say(" round %d: port %d after %.2f s. Watching, sending nothing."
            % (i + 1, port, dt))
        t0 = time.time()
        last = 0.0
        while time.time() - t0 < cap:
            el = time.time() - t0
            if not bound(port):
                break
            if el - last >= 120:
                last = el
                say("        port %d still bound at %5.0f s" % (port, el))
            time.sleep(3.0)
        life = time.time() - t0
        capped = life >= cap - 5
        say(" round %d: port %d %s after %.1f s"
            % (i + 1, port, "STILL BOUND at the cap" if capped else "CLOSED", life))
        R["ceiling"].append({"round": i + 1, "port": port, "open_after": round(dt, 2),
                             "life": round(life, 1), "capped": capped, "probes": 0})
        R["ports_seen"] = R.get("ports_seen", []) + [port]
        flush()
        time.sleep(20)


# ------------------------------------------------------------------- phase 2
def phase_trigger(deadline, idle_every=5):
    """Arms 2, 3 and 4. Repeat the trigger until the deadline.

    Each round wakes the screen, optionally takes an idle sample, retires the
    previous endpoint, triggers, and records whether a port appeared and how
    long it took. Every port observed also feeds arm 3's distribution. A 15
    second pause separates rounds, so a round costs roughly 60 to 95 seconds,
    most of it spent retiring the previous socket.

    Four consecutive failures are reported prominently and the run deliberately
    continues: that pattern is what a reverted visibility setting looks like,
    and how long it lasts is itself a measurement, recorded once in
    meta.first_dry_spell_minutes_since_ok.

    Args:
        deadline: Unix time at which to stop starting new rounds.
        idle_every: Take an arm-4 idle sample on every Nth round, counting from
            the first. Default 5. The dry run passes 1 to exercise the path.

    Returns:
        None. Appends to R["trigger"], R["idle"] and R["ports_seen"], flushing
        after every round.

    Note:
        The idle samples are weaker than they look and the report says so. An
        endpoint from the previous round can outlive the gap between rounds, in
        which case the sample is not observing an idle handset at all. When
        that happens the log records it explicitly for that round.
    """
    say("=" * 72)
    say("PHASE 2.  THE TRIGGER, AT SCALE, until %s"
        % time.strftime("%H:%M", time.localtime(deadline)))
    say("          every port feeds the distribution, every gap feeds the idle count")
    say("=" * 72)
    n = 0
    consec_fail = 0
    last_ok = time.time()
    while time.time() < deadline:
        n += 1
        wake_screen()

        # Arm 4. Sampled before this round's trigger, so the only endpoint that
        # could appear here is one left over from the previous round. That is
        # the caveat on this arm, and the branch below records it when it bites.
        if n % idle_every == 1:
            le = live_endpoints()
            R["idle"].append({"t": round(time.time()), "listeners": le})
            if le:
                say(" idle sample %d: %s already listening, so the gap was short"
                    % (n, le))

        rt = clear_endpoint()
        port, dt, why = wait_for_port(seconds=75)
        rec = {"n": n, "port": port, "seconds": round(dt, 2) if dt else None,
               "why": why, "retire": rt, "t": round(time.time())}
        R["trigger"].append(rec)
        if port:
            consec_fail = 0
            last_ok = time.time()
            R["ports_seen"] = R.get("ports_seen", []) + [port]
            say(" %4d  port %-6d  %5.2f s" % (n, port, dt))
        else:
            consec_fail += 1
            say(" %4d  NO PORT  (%s)  %d in a row" % (n, why, consec_fail))
            if consec_fail == 4:
                mins = (time.time() - last_ok) / 60.0
                say("")
                say(" !! four in a row. The last success was %.1f minutes ago." % mins)
                say(" !! The Everyone setting reverting would look exactly like this,")
                say(" !! and that timing is itself a measurement. Carrying on to see")
                say(" !! whether it comes back.")
                say("")
                R["meta"]["first_dry_spell_minutes_since_ok"] = round(mins, 1)
        flush()
        time.sleep(15)


# -------------------------------------------------------------------- report
def report():
    """Print the four arms' results and the reading each supports.

    Called from main()'s finally block, so the summary is printed even after
    Ctrl-C or an exception, over whatever rounds completed.

    Returns:
        None. Writes to run.log and stdout only; results.json has already been
        written by flush() after every round.

    Note:
        Each section states its own limits rather than leaving them to the
        reader. Arm 1 labels a censored round as a lower bound and says so
        again if every round was censored. Arm 3 refuses to interpret fewer
        than 30 ports and, when the ports do look uniform, says plainly that
        the paper must then price the sweep over the whole range rather than
        the narrowed one, which is the outcome that would count against the
        narrowing.
    """
    say("")
    say("=" * 72)
    say("RESULT")
    say("=" * 72)

    # 1 the ceiling
    got = [r for r in R["ceiling"] if r.get("life") is not None]
    if got:
        lives = [r["life"] for r in got]
        capped = [r for r in got if r["capped"]]
        say("1  THE CEILING")
        for r in got:
            say("     port %-6d lived %7.1f s%s"
                % (r["port"], r["life"], "  (hit the cap, so a lower bound)"
                   if r["capped"] else ""))
        if capped and len(capped) == len(got):
            m = max(lives) / 60.0
            say("   every round hit the cap, so the endpoint outlives %.0f s"
                % max(lives))
            say("   which is over %s untouched."
                % ("%.0f minutes" % m if m >= 2 else "%.0f seconds" % max(lives)))
        elif capped:
            say("   %d of %d closed on their own, median %.1f s of those"
                % (len(got) - len(capped), len(got),
                   st.median([r["life"] for r in got if not r["capped"]])))
        else:
            say("   all closed on their own. median %.1f s, range %.1f to %.1f"
                % (st.median(lives), min(lives), max(lives)))
            say("   THIS RETIRES THE CENSORED BOUND. The paper prints a real number.")
    else:
        say("1  THE CEILING: no round produced an endpoint. Check the phone.")

    # 2 the trigger
    tr = R["trigger"]
    if tr:
        ok = [r for r in tr if r["port"]]
        say("")
        say("2  THE TRIGGER")
        say("   %d of %d attempts opened an endpoint, %.1f per cent"
            % (len(ok), len(tr), 100.0 * len(ok) / len(tr)))
        if ok:
            # Filter on "is not None", not on truthiness: a genuine 0.0 s
            # measurement is meaningful and must not be dropped, and an
            # all-zero set would otherwise reach statistics.median([]).
            secs = [r["seconds"] for r in ok if r["seconds"] is not None]
            say("   time to the socket: median %.2f s, range %.2f to %.2f"
                % (st.median(secs), min(secs), max(secs)))
        fails = [r for r in tr if not r["port"]]
        if fails:
            say("   %d failures, reasons: %s"
                % (len(fails), ", ".join(sorted({r["why"] for r in fails}))))

    # 3 the ports
    ports = R.get("ports_seen", [])
    if ports:
        low = [p for p in ports if p <= HALF]
        say("")
        say("3  THE PORT DISTRIBUTION")
        say("   %d ports observed, %d distinct, %d repeats"
            % (len(ports), len(set(ports)), len(ports) - len(set(ports))))
        say("   range %d to %d, median %d" % (min(ports), max(ports), st.median(ports)))
        say("   in the lower half (%d to %d): %d of %d, %.1f per cent"
            % (LO, HALF, len(low), len(ports), 100.0 * len(low) / len(ports)))
        exp = 100.0 * (HALF - LO) / (HI - LO)
        say("   uniform assignment would give %.1f per cent" % exp)
        if len(ports) >= 30:
            if 100.0 * len(low) / len(ports) > exp + 15:
                say("   THE KERNEL LEANS LOW. That is a finding, and it halves the")
                say("   search honestly rather than by a window we happened to pick.")
            elif abs(100.0 * len(low) / len(ports) - exp) <= 10:
                say("   assignment looks uniform, so the paper must price the sweep")
                say("   over the whole range and drop the half-range figure.")
        else:
            say("   fewer than 30 ports, so this is indicative only.")

    # 4 idle
    idl = [s for s in R["idle"] if s["listeners"] is not None]
    if idl:
        withl = [s for s in idl if s["listeners"]]
        say("")
        say("4  THE IDLE BASELINE")
        say("   %d samples between rounds, %d found a listener" % (len(idl), len(withl)))

    say("")
    say("record: %s" % OUT)


# ---------------------------------------------------------------------- main
def preflight():
    """Record the apparatus and capture the baseline before anything is changed.

    Reads the handset's model, Android release, build id, Mosey versionName and
    versionCode and its wlan0 address into R["meta"], so that every result
    carries the apparatus it was measured on. Then captures the set of wildcard
    listeners already present as BASELINE, which is excluded for the rest of
    the run.

    Returns:
        None.

    Raises:
        SystemExit: if no handset is on adb, or if the socket table cannot be
            read at all. The second check matters: an unreadable socket table
            would let the whole night run and produce nothing but censored
            rounds, so it is caught here rather than discovered in the morning.
    """
    if not sh(["adb", "get-state"]).strip():
        sys.exit("no phone over adb.")
    say("phone: %s, Android %s, build %s"
        % (adb("getprop", "ro.product.model").strip(),
           adb("getprop", "ro.build.version.release").strip(),
           adb("getprop", "ro.build.id").strip()))
    R["meta"]["model"] = adb("getprop", "ro.product.model").strip()
    R["meta"]["android"] = adb("getprop", "ro.build.version.release").strip()
    R["meta"]["build"] = adb("getprop", "ro.build.id").strip()
    dump = adb("dumpsys", "package", "com.google.android.mosey", t=25)
    m = re.search(r"versionName=(\S+)", dump or "")
    c = re.search(r"versionCode=(\d+)", dump or "")
    R["meta"]["mosey_version"] = m.group(1) if m else "unknown"
    R["meta"]["mosey_code"] = c.group(1) if c else "unknown"
    say("mosey: %s" % R["meta"]["mosey_version"])
    if not sockets().strip():
        sys.exit("cannot read the socket table over adb. Fix that first.")
    a = phone_v4()
    say("wlan0: %s" % (a or "no IPv4, the phone may already be sharing"))
    R["meta"]["wlan0"] = a
    global BASELINE
    w = all_wildcards()
    BASELINE = w or set()
    R["meta"]["baseline_wildcards"] = sorted(BASELINE)
    if BASELINE:
        say("baseline wildcard listeners, excluded all run: %s" % sorted(BASELINE))


def main():
    """Set up the output directory, run the phases, and always restore.

    Returns:
        None on the measurement paths. --check-awake exits 0 on PASS or 2 on
        FAIL instead, so it can gate a shell script.

    Note:
        restore() is registered with atexit and called again from the finally
        block, and SIGTERM and SIGHUP are handled so that they exit through
        atexit rather than killing the process outright. The DONE_RESTORE guard
        makes the repeated call a no-op. This is why the handset is put back
        after Ctrl-C, an exception, or a kill, and it is also why restore() must
        remain safe to call twice.
    """
    global OUT, LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=float, default=8.0,
                    help="total wall-clock budget for the run, in hours. "
                         "Default 8, sized for a night's sleep. Arm 1 takes "
                         "about --ceiling-rounds times --cap; whatever is left, "
                         "less a five minute margin, goes to arm 2. Below about "
                         "two hours at the default cap there is little left for "
                         "arm 2 and the trigger ratio will be thin.")
    ap.add_argument("--ceiling-rounds", type=int, default=3,
                    help="rounds of arm 1, the untouched-endpoint measurement. "
                         "Default 3. Three independent hour-long observations "
                         "are enough to show the cap is what ended them rather "
                         "than the handset. Raise it only if a round has "
                         "actually been seen to close on its own, which would "
                         "make the lifetime a quantity worth repeating. This "
                         "value is a request: it is cut back automatically if "
                         "the rounds would eat the night, and the log says so.")
    ap.add_argument("--cap", type=float, default=3600.0,
                    help="seconds to watch an untouched socket in arm 1 before "
                         "giving up. Default 3600, one hour per round, which is "
                         "what turns a minutes-scale censored bound into an "
                         "hours-scale one. Every result at the cap is a lower "
                         "bound and must be written up as one. Lower it only to "
                         "fit more rounds into a short run, knowing that it "
                         "weakens each one.")
    ap.add_argument("--dry-run", action="store_true",
                    help="one arm-1 round at a 90 s cap then four minutes of "
                         "arm-2 rounds, about four to eight minutes in total. "
                         "Exercises every phase and restores everything. Still "
                         "needs the handset attached. Run this before every "
                         "unattended night.")
    ap.add_argument("--check-awake", action="store_true",
                    help="90 s proof that the screen hold works, then stop. "
                         "Sets the screen timeout to 15 s, holds the screen on, "
                         "watches, restores the timeout, and exits 0 on PASS or "
                         "2 on FAIL. Run it first on any handset that has not "
                         "done an overnight run before, and do not touch the "
                         "handset while it watches.")
    a = ap.parse_args()

    stamp = time.strftime("%Y%m%d-%H%M%S")
    OUT = os.path.join(HERE, "overnight_%s" % stamp)
    os.makedirs(OUT, exist_ok=True)
    LOG = open(os.path.join(OUT, "run.log"), "w")

    say("=" * 72)
    say("OVERNIGHT%s" % ("  (DRY RUN)" if a.dry_run else ""))
    say("=" * 72)
    preflight()

    if a.check_awake:
        ok = check_awake()
        LOG.close()
        sys.exit(0 if ok else 2)

    atexit.register(restore)
    for s in (signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(s, lambda *_: sys.exit(1))
        except Exception:
            pass

    caffeinate()
    keep_awake()
    R["meta"]["started"] = stamp
    R["meta"]["cap"] = a.cap
    flush()

    try:
        if a.dry_run:
            say("")
            say("dry run: one ceiling round at a 90 s cap, then two trigger rounds.")
            phase_ceiling(1, 90.0)
            phase_trigger(time.time() + 240, idle_every=1)
        else:
            budget = a.hours * 3600.0
            end = time.time() + budget
            # Arm 1 is given what it asks for, but never more than 60 per cent
            # of the budget, so that arm 2 always gets hours of its own. The
            # 180 s allowance per round covers retiring the previous endpoint,
            # waiting for the port and the settle. Rounds are dropped one at a
            # time rather than the cap being lowered, because a shorter cap
            # weakens every round while one fewer round weakens only the count.
            rounds = a.ceiling_rounds
            while rounds > 1 and rounds * (a.cap + 180) > budget * 0.6:
                rounds -= 1
            if rounds != a.ceiling_rounds:
                say("ceiling cut from %d rounds to %d to leave phase 2 the night"
                    % (a.ceiling_rounds, rounds))
            phase_ceiling(rounds, a.cap)
            if time.time() < end - 600:
                phase_trigger(end - 300)
            say("")
            say("out of budget, writing the report.")
    except KeyboardInterrupt:
        say("")
        say("stopped by hand.")
    finally:
        flush()
        report()
        restore()
        LOG.close()


if __name__ == "__main__":
    main()
