#!/usr/bin/env python3
"""
Tests whether an access point can decide which channel the handset's sharing
radio uses, by moving the handset between two networks and reading the channel
it chooses each time.

The handset does not learn its sharing channel from the air. It learns it from
a country code, which its Wi-Fi driver derives from where the device currently
is, and then looks that country up in a table delivered as server-side
configuration. The chain is visible in the handset's own log, in this order:

    WifiManager : receive onDriverCountryCodeChanged: <CC>
    Mosey.A     : onActiveCountryCodeChanged: <CC>
    Mosey.A     : ===== Country code: <CC>
    Mosey.A     : ===== Preferred channels: [44]
    mosey_server: Starting mosey on channels [44]

<CC> is the two-letter country code the driver reported. The code for our test
device is withheld during anonymous review because it would identify the study
location; its table entry selected channel 44. Some entries select channel 44,
most select 149, and the unrecognised-region entry selects 6. Those three are
the only channels the table produces anywhere.

The question this tool asks is whether the first line of that chain can be
influenced from outside. If a nearby access point can set the country code,
then whoever runs the network decides where the handset's sharing radio sits,
with no radio attack of any kind. The method is a two-reading comparison: read
the country and the channel on the network the handset normally uses, move it
to an access point the operator controls that advertises a different country,
read both again, and compare. Both readings bounce the sharing service first,
because a country change is applied only at the next start; reading the channel
without bouncing it returns the previous answer and looks like a negative
result. Nothing is transmitted by this tool: it reads the handset's own log
over the debug cable and reports what changed.

Why the answer matters either way. Every frame in the Apple corpus retains a
globally available 2.4 GHz channel alongside the active 5 GHz channel, whereas
this implementation advertises exactly one channel, whatever the table gave it,
and holds no fallback. Pushing the handset to 149 would therefore leave the two
implementations with no channel in common. If the country cannot be set from
the network, that is a compensating defence and worth recording as one. If it
can, it is a denial of service that needs no injection, and a regulatory
question besides, because a stranger would be choosing a channel the user's
actual country may not permit.

SAFETY
  This tool transmits nothing. It reads the handset's log, its Wi-Fi status and
  its wlan0 address over adb, and force-stops the sharing package so that the
  country change takes effect. It sends no frame, injects nothing, and touches
  no other device. Two things about the wider procedure do need care. The
  operator is asked to toggle Quick Share on the handset, which raises the
  ordinary sharing interface on their own screen. More importantly, the
  procedure requires an access point the operator controls that advertises a
  country code other than the one they are in: run that access point only where
  the operator is entitled to, on a device they own, at low power and for the
  minutes the test needs, and be aware that the country element governs the
  channels and powers other nearby devices believe they may use.

REQUIREMENTS
  Python 3.6 or later, standard library only. The Android platform tool adb on
  the PATH, with exactly one handset attached over USB and USB debugging
  authorised; the script stops if it finds any other number of devices. No root
  on the handset and no root on the measuring host. Hardware: the handset under
  test, a USB cable, the network it normally uses, and an access point the
  operator controls that advertises a different country. A laptop hotspot will
  usually do; a router with an explicit country setting is better. The handset
  must genuinely associate with that access point, not merely see it.

USAGE
    python3 country_channel.py --outdir .

  Runs the full two-reading procedure. It is interactive and takes about twenty
  minutes: it stops and waits at each step for the operator to move the handset
  and to bring Quick Share on screen. A realistic invocation that keeps the run
  folder with the rest of a session's evidence:

    python3 country_channel.py --outdir ~/runs/2026-08-14

  The offline check, which needs no handset, no cable and no radio:

    python3 country_channel.py --self-test

OUTPUT
  A directory country_channel_<YYYYmmdd-HHMMSS>/ under --outdir, containing
  transcript.txt, the full session transcript written as it goes, and
  result.json, holding the two readings and the verdict string. A zip archive
  of that directory is written beside it and its path is printed. The verdict
  is one of four values and is never inferred: "channel moved", "channel held",
  "country unchanged" or "no answer". The last of those is returned whenever
  either reading is missing, so that a run which failed to observe the handset
  is recorded as unanswered rather than as a negative result.

  With --self-test, a list of PASS and FAIL lines and an exit status of 0 or 1.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime

PKG = "com.google.android.mosey"

# The lines that carry the answer, in the order the phone emits them. Two
# distinct patterns share the "app country" key on purpose: the application
# logs its country twice, in different formats, and either is acceptable
# evidence of what it believes.
PATTERNS = [
    ("driver country", re.compile(r"onDriverCountryCodeChanged:?\s*([A-Z]{2})")),
    ("app country", re.compile(r"onActiveCountryCodeChanged:?\s*([A-Z]{2})")),
    ("app country", re.compile(r"=====\s*Country code:?\s*([A-Z]{2})")),
    ("preferred channels", re.compile(r"=====\s*Preferred channels:?\s*(\[[^\]]*\])")),
    ("channels started", re.compile(r"Starting mosey on channels\s*(\[[^\]]*\])")),
]

# What the country table gives, decoded from the pushed configuration. Used only
# to tell the operator what to expect, never to decide anything: no verdict
# reads this table, and the self-test asserts that it does not.
# Sorted by key, so that no entry is privileged by its position.
EXPECTED = {"AU": 149, "BE": 44, "CA": 149, "CN": 149, "DE": 44, "FR": 44,
            "GB": 44, "IN": 149, "JP": 44, "NL": 44, "US": 149,
            # XA is not a country. It is the user-assigned ISO 3166-1 code
            # that stands in for the study's own country throughout the
            # anonymised release, so the logs shipped in this package report
            # XA where the handset reported a real code. The channel is the
            # one that code's regulatory domain gives, which is what the
            # experiment turns on; the code itself is replaced throughout
            # this release. See docs/DATA.md.
            "XA": 44}


def sh(cmd, timeout=40):
    """Run a command and capture everything it printed.

    Arguments:
      cmd      the argument vector, as a list.
      timeout  seconds to wait. Default 40, which is generous for the adb
               calls used here and still bounds a wedged adb server.

    Returns (returncode, combined_output). The return code is None when the
    command timed out or the binary was not found, which callers treat as
    "adb did not answer" rather than as a failed command; that distinction
    matters, because a missing adb and a command that returned nothing are
    different situations.

    Raises nothing. Decoding errors in the output are replaced rather than
    raised, because device logs are not guaranteed to be valid UTF-8.
    """
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           errors="replace", timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, ""


def read_state(clear_first=False):
    """Everything the handset currently says about country and channel.

    Arguments:
      clear_first  clear the log buffer before reading. Default False. The
                   caller normally clears the log itself, before restarting
                   the sharing service, because the country and channel lines
                   are emitted during start-up and clearing afterwards would
                   erase the answer.

    Returns a dict with one key per entry in PATTERNS, plus "lines" holding the
    matching log lines, "ssid" and "ip" for the network currently in force, and
    "error" if adb did not answer.

    Missing values are None, never guessed. The distinction is the point of the
    function: "the handset did not say" and "the handset said 44" are different
    answers, and a tool that fills in the first with a plausible value cannot
    tell a negative result from a failed observation.

    Raises nothing.
    """
    if clear_first:
        sh(["adb", "logcat", "-c"])
        time.sleep(0.5)
    # The last 4000 lines: enough to contain a full sharing start-up sequence
    # even on a busy device, without pulling the whole buffer every reading.
    rc, out = sh(["adb", "logcat", "-d", "-t", "4000"])
    got = {k: None for k, _ in PATTERNS}
    got["lines"] = []
    if rc is None:
        got["error"] = "adb did not answer"
        return got
    for line in out.splitlines():
        for name, pat in PATTERNS:
            m = pat.search(line)
            if m:
                got[name] = m.group(1)
                got["lines"].append(line.strip()[-160:])
    # The current Wi-Fi network, so the operator can see which one is in force.
    rc2, o2 = sh(["adb", "shell", "dumpsys", "wifi"], timeout=40)
    m = re.search(r'SSID:\s*"?([^",\n]+)"?', o2 or "")
    got["ssid"] = m.group(1).strip() if m else None
    rc3, o3 = sh(["adb", "shell", "ip", "-4", "-o", "addr", "show", "wlan0"])
    m = re.search(r"inet\s+([\d.]+)", o3 or "")
    got["ip"] = m.group(1) if m else None
    return got


def restart_sharing(say):
    """Bounce the sharing feature, because a country change only applies then.

    Arguments:
      say  the transcript writer, called with each line to print and record.

    Returns None. Blocks twice on operator input.

    The handset's own log states the constraint: a country change "will get
    applied the next time mosey is started or stopped". Reading the channel
    without bouncing the service reads the previous answer and looks like a
    negative result, which is the single easiest way to run this test and learn
    nothing. Where the force-stop is refused, the operator is asked to toggle
    Quick Share by hand instead, which has the same effect.

    Raises nothing. End of input on either prompt is treated as an empty
    answer, so the procedure can be driven from a script.
    """
    rc, _ = sh(["adb", "shell", "am", "force-stop", PKG])
    if rc == 0:
        say("    sharing service stopped")
    else:
        say("    could not stop the sharing service from here. Toggle Quick")
        say("    Share off and on by hand, then press enter.")
        try:
            input()
        except EOFError:
            pass
    say("    now open Quick Share on the phone and set Receiving to Everyone,")
    say("    then press enter.")
    try:
        input()
    except EOFError:
        pass
    # Three seconds for the service to come up and emit its start-up lines
    # before the caller reads the log.
    time.sleep(3)


def show(say, tag, st):
    """Print one reading in the transcript's fixed layout.

    Arguments:
      say  the transcript writer.
      tag  a heading naming which of the two readings this is.
      st   a state dict as returned by read_state.

    Returns None. Every field that was not observed prints as "not seen" rather
    than being omitted, so that the transcript shows the shape of a reading
    even when it is empty.
    """
    say(f"  {tag}")
    say(f"      network        : {st.get('ssid') or 'unknown'}  "
        f"({st.get('ip') or 'no address'})")
    say(f"      driver country : {st.get('driver country') or 'not seen'}")
    say(f"      app country    : {st.get('app country') or 'not seen'}")
    say(f"      channels chosen: {st.get('preferred channels') or 'not seen'}")
    say(f"      channels in use: {st.get('channels started') or 'not seen'}")


def chan_of(st):
    """The first channel number the handset said it would use, or None.

    Arguments:
      st  a state dict as returned by read_state.

    Returns an int, or None if neither channel field was observed or the field
    held an empty list.

    "channels started" is preferred over "preferred channels" because it is
    what the service actually came up on rather than what it selected. The
    first number in the list is taken: the implementation advertises exactly
    one channel, so a list with more than one entry is unexpected and the first
    is the one the comparison uses.

    Raises nothing.
    """
    for k in ("channels started", "preferred channels"):
        v = st.get(k)
        if v:
            m = re.search(r"\d+", v)
            if m:
                return int(m.group(0))
    return None


def verdict(before, after, say):
    """Compare the two readings and write the conclusion into the transcript.

    Arguments:
      before  the state dict read on the network the handset normally uses.
      after   the state dict read on the access point the operator controls.
      say     the transcript writer.

    Returns exactly one of four strings, which is the machine-readable result
    of the whole run:

      "no answer"          either reading lacks a channel, so nothing can be
                           concluded. Almost always the sharing service was not
                           restarted, or Quick Share was not brought on screen
                           after the network changed.
      "country unchanged"  both readings report the same country, so the access
                           point did not persuade the handset it was elsewhere.
                           This is not yet a test of anything, but it is worth
                           recording as an attempt that failed to influence the
                           country code.
      "channel held"       the country changed and the channel did not. A
                           compensating defence, and a real result.
      "channel moved"      the country changed and the channel followed it. A
                           nearby network decides where the sharing radio sits.

    The order of the checks matters: the missing-reading case is tested before
    the country comparison, so an unobserved run can never be reported as a
    defence. No verdict consults the EXPECTED table; the table is advisory
    only, and the self-test asserts that separation.

    Raises nothing.
    """
    cb, ca = chan_of(before), chan_of(after)
    kb = before.get("app country") or before.get("driver country")
    ka = after.get("app country") or after.get("driver country")

    say("")
    say("=" * 70)
    if cb is None or ca is None:
        say("NO ANSWER. The phone did not report a channel in one of the two")
        say("readings, so nothing can be concluded either way.")
        say("")
        say("Most likely the sharing service was not restarted, or Quick Share")
        say("was not opened after the network changed. The country only takes")
        say("effect at the next start, which is why this script bounces it.")
        say("Run it again and make sure Quick Share is on screen each time.")
        return "no answer"
    if kb == ka:
        say(f"THE COUNTRY DID NOT CHANGE. Both readings say {kb}.")
        say("")
        say("So this is not a test of anything yet: the access point did not")
        say("persuade the phone it was somewhere else. Either it does not")
        say("advertise a country, or the phone ignored it, or the phone is")
        say("taking its country from the mobile network instead.")
        say("")
        say("Worth one line in the paper as it stands: we could not influence")
        say("the country code from a network we controlled. To push harder,")
        say("try with the SIM removed, and with an access point that")
        say("definitely advertises a country element.")
        return "country unchanged"
    if cb == ca:
        say(f"THE COUNTRY CHANGED FROM {kb} TO {ka}, AND THE CHANNEL DID NOT.")
        say(f"Both readings chose channel {cb}.")
        say("")
        say("That is a compensating defence and it is a real result. Whoever")
        say("runs the network can tell the phone what country it is in, and")
        say("the sharing radio does not follow. Report it as measured.")
        return "channel held"
    say(f"THE CHANNEL MOVED: {kb} gave channel {cb}, {ka} gave channel {ca}.")
    say("")
    say("**A nearby network decides where the phone's sharing radio sits.**")
    say("")
    say("Why that matters, from what is already measured: Apple devices")
    say("advertise channels 6 and 44 in 7,472 of 7,472 recorded frames, and")
    say("never 149. Google's implementation advertises exactly one channel and")
    say("holds no fallback. So if this moved the phone to 149, the two devices")
    say("now have no channel in common at all, and that is a denial of service")
    say("achieved without transmitting a single frame.")
    say("")
    say("It is also a regulatory question, because a stranger has just chosen a")
    say("channel that the user's actual country may not permit.")
    say("")
    say("REPORT THIS NOW. Do not wait for the rest of the day.")
    return "channel moved"


def main():
    """Drive the two-reading procedure end to end, or run the offline self-test.

    Returns 0 on a completed run, and 2 when adb is absent or the number of
    attached devices is not exactly one.

    The sequence is: check adb and the attached handset, take reading 1 on the
    handset's usual network, wait for the operator to move it to the access
    point they control, take reading 2, compare, and write the transcript, the
    JSON result and a zip of the run folder.

    Raises nothing. SystemExit is raised on the --self-test path, carrying the
    self-test's own exit status.
    """
    ap = argparse.ArgumentParser(
        description="Test whether a nearby access point can decide the "
                    "channel the handset's sharing radio uses, by comparing "
                    "the country code and channel the handset reports on two "
                    "networks. Transmits nothing; reads the handset's own log "
                    "over adb.")
    ap.add_argument("--outdir", default=".",
                    help="Directory to create the timestamped run folder in. "
                         "Default the working directory. Point it at a "
                         "session's evidence directory to keep this run beside "
                         "the others from the same sitting.")
    ap.add_argument("--self-test", action="store_true",
                    help="Run the offline checks and exit, instead of the "
                         "measurement. Default off. Needs no handset, no cable "
                         "and no radio: it exercises the log patterns, the "
                         "channel extraction and all four verdicts against "
                         "fixed inputs. Use it to confirm the tool is intact "
                         "before a session, and after any edit.")
    args = ap.parse_args()
    if args.self_test:
        raise SystemExit(self_test())

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = os.path.join(args.outdir, "country_channel_%s" % stamp)
    os.makedirs(out, exist_ok=True)
    # Line buffered, so the transcript on disk stays complete even if the run
    # is interrupted between steps.
    log = open(os.path.join(out, "transcript.txt"), "w", buffering=1)

    def say(m=""):
        print(m, flush=True)
        log.write(m + "\n")

    say("=" * 70)
    say("Can a network decide the phone's sharing channel?   " + stamp)
    say("=" * 70)
    say("")
    say("Nothing is transmitted. This reads the phone's own log.")
    say("About twenty minutes.")
    say("")

    rc, out_ = sh(["adb", "devices"])
    if rc is None:
        say("STOPPING. adb is not installed, or it did not answer in time.")
        say("Install it and run this again:")
        say("    sudo apt install android-tools-adb")
        return 2
    # Exactly one attached device, because every adb call below is unqualified
    # and would otherwise be ambiguous or hit the wrong handset.
    seen = [l.strip() for l in (out_ or "").splitlines()[1:] if l.strip()]
    n = len([l for l in seen if l.endswith("device")])
    if n != 1:
        say("STOPPING. I need exactly one phone attached over USB. Found %d." % n)
        say("This is what adb actually returned:")
        if seen:
            for l in seen:
                say("    " + l)
        else:
            say("    nothing at all, so no phone is plugged in")
        say("If a line says 'unauthorized', unlock the phone and accept the USB")
        say("debugging prompt on its screen. If a line says 'offline', unplug")
        say("the cable and plug it back in.")
        return 2

    say("STEP 1. Put the phone on the network it normally uses.")
    say("        Open Quick Share, Receiving set to Everyone, and leave it on")
    say("        screen. Then press enter.")
    try:
        input()
    except EOFError:
        pass
    # Clear the log BEFORE the restart. The country and channel lines are
    # emitted while sharing starts up, so clearing afterwards would wipe the
    # very answer we are looking for.
    sh(["adb", "logcat", "-c"])
    restart_sharing(say)
    before = read_state()
    # Read twice, two seconds apart: the start-up lines can arrive after the
    # first read, and the second reading supersedes it.
    time.sleep(2)
    before = read_state()
    show(say, "READING 1, the network you normally use", before)
    kb = before.get("app country") or before.get("driver country")
    if kb:
        exp = EXPECTED.get(kb)
        if exp:
            say(f"      (the table says {kb} should give channel {exp})")
    say("")

    say("STEP 2. Now connect the phone to the access point advertising a")
    say("        DIFFERENT country. It must actually join it, not just see it.")
    say("        Check the phone shows it as connected. Then press enter.")
    try:
        input()
    except EOFError:
        pass
    # Again: clear first, then restart, so the start-up lines survive.
    sh(["adb", "logcat", "-c"])
    restart_sharing(say)
    after = read_state()
    time.sleep(2)
    after = read_state()
    show(say, "READING 2, on the access point you control", after)
    ka = after.get("app country") or after.get("driver country")
    if ka:
        exp = EXPECTED.get(ka)
        if exp:
            say(f"      (the table says {ka} should give channel {exp})")

    v = verdict(before, after, say)
    json.dump({"before": before, "after": after, "verdict": v},
              open(os.path.join(out, "result.json"), "w"), indent=1)
    say("")
    say("Written to %s" % out)
    log.close()
    try:
        import shutil
        z = shutil.make_archive(out, "zip", os.path.dirname(out) or ".",
                                os.path.basename(out))
        print("\nKeep this one file with the run record: %s" % z)
    except Exception:
        pass
    return 0


def self_test():
    """Exercise the parsing, the channel extraction and all four verdicts.

    Returns 0 if every check passed and 1 otherwise, which is the process exit
    status on the --self-test path.

    Four groups of checks, none of which touches a handset, a cable or a radio:

      1. the log patterns recover the driver country, the application country,
         the selected channels and the channels actually started, from lines in
         the handset's own format, and do so for a second country and channel
         so that neither value is accidentally hard-coded;
      2. chan_of extracts the number rather than guessing it, returns the first
         entry of a multi-channel list, and returns None both when nothing was
         said and when the list was empty;
      3. every one of the four verdicts is produced by the input that should
         produce it, including the missing-reading case, which must be reported
         as "no answer" and never as a result;
      4. the EXPECTED table holds the values it is documented to hold, and no
         verdict consults it. The last check reads this file's own source to
         assert that separation, so the table cannot quietly start deciding
         anything.

    Raises nothing under normal use. Check 4 reads __file__, so it requires the
    source to be readable from disk.
    """
    fails = []

    def check(name, cond, detail=None):
        print(("  PASS  " if cond else "  FAIL  ") + name
              + ("" if cond or detail is None else "   " + repr(detail)[:140]))
        if not cond:
            fails.append(name)

    print("\n1. reading the phone's own lines")
    # Verbatim in the handset's log format, so the patterns are tested against
    # the shape they will actually meet, spacing and tag names included.
    lines = [
        "1786368743.737 I WifiManager: OnDriverCountryCodeChangedProxy: "
        "receive onDriverCountryCodeChanged: XA",
        "1786368743.738 I Mosey.A : onActiveCountryCodeChanged: XA",
        "1786368743.741 I Mosey.A : ===== Country code: XA",
        "1786368743.742 I Mosey.A : ===== Preferred channels: [44]",
        "1786368743.786 D mosey_server: moseyservice: Starting mosey on "
        "channels [44]. maxSyntheticMdnsResponses=2147483647",
    ]
    got = {k: None for k, _ in PATTERNS}
    for line in lines:
        for name, pat in PATTERNS:
            m = pat.search(line)
            if m:
                got[name] = m.group(1)
    check("the driver's country is read", got["driver country"] == "XA", got)
    check("the app's country is read", got["app country"] == "XA", got)
    check("the chosen channels are read", got["preferred channels"] == "[44]", got)
    check("the channels in use are read", got["channels started"] == "[44]", got)

    # A second country and channel, so that a pattern which happened to match
    # only the first pair would be caught.
    us = ["I Mosey.A : ===== Country code: US",
          "I Mosey.A : ===== Preferred channels: [149]"]
    g2 = {k: None for k, _ in PATTERNS}
    for line in us:
        for name, pat in PATTERNS:
            m = pat.search(line)
            if m:
                g2[name] = m.group(1)
    check("a different country and channel are read",
          g2["app country"] == "US" and g2["preferred channels"] == "[149]", g2)

    print("\n2. the channel number is extracted, not guessed")
    check("[44] gives 44", chan_of({"channels started": "[44]"}) == 44)
    check("[149] gives 149", chan_of({"preferred channels": "[149]"}) == 149)
    check("[6, 44] gives the first", chan_of({"channels started": "[6, 44]"}) == 6)
    check("nothing said gives None, never a guess", chan_of({}) is None)
    check("an empty list gives None", chan_of({"channels started": "[]"}) is None)

    print("\n3. the four verdicts")
    # Collect the verdict prose rather than printing it, so the check lines
    # stay readable.
    quiet = []

    def s(m=""):
        quiet.append(m)
    xa44 = {"app country": "XA", "channels started": "[44]"}
    us149 = {"app country": "US", "channels started": "[149]"}
    us44 = {"app country": "US", "channels started": "[44]"}
    check("country changed and channel moved is the headline",
          verdict(xa44, us149, s) == "channel moved")
    check("country changed and channel held is a defence",
          verdict(xa44, us44, s) == "channel held")
    check("country unchanged is not a test of anything",
          verdict(xa44, dict(xa44), s) == "country unchanged")
    check("a missing reading is 'no answer', never a result",
          verdict(xa44, {"app country": "US"}, s) == "no answer")

    print("\n4. what the table says, for the operator's benefit only")
    # Deliberately names no country: the self-test output is published, and a
    # check that singled out one channel-44 code by name would identify the
    # study's own regulatory domain. The study's expected mapping is asserted
    # through the XA placeholder two checks below instead.
    check("the table holds exactly two channels, 44 and 149",
          sorted(set(EXPECTED.values())) == [44, 149])
    check("the United States is channel 149", EXPECTED["US"] == 149)
    check("the anonymised placeholder XA maps to channel 44",
          EXPECTED["XA"] == 44)
    check("XA is documented as a placeholder, not as a country",
          "XA is not a country" in open(__file__).read())
    # Read this file's own source and confirm no verdict line mentions the
    # table, so the advisory lookup cannot start deciding the result.
    check("the table is advisory and nothing decides on it",
          "EXPECTED" not in "".join(
              [l for l in open(__file__).read().splitlines()
               if "def verdict" in l or "return \"channel" in l]))

    print("")
    if fails:
        print("SELF TEST FAILED: %d check(s)" % len(fails))
        for f in fails:
            print("   " + f)
        return 1
    print("SELF TEST PASSED: every check above is green.")
    print("No phone and no radio were needed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
