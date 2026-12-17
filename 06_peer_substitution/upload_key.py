#!/usr/bin/env python3
"""upload_key.py. Controlled three-arm experiment that settles why /Upload
answers HTTP 500, by running the same delivery once per TransferID mode.

Part of the artefact package for the peer substitution experiments against
com.google.android.mosey (Quick Share AirDrop interoperability). Each arm gets a
fresh session, delivers with one value of inbound_ask.py's --tid, and records
the HTTP codes seen together with what the handset itself logged.

The handset keys a pending transfer by a transfer identity of one of two kinds,
and the /Upload handler builds one of the same two kinds from what the sender
sends. Get the kind wrong and it answers 500 with "Share target entry is
missing." on every attempt. Which kind each side picks depends on where, if
anywhere, the transfer identity is carried, so the experiment is one flag with
three values:

  both     TransferID in the /Ask body AND as an /Upload header   500 every time
  upload   as the /Upload header only                             500 every time
  none     neither                                                200, first try

The settled answer is none. With no TransferID the handset keys the transfer as
CpioTransferId(remote=<our socket address>), which is what the offer stored, and
its own log says so: "Receiving upload for
CpioTransferId(remote=/192.168.0.100:51933)". This is not a change introduced by
build 39073: chain.py always passed none and always delivered, on both builds,
while inbound_ask.py once defaulted to both and second_handset_suite.py and
remote_attack.py inherited that default, which accounts for the refusals. Every
default is now none. This script is kept as the re-check to run against a new
build or a new handset.

SAFETY
    This tool transmits and puts a consent prompt on the handset's screen once
    per arm, under the name given by --name, and somebody has to tap Accept
    each time. Run it only against a handset you own or hold written
    authorisation to test.

REQUIREMENTS
    Python 3.8 or later, standard library only, plus heartbeat.py and
    inbound_ask.py beside this file; without heartbeat.py the progress display
    degrades silently and no measurement changes. A payload file, by default
    payload.jpg beside this file. External binaries: adb, and on macOS ifconfig
    and osascript. No root on either machine, but ADB debugging must be
    authorised.

    Hardware: the Android handset on the cable, unlocked, with Quick Share open
    on Receive; a Mac, which triggers each session from its own Finder AirDrop
    window, so no Apple handset is needed; and somebody beside the handset to
    tap Accept once per arm. There is no meaningful offline mode: this is a
    live three-arm experiment.

USAGE
    python3 upload_key.py [--modes MODES] [--file PATH] [--name NAME]
                          [--wait SECONDS]

    python3 upload_key.py --modes both,upload,none --file payload.jpg \\
        --name "NOT-A-REAL-DEVICE-1" --wait 75
    python3 upload_key.py --modes none

    All three arms take about nine minutes. Stay by the handset.

OUTPUT
    A timestamped folder uploadkey_YYYYmmdd-HHMMSS beside this file, holding
    per-arm tid_<mode>.txt and tid_<mode>_logcat.txt, plus results.json, and a
    printed table of mode against HTTP codes, whether 200 was reached, and how
    many times the handset logged "Share target entry is missing".
"""
import argparse, json, os, re, socket, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT_RE = re.compile(r"Server is now listening on port:\s*(\d+)")

# heartbeat.py sits beside this file. Without it every wait goes quiet and
# nothing measured changes.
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


def sh(a, t=25):
    """Run a command and return its standard output, carriage returns stripped.

    Args:
        a: argument vector, run without a shell.
        t: seconds to wait before giving up.

    Returns:
        Standard output as a string, or an empty string on any failure. Never
        raises: every caller treats an empty result as "could not tell".
    """
    try:
        return subprocess.run(a, capture_output=True, text=True,
                              timeout=t).stdout.replace("\r", "")
    except Exception:
        return ""


def addrs():
    """Read every address the handset currently holds on wlan0.

    Returns:
        A dict keyed by family label: "IPv4", "IPv6 link-local", "IPv6 temp"
        and "IPv6 global". Empty while the handset is off Wi-Fi, which is the
        normal state during a sharing session.
    """
    o = {}
    m = re.search(r"\binet\s+([0-9.]+)", sh(["adb", "shell", "ip", "-4", "addr", "show", "wlan0"]))
    if m:
        o["IPv4"] = m.group(1)
    for a, rest in re.findall(r"\binet6\s+([0-9A-Fa-f:]+)/\d+\s+(.*)",
                              sh(["adb", "shell", "ip", "-6", "addr", "show", "wlan0"])):
        r = rest.lower()
        if "scope link" in r:
            o.setdefault("IPv6 link-local", a)
        elif "temporary" in r:
            o.setdefault("IPv6 temp", a)
        elif "scope global" in r:
            o.setdefault("IPv6 global", a)
    return o


def wifi_iface():
    """Return the name of this Mac's Wi-Fi interface, parsed from ifconfig.

    Returns:
        The first "en" interface carrying an IPv4 address, for example "en0".
        Falls back to "en0" when none is found.
    """
    cur = None
    for line in sh(["ifconfig"]).splitlines():
        if line and not line[0].isspace():
            cur = line.split(":")[0]
        elif cur and cur.startswith("en") and re.search(r"\binet\s", line):
            return cur
    return "en0"


def live_ports():
    """Wildcard listeners in the ephemeral range, i.e. candidate Mosey sockets.

    Returns:
        A sorted list of ports bound to the wildcard address between 32768 and
        60999, or None when the socket table could not be read. None is
        deliberately distinct from the empty list: unknown is not gone.
    """
    s = sh(["adb", "shell", "ss", "-ltn"])
    if not s.strip():
        return None
    return sorted({int(m) for m in re.findall(r"\*:(\d+)\b", s)
                   if 32768 <= int(m) <= 60999})


def touch(a, p, iface):
    """Open and immediately close one TCP connection to an endpoint.

    This is what starts an endpoint's teardown; nothing is sent on the
    connection.

    Args:
        a: handset address to dial. A link-local IPv6 address is scoped with
            iface.
        p: the port to touch.
        iface: this Mac's interface, used as the IPv6 zone.

    Returns:
        True if the connection was established, False otherwise.
    """
    host = a + ("%" + iface if a.lower().startswith("fe80") else "")
    fam = socket.AF_INET6 if ":" in a else socket.AF_INET
    try:
        sa = socket.getaddrinfo(host, p, fam, socket.SOCK_STREAM)[0][4]
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(2.0)
        s.connect(sa)
        s.close()
        return True
    except Exception:
        return False


def clear_endpoint(iface, timeout=300):
    """Retire any listener left over from an earlier arm, by knocking on it.

    One knock is not enough. The window arms put an untouched endpoint past
    200 s and a probed one at 43 to 45 s, and a single connection has left one
    up for over two minutes, so this knocks continuously until the socket table
    is empty. It matters because Mosey will not open a second endpoint while one
    is alive, so an arm that starts with a live endpoint reports no session and
    is discarded rather than counted.

    Args:
        iface: this Mac's interface, passed through to touch().
        timeout: seconds to keep knocking before giving up.

    Returns:
        True when the handset is known to have no listener left, False when one
        was still there at the deadline.
    """
    live = live_ports()
    if not live:
        return True
    out("   %s still listening, knocking until it closes" % live)
    t0, knocks, last = time.time(), 0, -1e9
    while time.time() - t0 < timeout:
        every = addrs()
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
        if TTY or time.time() - last >= 15:
            last = time.time()
            tick("knocking %s" % (live,), "%s %4.0fs %d knocks"
                 % (bar(time.time() - t0, timeout), time.time() - t0, knocks))
        time.sleep(2.5)
    untick()
    out("   %s STILL listening after %.0f s" % (live_ports(), timeout))
    return False


def trigger_on():
    """Open this Mac's own Finder AirDrop window, which triggers a session.

    Returns:
        True if the AppleScript ran. False usually means Terminal has not been
        granted the Accessibility permission that synthetic keystrokes need.
    """
    return subprocess.run(
        ["osascript", "-e",
         'tell application "Finder" to activate\ndelay 0.6\n'
         'tell application "System Events" to keystroke "r" '
         'using {command down, shift down}'],
        capture_output=True).returncode == 0


def trigger_off():
    """Close the Finder window opened by trigger_on.

    Cancelling is required: while the sheet is open the handset holds no Wi-Fi
    address, so there is nothing to dial.

    Returns:
        None. Failures are ignored, since the window may already be closed.
    """
    subprocess.run(["osascript", "-e",
                    'tell application "Finder" to close every window'],
                   capture_output=True)


def one(mode, iface, payload, name, wait, outdir):
    """Run one arm of the experiment: a fresh session delivered with one --tid.

    Args:
        mode: the --tid value under test, one of "both", "upload" or "none".
        iface: this Mac's Wi-Fi interface.
        payload: path to the file to offer.
        name: sender name shown on the consent prompt.
        wait: seconds inbound_ask.py keeps retrying /Upload.
        outdir: directory for this arm's transcript and logcat capture.

    Returns:
        A dict recording the arm: the port, every HTTP code /Upload returned,
        whether 200 was reached, whether /Ask returned 200, the number of
        attempts, and counts of four diagnostic lines from the handset's own
        log. An arm that could not start carries a "why" explaining that, and
        is reported rather than silently dropped.
    """
    out("")
    out("=" * 68)
    out("MODE %s" % mode.upper())
    out("=" * 68)
    rec = {"mode": mode, "reached_200": False, "codes": [], "port": None}
    if not clear_endpoint(iface):
        rec["why"] = "an endpoint stayed up, so no fresh session could open"
        out("   SKIPPED: %s" % rec["why"])
        return rec
    if not addrs().get("IPv4"):
        hold(120, "waiting for the handset to rejoin Wi-Fi",
             until=lambda: addrs().get("IPv4"), poll=1.5)
    sh(["adb", "logcat", "-c"])
    trigger_on()

    def look():
        """Read the handset's log once and return the session port if present.

        Returns:
            The port as an int, or None while the line has not appeared yet.
        """
        m = PORT_RE.search(sh(["adb", "logcat", "-d"], 90))
        return int(m.group(1)) if m else None

    port = hold(90, "%s: reading the log for the port" % mode, until=look, poll=0.8)
    trigger_off()
    if not port:
        rec["why"] = "no session started"
        out("   SKIPPED: %s" % rec["why"])
        return rec
    rec["port"] = port
    out("   endpoint on port %d" % port)
    tgt = addrs().get("IPv4")
    if not tgt:
        tgt = hold(120, "waiting for an address to dial",
                   until=lambda: addrs().get("IPv4"), poll=1.5)
    if not tgt:
        rec["why"] = "the handset held no IPv4 address to dial"
        out("   SKIPPED: %s" % rec["why"])
        return rec

    out("")
    out("   >>> TAP ACCEPT ON THE PHONE THE MOMENT THE PROMPT APPEARS <<<")
    out("")
    r = subprocess.run([sys.executable, "-u", os.path.join(HERE, "inbound_ask.py"),
                        "--host", tgt, "--iface", iface, "--port", str(port),
                        "--file", payload, "--name", name,
                        "--tid", mode, "--wait", str(wait)],
                       capture_output=True, text=True)
    txt = r.stdout + "\n### stderr\n" + r.stderr
    open(os.path.join(outdir, "tid_%s.txt" % mode), "w").write(txt)
    codes = sorted({int(c) for c in re.findall(r"/Upload attempt \d+ -> (\d+)", txt)})
    rec["codes"] = codes
    rec["reached_200"] = 200 in codes
    rec["ask_200"] = "/Ask -> 200" in txt
    rec["attempts"] = len(re.findall(r"/Upload attempt", txt))
    # The handset's own log is the diagnostic. These four strings distinguish
    # the transfer-identity disagreement from the other ways /Upload can fail.
    lc = sh(["adb", "logcat", "-d"], 90)
    open(os.path.join(outdir, "tid_%s_logcat.txt" % mode), "w").write(lc)
    rec["missing_entry_lines"] = lc.count("Share target entry is missing")
    rec["transferid_missing_lines"] = lc.count("TransferID is missing")
    rec["unsupported_type_lines"] = lc.count("Unsupported content type")
    rec["totalbytes_missing_lines"] = lc.count("TotalBytes is missing")

    out("   /Ask 200: %s   upload attempts: %d   codes: %s"
        % (rec["ask_200"], rec["attempts"], codes or "none"))
    out("   the handset logged 'Share target entry is missing' %d times"
        % rec["missing_entry_lines"])
    for k, label in (("transferid_missing_lines", "TransferID is missing"),
                     ("unsupported_type_lines", "Unsupported content type"),
                     ("totalbytes_missing_lines", "TotalBytes is missing")):
        if rec[k]:
            out("   the handset logged '%s' %d times" % (label, rec[k]))
    if rec["reached_200"]:
        out("   *** THIS MODE DELIVERED. That is the answer. ***")
    return rec


def main():
    """Parse the command line, run one arm per mode and print the comparison.

    Returns:
        None.

    Raises:
        SystemExit when adb sees no device.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--modes", default="both,upload,none",
                    help="inbound_ask.py accepts both, upload and none. "
                         "There is no ask-only mode. Comma separated, run in "
                         "the order given, one fresh session and one Accept "
                         "tap each. Default is all three, which is the whole "
                         "experiment and takes about nine minutes; pass "
                         "--modes none for a single confirmation that delivery "
                         "still works on a new build.")
    ap.add_argument("--file", default=os.path.join(HERE, "payload.jpg"),
                    help="payload to offer in every arm. Default payload.jpg "
                         "beside this file. Note that its existence is not "
                         "checked before the run starts, so confirm it is "
                         "there first.")
    ap.add_argument("--name", default="NOT-A-REAL-DEVICE-1",
                    help="sender name shown on the consent prompt in every "
                         "arm. Default NOT-A-REAL-DEVICE-1, the name in every "
                         "photograph in the paper. It has no bearing on the "
                         "result being measured here.")
    ap.add_argument("--wait", type=float, default=75.0,
                    help="seconds each arm keeps retrying /Upload while "
                         "somebody decides. Default 75, which is enough when "
                         "you are standing over the handset waiting for the "
                         "prompt. Raise it if arms are timing out before the "
                         "tap rather than because of the refusal under test.")
    a = ap.parse_args()
    if not sh(["adb", "devices"]).strip():
        sys.exit("adb sees no device")

    stamp = time.strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(HERE, "uploadkey_%s" % stamp)
    os.makedirs(outdir, exist_ok=True)
    iface = wifi_iface()
    model = sh(["adb", "shell", "getprop", "ro.product.model"]).strip()
    vc = re.search(r"versionCode=(\d+)",
                   sh(["adb", "shell", "dumpsys", "package",
                       "com.google.android.mosey"], 40))
    out("handset %s   mosey versionCode %s   our iface %s"
        % (model, vc.group(1) if vc else "?", iface))
    out("output %s" % outdir)
    out("")
    out("Quick Share open on Receive, and stay by the phone. Four runs, one tap each.")
    try:
        input("Press Enter to begin. ")
    except EOFError:
        pass

    modes = [m.strip() for m in a.modes.split(",") if m.strip()]
    res = [one(m, iface, a.file, a.name, a.wait, outdir) for m in modes]
    json.dump({"model": model, "versionCode": vc.group(1) if vc else None,
               "runs": res}, open(os.path.join(outdir, "results.json"), "w"),
              indent=2)

    out("")
    out("#" * 68)
    out("%-8s %-8s %-10s %-9s %s" % ("mode", "port", "codes", "200?", "missing-entry lines"))
    for r in res:
        out("%-8s %-8s %-10s %-9s %s"
            % (r["mode"], r.get("port") or "-",
               ",".join(str(c) for c in r["codes"]) or "-",
               "YES" if r["reached_200"] else "no",
               r.get("missing_entry_lines", "-")))
    winners = [r["mode"] for r in res if r["reached_200"]]
    out("")
    if winners:
        out("DELIVERED under: %s. Use that mode from now on." % ", ".join(winners))
    else:
        out("No mode delivered. Then the lookup change in build 39073 refuses every")
        out("combination we can send, which is itself the result, and the numbers")
        out("above are the evidence for it.")
    out("everything in %s" % outdir)


if __name__ == "__main__":
    main()
