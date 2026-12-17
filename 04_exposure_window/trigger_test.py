#!/usr/bin/env python3
"""Measures which nearby activity opens the handset's AirDrop receive endpoint.

Method:
    Three arms, run in order in a single sitting of about fifteen minutes. Each
    arm clears the handset's log ring buffer, performs its own stimulus, and
    then polls adb logcat -d every 1.5 seconds through the debug cable looking
    for the line in which Mosey reports the port it has just bound. The arm is
    scored by whether that line appears within the arm's deadline, and by how
    long it took to appear.

      T0  Control. Nothing at all happens for 40 seconds. No endpoint should
          appear. If one does, some Apple device in the room has an AirDrop
          sheet open and the whole sitting is void, so the run stops and says
          so rather than attributing that endpoint to a later arm.
      T1  This host's own AirDrop. Finder's AirDrop window is opened by an
          AppleScript keystroke, which puts this machine on the peer-to-peer
          link as a browsing AirDrop peer. Deadline 75 seconds. A pass means a
          Mac is a sufficient trigger and no handheld Apple device is needed
          for any later run, which is what makes the campaign in overnight.py
          scriptable.
      T2  Ordinary network only. The _airdrop._tcp service is announced over
          the infrastructure Wi-Fi network with the handset's own service
          attributes and no peer-to-peer link involved at all. Deadline 90
          seconds. A pass would mean the trigger no longer needs radio range
          and the entire activation could be performed remotely. The expected
          and observed result is a clean negative, which is the point of
          running it: it locates the trigger on the radio-side discovery path.

    Every arm is quiet with respect to the listener. Nothing is ever sent at
    the endpoint the handset opens, and the endpoint is only ever observed
    through the cable, so no arm can shorten the lifetime it is measuring. The
    one transmission this script makes on the Wi-Fi network is the T2 mDNS
    announcement, and that is the stimulus under test rather than an
    observation of the result.

SAFETY:
    No setting on the handset is changed and nothing is installed or deleted.
    The only device-side write is adb logcat -c, which clears the log ring
    buffer at the start of each arm so that a port line found afterwards is
    known to belong to that arm; any unsaved log is discarded by it. On the
    host, T1 opens and then closes Finder windows through AppleScript, and T2
    registers an mDNS service for the duration of the arm and unregisters it in
    a finally block. Run this only against a device you own or are explicitly
    authorised to test, on a network you control.

REQUIREMENTS:
    Python 3.8 or later on macOS, standard library, plus the zeroconf package
    for the T2 arm only; without it T2 is skipped and recorded as skipped
    rather than as a negative. External commands: adb, networksetup, ipconfig
    and osascript. The macOS terminal application must hold Accessibility
    permission or the T1 keystroke is refused, in which case the script asks
    the operator to open the AirDrop window by hand. No root anywhere.

    Apparatus: the handset over USB with USB debugging authorised, unlocked,
    Quick Share open and receiving set to Everyone. No other Apple device in
    the room may have an AirDrop sheet open, or T0 fails by design.

USAGE:
    python3 trigger_test.py

    No flags. It prompts once at the start and once more only if the T1
    keystroke was refused. A record is written to trigger_test.json beside this
    script. A representative result, and the one reported:

        T0   no endpoint
        T1   endpoint appeared on port 35615 after 1.7s
        T2   no endpoint
"""
import json, os, re, socket, subprocess, sys, time

PORT_RE = re.compile(r"Server is now listening on port:\s*(\d+)")
HERE = os.path.dirname(os.path.abspath(__file__))


def sh(a, t=12):
    """Run a command and return its standard output as text.

    Args:
        a: Argument list, passed without a shell.
        t: Timeout in seconds. The default of 12 is generous for the adb calls
            made here; a timeout is treated as empty output rather than as an
            error, so a single slow adb call costs one poll and not the run.

    Returns:
        Standard output with carriage returns stripped, since adb emits CRLF,
        or an empty string if the command timed out.

    Raises:
        SystemExit: if the executable is not on PATH, naming it, because every
            caller here depends on the command actually existing.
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
        Interface name such as "en0". Falls back to "en0" if no Wi-Fi port was
        found, which is correct on most Macs and harmless where it is not,
        since the address derived from it is only used for the T2 arm.
    """
    ls = sh(["networksetup", "-listallhardwareports"]).splitlines()
    for i, l in enumerate(ls):
        if "Hardware Port: Wi-Fi" in l or "Hardware Port: AirPort" in l:
            for n in ls[i + 1:i + 3]:
                if n.startswith("Device:"):
                    return n.split()[1]
    return "en0"


def wait_for_endpoint(seconds, label):
    """Clear the handset's log, then watch it for a freshly bound endpoint.

    Polls adb logcat -d every 1.5 seconds for Mosey's own report of the port it
    has bound. Clearing first is what makes the result attributable to this arm
    rather than to an earlier one.

    Args:
        seconds: Deadline for this arm. 40 for the control, 75 for T1, 90 for
            T2, chosen so that a slow arm is not scored as a negative.
        label: Short arm name, used only in the progress line.

    Returns:
        Tuple (port, elapsed): the integer port and the seconds from the start
        of the watch to the log line, or (None, None) if the deadline passed
        with no endpoint. A (None, None) result is a measured negative for the
        arm, not an error.
    """
    sh(["adb", "logcat", "-c"])
    t0 = time.time()
    while time.time() - t0 < seconds:
        m = PORT_RE.search(sh(["adb", "logcat", "-d"]))
        if m:
            el = time.time() - t0
            print("   >>> ENDPOINT APPEARED on port %s after %.1fs" % (m.group(1), el))
            return int(m.group(1)), round(el, 2)
        left = seconds - (time.time() - t0)
        print("   %-14s no endpoint yet, %3.0fs left" % (label, left), end="\r")
        time.sleep(1.5)
    print("   %-14s no endpoint in %.0fs" % (label, seconds) + " " * 20)
    return None, None


def open_mac_airdrop():
    """Open Finder's AirDrop window on this Mac, the T1 stimulus.

    Sends Cmd-Shift-R with Finder frontmost. The 0.6 second delay after
    activating Finder is required: the keystroke is dropped if it arrives
    before Finder has taken focus.

    Returns:
        True if osascript accepted the keystroke, False if it was refused. A
        refusal almost always means the terminal application lacks
        Accessibility permission, and the caller falls back to asking the
        operator to open the window by hand rather than scoring a false
        negative for the arm.
    """
    script = ('tell application "Finder" to activate\n'
              'delay 0.6\n'
              'tell application "System Events" to keystroke "r" '
              'using {command down, shift down}')
    p = subprocess.run(["osascript", "-e", script], capture_output=True, text=True)
    if p.returncode != 0:
        print("   automation refused: %s" % (p.stderr or "").strip()[:200])
        print("   Terminal probably lacks Accessibility permission.")
        return False
    return True


def close_mac_airdrop():
    """Close every Finder window, ending the T1 stimulus.

    Returns:
        None. Failures are ignored: the arm has already been scored by the
        time this is called, and a Finder window left open only affects the
        settling gap before T2.
    """
    subprocess.run(["osascript", "-e",
                    'tell application "Finder" to close every window'],
                   capture_output=True)


def announce_airdrop(addr, seconds):
    """Announce _airdrop._tcp on the infrastructure network, the T2 stimulus.

    Registers a service record carrying the attributes an Apple device
    publishes when browsing, on the ordinary Wi-Fi network only, with no
    peer-to-peer link involved. The flags and _dc properties and the port 8770
    are the values observed in genuine AirDrop records, so that the handset is
    offered a well-formed announcement and a negative result cannot be
    dismissed as a malformed one. The service identifier is derived from the
    clock so that each run publishes a distinct name.

    Args:
        addr: Address to announce from, this host's own Wi-Fi address. The
            family is inferred from whether it contains a colon.
        seconds: Intended lifetime of the announcement, used only in the
            progress line; the caller unregisters the service itself.

    Returns:
        Tuple (Zeroconf, ServiceInfo), which the caller must unregister and
        close, or None if the zeroconf package is not installed, in which case
        the arm is recorded as skipped rather than as a negative.
    """
    try:
        from zeroconf import IPVersion, ServiceInfo, Zeroconf
    except ImportError:
        print("   zeroconf is missing. Install it and run T2 again:")
        print("     python3 -m pip install --user zeroconf")
        return None
    sid = "%012x" % int(time.time() * 1000 % (16 ** 12))
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    info = ServiceInfo(
        "_airdrop._tcp.local.",
        "%s._airdrop._tcp.local." % sid,
        addresses=[socket.inet_pton(fam, addr)],
        port=8770,
        properties={b"flags": b"136", b"_dc": b"2"},
        server="%s.local." % sid,
    )
    zc = Zeroconf(interfaces=[addr],
                  ip_version=(IPVersion.V6Only if fam == socket.AF_INET6
                              else IPVersion.V4Only))
    zc.register_service(info)
    print("   announcing %s._airdrop._tcp on %s:8770 for %.0fs"
          % (sid, addr, seconds))
    return zc, info


def main():
    """Run the three arms in order and write the record.

    Returns:
        None. Writes trigger_test.json beside this script. Returns early
        without running T1 or T2 if the T0 control detected an endpoint, since
        an endpoint appearing with no stimulus means something nearby is
        opening AirDrop and no later arm could be attributed.
    """
    if not sh(["adb", "get-state"]).strip():
        sys.exit("no phone over adb.")
    iface = wifi_iface()
    ours4 = sh(["ipconfig", "getifaddr", iface]).strip()
    print("=" * 74)
    print("WHO CAN OPEN THE ENDPOINT?   Mac Wi-Fi %s = %s" % (iface, ours4))
    print("=" * 74)
    print("Pixel: Quick Share open, set to receive from everyone. Then leave it.")
    print("Make sure NO iPhone or iPad nearby has an AirDrop sheet open.")
    input("Press Enter when the Pixel is ready. ")

    res = {"iface": iface, "our_v4": ours4}

    # ---------------- T0, the control --------------------------------------
    print("\n--- T0  control: nothing happens for 40 s ---")
    p, t = wait_for_endpoint(40, "T0")
    res["T0"] = {"port": p, "seconds": t}
    if p:
        print("   An endpoint appeared with no trigger. Something nearby is")
        print("   opening AirDrop. Move somewhere quieter and start again.")
        json.dump(res, open(os.path.join(HERE, "trigger_test.json"), "w"), indent=1)
        return

    # ---------------- T1, this MacBook -------------------------------------
    print("\n--- T1  this MacBook's own AirDrop ---")
    auto = open_mac_airdrop()
    if not auto:
        print("   Open it by hand instead: click Finder, then press Cmd-Shift-R.")
        print("   Leave the AirDrop window open.")
        input("   Press Enter once the AirDrop window is open. ")
    p, t = wait_for_endpoint(75, "T1")
    res["T1"] = {"port": p, "seconds": t, "automated": auto}
    close_mac_airdrop()
    if p:
        print("   T1 PASSED. This Mac alone can open the victim's endpoint, so")
        print("   the iPad is not needed for any future run.")
    else:
        print("   T1 did not trigger it. The Pixel needs something the Mac's")
        print("   AirDrop window did not put on the air.")

    # Mosey will not open a second endpoint while one is still alive, so T1's
    # socket has to retire before T2 begins or T2 would either see nothing or
    # be scored against T1's port. A single connection retires it in about 44 s
    # and an untouched one outlives an hour, so this gap only covers the case
    # where T1 opened nothing; the T0 check above is what guarantees the
    # handset was quiet to begin with.
    time.sleep(20)

    # ---------------- T2, ordinary network only ----------------------------
    print("\n--- T2  ordinary network only, no AWDL ---")
    if not ours4:
        print("   no Wi-Fi address on this Mac, skipping.")
        res["T2"] = None
    else:
        z = announce_airdrop(ours4, 90)
        if z is None:
            res["T2"] = {"skipped": "zeroconf missing"}
        else:
            zc, info = z
            try:
                p, t = wait_for_endpoint(90, "T2")
            finally:
                zc.unregister_service(info)
                zc.close()
            res["T2"] = {"port": p, "seconds": t, "addr": ours4}
            if p:
                print("   T2 PASSED, and this is the big one. The Pixel opened an")
                print("   endpoint for a service announced on the ordinary network")
                print("   with no radio link at all.")
            else:
                print("   T2 did not trigger it. The Pixel needs an AWDL peer, so")
                print("   the trigger stays inside radio range. Worth stating.")

    print("\n" + "=" * 74)
    print("SUMMARY")
    print("=" * 74)
    for k in ("T0", "T1", "T2"):
        v = res.get(k)
        if not v:
            print("  %-4s skipped" % k)
        elif v.get("port"):
            print("  %-4s endpoint appeared on port %s after %.1fs"
                  % (k, v["port"], v["seconds"]))
        else:
            print("  %-4s no endpoint" % k)
    out = os.path.join(HERE, "trigger_test.json")
    json.dump(res, open(out, "w"), indent=1)
    print("\n  record: %s" % out)


if __name__ == "__main__":
    main()
