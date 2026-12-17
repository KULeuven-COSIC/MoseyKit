#!/usr/bin/env python3
"""Measure when Mosey's listening socket exists, and for how long.

Establishes that the transfer endpoint is not a standing service but a window:
it opens around particular handset activity, closes again, and takes a fresh
port number each time. That is the observation which reshapes the availability
claim, because an attacker cannot flood a socket that is not there and cannot
guess a port that changes between openings.

METHOD
    An earlier denial-of-service sweep found a listening socket, lost it,
    found it again on a different port and lost it again: port 43113 at
    17:32, gone by 17:34, nothing at 17:35, 17:39 or 17:46:27, then port
    40141 at 17:46:32 immediately after an inbound transfer. That pattern
    suggested the socket is bound on demand rather than while receiving is
    merely enabled, so this script tests it directly.

    The handset's socket table is read twice a second over the debug cable
    (``POLL_S = 0.5``) with ``su -c 'ss -ltnp'``, and every change of state is
    timestamped and recorded. Meanwhile the operator works through the nine
    scripted steps in ``STEPS``, which vary one condition at a time: idle with
    the screen off, unlocked, the sharing sheet open with receiving set to
    everyone, idle with it open, an accepted inbound transfer, idle after it,
    a declined transfer, idle after that, and the sheet closed again. Because
    only one condition changes per step, the step in which the socket appears
    identifies what opens it, and the interval to the following close
    measures how long it stays open.

    Root is required, and the script stops rather than degrading without it.
    Without ``su`` the socket table does not name the owning process, so an
    open socket belonging to another app and a genuinely closed socket look
    identical, and the script would report a clean negative it had not
    measured. For the same reason a failed or timed-out read returns None
    rather than an empty list: "we could not look" and "the socket was not
    there" are different answers and are counted separately throughout,
    including in the per-state percentages at the end.

    ``wifi_addr()`` samples the handset's ordinary Wi-Fi address alongside
    each socket read. The handset leaves the infrastructure network while
    receiving is armed, so the wildcard bind may exist during a window in
    which no ordinary network route to it exists, and that is worth recording
    in the same timeline rather than inferring afterwards.

SAFETY
    Nothing is transmitted and nothing is attacked. Every operation is a read
    of kernel state on a handset the operator owns, over a debug cable. The
    inbound transfers in steps 5 and 7 are sent by the operator from their own
    Apple device to their own handset. All measurements reported in the paper
    were taken on the authors' own devices.

REQUIREMENTS
    Python 3.8 or later, standard library only. ``adb`` on the host PATH, and
    an Android handset with root, attached over USB with USB debugging
    authorised. An Apple device the operator owns, to raise the inbound
    transfers in steps 5 and 7. An operator present for the full sequence:
    the run is scripted but not automated, and takes about nine minutes at
    full length or five with ``--quick``.

USAGE
        python3 door.py --outdir .
        python3 door.py --quick --outdir ./results

    ``--quick`` halves every step, to a floor of 20 seconds, and is the right
    first run: it confirms root, ``adb`` and the socket read work before
    committing to the full sequence.

OUTPUT
    A directory ``mosey_door_<YYYYmmdd-HHMMSS>`` under ``--outdir``, and a zip
    of the same name beside it. The directory holds ``door.log``, the
    transcript exactly as printed, and ``door.json``, holding ``events`` (one
    record per open or close, with the elapsed time, port, whether the bind
    was on the wildcard address, and the step it happened in), ``samples``
    (every poll, with ``poll_ok`` false where the read failed), ``note`` and
    ``exit``.

    The transcript ends with the ports used, whether the port changed between
    openings, whether any bind was on the wildcard address, how long each
    opening lasted, and the fraction of each scripted state during which the
    socket was open. Failed reads are excluded from those fractions and
    counted separately rather than being treated as a closed socket.

    Exit status is 0 for a completed or Ctrl-C-interrupted run, and 2 for a
    run that could not start: no handset, no root, or Mosey not running. A
    run that exits 2 still writes ``door.log``, ``door.json`` and the zip, so
    a failure is recorded as data about the failure.
"""
import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from datetime import datetime

PKG = "com.google.android.mosey"

# Two reads a second. The socket lifetime being measured is of the order of
# tens of seconds, so this resolves an opening to within half a second while
# staying well inside what one adb shell round trip per poll can sustain.
POLL_S = 0.5

# Set by SIGINT, and read at the top of each poll. A Ctrl-C must stop the run
# at the next poll and still write door.json and the zip: an interrupt is not
# a reason to discard everything measured up to that point.
STOP = {"hit": False}


def _on_sigint(signum, frame):
    """SIGINT handler: request a stop at the next poll, do not unwind.

    Args:
        signum: the signal number, as passed by the runtime. Unused.
        frame: the interrupted stack frame, as passed by the runtime. Unused.

    Returns:
        None. Raising out of the handler instead would skip ``finish()`` and
        leave the run with no ``door.json`` and no zip.
    """
    STOP["hit"] = True
    print("\n  Ctrl-C. Stopping at the next look and writing the files.", flush=True)

# The scripted sequence, as (seconds, instruction shown to the operator, label
# recorded against every sample taken during the step). Exactly one condition
# changes between consecutive steps, which is what lets the step in which the
# socket appears identify the condition that opened it.
STEPS = [
    (45, "Do NOTHING. Leave the phone alone, screen off if it will stay off.",
         "idle, screen off"),
    (45, "Wake the phone and unlock it. Do nothing else.",
         "unlocked, no Quick Share"),
    (60, "Open Quick Share and set Receiving to EVERYONE. Leave the screen on.",
         "receiving on, screen on"),
    (60, "Leave Quick Share open but do not send anything.",
         "receiving on, idle"),
    (60, "From the iPad, send one photo to the Pixel. ACCEPT it on the Pixel.",
         "one inbound transfer, accepted"),
    (60, "Do nothing at all now. We are timing how long the door stays open.",
         "after the transfer"),
    (60, "From the iPad, start sending a photo but DECLINE it on the Pixel.",
         "one inbound transfer, declined"),
    (60, "Do nothing. Timing the door again.", "after the declined transfer"),
    (45, "Leave Quick Share, go back to the home screen.",
         "Quick Share closed"),
]


class AdbMissing(Exception):
    """adb is not on this laptop's PATH at all."""


def sh(cmd, timeout=8):
    """Run one command, returning its status and its combined output.

    Args:
        cmd: argument list, passed straight to ``subprocess.run``.
        timeout: seconds to wait. Default 8, comfortably longer than an adb
            shell round trip to an attached handset, and short enough that a
            wedged adb server cannot stall a 0.5 s poll loop indefinitely.

    Returns:
        A ``(returncode, text)`` pair, where ``text`` is stdout and stderr
        concatenated. ``returncode`` is None if the command timed out, which
        callers must treat as "could not look", never as an empty result.

    Raises:
        AdbMissing: if the binary is not on PATH. Raised rather than exited
        on, so that ``main()`` can route it through ``finish()``; calling
        ``sys.exit`` from here would leave the run with no ``door.json`` and
        no zip.
    """
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return None, ""
    except FileNotFoundError:
        raise AdbMissing("adb is not installed on this laptop")


def su(cmd):
    """Run one shell command on the handset as root.

    Args:
        cmd: the command line, as a single string, handed to ``su -c``.

    Returns:
        The ``(returncode, text)`` pair from ``sh``. Note that ``su`` writes
        its own failure messages to the same stream as its output, so a
        non-zero-length result does not imply the command ran; see
        ``looks_like_ss``.
    """
    return sh(["adb", "shell", "su", "-c", cmd])


def pids():
    """Return the process IDs Mosey is currently running under.

    Returns:
        A list of integer PIDs, empty if Mosey is not running or if the
        handset could not be reached. Used to attribute a listening socket to
        Mosey when the socket table gives a PID but not a process name.
    """
    rc, out = sh(["adb", "shell", "pidof", PKG])
    return [int(x) for x in out.split()] if out.strip() else []


def looks_like_ss(text):
    """Report whether a string is a socket table rather than an error message.

    ``su`` writes its complaint onto the same stream as its output, so a
    ``su`` that failed comes back as a non-empty string that is not a socket
    table at all. Read as output, that string contains no LISTEN line and
    therefore means "the socket is not there", which is the one answer this
    script must never invent.

    Args:
        text: the combined stdout and stderr of the socket-table read.

    Returns:
        True if the text is non-empty and contains either a LISTEN row or the
        ``Recv-Q`` column header, which between them cover a populated table
        and an empty but genuine one.
    """
    return bool(text.strip()) and ("LISTEN" in text or "Recv-Q" in text)


def wifi_addr():
    """Return the handset's ordinary Wi-Fi address, if it currently has one.

    Sampled alongside every socket read because the handset leaves the
    infrastructure network while receiving is armed. If that holds, the
    transfer socket is bound on every interface during a window in which no
    ordinary network route to the handset exists, so the wildcard bind is
    reachable in principle and not in practice. Recording it in the same
    timeline as the socket state makes that a measurement rather than an
    inference.

    Returns:
        The dotted-quad address as a string; None if the interfaces were read
        and carry no IPv4 address; or ``"?"`` if the read itself failed, so
        that "no address" and "could not look" stay distinguishable in the
        samples.
    """
    for dev in ("wlan0", "wlan1"):
        rc, out = sh(["adb", "shell", "ip", "-f", "inet", "addr", "show", dev])
        if rc is None:
            return "?"                      # could not look
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("inet "):
                return line.split()[1].split("/")[0]
    return None                             # looked, and there is none


def listeners(our_pids):
    """Return Mosey's listening sockets, or None if the read failed.

    None and an empty list are different answers and must stay different: the
    whole output of this script is a claim about when the socket is absent, so
    a failed read must never be counted as an absent socket.

    Args:
        our_pids: PIDs Mosey is running under, from ``pids()``. A row is
            attributed to Mosey if the row names the package or carries one of
            these PIDs, which covers both the rooted read that gives a process
            name and the degraded read that gives only a PID.

    Returns:
        A list of ``(port, wildcard)`` pairs, where ``wildcard`` is True if
        the bind is on an any-address form rather than a specific address; or
        None if the socket table could not be read at all.
    """
    rc, out = su("ss -ltnp")
    if rc != 0 or not looks_like_ss(out):
        # The su attempt failed, or answered with something that is not a
        # socket table. Try again as the ordinary shell user before concluding
        # anything.
        rc, out = sh(["adb", "shell", "ss", "-ltnp"])
    if not looks_like_ss(out):
        return None       # we could not look. That is not a shut door.
    found = []
    for line in out.splitlines():
        if "LISTEN" not in line:
            continue
        mine = ("mosey" in line
                or any(("pid=%d" % p) in line for p in our_pids))
        if not mine:
            continue
        # Local address and port, anchored on the peer column that follows it,
        # which in a LISTEN row is always the wildcard "*:*". Anchoring on the
        # peer column is what keeps an IPv4-mapped IPv6 local address such as
        # [::ffff:10.46.200.230]:53601 from being read as a wildcard bind.
        m = re.search(r"(\S+):(\d+)\s+\S+:\*", line)
        if not m:
            continue
        addr, port = m.group(1), int(m.group(2))
        found.append((port, addr in ("*", "0.0.0.0", "[::]", "::")))
    return found


def main():
    """Run the scripted sequence and report when the socket was open.

    Returns:
        A process exit status: 0 for a completed run or one stopped by
        Ctrl-C, 2 for a run that could not start because the handset did not
        answer, would not give root, or was not running Mosey. Every path
        returns through ``finish()``, so every outcome leaves ``door.log``,
        ``door.json`` and a zip.
    """
    ap = argparse.ArgumentParser(
        description="Watch Mosey's listening sockets through a scripted "
                    "sequence of handset states, and report when the "
                    "transfer endpoint exists and for how long.")
    ap.add_argument("--outdir", default=".",
                    help="directory to create the timestamped run folder and "
                         "its zip in. Default: the current directory. Change "
                         "it to keep a series of runs together, or to write "
                         "to a volume with room for a long sequence.")
    ap.add_argument("--quick", action="store_true",
                    help="halve every step, to a floor of 20 seconds, "
                         "shortening the sequence from about nine minutes to "
                         "about five. Default: off, the full sequence. Use it "
                         "for the first run against a new handset, to confirm "
                         "root and the socket read work before committing to "
                         "the full length; the reported window durations from "
                         "a quick run are coarser and should not be used as "
                         "the measurement.")
    args = ap.parse_args()

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = os.path.join(args.outdir, "mosey_door_%s" % stamp)
    os.makedirs(out, exist_ok=True)
    logp = os.path.join(out, "door.log")
    jsonp = os.path.join(out, "door.json")
    log = open(logp, "w", buffering=1)

    def say(m=""):
        """Print one line to the terminal and to door.log at once.

        Args:
            m: the line, without a trailing newline. Defaults to the empty
                string, which writes a blank line.
        """
        print(m, flush=True)
        log.write(m + "\n")

    say("=" * 74)
    say("Mosey: when is the door open?  %s" % stamp)
    say("=" * 74)
    say("")
    say("Nothing is attacked and nothing is transmitted. This watches the phone")
    say("twice a second and writes down every time the door opens or shuts,")
    say("while you do a short list of things to it.")
    say("")
    say("Total time: about %d minutes." %
        round(sum(d for d, _, _ in STEPS) / (2 if args.quick else 1) / 60 + 1))
    say("")

    events, samples = [], []

    def finish(code, note):
        """Write door.json and the zip, then return the process exit status.

        Every exit from ``main()`` goes through here, including the early
        returns for a handset that did not answer and for a handset that will
        not give root. A run that could not start is data about the failure
        and must leave the same complete record as a run that succeeded.

        Args:
            code: the process exit status to return.
            note: the closing message, printed, logged, and stored in
                ``door.json`` under ``note``.

        Returns:
            ``code``, so callers can write ``return finish(2, "...")``.
        """
        json.dump({"events": events, "samples": samples, "note": note,
                   "exit": code}, open(jsonp, "w"), indent=1)
        say("")
        say(note)
        say("Written to %s" % out)
        try:
            import shutil
            z = shutil.make_archive(out, "zip", os.path.dirname(out) or ".",
                                    os.path.basename(out))
            print("\nKeep this one file with the run record: %s" % z)
        except Exception as exc:
            say("could not zip (%s). Keep the folder as it is." % exc)
        log.close()
        return code

    signal.signal(signal.SIGINT, _on_sigint)
    stopped_at = None

    try:
        # --- can this laptop see who owns a socket at all? ------------------
        # Without root, the phone's socket list does not say which app a socket
        # belongs to, so an open door and a shut door look exactly the same and
        # every line this script prints would be worthless.
        rc, idout = su("id")
        if "uid=0" not in idout:
            low = (idout or "").lower()
            if ("unauthorized" in low or "not found" in low
                    or "no devices" in low or "offline" in low
                    or "device '" in low or not idout.strip()):
                return finish(
                    2,
                    "The phone did not answer at all, so nothing was measured.\n"
                    "\n"
                    "adb said: %s\n"
                    "\n"
                    "Check the cable, then unlock the phone and accept the\n"
                    "'Allow USB debugging' prompt. 'adb devices' should print one\n"
                    "line ending in the word device. Then run this again."
                    % (idout.strip().replace("\n", " ") or "nothing at all"))
            return finish(
                2,
                "This phone will not give us root, so the run cannot answer anything.\n"
                "\n"
                "Without su, the phone's socket list does not say which app owns a\n"
                "socket. An open door then looks exactly like a shut one, and this\n"
                "script would report a clean negative it had not measured.\n"
                "\n"
                "The phone answered 'su -c id' with: %s\n"
                "\n"
                "Use the rooted test phone. If the answer above says the device is\n"
                "missing or unauthorised, check the cable and the 'Allow USB debugging'\n"
                "prompt on the phone instead, then run this again."
                % (idout.strip().replace("\n", " ") or "nothing at all"))

        p = pids()
        if not p:
            return finish(2, "Mosey is not running at all, so there is no door to "
                             "watch. Open Quick Share once on the phone, then run "
                             "this again.")
        say("Mosey pid(s): %s" % p)
        say("")
        prev = None
        prev_wifi = "?"
        t0 = time.time()

        for idx, (dur, instruction, label) in enumerate(STEPS, 1):
            if args.quick:
                dur = max(20, dur // 2)
            say("-" * 74)
            say("STEP %d of %d, %d seconds" % (idx, len(STEPS), dur))
            say("")
            say("  >>> %s" % instruction)
            say("")
            end = time.time() + dur
            last_beat = 0
            while time.time() < end:
                if STOP["hit"]:
                    break
                p = pids() or p
                got = listeners(p)
                now = time.time() - t0
                if got is None:
                    # We could not look. Record that, and do not let it count as
                    # the door being shut.
                    samples.append({"t": round(now, 2), "step": label,
                                    "ports": None, "poll_ok": False,
                                    "wifi": wifi_addr()})
                    time.sleep(POLL_S)
                    continue
                cur = sorted(got)
                wifi = wifi_addr()
                samples.append({"t": round(now, 2), "step": label,
                                "ports": [c[0] for c in cur], "poll_ok": True,
                                "wifi": wifi})
                if wifi != prev_wifi:
                    if wifi is None:
                        say("    t+%6.1fs  WI-FI LOST      (%s)" % (now, label))
                    elif prev_wifi is None:
                        say("    t+%6.1fs  WI-FI BACK  %s   (%s)"
                            % (now, wifi, label))
                    prev_wifi = wifi
                if cur != prev:
                    gone = [c for c in (prev or []) if c not in cur]
                    new = [c for c in cur if c not in (prev or [])]
                    for port, wild in new:
                        msg = ("t+%6.1fs  DOOR OPENED  port %d%s   (%s)"
                               % (now, port, ", every interface" if wild else "",
                                  label))
                        say("    " + msg)
                        events.append({"t": round(now, 2), "what": "open",
                                       "port": port, "wildcard": wild,
                                       "step": label})
                    for port, wild in gone:
                        msg = "t+%6.1fs  door shut    port %d   (%s)" % (now, port, label)
                        say("    " + msg)
                        events.append({"t": round(now, 2), "what": "shut",
                                       "port": port, "step": label})
                    prev = cur
                if time.time() - last_beat >= 15:
                    say("      %ds left, door is %s"
                        % (int(end - time.time()),
                           ("OPEN on %s" % ", ".join(str(c[0]) for c in cur))
                           if cur else "shut"))
                    last_beat = time.time()
                time.sleep(POLL_S)
            if STOP["hit"]:
                stopped_at = idx
                say("")
                say("Stopped by Ctrl-C during step %d of %d (%s)."
                    % (idx, len(STEPS), label))
                say("Keeping everything measured up to this point.")
                break
    except AdbMissing:
        return finish(2, "adb is not installed on this laptop, so the phone was never\n"
                         "looked at once and nothing was measured.\n"
                         "\n"
                         "Install the Android platform tools, check that 'adb devices'\n"
                         "lists the phone, then run this again.")

    # ------------------------------------------------------------- the answer
    say("")
    say("=" * 74)
    say("WHAT HAPPENED")
    say("=" * 74)
    say("")
    # "We never saw the door open" and "we never managed to look" are the same
    # empty list of events and completely different results. Count the looks
    # that actually worked before saying anything at all.
    good_looks = sum(1 for s in samples if s.get("poll_ok"))
    failed_looks = len(samples) - good_looks
    if not samples:
        say("No look at the phone was ever taken, so this run says nothing about")
        say("the door either way. It is NOT a negative result.")
        say("")
        say("Check the cable and the 'Allow USB debugging' prompt on the phone,")
        say("then run this again.")
    elif not good_looks:
        say("Every one of the %d looks at the phone failed." % len(samples))
        say("")
        say("This run therefore says NOTHING about the door. It is NOT a negative")
        say("result: we never once managed to see the phone's socket list, so an")
        say("open door and a shut door would have looked identical.")
        say("")
        say("Check the cable and the 'Allow USB debugging' prompt on the phone,")
        say("then run this again.")
    elif not events:
        say("The door never opened once, in any of the states above. That is a")
        say("clean result and it kills the connection-flood attack outright:")
        say("there is nothing to flood.")
        say("")
        say("This rests on %d look(s) that worked; %d look(s) failed and were left"
            % (good_looks, failed_looks))
        say("out rather than counted as a shut door.")
    else:
        say("%d change(s) of state." % len(events))
        say("")
        opens = [e for e in events if e["what"] == "open"]
        ports = sorted({e["port"] for e in opens})
        say("  ports used: %s" % ", ".join(str(x) for x in ports))
        say("  the port %s between openings."
            % ("CHANGED" if len(ports) > 1 else "stayed the same"))
        say("  wildcard bind (reachable from any network, not only the AWDL")
        say("  link): %s" % ("yes" if any(e.get("wildcard") for e in opens)
                             else "no"))
        say("")
        say("  what the phone was doing when the door opened:")
        for e in opens:
            say("    t+%-8.1fs  port %-6d  %s" % (e["t"], e["port"], e["step"]))
        say("")
        # how long each opening lasted
        say("  how long each opening lasted:")
        stack = {}
        for e in events:
            if e["what"] == "open":
                stack[e["port"]] = e["t"]
            elif e["port"] in stack:
                say("    port %-6d open for %.1f s" % (e["port"], e["t"] - stack.pop(e["port"])))
        for port, t in stack.items():
            say("    port %-6d still open at the end, at least %.1f s"
                % (port, samples[-1]["t"] - t))
        say("")
        # in which states was it open at all
        by_step = {}
        for s in samples:
            if not s.get("poll_ok", True):
                continue                       # we could not look; do not guess
            k = s["step"]
            by_step.setdefault(k, [0, 0])
            by_step[k][1] += 1
            if s["ports"]:
                by_step[k][0] += 1
        blind = sum(1 for s in samples if not s.get("poll_ok", True))
        say("  fraction of each state during which the door was open:")
        for k, (o, n) in by_step.items():
            say("    %-34s %3d%%   (%d looks)" % (k, round(100 * o / n), n))
        if blind:
            say("    %d look(s) failed and are excluded rather than counted "
                "as a shut door." % blind)

    if stopped_at:
        return finish(0, "Stopped early by Ctrl-C, at step %d of %d.\n"
                         "Everything measured before that point is in this folder and\n"
                         "is worth keeping. Keep the whole folder."
                         % (stopped_at, len(STEPS)))
    return finish(0, "Keep the whole folder with the run record.")


if __name__ == "__main__":
    sys.exit(main())
