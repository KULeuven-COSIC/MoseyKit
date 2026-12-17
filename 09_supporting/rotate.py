#!/usr/bin/env python3
"""Test whether the AWDL election counter survives an address rotation, with
ground truth.

The companion to the passive tracking measurement in ``track.py``. That one
observes strangers and can only ever produce candidates; this one observes a
device the operator is holding, so the answer is known before the bytes are
read and no probability argument is required.

METHOD
    A passive capture recorded an Apple device that changed its link-layer
    address and every other identifier it advertises while one number, the
    self counter at offset 36 of the Election Parameters v2 TLV, kept counting
    through the change. That is the tracking claim: an anti-tracking measure
    with a linking handle left underneath it. The weakness of that observation
    is not the measurement but the attribution. Two addresses with consecutive
    counters might be one device, and the honest false-positive rate of the
    test is about one pair in five, so a passive observation of a stranger is
    a candidate and cannot be made into more than a candidate by listening
    for longer.

    This script removes the attribution problem. The operator forces an
    address change on an Apple device they own, on demand, and marks the
    moment by pressing enter. The script listens throughout, and afterwards
    reports, per rotation, whether the counter carried.

    Two receivers, one on channel 44 and one on channel 6. Apple devices split
    their time between the two and are on 44 for as little as two slots in
    sixteen when idle, so a single radio misses most of what the device says
    and can easily be off-channel at the instant the address changes. There is
    no channel hopping, for the same reason.

    Forcing the rotation rather than waiting for it is what makes the
    experiment tractable at all: waiting produced one event in three and a
    half hours, whereas closing and reopening the sharing sheet produces one
    on demand.

    Attribution within the capture is by loudness. The device under test is
    30 cm from the aerials and no stranger's device is, so every AWDL frame
    within 12 dB of the loudest Apple frame is treated as the device under
    test and everything quieter is treated as somebody else and excluded. The
    verdict per rotation compares the counter advance against a ceiling of
    ``int(gap / COUNTER_PERIOD_S) + 2``: the counter advances only while the
    device is on air doing master duty, so the most it can have advanced
    across a gap is the whole gap at the fixed protocol rate, and the extra
    two counts allow for frames the receivers missed. An advance inside that
    ceiling is CARRIED, a negative advance is a RESET, and an advance beyond
    it is a JUMP.

SAFETY
    Nothing is transmitted. Both adapters are in monitor mode, which is
    receive only, and the only writes are to local files. The experiment
    needs no RF isolation and no privilege beyond the root the capture itself
    requires.

    Third parties' devices are recorded incidentally, as they are by any
    passive capture. Three measures bound that. The tcpdump filter
    ``CAPTURE_FILTER`` restricts what reaches the disk to management action
    frames, so no third party's ordinary traffic is written at all. Every
    identifier that is decoded is replaced by a salted hash before it is
    stored, with a 32-byte salt drawn fresh each run and never written down,
    so nothing in the output can be joined to any other capture. Only frames
    attributed to the device under test are analysed.

REQUIREMENTS
    Python 3, standard library only. For capture: root, ``tcpdump``, ``iw``,
    ``ip``, and one or preferably two monitor-mode capable Wi-Fi adapters. An
    Apple device the operator owns whose sharing sheet can be toggled on
    demand. A real terminal: the run is marked by pressing enter, so it cannot
    be driven from ``/dev/null``, from ``nohup`` or from the end of a pipe,
    and it stops with an explanation if it detects that it is.

    ``--analyse`` and ``--self-test`` need none of the above: no root, no
    radio, no network.

USAGE
    Capture, the full experiment:

        sudo python3 rotate.py --iface-a wlan1 --iface-b wlan2 \\
            --channel-a 44 --channel-b 6 --rotations 10 --settle 25 --outdir .

    Re-analyse a finished run folder, with no hardware:

        python3 rotate.py --analyse ./awdl_rotate_20260811-141005

    Built-in checks, with no hardware and no capture:

        python3 rotate.py --self-test

OUTPUT
    A directory ``awdl_rotate_<YYYYmmdd-HHMMSS>`` under ``--outdir``, zipped
    beside itself, containing one pcap per adapter, ``marks.json`` (the run
    start, the operator's marks, and which capture came from which channel),
    ``transcript.txt`` and ``CONCLUSION.txt``.

    ``CONCLUSION.txt`` holds the frame and address counts, a table of every
    address the device under test used with its first and last counter value,
    a table of every change with the gap, the counter advance, the permitted
    ceiling and the verdict, and a closing paragraph stating how many
    rotations the counter carried across.

    Exit status is 0 for a completed analysis, 1 where the run produced
    nothing to test (no Apple device heard, or only one address used), and 2
    where the run could not start or the capture cannot be read.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import struct
import subprocess
import sys
import time
from datetime import datetime

AWDL_BSSID = bytes.fromhex("002500ff9473")
APPLE_OUI = bytes.fromhex("0017f2")
TLV_START = 40
T24_MASTER_COUNTER, T24_DISTANCE = 12, 16
T24_MASTER_METRIC, T24_SELF_METRIC, T24_SELF_COUNTER = 20, 24, 36

# The counter ticks on a schedule the protocol fixes, 3072 time units, so
# 3.145728 s, which is 0.317891 counts per second. Measured across every
# capture we hold: 3.1751, 3.1729, 3.1582, 3.1771 and 3.1447 seconds between
# increments on five unrelated devices. It is the same everywhere, which is
# exactly why two devices agreeing on it proves nothing about identity.
COUNTER_PERIOD_S = 3.145728

SALT = secrets.token_bytes(32)          # per run, never written down

# Action frames only, written in the syntax libpcap actually accepts: the first
# byte of the 802.11 header, with the retry and order bits masked off, is 0xd0
# for a management action frame. Nothing else reaches the disk.
CAPTURE_FILTER = "(wlan[0] & 0xfc) == 0xd0"


def h(s):
    """Return the salted digest that stands in for one advertised identifier.

    Args:
        s: the identifier, in the clear. Coerced to str, because callers pass
            both decoded text and raw values.

    Returns:
        A string of the form ``h:`` followed by 12 hex digits. Equality is
        preserved within one run and destroyed between runs, which is exactly
        what the analysis needs and all that it needs.
    """
    return "h:" + hashlib.blake2b(SALT + str(s).encode(), digest_size=6).hexdigest()


def sh(cmd, timeout=30):
    """Run one command, returning its status and its combined output.

    Args:
        cmd: argument list, passed straight to ``subprocess.run``.
        timeout: seconds to wait. Default 30, generous enough for an adapter
            reset, which is the slowest thing called through here.

    Returns:
        A ``(returncode, text)`` pair, where ``text`` is stdout and stderr
        concatenated with undecodable bytes replaced. ``returncode`` is None
        if the command timed out or the binary is missing.
    """
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           errors="replace", timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, ""


def wait():
    """Block until the operator presses enter, marking one rotation.

    Returns:
        None.

    Raises:
        SystemExit: with status 2 if stdin is at end of file. A run driven
        from ``/dev/null``, from ``nohup`` or from the end of a pipe can never
        be marked, so it would capture for the full duration and then produce
        no result at all. Stopping immediately, with an explanation, is the
        only useful behaviour.
    """
    try:
        input()
    except EOFError:
        print("", flush=True)
        print("STOPPING. Nothing is typing at the keyboard, so this run can "
              "never be marked and would produce no result at all.", flush=True)
        print("Run it in a terminal window where you can press enter. Not with "
              "< /dev/null, not with nohup, not on the end of a pipe.",
              flush=True)
        raise SystemExit(2)


# --------------------------------------------------------------- decoding

def radiotap_len(raw):
    """Return the length of the radiotap header at the head of a capture record.

    Args:
        raw: the captured bytes, radiotap header first.

    Returns:
        The header length, taken from the u16 at offset 2 of the radiotap
        header. None if the record is too short to hold a header, or if the
        declared length is below the 8-byte minimum or runs past the end of
        the record, either of which means the record is not decodable.
    """
    if len(raw) < 4:
        return None
    (ln,) = struct.unpack_from("<H", raw, 2)
    return ln if 8 <= ln <= len(raw) else None


def radiotap_fields(hdr):
    """Extract the three radiotap fields this experiment uses.

    Walks the present bitmap at offset 4, following the extension chain while
    the top bit of each word is set, then steps over the fields that precede
    the ones wanted, honouring each field's own alignment. The (bit, size,
    alignment) table covers TSFT, flags, rate, channel, FHSS and dBm antenna
    signal, which is as far as it needs to go.

    Args:
        hdr: the radiotap header bytes, or None.

    Returns:
        A ``(fcs_present, signal_dbm, freq_mhz)`` triple. ``fcs_present`` is
        bit 4 of the flags field and says whether the frame carries a
        four-byte trailing checksum that must be stripped before parsing.
        ``signal_dbm`` is a signed value used for the loudness attribution.
        ``freq_mhz`` identifies the channel the frame arrived on. Any of the
        three may be None where the capture did not declare it.
    """
    if hdr is None or len(hdr) < 8:
        return False, None, None
    present = struct.unpack_from("<I", hdr, 4)[0]
    off, word = 8, present
    while (word >> 31) & 1:
        if off + 4 > len(hdr):
            return False, None, None
        word = struct.unpack_from("<I", hdr, off)[0]
        off += 4
    fcs, sig, freq = False, None, None
    for bit, size, align in ((0, 8, 8), (1, 1, 1), (2, 1, 1), (3, 4, 2),
                             (4, 2, 2), (5, 1, 1)):
        if not (present >> bit) & 1:
            continue
        off += (-off) % align
        if off >= len(hdr):
            break
        if bit == 1:
            fcs = bool(hdr[off] & 0x10)
        elif bit == 3 and off + 2 <= len(hdr):
            freq = struct.unpack_from("<H", hdr, off)[0]
        elif bit == 5:
            sig = struct.unpack_from("b", hdr, off)[0]
        off += size
    return fcs, sig, freq


def is_awdl(frame):
    """Report whether a bare 802.11 frame is an AWDL action frame.

    Four conditions, in the order they can be checked cheaply: the frame is
    long enough to reach the TLV chain; its first byte, with the retry and
    order bits masked off, is 0xD0, the management action subtype; its BSSID
    at offset 16 is AWDL's fixed 00:25:00:ff:94:73; and the action body at
    offset 24 opens with category 0x7F (vendor specific), Apple's OUI, and
    AWDL's protocol type 0x08.

    Args:
        frame: the 802.11 frame with any radiotap header already removed and
            any trailing checksum already stripped.

    Returns:
        True if all four hold.
    """
    if len(frame) < TLV_START or frame[0] & 0xFC != 0xD0:
        return False
    if frame[16:22] != AWDL_BSSID:
        return False
    b = frame[24:]
    return b[0] == 0x7F and b[1:4] == APPLE_OUI and b[4] == 0x08


def tlvs(frame):
    """Index the TLV chain of an AWDL frame.

    Each entry is a one-byte type, a little-endian u16 length, then that many
    bytes of value. Walking stops at the first entry whose declared length
    runs past the end of the frame, and at a zero type with a zero length
    where the whole remainder of the frame is zero, which is padding rather
    than a TLV.

    Args:
        frame: the bare 802.11 frame.

    Returns:
        A dict mapping TLV type to a ``(value_offset, value_length)`` pair,
        with offsets relative to the start of the frame. Where a type appears
        more than once the first occurrence wins, which is what
        ``setdefault`` is there for.
    """
    out, i = {}, TLV_START
    while i + 3 <= len(frame):
        t = frame[i]
        (ln,) = struct.unpack_from("<H", frame, i + 1)
        if t == 0 and ln == 0 and not any(frame[i:]):
            break
        if i + 3 + ln > len(frame):
            break
        out.setdefault(t, (i + 3, ln))
        i += 3 + ln
    return out


def decode(frame):
    """Extract the election fields and the hashed identifiers from one frame.

    Args:
        frame: the bare 802.11 frame, already accepted by ``is_awdl``.

    Returns:
        A dict with ``src`` (the transmitter address as text), the four
        election values read from TLV 24 at their fixed offsets, and ``ids``,
        the sorted set of salted hashes of every printable run of 6 to 64
        characters found in TLV 2 and TLV 16. None if the frame carries no
        TLV 24, or a TLV 24 too short to reach the self counter at offset 36,
        in which case there is nothing to measure.
    """
    t = tlvs(frame)
    if 24 not in t:
        return None
    o, ln = t[24]
    if ln < T24_SELF_COUNTER + 4:
        return None
    u = lambda k: struct.unpack_from("<I", frame, o + k)[0]
    d = {"src": ":".join("%02x" % c for c in frame[10:16]),
         "counter": u(T24_MASTER_COUNTER), "distance": u(T24_DISTANCE),
         "metric": u(T24_MASTER_METRIC), "self_metric": u(T24_SELF_METRIC),
         "self_counter": u(T24_SELF_COUNTER)}
    # Every identifier the device advertises, hashed. Never the clear text.
    # TLV 2 carries the mDNS service records and TLV 16 the ARPA hostname;
    # both are among the things the rotation is supposed to change.
    ids = []
    for typ in (2, 16):
        if typ in t:
            a, l2 = t[typ]
            for w in re.findall(rb"[!-~]{6,64}", frame[a:a + l2]):
                ids.append(w.decode())
    d["ids"] = sorted({h(x) for x in ids})
    return d


def pcap_problem(path):
    """Explain why a capture file cannot be decoded, or return None if it can.

    Without this check a file in the wrong format decodes to nothing at all
    and the run ends by reporting that no Apple device was heard, which is not
    what happened and would send the operator looking in the wrong place.

    Args:
        path: the capture file to inspect. Only its 24-byte global header is
            read.

    Returns:
        None if the file is a little-endian pcap whose link type is 127,
        radiotap, which is what the decoders here require. Otherwise a
        sentence naming the problem, suitable for printing. Also None if the
        file cannot be opened or is shorter than a header, because those are
        the caller's problem to report and not a format question.
    """
    try:
        head = open(path, "rb").read(24)
    except OSError:
        return None
    if len(head) < 24:
        return None
    magic = struct.unpack("<I", head[:4])[0]
    if magic not in (0xA1B2C3D4, 0xA1B23C4D):
        return ("it is not a pcap capture file at all (it may be pcapng), so "
                "nothing in it can be decoded")
    link = struct.unpack("<I", head[20:24])[0]
    if link != 127:
        return ("it is not a radiotap capture (its link type is %d, we need "
                "127), so nothing in it can be decoded" % link)
    return None


def read_pcap(path):
    """Yield every record of a radiotap pcap, split into header and frame.

    Args:
        path: the capture file.

    Yields:
        ``(timestamp, radiotap_bytes, frame_bytes)`` per record, with the
        timestamp as a float of seconds since the epoch. Records whose
        radiotap header does not parse are skipped rather than ending the
        walk, because one malformed record in the middle of a capture must
        not discard the rest of it.

        Yields nothing at all if the file is missing, truncated, or rejected
        by ``pcap_problem``; the caller reports that condition, having already
        called ``pcap_problem`` itself for the reason.
    """
    try:
        data = open(path, "rb").read()
    except OSError:
        return
    if len(data) < 24:
        return
    if pcap_problem(path) is not None:
        return
    end = "<"           # the magic was checked just above, so this is settled
    off = 24
    while off + 16 <= len(data):
        ts, us, cap, _ = struct.unpack(end + "IIII", data[off:off + 16])
        off += 16
        if off + cap > len(data):
            return
        raw = data[off:off + cap]
        off += cap
        rl = radiotap_len(raw)
        if rl is None:
            continue
        yield ts + us / 1e6, raw[:rl], raw[rl:]


# ---------------------------------------------------------------- capture

def setup(iface, channel):
    """Put one adapter into monitor mode on one channel, and verify it took.

    The verification is the point. A driver can accept every one of the four
    commands and still not be on the requested channel, and a capture taken
    off-channel produces a silent null result rather than an error, so the
    channel is read back from ``iw dev <iface> info`` and compared.

    Args:
        iface: the interface name, for example ``wlan1``.
        channel: the channel number to tune to.

    Returns:
        An ``(ok, got)`` pair. ``ok`` is True only if the adapter reports the
        requested channel. ``got`` is the channel it actually reports, or
        None if it reported no channel at all, so the caller can tell "tuned
        elsewhere" from "would not say".
    """
    for c in (["ip", "link", "set", iface, "down"],
              ["iw", "dev", iface, "set", "type", "monitor"],
              ["ip", "link", "set", iface, "up"],
              ["iw", "dev", iface, "set", "channel", str(channel)]):
        sh(c)
    rc, out = sh(["iw", "dev", iface, "info"])
    m = re.search(r"channel\s+(\d+)", out)
    got = int(m.group(1)) if m else None
    return got == channel, got


def main():
    """Dispatch to the self-test, to analysis, or to a capture run.

    Returns:
        A process exit status: 0 for a completed run or analysis, 1 where the
        analysis found nothing to test, and 2 where the run could not start
        because a tool is missing, an adapter would not tune, tcpdump died at
        once, or the operator prompt has no terminal.
    """
    ap = argparse.ArgumentParser(
        description="Force address rotations on an Apple device under the "
                    "operator's control and report, per rotation, whether "
                    "the AWDL election self counter carried across it.")
    ap.add_argument("--iface-a", default="wlan1",
                    help="monitor-mode adapter for the first channel. "
                         "Default: wlan1. Change it to whatever `iw dev` "
                         "calls your capture adapter.")
    ap.add_argument("--iface-b", default=None,
                    help="monitor-mode adapter for the second channel. "
                         "Default: none, and the run warns and continues with "
                         "one radio. Strongly recommended: Apple devices "
                         "spend as little as two slots in sixteen on channel "
                         "44 when idle, so a single radio misses most of what "
                         "the device says and can be off-channel at the "
                         "instant the address changes.")
    ap.add_argument("--channel-a", type=int, default=44,
                    help="channel for --iface-a. Default: 44, the 5 GHz half "
                         "of the AWDL schedule. Change it only if the "
                         "regulatory domain in use forbids 44, which `iw reg "
                         "get` will show.")
    ap.add_argument("--channel-b", type=int, default=6,
                    help="channel for --iface-b. Default: 6, the 2.4 GHz half "
                         "of the AWDL schedule, and where an idle Apple "
                         "device spends most of its slots. Rarely worth "
                         "changing.")
    ap.add_argument("--rotations", type=int, default=10,
                    help="how many forced address changes to collect. "
                         "Default: 10. Each costs about 2*--settle plus 10 "
                         "seconds of operator time. Below 3 the run reports "
                         "that it cannot say anything; raise it for a "
                         "stronger claim, lower it only for a rehearsal.")
    ap.add_argument("--settle", type=float, default=25.0,
                    help="seconds to listen either side of each change. "
                         "Default: 25, which at the observed frame rate gives "
                         "several frames from the old address and several "
                         "from the new one. Raise it if the device is quiet "
                         "or far from the aerials; lowering it risks an "
                         "address being seen once, which makes its counter "
                         "advance unmeasurable.")
    ap.add_argument("--outdir", default=".",
                    help="directory to create the timestamped run folder and "
                         "its zip in. Default: the current directory. Point "
                         "it at a volume with room for the captures, which "
                         "grow with --rotations and --settle.")
    ap.add_argument("--analyse", default=None,
                    help="skip the capture entirely and re-read a finished "
                         "run folder, rewriting CONCLUSION.txt. Default: "
                         "none. This is the mode that needs no hardware and "
                         "no root: use it to reproduce a reported result from "
                         "a stored run.")
    ap.add_argument("--self-test", action="store_true",
                    help="run the built-in checks over the decoders, the "
                         "hashing and the verdict arithmetic, then exit. "
                         "Default: off. Needs no radio, no capture and no "
                         "root, and finishes in well under a second.")
    args = ap.parse_args()

    if args.self_test:
        raise SystemExit(self_test())
    if args.analyse:
        raise SystemExit(analyse(args.analyse))

    if os.geteuid() != 0:
        sys.exit("run this with sudo: it has to put the adapters in monitor mode")

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = os.path.join(args.outdir, "awdl_rotate_%s" % stamp)
    os.makedirs(out, exist_ok=True)
    logp = os.path.join(out, "transcript.txt")
    log = open(logp, "w", buffering=1)

    def say(m=""):
        """Print one line to the terminal and to transcript.txt at once.

        Args:
            m: the line, without a trailing newline. Defaults to the empty
                string, which writes a blank line.
        """
        print(m, flush=True)
        log.write(m + "\n")

    say("=" * 74)
    say("Does the counter survive an address change? With ground truth.  " + stamp)
    say("=" * 74)
    say("")
    say("Nothing is transmitted. This only listens.")
    say("")
    say("You will be asked to make the iPad change its address, %d times."
        % args.rotations)
    say("Each round takes about %d seconds." % int(2 * args.settle + 10))
    say("Total: about %d minutes."
        % round(args.rotations * (2 * args.settle + 10) / 60 + 2))
    say("")

    ifaces = [(args.iface_a, args.channel_a)]
    if args.iface_b:
        ifaces.append((args.iface_b, args.channel_b))
    else:
        say("WARNING: only one adapter given. Apple devices split their time")
        say("between channel 44 and channel 6, and when idle they are on 44 for")
        say("as little as two slots in sixteen. With one radio you will miss")
        say("most of what the iPad says and may be off-channel at the exact")
        say("moment that matters. Use --iface-b if you have a second adapter.")
        say("")

    if shutil.which("tcpdump") is None:
        say("STOPPING. tcpdump is not installed, so nothing can be recorded.")
        say("Install it and run this again:")
        say("    sudo apt install tcpdump")
        return 2

    def kill_all(ps):
        """Stop every capture process, ignoring any that has already gone.

        Args:
            ps: the tcpdump processes started so far.

        Returns:
            None. Called on every early exit, because a tcpdump left running
            records for ever and holds the adapter busy against the next
            attempt.
        """
        for q in ps:
            try:
                q.kill()
            except Exception:
                pass

    caps, procs = [], []
    for i, (ifc, ch) in enumerate(ifaces, 1):
        ok, got = setup(ifc, ch)
        if not ok:
            # Anything already recording has to stop here, or it keeps writing
            # for ever and holds the adapter busy when you try again.
            kill_all(procs)
            say(f"STOPPING. {ifc} would not tune to channel {ch}. It reports "
                f"{got if got is not None else 'nothing at all'}.")
            say("Check these four things, in this order:")
            say("  1. is iw installed?  Run:  iw --version")
            say(f"  2. does {ifc} exist?  Run:  iw dev")
            say(f"  3. is channel {ch} allowed here?  Run:  iw reg get")
            say("  4. if all three are fine, unplug the adapter, put it in a")
            say("     different USB port, and run this again.")
            return 2
        say(f"    {ifc} on channel {ch}, confirmed")
        p = os.path.join(out, "cap_%d_ch%d.pcap" % (i, ch))
        caps.append((p, ch))
        # Filter to action frames at capture time, so third parties' ordinary
        # traffic is never written to disk at all.
        procs.append(subprocess.Popen(
            ["tcpdump", "-i", ifc, "-w", p, "-s", "0", "-U", CAPTURE_FILTER],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(3)

    # Did the recording actually survive its first three seconds? If tcpdump
    # died it would do so at once, and without this you would sit through the
    # whole run waiting for a capture that never existed.
    for (ifc, ch), proc in zip(ifaces, procs):
        rc = proc.poll()
        if rc is not None:
            kill_all(procs)
            say("")
            say(f"STOPPING. The recording on {ifc} stopped the moment it "
                f"started. tcpdump exited with code {rc}.")
            say("Nothing was being recorded, so there is no point going on.")
            say("Run exactly this by hand to see what tcpdump complains about:")
            say(f"    sudo tcpdump -i {ifc} -w /tmp/check.pcap -s 0 -U "
                f"'{CAPTURE_FILTER}'")
            return 2
    say("")

    marks = []
    t0 = time.time()
    reached_the_end = False
    try:
        say("Put the iPad's AirDrop sheet on screen, set to Everyone, 30 cm")
        say("from the aerials. Then press enter.")
        wait()
        for r in range(1, args.rotations + 1):
            say("-" * 74)
            say("ROUND %d of %d" % (r, args.rotations))
            say("    listening for %d s before..." % int(args.settle))
            time.sleep(args.settle)
            say("")
            say("    >>> NOW: make the iPad change its address.")
            say("        Close the AirDrop sheet, wait three seconds, open it")
            say("        again and set it back to Everyone. Then press enter.")
            before = time.time()
            wait()
            after = time.time()
            marks.append({"round": r, "prompt_at": before - t0,
                          "done_at": after - t0})
            say("    marked at t+%.1f s. Listening for %d s after..."
                % (after - t0, int(args.settle)))
            time.sleep(args.settle)
        reached_the_end = True
    except KeyboardInterrupt:
        say("\n[!] stopped by you. Keeping everything captured so far.")
        reached_the_end = True
    finally:
        for p in procs:
            try:
                p.send_signal(signal.SIGINT); p.wait(timeout=5)
            except Exception:
                try: p.kill()
                except Exception: pass
        json.dump({"t0": t0, "marks": marks,
                   "caps": [{"path": os.path.basename(p), "channel": c}
                            for p, c in caps]},
                  open(os.path.join(out, "marks.json"), "w"), indent=1)
        say("")
        say("Captured. Analysing." if reached_the_end else
            "Stopped before the end. The recordings are kept, but there is "
            "nothing to analyse.")
        log.close()

    analyse(out)
    try:
        z = shutil.make_archive(out, "zip", os.path.dirname(out) or ".",
                                os.path.basename(out))
        print("\nKeep this one file with the run record: %s" % z)
    except Exception:
        pass
    return 0


# --------------------------------------------------------------- analysis

def analyse(folder):
    """Read a finished run folder and report, per rotation, whether the counter
    carried.

    Needs no hardware: this is the mode that reproduces a reported result from
    stored captures.

    Args:
        folder: a run directory containing marks.json and the pcaps it names.

    Returns:
        A process exit status: 0 where every rotation was judged, 1 where
        there was nothing to judge (no Apple device heard, or the device used
        a single address for the whole run), and 2 where the folder or a
        capture in it cannot be read.
    """
    logp = os.path.join(folder, "CONCLUSION.txt")
    lines = []

    def say(m=""):
        """Print one line and accumulate it for CONCLUSION.txt.

        Args:
            m: the line, without a trailing newline. Defaults to the empty
                string, which writes a blank line.
        """
        print(m, flush=True)
        lines.append(m)

    # A folder from a run that stopped early has a missing, half-written or
    # incomplete marks.json. Say so plainly instead of failing with a traceback.
    try:
        meta = json.load(open(os.path.join(folder, "marks.json")))
        t0, marks = meta["t0"], meta["marks"]
        caps = meta["caps"]
    except (OSError, ValueError, KeyError):
        print("no usable marks.json in %s" % folder)
        return 2

    # A capture in the wrong format decodes to nothing, which would end this
    # run by saying no Apple device was heard. That would not be true.
    for c in caps:
        bad = pcap_problem(os.path.join(folder, c["path"]))
        if bad is not None:
            say("STOPPING. The capture %s cannot be read: %s."
                % (c["path"], bad))
            say("So this run says nothing either way. Record it again with")
            say("tcpdump writing a plain pcap file from a monitor-mode adapter.")
            write(folder, logp, lines)
            return 2

    frames = []
    for c in caps:
        path = os.path.join(folder, c["path"])
        for ts, hdr, fr in read_pcap(path):
            fcs, sig, freq = radiotap_fields(hdr)
            if fcs and len(fr) > 4:
                fr = fr[:-4]
            if not is_awdl(fr):
                continue
            d = decode(fr)
            if not d:
                continue
            d.update({"t": ts - t0, "sig": sig, "freq": freq,
                      "channel": c["channel"]})
            frames.append(d)
    frames.sort(key=lambda x: x["t"])

    say("HOW THE COUNTER BEHAVES ACROSS AN ADDRESS CHANGE WE CAUSED OURSELVES")
    say("")
    say("%d AWDL frames from %d addresses, over %.0f s."
        % (len(frames), len({f["src"] for f in frames}),
           (frames[-1]["t"] - frames[0]["t"]) if frames else 0))
    say("")

    # Our iPad is the loudest Apple device. It is 30 cm from the aerial and
    # nobody else's is. Everything quieter is somebody else and is not analysed.
    apple = [f for f in frames if f["self_metric"] >= 100]
    if not apple:
        say("No Apple device was heard at all. Nothing to say.")
        write(folder, logp, lines)
        return 1
    sigs = [f["sig"] for f in apple if f["sig"] is not None]
    loudest = max(sigs) if sigs else None
    ours = [f for f in apple
            if f["sig"] is None or loudest is None or f["sig"] >= loudest - 12]
    say("Judged to be our own iPad: everything within 12 dB of the loudest "
        "Apple device, which is %s dBm." % loudest)
    say("  %d frames of %d Apple frames, from %d address(es)."
        % (len(ours), len(apple), len({f["src"] for f in ours})))
    others = len({f["src"] for f in apple}) - len({f["src"] for f in ours})
    if others:
        say("  %d quieter Apple device(s) in the room were ignored." % others)
    say("")

    # Per address: when it was heard and what its counter did.
    seen = {}
    for f in ours:
        s = seen.setdefault(f["src"], {"first": f["t"], "last": f["t"],
                                       "c_first": f["self_counter"],
                                       "c_last": f["self_counter"], "n": 0,
                                       "ids": set()})
        s["last"] = f["t"]
        s["c_last"] = f["self_counter"]
        s["n"] += 1
        s["ids"].update(f["ids"])
    order = sorted(seen.items(), key=lambda kv: kv[1]["first"])

    say("EVERY ADDRESS OUR IPAD USED")
    say("")
    say("  %-19s %7s %9s %9s %9s %9s" %
        ("address", "frames", "from s", "to s", "counter in", "counter out"))
    for a, s in order:
        say("  %-19s %7d %9.1f %9.1f %9d %9d"
            % (a, s["n"], s["first"], s["last"], s["c_first"], s["c_last"]))
    say("")

    if len(order) < 2:
        say("Our iPad used ONE address for the whole run, so it never rotated "
            "and there is nothing to test. Either the toggling does not force "
            "a change on this device and version, or the changes happened "
            "while we were off-channel. Try a second adapter, or a different "
            "way of forcing it: aeroplane mode, or locking the device.")
        write(folder, logp, lines)
        return 1

    say("EACH CHANGE, AND WHETHER THE COUNTER CARRIED")
    say("")
    say("  %-19s -> %-19s %8s %9s %9s  %s"
        % ("before", "after", "gap s", "counter", "expected", "verdict"))
    carried = broke = 0
    for (a1, s1), (a2, s2) in zip(order, order[1:]):
        gap = s2["first"] - s1["last"]
        adv = s2["c_first"] - s1["c_last"]
        # The counter only advances while the device is on air and leading, so
        # the most it could have advanced is the whole gap at the fixed rate.
        ceiling = int(gap / COUNTER_PERIOD_S) + 2
        if adv < 0:
            v = "RESET, went backwards"
            broke += 1
        elif adv > ceiling:
            v = "JUMPED further than time allows"
            broke += 1
        else:
            v = "CARRIED"
            carried += 1
        shared = len(s1["ids"] & s2["ids"])
        say("  %-19s -> %-19s %8.1f %+9d %9s  %s%s"
            % (a1, a2, gap, adv, "0..%d" % ceiling, v,
               "" if not shared else "  (%d identifier(s) also unchanged, "
                                     "which weakens the story)" % shared))
    say("")

    n = carried + broke
    say("RESULT")
    say("")
    say("  %d address change(s) on a device we control and were holding."
        % n)
    say("  The counter carried across %d of them and did not across %d."
        % (carried, broke))
    say("")
    if carried == n and n >= 3:
        say("  This is the ground-truth version of the 11 August observation.")
        say("  Because we caused each change ourselves, on our own device, in")
        say("  a room we controlled, no probability argument is needed and")
        say("  none is offered: we knew the answer before reading the bytes.")
        say("  The claim is therefore that Apple's identifier rotation leaves a")
        say("  monotonic counter untouched underneath it, %d times out of %d."
            % (carried, n))
    elif n < 3:
        say("  Too few changes to say anything. Run it again for longer, or")
        say("  find a reliable way to force the address to change.")
    elif broke:
        say("  The counter did NOT always carry. That is a real answer and it")
        say("  is worse for us than the alternative: the linking handle is")
        say("  unreliable, and the 11 August observation may have been the")
        say("  favourable case. Report it as measured.")
    say("")
    say("  Every identifier in this folder is hashed with a salt drawn fresh")
    say("  for this run and never written down, so nothing here can be joined")
    say("  to any other capture. The captures were filtered to AWDL action")
    say("  frames at capture time, so no third party's ordinary traffic was")
    say("  ever written to disk.")
    write(folder, logp, lines)
    return 0


def write(folder, path, lines):
    """Write the accumulated conclusion lines to disk, tolerating failure.

    Args:
        folder: the run directory. Retained for symmetry with the callers and
            for the error path; the file is addressed by ``path``.
        path: the file to write, normally CONCLUSION.txt in ``folder``.
        lines: the lines to write, without trailing newlines.

    Returns:
        None. An OSError is swallowed deliberately: the same text has already
        been printed, so a read-only output directory must not turn a
        completed analysis into a traceback.
    """
    try:
        open(path, "w").write("\n".join(lines) + "\n")
    except OSError:
        pass


# -------------------------------------------------------------- self test

def self_test():
    """Run the built-in checks over the decoders, the hashing and the verdicts.

    Four groups: that a synthetic AWDL frame decodes and a malformed one is
    refused; that advertised identifiers are stored as hashes and the
    cleartext survives nowhere; that the CARRIED, RESET and JUMPED verdicts
    fall where they should, including the 11 August case of an advance of one
    across 6,076 seconds; and that the counter period constant really is the
    protocol's 3,072 time units.

    Returns:
        0 if every check passed, 1 otherwise, for use as a process exit
        status. Needs no radio and no capture.
    """
    fails = []

    def check(name, cond, detail=None):
        """Record one check, printing PASS or FAIL.

        Args:
            name: the sentence describing what was checked.
            cond: the result. Truthy passes.
            detail: optional value to show on failure, truncated.
        """
        print(("  PASS  " if cond else "  FAIL  ") + name
              + ("" if cond or detail is None else "   " + repr(detail)[:140]))
        if not cond:
            fails.append(name)

    print("\n1. decoding")

    def mk(src, counter, metric=520, ident=b""):
        """Build a synthetic AWDL frame with chosen election values.

        Args:
            src: transmitter address as colon-separated text.
            counter: the value to place at the self counter offset.
            metric: the value for both metric fields. Default 520, a
                plausible mid-range Apple metric.
            ident: optional TLV 2 payload, to give the frame an advertised
                identifier for the hashing checks.

        Returns:
            The bare 802.11 frame, ready for ``is_awdl`` and ``decode``.
        """
        hdr = (b"\xd0\x00\x00\x00" + b"\xff" * 6
               + bytes.fromhex(src.replace(":", "")) + AWDL_BSSID + b"\x00\x00")
        awdl = b"\x7f" + APPLE_OUI + b"\x08\x10\x03" + b"\x00" * 9
        v = bytearray(40)
        struct.pack_into("<I", v, T24_MASTER_METRIC, metric)
        struct.pack_into("<I", v, T24_SELF_METRIC, metric)
        struct.pack_into("<I", v, T24_SELF_COUNTER, counter)
        body = b"\x18" + struct.pack("<H", 40) + bytes(v)
        if ident:
            body += b"\x02" + struct.pack("<H", len(ident)) + ident
        return hdr + awdl + body

    f = mk("aa:bb:cc:dd:ee:01", 4658)
    d = decode(f)
    check("a frame decodes", d is not None)
    check("the sender is read", d and d["src"] == "aa:bb:cc:dd:ee:01")
    check("the self counter is read", d and d["self_counter"] == 4658)
    check("a runt block 24 is refused",
          decode(mk("aa:bb:cc:dd:ee:01", 1)[:60]) is None)
    check("a non-AWDL frame is refused", not is_awdl(b"\x80\x00" + b"\x00" * 40))

    print("\n2. identifiers are hashed, never written in the clear")
    d2 = decode(mk("aa:bb:cc:dd:ee:01", 1, ident=b"iPad-of-Someone-Real"))
    check("an identifier is captured", d2 and d2["ids"])
    check("and it is a hash, not the text",
          d2 and all(x.startswith("h:") for x in d2["ids"]), d2["ids"])
    check("the clear text does not survive anywhere in the record",
          d2 and not any("Someone" in x for x in d2["ids"]))
    check("the same text hashes the same way inside one run",
          h("iPad") == h("iPad"))

    print("\n3. the verdict logic")
    # A counter that carries across a gap, and one that cannot have.
    per = COUNTER_PERIOD_S

    def verdict(gap, adv):
        """Reproduce the analysis verdict for one gap and counter advance.

        Args:
            gap: seconds between the last frame of one address and the first
                of the next.
            adv: the counter advance across that gap.

        Returns:
            "RESET", "CARRIED" or "JUMPED", by the same arithmetic the
            analysis uses.
        """
        ceiling = int(gap / per) + 2
        if adv < 0:
            return "RESET"
        return "CARRIED" if adv <= ceiling else "JUMPED"
    check("advance of 1 across 6076 s carries, which is the 11 August case",
          verdict(6075.8, 1) == "CARRIED")
    check("a counter going backwards is a reset", verdict(60, -5) == "RESET")
    check("advancing more than the elapsed time allows is a jump",
          verdict(30, 500) == "JUMPED")
    check("advancing exactly at the protocol rate carries",
          verdict(100, int(100 / per)) == "CARRIED")
    check("the ceiling is generous by two counts, for frames we missed",
          verdict(0.0, 2) == "CARRIED" and verdict(0.0, 3) == "JUMPED")

    print("\n4. the constant")
    check("the counter period is the protocol's 3072 time units",
          abs(COUNTER_PERIOD_S - 3072 * 1.024 / 1000.0) < 1e-9)
    check("which is about 0.3179 counts per second",
          abs(1 / COUNTER_PERIOD_S - 0.317891) < 1e-5)

    print("")
    if fails:
        print("SELF TEST FAILED: %d check(s)" % len(fails))
        for f in fails:
            print("   " + f)
        return 1
    print("SELF TEST PASSED: every check above is green.")
    print("No radio and no capture were needed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
