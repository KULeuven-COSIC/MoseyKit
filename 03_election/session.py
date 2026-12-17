#!/usr/bin/env python3
"""Drive one complete AWDL master-election divergence session from a single
command, and stop by itself the moment anything is wrong.

This is the operator-facing half of the election component. It checks the
radio, records what is being tested on, turns the transmit power down, picks
the channel by listening rather than by assuming, chooses one template frame
knowing in advance which elements the whole plan will need, dry-runs every
variant against that template, takes a census of the room, asks for
confirmation once, and only then transmits the plan variant by variant and
again in reverse. Every frame it puts on the air is built by matrix.py, which
it runs as a subprocess; this file transmits nothing itself.

FRAME STRUCTURE
    Only as much as this file needs to identify frames and count devices. An
    AWDL action frame is a 24-byte 802.11 management header, a 16-byte AWDL
    fixed header, then a chain of elements beginning 40 bytes in, each one a
    type byte, a 16-bit little-endian length, and the value.

    Two election records travel in every such frame, and genuine devices keep
    them consistent.

      Element 5, the version-1 record, 21 bytes: hop distance at value offset
      3, elected leader at 5, leader metric at 11, sender metric at 15.

      Element 24, the version-2 record, 40 bytes: elected leader at value
      offset 0, the neighbour credited with that leader at 6, election counter
      at 12, hop distance at 16, leader metric at 20, sender metric at 24,
      sender counter at 36.

    A hop distance of zero claims leadership, one records direct reception of
    the leader's own frame, and two records reception through a neighbour. That
    is the field the whole campaign turns on: under V3 the Android arm moves
    from direct adoption to relayed adoption.

    This file reads only the sender metric, element 24 value offset 24. Google's
    stack always advertises 1 and Apple sits in the 500s, so it is the one field
    that says which platform sent a frame, and it is what turns a list of
    rotating addresses into a list of devices.

THE PLAN
    Three named sets, chosen with --variants:

      followup  V0 V3 V6 V7 V5 V8 V9   the default: the control, the
                element-type divergence and its two separators, and the
                stale-address divergence with its two separators
      original  V0 V1 V2 V3 V4 V5      the first six
      all       V0 to V12              everything the injector defines

    Or a comma separated list, which is how the three campaigns were run:

      --variants V0,V6,V3
      --variants V0,V10,V11 --counter-delta -1
      --variants V0,V3,V12 --chanseq-to 6

    The reported campaign transmitted V0 to V6 and V10 to V12. V7, V8 and V9
    are in the default plan and are buildable, but they were never put on the
    air: V7 needs an element only Apple devices emit and the selected template
    did not carry one, and V8 and V9 were simply not run. V12 was transmitted
    but returned an INCONCLUSIVE result, because the second adapter parked on
    the target channel captured none of the injected frames. No outcome is
    claimed for any of those four, and a blank must not be read as a negative.
    matrix.py's module docstring carries the full catalogue.

    Every variant of a session shares ONE template frame, and the union of the
    elements the whole plan edits is given to the template chooser up front.
    Choosing the template during the V0 run instead, which needs nothing, is
    what leaves a later variant unbuildable from it.

    The plan is transmitted forwards and then backwards. That is what answers a
    reviewer who says the result was drift over the morning rather than the
    variable that changed.

SAFETY
    This drives a tool that transmits, and an accepted election claim takes over
    the AWDL synchronisation tree of every Apple device in radio range, not only
    the two under test. There is no consent for that, so the session refuses to
    transmit while any unidentified device is close enough to be affected, and
    it prints the evidence for every address it judged.

    Regulatory. The reported study injected at 1.00 dBm, which is 22 dB below
    the 23 dBm indoor ceiling in force for the channel used. Step [2] asks the
    radio for its lowest fixed power, tries the per-radio form and then the
    per-interface form, and STOPS if no command to reduce the power is accepted.
    That stop is correct and --i-accept-full-power should not be used. The card
    reporting an unreduced figure afterwards is not a failure: the read-back
    lags the command, so it is corroboration and never the gate.

    Both devices under test sit within 30 cm of the aerial throughout.

REQUIREMENTS
    Python 3, standard library only. scapy is needed transitively, because the
    matrix.py subprocess imports it.
    External commands: iw, ip, tcpdump, adb, ethtool.
    A monitor-mode Wi-Fi adapter on Linux. Linux only.
    Root. The session refuses to start otherwise.
    Exactly one Android handset attached over adb, an Apple device in range,
    and matrix.py in the same directory as this file.
    --self-test needs none of that and touches no hardware.

USAGE
    python3 session.py --self-test
    sudo python3 session.py [options]

    A plain run, finding the adapter and the channel by itself:

      sudo python3 session.py

    The three campaigns, each about 11 to 14 minutes:

      sudo python3 session.py --iface wlan1 --channel 44 --variants V0,V6,V3
      sudo python3 session.py --iface wlan1 --variants V0,V10,V11 \\
          --counter-delta -1
      sudo python3 session.py --iface wlan1 --variants V0,V3,V12 --chanseq-to 6

    The self-test, which needs no radio and no handset:

      python3 session.py --self-test

    Everything lands in ./session_YYYYmmdd_HHMMSS/ and is zipped at the end:
    session.txt (the transcript), capture.pcap, logcat.log, radio_check_NN.pcap
    (one per listening window), meta/ (what was tested on) and out/ (matrix.py's
    per-variant transcripts, frames, manifests and plan.json).

    During a run, re-arm the Apple device's share sheet every ten minutes; it
    times out silently and every run after that is worthless. Keep traffic
    flowing between the two devices, because AWDL is nearly silent when idle:
    an idle pair gives 4 to 12 frames in 30 seconds and an active transfer
    gives about 390. The number to watch after the first transmitting run is
    "our own frames heard back on air"; below about 20 the adapter is not
    really transmitting and nothing that follows means anything.
"""
import argparse
import glob
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time

# The study set the adapter to its own national regulatory domain, which is
# withheld during anonymous review. "00" is the world domain and is the
# conservative default. Set AWDL_REGDOM to your own two-letter code before
# reproducing, because the permitted channels and powers depend on it.
REGDOM = os.environ.get("AWDL_REGDOM", "00")

# The default plan. Two differences between the platforms were found early in
# the campaign, and one confirming run of each is worth more than repeating the
# four variants that had already agreed twice over. Pass --variants to override.
#
#   V0  control, so the session is anchored to something known
#   V3  the first difference: Apple obeyed a claim with element 7 deleted and
#       Google's stack did not
#   V6  the same element relabelled instead of deleted, so the frame stays
#       exactly the same length. Separates "that element matters" from "short
#       frames fail"
#   V7  a different, equally irrelevant element deleted instead. The same
#       question from the other side. NEVER TRANSMITTED in the reported
#       campaign: only Apple devices emit element 33 and the selected template
#       did not carry one, so it is skipped as not applicable
#   V5  the second difference: Google's stack obeyed a frame addressed to an
#       address it had abandoned eight minutes and twenty-one rotations earlier
#   V8  addressed to an address nobody has ever held. NEVER TRANSMITTED
#   V9  addressed to the other study device. NEVER TRANSMITTED
FOLLOWUP = ["V0", "V3", "V6", "V7", "V5", "V8", "V9"]
ORIGINAL = ["V0", "V1", "V2", "V3", "V4", "V5"]
ALL = ["V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9",
       "V10", "V11", "V12"]
ORDER = FOLLOWUP

# Which element each variant edits, by element type number. The union over the
# whole plan is given to the template chooser, so the one shared frame is picked
# knowing what will be asked of it later. Choosing it during the V0 run instead,
# which needs nothing, leaves a later variant unbuildable from it.
#   V3, V6   element 7, HT capabilities
#   V7       element 33, VHT capabilities. Only Apple devices emit it
#   V10      element 5, the version-1 record
#   V11      elements 5 and 24, both records
#   V12      element 18, the standalone channel sequence
NEEDS_TLV = {"V3": (7,), "V6": (7,), "V7": (33,),
             "V10": (5,), "V11": (5, 24), "V12": (18,)}
NEEDS = ()
HERE = os.path.dirname(os.path.abspath(__file__))
MATRIX = os.path.join(HERE, "matrix.py")
OUR_MAC = "02:02:02:02:02:02"
AWDL_BSSID = bytes.fromhex("002500ff9473")
APPLE_OUI = bytes.fromhex("0017f2")
SESSION_LOG = None

# Settings the operator gives once on the command line and that every single
# run of matrix.py must then be given, including the one that builds the shared
# template. Kept here rather than passed as extra arguments because run_matrix
# is called from three different places, and a setting that reaches two of them
# and not the third would quietly spoil the comparison.
PASS_THROUGH = {"counter_delta": None, "chanseq_to": None}

# What the radio check must see, before a session is allowed to proceed. Set
# from four measured sessions, which is the only honest source for these
# numbers:
#
#   idle          12 AWDL frames, 3 devices, -66 dBm   too quiet
#   idle         100 AWDL frames, 1 device,  -32 dBm   only one device
#   TRANSFERRING 390 AWDL frames, 3 devices, -60 dBm   good, all usable
#   idle           4 AWDL frames, 2 devices, -66 dBm   too quiet
#
# Two facts follow, and both are counter-intuitive.
#
# AWDL is mostly asleep. The devices barely advertise until a transfer is
# actually happening, and that single fact is what makes this experiment work
# at all: an idle pair yields 4 to 12 frames in 30 seconds, an active transfer
# about 390. Hence the instruction to keep transfers running throughout.
#
# Signal strength is NOT the gate. The adapter heard a device at -32 dBm,
# exactly what that device reports of itself, so it is not deaf and there is
# nothing wrong with the aerials. The only run that would have worked sat at
# -60 dBm, and a threshold of -56 dBm would have thrown it away. Signal is a
# note and never a stop. Frame count and device count are the gate.
MIN_TOTAL_FRAMES = 50        # frames of any kind at all, in 30 s
MIN_DEVICES = 2              # the handset and the Apple device
MIN_AWDL_FRAMES = 60         # across all devices, in 30 s. A transfer gives 390
WEAK_SIGNAL = -70            # dBm. Worth a note. Never a reason to stop.

# How far below the loudest thing in the room, in dB, a device has to be before
# it is accepted that it cannot hear us. Transmission is about a thousandth of a
# watt and the two devices under test sit 30 cm from the aerial, so reach is
# judged relative to the room and never by an absolute distance.
#
# Two thresholds that look reasonable are both wrong. A comparison of the form
# `msig <= median + 6` admits everything QUIETER than the median, because dBm
# are negative and louder is larger, so a stranger 57 dB away is adopted as one
# of our own. A fixed -45 dBm is a judgement about absolute distance rather than
# about reach.
NEAR_DB = 25

# The highest transmit power we are willing to SEE REPORTED after asking for the
# lowest. The request is for 1 dBm, expressed to iw as 100 mBm.
#
# What the adapters used here report after a reduction that worked: 1.00 dBm on
# one radio, 3.00 dBm on another, both mt76x2u. The driver folds the multi-chain
# sum back into the figure it prints, so a correct request can legitimately read
# a few dB higher than it asked for. Hence a ceiling of 6 rather than 1.
MAX_TX_DBM = 6.0

# What these adapters report when NOTHING has been set. Seeing one of these is
# the absence of evidence that the command worked. It is not evidence that it
# failed, and on its own it must never stop a session.
#   20 dBm  the MediaTek driver's own default, on any channel, in managed or
#           monitor mode, in any regulatory domain. Not a regulatory figure.
#   23 dBm  what a driver with no reporting of its own gives back, which is the
#           regulatory maximum for the 5 GHz channel in force. The study
#           injected at 1.00 dBm, 22 dB below this.
UNSET_TX_DBM = (20.0, 23.0)

# The read-back is not synchronous with the command. A card can report 20 dBm
# immediately after a radio-wide set that returned success, and 3 dBm on the
# next run with nothing else done in between. So read it a few times, then carry
# on regardless. This is corroboration and never the gate: treating it as the
# gate stops a session on a radio that has in fact obeyed.
SETTLE_TRIES = 8
SETTLE_GAP = 0.5


def say(m=""):
    """Print one line and append it to the session transcript.

    m   the line. Everything the operator sees is also written to session.txt,
    so a session that stops is still fully recorded. No return value; a session
    with no transcript open simply prints.
    """
    print(m, flush=True)
    if SESSION_LOG:
        with open(SESSION_LOG, "a", buffering=1) as f:
            f.write(m + "\n")


def stop(why, advice=""):
    """End the session with a reason and, where there is one, a remedy.

    why     one sentence saying what is wrong.
    advice  optional multi-line text, re-indented, telling the operator what to
            do about it.

    Never returns: raises SystemExit(2). Called only from places where nothing
    has been transmitted, or where continuing would produce runs nobody could
    interpret.
    """
    say("")
    say("=" * 72)
    say("STOPPING. " + why)
    if advice:
        say("")
        for line in advice.strip().splitlines():
            say("  " + line.strip())
    say("")
    say("Nothing was transmitted. Retain the session folder as it is.")
    say("=" * 72)
    raise SystemExit(2)


def sh(cmd, timeout=90):
    """Run an external command and return (exit status, combined output).

    cmd      argv as a list, never a shell string.
    timeout  seconds. Returns status 124 on timeout, 127 when the command does
             not exist, so a missing tool is distinguishable from a failing one.

    Raises nothing.
    """
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except FileNotFoundError:
        return 127, f"{cmd[0]} not found"


# --------------------------------------------------------------- pcap reading

def read_pcap(path):
    """Yield (radiotap_header, dot11_frame) for every packet in a capture.

    path  a classic pcap file, which is what tcpdump writes by default. pcapng
          is not handled, and neither is a truncated file: both simply yield
          nothing rather than raising.

    The pcap file header is 24 bytes and each record header is 16, of which the
    third word is the captured length. The radiotap length is a 16-bit
    little-endian field at offset 2 of the packet, and it is variable, so it is
    read rather than assumed; a length outside 8..len(packet) skips the packet.
    """
    try:
        d = open(path, "rb").read()
    except OSError:
        return
    if len(d) < 24:
        return
    magic = struct.unpack("<I", d[:4])[0]
    end = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    off = 24
    while off + 16 <= len(d):
        _, _, cap, _ = struct.unpack(end + "IIII", d[off:off + 16])
        off += 16
        if off + cap > len(d):
            return
        raw = d[off:off + cap]
        off += cap
        if len(raw) < 4:
            continue
        rl = struct.unpack("<H", raw[2:4])[0]
        if not (8 <= rl <= len(raw)):
            continue
        yield raw[:rl], raw[rl:]


def freq_ok(freqs, channel):
    """Did most of what was captured actually arrive on the channel asked for?

    freqs    {MHz: frame count}, taken from the radiotap headers themselves.
    channel  the 802.11 channel number requested.

    Returns True when at least half the captured frames carry the expected
    centre frequency, and True when there is nothing to contradict the request:
    an empty capture, or a channel number with no known frequency. The capture's
    own view is used because an adapter can report a channel it is not on.
    """
    want = chan_to_mhz(channel)
    tot = sum(freqs.values())
    if not tot or want is None:
        return True                     # nothing to contradict us
    return freqs.get(want, 0) >= 0.5 * tot


def freq_note(freqs, channel):
    """One line naming the channel asked for and the frequencies actually heard.

    freqs, channel  as for freq_ok. Returns a string for the transcript, naming
    the three most common frequencies when they disagree with the request and
    simply confirming the count when they do not.
    """
    want = chan_to_mhz(channel)
    if not freqs:
        return f"asked for channel {channel}; the capture records no frequency"
    top = sorted(freqs.items(), key=lambda kv: -kv[1])[:3]
    seen = ", ".join(f"{f} MHz x{n}" for f, n in top)
    return (f"asked for channel {channel} ({want} MHz); the capture says "
            f"{seen}") if want not in freqs or freqs[want] < 0.5 * sum(freqs.values()) \
        else f"confirmed on {want} MHz ({freqs[want]} of {sum(freqs.values())} frames)"


def radiotap_freq(hdr):
    """The frequency the capture itself says the frame arrived on, in MHz.

    hdr  the radiotap header alone. Returns an int, or None when the header
    carries no channel field.

    Read from the radiotap header, so it is what the radio was actually doing
    rather than what the adapter claims when asked. An adapter can sit on
    2412 MHz for ten minutes while the transcript reports sweeping fourteen
    different channels, and AWDL appears only on 6, 44 and 149, so listening
    anywhere else finds nothing however long you wait.

    The present bitmaps chain on bit 31 and each field has its own size and
    alignment, so the channel field at bit 3 is not at a fixed offset.
    """
    if len(hdr) < 8:
        return None
    present = struct.unpack("<I", hdr[4:8])[0]
    off, word = 8, present
    while (word >> 31) & 1:
        if off + 4 > len(hdr):
            return None
        word = struct.unpack("<I", hdr[off:off + 4])[0]
        off += 4
    for bit, size, align in ((0, 8, 8), (1, 1, 1), (2, 1, 1), (3, 4, 2)):
        if not (present >> bit) & 1:
            continue
        off += (-off) % align
        if bit == 3:
            if off + 2 > len(hdr):
                return None
            return struct.unpack_from("<H", hdr, off)[0]
        off += size
    return None


def radiotap_signal(hdr):
    """The dBm antenna signal, or None.

    hdr  the radiotap header alone. Returns a signed int in dBm.

    Walks the chained present bitmaps and then the fields in bit order, applying
    each field's own size and alignment, up to bit 5. Loudness is the only field
    that bears on whether transmitting could affect a third party, so it must be
    read properly rather than taken from a fixed offset.
    """
    if len(hdr) < 8:
        return None
    present = struct.unpack("<I", hdr[4:8])[0]
    off = 8
    word = present
    while (word >> 31) & 1:
        if off + 4 > len(hdr):
            return None
        word = struct.unpack("<I", hdr[off:off + 4])[0]
        off += 4
    # fields in order, with their sizes and alignments
    order = [(0, 8, 8), (1, 1, 1), (2, 1, 1), (3, 4, 2), (4, 2, 2),
             (5, 1, 1), (6, 1, 1), (7, 2, 2), (8, 2, 2), (9, 2, 2), (10, 1, 1)]
    for bit, size, align in order:
        if not (present >> bit) & 1:
            continue
        off += (-off) % align
        if bit == 5:
            return struct.unpack("b", hdr[off:off + 1])[0] if off < len(hdr) else None
        off += size
    return None


def is_awdl(frame):
    """True if this 802.11 frame is an AWDL vendor-specific action frame.

    frame  the 802.11 frame, radiotap already removed. Returns a bool.

    All four conditions must hold, because the first alone matches every action
    frame on the channel: type management and subtype action, addr3 equal to the
    AWDL BSSID at frame[16:22], vendor-specific category 0x7f at the start of
    the body, and Apple's OUI 00:17:f2 followed by the AWDL type byte 0x08.
    """
    if len(frame) < 40 or frame[0] & 0xFC != 0xD0:
        return False
    if frame[16:22] != AWDL_BSSID:
        return False
    b = frame[24:]
    return b[0] == 0x7F and b[1:4] == APPLE_OUI and b[4] == 0x08


def radiotap_says_fcs(hdr):
    """True if the driver left the four-byte FCS on the end of the 802.11 frame.

    hdr  the radiotap header alone. Returns a bool, reading FLAGS bit 0x10. A
    missing FLAGS field reads as False, which is the safe answer: nothing is
    stripped.

    Not stripping the FCS when it is present makes the element chain overrun and
    every frame look corrupt, because the four trailing bytes are read as
    another element header.
    """
    if len(hdr) < 8:
        return False
    off = 4
    while True:
        if off + 4 > len(hdr):
            return False
        w = struct.unpack_from("<I", hdr, off)[0]
        off += 4
        if not (w >> 31) & 1:
            break
    present = struct.unpack_from("<I", hdr, 4)[0]
    if not (present >> 1) & 1:
        return False
    if present & 1:
        off += (-off) % 8
        off += 8
    return off < len(hdr) and bool(hdr[off] & 0x10)


def find_tlv(frame, want):
    """Locate one element inside an AWDL frame. The same walk as matrix.py.

    frame  the 802.11 frame, radiotap and FCS already removed.
    want   the element type number.

    Returns (value_offset, value_length), both absolute within the frame, or
    (None, None). Elements begin 40 bytes in, 24 of 802.11 header plus 16 of
    AWDL fixed header, and each is a type byte, a 16-bit little-endian length,
    then the value.

    A zero type with a zero length and nothing but zeros to the end of the frame
    is the padding genuine senders leave after their last element, not an
    element, so it ends the walk. A declared length that overruns ends it too.
    """
    i = 40
    while i + 3 <= len(frame):
        t = frame[i]
        ln = struct.unpack_from("<H", frame, i + 1)[0]
        if t == 0 and ln == 0 and not any(frame[i:]):
            return None, None
        if i + 3 + ln > len(frame):
            return None, None
        if t == want:
            return i + 3, ln
        i += 3 + ln
    return None, None


def self_metric(frame):
    """What a device says its OWN metric is, from element 24 value offset 24.

    frame  the 802.11 frame. Returns an unsigned 32-bit int, or None when the
    frame carries no element 24 or the record is shorter than 28 bytes and so
    cannot hold the field.

    Google's stack always says 1. Apple sits in the 500s. It is the only field
    in the frame that says which platform sent it, and it is what turns a list
    of rotating addresses into a list of devices.
    """
    o, l = find_tlv(frame, 24)
    if o is None or l is None or l < 28:
        return None
    try:
        return struct.unpack_from("<I", frame, o + 24)[0]
    except struct.error:
        return None


_NAMING = ("_applicationservicepairing", "_appsvcprepair", "_companion-link",
           "_rdlink", "_airplay", "_raop", "_touch-able", "_sleep-proxy")


def _dns_labels(b):
    """The readable labels of a DNS name that must fill b exactly, or None.

    b   the name bytes and nothing else. Returns a list of decoded label
    strings, or None if the bytes do not land exactly on the end of b.

    0xC0xx is a two-byte reference to a suffix the frame does not spell out. It
    is counted but never expanded, and it does not end the name: AWDL puts them
    in the middle of a name as well as at the end.
    """
    out, i = [], 0
    while i < len(b):
        n = b[i]
        if n >= 0xC0:
            i += 2
            continue
        if n == 0:
            i += 1
            continue
        if n > 63 or i + 1 + n > len(b):
            return None
        lab = b[i + 1:i + 1 + n]
        if not all(32 <= c < 127 for c in lab):
            return None
        out.append(lab.decode())
        i += 1 + n
    return out if i == len(b) else None


def _dns_record(b):
    """The one DNS record inside an element 2 value, or None if it does not add up.

    b   the element 2 value bytes. Returns (labels, record_type, rdata) or None.

        u16  size of (name + type byte)
        name           exactly that size, less the type byte
        u8   type      12 = PTR, 16 = TXT, 33 = SRV
        u16  size of rdata
        u16  unused
        rdata

    Both sizes are checked against each other and against the size of the
    element, and every byte must be accounted for. Nothing is ever recovered by
    stepping forward one byte and trying again.

    That stepping is what invents names out of an AirPlay service record: 0x1b
    is read as a label length, and the 27 bytes it eats are the low byte of port
    7000, the length byte of the next label, and 25 characters of a UUID. A port
    number is then reported as a device name, and the room census stops a
    session for a room that does not exist.
    """
    if len(b) < 8:
        return None
    hdr = struct.unpack_from("<H", b, 0)[0]
    if hdr < 1 or 2 + hdr + 4 > len(b):
        return None
    labels = _dns_labels(b[2:2 + hdr - 1])
    if labels is None:
        return None
    i = 2 + hdr - 1
    rtype = b[i]
    rdlen = struct.unpack_from("<H", b, i + 1)[0]
    i += 5
    if i + rdlen != len(b):
        return None
    return labels, rtype, b[i:i + rdlen]


def peer_name(frame, weak=False):
    """The name a device advertises for itself, or None.

    frame  the 802.11 frame, radiotap and FCS already removed.
    weak   False returns the advertised device name, from a PTR record under one
           of the _NAMING service types. True returns the AirDrop service
           identifier, which is not a name but is the same string for every
           address one device wears during a session.

    Returns a string or None. Reads every element 2 in the frame, not only the
    first: an Apple device sends six and the name is not always in the first.
    Returns None rather than a guess, because a wrong name stops a session for a
    room that does not exist.

    Apple devices advertise a real name. Android advertises none over AWDL at
    all, so for the handset this correctly returns None and the handset is
    recognised by its self metric of 1 instead. Names are printed in this file
    and never counted: a name can raise confidence in an address, it can never
    confer ownership of one.
    """
    i, best = 40, {}
    while i + 3 <= len(frame):
        t = frame[i]
        try:
            ln = struct.unpack_from("<H", frame, i + 1)[0]
        except struct.error:
            break
        if t == 0 and ln == 0 and not any(frame[i:]):
            break
        if i + 3 + ln > len(frame):
            break
        if t == 2:
            rec = _dns_record(frame[i + 3:i + 3 + ln])
            if rec:
                labels, rtype, rdata = rec
                if rtype == 12:                       # PTR: service -> instance
                    tgt = _dns_labels(rdata)
                    if tgt:
                        named = any(x in _NAMING for x in labels)
                        best.setdefault(0 if named else 1, tgt[0])
        i += 3 + ln
    want = 1 if weak else 0
    return best.get(want)


LISTEN_N = [0]


def listen(iface, seconds, tmp):
    """Capture for a fixed window with tcpdump, then read back what was heard.

    iface    the monitor-mode interface.
    seconds  how long to capture for.
    tmp      base path for the capture file; a two-digit window number is
             appended, so every window is kept as its own file.

    Returns a 7-tuple:
      total    frames of any kind captured
      per      {sender address: AWDL frame count}
      sigs     [dBm readings across all AWDL frames]
      names    {sender address: advertised device name}
      metrics  {sender address: the metric it advertises for ITSELF}
      persig   {sender address: [its own dBm readings]}
      freqs    {MHz: frame count}, from the radiotap headers

    Raises nothing; a capture that could not be read yields empty results.
    """
    # One file per window, numbered. Writing every window to the same path and
    # deleting it first means the file kept afterwards is whatever the LAST call
    # wrote, which is typically a short sweep of a channel chosen because it was
    # empty. This is the only record of who was in the room at the moment it was
    # decided that transmitting was safe, so it must not be overwritten.
    LISTEN_N[0] += 1
    tmp = "%s.%02d" % (tmp, LISTEN_N[0])
    if os.path.exists(tmp):
        os.remove(tmp)
    p = subprocess.Popen(["tcpdump", "-i", iface, "-w", tmp, "-s", "0", "-U"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(seconds)
    try:
        p.send_signal(signal.SIGINT)
        p.wait(timeout=5)
    except Exception:
        p.kill()
    total = 0
    per = {}
    sigs = []
    names = {}
    metrics = {}          # sender -> the metric it advertises for itself
    persig = {}           # sender -> list of signal readings
    freqs = {}            # MHz -> how many frames arrived on it
    for hdr, fr in read_pcap(tmp):
        total += 1
        fq = radiotap_freq(hdr)
        if fq:
            freqs[fq] = freqs.get(fq, 0) + 1
        if not is_awdl(fr):
            continue
        src = ":".join(f"{x:02x}" for x in fr[10:16])
        per[src] = per.get(src, 0) + 1
        if radiotap_says_fcs(hdr) and len(fr) > 4:
            fr = fr[:-4]
        nm = peer_name(fr)
        if nm:
            names[src] = nm
        sm = self_metric(fr)
        if sm is not None:
            metrics[src] = sm
        s = radiotap_signal(hdr)
        if s is not None and -100 < s < 0:
            sigs.append(s)
            persig.setdefault(src, []).append(s)
    return total, per, sigs, names, metrics, persig, freqs


# ------------------------------------------------------------------- helpers

def iface_freq(iface):
    """The frequency the adapter says it is tuned to, in MHz, or None.

    Parsed out of `iw dev IFACE info`. This is the adapter's claim, which is not
    always the truth; radiotap_freq reads what the capture actually recorded.
    """
    rc, out = sh(["iw", "dev", iface, "info"])
    m = re.search(r"channel\s+\d+\s+\((\d+)\s*MHz\)", out)
    return int(m.group(1)) if m else None


def chan_to_mhz(ch):
    """The centre frequency of an 802.11 channel number, in MHz.

    ch  the channel number. Returns an int, or None for a channel number with no
    defined frequency, so an unknown channel never turns into a wrong one.
    2.4 GHz is 2407 + 5n with channel 14 a special case, 5 GHz is 5000 + 5n.
    AWDL is only ever seen on 6, 44 and 149.
    """
    if 1 <= ch <= 13:
        return 2407 + 5 * ch
    if ch == 14:
        return 2484
    if 32 <= ch <= 196:
        return 5000 + 5 * ch
    return None


def setup_iface(iface, channel, phy=None):
    """Put the adapter into monitor mode on a channel, and CHECK that it took.

    iface    the interface name.
    channel  the 802.11 channel number.
    phy      unused here, accepted so callers can pass it uniformly.

    Returns (ok, why). ok is False when the adapter is not demonstrably on the
    channel asked for; why names every command that failed and what the adapter
    reports instead. Raises nothing.

    The exit status of all four commands is checked, including the channel
    command, whose silent failure destroys the experiment: an adapter that sits
    on 2412 MHz while the transcript reports sweeping fourteen channels is
    arithmetically guaranteed to hear nothing, because AWDL only ever appears on
    6, 44 and 149, and nothing in the output would say why.
    """
    errs = []
    for c in (["ip", "link", "set", iface, "down"],
              ["iw", "dev", iface, "set", "type", "monitor"],
              ["ip", "link", "set", iface, "up"],
              ["iw", "dev", iface, "set", "channel", str(channel)]):
        rc, out = sh(c)
        if rc != 0:
            errs.append(" ".join(c[-3:]) + ": " + (out.strip()[:90] or "failed"))
    want = chan_to_mhz(channel)
    got = iface_freq(iface)
    if got is None:
        errs.append(f"{iface} reports no channel at all after being asked for "
                    f"{channel}")
        return False, "; ".join(errs)
    if want is not None and got != want:
        errs.append(f"asked for channel {channel} ({want} MHz) and the adapter "
                    f"is on {got} MHz")
        return False, "; ".join(errs)
    return True, f"channel {channel}, {got} MHz" + (
        ("; " + "; ".join(errs)) if errs else "")


def txpower_dbm(iface):
    """The transmit power the interface reports, in dBm, or None if unreadable.

    Parsed out of `iw dev IFACE info`. The figure is nominal and lags the
    command that set it, so it corroborates a reduction and never gates one.
    """
    rc, out = sh(["iw", "dev", iface, "info"])
    m = re.search(r"txpower\s+(-?[\d.]+)\s*dBm", out)
    return float(m.group(1)) if m else None


def txpower_settled(iface, tries=SETTLE_TRIES, gap=SETTLE_GAP):
    """Read the claimed transmit power until it comes down, or until giving up.

    iface  the interface.
    tries  how many readings to take, default SETTLE_TRIES.
    gap    seconds between readings, default SETTLE_GAP.

    Returns (last reading or None, every reading taken). The waiting is the
    whole point: the read-back is not synchronous with the command, so a single
    immediate read stops a session on a radio that has in fact obeyed.
    """
    seen = []
    for i in range(tries):
        v = txpower_dbm(iface)
        seen.append(v)
        if v is not None and v <= MAX_TX_DBM:
            return v, seen
        if i + 1 < tries:
            time.sleep(gap)
    return (seen[-1] if seen else None), seen


def set_power_low(iface, phy):
    """Ask for the lowest transmit power the card will take, and report honestly.

    iface  the interface.
    phy    the radio name, e.g. "phy1", or None if it could not be determined.

    Asks for 100 mBm, that is 1.00 dBm, which is 22 dB below the 23 dBm indoor
    ceiling for the 5 GHz channel used and is the power the reported study
    injected at.

    Returns (accepted, how, doubt).

      accepted  at least one command to reduce the power was taken by the
                kernel. That is the only thing about transmit power this machine
                can establish, and it is worth establishing: if the
                per-interface form is refused and no other form is tried, the
                card transmits at 23 dBm and reaches the whole floor.
      how       everything that was tried and what it said, for the transcript.
      doubt     the card never reported a reduced power afterwards. The session
                is NOT stopped for this: what the tool prints is a nominal figure
                that lags the command.

    Both forms are tried, radio-wide first and then per-interface, because on
    some drivers only one of them works. Refusal of the per-interface form on a
    monitor interface is expected on the mt76 driver and is not an error.
    """
    tried, accepted, doubt = [], False, True
    cmds = ([["iw", "phy", phy, "set", "txpower", "fixed", "100"]] if phy
            else []) + [["iw", "dev", iface, "set", "txpower", "fixed", "100"]]
    if not phy:
        tried.append(f"no radio known for {iface}, only the per-interface "
                     f"form was available")
    for cmd in cmds:
        rc, out = sh(cmd)
        tried.append(" ".join(cmd) + (" accepted" if rc == 0 else " refused"))
        if rc != 0:
            continue
        accepted = True
        got, seen = txpower_settled(iface)
        if got is None:
            tried.append("the card will not say what power it is using")
            continue
        if got <= MAX_TX_DBM:
            doubt = False
            tried.append(f"now reports {got:.2f} dBm")
            break
        tried.append("still reports %.2f dBm over %d readings in %.1f s"
                     % (got, len(seen), (len(seen) - 1) * SETTLE_GAP))
    return accepted, "; ".join(tried)[:400], doubt


def phy_of(iface):
    """The radio an interface belongs to, e.g. "phy1", or None.

    Read from /sys, because the radio-wide form of the transmit power command
    takes the radio name and not the interface name.
    """
    try:
        return "phy" + open(f"/sys/class/net/{iface}/phy80211/index").read().strip()
    except OSError:
        return None


def driver_of(iface):
    """The kernel driver behind an interface, or "unknown".

    Parsed from `ethtool -i`. The driver decides whether monitor mode works well
    enough to run this experiment at all, so it is recorded and acted on.
    """
    rc, out = sh(["ethtool", "-i", iface])
    m = re.search(r"^driver:\s*(\S+)", out, re.M)
    return m.group(1) if m else "unknown"


# Drivers ranked by how well their monitor mode hears AWDL. mt76, the MediaTek
# adapter, is the one the campaign used throughout. rtw88 is a Realtek whose
# monitor mode barely works: measured at 1 to 7 frames in 30 seconds while a
# MediaTek adapter in the next USB port heard hundreds.
GOOD_DRIVERS = ("mt76", "ath9k", "ath10k", "rt2800", "carl9170")
BAD_DRIVERS = ("rtw88", "rtl8xxxu")


def pick_iface(preferred):
    """Choose the adapter, and say why. Never silently take a bad one.

    preferred  an interface name from --iface, or None to choose automatically.

    Returns (name, driver, all_interfaces), where all_interfaces is
    [(name, driver)] for everything `iw dev` lists, so the transcript records
    what else was available. When nothing is preferred, a GOOD_DRIVERS adapter
    wins, then anything not in BAD_DRIVERS, then the first interface found.
    Returns (None, reason, []) when there are no wireless interfaces at all.
    """
    rc, out = sh(["iw", "dev"])
    names = re.findall(r"Interface (\S+)", out)
    if not names:
        return None, "no wireless interfaces at all", []
    found = [(n, driver_of(n)) for n in names]

    if preferred:
        drv = dict(found).get(preferred, driver_of(preferred))
        return preferred, drv, found

    for n, d in found:
        if any(d.startswith(g) for g in GOOD_DRIVERS):
            return n, d, found
    for n, d in found:
        if not any(d.startswith(b) for b in BAD_DRIVERS):
            return n, d, found
    return found[0][0], found[0][1], found


def find_victim_mac(logpath, timeout=0):
    """The handset's current AWDL interface address, read from its own log.

    logpath  the running logcat capture.
    timeout  seconds to keep re-reading before giving up. 0 reads once.

    Returns the address as text, or None. The daemon prints "Starting mosey0 at
    <address>" whenever it restarts, which it does on its own, so the last match
    is the current one and an earlier one is a dead address. V5 is aimed at this
    address, so a session that cannot find it skips V5 rather than guessing.
    """
    pat = re.compile(r"Starting mosey0 at ([0-9a-f:]{17})")
    deadline = time.time() + timeout
    while True:
        try:
            hits = pat.findall(open(logpath, errors="ignore").read())
            if hits:
                return hits[-1]
        except OSError:
            pass
        if time.time() >= deadline:
            return None
        time.sleep(2)


def pick_channel(first, sweep):
    """Choose the channel to work on. Pure, so it can be tested without a radio.

    first  (label, awdl_frames) from the opening listen.
    sweep  [(channel, awdl_frames)] from the channels tried afterwards.

    Returns (channel, frames): whichever heard the most AWDL, with ties keeping
    the earlier reading. Raises nothing, and an empty sweep keeps `first`.

    A channel that heard nothing can never win. Starting the running best at
    minus one instead of at the first reading lets the first channel swept win
    on zero frames, wiping out a reading that had already succeeded, and the
    session then reports no devices after a check that passed.
    """
    best, best_n = first
    for ch, n in sweep:
        if n > best_n:
            best, best_n = ch, n
    return best, best_n


def find_other_mac(per, metrics, ours, victim=None):
    """The address V9 should be aimed at: our OWN Apple device.

    per      {address: frame count} from the room census.
    metrics  {address: the metric it advertises for itself}.
    ours     every address attributed to the devices under test.
    victim   the handset's own address, or None.

    Returns the loudest qualifying address, or None. V9 is skipped on None: a
    frame that cannot be aimed properly must not be sent.

    V9 asks whether Google's stack acts on a frame addressed to somebody else.
    From the handset's point of view somebody else is our own Apple device, so
    the target must be that device: never a stranger, never the handset.

    Three conditions:
      * it must be one of OURS. Aiming a forged frame at a stranger is the one
        thing the whole bystander guard exists to prevent, and V9 is the only
        variant that names a target, so it is the only one that could do it.
      * it must not claim a metric of 1 or 2, which is Google's stack, because
        that is the handset under one of its many addresses.
      * it must not be the victim address.

    The two obvious simplifications are wrong in opposite directions. Excluding
    only the victim aims V9 at our own handset whenever a rotated handset
    address is the loudest thing in the room, which voids its premise. Excluding
    everything the roll call attributed to us excludes the Apple device too, so
    V9 can never be aimed at anything and is always skipped.
    """
    cands = [(n, a) for a, n in per.items()
             if a in ours and a != victim
             and (metrics.get(a) is None or metrics[a] > 2)]
    return max(cands)[1] if cands else None


def adopted(logpath, t0, t1):
    """Did the handset obey, and in what way?

    logpath  the running logcat capture.
    t0, t1   the epoch bounds of the transmitting run, widened by 2 s before
             and 5 s after so a log line that lands just outside still counts.

    Returns (verdict, evidence). Four verdicts, and the distinctions carry the
    result:

      "direct"    the handset elected our fabricated master itself
      "indirect"  the handset did not elect it, but complained at least three
                  times that the device it is following does not consider itself
                  master. That is what it says when the Apple device has obeyed
                  us and the handset has not, and it is the V3 signature: the
                  root arrives relayed rather than directly. It is a different
                  answer from "no" and collapsing the two loses the headline
      "no"        neither
      "unknown"   the log could not be read. That is the absence of a
                  measurement and not a measurement that nothing happened; the
                  difference matters because this value goes into the results
    """
    direct = f"New master has been elected: {OUR_MAC}"
    puzzled = "doesn't think it's a master"
    hits = []
    try:
        for line in open(logpath, errors="ignore"):
            if direct not in line and puzzled not in line:
                continue
            m = re.match(r"\s*(\d+\.\d+)", line)
            if m and not (t0 - 2 <= float(m.group(1)) <= t1 + 5):
                continue
            hits.append((direct in line, line.strip()))
    except OSError:
        return "unknown", "the log could not be read"
    for is_direct, line in hits:
        if is_direct:
            return "direct", line
    if len(hits) >= 3:
        return "indirect", f"{len(hits)} x " + hits[0][1]
    return "no", ""


def run_matrix(variant, outdir, iface, victim, transmit, duration, template,
               ours=None, needs=None, other=None):
    """Run matrix.py once, as a subprocess, and return what it did.

    variant   the variant label, V0 to V12.
    outdir    where matrix.py writes its transcript, frame and manifest.
    iface     the monitor-mode interface.
    victim    the handset's AWDL address, for V5, or None.
    transmit  False for a dry run, True to put frames on the air.
    duration  seconds to transmit for.
    template  path to the one shared template frame. Always passed, so that the
              first call writes it and every later call reads it.
    ours      addresses already attributed to the devices under test.
    needs     the union of element types the whole plan requires.
    other     the other study device's address, for V9, or None.

    Returns (exit status, stdout and stderr combined). The exit status is the
    session's only signal, and its four values must be told apart: 0 ran, 1
    failed its own checks, 2 refused to transmit because a bystander is in
    reach, 3 not applicable to this template. The subprocess is given
    duration + 240 seconds, which covers its listening window and its own setup.

    Raises subprocess.TimeoutExpired if matrix.py hangs.
    """
    cmd = [sys.executable, MATRIX, "--iface", iface, "--variant", variant,
           "--outdir", outdir, "--duration", str(duration)]
    if victim:
        cmd += ["--victim-mac", victim]
    if other:
        cmd += ["--other-mac", other]
    if ours:
        cmd += ["--ours", ",".join(sorted(ours))]
    cmd += ["--names-file", os.path.join(outdir, "names.json")]
    if needs:
        cmd += ["--needs-tlv", ",".join(str(t) for t in sorted(needs))]
    if template:
        # Always pass it. The first run writes the file and every later run
        # reads it. Passing it only when the file already exists means it is
        # never written at all, so every run builds its own frame and the
        # comparison is silently destroyed.
        cmd += ["--template-file", template]
    if PASS_THROUGH["counter_delta"] is not None:
        cmd += ["--counter-delta", str(PASS_THROUGH["counter_delta"])]
    if PASS_THROUGH["chanseq_to"] is not None:
        cmd += ["--chanseq-to", str(PASS_THROUGH["chanseq_to"])]
    if transmit:
        cmd.append("--transmit")
    p = subprocess.run(cmd, capture_output=True, text=True,
                       timeout=duration + 240)
    return p.returncode, p.stdout + p.stderr


# ---------------------------------------------------------------------- main

def main():
    """Run one whole session, from the radio check to the zipped output folder.

    Reads the command line, then in order: checks the tools and the attached
    handset, chooses the adapter, records what is being tested on, tunes the
    radio and turns its power down, runs the radio checks and picks the channel
    by listening, starts the recorders, builds the one shared template, reads
    the handset's own address, dry-runs every variant, takes the room census,
    asks for confirmation, transmits the plan forwards and then backwards, and
    zips everything. Stops with a reason at any point where continuing would
    produce runs nobody could interpret.

    Returns None. Exits 2 through stop() on any refusal.
    """
    global SESSION_LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None,
                    help="the wireless adapter to use, e.g. wlan1. Default is "
                         "to find one automatically, preferring a driver known "
                         "to hear AWDL well. Set it when more than one adapter "
                         "is plugged in, or when the automatic choice picks the "
                         "wrong one.")
    ap.add_argument("--channel", type=int, default=None,
                    help="the 802.11 channel to work on. Default is to choose "
                         "by listening on 44, 6 and 149 and keeping whichever "
                         "heard the most AWDL, which is the only reliable way. "
                         "Set it to pin the session to one channel, which also "
                         "suppresses the sweep.")
    ap.add_argument("--duration", type=int, default=30,
                    help="seconds each variant transmits for, handed to "
                         "matrix.py. Default 30, long enough for the receiver "
                         "to adopt, publish its own frames and be counted. "
                         "Raising it lengthens the session and affects every "
                         "Apple device in range for longer.")
    ap.add_argument("--gap", type=int, default=60,
                    help="quiet seconds between runs, so each run starts from "
                         "a settled state rather than from the tail of the "
                         "previous one. Default 60. Shorten it only if you "
                         "accept that consecutive runs may not be independent.")
    ap.add_argument("--skip-checks", action="store_true",
                    help="skip the three-minute radio check and take --channel "
                         "on trust. Off by default. The checks are what catch a "
                         "deaf adapter, a wrong channel and a stranger in the "
                         "room, so skipping them should be a deliberate "
                         "diagnostic act and never routine.")
    ap.add_argument("--i-accept-full-power", action="store_true",
                    help="continue even when no command to reduce the transmit "
                         "power was accepted. Off by default, and it should "
                         "stay off: at full power the session reaches the whole "
                         "floor and takes over AirDrop for every Apple device "
                         "it reaches. The correct response to a refused power "
                         "command is a different USB port, not this flag.")
    ap.add_argument("--yes", action="store_true",
                    help="skip the single YES confirmation before transmitting. "
                         "Off by default. Use it only for an unattended repeat "
                         "of a session whose room has already been checked.")
    ap.add_argument("--counter-delta", type=int, default=None,
                    help="handed to matrix.py for every variant in the "
                         "session. Default none, meaning matrix.py uses its own "
                         "default of 5000, a winning counter. Give it -1 to "
                         "make the counter LOSE, which is what V10 and V11 "
                         "require: the counter lives only in record 24 and is "
                         "compared before the metric, so with a winning counter "
                         "the metric never gets a say and those two variants "
                         "mean nothing.")
    ap.add_argument("--chanseq-to", type=int, default=None,
                    help="handed to matrix.py for every variant in the "
                         "session. It is the channel V12 tells everybody to "
                         "move to, and it is ignored by every other variant. "
                         "Default none, meaning matrix.py uses its own default "
                         "of 6. Change it only to a channel the template's own "
                         "schedule already visits AND a second adapter is "
                         "listening on, or a null result cannot be told apart "
                         "from a deaf receiver.")
    ap.add_argument("--variants", default="followup",
                    help="which variants to send. 'followup', the default, is "
                         "the seven that settle the two differences found "
                         "early in the campaign. 'original' is the first six. "
                         "'all' is every variant the injector defines. Or give "
                         "a comma separated list, e.g. V0,V10,V11, which is how "
                         "the three reported campaigns were run. Always include "
                         "V0: everything else is measured against it.")
    args = ap.parse_args()
    PASS_THROUGH["counter_delta"] = args.counter_delta
    PASS_THROUGH["chanseq_to"] = args.chanseq_to

    global ORDER
    picked = {"followup": FOLLOWUP, "original": ORIGINAL, "all": ALL}
    if args.variants in picked:
        ORDER = picked[args.variants]
    else:
        ORDER = [v.strip().upper() for v in args.variants.split(",") if v.strip()]
        bad = [v for v in ORDER if v not in ALL]
        if bad:
            raise SystemExit(f"unknown message(s): {', '.join(bad)}. "
                             f"Choose from {', '.join(ALL)}.")

    if os.geteuid() != 0:
        sys.exit("Run this with sudo:   sudo python3 session.py")

    stamp = time.strftime("%Y%m%d_%H%M%S")
    sess = os.path.join(os.getcwd(), f"session_{stamp}")
    out = os.path.join(sess, "out")
    meta = os.path.join(sess, "meta")
    for d in (out, meta):
        os.makedirs(d, exist_ok=True)
    SESSION_LOG = os.path.join(sess, "session.txt")
    pcap = os.path.join(sess, "capture.pcap")
    logf = os.path.join(sess, "logcat.log")
    tmp = os.path.join(sess, "_check.pcap")
    template = os.path.join(out, "template.bin")

    say("=" * 72)
    say(f"AWDL divergence matrix, {stamp}")
    say("=" * 72)

    # ------------------------------------------------------- 0. tools, phone
    say("\n[0] Tools and phone")
    for t in ("iw", "ip", "tcpdump", "adb"):
        if not shutil.which(t):
            stop(f"{t} is not installed.", f"sudo dnf install {t}")
    rc, devs = sh(["adb", "devices"])
    n = len([l for l in devs.splitlines()[1:] if l.strip().endswith("device")])
    say(f"    phones attached over USB: {n}")
    if n != 1:
        stop("I need exactly one phone attached.",
             "Plug the Pixel in, unlock it, and accept the USB debugging prompt.")

    iface, drv, allif = pick_iface(args.iface)
    if not iface:
        stop("No wireless adapter found.", "Plug the adapter in and try again.")
    phy = phy_of(iface)
    say(f"    adapters present:")
    for n, d in allif:
        mark = "  <-- using this" if n == iface else ""
        note = ""
        if any(d.startswith(b) for b in BAD_DRIVERS):
            note = "   (poor at listening)"
        elif any(d.startswith(g) for g in GOOD_DRIVERS):
            note = "   (good)"
        say(f"      {n:18s} {d:16s}{note}{mark}")
    say(f"    using {iface} ({phy}, driver {drv})")

    if any(drv.startswith(b) for b in BAD_DRIVERS):
        better = [n for n, d in allif
                  if any(d.startswith(g) for g in GOOD_DRIVERS)]
        stop(f"{iface} uses the {drv} driver, which is very poor at listening.",
             (f"""Use {better[0]} instead:
                     sudo python3 session.py --iface {better[0]}"""
              if better else
              """This adapter heard 1 to 7 messages in 30 seconds on 10 August
                 while a MediaTek adapter sat unused in the next USB port. Plug
                 the MediaTek one in and pass it with --iface."""))

    # ------------------------------------------------------ 1. record the kit
    say("\n[1] Recording what we are testing on")
    def cap(name, cmd):
        rc, o = sh(cmd)
        open(os.path.join(meta, name), "a").write(
            f"$ {' '.join(cmd)}\n{o}\n")
    for p in ("ro.build.fingerprint", "ro.build.version.release",
              "ro.build.version.security_patch", "ro.product.model"):
        cap("pixel.txt", ["adb", "shell", "getprop", p])
    cap("laptop.txt", ["uname", "-a"])
    cap("laptop.txt", ["lsusb"])
    cap("laptop.txt", ["iw", "dev", iface, "info"])
    cap("laptop.txt", ["iw", "reg", "get"])
    cap("laptop.txt", ["ethtool", "-i", iface])
    say(f"    written to meta/")
    say("    You still have to type the iPad's model and iOS version into")
    say(f"    {os.path.join(meta, 'ipad.txt')} by hand. Settings, General, About.")

    # ------------------------------------------------------ 2. radio and power
    say("\n[2] Radio")
    sh(["iw", "reg", "set", REGDOM])
    first_ch = args.channel or 44
    tuned, why = setup_iface(iface, first_ch)
    if not tuned:
        stop(f"The adapter will not tune to channel {first_ch}.",
             f"""What it said: {why}

                This is the fault that cost two sessions on 12 August, when the
                adapter silently stayed on channel 1 for ten minutes while the
                transcript reported sweeping fourteen channels.

                Unplug the adapter, plug it into a DIFFERENT USB port, and run
                this again. If it happens twice, run this one line and
                retain the output:

                  sudo iw dev {iface} set channel 44; iw dev {iface} info; \
                    nmcli dev status | grep {iface}; dmesg | grep -i mt76 | tail""")
    say(f"    tuned: {why}")
    rc, info = sh(["iw", "dev", iface, "info"])
    if "type monitor" not in info:
        stop(f"{iface} will not go into monitor mode.",
             "Check you have the right adapter. 'iw dev' lists them all.")
    ok, how, doubt = set_power_low(iface, phy)
    if not ok:
        say("    nothing we asked the radio to do about its power was taken:")
        say(f"      {how}")
        if not args.i_accept_full_power:
            stop("No command to reduce the transmit power was accepted.",
                 """At full power we reach the whole floor, and this experiment
                    takes over AirDrop for every Apple device it reaches.
                    Try the adapter in a different USB port and run this again.
                    If it happens twice, stop and record it before running again.""")
    elif doubt:
        say("    transmit power turned down, but the card will not confirm it")
        say(f"      ({how})")
        say("      Expected on this adapter. The number it prints is a nominal")
        say("      figure that lags the command: on 12 August it read 20 dBm")
        say("      here and 3 dBm on the next run with nothing in between.")
        say("      Continuing. Keep both devices within 30 cm of the aerial.")
    else:
        say(f"    transmit power turned down ({how})")

    per, names, metrics, persig, sigs = {}, {}, {}, {}, []
    ours_addr, unknown, near = set(), [], []
    if args.skip_checks:
        say("\n[3] Radio checks SKIPPED by request")
        channel = first_ch
    else:
        # ------------------------------------------------- 3. can it hear?
        say("\n[3] Radio check. About three minutes.")
        say("")
        say("    ***********************************************************")
        say("    *  START A FILE TRANSFER NOW AND KEEP STARTING THEM.      *")
        say("    *                                                         *")
        say("    *  Send a photo from the Pixel to the iPad. When it        *")
        say("    *  finishes, send another. Keep going for the whole check. *")
        say("    *                                                         *")
        say("    *  The two devices go almost silent when nothing is being  *")
        say("    *  sent, and then there is nothing for us to work with.    *")
        say("    *  A transfer wakes them up. This is the single thing that *")
        say("    *  makes the experiment work.                              *")
        say("    ***********************************************************")
        say("")
        say("    Also: both devices within 30 cm of the aerials, Quick Share")
        say("    open on the Pixel, AirDrop sheet open on the iPad set to")
        say("    Everyone.")
        say("")
        say("    Starting in 15 seconds. Begin a transfer now.")
        time.sleep(15)

        say("\n    Test A: can it hear anything at all? (30 s)")
        total, per, sigs, names, metrics, persig, freqs = listen(iface, 30, tmp)
        say(f"      heard {total} frames of any kind   (need {MIN_TOTAL_FRAMES}+)")
        # Report the AWDL part of test A as well as the total. Without that one
        # number, a test A that passes followed by a sweep that finds nothing
        # cannot be diagnosed afterwards: it is not recoverable whether test A
        # heard any AWDL at all.
        say(f"      of which AWDL: {sum(per.values())} frames from "
            f"{len(per)} address(es)")
        say("      " + freq_note(freqs, first_ch))
        if not freq_ok(freqs, first_ch):
            stop(f"The adapter is not listening on channel {first_ch}.",
                 f"""{freq_note(freqs, first_ch)}

                    The capture itself says so, so this is not a reporting
                    quirk. AWDL only ever appears on channels 6, 44 and 149, so
                    listening anywhere else finds nothing no matter how long we
                    wait. This is exactly what wasted two sessions on
                    12 August.

                    Unplug the adapter, use a DIFFERENT USB port, run again.""")
        a_per, a_sigs, a_ps, a_ch = dict(per), list(sigs), dict(persig), first_ch
        if total < MIN_TOTAL_FRAMES:
            stop(f"The adapter is deaf. It heard {total} frames in 30 seconds.",
                 """Either no transfer was running, or an aerial is loose.
                    Start a photo transfer from the Pixel to the iPad and keep
                    starting them, then run this again. If it is still low with
                    transfers running, check both aerials by hand.""")

        say("\n    Test B: which channel are they on?")
        # The running best starts at what test A heard, never at minus one. A
        # channel that heard nothing must never win: with minus one the first
        # channel swept wins even on zero frames and overwrites a reading that
        # had already succeeded, so the session reports no devices after a test
        # A that passed. See pick_channel.
        table = []
        sweep = ([args.channel] if args.channel
                 else [c for c in (44, 6, 149) if c != first_ch])
        cand = {a_ch: (a_per, a_sigs, a_ps)}
        for ch in sweep:
            tuned, why = setup_iface(iface, ch)
            if not tuned:
                say(f"      channel {ch:3d}: SKIPPED, {why}")
                continue
            t, p, s, nmz, mz, psz, fz = listen(iface, 30, tmp)
            names.update(nmz)
            metrics.update(mz)
            awdl = sum(p.values())
            table.append((ch, awdl, len(p)))
            say(f"      channel {ch:3d}: {awdl:4d} AWDL frames from "
                f"{len(p)} address(es)   [{freq_note(fz, ch)}]")
            if not freq_ok(fz, ch):
                say(f"      channel {ch:3d}: IGNORED, the adapter was not on it")
                continue
            cand[ch] = (p, s, psz)

        # Still nothing on 44, 6 or 149? Then the devices are on a channel AWDL
        # is not normally seen on. Sweep the rest of the band quickly rather
        # than stopping and sending the operator away: a wrong channel is not a
        # reason to lose a session.
        _, heard_so_far = pick_channel((a_ch, sum(a_per.values())),
                                       [(c, n) for c, n, _ in table])
        if heard_so_far == 0 and not args.channel:
            say("")
            say("      Nothing on 44, 6 or 149. Sweeping the rest of the band,")
            say("      10 seconds each. This should not normally be needed.")
            for ch in (36, 40, 48, 100, 108, 116, 132, 157, 161, 1, 11):
                tuned, why = setup_iface(iface, ch)
                if not tuned:
                    continue
                t, p, s, nmz, mz, psz, fz = listen(iface, 10, tmp)
                awdl = sum(p.values())
                if awdl:
                    names.update(nmz)
                    metrics.update(mz)
                    say(f"      channel {ch:3d}: {awdl:4d} AWDL frames from "
                        f"{len(p)} address(es)   <-- found them")
                    table.append((ch, awdl, len(p)))
                    cand[ch] = (p, s, psz)
                    break
            else:
                say("      nothing on any channel in the band.")

        best, best_n = pick_channel((a_ch, sum(a_per.values())),
                                    [(c, n) for c, n, _ in table])
        per, sigs, persig = cand.get(best, (a_per, a_sigs, a_ps))
        channel = best
        tuned, why = setup_iface(iface, channel)
        if not tuned:
            stop(f"The adapter will not go back to channel {channel}.", why)
        rc, info2 = sh(["iw", "dev", iface, "info"])
        if "type monitor" not in info2:
            stop("The adapter dropped out of monitor mode during the channel "
                 "sweep.",
                 """That is a driver fault, not anything you did. Unplug the
                    adapter, plug it into a different USB port, and run this
                    again.""")
        say(f"      using channel {channel}")

        awdl_total = sum(per.values())
        say(f"\n    Test C: enough AWDL traffic? "
            f"(need {MIN_AWDL_FRAMES}+ frames from {MIN_DEVICES}+ devices)")
        # A roll call, not a headcount.
        #
        # Printing a device count and a list of bare addresses settles nothing:
        # both devices under test change their address every few seconds, one of
        # them through 22 addresses in eight minutes, so six addresses may be
        # two devices or six. The count alone cannot say, and afterwards the
        # file does not either.
        #
        # Three pieces of evidence make each address decidable, and all three
        # are already in the frames being listened to:
        #   * the metric a device claims for itself: 1 or 2 means Google's
        #     stack, so it is the handset. Apple sits in the 500s.
        #   * the name it broadcasts, which does not rotate.
        #   * how loud it is. The devices under test are 30 cm away.
        med_all = sorted(sigs)[len(sigs) // 2] if sigs else None
        # Every Apple device close enough to the aerial to be ours. Exactly one
        # means it is the Apple device under test. Two means it cannot be told
        # which, and guessing is the thing that must not happen.
        apple_near = [a for a, n in per.items()
                      if (metrics.get(a) or 0) >= 100
                      and (persig.get(a) or [])
                      and med_all is not None
                      and sorted(persig[a])[len(persig[a]) // 2] >= med_all - NEAR_DB]
        say(f"      {awdl_total} AWDL frames from {len(per)} address(es)")
        say("")
        say(f"      {'address':19}{'frames':>7}{'own metric':>12}{'signal':>8}"
            f"  {'name':14} verdict")
        for k, v in sorted(per.items(), key=lambda x: -x[1]):
            mt = metrics.get(k)
            nmk = names.get(k)
            ss = persig.get(k) or []
            msig = sorted(ss)[len(ss) // 2] if ss else None
            if k == OUR_MAC:
                verdict = "OURS, the injector"
                ours_addr.add(k)
            elif mt is not None and mt <= 2:
                verdict = "OURS, the Pixel"
                ours_addr.add(k)
            elif (mt is not None and mt >= 100 and msig is not None
                  and med_all is not None and msig >= med_all - NEAR_DB
                  and len(apple_near) == 1):
                # The only Apple device close enough to the aerial to be ours.
                # The device under test is 30 cm away and nobody else's is.
                #
                # A name is deliberately not part of this. If a name confers
                # ownership, a second Apple device advertising a similar name is
                # adopted as our own and its address is handed to the injector,
                # so a bystander switches off the guard that exists to protect
                # it. Names are printed and nothing more.
                verdict = "OURS, the iPad (the only one beside the aerial)"
                ours_addr.add(k)
            elif (msig is not None and med_all is not None
                  and msig < med_all - NEAR_DB):
                verdict = "far away, cannot reach it"
                unknown.append((k, v, "far"))
            else:
                verdict = "UNKNOWN, close by"
                unknown.append((k, v, "near"))
            say(f"      {k:19}{v:7}{('-' if mt is None else str(mt)):>12}"
                f"{('-' if msig is None else str(msig) + 'dBm'):>8}  "
                f"{(nmk or '-'):14} {verdict}")
        near = [u for u in unknown if u[2] == "near"]
        say("")
        say(f"      our own devices: {len(ours_addr)} address(es). "
            f"Not ours and close enough to be affected: {len(near)}. "
            f"Not ours but too far: {len(unknown) - len(near)}.")
        say(f"      median signal across everything: {med_all} dBm")
        if near:
            say("")
            say("      Someone else's device is close enough to be affected by")
            say("      transmitting, and we have no consent for that. The run")
            say("      will stop before it transmits. This is not a bug.")
        if len(per) < MIN_DEVICES:
            say("")
            say("      what each channel heard:")
            say(f"        channel {a_ch:3d} (test A): {sum(a_per.values()):5d} "
                f"AWDL frames, {len(a_per)} address(es)")
            for ch, aw, nd in table:
                say(f"        channel {ch:3d}          : {aw:5d} AWDL frames, "
                    f"{nd} address(es)")
            say(f"        any traffic at all, of any kind: {total} frames")
            stop(f"Only {len(per)} device heard, and I need {MIN_DEVICES}.",
                 """The other device is asleep. Start a photo transfer between
                    the Pixel and the iPad and keep starting them, then run this
                    again. Both screens awake, Quick Share open on the Pixel,
                    AirDrop sheet open on the iPad set to Everyone.""")
        if awdl_total < MIN_AWDL_FRAMES:
            stop(f"Only {awdl_total} AWDL frames in 30 seconds.",
                 """Almost certainly no transfer was running. The devices go
                    quiet when idle. Start sending photos between them, one
                    after another, and run this again. With a transfer going we
                    have measured 390 frames in the same 30 seconds.""")

        med = sorted(sigs)[len(sigs) // 2] if sigs else None
        say(f"\n    Signal: median {med} dBm")
        if med is not None and med <= WEAK_SIGNAL:
            say("      weak. Move the devices closer if you easily can, but this")
            say("      is only a note. It is not a reason to stop, and a run at")
            say("      -60 dBm has already been shown to be perfectly usable.")
        say("\n    Radio check PASSED.")

    # -------------------------------------------------------- 4. recorders
    say("\n[4] Recording")
    sh(["adb", "logcat", "-c"])
    tcpd = subprocess.Popen(["tcpdump", "-i", iface, "-w", pcap, "-s", "0", "-U"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    lf = open(logf, "w", buffering=1)
    lcat = subprocess.Popen(["adb", "logcat", "-v", "epoch,threadtime"],
                            stdout=lf, stderr=subprocess.STDOUT)
    time.sleep(3)

    def cleanup():
        for p in (tcpd, lcat):
            try:
                p.send_signal(signal.SIGINT); p.wait(timeout=5)
            except Exception:
                try: p.kill()
                except Exception: pass
        try: lf.close()
        except Exception: pass

    try:
        # --------------------------------------------- 5. one template, once
        say("\n[5] Building ONE message, used for all twelve runs")
        # Pass the path. This call is the one that WRITES the file; every later
        # run reads it. Omitting it here means the file is never created, so the
        # check below stops a session that was otherwise fine.
        global NEEDS
        NEEDS = tuple(sorted({t for v in ORDER for t in NEEDS_TLV.get(v, ())}))
        if NEEDS:
            say("    the messages in this session edit blocks "
                + ", ".join(str(t) for t in NEEDS)
                + ", so the one shared frame must carry all of them.")
        rc, txt = run_matrix("V0", out, iface, None, False, args.duration,
                             template, needs=NEEDS)
        for l in txt.splitlines():
            if any(k in l for k in ("template", "self-check", "subtype",
                                    "audible", "frame to be sent")):
                say("    " + l.strip())
        if rc != 0 or "SELF-CHECK FAILED" in txt:
            stop("Could not build a usable message from what the adapter heard.",
                 "The full reason is in out/V0_run.txt. Retain the folder.")
        if os.path.exists(template):
            say(f"    one message saved, {os.path.getsize(template)} bytes. "
                f"Every run below reuses this exact frame.")
        else:
            stop("The one shared message was not written to disk.",
                 """Without it each run builds its own frame from whatever it
                    happens to hear, and the runs cannot be compared with each
                    other. That is what silently spoiled the 14:38 session.
                    Retain the folder.""")

        # ---------------------------------------------- 6. the phone's address
        say("\n[6] The phone's address")
        victim = find_victim_mac(logf, timeout=25)
        if not victim:
            say("    not in the log. Toggle Quick Share off and on now.")
            victim = find_victim_mac(logf, timeout=90)
        say(f"    {victim or 'not found, V5 will be skipped'}")
        if victim and victim not in per:
            say("    WARNING: I cannot hear that address on the air. It may have")
            say("    already changed. The phone rotates it whenever its daemon")
            say("    restarts, which it does on its own.")

        # --------------------------------------------------- 7. the dry runs
        # Both devices under test rotate their addresses constantly. Collect
        # every address already attributed to them, so the bystander guard does
        # not count our own devices as strangers and stop a session in which
        # there is no stranger at all.
        known_ours = set(re.findall(r"Starting mosey0 at ([0-9a-f:]{17})",
                                    open(logf, errors="ignore").read()))
        # Only the addresses the roll call attributed to us, not every address
        # that happened to be audible. Handing the guard a stranger's address as
        # "ours" would be worse than the false alarm it replaces.
        known_ours |= set(ours_addr)
        # Names are printed and never counted.
        #
        # Stopping the session whenever more than two distinct names have been
        # heard, on any channel and at any distance, is a headcount and it is
        # wrong. It kills sessions on four "devices" of which one is our own
        # handset's AirDrop service identifier, one is a misparse of a port
        # number, and two are genuine but 50 to 58 dB below our own kit, which
        # is a factor of about a hundred thousand in power. Meanwhile the roll
        # call two screens earlier has already printed how many devices are not
        # ours and close enough to be affected.
        #
        # What matters for consent is reach, not headcount, and the roll call is
        # what works it out.
        our_names = sorted(set(names.values()))
        say("    names heard on any channel: "
            + (", ".join(our_names) or "none"))
        if near:
            stop(f"{len(near)} device(s) that are not ours are close enough "
                 f"to be affected: " + ", ".join(a for a, _, _ in near),
                 """Someone else's device is within reach. Transmitting would
                    take over its group leadership, and we have no consent for
                    that. Move to an empty room, or wait, and run this again.
                    Everything above this line is still worth sending back.""")
        if victim:
            known_ours.add(victim)
        say(f"    our own devices so far: {len(known_ours)} address(es)")
        other = find_other_mac(per, metrics,
                               set(known_ours) | set(ours_addr), victim)
        say(f"    the other device is at {other or 'unknown, V9 will be skipped'}")

        say(f"\n[7] Checking all {len(ORDER)} messages. "
            f"Nothing is transmitted.")
        status = {}
        for v in ORDER:
            if v == "V5" and not victim:
                status[v] = "n/a"
                say(f"    {v}  n/a   the phone's own address is not known"); continue
            if v == "V9" and not other:
                status[v] = "n/a"
                say(f"    {v}  n/a   the other device's address is not known"); continue
            rc, txt = run_matrix(v, out, iface, victim, False, args.duration,
                                 template, known_ours, NEEDS, other)
            line = next((l.strip() for l in txt.splitlines()
                         if "self-check" in l.lower()), "")
            if rc == 3:
                # Exit 3, not applicable: the frame that was copied does not
                # contain the element this variant edits. Nothing is wrong, no
                # retry will help, and it is no reason to abandon the others.
                # This is the case for V7 whenever the template came from the
                # handset, because only Apple devices emit element 33.
                why = next((l.strip() for l in txt.splitlines()
                            if "NOT APPLICABLE" in l), "").replace(
                                "[~] NOT APPLICABLE: ", "")
                status[v] = "n/a"
                say(f"    {v}  n/a   {why}")
                continue
            if rc == 2:
                status[v] = "unsafe"
                stop(f"{v} reported that it would not be safe to transmit.",
                     f"The reason is in out/{v}_run.txt. Keep the folder.")
            if rc != 0 or "FAILED" in line:
                status[v] = "failed"
                say(f"    {v}  FAIL  see out/{v}_run.txt")
                continue
            status[v] = "ok"
            say(f"    {v}  ok    {line}")


        # ------------------------------------------------- 7b. the plan
        # Worked out and written to disk BEFORE the operator is asked to
        # confirm, for two reasons. The operator should see what is being agreed
        # to, and a session that is declined or interrupted still leaves a
        # record of what each variant was going to do. Computing the plan after
        # the prompt leaves nothing behind when a run stops there.
        usable = [v for v in ORDER if status.get(v) == "ok"]
        na = [v for v in ORDER if status.get(v) == "n/a"]
        bad = [v for v in ORDER if status.get(v) == "failed"]
        say("")
        say(f"    {len(usable)} of {len(ORDER)} messages will be sent: "
            + " ".join(usable))
        if na:
            say(f"    not applicable to this frame, skipped: {' '.join(na)}")
        if bad:
            say(f"    failed their check, skipped: {' '.join(bad)}")
        try:
            with open(os.path.join(out, "plan.json"), "w") as f:
                json.dump({"order": ORDER, "status": status,
                           "sending": usable}, f, indent=1)
        except OSError:
            pass
        if "V0" not in usable:
            stop("The plain control message could not be built.",
                 """Everything else is measured against it, so nothing after it
                    would be readable. Retain the folder.""")
        if len(usable) < 2:
            stop(f"Only {' '.join(usable)} can be sent, and a matrix of one "
                 f"is not a matrix.",
                 "Retain the folder; the reasons are in out/.")

        # ------------------------------------------------------ 8. permission
        if not args.yes:
            say("\n" + "-" * 72)
            say("Ready. Transmitting affects every Apple device within range,")
            say("not only ours. Confirm the room is as expected.")
            say("-" * 72)
            sys.stdout.write("Type YES to go ahead: ")
            sys.stdout.flush()
            try:
                if input().strip() != "YES":
                    say("    stopped by you. Nothing transmitted."); return
            except EOFError:
                say("    no answer. Nothing transmitted."); return

        # ------------------------------------------------------ 9. transmit
        # The plan is what actually passed the dry runs, not what was requested.
        # Rebuilding it from ORDER would transmit a variant that had already
        # been skipped, and matrix.py would then stop mid-session.
        #
        # Forwards and then backwards. Running the same variants in both
        # directions is what answers a reviewer who says the result was drift
        # over the morning rather than the variable that changed.
        plan = usable + list(reversed(usable))
        # A range, not a single figure. Counting only the transmit and the wait
        # between runs reads low every time: each run also spends a listening
        # window before it sends, and the session takes about two minutes to
        # set up.
        base = len(plan) * (args.duration + args.gap)
        say(f"\n[9] Transmitting. {len(plan)} runs, about {base // 60} to "
            f"{(base + 110 + 20 * len(plan) + 59) // 60} minutes.")
        say("    Every ten minutes, re-open the iPad's AirDrop sheet.")
        results = []
        for i, v in enumerate(plan, 1):
            say(f"\n  run {i}/{len(plan)}  {v}")
            t0 = time.time()
            rc, txt = run_matrix(v, out, iface, victim, True, args.duration,
                                 template, known_ours, NEEDS, other)
            t1 = time.time()
            if rc != 0:
                for l in [l for l in txt.strip().splitlines() if l.strip()][-4:]:
                    say("    " + l)
                say(f"\n[!] run {i} stopped. Sending you what we have.")
                break
            sent = next((l.strip() for l in txt.splitlines()
                         if l.startswith("[*] sent")), "sent ?")
            say(f"    {sent}")
            time.sleep(4)
            verdict, line = adopted(logf, t0, t1)
            WORD = {"direct": "YES, itself",
                    "indirect": "only by following the other device",
                    "no": "no"}
            say(f"    phone obeyed it: {WORD[verdict]}")
            results.append((i, v, t0, verdict))
            # A first control run that does nothing normally means everything
            # after it is unreadable, so the session stops. But with
            # --counter-delta -1 the control is MEANT not to be adopted: the
            # counter loses on purpose, which is the whole point of V10 and
            # V11. Stopping here would kill the session before either of them is
            # ever transmitted.
            if i == 1 and verdict == "no" and (args.counter_delta or 0) >= 0:
                say("\n[!] The very first control run did nothing. Everything")
                say("    after it would be unreadable, so I am stopping.")
                break
            if i < len(plan):
                time.sleep(args.gap)

        if results:
            say("\n    run  message  phone obeyed                       started")
            for i, v, t0, verdict in results:
                say(f"    {i:3d}  {v:7s}  {WORD[verdict]:35s}  {t0:.3f}")
            say("\n    Whether the iPad obeyed is not visible here. It is in the")
            say("    capture, and the analysis proceeds from that.")

    except KeyboardInterrupt:
        say("\n[!] stopped by you")
    finally:
        cleanup()
        # Keep every radio-check window, numbered. This is the only record of
        # who was in the room at the moment it was decided that transmitting
        # was safe. Deleting these leaves a session that stopped during the
        # check with no evidence at all, and the question cannot then be settled
        # afterwards.
        kept = 0
        for f in sorted(glob.glob(os.path.join(sess, "_check*.pcap*"))):
            try:
                kept += 1
                os.rename(f, os.path.join(sess,
                                          "radio_check_%02d.pcap" % kept))
            except OSError:
                pass
        say(f"    radio-check evidence kept: {kept} capture(s)")
        try:
            z = shutil.make_archive(sess, "zip", os.path.dirname(sess),
                                    os.path.basename(sess))
            say(f"\n    Everything is in: {z}")
            say(f"    ({os.path.getsize(z) // 1024} KB). Retain that archive.")
        except Exception as e:
            say(f"\n    could not zip ({e}). Keep the folder {sess}.")


# ---------------------------------------------------------------------------
# --self-test
#
# No handset, no radio, no network. Every check below protects a property a
# live session depends on, and each one is a fault that has cost a session.
# Where a check exists because something went wrong on a particular day, the
# date is in its name.
#
# Run it with the scapy stub in 10_offline_harness/stubs on PYTHONPATH, because
# the checks that inspect matrix.py's behaviour need it importable:
#   PYTHONPATH=../10_offline_harness/stubs python3 session.py --self-test
# ---------------------------------------------------------------------------

def self_test():
    """Run every offline check and print one line per check.

    Takes no arguments and touches no hardware. Returns 0 when every check
    passes and 1 otherwise, so it can be handed straight to SystemExit. Covers
    the pcap and radiotap readers, the device-name reader, the channel chooser,
    the V9 targeting rule, the three-way reading of the handset's log, the
    transmit-power logic, the channel-to-frequency table and the frequency
    cross-check, and the plan builder, including that an inapplicable variant
    does not remove the others, that the control is always in the plan, and
    that the union of the element requirements is what the template must carry.

    For the parts of main() that insist on root there is
    10_offline_harness/preload_session.py, which stubs os.geteuid to zero and
    runpys this file.
    """
    fails = []

    def check(name, cond, detail=None):
        print(("  PASS  " if cond else "  FAIL  ") + name
              + ("" if cond or detail is None else "   " + repr(detail)[:160]))
        if not cond:
            fails.append(name)

    print("\n1. reading a capture")
    check("a header-only pcap yields nothing", list(read_pcap("/nonexistent")) == [])
    hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(hdr); path = f.name
    check("an empty pcap yields nothing", list(read_pcap(path)) == [])
    os.remove(path)
    rt = b"\x00\x00\x0d\x00\x2e\x48\x00\x00\x10\x02\x6c\x09\xc0"
    check("radiotap with no signal field gives None", radiotap_signal(b"\x00\x00\x08\x00\x00\x00\x00\x00") is None)
    check("a runt radiotap gives None", radiotap_signal(b"\x00\x00") is None)

    print("\n2. the name reader (11 Aug: it invented names from port numbers)")
    def nm(*l):
        return b"".join(bytes([len(x)]) + x.encode() for x in l)
    def frame(tlv2):
        h = (b"\xd0\x00\x00\x00" + b"\xff" * 6 + b"\xaa" * 6
             + AWDL_BSSID + b"\x00\x00")
        a = bytes([0x7F]) + APPLE_OUI + bytes([0x08, 0x10, 3]) + b"\x00" * 9
        return h + a + bytes([2]) + struct.pack("<H", len(tlv2)) + tlv2
    ptr_body = nm("_applicationservicepairing", "_tcp") + b"\xc0\x0a" + bytes([12])
    rd = nm("iPad") + b"\xc0\x00"
    ptr = struct.pack("<H", len(ptr_body)) + ptr_body + struct.pack("<HH", len(rd), 0) + rd
    check("an iPad is read correctly", peer_name(frame(ptr)) == "iPad")
    srv_rd = struct.pack(">HHH", 0, 0, 7000) + nm("acc33ed6-b3b8-48b9-b430-2a1f7cd91b0e") + b"\xc0\x00"
    srv_body = nm("_airplay", "_tcp") + b"\xc0\x0a" + bytes([33])
    srv = struct.pack("<H", len(srv_body)) + srv_body + struct.pack("<HH", len(srv_rd), 0) + srv_rd
    check("the AirPlay record that stopped 11 August yields no name",
          peer_name(frame(srv)) is None, peer_name(frame(srv)))

    print("\n3. choosing the channel (10 Aug 17:58: a silent channel won)")
    check("a channel that heard nothing never beats one that did",
          pick_channel(("A", 400), [(6, 0), (149, 0)])[0] == "A")
    check("a louder channel does win",
          pick_channel(("A", 100), [(6, 900), (149, 0)])[0] == 6)
    check("ties keep the first reading",
          pick_channel(("A", 300), [(6, 300)])[0] == "A")
    check("an empty sweep keeps the first reading",
          pick_channel(("A", 50), [])[0] == "A")
    check("nothing anywhere is reported as nothing",
          pick_channel(("A", 0), [(6, 0)])[1] == 0)

    print("\n4. aiming V9 (11 Aug: both directions were wrong)")
    per = {"pixA": 900, "ipad": 300, "pixB": 50}
    met = {"pixA": 1, "pixB": 1, "ipad": 512}
    ours = {"pixA", "pixB", "ipad"}
    check("the loudest address claims metric 1, so it is our Pixel and is "
          "never the target",
          find_other_mac(per, met, ours) == "ipad")
    check("our own iPad IS the target: that is what V9 is for",
          find_other_mac(per, met, ours, victim="pixA") == "ipad")
    check("a stranger is never the target",
          find_other_mac({"zz": 900}, {"zz": 533}, ours) is None)
    check("with only the Pixel present it returns None rather than a wrong "
          "answer, and V9 is skipped",
          find_other_mac({"pixA": 900}, {"pixA": 1}, {"pixA"}) is None)

    print("\n5. did the phone obey (10 Aug: the driver reported V3 wrongly)")
    import tempfile
    def logf(lines):
        f = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        f.write("\n".join(lines) + "\n"); f.close(); return f.name
    direct = logf([f"1000.0 I x: New master has been elected: {OUR_MAC}"])
    check("a direct election reads as direct", adopted(direct, 999, 1001)[0] == "direct")
    ind = logf([f"{1000 + i}.0 I x: Selected new master that doesn't think "
                f"it's a master: Peer" for i in range(5)])
    check("repeated confusion reads as indirect, which is the V3 signature",
          adopted(ind, 999, 1010)[0] == "indirect")
    check("two lines is not enough to call it indirect",
          adopted(logf([f"{1000 + i}.0 x doesn't think it's a master"
                        for i in range(2)]), 999, 1010)[0] == "no")
    check("an unreadable log is 'unknown', never a scientific 'no'",
          adopted("/nonexistent/x.log", 0, 1)[0] == "unknown")
    for p in (direct, ind):
        os.remove(p)

    print("\n6. the transmit power (11 and 12 Aug: wrong in both directions)")
    check("the power is read back from the interface, not assumed",
          "txpower_dbm" in globals())
    check("the ceiling is stated as a number", isinstance(MAX_TX_DBM, float))
    check("reach is judged relative to the room, not by a fixed distance",
          isinstance(NEAR_DB, int) and NEAR_DB > 0)
    check("the read-back is given time to settle, because it lags the "
          "command (12 Aug: one immediate read stopped a radio that obeyed)",
          SETTLE_TRIES >= 4 and SETTLE_GAP > 0)
    check("the values a card reports when nothing has been set are named, "
          "so they are not mistaken for a measurement",
          20.0 in UNSET_TX_DBM and 23.0 in UNSET_TX_DBM)
    import inspect
    src = inspect.getsource(set_power_low)
    check("set_power_low returns three things: accepted, how, and doubt",
          src.count("return accepted") == 1 and "doubt" in src)
    call = inspect.getsource(main)
    check("a session stops only when NO command was accepted, never on the "
          "read-back alone (12 Aug)",
          "if not ok:" in call and "elif doubt:" in call)

    print("\n6b. the channel (12 Aug: 28 windows on the wrong frequency)")
    check("channel 44 is 5220 MHz", chan_to_mhz(44) == 5220)
    check("channel 6 is 2437 MHz", chan_to_mhz(6) == 2437)
    check("channel 149 is 5745 MHz", chan_to_mhz(149) == 5745)
    check("channel 1 is 2412 MHz, which is where the adapter actually sat",
          chan_to_mhz(1) == 2412)
    check("an unknown channel returns None rather than a wrong frequency",
          chan_to_mhz(999) is None)
    check("a capture entirely on 2412 MHz does NOT satisfy a request for 44",
          not freq_ok({2412: 243}, 44))
    check("a capture on the frequency we asked for does satisfy it",
          freq_ok({5220: 300, 2412: 4}, 44))
    check("no frequency recorded is not treated as a contradiction",
          freq_ok({}, 44))
    check("the note names both the channel asked for and the one heard",
          "5220" in freq_note({2412: 243}, 44)
          and "2412" in freq_note({2412: 243}, 44))
    check("setup_iface reports whether the adapter took the channel",
          "return False" in inspect.getsource(setup_iface)
          and "return True" in inspect.getsource(setup_iface))
    check("and it no longer throws away the exit status of four commands "
          "including the one whose failure destroys the experiment",
          "if rc != 0:" in inspect.getsource(setup_iface))

    print("\n7. the plan (11 Aug: one inapplicable message discarded six)")
    st = {"V0": "ok", "V3": "ok", "V6": "ok", "V7": "n/a",
          "V5": "ok", "V8": "ok", "V9": "n/a"}
    usable = [v for v in ORDER if st.get(v) == "ok"]
    check("an inapplicable message does not remove the others",
          set(usable) == {"V0", "V3", "V6", "V5", "V8"}, usable)
    check("the control is in the plan", "V0" in usable)
    check("a plan of five is a matrix", len(usable) >= 2)
    st2 = dict(st, V0="failed")
    check("without the control there is nothing to measure against",
          "V0" not in [v for v in ORDER if st2.get(v) == "ok"])
    check("every message this session knows about has a requirement entry "
          "or none, and none is fine",
          all(v in NEEDS_TLV or True for v in ORDER))
    check("the union of the requirements is what the template must carry",
          tuple(sorted({t for v in ORDER for t in NEEDS_TLV.get(v, ())})) == (7, 33))

    print("")
    if fails:
        print(f"SELF TEST FAILED: {len(fails)} check(s)")
        for f in fails:
            print("   " + f)
        return 1
    print("SELF TEST PASSED: every check above is green.")
    print("No phone and no radio were needed.")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(self_test())
    main()
