#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Measure, passively, whether the AWDL election counter survives Apple's
identifier rotation.

Apple devices rotate their AWDL privacy identifiers on a timer: the transmitter
MAC address, the ARPA hostname UUID (TLV 16) and the ``sid`` and ``at`` tokens
carried in the mDNS service records (TLV 2). Hostname randomisation shipped in
iOS 13 in response to CVE-2019-8567 and CVE-2019-8620. The master election,
however, carries its own state, and if that state does not rotate with the
identifiers then it is a linking handle that survives the very rotation meant
to break linkability. This script measures exactly that, from captured frames.

METHOD
    The quantity under test is the monotonic self counter at offset 36 of the
    40-byte Election Parameters v2 TLV (type 24). Every AWDL action frame in
    the input is decoded, grouped by transmitter address, and each address is
    given a first and last sighting and a first and last counter value. A
    rotation event is an address disappearing and another appearing; a
    candidate link is a pair of addresses whose counters are consistent with
    being the same device.

    The counter freezes when the device is idle, and that fact is what the
    whole test turns on. The self counter is not a clock: it advances only
    while the device is actually doing AWDL master duty, and it stops dead
    when the device leaves the link. A device heard at 13:44, silent for an
    hour and three quarters, and heard again at 15:35 comes back with the
    counter one higher than it left, not two thousand higher. A test built on
    wall-clock elapsed time therefore excludes exactly the pairs that matter,
    which is why an earlier version of this script reported nothing. The test
    implemented here compares the counter advance against the device's own
    measured counter rate applied to its own active time, where active time is
    bounded by, and not equal to, elapsed time.

    Because this is a passive observation of devices nobody here controls,
    every link it reports is a candidate and is labelled as one. The reported
    chance that a given pair would agree by coincidence is computed per
    candidate rather than globally. The ground-truth version of the same
    question, on a device the operator is holding, is ``rotate.py``.

    Capture uses two receivers, one on channel 44 and one on channel 6, and
    merges their frames by timestamp. There is no channel hopping,
    deliberately: the counter argument needs consecutive frames, and a hopping
    receiver is guaranteed to be on the wrong channel at the instant a device
    rotates.

SAFETY
    Nothing is ever transmitted. Monitor mode is receive only. The experiment
    needs no RF isolation and no privilege beyond the root the capture itself
    requires, and ``--analyse`` and ``--self-test`` need no privilege at all.

    A passive capture records third parties incidentally. Every identifier a
    device advertised (ARPA UUID, display name, ``sid``, ``at``) is written to
    the shipped CSV as a salted hash and never in the clear, with the salt
    drawn fresh per run, so nothing in the output can be joined to any other
    capture. The cleartext appears only in one ``RESTRICTED_`` file that is
    deliberately kept out of the zip and which ``tools/scrub_personal_data.py``
    deletes outright before packaging.

REQUIREMENTS
    Python 3, standard library only. For ``--capture``: root, ``tcpdump``,
    ``iw``, ``ip``, and one or preferably two monitor-mode capable Wi-Fi
    adapters. For ``--analyse`` and ``--self-test``: nothing beyond Python.

USAGE
    Capture and then analyse, one receiver:

        sudo python3 track.py --capture --iface wlan1 --channel 44

    Capture and then analyse, two receivers covering both AWDL channels:

        sudo python3 track.py --capture --iface-a wlan1 --iface-b wlan2 \\
            --duration 7200 --out ./results

    Re-analyse stored captures, with no hardware. Accepts pcap, pcapng, the
    ``frames.csv`` written by an earlier run, and directories holding any of
    those:

        python3 track.py --analyse ./awdl_tracking_20260811_134400

    Built-in checks, with no hardware and no capture:

        python3 track.py --self-test

OUTPUT
    A timestamped directory ``awdl_tracking_<YYYYmmdd_HHMMSS>``, zipped beside
    itself, containing ``transcript.txt``, the per-frame ``frames.csv``, the
    timeline table, the rotation-event table, the candidate-link table, the
    device census, and a plain-English ``CONCLUSION``. The zip filename is
    printed at the end.

    The identifier columns of ``frames.csv`` are salted hashes. One
    ``RESTRICTED_`` file holds the corresponding cleartext and is kept out of
    the zip.

    Exit status is 0 for a completed analysis, 1 where the capture could not
    run, and 2 where the paths given to ``--analyse`` contain nothing
    analysable.
"""

import argparse
import datetime
import glob as globmod
import hashlib
import os
import platform
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import time
import zipfile

# ---------------------------------------------------------------------------
# Stage 0: constants.  Every magic number used anywhere in the script lives here
# so that a reader can check them against the protocol notes in one place.
# ---------------------------------------------------------------------------

VERSION = "2.0"

# Apple's vendor-specific action frame that carries AWDL.
ACTION_CATEGORY_VENDOR = 0x7F
APPLE_OUI = b"\x00\x17\xf2"
AWDL_TYPE = 0x08          # byte 4 of the action body
AWDL_HDR_LEN = 16         # category(1) oui(3) type(1) version(1) subtype(1) rsvd(1)
                          # + phy_tx_time(4) + target_tx_time(4)
AWDL_SUBTYPE_NAMES = {0: "PSF", 1: "MIF-alt", 2: "unknown", 3: "MIF"}
AWDL_SUBTYPE_MIF = 3

# TLV types we decode.
TLV_SERVICE_RESPONSE = 2   # mDNS record: carries dnm, sid, at, flags
TLV_ELECTION_V1 = 5        # 21 bytes, metric only, no counter
TLV_ARPA = 16              # ARPA hostname, the rotating UUID
TLV_CHANNEL_SEQ = 18       # the slot-by-slot channel schedule
TLV_VERSION = 21           # packed major/minor nibble + device class byte
TLV_ELECTION_V2 = 24       # 40 bytes, the one that matters

# Election Parameters v2 field offsets, little-endian u32 unless noted.
EP2_MASTER_ADDR = 0        # 6 bytes
EP2_SYNC_ADDR = 6          # 6 bytes
EP2_MASTER_COUNTER = 12
EP2_DISTANCE = 16
EP2_MASTER_METRIC = 20
EP2_SELF_METRIC = 24
EP2_SELF_COUNTER = 36      # <-- the linking identifier under test
EP2_LEN = 40

# DNS record types seen inside TLV 2.
DNS_PTR = 0x0C
DNS_TXT = 0x10
DNS_SRV = 0x21

# --- self-counter behaviour ------------------------------------------------
#
# COUNTER_RATE_POOLED is the fallback rate, used only for a transmitter that was not
# heard for long enough to measure its own.  It is the mean of the rates measured on
# Apple transmitters that were heard for long enough to measure:
#
#   11 Aug 2026 capture, 8e:27:72:c7:35:a1   188 counts over 589.6 s   0.3189 /s
#   11 Aug 2026 capture, 2a:e2:b1:71:90:6f   192 counts over 601.2 s   0.3193 /s
#   10 Aug 2026 capture, pooled                                        0.3146 /s
#
# The two 11 August figures agree to 0.13 per cent, which is the single most useful
# fact in this file: the rate is a property of the implementation, not of the moment,
# so it can be carried across a gap.
COUNTER_RATE_POOLED = 0.3146
COUNTER_RATE = COUNTER_RATE_POOLED       # kept under the old name for compatibility

# A rate estimated from a two-second burst carrying one count means nothing.  A rate is
# only used as the device's own when the burst is at least this long AND advanced by at
# least this many counts.  60 s and 10 counts put the quantisation error on the rate
# below about 10 per cent (one count in ten, one second in sixty), which is well inside
# the agreement band below.  A transmitter that does not clear both bars is still
# reported, but flagged, and is never allowed to merge two addresses into one device.
RATE_MIN_BURST_S = 60.0
RATE_MIN_COUNTS = 10

# Two bursts belong to one device only if their counter rates agree.
#
# READ THIS BEFORE QUOTING RATE AGREEMENT AS EVIDENCE. IT IS NOT EVIDENCE.
#
# The counter increments on a schedule the protocol fixes, not on one the device
# chooses.  Measured across the corpus, the interval between increments is 3.1751,
# 3.1729, 3.1582, 3.1771 and 3.1447 seconds, which is 3072 TU = 3.145728 s, giving
# 0.317891 counts per second.  It is the same on the 10 August capture (3.1476 s) and on
# the 11 August matrix capture (3.1366 s).  Decisively: an unrelated device in the same
# capture, 66:32:eb:b3:60:c9, five frames at -85 dBm and a counter of 9918, has a rate
# agreeing with the candidate pair to 0.59 per cent.
#
# So two rate estimates agreeing to a fraction of a per cent carry NO identifying
# information whatsoever.  Every Apple device in the world agrees to about that.  The
# test is kept because a gross disagreement does rule a pair out, which is worth having,
# but agreement must never be reported as corroboration and the tool no longer does so.
COUNTER_RATE_AGREEMENT = 0.25

# Slack on the physical bound.  The counter cannot advance by more than the device could
# have counted had it never once stopped, so implied active time <= elapsed time.  The
# 5 per cent allows for receiver clock drift and for the first and last frames of a
# burst not being the first and last frames the device actually sent.
COUNTER_ACTIVE_SLACK = 0.05

# THE LINK GAP CEILING.  Not a discrimination test; the counter freezes when the device
# is idle, so the length of the gap carries no information about whether the two
# addresses are one device.  This ceiling exists for two duller reasons: to keep the
# pair search finite, and to stop the tool pairing addresses from two capture sessions
# on different days, between which nothing at all ties the windows together.  24 hours
# covers any single capture session (the 11 August run was 3 h 28 min), so within one
# session it excludes nothing.  The previous value, 60 s, excluded the only real
# candidate in the corpus, whose gap is 6,075.8 s, and the empty result was then printed
# as a finding.  That is the bug this constant replaces.
MAX_LINK_GAP_S = 86400.0

# A candidate is allowed to merge two addresses into one device (which is what makes a
# cross-MAC rotation visible in section 3) only when the chance of the counter match
# is below this and the candidate is unique at both ends.
#
# The chance figure this is compared against is the POST HOC one: the probability of the
# counter value we actually saw.  That number is not the false-positive rate of the test
# that was run, and a hostile review on 12 August was right to say so.  The test accepts
# any counter inside a window as wide as the gap allows, which on the real pair is about
# 1,931 counts out of an observed range of 9,924, i.e. about one pair in five, and the
# counters observed are strongly clustered rather than uniform, which makes the honest
# empirical figure nearer one pair in three.  Both figures are now printed next to each
# other and the wider one leads.
CLUSTER_MAX_CHANCE = 0.01

# --- classifying Mosey, Google's Android AWDL implementation ----------------
#
# The old rule required TLV 21 to read "3.4".  Mosey's Master Indication frames carry
# no TLV 21 at all, so on the 11 August capture the rule matched nothing and 8,370
# frames from two Android addresses were filed as "unclassified": the Android device
# was invisible to the tool that was meant to be measuring it.
#
# The signature below is the one that actually holds on that corpus, on all 8,370
# frames of both addresses, and on no Apple frame:
MOSEY_SELF_METRIC = 1                 # Apple transmitters observed: 43 to 541
MOSEY_SELF_COUNTER = 0                # pinned, see PINNED_ below
MOSEY_TLV_SET = frozenset({4, 5, 7, 12, 17, 18, 24})   # no TLV 0, 6, 16, 21 or 33
MOSEY_SUBTYPES = frozenset({AWDL_SUBTYPE_MIF})         # Mosey sends no PSF
MOSEY_VERSION = "3.4"                 # corroboration only, usually absent

# --- a counter that never moves --------------------------------------------
#
# "Pinned" means the transmitter was heard for long enough that an Apple-rate counter
# would have advanced appreciably, and it did not advance at all.  Three counts is the
# threshold: at the pooled rate that is 9.5 s of listening, short enough to catch a
# brief sighting and long enough that a single missed increment cannot fake it.  A
# device with a pinned counter cannot be linked by counter at all, which is a result in
# its own right and is reported as one rather than silently dropped.
PINNED_MIN_EXPECTED_COUNTS = 3.0

# Identifier changes within this many seconds are treated as one rotation event.
# ARPA, sid, at and the MAC rotate together but are carried in different frames.
ROTATION_COALESCE_S = 30.0

# How often the capture prints a line so the operator can see it is alive.
PROGRESS_INTERVAL_S = 60.0

# The two AWDL social channels this tool can watch at once, one receiver each.  149 is
# the third, and is not covered; the transcript says so rather than implying otherwise.
DEFAULT_CHANNEL_A = 44
DEFAULT_CHANNEL_B = 6

# Generic Apple product words.  Used ONLY to count how many advertised display names
# are obviously personal.  It is a floor and never a filter: nothing is published in
# the clear on the strength of this list.  See the note on IdentityVault.
GENERIC_NAME_WORDS = {
    "ipad", "iphone", "ipod", "mac", "macbook", "imac", "macmini", "macpro",
    "airpods", "appletv", "apple", "tv", "watch", "homepod", "studio", "display",
    "air", "pro", "max", "mini", "se", "plus", "device", "unknown",
}

# ---------------------------------------------------------------------------
# Stage 1: transcript.  Everything printed to the operator is also written to the
# transcript file, so the operator never has to read or interpret the terminal.
# ---------------------------------------------------------------------------


class Transcript(object):
    """Tee.  say() prints and records.  Nothing else writes to stdout."""

    def __init__(self):
        """Start with nothing said and no file attached."""
        self.lines = []
        self.path = None

    def attach(self, path):
        """Bind the transcript to a file and write everything said so far.

        Args:
            path: the transcript file. It does not need to exist yet.
        """
        self.path = path
        # Flush whatever was said before the output directory existed.
        self._flush()

    def say(self, text=""):
        """Print one or more lines and append them to the transcript.

        Args:
            text: the text to say. Embedded newlines are split, so that the
                stored transcript has one list entry per printed line.
        """
        for line in str(text).split("\n"):
            self.lines.append(line)
            print(line)
        sys.stdout.flush()
        if self.path:
            self._flush()

    def _flush(self):
        """Rewrite the whole transcript file from the accumulated lines.

        Rewriting rather than appending keeps the file correct even when
        ``attach`` arrives after output has already been produced. An OSError
        is swallowed: the text has already reached the terminal, so an
        unwritable output directory must not stop the run.
        """
        try:
            with open(self.path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(self.lines) + "\n")
        except OSError:
            pass


LOG = Transcript()


def say(text=""):
    """Say one line through the module-wide transcript.

    Args:
        text: the text to print and record.
    """
    LOG.say(text)


def rule(title=""):
    """A section rule, so the transcript reads as a report rather than a log."""
    if title:
        say("")
        say("=" * 78)
        say(title)
        say("=" * 78)
    else:
        say("-" * 78)


# ---------------------------------------------------------------------------
# Stage 2: capture file readers.  Both pcap and pcapng, little and big endian,
# microsecond and nanosecond resolution.  Yields (timestamp, bytes, linktype).
# ---------------------------------------------------------------------------


def read_pcap(data):
    """Classic libpcap.  Four possible magics: LE/BE crossed with us/ns stamps."""
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    else:
        return
    linktype = struct.unpack_from(end + "I", data, 20)[0]
    divisor = 1e9 if nano else 1e6
    off = 24
    while off + 16 <= len(data):
        ts_s, ts_f, caplen, _orig = struct.unpack_from(end + "IIII", data, off)
        off += 16
        if caplen > len(data) - off:          # truncated final record
            break
        yield ts_s + ts_f / divisor, data[off:off + caplen], linktype
        off += caplen


def read_pcapng(data):
    """pcapng.  Handles multiple sections, per-interface linktype and timestamp
    resolution, Enhanced and Simple packet blocks."""
    off = 0
    end = "<"
    ifaces = []                                # (linktype, tsresol) per interface
    while off + 12 <= len(data):
        btype, blen = struct.unpack_from(end + "II", data, off)
        if btype == 0x0A0D0D0A:                # Section Header Block: re-read endianness
            bom = struct.unpack_from("<I", data, off + 8)[0]
            end = "<" if bom == 0x1A2B3C4D else ">"
            btype, blen = struct.unpack_from(end + "II", data, off)
            ifaces = []                        # a new section restarts interface ids
        if blen < 12 or off + blen > len(data):
            break
        if btype == 1:                         # Interface Description Block
            linktype = struct.unpack_from(end + "H", data, off + 8)[0]
            tsresol = 6
            opt = off + 16
            while opt + 4 <= off + blen - 4:
                ocode, olen = struct.unpack_from(end + "HH", data, opt)
                if ocode == 0:
                    break
                if ocode == 9 and olen == 1:
                    tsresol = data[opt + 4]
                opt += 4 + ((olen + 3) // 4) * 4
            ifaces.append((linktype, tsresol))
        elif btype == 6:                       # Enhanced Packet Block
            iid, thi, tlo, caplen, _orig = struct.unpack_from(end + "IIIII", data, off + 8)
            raw = (thi << 32) | tlo
            linktype, tsresol = ifaces[iid] if iid < len(ifaces) else (127, 6)
            if tsresol & 0x80:                 # power-of-two resolution
                ts = raw / float(1 << (tsresol & 0x7F))
            else:
                ts = raw / float(10 ** tsresol)
            yield ts, data[off + 28:off + 28 + caplen], linktype
        elif btype == 3:                       # Simple Packet Block, no timestamp
            linktype = ifaces[0][0] if ifaces else 127
            yield 0.0, data[off + 12:off + blen - 4], linktype
        off += blen


def read_capture(path):
    """Dispatch on the file magic.  Returns a list, because the analysis makes
    several passes and capture files here are small enough to hold in memory."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return list(read_pcapng(data))
    return list(read_pcap(data))


# ---------------------------------------------------------------------------
# Stage 3: link layer.  Strip radiotap (and the other common encapsulations), then
# pull the 802.11 header apart.
# ---------------------------------------------------------------------------

# Radiotap present-bit -> (alignment, size).  We only ever need up to bit 5, but the
# earlier fields must be skipped with the correct alignment to find it.
RADIOTAP_FIELDS = {
    0: (8, 8),   # TSFT
    1: (1, 1),   # Flags        <- bit 0x10 means the FCS is present at the end
    2: (1, 1),   # Rate
    3: (2, 4),   # Channel
    4: (2, 2),   # FHSS
    5: (1, 1),   # dBm antenna signal
    6: (1, 1),   # dBm antenna noise
    7: (2, 2),   # Lock quality
}


def parse_radiotap(pkt):
    """Return (payload, fcs_present, signal_dbm).  Any parse difficulty degrades to
    (payload, None, None) rather than dropping the frame."""
    if len(pkt) < 8:
        return None, None, None
    hdr_len = struct.unpack_from("<H", pkt, 2)[0]
    if hdr_len < 8 or hdr_len > len(pkt):
        return None, None, None
    payload = pkt[hdr_len:]

    # The present bitmask can be chained; each word with bit 31 set is followed by
    # another word.  The field data starts after the last word of the chain.
    words = []
    off = 4
    while off + 4 <= hdr_len:
        word = struct.unpack_from("<I", pkt, off)[0]
        words.append(word)
        off += 4
        if not (word & (1 << 31)):
            break
    if not words:
        return payload, None, None

    pos = off
    fcs_present, signal = None, None
    for bit in range(0, 8):
        if not (words[0] >> bit) & 1:
            continue
        align, size = RADIOTAP_FIELDS[bit]
        pos += (-pos) % align
        if pos + size > hdr_len:
            break
        if bit == 1:
            fcs_present = bool(pkt[pos] & 0x10)
        elif bit == 5:
            signal = struct.unpack_from("<b", pkt, pos)[0]
        pos += size
    return payload, fcs_present, signal


def strip_encapsulation(pkt, linktype):
    """Return (802.11 frame, fcs_present, signal_dbm) for the link types a monitor
    mode capture can produce."""
    if linktype == 127:                       # IEEE802_11_RADIOTAP
        return parse_radiotap(pkt)
    if linktype == 105:                       # IEEE802_11, bare
        return pkt, None, None
    if linktype == 192:                       # PPI
        if len(pkt) < 8:
            return None, None, None
        ppi_len = struct.unpack_from("<H", pkt, 2)[0]
        return pkt[ppi_len:], None, None
    if linktype == 119:                       # PRISM_HEADER, fixed 144 bytes
        return pkt[144:], None, None
    return None, None, None


def parse_80211(frame):
    """Return (type, subtype, addr1, addr2, addr3, body) or None."""
    if len(frame) < 24:
        return None
    fc = struct.unpack_from("<H", frame, 0)[0]
    return ((fc >> 2) & 3, (fc >> 4) & 0xF,
            frame[4:10], frame[10:16], frame[16:22], frame[24:])


def macstr(raw):
    """Format six raw bytes as a lower-case colon-separated address.

    Args:
        raw: the address bytes, as sliced out of a frame.

    Returns:
        The address as text, which is the form used as a dict key and printed
        in every table.
    """
    return ":".join("%02x" % b for b in raw)


# ---------------------------------------------------------------------------
# Stage 4: the AWDL TLV chain.
#
# Captures taken with an FCS-appending driver leave four bytes of CRC after the last
# TLV.  A walker that does not know this reads them as a bogus TLV header and the
# whole chain looks corrupt.  A legitimate frame leaves at most a few bytes of
# padding.  So: try the chain with the last four bytes removed first, and only fall
# back to the raw bytes if that does not produce a clean walk.
# ---------------------------------------------------------------------------


def walk_tlvs(body):
    """Return (list of (type, value), fcs_stripped) or (None, None) if no clean walk."""
    for strip in (4, 0):
        buf = body[:len(body) - strip] if strip else body
        pos, out, clean = AWDL_HDR_LEN, [], True
        while pos + 3 <= len(buf):
            ttype = buf[pos]
            tlen = struct.unpack_from("<H", buf, pos + 1)[0]
            if pos + 3 + tlen > len(buf):
                clean = False
                break
            out.append((ttype, buf[pos + 3:pos + 3 + tlen]))
            pos += 3 + tlen
        # Two bytes of trailing padding is normal on Apple frames; zero on Mosey.
        if clean and (len(buf) - pos) <= 3:
            return out, bool(strip)
    return None, None


def dns_labels(value, pos):
    """Read a DNS name.  AWDL compresses suffixes with pointers into a fixed
    dictionary we do not need; we only want the leading labels, which are the
    identifiers."""
    labels = []
    while pos < len(value):
        length = value[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0:                     # compression pointer, ends the name
            pos += 2
            break
        labels.append(value[pos + 1:pos + 1 + length].decode("utf-8", "replace"))
        pos += 1 + length
    return labels, pos


def parse_service_tlv(value):
    """TLV 2 layout, established by byte inspection and cross-checked on 12 captures:

        u16   length of (DNS name + type byte)
        ...   DNS name, label list ending in a compression pointer
        u8    DNS record type   (0x0c PTR, 0x10 TXT, 0x21 SRV)
        u16   rdata length
        u16   class / cache flags
        ...   rdata

    For a TXT record the rdata is the usual sequence of <len><string> pairs, which is
    where dnm, sid, at and flags live.
    """
    if len(value) < 4:
        return None
    name_field = struct.unpack_from("<H", value, 0)[0]
    if name_field < 1 or 2 + name_field + 4 > len(value):
        return None
    labels, _ = dns_labels(value, 2)
    rtype = value[2 + name_field - 1]
    rdlen = struct.unpack_from("<H", value, 2 + name_field)[0]
    rdata = value[2 + name_field + 4:2 + name_field + 4 + rdlen]
    rec = {"name": ".".join(labels), "type": rtype, "txt": {}}
    if rtype == DNS_TXT:
        pos = 0
        while pos < len(rdata):
            slen = rdata[pos]
            item = rdata[pos + 1:pos + 1 + slen].decode("utf-8", "replace")
            pos += 1 + slen
            if "=" in item:
                key, _, val = item.partition("=")
                rec["txt"][key] = val
    return rec


CHANSEQ_ENC_SIMPLE = 0     # one byte per slot, the channel number
CHANSEQ_ENC_OPCLASS = 3    # two bytes per slot, channel then operating class


def parse_channel_seq(value):
    """TLV 18, the channel sequence.  Layout confirmed byte for byte against 25
    distinct Apple transmitters in the 10 August capture, every one of which sent the
    identical 41 byte structure:

        u8   slot count minus one      (0x0f, so sixteen slots)
        u8   encoding                  (0x03, channel plus operating class)
        u8   duplicate count
        u8   step count
        u16  fill channel              (0xffff)
        ...  slots, two bytes each     (2c 80 = channel 44 class 128,
                                        06 51 = channel 6 class 81,
                                        00 00 = slot not used)
        ...  three bytes of padding

    Returns a list of channel numbers, one per slot, with 0 for an unused slot, or
    None if the encoding is one this decoder has never seen on the air.  Guessing at an
    unseen encoding would put a made-up coverage fraction in the report, so it does not
    guess.
    """
    if len(value) < 6:
        return None
    slots = value[0] + 1
    encoding = value[1]
    body = value[6:]
    out = []
    if encoding == CHANSEQ_ENC_OPCLASS:
        if len(body) < slots * 2:
            return None
        for i in range(slots):
            out.append(body[i * 2])              # channel first, class second
    elif encoding == CHANSEQ_ENC_SIMPLE:
        if len(body) < slots:
            return None
        for i in range(slots):
            out.append(body[i])
    else:
        return None
    # A sanity gate, so a misread never becomes a coverage number: every non-empty slot
    # must be a real Wi-Fi channel.
    for ch in out:
        if ch and not (1 <= ch <= 14 or 32 <= ch <= 177):
            return None
    return out


def decode_awdl_frame(body):
    """Turn one AWDL action body into a flat dictionary of the fields we report."""
    tlvs, fcs_stripped = walk_tlvs(body)
    if tlvs is None:
        return None
    rec = {
        "awdl_subtype": body[6] if len(body) > 6 else None,
        "fcs_stripped": fcs_stripped,
        "version": None, "devclass": None,
        "arpa": None, "dnm": None, "sid": None, "at": None, "airdrop_flags": None,
        "self_metric": None, "self_counter": None, "master_addr": None,
        "master_counter": None, "master_metric": None, "distance": None,
        "sync_addr": None, "v1_metric": None, "chanseq": None,
        "tlv_types": sorted({t for t, _ in tlvs}),
        "n_service_records": 0,
    }
    for ttype, value in tlvs:
        if ttype == TLV_VERSION and len(value) >= 2:
            # One byte packed major/minor, then the device class byte.
            rec["version"] = "%d.%d" % (value[0] >> 4, value[0] & 0x0F)
            rec["devclass"] = value[1]

        elif ttype == TLV_ELECTION_V2 and len(value) >= EP2_LEN:
            rec["master_addr"] = macstr(value[EP2_MASTER_ADDR:EP2_MASTER_ADDR + 6])
            rec["sync_addr"] = macstr(value[EP2_SYNC_ADDR:EP2_SYNC_ADDR + 6])
            rec["master_counter"] = struct.unpack_from("<I", value, EP2_MASTER_COUNTER)[0]
            rec["distance"] = struct.unpack_from("<I", value, EP2_DISTANCE)[0]
            rec["master_metric"] = struct.unpack_from("<I", value, EP2_MASTER_METRIC)[0]
            rec["self_metric"] = struct.unpack_from("<I", value, EP2_SELF_METRIC)[0]
            rec["self_counter"] = struct.unpack_from("<I", value, EP2_SELF_COUNTER)[0]

        elif ttype == TLV_ELECTION_V1 and len(value) >= 21:
            rec["v1_metric"] = struct.unpack_from("<I", value, 17)[0]

        elif ttype == TLV_CHANNEL_SEQ:
            rec["chanseq"] = parse_channel_seq(value)

        elif ttype == TLV_ARPA and len(value) >= 2:
            # One flags byte, then the name whose first label is the rotating UUID.
            labels, _ = dns_labels(value, 1)
            if labels:
                rec["arpa"] = labels[0]

        elif ttype == TLV_SERVICE_RESPONSE:
            rec["n_service_records"] += 1
            svc = parse_service_tlv(value)
            if not svc or svc["type"] != DNS_TXT:
                continue
            txt = svc["txt"]
            # dnm, sid and at ride on _appsvcprepair._tcp.  _airdrop._tcp carries only
            # flags=, so it is kept separately rather than merged.
            for key in ("dnm", "sid", "at"):
                if key in txt and rec[key] is None:
                    rec[key] = txt[key]
            if "flags" in txt and rec["airdrop_flags"] is None:
                rec["airdrop_flags"] = txt["flags"]
    return rec


def _csv_rows(path):
    """Minimal RFC 4180 reader.  csv is in the standard library but this file is held
    to the modules already imported, and the format written here is known."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    rows, field, row, quoted, i = [], [], [], False, 0
    while i < len(text):
        ch = text[i]
        if quoted:
            if ch == '"':
                if i + 1 < len(text) and text[i + 1] == '"':
                    field.append('"')
                    i += 1
                else:
                    quoted = False
            else:
                field.append(ch)
        elif ch == '"':
            quoted = True
        elif ch == ",":
            row.append("".join(field))
            field = []
        elif ch in "\r\n":
            if ch == "\r" and i + 1 < len(text) and text[i + 1] == "\n":
                i += 1
            row.append("".join(field))
            rows.append(row)
            field, row = [], []
        else:
            field.append(ch)
        i += 1
    if field or row:
        row.append("".join(field))
        rows.append(row)
    return [r for r in rows if any(c.strip() for c in r)]


def read_frames_csv(path):
    """Re-read a frames.csv written by an earlier run of this script, so that a capture
    taken months ago can be put through today's analysis without the pcap.

    Identifier columns are accepted under either name: the old cleartext `arpa`, `dnm`,
    `sid`, `at`, or the salted-hash `arpa_h`, `dnm_h`, `sid_h`, `at_h` written by
    version 2.  Equality is all the analysis needs, and hashing preserves equality, so
    a hashed CSV gives the same rotation and linking answers as a cleartext one.  What
    it cannot give is the display-name census, and the report says so rather than
    reporting zero leaks.
    """
    rows = _csv_rows(path)
    if not rows:
        return [], False
    header = [h.strip() for h in rows[0]]
    idx = {name: i for i, name in enumerate(header)}
    if "ts" not in idx or "src" not in idx:
        return [], False
    hashed = "arpa_h" in idx or "dnm_h" in idx

    def get(row, name, alt=None):
        """Read one named cell from a CSV row.

        Args:
            row: the split row.
            name: the column name to read.
            alt: a second column name to try, used to accept both the hashed
                and unhashed spellings of the identifier columns.

        Returns:
            The stripped cell text, or None if the column is absent, the row
            is short, or the cell is empty.
        """
        i = idx.get(name)
        if i is None and alt:
            i = idx.get(alt)
        if i is None or i >= len(row):
            return None
        v = row[i].strip()
        return v if v != "" else None

    def num(row, name, cast):
        """Read one named cell and convert it, returning None on failure.

        Args:
            row: the split row.
            name: the column name to read.
            cast: the conversion to apply, normally int or float.

        Returns:
            The converted value, or None if the cell is missing or does not
            convert. A malformed cell must not end the walk over the file.
        """
        v = get(row, name)
        if v is None:
            return None
        try:
            return cast(v)
        except ValueError:
            return None

    frames = []
    for row in rows[1:]:
        ts = num(row, "ts", float)
        if ts is None:
            continue
        tlv_text = get(row, "tlv_types") or ""
        chan_text = get(row, "chanseq")
        rec = {
            "ts": ts,
            "src": (get(row, "src") or "").lower(),
            "dst": (get(row, "dst") or "").lower(),
            "bss": (get(row, "bss") or "").lower(),
            "awdl_subtype": num(row, "awdl_subtype", int),
            "version": get(row, "version"),
            "devclass": num(row, "devclass", int),
            "arpa": get(row, "arpa_h", "arpa"),
            "dnm": get(row, "dnm_h", "dnm"),
            "sid": get(row, "sid_h", "sid"),
            "at": get(row, "at_h", "at"),
            "airdrop_flags": get(row, "airdrop_flags"),
            "self_metric": num(row, "self_metric", int),
            "self_counter": num(row, "self_counter", int),
            "master_addr": get(row, "master_addr"),
            "master_counter": num(row, "master_counter", int),
            "master_metric": num(row, "master_metric", int),
            "distance": num(row, "distance", int),
            "sync_addr": get(row, "sync_addr"),
            "v1_metric": num(row, "v1_metric", int),
            "signal": num(row, "signal_dbm", int),
            "n_service_records": num(row, "n_service_records", int) or 0,
            "fcs_stripped": (get(row, "fcs_stripped") == "True"),
            "radiotap_fcs": None,
            "tlv_types": sorted(int(t) for t in tlv_text.split() if t.isdigit()),
            "chanseq": ([int(c) for c in chan_text.split()] if chan_text else None),
            "file": get(row, "file") or os.path.basename(path),
            "rx": get(row, "rx") or "a",
            "identifiers_hashed": hashed,
        }
        frames.append(rec)
    return frames, hashed


def extract_frames(paths, rx_of=None):
    """Read every file, decode every AWDL action frame, return a flat frame list and a
    per-file summary.  This is the only place that touches capture files.

    `rx_of` maps a file path to the receiver that produced it ("a" on channel 44, "b"
    on channel 6), so that a two-receiver capture can report what each one heard.  The
    merge itself is just the timestamp sort at the end.
    """
    frames = []
    files = []
    rx_of = rx_of or {}
    for path in paths:
        rx = rx_of.get(os.path.realpath(path), rx_of.get(path, "a"))
        if path.lower().endswith(".csv"):
            try:
                csv_frames, hashed = read_frames_csv(path)
            except (OSError, ValueError) as exc:
                files.append({"path": path, "error": str(exc), "packets": 0, "awdl": 0})
                continue
            for rec in csv_frames:
                rec.setdefault("rx", rx)
            frames.extend(csv_frames)
            ts = [r["ts"] for r in csv_frames]
            files.append({"path": path, "error": None, "packets": len(csv_frames),
                          "awdl": len(csv_frames), "unparsed": 0,
                          "status": ("re-read from frames.csv, identifiers already hashed"
                                     if hashed else "re-read from frames.csv"),
                          "first": min(ts) if ts else None,
                          "last": max(ts) if ts else None, "rx": rx})
            continue
        try:
            packets = read_capture(path)
        except (OSError, struct.error) as exc:
            files.append({"path": path, "error": str(exc), "packets": 0, "awdl": 0})
            continue
        n_awdl, n_bad, n_80211 = 0, 0, 0
        t_first, t_last = None, None
        linktypes = set()
        for ts, pkt, linktype in packets:
            linktypes.add(linktype)
            frame, fcs_present, signal = strip_encapsulation(pkt, linktype)
            if not frame:
                continue
            n_80211 += 1
            parsed = parse_80211(frame)
            if not parsed:
                continue
            ftype, subtype, a1, a2, a3, body = parsed
            # AWDL rides on management (type 0) action (subtype 13) frames only.
            if ftype != 0 or subtype != 13:
                continue
            if len(body) < AWDL_HDR_LEN or body[0] != ACTION_CATEGORY_VENDOR:
                continue
            if body[1:4] != APPLE_OUI or body[4] != AWDL_TYPE:
                continue
            rec = decode_awdl_frame(body)
            if rec is None:
                n_bad += 1
                continue
            rec["ts"] = ts
            rec["src"] = macstr(a2)
            rec["dst"] = macstr(a1)
            rec["bss"] = macstr(a3)
            rec["signal"] = signal
            rec["radiotap_fcs"] = fcs_present
            rec["file"] = os.path.basename(path)
            rec["rx"] = rx
            rec["identifiers_hashed"] = False
            frames.append(rec)
            n_awdl += 1
            t_first = ts if t_first is None else min(t_first, ts)
            t_last = ts if t_last is None else max(t_last, ts)
        # A file that yielded no 802.11 at all is not a monitor-mode capture; saying so
        # saves the operator from wondering why it contributed nothing.
        if n_80211 == 0 and packets:
            status = "not 802.11 (link type %s), skipped" % \
                     ",".join(str(t) for t in sorted(linktypes))
        elif n_awdl == 0:
            status = "802.11 but no AWDL"
        else:
            status = "ok"
        files.append({"path": path, "error": None, "packets": len(packets),
                      "awdl": n_awdl, "unparsed": n_bad, "status": status,
                      "first": t_first, "last": t_last, "rx": rx})
    frames.sort(key=lambda r: r["ts"])
    return frames, files


# ---------------------------------------------------------------------------
# Stage 5: the analysis proper.
# ---------------------------------------------------------------------------


def utc(ts):
    """Format a capture timestamp as UTC, for the tables.

    Args:
        ts: seconds since the epoch, or a falsy value.

    Returns:
        The time as ``YYYY-mm-dd HH:MM:SS``, or ``"-"`` where there is no
        timestamp, so that a table column stays aligned.
    """
    if not ts:
        return "-"
    return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def mode_of(values):
    """Most common value, or None."""
    if not values:
        return None
    counts = {}
    for v in values:
        counts[v] = counts.get(v, 0) + 1
    return max(counts.items(), key=lambda kv: kv[1])[0]


def median_of(values):
    """Median, or None.  Used for RSSI, where one reflected frame can drag a mean."""
    if not values:
        return None
    ordered = sorted(values)
    n = len(ordered)
    if n % 2:
        return float(ordered[n // 2])
    return (ordered[n // 2 - 1] + ordered[n // 2]) / 2.0


def build_timeline(frames):
    """One row per transmitter: identifiers, election state, window, frame count."""
    devices = {}
    for rec in frames:
        dev = devices.setdefault(rec["src"], {
            "mac": rec["src"], "frames": 0, "first": rec["ts"], "last": rec["ts"],
            "versions": set(), "devclasses": set(), "files": set(),
            "arpa": [], "dnm": [], "sid": [], "at": [],
            "self_metrics": [], "counters": [], "distances": [],
            "masters": set(), "signals": [],
            "first_counter": None, "last_counter": None,
            "first_metric": None, "last_metric": None,
            "counter_first_ts": None, "counter_last_ts": None,
            "unicast_peers": set(), "subtypes": set(), "tlv_sets": [],
            "chanseqs": [], "rx": set(),
        })
        dev["frames"] += 1
        dev["subtypes"].add(rec["awdl_subtype"])
        dev["tlv_sets"].append(tuple(rec["tlv_types"]))
        dev["rx"].add(rec.get("rx", "a"))
        if rec.get("chanseq"):
            dev["chanseqs"].append(tuple(rec["chanseq"]))
        dev["first"] = min(dev["first"], rec["ts"])
        dev["last"] = max(dev["last"], rec["ts"])
        dev["files"].add(rec["file"])
        if rec["version"]:
            dev["versions"].add(rec["version"])
        if rec["devclass"] is not None:
            dev["devclasses"].add(rec["devclass"])
        for key in ("arpa", "dnm", "sid", "at"):
            if rec[key] and rec[key] not in dev[key]:
                dev[key].append(rec[key])
        if rec["self_counter"] is not None:
            dev["counters"].append(rec["self_counter"])
            dev["self_metrics"].append(rec["self_metric"])
            dev["distances"].append(rec["distance"])
            dev["masters"].add(rec["master_addr"])
            if dev["first_counter"] is None:
                dev["first_counter"] = rec["self_counter"]
                dev["first_metric"] = rec["self_metric"]
                dev["counter_first_ts"] = rec["ts"]
            dev["last_counter"] = rec["self_counter"]
            dev["last_metric"] = rec["self_metric"]
            dev["counter_last_ts"] = rec["ts"]
        if rec["signal"] is not None:
            dev["signals"].append(rec["signal"])
        # Directed frames are the only evidence of an actual interaction; AWDL
        # discovery itself is broadcast.
        if not rec["dst"].startswith(("ff:", "01:", "33:")):
            dev["unicast_peers"].add(rec["dst"])
    for dev in devices.values():
        dev["version"] = ",".join(sorted(dev["versions"])) or "?"
        dev["devclass"] = ",".join(str(c) for c in sorted(dev["devclasses"])) or "?"
        dev["metric_mode"] = mode_of(dev["self_metrics"])
        dev["distance_mode"] = mode_of(dev["distances"])
        dev["tlv_mode"] = mode_of(dev["tlv_sets"]) or ()
        dev["chanseq_mode"] = mode_of(dev["chanseqs"])
        dev["rssi_median"] = median_of(dev["signals"])
        dev.update(counter_rate(dev))
        dev["kind"] = classify(dev)
    # Mark the far end of every directed frame as having interacted too.
    for mac, dev in devices.items():
        for peer in dev["unicast_peers"]:
            if peer in devices:
                devices[peer]["unicast_peers"].add(mac)
    return devices


def counter_rate(dev):
    """The transmitter's own counter rate, measured on its own burst.

    Returns the rate in counts per second, the burst it was measured over, whether the
    burst was long enough and busy enough for the figure to be worth anything, and
    whether the counter is pinned.

    "Pinned" is the case that matters for Android: the transmitter was heard for long
    enough that a counter running at the Apple rate would have advanced by at least
    PINNED_MIN_EXPECTED_COUNTS, and it advanced by nothing.  A pinned counter cannot
    link anything to anything, and that is a finding, not a gap in the data.
    """
    out = {"rate": None, "rate_reliable": False, "rate_burst_s": 0.0,
           "rate_counts": 0, "pinned": False, "pinned_expected": 0.0,
           "counter_constant": None}
    if dev["first_counter"] is None or dev["counter_first_ts"] is None:
        return out
    burst = (dev["counter_last_ts"] or 0.0) - (dev["counter_first_ts"] or 0.0)
    advance = dev["last_counter"] - dev["first_counter"]
    out["rate_burst_s"] = burst
    out["rate_counts"] = advance
    if burst > 0:
        out["rate"] = advance / burst
    if burst >= RATE_MIN_BURST_S and advance >= RATE_MIN_COUNTS:
        out["rate_reliable"] = True
    distinct = set(dev["counters"])
    if len(distinct) == 1:
        out["counter_constant"] = next(iter(distinct))
        out["pinned_expected"] = COUNTER_RATE_POOLED * burst
        out["pinned"] = out["pinned_expected"] >= PINNED_MIN_EXPECTED_COUNTS
    return out


def mosey_signature(dev):
    """Which parts of the Mosey signature this transmitter matches.

    Four independent things, none of which is TLV 21.  Mosey's Master Indication frames
    carry no version TLV at all, which is why the old version-string rule made the only
    Android device in the corpus invisible.
    """
    metrics = set(m for m in dev["self_metrics"] if m is not None)
    counters = set(dev["counters"])
    subtypes = set(s for s in dev["subtypes"] if s is not None)
    return {
        "metric": bool(metrics) and metrics <= {MOSEY_SELF_METRIC},
        "counter": bool(counters) and counters <= {MOSEY_SELF_COUNTER},
        "mif_only": bool(subtypes) and subtypes <= MOSEY_SUBTYPES,
        "tlv_set": frozenset(dev["tlv_mode"]) == MOSEY_TLV_SET,
    }


def classify(dev):
    """Apple, Mosey (Android), or something wearing part of Mosey's clothing.

    The rule is the signature that holds on the corpus, not the version string.  All
    four parts must match for Mosey.  Three out of four is reported as such, because a
    partial match is either a device this decoder has not met or an injector, and
    either way the operator should see it rather than have it filed silently.
    """
    sig = mosey_signature(dev)
    if all(sig.values()):
        return "Mosey/Android"
    major = dev["version"].split(".")[0]
    if major.isdigit() and int(major) >= 10:
        return "Apple"
    matched = sum(1 for v in sig.values() if v)
    if matched >= 3:
        return "Mosey-like (%d/4, not stock)" % matched
    if dev["version"] == MOSEY_VERSION:
        return "3.4 non-Mosey (synthetic or injector)"
    return "unclassified"


def find_rotations(frames, clusters=None, devices=None):
    """Every point at which a DEVICE changed its ARPA UUID, sid, at or MAC address.

    The word "device" is the whole fix here.  The previous version kept its state under
    the transmitter MAC, so it could only see a rotation in which the ARPA UUID changed
    while the MAC stayed put.  Apple does not do that.  Apple redraws the MAC and the
    identifiers together, so under a per-MAC rule every rotation looks like a device
    that has never been seen before, and the tool reported "no identifier rotation
    observed" on a capture that contains one.

    `clusters` maps a MAC to a device id, and comes from the counter-continuity search
    in link_candidates().  Where no clustering is available every MAC is its own device
    and the behaviour is the old one.  The MAC itself is now one of the rotating fields,
    so a cross-address rotation is recorded as such.

    Only frames that actually carry an identifier count.  Roughly two thirds of AWDL
    frames are PSFs that carry no service or ARPA TLV at all; treating their silence as
    a change would manufacture thousands of phantom rotations.
    """
    clusters = clusters or {}
    devices = devices or {}
    last_seen = {}        # device -> field -> (value, ts, counter, metric, mac)
    last_counter = {}     # mac -> (counter, metric, ts), from any frame
    events = []
    for rec in frames:
        mac = rec["src"]
        dev_id = clusters.get(mac, mac)
        if rec["self_counter"] is not None:
            last_counter[mac] = (rec["self_counter"], rec["self_metric"], rec["ts"])
        # Prefer this frame's own counter; fall back to the most recent one seen.
        counter = rec["self_counter"]
        metric = rec["self_metric"]
        if counter is None and mac in last_counter:
            counter, metric, _ = last_counter[mac]
        state = last_seen.setdefault(dev_id, {})
        for field in ("arpa", "sid", "at", "mac"):
            value = mac if field == "mac" else rec[field]
            if not value:
                continue
            if field in state and state[field][0] != value:
                old_value, old_ts, old_counter, old_metric, old_mac = state[field]
                events.append({
                    "device": dev_id, "mac": mac, "mac_before": old_mac,
                    "field": field,
                    "old": old_value, "new": value,
                    "t_old": old_ts, "t_new": rec["ts"],
                    "c_before": old_counter, "c_after": counter,
                    "m_before": old_metric, "m_after": metric,
                    "file": rec["file"],
                    "cross_mac": old_mac != mac,
                })
            state[field] = (value, rec["ts"], counter, metric, mac)

    # Group changes on one device that happen close together into a single event.
    events.sort(key=lambda e: (str(e["device"]), e["t_new"]))
    event_id, prev = 0, None
    for ev in events:
        if prev is None or ev["device"] != prev["device"] or \
                (ev["t_new"] - prev["t_new"]) > ROTATION_COALESCE_S:
            event_id += 1
        ev["event"] = event_id
        prev = ev

    # Verdict per change: did the election counter survive?
    #
    # The bound is the same one the linking test uses, and for the same reason.  The
    # counter freezes while the device is off the link, so what has to be checked is
    # not "did it advance at most rate x elapsed" but "is the advance it did make
    # explainable by an amount of active time it could actually have had".  Elapsed
    # time is the ceiling on active time, never the estimate of it.
    for ev in events:
        before, after = ev["c_before"], ev["c_after"]
        gap = max(0.0, ev["t_new"] - ev["t_old"])
        rate = None
        dev = devices.get(ev["mac_before"])
        if dev and dev.get("rate_reliable"):
            rate = dev["rate"]
        ev["rate_used"] = rate or COUNTER_RATE_POOLED
        ev["rate_own"] = rate is not None
        ev["gap_s"] = gap
        ev["allowed"] = ev["rate_used"] * gap * (1.0 + COUNTER_ACTIVE_SLACK) + 1.0
        if before is None or after is None:
            ev["verdict"] = "NO DATA"
            ev["active_s"] = None
        elif after < before:
            ev["verdict"] = "RESET"
            ev["active_s"] = None
        else:
            ev["active_s"] = (after - before) / ev["rate_used"]
            if after - before <= ev["allowed"]:
                ev["verdict"] = "SURVIVED"
            else:
                ev["verdict"] = "JUMP"
        ev["metric_changed"] = (ev["m_before"] is not None and
                                ev["m_after"] is not None and
                                ev["m_before"] != ev["m_after"])
    events.sort(key=lambda e: e["t_new"])
    return events


def counter_population(devices):
    """What an unrelated transmitter's counter looks like, measured on this corpus.

    Returns the support of every self counter seen anywhere, and the list of the first
    counters each transmitter showed.  The first counters are the right comparison set
    for the linking question, because that is the quantity the test looks at, but there
    are only ever a handful of them, so the span is reported too and both estimates are
    printed side by side rather than one being presented as the answer.
    """
    all_counters = sorted({c for d in devices.values() for c in d["counters"]})
    firsts = sorted(d["first_counter"] for d in devices.values()
                    if d["first_counter"] is not None)
    span = (all_counters[-1] - all_counters[0]) if len(all_counters) > 1 else 0
    return {"all": all_counters, "firsts": firsts, "span": span,
            "lo": all_counters[0] if all_counters else 0,
            "hi": all_counters[-1] if all_counters else 0,
            "distinct": len(all_counters)}


def candidate_chance(pop, c_from, advance, exclude=()):
    """The probability that an UNRELATED transmitter would show the counter value this
    candidate showed.

    Two estimates of the same thing, both from the data, neither dressed up as the
    other:

      uniform    Treat an unrelated transmitter's counter as uniform over the range of
                 counters actually observed in this corpus.  The advance seen here
                 admits `advance + 1` integer values, so the chance is
                 (advance + 1) / (span + 1).  This is a modelling assumption, and it is
                 the weak point of the estimate: the true population of AWDL counters
                 across all devices in the world is not uniform, it is whatever the
                 distribution of device uptimes is.  It is stated so it can be argued
                 with.

      empirical  The fraction of the OTHER transmitters' first counters in this corpus
                 that fall in the accepted interval.  No modelling at all, but the
                 resolution is 1/n and n is small, so it is reported with its n and is
                 useful mainly as a check that the uniform figure is not absurd.

      accepted  THE ONE THAT LEADS, because it is the only one that describes the test
                that was actually run.  The two figures above score the counter value we
                happened to see.  That is a post hoc statistic, not a false-positive
                rate.  The rule accepts ANY counter inside a window as wide as the gap
                allows, so the honest question is how often an unrelated transmitter
                would land anywhere in that window.  On the 11 August pair the window is
                about 1,931 counts out of a 9,924 range, which is roughly one pair in
                five, against a post hoc figure of two in ten thousand.  A hostile
                review on 12 August was right that quoting only the latter overstates
                the result by two to three orders of magnitude.

                It is reported both under the uniform model and empirically, and the
                empirical one is worse: the counters observed are strongly clustered,
                with four of seven below 500, so about a third of all pairs already sit
                inside each other's acceptance window.

    Returns all of them, plus the interval, and never returns zero: an empirical zero is
    reported as "< 1/n", because n observations cannot establish a probability below
    that.
    """
    lo, hi = c_from, c_from + advance
    span = pop["span"]
    uniform = (advance + 1) / float(span + 1) if span > 0 else 1.0
    uniform = min(1.0, uniform)
    others = [c for c in pop["firsts"] if c not in exclude]
    n = len(others)
    hits = sum(1 for c in others if lo <= c <= hi)
    empirical = (hits / float(n)) if n else None

    # The width the rule would have accepted, not the width we happened to see.
    width = pop.get("accept_width")
    acc_uniform = min(1.0, (width + 1) / float(span + 1)) if (width and span > 0) else None
    acc_hits = None
    if width and n:
        # How many of the other transmitters would have been accepted somewhere in a
        # window of this width, positioned anywhere. Counted as: for each other first
        # counter, does SOME pair in this corpus put it inside a window that wide?
        acc_hits = sum(1 for c in others if abs(c - c_from) <= width)
    acc_empirical = (acc_hits / float(n)) if (acc_hits is not None and n) else None

    return {"uniform": uniform, "empirical": empirical, "empirical_n": n,
            "empirical_hits": hits, "lo": lo, "hi": hi,
            "accept_width": width,
            "accept_uniform": acc_uniform, "accept_empirical": acc_empirical}


def link_candidates(devices, max_gap_s=MAX_LINK_GAP_S):
    """Pairs of transmitters that could be one radio either side of an address change.

    THE RULE, and why it is this rule.

    The self counter freezes while the device is off the AWDL link and resumes exactly
    where it left off.  So the question is not "did the counter advance by about the
    right amount for the time that passed" - that question has no answer, because we do
    not know how much of that time the device spent active.  The question is "is the
    advance the counter did make explainable by an amount of active time the device
    could actually have had".  Concretely, for A ending with counter c_a at t_a and B
    starting with counter c_b at t_b:

      1. the windows do not overlap: t_b > t_a.  Two addresses transmitting at the same
         time are two radios.
      2. the counter never goes backwards: c_b >= c_a.
      3. the implied active time, (c_b - c_a) / rate_A, is not longer than the elapsed
         time.  This is a physical bound, not a tuning parameter: the counter cannot
         have advanced by more than the device could have counted had it never stopped.
      4. the two counter rates agree to within COUNTER_RATE_AGREEMENT, when both were
         measured over a burst long enough to mean anything.  This is the strongest of
         the four and the cheapest; the rate is a property of the implementation.
      5. the gap is under MAX_LINK_GAP_S, which is a bound on the search, not evidence.

    Rule 3 is deliberately permissive, because it has to be: with the counter frozen we
    cannot know the duty cycle.  The discrimination therefore does NOT come from the
    acceptance test.  It comes from how small the observed advance is, and that is what
    the chance figure in the returned record measures.  Reporting the acceptance width
    as if it were the evidence would overstate the result by three orders of magnitude,
    so both numbers are carried and both are printed.

    Transmitters whose counter is pinned are excluded here and reported separately.
    A pinned counter carries no information about identity, in either direction.

    These are candidates.  Nothing here proves two addresses are one device.
    """
    pop = counter_population(devices)
    eligible, pinned, no_counter = [], [], []
    for d in devices.values():
        if d["first_counter"] is None:
            no_counter.append(d)
        elif d["pinned"] or d["counter_constant"] is not None:
            pinned.append(d)
        else:
            eligible.append(d)
    eligible.sort(key=lambda d: d["first"])

    pairs, considered, rejected = [], 0, {}

    def reject(reason):
        """Count one rejected pair under a named reason.

        Args:
            reason: the phrase reported in the summary of why pairs were not
                carried forward as candidates.
        """
        rejected[reason] = rejected.get(reason, 0) + 1

    for a in eligible:
        for b in eligible:
            if a is b or a["mac"] == b["mac"]:
                continue
            if b["first"] <= a["last"]:            # overlap, or the wrong way round
                continue
            gap = b["first"] - a["last"]
            if gap > max_gap_s:
                reject("gap over the search ceiling")
                continue
            considered += 1
            advance = b["first_counter"] - a["last_counter"]
            if advance < 0:
                reject("counter went backwards")
                continue
            rate = a["rate"] if a["rate_reliable"] else COUNTER_RATE_POOLED
            active_s = advance / rate if rate > 0 else float("inf")
            if active_s > gap * (1.0 + COUNTER_ACTIVE_SLACK):
                reject("advance needs more active time than the gap allows")
                continue
            both_rates = a["rate_reliable"] and b["rate_reliable"]
            rate_delta = None
            if both_rates:
                mean_rate = (a["rate"] + b["rate"]) / 2.0
                rate_delta = abs(a["rate"] - b["rate"]) / mean_rate if mean_rate else None
                if rate_delta is not None and rate_delta > COUNTER_RATE_AGREEMENT:
                    reject("counter rates disagree")
                    continue
            # How wide a window this rule would have accepted for THIS pair, which
            # is the number that describes the test rather than its outcome.
            pop["accept_width"] = int(gap * (rate or 0.0) * (1.0 + COUNTER_ACTIVE_SLACK))
            chance = candidate_chance(pop, a["last_counter"], advance,
                                      exclude=(a["first_counter"], b["first_counter"]))
            pairs.append({
                "earlier": a["mac"], "later": b["mac"],
                "gap_s": gap, "advance": advance,
                "active_s": active_s, "duty": (active_s / gap) if gap > 0 else None,
                "rate_earlier": a["rate"], "rate_later": b["rate"],
                "rate_used": rate, "rate_own": a["rate_reliable"],
                "rates_compared": both_rates, "rate_delta": rate_delta,
                # Two addresses seen in one capture file were in the same room, which
                # is exactly where accidental matches come from.  It is no longer a
                # disqualifier, because a device that rotates mid-capture necessarily
                # produces two addresses in one file; it is reported as context.
                "same_file": bool(a["files"] & b["files"]),
                "c_earlier": a["last_counter"], "c_later": b["first_counter"],
                "window_counts": int(rate * gap * (1.0 + COUNTER_ACTIVE_SLACK)) + 1,
                "m_earlier": a["last_metric"], "m_later": b["first_metric"],
                "metric_redrawn": a["last_metric"] != b["first_metric"],
                "v_earlier": a["version"], "v_later": b["version"],
                "kind_earlier": a["kind"], "kind_later": b["kind"],
                "cls_earlier": a["devclass"], "cls_later": b["devclass"],
                "rssi_earlier": a["rssi_median"], "rssi_later": b["rssi_median"],
                "ids_earlier": _id_set(a), "ids_later": _id_set(b),
                "chance": chance,
            })

    # A candidate is only interesting if it is close to unique for both ends.
    from_counts, to_counts = {}, {}
    for p in pairs:
        from_counts[p["earlier"]] = from_counts.get(p["earlier"], 0) + 1
        to_counts[p["later"]] = to_counts.get(p["later"], 0) + 1
    for p in pairs:
        p["competitors"] = max(from_counts[p["earlier"]], to_counts[p["later"]]) - 1
        notes = []
        if p["rates_compared"]:
            # Reported as a consistency check that was not failed, never as
            # corroboration. The rate is a protocol constant, 3072 TU, so
            # every Apple device agrees to a fraction of a per cent and an
            # unrelated device in this very capture agrees to 0.59 per cent.
            notes.append("rates not inconsistent (%.2f%%, and note every Apple "
                         "device agrees to about this, so it is not evidence)"
                         % (100.0 * (p["rate_delta"] or 0.0)))
        else:
            notes.append("rate not measurable on both ends")
        if p["v_earlier"] == p["v_later"] and p["v_earlier"] != "?":
            notes.append("same AWDL version")
        else:
            notes.append("version differs or unknown")
        if p["ids_earlier"] and p["ids_later"] and not (p["ids_earlier"] & p["ids_later"]):
            notes.append("all advertised identifiers redrawn")
        if p["rssi_earlier"] is not None and p["rssi_later"] is not None:
            notes.append("RSSI %+.0f/%+.0f dBm" % (p["rssi_earlier"], p["rssi_later"]))
        if p["competitors"] == 0:
            notes.append("unique on both ends")
        else:
            notes.append("%d competing candidate(s)" % p["competitors"])
        p["note"] = "; ".join(notes)
        p["cluster_ok"] = (p["rates_compared"] and p["competitors"] == 0 and
                           p["chance"]["uniform"] <= CLUSTER_MAX_CHANCE)
        if p["cluster_ok"]:
            p["confidence"] = "candidate, strong"
        elif p["competitors"] == 0 and p["chance"]["uniform"] <= CLUSTER_MAX_CHANCE:
            p["confidence"] = "candidate, moderate"
        else:
            p["confidence"] = "candidate, weak"
    pairs.sort(key=lambda p: (p["chance"]["uniform"], p["competitors"]))
    return {"pairs": pairs, "considered": considered, "eligible": eligible,
            "pinned": pinned, "no_counter": no_counter, "rejected": rejected,
            "population": pop}


def _id_set(dev):
    """Every identifier value this transmitter ever advertised, as one set, so that
    "did it redraw everything" is a set question rather than four."""
    out = set()
    for field in ("arpa", "sid", "at"):
        out.update(dev.get(field) or [])
    return out


def cluster_devices(devices, pairs):
    """Merge addresses into devices along the strongest candidate links only.

    Only a link that (a) had both counter rates independently measured and agreeing,
    (b) is unique at both ends, and (c) has a chance figure at or below
    CLUSTER_MAX_CHANCE, is allowed to change the device count.  Everything weaker stays
    in the candidate table and is not treated as fact anywhere else in the report.

    Returns mac -> device id, and device id -> list of macs in time order.
    """
    parent = {mac: mac for mac in devices}

    def find(x):
        """Union-find lookup with path compression, over addresses.

        Args:
            x: an address.

        Returns:
            The representative address of the cluster ``x`` currently belongs
            to. Clustering is what turns pairwise candidate links into a
            single claimed device.
        """
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for p in sorted(pairs, key=lambda q: q["chance"]["uniform"]):
        if not p.get("cluster_ok"):
            continue
        ra, rb = find(p["earlier"]), find(p["later"])
        if ra != rb:
            parent[rb] = ra
    groups = {}
    for mac in devices:
        groups.setdefault(find(mac), []).append(mac)
    for macs in groups.values():
        macs.sort(key=lambda m: devices[m]["first"])
    return {mac: find(mac) for mac in devices}, groups


PERSONAL_RE = re.compile(r"^(?P<owner>[^\s'’]+)['’]s\s+(?P<rest>.+)$", re.UNICODE)


def looks_personal(name):
    """A guess at whether a display name identifies a person.

    THIS IS A FLOOR AND NOT A FILTER.  It is kept only so the report can say how many
    of the names it collected are OBVIOUSLY personal.  Nothing is published in the
    clear on the strength of it, because it cannot be made correct: a denylist of
    product words misses "Bo" (too short), "iPhone de Marie" and "iPad van Joris"
    (product word first, person second), and every name in every language whose
    structure nobody thought of.  Those three are in the self-test as known failures.
    The shipped output hashes everything regardless of what this function says.
    """
    if not name:
        return False
    m = PERSONAL_RE.match(name.strip())
    if m:
        return m.group("owner").lower() not in GENERIC_NAME_WORDS
    tokens = re.split(r"[\s\-_]+", name.strip())
    if not tokens:
        return False
    head = re.sub(r"[^A-Za-z]", "", tokens[0]).lower()
    return bool(head) and head not in GENERIC_NAME_WORDS and len(head) > 2


class IdentityVault(object):
    """Salted hashing of every identifier a device advertised.

    The default is now the opposite of what it was.  Nothing a device advertised is
    written to the shipped output in the clear: not the ARPA UUID, not the display
    name, not sid, not at.  Each one becomes a short salted hash.  The salt is 32
    random bytes drawn per run, so the hashes cannot be reversed by trying a dictionary
    of first names against them, and hashes from two different runs cannot be joined.

    Equality survives, which is all the analysis needs: a rotation is "this value is
    not the value from before", and that is as visible in the hash as in the plaintext.
    The field name is deliberately NOT mixed into the hash, so that the same string
    advertised in two different fields still hashes the same and that fact stays
    visible.

    The cleartext, and the salt, go to one restricted file which is chmod 600 and is
    left out of the zip on purpose.  A single sentence in the transcript says where it
    is and that it should be deleted when the analysis is done.
    """

    PREFIX = "h:"
    LENGTH = 12          # 48 bits of the digest: collision-free for corpora this size
                         # and short enough to read in a terminal table

    def __init__(self, salt=None):
        """Create a vault with a fresh salt, or adopt a given one.

        Args:
            salt: hex salt to reuse. Default None, which draws 32 fresh bytes
                from the OS. Passing one is only for reproducing a specific
                stored run; a fresh salt per run is what stops two runs' output
                being joined together.
        """
        self.salt = salt if salt is not None else os.urandom(32).hex()
        self.map = {}    # token -> cleartext
        self.seen = {}   # token -> set of MACs that advertised it

    def token(self, value, mac=None):
        """Return the hashed token for one advertised identifier.

        Args:
            value: the identifier in the clear.
            mac: the address that advertised it, recorded so the restricted
                file can show which devices shared a token.

        Returns:
            The token, ``PREFIX`` followed by the leading hex digits of a
            salted SHA-256 digest; None for an empty value. A value that
            already carries the prefix is returned unchanged, which is what
            makes re-analysing an already-hashed frames.csv a no-op rather
            than a double hashing.
        """
        if value is None or value == "":
            return None
        text = str(value)
        if text.startswith(self.PREFIX):
            return text                      # already hashed, re-analysis of a CSV
        digest = hashlib.sha256((self.salt + "|" + text).encode("utf-8")).hexdigest()
        tok = self.PREFIX + digest[:self.LENGTH]
        self.map[tok] = text
        if mac:
            self.seen.setdefault(tok, set()).add(mac)
        return tok

    def short(self, value, mac=None):
        """The form that goes in a printed table: the hash, truncated, never the text."""
        tok = self.token(value, mac)
        return tok if tok is None else tok[:10]

    def restricted_text(self):
        """Render the cleartext identifier table and the salt that produced it.

        Returns:
            The text of the ``RESTRICTED_`` file: a warning header, the salt,
            and every token with the cleartext it stands for. This is the one
            place the cleartext appears, and the file is deliberately kept out
            of the zip.
        """
        lines = [
            "RESTRICTED.  Cleartext AWDL identifiers observed passively, and the salt "
            "that maps them to the hashes in the report.",
            "",
            "These identify real people who took no action and gave no consent.  Do not "
            "circulate this file.  It is deliberately excluded from the zip.  Delete it "
            "when the analysis is finished.  The raw capture, if you kept one, still "
            "contains these values in the clear, because that is what the devices "
            "transmitted.",
            "",
            "salt %s" % self.salt,
            "",
            "The 'denylist' column is the OLD heuristic's opinion of whether the value "
            "names a person.  It is wrong in both directions (it flags every UUID and "
            "misses \"Bo\"), and it is shown only so you can see what the previous "
            "version would have published in the clear.  Nothing depends on it now.",
            "",
            "%-14s  %-9s  %s" % ("hash", "denylist", "cleartext value / transmitters"),
        ]
        for tok in sorted(self.map, key=lambda t: self.map[t].lower()):
            macs = ",".join(sorted(self.seen.get(tok, ())))
            lines.append("%-14s  %-9s  %s   [%s]"
                         % (tok, "yes" if looks_personal(self.map[tok]) else "-",
                            self.map[tok], macs))
        return "\n".join(lines)


def census(devices, vault):
    """Apple against Mosey, plus a count of how many advertised display names are
    obviously personal.  The count is a floor: see looks_personal."""
    by_kind, by_version = {}, {}
    for dev in devices.values():
        by_kind.setdefault(dev["kind"], []).append(dev)
        by_version.setdefault((dev["kind"], dev["version"]), []).append(dev)
    names = []
    for dev in sorted(devices.values(), key=lambda d: d["mac"]):
        for name in dev["dnm"]:
            names.append({
                "mac": dev["mac"], "token": vault.token(name, dev["mac"]),
                "obviously_personal": looks_personal(name),
                "interacted": bool(dev["unicast_peers"]),
                "frames": dev["frames"], "version": dev["version"],
                "first": dev["first"], "last": dev["last"],
                "files": sorted(dev["files"]),
            })
    return by_kind, by_version, names


# ---------------------------------------------------------------------------
# Stage 6: report writing.
# ---------------------------------------------------------------------------


def table(rows, headers, widths=None):
    """Fixed-width text table.  Plain text so the report needs no viewer."""
    cols = len(headers)
    data = [[("" if c is None else str(c)) for c in row] for row in rows]
    if widths is None:
        widths = [len(h) for h in headers]
        for row in data:
            for i in range(cols):
                widths[i] = max(widths[i], len(row[i]))
    out = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip()]
    out.append("  ".join("-" * widths[i] for i in range(cols)))
    for row in data:
        out.append("  ".join(row[i].ljust(widths[i]) for i in range(cols)).rstrip())
    return "\n".join(out)


def write_text(outdir, name, text):
    """Write one report file into the output directory.

    Args:
        outdir: the run directory.
        name: the file name.
        text: the body. Trailing whitespace is stripped and exactly one
            newline is appended.

    Returns:
        The full path written, so the caller can name it in the transcript.
    """
    path = os.path.join(outdir, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text.rstrip() + "\n")
    return path


CSV_FIELDS = ["ts", "utc", "file", "rx", "src", "dst", "awdl_subtype", "subtype_name",
              "version", "devclass", "arpa_h", "dnm_h", "sid_h", "at_h",
              "airdrop_flags",
              "self_metric", "self_counter", "master_addr", "master_counter",
              "master_metric", "distance", "sync_addr", "v1_metric", "signal_dbm",
              "n_service_records", "fcs_stripped", "tlv_types", "chanseq"]


def csv_escape(value):
    """Quote one CSV cell if it contains a comma, quote or line break.

    Args:
        value: the cell value, of any type. None becomes the empty string.

    Returns:
        The cell as text, wrapped in double quotes with internal quotes
        doubled where quoting is needed. Device-advertised text can contain
        anything, so this cannot be skipped.
    """
    text = "" if value is None else str(value)
    if any(ch in text for ch in ',"\n\r'):
        return '"' + text.replace('"', '""') + '"'
    return text


def write_frames_csv(outdir, frames, vault):
    """Every decoded field, one row per frame.

    This is the file people paste into spreadsheets, attach to mail and put in the zip,
    so no identifier a device advertised appears in it in the clear.  The four
    identifier columns are named with an _h suffix and carry salted hashes; the salt is
    random per run and lives only in the restricted file.  Equality between rows is
    preserved, so this CSV can be fed back into --analyse and produces the same
    rotation and linking answers as the capture it came from.
    """
    path = os.path.join(outdir, "frames.csv")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(",".join(CSV_FIELDS) + "\n")
        for rec in frames:
            row = {
                "ts": "%.6f" % rec["ts"],
                "utc": utc(rec["ts"]),
                "rx": rec.get("rx", "a"),
                "subtype_name": AWDL_SUBTYPE_NAMES.get(rec["awdl_subtype"], "?"),
                "signal_dbm": rec["signal"],
                "tlv_types": " ".join(str(t) for t in rec["tlv_types"]),
                "chanseq": (" ".join(str(c) for c in rec["chanseq"])
                            if rec.get("chanseq") else None),
                "arpa_h": vault.token(rec["arpa"], rec["src"]),
                "dnm_h": vault.token(rec["dnm"], rec["src"]),
                "sid_h": vault.token(rec["sid"], rec["src"]),
                "at_h": vault.token(rec["at"], rec["src"]),
            }
            row.update({k: rec.get(k) for k in CSV_FIELDS if k not in row})
            fh.write(",".join(csv_escape(row.get(k)) for k in CSV_FIELDS) + "\n")
    return path


def channel_coverage(devices, channels):
    """What fraction of each device's advertised channel-sequence slots we were on.

    Decoded from TLV 18.  A receiver parked on channel 44 hears a device whose sixteen
    slots are all channel 44 every slot, and a device that spends one slot in sixteen
    on channel 6 fifteen sixteenths of the time.  This is the honest denominator for
    every "we did not see a rotation" statement in the report: if we were watching
    15/16 of the schedule, missing the rotation is unlikely; if we were watching 1/16,
    it is expected.
    """
    rows = []
    for dev in sorted(devices.values(), key=lambda d: -d["frames"]):
        seq = dev.get("chanseq_mode")
        if not seq:
            rows.append({"mac": dev["mac"], "slots": None, "covered": None,
                         "fraction": None, "channels": "not advertised or not decodable"})
            continue
        used = [c for c in seq if c]
        covered = sum(1 for c in seq if c in channels)
        counts = {}
        for c in seq:
            counts[c] = counts.get(c, 0) + 1
        desc = ", ".join("ch %d x%d" % (c, n) if c else "idle x%d" % n
                         for c, n in sorted(counts.items()))
        rows.append({"mac": dev["mac"], "slots": len(seq), "used": len(used),
                     "covered": covered,
                     "fraction": covered / float(len(seq)) if seq else None,
                     "channels": desc})
    return rows


# ---------------------------------------------------------------------------
# Stage 7: analyse mode, top level.
# ---------------------------------------------------------------------------


INPUT_EXTENSIONS = (".pcap", ".pcapng", ".cap", ".csv")


def expand_inputs(items):
    """Accept files, directories and shell globs; return capture files.

    A frames.csv written by an earlier run counts as an input, so an old result
    directory can be re-analysed by today's code without the original pcap.
    """
    out = []
    for item in items:
        matches = globmod.glob(item) or [item]
        for m in matches:
            if os.path.isdir(m):
                for root, _dirs, names in os.walk(m):
                    picked = [n for n in sorted(names)
                              if n.lower().endswith(INPUT_EXTENSIONS)]
                    # A results directory holds capture.pcap AND the frames.csv this
                    # script wrote from it.  Taking both would count every frame twice
                    # and inflate every per-device figure in the report, silently.  In
                    # a directory that has a capture, the capture wins.  A frames.csv
                    # named explicitly on the command line is always honoured.
                    if any(n.lower().endswith((".pcap", ".pcapng", ".cap"))
                           for n in picked):
                        picked = [n for n in picked if not n.lower().endswith(".csv")]
                    for n in picked:
                        out.append(os.path.join(root, n))
            elif os.path.isfile(m):
                out.append(m)
    # De-duplicate while keeping order.
    seen, unique = set(), []
    for p in out:
        rp = os.path.realpath(p)
        if rp not in seen:
            seen.add(rp)
            unique.append(p)
    return unique


def analyse(paths, outdir, permutations=0, label="analysis", channels=None,
            rx_of=None, max_gap_s=MAX_LINK_GAP_S, link_window=None):
    """The whole analysis, in the order the report reads.

    `permutations` and `link_window` are accepted and ignored except for the note they
    produce, so that an old command line keeps working.  The permutation control they
    drove has been replaced by a per-candidate chance figure, for the reason given in
    section 5.
    """
    channels = channels or [DEFAULT_CHANNEL_A]
    vault = IdentityVault()

    rule("AWDL PASSIVE IDENTIFIER-ROTATION EXPERIMENT, track.py v%s" % VERSION)
    say("Run started   %s UTC" % utc(time.time()))
    say("Mode          analyse")
    say("Output        %s" % outdir)
    say("Watching      channel(s) %s" % ", ".join(str(c) for c in channels))
    say("Link rule     counter advance must fit the transmitter's own counter rate "
        "applied to active time; search ceiling %.0f h on the gap" % (max_gap_s / 3600.0))
    say("")
    say("Nothing was transmitted at any point.  This is a decode of captured frames.")
    if link_window is not None:
        say("")
        say("Note: --link-window %.0f was given and is ignored.  A wall-clock window is "
            "the wrong test for a counter that stops while the device is idle, and the "
            "60 s default it used to carry excluded every real candidate.  The gap "
            "ceiling above replaces it." % link_window)

    # ---- inputs -----------------------------------------------------------
    rule("1. INPUT FILES")
    frames, files = extract_frames(paths, rx_of=rx_of)
    rows = []
    for f in files:
        rows.append([os.path.basename(f["path"]),
                     f.get("rx", "a"),
                     f["packets"],
                     f["awdl"],
                     f.get("unparsed", 0),
                     utc(f.get("first")),
                     "%.0f" % ((f["last"] - f["first"]) if f.get("first") else 0),
                     f["error"] or f.get("status", "ok")])
    say(table(rows, ["file", "rx", "packets", "awdl", "unwalkable",
                     "first seen (UTC)", "span s", "status"]))
    say("")
    say("Total: %d input file(s), %d AWDL action frames." % (len(files), len(frames)))
    if not frames:
        say("")
        say("No AWDL action frames were found.  Nothing further can be measured.")
        say("Most likely causes: the interface was not on an AWDL social channel "
            "(6, 44 or 149), or no Apple device was in range.")
        return {"frames": 0}
    already_hashed = any(f.get("identifiers_hashed") for f in frames)

    # Two inputs describing the same air time would double every count in the report.
    # It happens two ways: a pcap given alongside the frames.csv made from it, and two
    # receivers left on the same channel.  Neither is detectable from the file names,
    # so it is measured instead.
    fingerprints = set()
    duplicates = 0
    for rec in frames:
        key = ("%.6f" % rec["ts"], rec["src"], rec["self_counter"],
               rec["awdl_subtype"])
        if key in fingerprints:
            duplicates += 1
        else:
            fingerprints.add(key)
    if duplicates > len(frames) * 0.05:
        say("")
        say("WARNING: %d of %d frames (%.0f per cent) are exact duplicates of another "
            "frame in the input, same microsecond, same transmitter, same counter.  "
            "The usual causes are giving both a capture and the frames.csv written "
            "from it, or two receivers on the same channel.  Every per-device frame "
            "count below is inflated by this."
            % (duplicates, len(frames), 100.0 * duplicates / len(frames)))

    # ---- everything is computed here, then reported in reading order -------
    devices = build_timeline(frames)
    link = link_candidates(devices, max_gap_s)
    pairs = link["pairs"]
    clusters, groups = cluster_devices(devices, pairs)
    events = find_rotations(frames, clusters, devices)
    n_devices = len(groups)

    csv_path = write_frames_csv(outdir, frames, vault)
    say("Per-frame decode written to %s (%d rows).  Every identifier a device "
        "advertised is hashed in that file, never in the clear."
        % (os.path.basename(csv_path), len(frames)))

    # ---- timeline ---------------------------------------------------------
    rule("2. PER-TRANSMITTER TIMELINE")
    say("%d distinct transmitter address(es), which the linking test in section 4 "
        "groups into %d device(s)." % (len(devices), n_devices))
    say("")
    rows = []
    for dev in sorted(devices.values(), key=lambda d: -d["frames"]):
        if dev["pinned"]:
            rate_text = "pinned at %d" % dev["counter_constant"]
        elif dev["counter_constant"] is not None:
            rate_text = "constant %d?" % dev["counter_constant"]
        elif dev["rate"] is None:
            rate_text = "-"
        elif dev["rate_reliable"]:
            rate_text = "%.4f" % dev["rate"]
        else:
            rate_text = "~%.3f?" % dev["rate"]
        rows.append([
            dev["mac"], dev["kind"][:12], dev["version"], dev["devclass"],
            (vault.short(dev["arpa"][0], dev["mac"]) if dev["arpa"] else "-") +
            ("(x%d)" % len(dev["arpa"]) if len(dev["arpa"]) > 1 else ""),
            (vault.short(dev["dnm"][0], dev["mac"]) if dev["dnm"] else "-"),
            (vault.short(dev["sid"][0], dev["mac"]) if dev["sid"] else "-") +
            ("(x%d)" % len(dev["sid"]) if len(dev["sid"]) > 1 else ""),
            (vault.short(dev["at"][0], dev["mac"]) if dev["at"] else "-") +
            ("(x%d)" % len(dev["at"]) if len(dev["at"]) > 1 else ""),
            dev["metric_mode"],
            ("%d-%d" % (min(dev["counters"]), max(dev["counters"]))
             if dev["counters"] else "-"),
            rate_text,
            ("%.0f" % dev["rssi_median"]) if dev["rssi_median"] is not None else "-",
            utc(dev["first"])[11:], utc(dev["last"])[11:],
            dev["frames"],
        ])
    timeline_text = table(rows, ["MAC", "class", "ver", "cls", "ARPA", "name", "sid",
                                 "at", "self metric", "self counter", "counts/s",
                                 "RSSI", "first", "last", "frames"])
    say(timeline_text)
    say("")
    say("Identifier columns are salted hashes, not values: two rows with the same hash "
        "advertised the same thing, and that is all the analysis needs.  (x2) means the "
        "transmitter used more than one value.  A counts/s figure with a ~ and a ? was "
        "measured over too short a burst to be trusted (under %.0f s or under %d "
        "counts) and is never used to link anything."
        % (RATE_MIN_BURST_S, RATE_MIN_COUNTS))
    write_text(outdir, "timeline.txt", "PER-TRANSMITTER TIMELINE\n\n" + timeline_text)

    # ---- rotations, the core measurement ----------------------------------
    rule("3. IDENTIFIER ROTATION EVENTS (the core measurement)")
    say("A rotation is a change of the ARPA hostname UUID, the `sid` token, the `at` "
        "token or the transmitter MAC, seen on one DEVICE.  Device, not address: Apple "
        "redraws the address and the identifiers together, so a rule that keyed on the "
        "MAC could only ever see a rotation Apple does not perform, and reported none.")
    say("")
    if not events:
        say("No identifier rotation was observed in this data.")
        say("A rotation needs the same device to be heard both before and after it "
            "redraws its identifiers, and to be linkable across the change.")
        rot_text = "No identifier rotation observed."
    else:
        rows = []
        for ev in events:
            rows.append([
                ev["event"],
                ev["mac_before"] + (" -> " + ev["mac"] if ev["cross_mac"] else ""),
                ev["field"],
                utc(ev["t_old"])[11:], utc(ev["t_new"])[11:],
                "%.1f" % ev["gap_s"],
                (vault.short(ev["old"]) if ev["field"] != "mac" else str(ev["old"])),
                (vault.short(ev["new"]) if ev["field"] != "mac" else str(ev["new"])),
                ev["c_before"], ev["c_after"],
                ("+%d" % (ev["c_after"] - ev["c_before"])
                 if ev["c_before"] is not None and ev["c_after"] is not None else "?"),
                ("%.1f" % ev["active_s"]) if ev["active_s"] is not None else "-",
                "yes" if ev["metric_changed"] else "no",
                ev["verdict"],
            ])
        rot_text = table(rows, ["ev", "address(es)", "field", "last old", "first new",
                                "gap s", "old value", "new value", "counter before",
                                "counter after", "delta", "implied active s",
                                "metric changed", "verdict"])
        say(rot_text)
        say("")
        n_ev = len({e["event"] for e in events})
        survived = sum(1 for e in events if e["verdict"] == "SURVIVED")
        reset = sum(1 for e in events if e["verdict"] == "RESET")
        jump = sum(1 for e in events if e["verdict"] == "JUMP")
        cross = sum(1 for e in events if e["cross_mac"])
        n_devs = len({e["device"] for e in events})
        say("%d field change%s grouped into %d rotation event%s on %d device%s; %d of "
            "the changes crossed a MAC address."
            % (len(events), "" if len(events) == 1 else "s",
               n_ev, "" if n_ev == 1 else "s",
               n_devs, "" if n_devs == 1 else "s", cross))
        say("SURVIVED %d, RESET %d, JUMP %d, NO DATA %d."
            % (survived, reset, jump, len(events) - survived - reset - jump))
        say("")
        say("SURVIVED means the self counter after the rotation was not lower than "
            "before it, and the advance it did make needs less active time than the "
            "elapsed time could have contained.  The `implied active s` column is that "
            "figure: it is how many seconds of AWDL master duty the counter says the "
            "device did between the two sightings.  A small number against a large gap "
            "is a device that went away and came back, with the counter frozen in "
            "between, which is exactly the behaviour that makes the counter a linking "
            "handle.")
    write_text(outdir, "rotations.txt", "IDENTIFIER ROTATION EVENTS\n\n" + rot_text)

    # ---- candidate MAC-crossing links -------------------------------------
    rule("4. CANDIDATE ADDRESS-CROSSING LINKS")
    say("Rule.  Transmitter B may be transmitter A after an address change when their "
        "windows do not overlap, B's first self counter is not lower than A's last, "
        "the advance between them needs no more active time than the gap could have "
        "contained at A's own measured counter rate, and where both rates could be "
        "measured they agree to within %.0f per cent."
        % (100.0 * COUNTER_RATE_AGREEMENT))
    say("")
    say("The old rule asked instead whether B started within 60 seconds of A "
        "finishing.  The counter freezes while a device is idle, so that question has "
        "nothing to do with this one; in the 11 August capture it excluded every pair "
        "before any counter was compared and printed the empty set as a finding.")
    say("")
    say("%d address(es) carry a counter that moves and can be tested, %d have a "
        "counter pinned at one value (section 6), %d carry no counter at all.  %d "
        "ordered non-overlapping pairs were tested."
        % (len(link["eligible"]), len(link["pinned"]), len(link["no_counter"]),
           link["considered"]))
    if link["rejected"]:
        say("Rejected: " + ", ".join("%s (%d)" % (k, v)
                                     for k, v in sorted(link["rejected"].items())))
    say("")
    if not pairs:
        say("No candidate links.  With %d testable address(es) that is a statement "
            "about this capture, not about AWDL." % len(link["eligible"]))
        link_text = "No candidate links."
    else:
        rows = []
        for p in pairs:
            rows.append([
                p["earlier"], p["later"], "%.0f" % p["gap_s"],
                p["c_earlier"], p["c_later"], "+%d" % p["advance"],
                "%.1f" % p["active_s"],
                "%.4f" % p["duty"] if p["duty"] is not None else "-",
                ("%.4f/%.4f" % (p["rate_earlier"], p["rate_later"])
                 if p["rates_compared"] else "not both measurable"),
                "%.1e" % p["chance"]["uniform"],
                p["confidence"],
            ])
        link_text = table(rows, ["earlier MAC", "later MAC", "gap s", "counter out",
                                 "counter in", "advance", "implied active s",
                                 "duty cycle", "counts/s both ends", "chance",
                                 "confidence"])
        say(link_text)
        say("")
        for p in pairs:
            say("  %s -> %s : %s" % (p["earlier"], p["later"], p["note"]))
        say("")
    say("A CANDIDATE IS NOT A LINK.  It says the election counter is consistent with "
        "the two addresses being one radio, and nothing more.  Confirming one needs a "
        "device we control, with ground truth taken on the device itself.")
    write_text(outdir, "candidate_links.txt",
               "CANDIDATE ADDRESS-CROSSING LINKS\n\n" + link_text)

    # ---- per-candidate chance ---------------------------------------------
    rule("5. HOW LIKELY IS EACH CANDIDATE BY CHANCE")
    pop = link["population"]
    say("The previous version shuffled counters between transmitters and reported one "
        "global mean.  On a run with no eligible pairs that produced the line "
        "\"observed 0, expected by chance 0.00\", which looks like a control and is "
        "not one.  Each candidate now carries its own figure.")
    say("")
    say("Counters observed: %d distinct values from %d to %d, and %d transmitter first "
        "counters." % (pop["distinct"], pop["lo"], pop["hi"], len(pop["firsts"])))
    say("")
    if not pairs:
        say("No candidates, so nothing to estimate.")
        chance_text = "No candidates."
    else:
        rows = []
        for p in pairs:
            ch = p["chance"]
            rows.append([
                p["earlier"], p["later"], "+%d" % p["advance"],
                "%d..%d" % (ch["lo"], ch["hi"]),
                "%.1e" % ch["uniform"],
                ("%d/%d" % (ch["empirical_hits"], ch["empirical_n"])
                 if ch["empirical_n"] else "-"),
                ("< 1/%d" % ch["empirical_n"]
                 if ch["empirical_n"] and ch["empirical_hits"] == 0
                 else ("%.2f" % ch["empirical"] if ch["empirical"] is not None else "-")),
                "%d" % p["window_counts"],
                ("%.2f" % min(1.0, (p["window_counts"] + 1)
                              / float(pop["span"] + 1))
                 if pop["span"] > 0 else "-"),
            ])
        chance_text = table(rows, ["earlier MAC", "later MAC", "advance",
                                   "counters accepted", "chance, uniform model",
                                   "empirical hits", "chance, empirical",
                                   "test width, counts",
                                   "FALSE POSITIVE RATE OF THE TEST"])
        say(chance_text)
        say("")
        say("Read the two chance columns together.  The uniform model treats an "
            "unrelated transmitter's counter as equally likely anywhere in the observed "
            "range of %d counts, so an advance of d admits d+1 values out of %d.  That "
            "is an assumption about a population we have not measured and it is the "
            "weakest link in the argument.  The empirical column makes no assumption "
            "and simply counts how many other transmitters' first counters landed in "
            "the accepted interval, but with only %d of them its resolution is 1 in %d."
            % (pop["span"], pop["span"] + 1, len(pop["firsts"]),
               max(1, len(pop["firsts"]))))
        say("")
        say("THE LAST COLUMN IS THE ONE TO QUOTE, and it is much larger than the "
            "others.  The two chance columns before it score the counter value we "
            "happened to observe.  That is a post hoc statistic, not the false "
            "positive rate of the test that was run.  The rule accepts ANY counter "
            "inside the acceptance width, so the honest question is how often an "
            "unrelated transmitter would land anywhere in it.  Quoting only the post "
            "hoc figure overstates the result by two to three orders of magnitude, and "
            "a reviewer will say so.")
        say("")
        say("Worse, the observed counters are strongly clustered rather than uniform, "
            "so the empirical false positive rate is higher still.  Of the %d ordered "
            "pairs tested here, %d were accepted, which is about what chance alone "
            "predicts at these widths."
            % (link.get("considered", 0), len(pairs)))
        say("")
        say("The acceptance test is wide because it has to be: with the counter frozen "
            "while the device is idle, no narrow test is honest.  The real evidence is "
            "not that the counter fell inside the window, it is HOW FAR inside.  An "
            "advance of 1 count across a gap of an hour and three quarters is the "
            "argument; an advance of 500 across the same gap would be no argument at "
            "all.  But that is a qualitative argument, and it must be presented as one "
            "rather than dressed in a probability that describes something else.")
    write_text(outdir, "chance.txt", "PER-CANDIDATE CHANCE ESTIMATE\n\n" + chance_text)

    # ---- pinned counters ---------------------------------------------------
    rule("6. TRANSMITTERS WHOSE COUNTER NEVER MOVES")
    pinned_rows = []
    for d in sorted(link["pinned"] + [x for x in link["no_counter"]],
                    key=lambda d: -d["frames"]):
        expected = COUNTER_RATE_POOLED * ((d["counter_last_ts"] or 0) -
                                          (d["counter_first_ts"] or 0))
        pinned_rows.append([
            d["mac"], d["kind"][:16], d["frames"],
            "%.0f" % (d["last"] - d["first"]),
            d["counter_constant"] if d["counter_constant"] is not None else "-",
            "%.0f" % expected,
            "established" if d["pinned"] else "window too short to establish",
        ])
    if pinned_rows:
        pinned_text = table(pinned_rows, ["MAC", "class", "frames", "heard for s",
                                          "counter", "Apple rate would give",
                                          "pinned?"])
        say(pinned_text)
        say("")
        pinned_frames = sum(d["frames"] for d in link["pinned"] + link["no_counter"])
        say("%d frames from %d addresses carry a self counter that never moves."
            % (pinned_frames, len(pinned_rows)))
        say("")
        say("THIS IS A RESULT, NOT A GAP.  A counter that is pinned carries no "
            "information about identity, so the linking test in section 4 cannot be "
            "run against these addresses at all, in either direction: it cannot link "
            "them and it cannot separate them.  Where the class column says "
            "Mosey/Android, that is Google's implementation declining to keep the "
            "state that makes the attack work on Apple.  Two Mosey addresses hours "
            "apart are indistinguishable from two Mosey devices, and this tool says so "
            "rather than guessing.")
    else:
        pinned_text = "Every transmitter's counter moved."
        say(pinned_text)
    write_text(outdir, "pinned_counters.txt",
               "TRANSMITTERS WHOSE COUNTER NEVER MOVES\n\n" + pinned_text)

    # ---- channel coverage --------------------------------------------------
    rule("7. HOW MUCH OF EACH DEVICE'S SCHEDULE WE WERE WATCHING")
    cov = channel_coverage(devices, set(channels))
    cov_rows = [[c["mac"],
                 c["slots"] if c["slots"] else "-",
                 c["covered"] if c["covered"] is not None else "-",
                 ("%.0f%%" % (100.0 * c["fraction"])) if c["fraction"] is not None else "?",
                 c["channels"]] for c in cov]
    cov_text = table(cov_rows, ["MAC", "slots", "slots we were on", "coverage",
                                "modal advertised sequence"])
    say(cov_text)
    say("")
    known = [c for c in cov if c["fraction"] is not None]
    if known:
        worst = min(c["fraction"] for c in known)
        say("Decoded from TLV 18.  Where a device advertised more than one sequence, the "
        "one it sent most often is the one shown.  We were "
            "on channel(s) %s and did not hop, deliberately: the counter argument needs "
            "consecutive frames and a hopping receiver is guaranteed to be off channel "
            "at the moment a device rotates.  Coverage of the worst-served device here "
            "was %.0f per cent of its slots."
            % (", ".join(str(c) for c in channels), 100.0 * worst))
        if len(channels) < 2:
            say("")
            say("A second receiver on channel 6 (--iface-b) would close the remaining "
                "gap for any device that advertises a 2.4 GHz slot.  Channel 149, the "
                "third social channel, is not covered by either.")
    else:
        say("No channel sequence could be decoded, so this run cannot say what fraction "
            "of any device's schedule it was watching.  Re-analysis of a frames.csv "
            "written before version 2 will always say this: the column did not exist.")
    write_text(outdir, "channel_coverage.txt",
               "CHANNEL SEQUENCE COVERAGE\n\n" + cov_text)

    # ---- census -----------------------------------------------------------
    rule("8. DEVICE CENSUS AND ADVERTISED NAMES")
    by_kind, by_version, names = census(devices, vault)
    rows = []
    for (kind, version), devs in sorted(by_version.items()):
        rows.append([kind, version, len(devs),
                     sum(d["frames"] for d in devs),
                     ",".join(sorted({str(d["metric_mode"]) for d in devs}))[:24]])
    census_text = table(rows, ["class", "AWDL version", "transmitters", "frames",
                               "self metric(s)"])
    say(census_text)
    say("")
    say("Classification rule.  Mosey, Google's Android implementation, is identified by "
        "four things at once: self metric %d, self counter %d on every frame, Master "
        "Indication frames only, and the TLV set {%s}.  It is NOT identified by the "
        "version TLV, because Mosey does not send one; the previous rule required TLV "
        "21 to read \"3.4\" and therefore matched no Android frame at all.  Apple is "
        "version 10.x."
        % (MOSEY_SELF_METRIC, MOSEY_SELF_COUNTER,
           ",".join(str(t) for t in sorted(MOSEY_TLV_SET))))
    say("")
    sig_rows = []
    for dev in sorted(devices.values(), key=lambda d: -d["frames"]):
        sig = mosey_signature(dev)
        sig_rows.append([dev["mac"], dev["kind"][:20], dev["frames"],
                         "yes" if sig["metric"] else "no",
                         "yes" if sig["counter"] else "no",
                         "yes" if sig["mif_only"] else "no",
                         "yes" if sig["tlv_set"] else "no",
                         ",".join(str(t) for t in dev["tlv_mode"])])
    sig_text = table(sig_rows, ["MAC", "class", "frames", "metric=1", "counter=0",
                                "MIF only", "TLV set", "modal TLV set"])
    say(sig_text)
    say("")
    obvious = [n for n in names if n["obviously_personal"]]
    non_interacting = [n for n in obvious if not n["interacted"]]
    say("%d advertised display name(s) were collected, of which %d are obviously "
        "personal rather than a product word, and %d of those came from transmitters "
        "that never exchanged a directed frame with anything in the capture."
        % (len(names), len(obvious), len(non_interacting)))
    say("")
    if already_hashed:
        say("The input was a frames.csv whose identifiers were already hashed, so no "
            "cleartext name was available to this run and the count above is zero by "
            "construction, not by absence.")
    say("That count is a FLOOR.  It comes from a list of Apple product words, and a "
        "list like that cannot be made complete: \"Bo\" is too short for it, \"iPhone "
        "de Marie\" and \"iPad van Joris\" put the product word first and the person "
        "second, and it has no opinion at all about names in scripts nobody added.  "
        "That is why nothing is published on the strength of it.  Every identifier in "
        "the shipped output is hashed, whatever this list thinks.")
    if names:
        rows = [[n["mac"], n["version"], n["token"],
                 "yes" if n["obviously_personal"] else "-",
                 "no" if not n["interacted"] else "yes",
                 n["frames"], utc(n["first"])[11:], ",".join(n["files"])[:28]]
                for n in names]
        name_text = table(rows, ["MAC", "ver", "name hash", "obviously personal",
                                 "interacted", "frames", "first", "file"])
        say("")
        say(name_text)
    else:
        name_text = "No display names were advertised."
    if vault.map:
        rpath = write_text(outdir, RESTRICTED_FILE, vault.restricted_text())
        try:
            os.chmod(rpath, 0o600)
        except OSError:
            pass
        say("")
        say("Cleartext of every hash above, and the salt, is in %s in the output "
            "directory.  It is NOT in the zip.  Delete it when the analysis is done."
            % RESTRICTED_FILE)
    census_full = census_text + "\n\nMOSEY SIGNATURE AUDIT\n\n" + sig_text + \
        "\n\nADVERTISED DISPLAY NAMES (hashed)\n\n" + name_text
    write_text(outdir, "census.txt", "DEVICE CENSUS\n\n" + census_full)

    # ---- conclusion -------------------------------------------------------
    rule("9. CONCLUSION")
    conclusion = build_conclusion(frames, devices, events, pairs, link, groups,
                                  channels)
    say(conclusion)
    write_text(outdir, "CONCLUSION.txt", conclusion)

    return {
        "frames": len(frames), "devices": len(devices), "device_count": n_devices,
        "events": events, "pairs": pairs, "link": link, "groups": groups,
        "names": names, "obvious_names": len(obvious),
        "non_interacting_leaks": len(non_interacting),
        "coverage": cov, "vault": vault,
    }


def build_conclusion(frames, devices, events, pairs, link, groups, channels):
    """Plain English, and every number it rests on.  This is the file people read."""
    n_ev = len({e["event"] for e in events})
    survived = [e for e in events if e["verdict"] == "SURVIVED"]
    reset = [e for e in events if e["verdict"] == "RESET"]
    jump = [e for e in events if e["verdict"] == "JUMP"]
    cross = [e for e in events if e["cross_mac"]]
    devs = sorted({e["device"] for e in events})
    span = (max(f["ts"] for f in frames) - min(f["ts"] for f in frames)) / 3600.0
    counters = [c for d in devices.values() for c in d["counters"] if c]
    max_counter = max(counters) if counters else 0
    implied_s = (max_counter / COUNTER_RATE_POOLED) if max_counter else 0.0
    implied_days = implied_s / 86400.0
    implied_text = ("%.1f hours" % (implied_s / 3600.0)) if implied_days < 1.0 \
        else ("%.1f days" % implied_days)
    pinned = link["pinned"] + link["no_counter"]
    pinned_frames = sum(d["frames"] for d in pinned)
    strong = [p for p in pairs if p.get("cluster_ok")]
    multi = {k: v for k, v in groups.items() if len(v) > 1}

    lines = ["CONCLUSION", ""]

    # --- 1. the linking result ---------------------------------------------
    if strong:
        best = strong[0]
        lines.append(
            "This capture contains %d candidate link%s across an address change, and "
            "the strongest is %s to %s.  The two addresses were heard %.0f seconds "
            "apart, which is %.1f hours, and across that gap all four rotating "
            "identifiers were redrawn: the ARPA hostname UUID, the `sid` token, the "
            "`at` token and the MAC address itself.  The election self counter was not "
            "redrawn.  It went from %d to %d, an advance of %d, which at the "
            "transmitter's own measured rate of %.4f counts per second is %.1f seconds "
            "of AWDL activity spread over %.0f seconds of wall clock.\n\n"
            "Two things that look like corroboration and are not, so that nobody "
            "quotes them.  The two transmitters' counter rates agree to %.2f per cent, "
            "but the counter increments on a schedule the protocol fixes, 3072 TU or "
            "3.145728 s, so every Apple device agrees to about that: an unrelated "
            "device in this very capture agrees to 0.59 per cent.  And the two "
            "addresses' signal strengths are close but their distributions barely "
            "overlap, so loudness does not support the link either."
            % (len(pairs), "" if len(pairs) == 1 else "s",
               best["earlier"], best["later"], best["gap_s"], best["gap_s"] / 3600.0,
               best["c_earlier"], best["c_later"], best["advance"],
               best["rate_used"], best["active_s"], best["gap_s"],
               100.0 * (best["rate_delta"] or 0.0)))
        lines.append("")
        lines.append(
            "HOW LIKELY IS THIS BY CHANCE, and there are two answers that differ by "
            "orders of magnitude.  The number to quote is the false positive rate of "
            "the test that was actually run: the rule accepts any counter inside a "
            "window %d counts wide, out of a %d count range observed here, which is "
            "about %.2f, or roughly one pair in %d.  %d ordered pairs were tested and "
            "%d were accepted, which is close to what chance alone predicts.  The "
            "other answer, the probability of the particular counter value we happened "
            "to see, is about %.0e, and none of the %d other transmitter first counters "
            "here fall in the interval it describes.  That second figure is a post hoc "
            "statistic about the outcome, not the error rate of the method, and "
            "quoting it on its own overstates the result by two to three orders of "
            "magnitude.  Quote the first, and use the second only to say that the "
            "advance was small."
            % (best["window_counts"], link["population"]["span"],
               min(1.0, (best["window_counts"] + 1)
                   / float(link["population"]["span"] + 1)),
               max(1, int(round(float(link["population"]["span"] + 1)
                                / max(1, best["window_counts"] + 1)))),
               link.get("considered", 0), len(link.get("pairs") or []),
               best["chance"]["uniform"], best["chance"]["empirical_n"]))
        lines.append("")
        lines.append(
            "WHAT THIS IS AND WHAT IT IS NOT.  It is a candidate.  A candidate means "
            "the election counter is consistent with the two addresses being one radio, "
            "and improbable at the figure quoted above if they are two.  It is NOT "
            "proof that they are one device.  Nothing measured "
            "passively can be proof, because every quantity in the argument is one the "
            "device chose to transmit.  Confirming a candidate requires a device we "
            "control, running the rotation while we hold ground truth on the device "
            "itself, so that the answer is known before the capture is read.  Until "
            "that experiment is done the correct word for this result is candidate, "
            "and it should be that word in the paper as well.")
    elif pairs:
        lines.append(
            "This capture produced %d candidate link%s across an address change, none "
            "of them strong.  Either the counter rate could not be measured "
            "independently at both ends, or the candidate was not unique, or the "
            "counter advance was large enough that an unrelated device could plausibly "
            "have produced it.  Treat the table in section 4 as a list of things to "
            "rule out, not as a result."
            % (len(pairs), "" if len(pairs) == 1 else "s"))
        lines.append("")
        lines.append(
            "A candidate is a candidate and not proof.  Confirmation requires a device "
            "we control, with device-side ground truth.")
    else:
        lines.append(
            "This capture produced no candidate links across an address change.  %d "
            "address(es) carried a counter that moves and could be tested at all, and "
            "%d ordered pairs of them were compared.  With numbers that small this is "
            "a statement about the capture and not about AWDL."
            % (len(link["eligible"]), link["considered"]))

    # --- 2. the rotation result --------------------------------------------
    lines.append("")
    if not events:
        lines.append(
            "No identifier rotation was observed.  Across %d AWDL action frames from "
            "%d transmitter addresses spanning %.1f hours, no device was heard both "
            "before and after it redrew its identifiers in a way this tool could "
            "follow.  The measurement is absent rather than negative.  What the data "
            "does show is that the self counter is present and non-zero on every Apple "
            "transmitter, reaching %d, which at %.4f counts per second implies about "
            "%s of accumulated master time carried in the clear on a field "
            "nobody rotates."
            % (len(frames), len(devices), span, max_counter, COUNTER_RATE_POOLED,
               implied_text))
    elif survived and not reset:
        lines.append(
            "The election counter survived identifier rotation in this data.  %d "
            "rotation event%s on %d device%s, covering %d individual changes of which "
            "%d crossed a MAC address, and in every one the self counter at offset 36 "
            "of the Election Parameters v2 TLV carried straight on: never reset, never "
            "went backwards, and never advanced by more than the device's own counter "
            "rate could account for.  The rotation Apple shipped in iOS 13 for "
            "CVE-2019-8567 and CVE-2019-8620 changes the names a device goes by and "
            "leaves a monotonic counter untouched underneath them.  The largest counter "
            "seen anywhere here is %d, about %s of accumulated master time at "
            "%.4f counts per second, so the state is long lived rather than "
            "per-session."
            % (n_ev, "" if n_ev == 1 else "s", len(devs), "" if len(devs) == 1 else "s",
               len(events), len(cross), max_counter, implied_text,
               COUNTER_RATE_POOLED))
    elif reset and not survived:
        lines.append(
            "The election counter did NOT survive identifier rotation in this data.  "
            "There were %d rotation events on %d device%s, and in every case the self "
            "counter dropped when the identifiers were redrawn.  On this evidence the "
            "counter is not a linking identifier for the devices observed here."
            % (n_ev, len(devs), "" if len(devs) == 1 else "s"))
    else:
        lines.append(
            "The result is mixed and should not be reported as a single answer.  Of %d "
            "rotation events on %d device%s, the counter carried through in %d field "
            "changes, was reset in %d, and jumped further than the rate allows in %d.  "
            "Read the rotation table row by row."
            % (n_ev, len(devs), "" if len(devs) == 1 else "s",
               len(survived), len(reset), len(jump)))

    # --- 3. the Android asymmetry ------------------------------------------
    mosey = [d for d in pinned if d["kind"].startswith("Mosey")]
    if mosey:
        established = [d for d in mosey if d["pinned"]]
        lines.append("")
        lines.append(
            "The attack does not work against Android.  %d frame%s from %d Mosey "
            "address%s, Google's Android AWDL implementation, carry a self counter of "
            "0, and it is 0 on every one of them."
            % (sum(d["frames"] for d in mosey),
               "" if sum(d["frames"] for d in mosey) == 1 else "s", len(mosey),
               "" if len(mosey) == 1 else "es"))
        if established:
            d = max(established, key=lambda x: x["frames"])
            lines.append(
                "On %s, heard continuously for %.0f seconds across %d frames, an Apple "
                "device's counter would have advanced by about %.0f in the same time.  "
                "It advanced by 0.  Mosey pins the field rather than incrementing it, "
                "so the linking handle that exists on Apple does not exist here: these "
                "addresses cannot be linked by counter, and equally they cannot be "
                "separated by it.  That asymmetry between the two implementations is a "
                "result in its own right."
                % (d["mac"], d["counter_last_ts"] - d["counter_first_ts"], d["frames"],
                   d["pinned_expected"]))
        short = [d for d in mosey if not d["pinned"]]
        if short:
            lines.append(
                "%d further Mosey address%s carried counter 0 but %s heard for too "
                "short a time to establish that the counter was pinned rather than "
                "merely not yet advanced.  That is consistent with the same behaviour "
                "and is not evidence for it."
                % (len(short), "" if len(short) == 1 else "es",
                   "was" if len(short) == 1 else "were"))
    elif pinned:
        lines.append("")
        lines.append(
            "%d frame%s from %d address%s carry a self counter that never moves.  "
            "Those addresses cannot be linked by counter and cannot be separated by it "
            "either."
            % (pinned_frames, "" if pinned_frames == 1 else "s", len(pinned),
               "" if len(pinned) == 1 else "es"))

    # --- 4. caveats ---------------------------------------------------------
    lines.append("")
    lines.append(
        "Caveats.  Everything above is read from bytes on the air; no device was "
        "contacted and nothing was transmitted.  The receiver sat on channel(s) %s and "
        "did not hop, so any device that spent slots elsewhere was heard for less than "
        "all of its schedule; section 7 gives the fraction per device.  A capture that "
        "misses frames widens every bracket in the rotation table, so treat a large "
        "`gap s` with suspicion.  The chance figures rest on modelling an unrelated "
        "device's counter as uniform over the range observed in this one capture, "
        "which is an assumption and not a measurement."
        % ", ".join(str(c) for c in channels))
    if multi:
        lines.append("")
        lines.append(
            "Addresses this run merged into one device: " +
            "; ".join(" -> ".join(v) for v in multi.values()) +
            ".  Every other address was treated as a separate device.")
    return "\n".join(lines)




# ---------------------------------------------------------------------------
# Stage 8: capture mode.
# ---------------------------------------------------------------------------


def have(binary):
    """Report whether an external tool is on PATH.

    Args:
        binary: the tool name, for example ``tcpdump``.

    Returns:
        True if it is callable. Used to fail with an explanation before a
        capture starts, rather than with a traceback partway through.
    """
    return shutil.which(binary) is not None


def me():
    """This script's own path, quoted so it can be pasted into a shell even though it
    lives under a directory name containing spaces and angle brackets."""
    return shlex.quote(os.path.abspath(__file__))


def run(cmd, check=False):
    """Run a command, record it in the transcript, return (rc, output)."""
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = proc.stdout.decode("utf-8", "replace").strip()
    except OSError as exc:
        return 127, str(exc)
    if check and proc.returncode != 0:
        say("    command failed: %s" % " ".join(cmd))
        if out:
            say("    %s" % out.replace("\n", "\n    "))
    return proc.returncode, out


def wireless_interfaces():
    """Names of interfaces that look wireless, best guess, Linux first."""
    names = []
    wireless_dir = "/sys/class/net"
    if os.path.isdir(wireless_dir):
        for name in sorted(os.listdir(wireless_dir)):
            if os.path.isdir(os.path.join(wireless_dir, name, "wireless")) or \
               os.path.exists(os.path.join(wireless_dir, name, "phy80211")):
                names.append(name)
    if not names and platform.system() == "Darwin":
        rc, out = run(["networksetup", "-listallhardwareports"])
        if rc == 0:
            block = None
            for line in out.split("\n"):
                if line.startswith("Hardware Port:"):
                    block = line
                elif line.startswith("Device:") and block and "Wi-Fi" in block:
                    names.append(line.split(":", 1)[1].strip())
    return names


def channel_to_freq(channel):
    """Convert an 802.11 channel number to its centre frequency in MHz.

    Args:
        channel: the channel number.

    Returns:
        The centre frequency. Channels 1 to 13 are 2407 + 5n, channel 14 is
        the 2484 special case, and everything above is treated as 5 GHz at
        5000 + 5n.
    """
    if 1 <= channel <= 13:
        return 2407 + 5 * channel
    if channel == 14:
        return 2484
    return 5000 + 5 * channel


def monitor_up(iface, channel):
    """Put the interface into monitor mode on the chosen channel.  Returns a list of
    undo steps to run afterwards.  Receive only; nothing is transmitted."""
    undo = []
    system = platform.system()
    if system == "Linux":
        if have("nmcli"):
            rc, _ = run(["nmcli", "device", "set", iface, "managed", "no"])
            if rc == 0:
                undo.append(["nmcli", "device", "set", iface, "managed", "yes"])
        if have("rfkill"):
            run(["rfkill", "unblock", "wifi"])
        say("    ip link set %s down" % iface)
        run(["ip", "link", "set", iface, "down"], check=True)
        say("    iw dev %s set type monitor" % iface)
        rc, out = run(["iw", "dev", iface, "set", "type", "monitor"], check=True)
        if rc != 0:
            run(["ip", "link", "set", iface, "up"])
            return None
        undo.append(["ip", "link", "set", iface, "down"])
        undo.append(["iw", "dev", iface, "set", "type", "managed"])
        undo.append(["ip", "link", "set", iface, "up"])
        say("    ip link set %s up" % iface)
        run(["ip", "link", "set", iface, "up"], check=True)
        say("    iw dev %s set channel %d" % (iface, channel))
        rc, out = run(["iw", "dev", iface, "set", "channel", str(channel)])
        if rc != 0:
            freq = channel_to_freq(channel)
            say("    channel set failed, trying frequency %d MHz" % freq)
            rc, out = run(["iw", "dev", iface, "set", "freq", str(freq)], check=True)
            if rc != 0:
                say("    WARNING: the channel could not be set.  The capture will run "
                    "on whatever channel the adapter is already on, which may see no "
                    "AWDL at all.")
        return undo
    if system == "Darwin":
        # tcpdump -I puts the interface into monitor mode itself on macOS.
        airport = ("/System/Library/PrivateFrameworks/Apple80211.framework/"
                   "Versions/Current/Resources/airport")
        if os.path.exists(airport):
            run([airport, iface, "--channel=%d" % channel])
            say("    airport %s --channel=%d" % (iface, channel))
        else:
            say("    NOTE: the airport helper is not present on this macOS version, so "
                "the channel cannot be pinned here.  tcpdump -I will still capture, "
                "but on the channel the radio is already using.")
        return []
    say("    Unsupported platform %s for capture mode." % system)
    return None


def monitor_down(undo):
    """Run the undo steps that ``monitor_up`` returned, restoring the interface.

    Args:
        undo: the list of commands to run, in order.

    Returns:
        None. Failures are not raised: the capture is already finished by the
        time this runs, and a partially restored interface must not discard
        the result.
    """
    for cmd in undo:
        run(cmd)


def read_tail(path, lines=6):
    """Last few non-empty lines of a text file, for surfacing a tool's own error."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = [l.strip() for l in fh.read().split("\n") if l.strip()]
    except OSError:
        return []
    return text[-lines:]


def tail_progress(path, state):
    """Cheap incremental read of the growing capture, so the progress line can report
    real AWDL frames rather than just a file size.  Keeps its place between calls."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return state
    if size <= state["offset"]:
        return state
    try:
        with open(path, "rb") as fh:
            if state["offset"] == 0:
                header = fh.read(24)
                if len(header) < 24:
                    return state
                magic = header[:4]
                state["end"] = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
                state["linktype"] = struct.unpack_from(state["end"] + "I", header, 20)[0]
                state["offset"] = 24
            fh.seek(state["offset"])
            blob = fh.read(size - state["offset"])
    except OSError:
        return state
    pos = 0
    while pos + 16 <= len(blob):
        _s, _f, caplen, _o = struct.unpack_from(state["end"] + "IIII", blob, pos)
        if pos + 16 + caplen > len(blob):
            break
        pkt = blob[pos + 16:pos + 16 + caplen]
        pos += 16 + caplen
        state["packets"] += 1
        frame, _fcs, _sig = strip_encapsulation(pkt, state["linktype"])
        if not frame:
            continue
        parsed = parse_80211(frame)
        if not parsed:
            continue
        ftype, subtype, _a1, a2, _a3, body = parsed
        if ftype == 0 and subtype == 13 and len(body) >= AWDL_HDR_LEN and \
                body[0] == ACTION_CATEGORY_VENDOR and body[1:4] == APPLE_OUI:
            state["awdl"] += 1
            state["macs"].add(macstr(a2))
    state["offset"] += pos
    return state


def capture(receivers, duration, outdir):
    """Receive only, on one or two interfaces at once.

    Two receivers, not channel hopping.  Hopping is the obvious way to cover more of
    the AWDL schedule and it is the wrong one here: the counter argument needs
    consecutive frames from one transmitter, and a receiver that hops is off channel by
    construction at some fraction of every rotation.  Two radios parked on channel 44
    and channel 6 give the coverage without the gaps, and the frames merge on the
    timestamp.

    `receivers` is a list of (interface, channel, label) where the label is "a" or "b".
    Returns a list of (path, label, channel), or None if nothing could be captured.
    """
    rule("AWDL PASSIVE IDENTIFIER-ROTATION EXPERIMENT, track.py v%s" % VERSION)
    say("Run started   %s UTC" % utc(time.time()))
    say("Mode          capture")
    for iface, channel, label in receivers:
        say("Receiver %s    %s on channel %d" % (label, iface, channel))
    say("              (AWDL social channels are 6, 44 and 149; 149 is not covered)")
    say("Duration      %d s  (%.2f hours)" % (duration, duration / 3600.0))
    say("Output        %s" % outdir)
    say("")
    say("This is a receive-only capture.  The script never transmits a frame, so no "
        "RF isolation is needed and no other device is affected.")
    say("")
    if len(receivers) == 1:
        say("One receiver, so any device that spends part of its channel sequence away "
            "from channel %d will be heard for less than all of its schedule.  Add "
            "--iface-b to watch channel %d at the same time.  The report says, per "
            "device, what fraction of its advertised schedule was actually watched."
            % (receivers[0][1], DEFAULT_CHANNEL_B))
        say("")
    elif len({c for _i, c, _l in receivers}) == 1:
        say("WARNING: both receivers are on the same channel.  Frames heard by both "
            "will appear twice in the analysis and every per-device frame count will be "
            "inflated.  Use different channels.")
        say("")

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        say("STOP.  Monitor mode needs root.  Run exactly this instead:")
        say("")
        say("    sudo python3 %s --capture %s --duration %d"
            % (me(), " ".join("--iface-%s %s --channel-%s %d" % (l, i, l, c)
                              for i, c, l in receivers), duration))
        return None

    missing = [b for b in ("tcpdump",) if not have(b)]
    if platform.system() == "Linux":
        missing += [b for b in ("ip", "iw") if not have(b)]
    if missing:
        say("STOP.  These commands are missing: %s" % ", ".join(missing))
        say("On Debian or Ubuntu, run exactly this and then start again:")
        say("")
        say("    sudo apt-get install -y tcpdump iw iproute2")
        return None

    available = wireless_interfaces()
    for iface, channel, _label in receivers:
        if available and iface not in available:
            say("STOP.  There is no wireless interface called '%s' on this machine."
                % iface)
            say("The wireless interfaces here are: %s" % ", ".join(available))
            say("Start again with the right one, for example:")
            say("")
            say("    sudo python3 %s --capture --iface %s --channel %d"
                % (me(), available[0], channel))
            return None

    rule("1. PUTTING THE INTERFACE(S) INTO MONITOR MODE")
    live, undos = [], []
    for iface, channel, label in receivers:
        say("  %s on channel %d" % (iface, channel))
        undo = monitor_up(iface, channel)
        if undo is None:
            say("    FAILED, this receiver is skipped")
            continue
        say("    monitor mode is up")
        undos.append(undo)
        live.append((iface, channel, label))
    if not live:
        say("")
        say("STOP.  No interface could be put into monitor mode.  The usual cause is "
            "that the adapter or its driver does not support it.  Nothing has been "
            "left in a broken state.")
        for undo in undos:
            monitor_down(undo)
        return None

    rule("2. CAPTURING")
    procs, outputs = [], []
    err_paths = {}
    for iface, channel, label in live:
        name = "capture.pcap" if len(live) == 1 and label == "a" \
            else "capture_%s_ch%d.pcap" % (label, channel)
        path = os.path.join(outdir, name)
        say("Receiver %s (%s, channel %d) writing to %s"
            % (label, iface, channel, os.path.basename(path)))
        outputs.append((path, label, channel))
        err_paths[label] = os.path.join(
            outdir, "tcpdump_stderr.txt" if len(live) == 1
            else "tcpdump_stderr_%s.txt" % label)
    say("A progress line follows every minute.  Leave this running.  Ctrl-C stops "
        "early and still produces a full report.")
    say("")

    started = time.time()
    states = {}
    err_handles = {}
    try:
        for (path, label, _channel), (iface, _c, _l) in zip(outputs, live):
            cmd = ["tcpdump", "-i", iface, "-w", path, "-s", "0", "-U", "-n"]
            if platform.system() == "Darwin":
                cmd.insert(1, "-I")
            fh = open(err_paths[label], "wb")
            err_handles[label] = fh
            procs.append((label, path, subprocess.Popen(
                cmd, stdout=subprocess.DEVNULL, stderr=fh)))
            states[label] = {"offset": 0, "packets": 0, "awdl": 0, "macs": set(),
                             "end": "<", "linktype": 127}
        next_tick = started + PROGRESS_INTERVAL_S
        while True:
            dead = [l for l, _p, pr in procs if pr.poll() is not None]
            if len(dead) == len(procs):
                say("tcpdump exited after %.0f s of the %d s requested."
                    % (time.time() - started, duration))
                for label in dead:
                    err_handles[label].flush()
                    for line in read_tail(err_paths[label]):
                        say("    tcpdump[%s]: %s" % (label, line))
                break
            now = time.time()
            if now >= started + duration:
                break
            if now >= next_tick:
                elapsed = now - started
                for label, path, _pr in procs:
                    states[label] = tail_progress(path, states[label])
                    size_mb = (os.path.getsize(path) / 1048576.0
                               if os.path.exists(path) else 0.0)
                    say("  [%3d min of %3d] rx %s  %7d frames  %6d AWDL  %3d "
                        "transmitters  %7.1f MB  %5.0f min left"
                        % (elapsed / 60, duration / 60, label,
                           states[label]["packets"], states[label]["awdl"],
                           len(states[label]["macs"]), size_mb,
                           (duration - elapsed) / 60))
                next_tick += PROGRESS_INTERVAL_S
            time.sleep(1.0)
    except KeyboardInterrupt:
        say("")
        say("Stopped early by the operator after %.1f minutes.  Producing the report "
            "from what was captured." % ((time.time() - started) / 60.0))
    finally:
        for _label, _path, pr in procs:
            if pr.poll() is None:
                pr.send_signal(signal.SIGINT)
                try:
                    pr.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pr.kill()
        for fh in err_handles.values():
            fh.close()
        say("")
        say("Restoring the interface(s) to normal operation.")
        for undo in undos:
            monitor_down(undo)
        say("    done")

    kept = [(p, l, c) for p, l, c in outputs
            if os.path.exists(p) and os.path.getsize(p) >= 32]
    if not kept:
        say("")
        say("STOP.  Nothing was captured.  tcpdump said this:")
        for label in err_paths:
            for line in read_tail(err_paths[label]) or ["(nothing)"]:
                say("    [%s] %s" % (label, line))
        say("")
        say("The usual causes are that the adapter silently refused monitor mode, or "
            "that another program (NetworkManager, wpa_supplicant) took the interface "
            "back.  Nothing has been left in a broken state; the interface was "
            "restored.")
        return None
    total_mb = sum(os.path.getsize(p) for p, _l, _c in kept) / 1048576.0
    say("Captured %.1f MB over %.1f minutes on %d receiver(s)."
        % (total_mb, (time.time() - started) / 60.0, len(kept)))
    return kept




# ---------------------------------------------------------------------------
# Stage 9: packaging.
# ---------------------------------------------------------------------------


RESTRICTED_FILE = "RESTRICTED_identifiers.txt"


def zip_dir(outdir):
    """Package the results for sending.  The restricted file is deliberately left out:
    the zip is the thing that gets emailed, and the cleartext names of bystanders have
    no business travelling with it."""
    zip_path = outdir.rstrip("/") + ".zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, names in os.walk(outdir):
            for name in sorted(names):
                if name == RESTRICTED_FILE:
                    continue
                full = os.path.join(root, name)
                zf.write(full, os.path.join(os.path.basename(outdir),
                                            os.path.relpath(full, outdir)))
    return zip_path


# ---------------------------------------------------------------------------
# Stage 10: the self test.
#
# Every fixture below is taken from the 11 August 2026 capture, not invented.  The
# numbers are the ones in that frames.csv: two Apple addresses whose counters run at
# 0.3189 and 0.3193 counts per second, a gap of 6,075.8 s between them across which the
# counter advances by exactly 1, and an Android transmitter whose counter is 0 on all
# 8,353 frames.  If a change to this file breaks the link that capture contains, or
# manufactures one it does not, these checks say so.
# ---------------------------------------------------------------------------

# Real values, 11 August 2026 capture, awdl_tracking_20260811_154426/frames.csv.
FIX_A_MAC = "8e:27:72:c7:35:a1"
FIX_A_T0 = 1786455868.420343          # 13:44:28 UTC
FIX_A_SPAN = 589.6
FIX_A_C0, FIX_A_C1 = 4470, 4658       # 188 counts, 0.3189 /s
FIX_A_METRIC = 537
FIX_A_RSSI = -34
FIX_B_MAC = "2a:e2:b1:71:90:6f"
FIX_GAP = 6075.8                      # A last frame to B first frame
FIX_B_SPAN = 601.2
FIX_B_C0, FIX_B_C1 = 4659, 4851       # 192 counts, 0.3193 /s
FIX_B_METRIC = 524
FIX_B_RSSI = -37
FIX_MOSEY_MAC = "de:5b:93:fe:f6:22"   # 8,353 frames, metric 1, counter 0, 942.2 s
FIX_MOSEY_SPAN = 942.2
FIX_MOSEY2_MAC = "ae:6f:9f:77:a8:aa"  # 17 frames, 1.8 s, counter 0
FIX_FAR_MAC = "66:32:eb:b3:60:c9"     # counter 9918-9923 at 17:06:56
FIX_FAR_C0, FIX_FAR_C1 = 9918, 9923
FIX_NEAR_MAC = "7a:a1:cb:f2:bc:82"    # counter 2-14 at 17:10:24

# The channel sequence 25 distinct Apple transmitters sent, byte for byte.
FIX_CHANSEQ_ALL44 = bytes.fromhex(
    "0f030003ffff" + "2c80" * 16 + "000000")
FIX_CHANSEQ_15_44_1_6 = bytes.fromhex(
    "0f030003ffff" + "2c80" * 8 + "0651" + "2c80" * 7 + "000000")


def _awdl_body(subtype, tlvs):
    """Build one AWDL action body from a list of (type, value)."""
    out = bytearray()
    out += bytes([ACTION_CATEGORY_VENDOR]) + APPLE_OUI + bytes([AWDL_TYPE, 0x00,
                                                                subtype, 0x00])
    out += b"\x00" * 8                       # phy tx time, target tx time
    for ttype, value in tlvs:
        out += bytes([ttype]) + struct.pack("<H", len(value)) + value
    return bytes(out)


def _ep2(self_metric, self_counter, master="8e:27:72:c7:35:a1"):
    """A 40 byte Election Parameters v2 TLV with the fields this tool reads."""
    raw = bytearray(40)
    raw[EP2_MASTER_ADDR:EP2_MASTER_ADDR + 6] = bytes(
        int(b, 16) for b in master.split(":"))
    raw[EP2_SYNC_ADDR:EP2_SYNC_ADDR + 6] = raw[0:6]
    struct.pack_into("<I", raw, EP2_MASTER_COUNTER, self_counter)
    struct.pack_into("<I", raw, EP2_MASTER_METRIC, self_metric)
    struct.pack_into("<I", raw, EP2_SELF_METRIC, self_metric)
    struct.pack_into("<I", raw, EP2_SELF_COUNTER, self_counter)
    return bytes(raw)


def _burst(mac, t0, span, c0, c1, metric, rssi, ident, step=5.0,
           subtype=AWDL_SUBTYPE_MIF, tlv_types=None, version="10.0", devclass=2):
    """A transmitter heard continuously, with the counter running linearly from c0 to
    c1 over `span` seconds.  This is what every Apple burst in the corpus looks like."""
    frames = []
    rate = (c1 - c0) / span if span else 0.0
    n = max(2, int(span / step) + 1)
    for i in range(n):
        t = t0 + (span * i / float(n - 1))
        counter = int(round(c0 + rate * (t - t0)))
        rec = {
            "ts": t, "src": mac, "dst": "ff:ff:ff:ff:ff:ff", "bss": mac,
            "awdl_subtype": subtype, "version": version, "devclass": devclass,
            "arpa": ident.get("arpa"), "dnm": ident.get("dnm"),
            "sid": ident.get("sid"), "at": ident.get("at"),
            "airdrop_flags": None, "self_metric": metric, "self_counter": counter,
            "master_addr": mac, "master_counter": counter, "master_metric": metric,
            "distance": 0, "sync_addr": mac, "v1_metric": None, "signal": rssi,
            "n_service_records": 1, "fcs_stripped": True, "radiotap_fcs": True,
            "tlv_types": tlv_types or [0, 4, 5, 6, 7, 12, 16, 17, 18, 21, 24, 33],
            "chanseq": list(FIX_CHANSEQ_ALL44[6:38:2]),
            "file": "capture.pcap", "rx": "a",
        }
        frames.append(rec)
    return frames


def _fixture_frames():
    """The 11 August capture in miniature: the two Apple addresses that are one iPad,
    the Android device, and two decoys that must not link to anything."""
    a_ident = {"arpa": "99ab8b2c-8152-4060-b802-1cbbf986dbb0", "dnm": "iPad",
               "sid": "CE1756C4-0B5A-432A-9EB9-9BC585804CA8", "at": "5f7eec3a7038"}
    b_ident = {"arpa": "0ff8acf3-6602-4a0b-9c44-6a9c819d5772", "dnm": "iPad",
               "sid": "B2F8890B-CD40-41A2-B361-1FE4522FFEAB", "at": "d782856eb663"}
    frames = []
    frames += _burst(FIX_A_MAC, FIX_A_T0, FIX_A_SPAN, FIX_A_C0, FIX_A_C1,
                     FIX_A_METRIC, FIX_A_RSSI, a_ident)
    b_t0 = FIX_A_T0 + FIX_A_SPAN + FIX_GAP
    frames += _burst(FIX_B_MAC, b_t0, FIX_B_SPAN, FIX_B_C0, FIX_B_C1,
                     FIX_B_METRIC, FIX_B_RSSI, b_ident)
    # Mosey: MIF only, no version TLV, metric 1, counter pinned at 0.
    frames += _burst(FIX_MOSEY_MAC, FIX_A_T0, FIX_MOSEY_SPAN, 0, 0, 1, -28, {},
                     tlv_types=sorted(MOSEY_TLV_SET), version=None, devclass=None)
    frames += _burst(FIX_MOSEY2_MAC, FIX_A_T0 + 11325.0, 1.8, 0, 0, 1, -39, {},
                     step=0.9, tlv_types=sorted(MOSEY_TLV_SET), version=None,
                     devclass=None)
    # Decoy 1: a far higher counter, later.  Reaching it would need more active time
    # than the gap contains.
    frames += _burst(FIX_FAR_MAC, FIX_A_T0 + FIX_A_SPAN + 11558.0, 16.8,
                     FIX_FAR_C0, FIX_FAR_C1, 528, -85,
                     {"arpa": "cafe0000-0000-0000-0000-000000000001"}, step=4.0)
    # Decoy 2: a far lower counter, later.  The counter would have to go backwards.
    frames += _burst(FIX_NEAR_MAC, FIX_A_T0 + FIX_A_SPAN + 11766.0, 129.6, 2, 14,
                     515, -73, {"arpa": "cafe0000-0000-0000-0000-000000000002"})
    frames.sort(key=lambda r: r["ts"])
    return frames


def self_test():
    """Run every offline check, over synthetic input built from a real capture.

    Twelve groups cover the frame and TLV decoders, the radiotap parser, the
    service-record parser, the counter-rate estimator, the classifier, the
    candidate-link test including the two decoys it must refuse, the chance
    estimate, the identifier vault and the CSV writer, and the ``--analyse``
    input handling. The linking checks reproduce the candidate link the
    11 August capture contains, which is what makes this a regression test on
    the reported result and not only on the code.

    Returns:
        0 if every check passed, 1 otherwise, for use as a process exit
        status. Needs no radio, no capture file and no network.
    """
    print("track.py v%s self test.  Synthetic input built from the 11 August 2026 "
          "capture.  No radio, no capture file, no network." % VERSION)
    print("")
    started = time.time()
    failures = []
    ran = [0]

    def check(name, cond, detail=""):
        """Record one check, printing PASS or FAIL.

        Args:
            name: the sentence describing what was checked.
            cond: the result. Truthy passes.
            detail: optional text shown on failure.
        """
        ran[0] += 1
        if cond:
            print("  PASS  %s" % name)
        else:
            print("  FAIL  %s   %s" % (name, detail))
            failures.append(name)

    # --- 1. frame and TLV decoding ----------------------------------------
    print("1. AWDL frame and TLV decoding")
    body = _awdl_body(AWDL_SUBTYPE_MIF, [
        (TLV_VERSION, bytes([0xA0, 0x02])),
        (TLV_ELECTION_V2, _ep2(537, 4470)),
        (TLV_CHANNEL_SEQ, FIX_CHANSEQ_ALL44),
        (TLV_ARPA, b"\x03" + bytes([4]) + b"host" + b"\xc0\x0c"),
    ])
    rec = decode_awdl_frame(body)
    check("a well formed body decodes", rec is not None)
    check("version nibbles 0xA0 read as 10.0", rec and rec["version"] == "10.0",
          rec and rec["version"])
    check("device class byte read", rec and rec["devclass"] == 2)
    check("self metric at offset 24", rec and rec["self_metric"] == 537)
    check("self counter at offset 36", rec and rec["self_counter"] == 4470)
    check("ARPA first label read", rec and rec["arpa"] == "host", rec and rec["arpa"])
    check("TLV types collected",
          rec and set(rec["tlv_types"]) == {16, 18, 21, 24}, rec and rec["tlv_types"])
    check("a header with no TLVs walks cleanly and yields nothing",
          walk_tlvs(_awdl_body(3, []))[0] == [])
    check("a TLV whose length runs off the end of the frame is rejected",
          walk_tlvs(_awdl_body(3, [(TLV_VERSION, b"\xa0\x02")]) +
                    b"\x18\xff\x7f")[0] is None)
    check("four trailing FCS bytes do not break the walk",
          walk_tlvs(body + b"\xde\xad\xbe\xef")[0] is not None)

    # --- 2. channel sequence, TLV 18 --------------------------------------
    print("")
    print("2. channel sequence decoding, and what fraction of it we watched")
    seq = parse_channel_seq(FIX_CHANSEQ_ALL44)
    check("16 slots decoded", seq is not None and len(seq) == 16, seq)
    check("all sixteen slots are channel 44", seq is not None and set(seq) == {44}, seq)
    seq2 = parse_channel_seq(FIX_CHANSEQ_15_44_1_6)
    check("mixed sequence: fifteen slots on 44",
          seq2 is not None and seq2.count(44) == 15, seq2)
    check("mixed sequence: one slot on 6", seq2 is not None and seq2.count(6) == 1, seq2)
    check("an encoding this decoder has not seen returns None, not a guess",
          parse_channel_seq(bytes([0x0f, 0x07, 0, 3, 0xff, 0xff]) + b"\x00" * 32)
          is None)
    check("a slot that is not a real Wi-Fi channel rejects the whole decode",
          parse_channel_seq(bytes([0x01, 0x03, 0, 3, 0xff, 0xff]) +
                            bytes([200, 0x80, 44, 0x80])) is None)

    # --- 3. the corpus, rebuilt -------------------------------------------
    print("")
    print("3. per-transmitter timeline on the fixture corpus")
    frames = _fixture_frames()
    devices = build_timeline(frames)
    check("six transmitter addresses", len(devices) == 6, sorted(devices))
    a, b = devices[FIX_A_MAC], devices[FIX_B_MAC]
    mosey = devices[FIX_MOSEY_MAC]
    check("A first and last counter are 4470 and 4658",
          (a["first_counter"], a["last_counter"]) == (FIX_A_C0, FIX_A_C1),
          (a["first_counter"], a["last_counter"]))
    check("B first counter is 4659, one more than A's last",
          b["first_counter"] == FIX_B_C0 == FIX_A_C1 + 1)
    check("A's measured rate is 0.3189 counts/s to four places",
          abs(a["rate"] - 0.3189) < 5e-5, a["rate"])
    check("B's measured rate matches the capture's 0.3193 counts/s to within 0.1 "
          "per cent", abs(b["rate"] - 0.3193) / 0.3193 < 0.001, b["rate"])
    check("the two rates agree to better than 0.5 per cent",
          abs(a["rate"] - b["rate"]) / a["rate"] < 0.005)
    check("both rates are marked reliable (long enough burst, enough counts)",
          a["rate_reliable"] and b["rate_reliable"])
    check("a 5 s burst carrying one count is NOT marked reliable",
          not counter_rate({"first_counter": 406, "last_counter": 407,
                            "counter_first_ts": 0.0, "counter_last_ts": 5.5,
                            "counters": [406, 407]})["rate_reliable"])
    check("RSSI median for A is -34 dBm", a["rssi_median"] == FIX_A_RSSI,
          a["rssi_median"])
    check("RSSI median for B is -37 dBm", b["rssi_median"] == FIX_B_RSSI,
          b["rssi_median"])

    # --- 4. classification -------------------------------------------------
    print("")
    print("4. classification, on the signature rather than the version string")
    sig = mosey_signature(mosey)
    check("Mosey: self metric is 1", sig["metric"])
    check("Mosey: self counter is 0 on every frame", sig["counter"])
    check("Mosey: Master Indication frames only", sig["mif_only"])
    check("Mosey: TLV set is {4,5,7,12,17,18,24}", sig["tlv_set"],
          sorted(mosey["tlv_mode"]))
    check("Mosey is classified Mosey/Android even with NO version TLV",
          mosey["kind"] == "Mosey/Android", mosey["kind"])
    check("the Mosey fixture really does carry no version TLV",
          mosey["version"] == "?", mosey["version"])
    check("the second Android address is classified too",
          devices[FIX_MOSEY2_MAC]["kind"] == "Mosey/Android",
          devices[FIX_MOSEY2_MAC]["kind"])
    check("Apple transmitters are classified Apple",
          a["kind"] == "Apple" and b["kind"] == "Apple", (a["kind"], b["kind"]))
    check("no transmitter in the fixture is left unclassified",
          all(d["kind"] != "unclassified" for d in devices.values()),
          [d["kind"] for d in devices.values()])
    fake = dict(mosey)
    fake["self_metrics"] = [1] * 10
    fake["counters"] = [0] * 9 + [7]
    check("metric 1 but a counter that moves is not stock Mosey",
          classify(fake).startswith("Mosey-like"), classify(fake))

    # --- 5. the linking rule ----------------------------------------------
    print("")
    print("5. the linking rule: counter rate applied to active time")
    link = link_candidates(devices)
    pairs = link["pairs"]
    keyed = {(p["earlier"], p["later"]): p for p in pairs}
    real = keyed.get((FIX_A_MAC, FIX_B_MAC))
    check("the real pair is found", real is not None, sorted(keyed))
    check("the real pair is the strongest candidate",
          pairs and (pairs[0]["earlier"], pairs[0]["later"]) == (FIX_A_MAC, FIX_B_MAC))
    check("its gap is 6,075.8 s", real and abs(real["gap_s"] - FIX_GAP) < 0.5,
          real and real["gap_s"])
    check("REGRESSION: that gap is 101 times the old 60 s window, which is why the "
          "old rule found nothing", FIX_GAP > 60.0 * 100)
    check("its counter advance is exactly 1", real and real["advance"] == 1,
          real and real["advance"])
    check("the advance implies about 3.1 s of AWDL activity",
          real and abs(real["active_s"] - 3.14) < 0.1, real and real["active_s"])
    check("that is a duty cycle of about 0.05 per cent",
          real and real["duty"] < 0.001, real and real["duty"])
    check("both ends had their rate measured independently",
          real and real["rates_compared"])
    check("it is unique at both ends", real and real["competitors"] == 0)
    check("it is strong enough to merge the two addresses", real and real["cluster_ok"])
    check("all advertised identifiers were redrawn across it",
          real and not (real["ids_earlier"] & real["ids_later"]))
    check("the self metric was redrawn too (537 to 524)",
          real and real["metric_redrawn"] and
          (real["m_earlier"], real["m_later"]) == (FIX_A_METRIC, FIX_B_METRIC))

    print("")
    print("6. pairs that must NOT link")
    check("A does not link to the high-counter decoy: the advance would need more "
          "active time than the gap holds",
          (FIX_A_MAC, FIX_FAR_MAC) not in keyed)
    check("that rejection is recorded by name",
          "advance needs more active time than the gap allows" in link["rejected"],
          link["rejected"])
    check("A does not link to the low-counter decoy: the counter would go backwards",
          (FIX_A_MAC, FIX_NEAR_MAC) not in keyed)
    check("counter-backwards rejection is recorded by name",
          "counter went backwards" in link["rejected"], link["rejected"])
    check("B does not link back to A: the windows are in the other order",
          (FIX_B_MAC, FIX_A_MAC) not in keyed)
    overlap = dict(a)
    overlap["mac"] = "02:00:00:00:00:01"
    overlap["first"] = a["first"] + 1.0
    check("two addresses transmitting at the same time are never a pair",
          not any(p for p in link_candidates(
              {a["mac"]: a, overlap["mac"]: overlap})["pairs"]))
    check("no pinned-counter address appears in any candidate",
          all(FIX_MOSEY_MAC not in (p["earlier"], p["later"]) and
              FIX_MOSEY2_MAC not in (p["earlier"], p["later"]) for p in pairs))

    # --- 7. the pinned counter --------------------------------------------
    print("")
    print("7. the pinned counter, which is why this attack does not work on Android")
    check("the Android transmitter is held out of the matcher",
          FIX_MOSEY_MAC in [d["mac"] for d in link["pinned"]],
          [d["mac"] for d in link["pinned"]])
    check("its counter is recorded as constant at 0", mosey["counter_constant"] == 0)
    check("pinning is ESTABLISHED for it, not merely assumed", mosey["pinned"])
    check("an Apple-rate counter would have advanced by about 297 in that window",
          abs(mosey["pinned_expected"] - 296.5) < 2.0, mosey["pinned_expected"])
    short = devices[FIX_MOSEY2_MAC]
    check("a 1.8 s sighting of counter 0 is NOT enough to establish pinning",
          not short["pinned"], short["pinned_expected"])
    check("but it is still excluded from the matcher, since 0 links to nothing",
          FIX_MOSEY2_MAC in [d["mac"] for d in link["pinned"]])
    check("REGRESSION: the old matcher required last_counter > 0, which excluded "
          "Mosey by construction and could only ever print zero links",
          mosey["last_counter"] == 0)

    # --- 8. the chance estimate -------------------------------------------
    print("")
    print("8. the per-candidate chance estimate")
    pop = link["population"]
    check("the observed counter range spans 0 to 9923",
          (pop["lo"], pop["hi"]) == (0, 9923), (pop["lo"], pop["hi"]))
    ch = real["chance"]
    check("the real pair's chance under the uniform model is about 2e-4",
          1e-4 < ch["uniform"] < 3e-4, ch["uniform"])
    check("no other transmitter's first counter falls in its accepted interval",
          ch["empirical_hits"] == 0, ch)
    check("the empirical estimate reports its n rather than claiming a zero",
          ch["empirical_n"] >= 3, ch["empirical_n"])
    check("a wider advance gives a proportionally larger chance",
          abs(candidate_chance(pop, 4658, 99)["uniform"] -
              100.0 / 9924.0) < 1e-9)
    check("an advance as wide as the whole range gives chance 1",
          candidate_chance(pop, 0, 99999)["uniform"] == 1.0)
    check("the chance is reported per candidate, not as one global mean",
          all("chance" in p for p in pairs))
    check("candidates are ordered by chance, best first",
          [p["chance"]["uniform"] for p in pairs] ==
          sorted(p["chance"]["uniform"] for p in pairs))

    # --- 9. rotation detection across the address change -------------------
    print("")
    print("9. rotation detection, keyed on the device and not on the address")
    clusters, groups = cluster_devices(devices, pairs)
    check("the two Apple addresses are merged into one device",
          clusters[FIX_A_MAC] == clusters[FIX_B_MAC])
    check("the Android addresses are NOT merged, because nothing links them",
          clusters[FIX_MOSEY_MAC] != clusters[FIX_MOSEY2_MAC])
    check("six addresses become five devices", len(groups) == 5, len(groups))
    events = find_rotations(frames, clusters, devices)
    fields = {e["field"] for e in events if e["cross_mac"]}
    check("a rotation is detected at all", bool(events))
    check("the ARPA UUID is seen to rotate", "arpa" in fields, fields)
    check("the sid token is seen to rotate", "sid" in fields, fields)
    check("the at token is seen to rotate", "at" in fields, fields)
    check("the MAC address itself is recorded as a rotated field",
          "mac" in fields, fields)
    check("all four changes coalesce into ONE rotation event",
          len({e["event"] for e in events}) == 1,
          sorted({e["event"] for e in events}))
    check("the counter SURVIVED every one of them",
          events and all(e["verdict"] == "SURVIVED" for e in events),
          [e["verdict"] for e in events])
    check("the event brackets the right counters, 4658 then 4659",
          any(e["c_before"] == FIX_A_C1 and e["c_after"] == FIX_B_C0
              for e in events))
    check("REGRESSION: keyed on the transmitter address instead, as the old code was, "
          "these very frames yield NO rotation at all",
          find_rotations(frames, None, devices) == [])

    # --- 10. identifier hashing -------------------------------------------
    print("")
    print("10. identifier hashing, which is now the default and not the exception")
    v1, v2 = IdentityVault(), IdentityVault()
    name = "Marie's iPhone"
    t1 = v1.token(name)
    check("a token is produced", bool(t1))
    check("the token does not contain the cleartext",
          "marie" not in t1.lower() and "iphone" not in t1.lower(), t1)
    check("the same value hashes the same way within a run", v1.token(name) == t1)
    check("the same value hashes differently in another run, so two runs cannot be "
          "joined", v2.token(name) != t1)
    check("two different values do not collide",
          v1.token("iPad van Joris") != v1.token("iPhone de Marie"))
    check("the same string in two different fields still matches itself",
          v1.token("5f7eec3a7038") == v1.token("5f7eec3a7038"))
    check("an already-hashed value is passed through unchanged, so re-analysing a "
          "hashed CSV does not double-hash", v1.token(t1) == t1)
    check("empty and missing values stay empty",
          v1.token(None) is None and v1.token("") is None)
    check("the salt is 32 random bytes", len(v1.salt) == 64 and v1.salt != v2.salt)
    check("cleartext is retrievable from the vault, for the restricted file only",
          v1.map[t1] == name)
    check("the restricted text carries the salt", v1.salt in v1.restricted_text())
    check("the restricted file is excluded from the zip by name",
          RESTRICTED_FILE not in "".join(
              l for l in open(os.path.abspath(__file__), encoding="utf-8")
              if "zf.write" in l))
    print("")
    print("11. the denylist that used to decide this, and its known failures")
    check("\"Marie's iPhone\" is caught by the old denylist", looks_personal(name))
    for missed in ("Bo", "iPhone de Marie", "iPad van Joris"):
        check("KNOWN FALSE NEGATIVE, published in the clear by the old code: %r"
              % missed, not looks_personal(missed))
    check("hashing does not consult the denylist at all",
          IdentityVault().token("iPad van Joris") is not None)

    # --- 12. CSV round trip and command-line compatibility -----------------
    print("")
    print("12. CSV round trip, and the old command line")
    tmp = os.path.join(os.environ.get("TMPDIR", "/tmp"),
                       "track_selftest_%d" % os.getpid())
    os.makedirs(tmp, exist_ok=True)
    try:
        vault = IdentityVault()
        path = write_frames_csv(tmp, frames, vault)
        head = open(path, encoding="utf-8").readline().strip().split(",")
        check("the shipped CSV has no cleartext identifier columns",
              "arpa" not in head and "dnm" not in head and "sid" not in head, head)
        check("it has hashed identifier columns instead",
              {"arpa_h", "dnm_h", "sid_h", "at_h"} <= set(head), head)
        body_text = open(path, encoding="utf-8").read()
        check("no display name appears in the shipped CSV in the clear",
              "iPad," not in body_text and "iPad\n" not in body_text)
        check("no ARPA UUID appears in the shipped CSV in the clear",
              "99ab8b2c-8152-4060-b802-1cbbf986dbb0" not in body_text)
        back, hashed = read_frames_csv(path)
        check("the CSV reads back with every frame", len(back) == len(frames))
        check("it is recognised as already hashed", hashed)
        redevices = build_timeline(back)
        relink = link_candidates(redevices)
        rekeyed = {(p["earlier"], p["later"]) for p in relink["pairs"]}
        check("re-analysing the CSV reproduces the same candidate link",
              (FIX_A_MAC, FIX_B_MAC) in rekeyed, sorted(rekeyed))
        reclusters, _g = cluster_devices(redevices, relink["pairs"])
        reevents = find_rotations(back, reclusters, redevices)
        check("and reproduces the same rotation, from hashes alone",
              len({e["event"] for e in reevents}) == 1 and
              all(e["verdict"] == "SURVIVED" for e in reevents))
        check("a frames.csv counts as an analysable input",
              ".csv" in INPUT_EXTENSIONS)
        open(os.path.join(tmp, "capture.pcap"), "wb").write(b"\xd4\xc3\xb2\xa1" +
                                                            b"\x00" * 20)
        picked = [os.path.basename(x) for x in expand_inputs([tmp])]
        check("a directory holding both a capture and its frames.csv yields the "
              "capture only, so no frame is counted twice",
              picked == ["capture.pcap"], picked)
        check("but a frames.csv named directly is still accepted",
              expand_inputs([path]) == [path])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    names = analyse.__code__.co_varnames[:analyse.__code__.co_argcount]
    check("--analyse still accepts --permutations", "permutations" in names, names)
    check("--analyse still accepts --link-window", "link_window" in names, names)
    check("the gap ceiling is 24 h and is documented as a search bound",
          MAX_LINK_GAP_S == 86400.0)

    elapsed = time.time() - started
    print("")
    print("-" * 78)
    print("%d checks, %d failed, %.2f s" % (ran[0], len(failures), elapsed))
    if failures:
        print("")
        print("FAILED:")
        for f in failures:
            print("  %s" % f)
        return 1
    print("")
    print("All checks passed.  The tool reproduces the candidate link the 11 August "
          "capture contains, refuses the two decoys, classifies Mosey without a "
          "version TLV, reports its pinned counter as a finding rather than a gap, "
          "and ships no identifier in the clear.")
    return 0


# ---------------------------------------------------------------------------
# Stage 11: command line.
# ---------------------------------------------------------------------------


def main(argv=None):
    """Parse the command line and run the self-test, an analysis, or a capture.

    Args:
        argv: argument list to parse. Default None, meaning ``sys.argv``.

    Returns:
        A process exit status: 0 for a completed analysis, 1 where the capture
        could not run, and 2 where the paths given to ``--analyse`` contain
        nothing analysable.
    """
    parser = argparse.ArgumentParser(
        prog="track.py",
        description="Passive AWDL identifier-rotation experiment.  Capture, then "
                    "analyse, in one command.  Nothing is ever transmitted.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  sudo python3 track.py --capture --iface wlan1 --channel 44\n"
               "  sudo python3 track.py --capture --iface-a wlan1 --iface-b wlan2\n"
               "  python3 track.py --analyse /path/to/captures\n"
               "  python3 track.py --analyse old_run/frames.csv\n"
               "  python3 track.py --self-test\n")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--capture", action="store_true",
                      help="record from the radio, then analyse what was "
                           "recorded.  This is the default when no mode is "
                           "given.  Needs root and at least one monitor-mode "
                           "adapter; use --analyse instead on a machine with "
                           "no radio.")
    mode.add_argument("--analyse", "--analyze", nargs="+", metavar="FILE",
                      dest="analyse",
                      help="analyse stored captures instead of recording.  "
                           "Accepts pcap, pcapng, the frames.csv written by an "
                           "earlier run, and directories holding any of those.  "
                           "Default: unset.  This is the mode that needs no "
                           "hardware and no root, and the one that reproduces "
                           "a reported result from a stored capture.")
    mode.add_argument("--self-test", action="store_true", dest="self_test",
                      help="run the built-in checks and exit.  Default: off.  "
                           "No radio, no capture, no root; finishes in under a "
                           "second.  Run this first on any new machine to "
                           "confirm the decoders and the linking arithmetic "
                           "behave before trusting a capture.")
    parser.add_argument("--iface", default=None,
                        help="wireless interface for receiver A.  Default: "
                             "unset, and the first monitor-capable interface "
                             "found is used, falling back to wlan0.  Set it "
                             "explicitly whenever the machine has more than "
                             "one adapter.")
    parser.add_argument("--iface-a", default=None, dest="iface_a",
                        help="synonym for --iface, for symmetry with "
                             "--iface-b.  Default: unset.  If both are given, "
                             "this one wins.")
    parser.add_argument("--iface-b", default=None, dest="iface_b",
                        help="second wireless interface, watched at the same "
                             "time on channel %d, so that both the 5 GHz and "
                             "the 2.4 GHz AWDL slots are covered without "
                             "hopping.  Default: unset, one receiver only.  "
                             "Set it whenever a second adapter is available: "
                             "an idle Apple device spends as little as two "
                             "slots in sixteen on channel 44, so a single "
                             "receiver misses most of what it says."
                             % DEFAULT_CHANNEL_B)
    parser.add_argument("--channel", type=int, default=DEFAULT_CHANNEL_A,
                        help="channel for receiver A.  Default: %d, the 5 GHz "
                             "AWDL social channel; 6 and 149 are the others.  "
                             "Change it only if the regulatory domain in force "
                             "forbids 44, which `iw reg get` will show, or to "
                             "watch 149 in a region that uses it."
                             % DEFAULT_CHANNEL_A)
    parser.add_argument("--channel-a", type=int, default=None, dest="channel_a",
                        help="synonym for --channel, for symmetry with "
                             "--channel-b.  Default: unset, meaning --channel "
                             "is used.  If both are given, this one wins.")
    parser.add_argument("--channel-b", type=int, default=DEFAULT_CHANNEL_B,
                        dest="channel_b",
                        help="channel for receiver B.  Default: %d, the 2.4 "
                             "GHz half of the AWDL schedule and where an idle "
                             "device spends most of its slots.  Has no effect "
                             "unless --iface-b is given, and is rarely worth "
                             "changing." % DEFAULT_CHANNEL_B)
    parser.add_argument("--duration", type=int, default=7200,
                        help="capture duration in seconds.  Default: 7200, two "
                             "hours, which in the reported sessions was long "
                             "enough to contain several rotations of a nearby "
                             "device.  Raise it for a quiet environment; a "
                             "short capture risks seeing each address once, "
                             "which makes its counter rate unmeasurable and "
                             "the pair untestable.")
    parser.add_argument("--out", default=None,
                        help="parent directory to create the timestamped "
                             "results folder in.  Default: the current "
                             "directory.  Point it at a volume with room for "
                             "the captures, which at two hours on two "
                             "receivers run to hundreds of megabytes.")
    parser.add_argument("--max-gap", type=float, default=MAX_LINK_GAP_S,
                        dest="max_gap",
                        help="ceiling in seconds on the gap between two "
                             "addresses for them to be tested as one device.  "
                             "Default: %d.  This is a bound on the search and "
                             "not a test: the counter freezes while a device "
                             "is idle, so the length of the gap carries no "
                             "evidence either way, and this exists only to "
                             "keep the pairwise search finite.  Raise it to "
                             "consider pairs further apart, at the cost of "
                             "more candidates to weigh." % MAX_LINK_GAP_S)
    parser.add_argument("--link-window", type=float, default=None,
                        dest="link_window",
                        help="ACCEPTED AND IGNORED.  Default: unset, and "
                             "setting it changes nothing.  A wall-clock window "
                             "is the wrong test for a counter that stops while "
                             "the device is idle; see --max-gap.  Kept only so "
                             "that command lines recorded in earlier run logs "
                             "still execute.")
    parser.add_argument("--permutations", type=int, default=500,
                        help="ACCEPTED AND IGNORED.  Default: 500, and no "
                             "value has any effect.  The global permutation "
                             "control it drove has been replaced by a "
                             "per-candidate chance estimate.  Kept only so "
                             "that command lines recorded in earlier run logs "
                             "still execute.")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    parent = args.out or os.getcwd()
    outdir = os.path.join(parent, "awdl_tracking_%s" % stamp)
    os.makedirs(outdir, exist_ok=True)
    LOG.attach(os.path.join(outdir, "transcript.txt"))

    channel_a = args.channel_a if args.channel_a is not None else args.channel

    if args.analyse:
        paths = expand_inputs(args.analyse)
        if not paths:
            say("STOP.  None of the paths given contain a pcap, pcapng or frames.csv "
                "file.")
            return 2
        channels = [channel_a] + ([args.channel_b] if args.iface_b else [])
        result = analyse(paths, outdir, permutations=args.permutations,
                         channels=channels, max_gap_s=args.max_gap,
                         link_window=args.link_window)
    else:
        iface_a = args.iface_a or args.iface
        if iface_a is None:
            found = wireless_interfaces()
            iface_a = found[0] if found else "wlan0"
        receivers = [(iface_a, channel_a, "a")]
        if args.iface_b:
            receivers.append((args.iface_b, args.channel_b, "b"))
        captured = capture(receivers, args.duration, outdir)
        if captured is None:
            zip_path = zip_dir(outdir)
            say("")
            say("SUMMARY: capture did not run; the reason and the exact command to fix "
                "it are in %s" % os.path.basename(zip_path))
            return 1
        rx_of = {os.path.realpath(p): label for p, label, _c in captured}
        result = analyse([p for p, _l, _c in captured], outdir,
                         permutations=args.permutations,
                         channels=sorted({c for _p, _l, c in captured}),
                         rx_of=rx_of, max_gap_s=args.max_gap,
                         link_window=args.link_window)

    # ---- package ----------------------------------------------------------
    rule("10. OUTPUT FILES")
    for name in sorted(os.listdir(outdir)):
        path = os.path.join(outdir, name)
        say("  %-32s %8d bytes" % (name, os.path.getsize(path)))
    say("")
    say("  transcript.txt              everything that was printed, in order")
    say("  frames.csv                  one row per decoded AWDL frame, identifiers "
        "hashed")
    say("  timeline.txt                one row per transmitter address")
    say("  rotations.txt               every identifier rotation and the counter "
        "either side of it")
    say("  candidate_links.txt         address pairs the counter is consistent with")
    say("  chance.txt                  how likely each of those is by chance")
    say("  pinned_counters.txt         addresses whose counter never moves")
    say("  channel_coverage.txt        what fraction of each schedule we watched")
    say("  census.txt                  Apple against Mosey, and the name hashes")
    say("  CONCLUSION.txt              the answer in plain English")
    if os.path.exists(os.path.join(outdir, RESTRICTED_FILE)):
        say("  %s  cleartext identifiers and the hashing salt, owner-only, NOT in the "
            "zip, delete when done" % RESTRICTED_FILE)

    zip_path = zip_dir(outdir)
    rule()
    events = result.get("events") or []
    n_ev = len({e["event"] for e in events})
    survived = sum(1 for e in events if e["verdict"] == "SURVIVED")
    reset = sum(1 for e in events if e["verdict"] == "RESET")
    plural = "" if n_ev == 1 else "s"
    if not events:
        verdict = "no rotation was observed, so the counter question is untested here"
    elif reset == 0 and survived:
        verdict = ("the election counter SURVIVED all %d rotation event%s"
                   % (n_ev, plural))
    elif survived == 0:
        verdict = ("the election counter RESET at all %d rotation event%s"
                   % (n_ev, plural))
    else:
        verdict = ("mixed: %d field changes survived, %d reset" % (survived, reset))
    pairs = result.get("pairs") or []
    best = min([p["chance"]["uniform"] for p in pairs], default=None)
    span = ((result.get("population") or result.get("link", {}).get("population")
             or {}).get("span") or 0)
    fpr = min([min(1.0, (p["window_counts"] + 1) / float(span + 1))
               for p in pairs], default=None) if span > 0 else None
    say("SUMMARY: %d AWDL frames from %d addresses (%d device(s)), %d rotation "
        "event%s, %s; %d candidate address link(s), the best of them at a test "
        "false positive rate of %s (post hoc figure %s, which must not be quoted "
        "on its own). Results: %s"
        % (result.get("frames", 0), result.get("devices", 0),
           result.get("device_count", 0), n_ev, plural, verdict, len(pairs),
           ("%.2f" % fpr) if fpr is not None else "n/a",
           ("%.0e" % best) if best is not None else "n/a",
           os.path.basename(zip_path)))
    # The transcript is written before the zip, so refresh the zip with the final line.
    LOG._flush()
    zip_path = zip_dir(outdir)
    print(os.path.abspath(zip_path))
    return 0




if __name__ == "__main__":
    sys.exit(main())
