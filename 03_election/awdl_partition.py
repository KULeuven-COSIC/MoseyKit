#!/usr/bin/env python3
"""Measure, from a capture alone, whether independent AWDL implementations agree
about who the root master is, and whether any disagreement has an observable
synchronisation consequence.

NO TRANSMISSION. Reads a pcap or pcapng of AWDL action frames and answers one
question: at each instant, do the devices on the air name the same root master,
and if they do not, does that difference actually change when and where each one
is awake?

This is the passive counterpart to the injection tools in this directory. Those
force a disagreement and watch what happens; this one measures a disagreement
that occurred on its own, from frames nobody interfered with.

FRAME STRUCTURE
    An AWDL action frame is a 24-byte 802.11 management header, a 16-byte AWDL
    fixed header, then a chain of elements beginning 40 bytes in (TLV_START).
    Each element is a type byte, a 16-bit little-endian length, and the value.
    This file's own output and its identifiers call these elements TLVs; the two
    words mean the same thing throughout.

    Election state travels in two records, and on genuine devices they agree:

      Element 5, the version-1 record, 21 bytes of value:
        4  hop distance u8 | 5 root master MAC | 11 root metric u32le
        15 sender metric u32le

      Element 24, the version-2 record, 40 bytes of value:
        0  root master MAC | 6 parent MAC | 12 counter u32le
        16 hop distance u32le | 20 root metric u32le | 24 sender metric u32le
        36 sender counter u32le

    The hop distance is what distinguishes a decision from a relay of somebody
    else's decision: zero claims leadership, one records direct reception of the
    root's own frame, and two records reception through a neighbour. A rising
    hop count on successive frames is the distance-vector pathology, and a hop
    count is the only field that can produce it.

    Note that this file reads the version-1 distance at value offset 4, where
    the rest of this component reads offset 3. See the calibration note on
    decode() before quoting any distance from here.

WHY THREE MASTER FIELDS, AND WHICH ONE IS THE PARTITION
    Every AWDL frame names the master three times, and they are NOT synonyms:

    TLV 24 off  0   master_addr      the ROOT of the synchronisation tree
    TLV 24 off  6   other_addr       this peer's PARENT (submaster)
    TLV  4 off 21   sync master_addr this peer's PARENT again
    TLV  5 off  5   top_master_addr  the ROOT again (v1 record)

    A tree of depth 2 legitimately shows three different addresses in one frame.
    That is AWDL working as designed, not a partition. The partition is a
    disagreement about the ROOT, that is TLV24.master_addr against
    TLV5.top_master_addr. Reporting parent disagreement as a partition is the
    single easiest way to fool yourself with this data, so this tool separates
    them and scores only root disagreement.

CONSEQUENCE, NOT JUST NOMENCLATURE
    Naming a different root is only interesting if it changes when and where a
    device is awake. Two effects are derivable from the same frames:

  phase   Each device's availability windows are anchored on its master's
          clock. TLV 4 offset 1 is time_to_next_eaw in TU, so
              phi = (t_frame + ttne*1024us) mod (aw_period*1024us)
          is the device's AW boundary phase. Two devices whose phases differ
          by more than aw_common_len are awake in disjoint windows.

  channel The channel for AW index i is seq[i mod ((c+1)*(step+1))]. aw_seq
          (TLV 4 offset 29) is inherited wholesale from the master, so
          adopting a different root re-indexes the channel sequence. Devices
          on different channels in the same window cannot hear each other.

    Both are reported. If root disagreement occurs with phase locked and channel
    overlap at 1.0, the partition is nominal and must be reported as nominal.

TLV FIELD OFFSETS
    TLV 24 (Election Parameters v2, 40 bytes), confirmed by this project:
    0 master(root) MAC | 6 other(parent) MAC | 12 counter u32le
    16 distance u32le  | 20 master_metric u32le | 24 self_metric u32le
    36 self_counter u32le
    TLV 5 (Election Parameters v1, 21 bytes):
    4 distance u8 | 5 top_master MAC | 11 top_metric u32le | 15 self_metric u32le
    TLV 4 (Sync Parameters, 73 bytes), derived empirically and cross-checked
    against the daemon's own SyncParamsInner dump:
    0 tx_chan u8 | 1 time_to_next_eaw u16le TU | 3 master_chan u8
    4 guard_time u8 | 5 aw_period u16le | 7 af_period u16le | 9 flags u16le
    11 aw_ext_len u16le | 13 aw_common_len u16le | 15 remaining_aw u16le
    17..20 ext counts | 21 master(parent) MAC | 27 presence_mode u8
    29 aw_seq u16le | 31 ap_beacon_alignment u16le | 33.. channel sequence
    TLV 18 (Channel Sequence):
    0 c u8 | 1 encoding u8 | 2 dup u8 | 3 step u8 | 4 fill u16 | 6.. entries

SAFETY
    This file TRANSMITS NOTHING. It opens no socket and touches no interface.
    Input is one or more capture files, output is text and an optional CSV, so
    it runs anywhere and affects nothing.

    Where a capture includes an injection run, pass --exclude with the
    injector's own address. Leaving it in scores our own forged root as a
    genuine participant's opinion and inflates the disagreement figure with the
    very thing that caused it. The study injected from 02:02:02:02:02:02, a
    locally administered address no real device holds, precisely so that it
    could be excluded cleanly afterwards.

    For completeness, since captures analysed here may come from a transmitting
    session: the study injected at 1.00 dBm, 22 dB below the 23 dBm indoor
    ceiling for the channel used.

REQUIREMENTS
    Python 3, standard library only. No scapy, no third-party dependencies.
    No root, no radio, no device. One or more capture files are the whole input.
    Both classic pcap and pcapng are read, in either endianness, with radiotap
    or bare 802.11 link types.

USAGE
    python3 awdl_partition.py CAPTURE [CAPTURE ...] [options]

    A realistic run over a capture that contains an injection burst:

      python3 awdl_partition.py capture.pcapng \\
          --exclude 02:02:02:02:02:02 --min-frames 5 \\
          --min-interval 0.5 --csv timeline.csv

    Several captures of the same session can be given at once; their frames are
    merged and sorted by time.

    What it prints, in order: one block per transmitter with its class, its
    metrics, its counter rate and the roots it named over time; then every
    interval in which two or more live devices named DIFFERENT roots, each with
    the measured phase gap and channel overlap between the disagreeing pair; then
    a summary giving the share of live time spent in disagreement, the number
    and length of the episodes, and a per-pair breakdown.

    The line to read is the consequence line. A disagreement with the phases
    locked and the channel overlap at 100 per cent is nominal: the devices
    differ about a name and about nothing that affects whether they can hear
    each other.
"""

import argparse
import struct
import sys
from collections import defaultdict

# ---------------------------------------------------------------------------
# capture file readers
# ---------------------------------------------------------------------------
LINKTYPE_RADIOTAP = 127
LINKTYPE_80211 = 105


def read_pcapng(data):
    """Read a pcapng file's packets.

    data  the whole file as bytes.

    Returns a list of (t_seconds, packet_bytes, linktype). Handles both
    endiannesses, switching on the byte-order magic in each Section Header
    Block, and honours each interface's own if_tsresol option (code 9) so a
    capture in nanoseconds is not read as one in microseconds. A resolution byte
    with its top bit set means a power of two rather than a power of ten.

    Interface Description Blocks are type 1 and supply the link type; packets
    live in Enhanced Packet Blocks, type 6, whose data begins at block offset
    28. Stops rather than raising at the first block whose length is impossible.
    """
    out, ifaces, off, endian = [], [], 0, "<"
    while off + 12 <= len(data):
        bt, bl = struct.unpack_from(endian + "II", data, off)
        if bt == 0x0A0D0D0A:
            bom = struct.unpack_from("<I", data, off + 8)[0]
            endian = "<" if bom == 0x1A2B3C4D else ">"
            bt, bl = struct.unpack_from(endian + "II", data, off)
        if bl < 12 or off + bl > len(data):
            break
        if bt == 1:  # Interface Description Block
            lt, _, _snap = struct.unpack_from(endian + "HHI", data, off + 8)
            tsres, o = 6, off + 16
            while o + 4 <= off + bl - 4:
                oc, ol = struct.unpack_from(endian + "HH", data, o)
                if oc == 0:
                    break
                if oc == 9 and ol == 1:
                    tsres = data[o + 4]
                o += 4 + ((ol + 3) // 4) * 4
            ifaces.append((lt, tsres))
        elif bt == 6:  # Enhanced Packet Block
            iid, th, tl, cap, _orig = struct.unpack_from(endian + "IIIII", data, off + 8)
            raw = (th << 32) | tl
            lt, res = ifaces[iid] if iid < len(ifaces) else (LINKTYPE_RADIOTAP, 6)
            t = raw / (10 ** res) if res < 128 else raw / float(1 << (res & 0x7F))
            out.append((t, data[off + 28: off + 28 + cap], lt))
        off += bl
    return out


def read_pcap(data):
    """Read a classic pcap file's packets.

    data  the whole file as bytes.

    Returns a list of (t_seconds, packet_bytes, linktype), or None when the
    magic number is not one of the four classic forms. The two nanosecond
    variants are distinguished from the microsecond ones by the magic itself,
    and the timestamps are scaled accordingly. The file header is 24 bytes with
    the link type at offset 20; each record header is 16 bytes.
    """
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, nano = "<", magic[0] == 0x4D
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, nano = ">", magic[3] == 0x4D
    else:
        return None
    lt = struct.unpack_from(endian + "I", data, 20)[0]
    out, off = [], 24
    while off + 16 <= len(data):
        ts, tus, cap, _orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        if off + cap > len(data):
            break
        out.append((ts + tus / (1e9 if nano else 1e6), data[off: off + cap], lt))
        off += cap
    return out


def read_capture(path):
    """Read one capture file of either format.

    path  the file. Returns a list of (t_seconds, packet_bytes, linktype).
    Raises SystemExit with the path named when the file is neither a pcap nor a
    pcapng, and OSError when it cannot be read.
    """
    data = open(path, "rb").read()
    if data[:4] in (b"\x0a\x0d\x0d\x0a",):
        return read_pcapng(data)
    p = read_pcap(data)
    if p is None:
        raise SystemExit(f"{path}: not a pcap or pcapng file")
    return p


# ---------------------------------------------------------------------------
# radiotap / 802.11 / AWDL
# ---------------------------------------------------------------------------
APPLE_OUI = b"\x00\x17\xf2"
AWDL_BSSID = bytes.fromhex("002500ff9473")
DOT11_HDR, AWDL_HDR = 24, 16
TLV_START = DOT11_HDR + AWDL_HDR
SUBTYPE_NAME = {0: "PSF", 3: "MIF"}

# radiotap field (size, align) in bit order, up to dBm antenna signal (bit 5)
_RT_LAYOUT = [(8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1)]


def strip_radiotap(p):
    """Remove a radiotap header and recover the two fields worth keeping.

    p  one captured packet, radiotap header first.

    Returns (dot11_bytes, tsft, rssi), the last two possibly None, and
    (None, None, None) when the first bytes are not a plausible header.

    The header length is a 16-bit little-endian field at offset 2 and is
    variable, so it is read rather than assumed. The present words chain on bit
    31, and each field has its own size and alignment, so neither the TSF
    timestamp at bit 0 nor the signal at bit 5 is at a fixed offset. The TSF
    matters here because it is a better anchor for the availability window
    phase than the capture clock.
    """
    if len(p) < 8:
        return None, None, None
    ln = struct.unpack_from("<H", p, 2)[0]
    if ln < 8 or ln > len(p):
        return None, None, None
    present = struct.unpack_from("<I", p, 4)[0]
    o, presents = 8, [present]
    while presents[-1] & (1 << 31):
        if o + 4 > len(p):
            return p[ln:], None, None
        presents.append(struct.unpack_from("<I", p, o)[0])
        o += 4
    tsft = rssi = None
    pos = o
    for bit, (size, align) in enumerate(_RT_LAYOUT):
        if not (presents[0] & (1 << bit)):
            continue
        pos += (-pos) % align
        if pos + size > len(p):
            break
        if bit == 0:
            tsft = struct.unpack_from("<Q", p, pos)[0]
        elif bit == 5:
            rssi = struct.unpack_from("<b", p, pos)[0]
        pos += size
    return p[ln:], tsft, rssi


def is_awdl(f):
    """True if this 802.11 frame is an AWDL vendor-specific action frame.

    f  the 802.11 frame, radiotap already removed. Returns a bool.

    All four conditions must hold, because the first alone matches every action
    frame on the channel: management type with the action subtype, addr3 equal
    to the AWDL BSSID at f[16:22], the vendor-specific category 0x7f at the
    start of the body, and Apple's OUI followed by the AWDL type byte 0x08.
    """
    return (len(f) >= TLV_START
            and f[0] & 0xFC == 0xD0                       # management / action
            and f[16:22] == AWDL_BSSID
            and f[DOT11_HDR] == 0x7F                      # vendor specific
            and f[DOT11_HDR + 1:DOT11_HDR + 4] == APPLE_OUI
            and f[DOT11_HDR + 4] == 0x08)                 # AWDL


def walk_tlvs(f):
    """Walk the element chain into {type: value bytes}, first occurrence winning.

    f  the 802.11 frame, radiotap already removed.

    Returns a dict. Elements begin at TLV_START, 40 bytes in, and each is a type
    byte, a 16-bit little-endian length, then the value. The walk stops rather
    than raising at the first declared length that runs past the end.
    """
    out, i = {}, TLV_START
    while i + 3 <= len(f):
        t = f[i]
        (ln,) = struct.unpack_from("<H", f, i + 1)
        v = f[i + 3: i + 3 + ln]
        if len(v) != ln:
            break
        out.setdefault(t, v)
        i += 3 + ln
    return out


def mac(b):
    """Six bytes to the usual colon-separated lower-case text form."""
    return ":".join(f"{x:02x}" for x in b)


def u16(b, o):
    """A 16-bit little-endian field at offset o, or None if it would overrun."""
    return struct.unpack_from("<H", b, o)[0] if o + 2 <= len(b) else None


def u32(b, o):
    """A 32-bit little-endian field at offset o, or None if it would overrun."""
    return struct.unpack_from("<I", b, o)[0] if o + 4 <= len(b) else None


def parse_chanseq(v, base=0):
    """Decode a channel schedule.

    v     the element value holding the schedule: element 18's own value, or
          element 4's value with base 33.
    base  where the six-byte sub-header starts within v: count byte at +0,
          encoding at +1, duplicate at +2, step at +3, fill (u16) at +4, entries
          from +6, two bytes each.

    Returns (period_in_availability_windows, [channel per entry], step), or
    (None, None, None) when the bytes there are not a schedule or the entry list
    would overrun. Raises nothing.

    Stute et al. Eq. 2: the entry index is  (i mod ((c+1)(step+1))) // (step+1),
    that is each list entry is held for step+1 consecutive availability windows.
    Dividing by (step+1) is what makes the sequence a 1 s cycle rather than a
    250 ms one, and getting it wrong silently misaligns every comparison."""
    if v is None or len(v) < base + 6:
        return None, None, None
    c, _enc, _dup, step = v[base], v[base + 1], v[base + 2], v[base + 3]
    n = c + 1
    if n <= 0 or len(v) < base + 6 + 2 * n:
        return None, None, None
    chans = [v[base + 6 + 2 * k] for k in range(n)]
    return n * (step + 1), chans, step


def decode(f, t, tsft, rssi):
    """One frame to the full belief state it advertises, or None.

    f     the 802.11 frame, radiotap already removed.
    t     the capture timestamp in seconds.
    tsft  the TSF timestamp from radiotap, or None.
    rssi  the signal in dBm, or None.

    Returns a dict, or None when the frame carries neither election record and
    there is therefore no belief to read. Keys, with the offsets they come from:

      from element 24:  root (value offset 0), parent_e2 (6), counter (12),
                        distance (16), metric (20), self_metric (24),
                        self_counter (36)
      from element 5:   root_v1 (value offset 5), distance_v1 (4),
                        metric_v1 (11), self_metric_v1 (15)
      from element 4:   tx_chan (0), ttne (1), aw_period (5), aw_ext (11),
                        aw_common (13), parent_sync (21), aw_seq (29), and the
                        channel sequence from offset 33
      from element 18:  the channel sequence again, which overrides element 4's
                        copy because the standalone element is the one a
                        receiver reads first

    root falls back to root_v1 when element 24 is absent, so a frame carrying
    only the version-1 record still contributes a root.

    CALIBRATION NOTE. distance_v1 is read at element 5 value offset 4. The rest
    of this component reads the version-1 hop distance at offset 3, and the
    campaign's own calibration supports offset 3: on 11,085 genuine frames
    carrying both records, offset 3 agrees with the element 24 distance in 100.0
    per cent of cases against 52.4 per cent at offset 4. distance_v1 is not
    consumed by any analysis in this file and is not written to the CSV, so no
    reported figure depends on it, but do not quote it as a hop distance.
    """
    tl = walk_tlvs(f)
    e2, e1, sy = tl.get(24), tl.get(5), tl.get(4)
    if e2 is None and e1 is None:
        return None
    d = {"t": t, "src": mac(f[10:16]), "tsft": tsft, "rssi": rssi,
         "subtype": SUBTYPE_NAME.get(f[DOT11_HDR + 6], f[DOT11_HDR + 6])}
    if e2 is not None and len(e2) >= 40:
        d.update(root=mac(e2[0:6]), parent_e2=mac(e2[6:12]),
                 counter=u32(e2, 12), distance=u32(e2, 16),
                 metric=u32(e2, 20), self_metric=u32(e2, 24),
                 self_counter=u32(e2, 36))
    if e1 is not None and len(e1) >= 21:
        d.update(root_v1=mac(e1[5:11]), distance_v1=e1[4],
                 metric_v1=u32(e1, 11), self_metric_v1=u32(e1, 15))
    if sy is not None and len(sy) >= 33:
        d.update(tx_chan=sy[0], ttne=u16(sy, 1), aw_period=u16(sy, 5),
                 aw_common=u16(sy, 13), aw_ext=u16(sy, 11),
                 parent_sync=mac(sy[21:27]), aw_seq=u16(sy, 29))
        per, chans, step = parse_chanseq(sy, 33)
        if per:
            d["seq_period"], d["seq_chans"], d["seq_step"] = per, chans, step
    if 18 in tl:
        per, chans, step = parse_chanseq(tl[18], 0)
        if per:
            d["seq_period"], d["seq_chans"], d["seq_step"] = per, chans, step
    d.setdefault("root", d.get("root_v1"))
    return d


# ---------------------------------------------------------------------------
# derived quantities
# ---------------------------------------------------------------------------
TU_US = 1024


def aw_phase_us(d):
    """The availability window boundary phase in microseconds, or None.

    d  a decoded frame from decode().

    Returns (base + ttne * 1024) mod (aw_period * 1024), where base is the
    frame's own TSF when radiotap supplied one and the capture clock otherwise.
    The TSF is preferred because it is the radio's own clock and does not carry
    the capture host's scheduling jitter. Returns None without a time_to_next
    field or an availability window period, and never divides by zero.
    """
    if d.get("ttne") is None or not d.get("aw_period"):
        return None
    period = d["aw_period"] * TU_US
    if period <= 0:
        return None
    base = d["tsft"] if d.get("tsft") is not None else int(d["t"] * 1e6)
    return (base + d["ttne"] * TU_US) % period


def phase_gap_us(a, b):
    """Smallest circular distance between two availability window phases, in us.

    a, b  two decoded frames.

    Returns the gap, or None when either phase is unreadable or the two devices
    do not share the same availability window period, in which case a phase
    difference is not a meaningful quantity. Circular, so the answer is never
    more than half a period.

    Compare the result against aw_common_len: a gap larger than the common
    window means the two devices are awake in disjoint windows.
    """
    pa, pb = aw_phase_us(a), aw_phase_us(b)
    if pa is None or pb is None:
        return None
    if not a.get("aw_period") or a["aw_period"] != b.get("aw_period"):
        return None
    period = a["aw_period"] * TU_US
    dd = abs(pa - pb) % period
    return min(dd, period - dd)


def _chan_at(d, i):
    """The channel a device is parked on during absolute availability window i.

    d  a decoded frame carrying seq_chans, seq_period and seq_step.
    i  the absolute window index.

    Returns the channel number. Zero means absent, that is not on any channel,
    and never counts as an overlap. The index arithmetic is Stute et al. Eq. 2:
    each list entry is held for step+1 consecutive windows.
    """
    per, chans, step = d["seq_period"], d["seq_chans"], d.get("seq_step", 0)
    return chans[((i % per) // (step + 1)) % len(chans)]


def channel_overlap(a, b):
    """Fraction of availability windows in which two devices share a channel.

    a, b  two decoded frames.

    Returns a fraction between 0.0 and 1.0, or None when either frame lacks a
    channel sequence or an availability window counter. The comparison runs over
    the least common multiple of the two sequence periods, capped at 8192
    windows so a pathological pair cannot take unbounded time.

    Each device's absolute window index is its own aw_seq, which it inherits
    wholesale from its master. Two devices following different roots therefore
    index their channel sequences from unrelated origins, and this is the
    mechanism by which a root disagreement becomes a real loss of contact rather
    than a difference of opinion. An overlap of 1.0 alongside a locked phase
    means the disagreement is nominal."""
    for k in ("seq_chans", "seq_period", "aw_seq"):
        if k not in a or k not in b:
            return None
    if not a["seq_chans"] or not b["seq_chans"]:
        return None
    n = min(_lcm(a["seq_period"], b["seq_period"]), 8192)
    same = 0
    for k in range(n):
        va = _chan_at(a, a["aw_seq"] + k)
        vb = _chan_at(b, b["aw_seq"] + k)
        if va == vb and va != 0:
            same += 1
    return same / n


def _lcm(x, y):
    """Least common multiple, the length of one full cycle of two schedules."""
    return x * y // _gcd(x, y)


def _gcd(x, y):
    """Greatest common divisor, by Euclid."""
    while y:
        x, y = y, x % y
    return x


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------
def load(paths, exclude, min_frames):
    """Read every capture, decode the AWDL election frames, and drop the noise.

    paths       one or more capture files. Their frames are merged and sorted by
                time, so several captures of one session can be given together.
    exclude     addresses to ignore, lower-cased. Pass the injector's own
                address here: leaving it in scores our own forged root as a
                participant's opinion.
    min_frames  drop any transmitter seen fewer than this many times, so a
                device that passed through once does not become a partition.

    Returns (frames, counts): the surviving decoded frames in time order, and
    the raw per-address frame counts before the min_frames filter, so the
    transcript can still show what was dropped.
    """
    frames = []
    for p in paths:
        for t, pkt, lt in read_capture(p):
            f, tsft, rssi = (strip_radiotap(pkt) if lt == LINKTYPE_RADIOTAP
                             else (pkt, None, None))
            if not f or not is_awdl(f):
                continue
            d = decode(f, t, tsft, rssi)
            if d and d["src"] not in exclude:
                frames.append(d)
    frames.sort(key=lambda d: d["t"])
    counts = defaultdict(int)
    for d in frames:
        counts[d["src"]] += 1
    keep = {s for s, n in counts.items() if n >= min_frames}
    return [d for d in frames if d["src"] in keep], counts


def classify(src, ds):
    """Guess which stack a transmitter is running, from its advertised metrics.

    src  the address, for symmetry with the caller; not consulted.
    ds   every decoded frame from that address.

    Returns "apple-class", "mosey-class(low metric)" or "unknown".

    Apple-class devices carry metrics in the 500s; the range 450 to 700 is
    deliberately wide because the exact value moves with battery and radio
    state. Google's stack advertises a sender metric of 1, and 0 with no counter
    when it holds no master. The metric is the only field in the frame that says
    which platform sent it.
    """
    ms = {d.get("self_metric") for d in ds if d.get("self_metric") is not None}
    ms |= {d.get("metric") for d in ds if d.get("metric") is not None}
    if any(m is not None and 450 <= m <= 700 for m in ms):
        return "apple-class"
    if 1 in ms or 0 in ms:
        return "mosey-class(low metric)"
    return "unknown"


def runs(seq):
    """Collapse a time series into runs of equal value.

    seq  [(t, value)] in time order.

    Returns [(value, t_start, t_end)], one entry per maximal run of the same
    value. Used to turn a stream of frames into "this device named this root
    from here to here".
    """
    out = []
    for t, v in seq:
        if out and out[-1][0] == v:
            out[-1][2] = t
        else:
            out.append([v, t, t])
    return [(v, a, b) for v, a, b in out]


def analyse(frames, counts, stale_s, args):
    """Score root disagreement over time and report its measured consequence.

    frames   the decoded frames in time order.
    counts   the raw per-address frame counts from load().
    stale_s  how long a device's advertised belief stays live after its last
             frame. The default matches the daemon's own eviction rule.
    args     the parsed command line, for --min-interval and --csv.

    Returns the total number of seconds spent in root disagreement.

    Method. Each frame updates its sender's most recent belief, and a belief
    older than stale_s is not carried forward, so a device that stops
    transmitting stops having an opinion rather than holding one for ever. The
    timeline is swept once, not pairwise over all frames. An interval counts
    only when at least two devices are live at once, so a single device alone on
    the air is neither agreement nor disagreement.

    For every disagreeing interval the measured consequence is printed for each
    disagreeing pair: the phase gap against the common availability window, and
    the channel overlap. That is what separates a partition from a difference of
    opinion.

    Writes the per-frame CSV when --csv is given, one row per frame with the
    fields the analysis used, so the figures can be recomputed independently.
    """
    by = defaultdict(list)
    for d in frames:
        by[d["src"]].append(d)
    if not by:
        print("no AWDL election frames found")
        return 0.0

    t0 = frames[0]["t"]
    span = frames[-1]["t"] - t0
    print("=" * 78)
    print(f"TRANSMITTERS   span {span:.1f} s, {len(frames)} AWDL election frames")
    print("=" * 78)
    for src, ds in sorted(by.items(), key=lambda kv: -len(kv[1])):
        kind = classify(src, ds)
        mets = sorted({d["metric"] for d in ds if d.get("metric") is not None})
        selfm = sorted({d["self_metric"] for d in ds if d.get("self_metric") is not None})
        ctrs = [d["counter"] for d in ds if d.get("counter") is not None]
        rate = ""
        if len(ctrs) > 1 and ds[-1]["t"] > ds[0]["t"]:
            rate = f" counter {ctrs[0]}->{ctrs[-1]} ({(ctrs[-1]-ctrs[0])/(ds[-1]['t']-ds[0]['t']):+.2f}/s)"
        print(f"  {src}  {len(ds):5d} fr  [{kind}]  metric={mets[:4]} "
              f"self_metric={selfm[:4]}{rate}")
        for v, a, b in runs([(d["t"], d.get("root")) for d in ds])[:12]:
            print(f"       t+{a-t0:7.2f}..{b-t0:7.2f}s  root = {v}")

    # ---- root timeline, sampled ----
    print()
    print("=" * 78)
    print("ROOT-MASTER TIMELINE   (a device is 'live' for `stale` s after each frame)")
    print("=" * 78)
    srcs = sorted(by)
    # Sweep the frames in time order, carrying each transmitter's most recent
    # advertised belief forward until it goes stale. One pass, not n^2.
    last_frame = {}                       # src -> most recent decoded frame
    samples = []                          # (t, {src: root})
    for d in frames:
        last_frame[d["src"]] = d
        t = d["t"]
        samples.append((t, {s: fr.get("root") for s, fr in last_frame.items()
                            if t - fr["t"] <= stale_s}))
    # A final sample so the last interval closes at the eviction deadline rather
    # than at the last frame, which would silently drop the tail of an episode.
    if samples:
        samples.append((frames[-1]["t"] + stale_s, {}))

    # ---- pairwise disagreement ----
    pair_dis = defaultdict(float)
    pair_live = defaultdict(float)
    total_dis = 0.0
    total_live = 0.0
    dis_intervals = []
    for i in range(len(samples) - 1):
        t, b = samples[i]
        dt = samples[i + 1][0] - t
        live = {s: r for s, r in b.items() if r is not None}
        if len(live) < 2:
            continue
        total_live += dt
        roots = set(live.values())
        if len(roots) > 1:
            total_dis += dt
            dis_intervals.append((t, samples[i + 1][0], dict(live)))
        for a_i in range(len(srcs)):
            for b_i in range(a_i + 1, len(srcs)):
                sa, sb = srcs[a_i], srcs[b_i]
                if sa in live and sb in live:
                    pair_live[(sa, sb)] += dt
                    if live[sa] != live[sb]:
                        pair_dis[(sa, sb)] += dt

    merged = []
    for a, b, live in dis_intervals:
        if merged and a - merged[-1][1] < 1e-6:
            merged[-1][1] = b
            merged[-1][2].update(live)
        else:
            merged.append([a, b, dict(live)])

    for a, b, live in merged:
        if b - a < args.min_interval:
            continue
        print(f"  t+{a-t0:7.2f} .. {b-t0:7.2f}s   ({b-a:5.2f}s)  DISAGREE")
        for s, r in sorted(live.items()):
            print(f"        {s} -> {r}")
        # consequence, measured on the frames bracketing this interval
        fa = [d for d in frames if a - stale_s <= d["t"] <= b]
        reps = {}
        for d in fa:
            reps[d["src"]] = d
        ss = sorted(reps)
        for x in range(len(ss)):
            for y in range(x + 1, len(ss)):
                da, db = reps[ss[x]], reps[ss[y]]
                if da.get("root") == db.get("root"):
                    continue
                g = phase_gap_us(da, db)
                ov = channel_overlap(da, db)
                bits = []
                if g is not None:
                    aw = (da.get("aw_common") or 0) * TU_US
                    bits.append(f"phase gap {g/1000:.2f} ms"
                                + (f" vs common AW {aw/1000:.2f} ms"
                                   f" -> {'DISJOINT' if g > aw else 'overlapping'}" if aw else ""))
                if da.get("aw_seq") is not None and db.get("aw_seq") is not None:
                    bits.append(f"aw_seq {da['aw_seq']} vs {db['aw_seq']}")
                if ov is not None:
                    bits.append(f"channel overlap {ov*100:.0f}%")
                if bits:
                    print(f"        consequence {ss[x][:8]}../{ss[y][:8]}..: "
                          + "; ".join(bits))

    print()
    print("=" * 78)
    print("RESULT")
    print("=" * 78)
    print(f"  capture span                       {span:8.2f} s")
    print(f"  time with >=2 devices live         {total_live:8.2f} s")
    print(f"  time they name DIFFERENT roots     {total_dis:8.2f} s"
          f"   ({100*total_dis/total_live if total_live else 0:.1f}% of live time)")
    if merged:
        ln = [b - a for a, b, _ in merged]
        ln.sort()
        print(f"  disagreement episodes              {len(merged):8d}")
        print(f"  longest episode                    {max(ln):8.2f} s")
        print(f"  median episode                     {ln[len(ln)//2]:8.2f} s")
    print()
    for (sa, sb), v in sorted(pair_dis.items(), key=lambda kv: -kv[1]):
        lv = pair_live[(sa, sb)]
        print(f"  {sa} vs {sb}: {v:.2f}s of {lv:.2f}s "
              f"({100*v/lv if lv else 0:.1f}%)")
    if not pair_dis:
        print("  no pair ever disagreed about the root master.")

    if args.csv:
        import csv as _csv
        with open(args.csv, "w", newline="") as fh:
            w = _csv.writer(fh)
            w.writerow(["t_rel", "src", "subtype", "root", "parent_e2",
                        "parent_sync", "counter", "metric", "self_metric",
                        "distance", "aw_seq", "ttne", "aw_period",
                        "aw_common", "tx_chan", "phase_us", "rssi"])
            for d in frames:
                w.writerow([f"{d['t']-t0:.6f}", d["src"], d["subtype"],
                            d.get("root"), d.get("parent_e2"),
                            d.get("parent_sync"), d.get("counter"),
                            d.get("metric"), d.get("self_metric"),
                            d.get("distance"), d.get("aw_seq"), d.get("ttne"),
                            d.get("aw_period"), d.get("aw_common"),
                            d.get("tx_chan"), aw_phase_us(d), d.get("rssi")])
        print(f"\n  wrote {args.csv}")
    return total_dis


def main():
    """Parse the command line, load the captures, and print the analysis.

    Returns None. Exits with a message when the captures hold no AWDL frames
    carrying an election record, which usually means the wrong channel or the
    wrong capture.
    """
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap", nargs="+",
                    help="one or more capture files, pcap or pcapng. Several "
                         "captures of the same session may be given together: "
                         "their frames are merged and sorted by time.")
    ap.add_argument("--exclude", action="append", default=[],
                    help="an address to ignore, repeatable. Default none. "
                         "Always pass the injector's own address when the "
                         "capture contains an injection run, or our own forged "
                         "root is scored as a genuine participant's opinion "
                         "and inflates the disagreement with the very thing "
                         "that caused it.")
    ap.add_argument("--stale", type=float, default=1.573,
                    help="seconds a device's advertised belief stays live after "
                         "its last frame. Default 1.573, which is the daemon's "
                         "own eviction rule of 96 availability windows at 16 TU. "
                         "Raise it only to test how sensitive the result is to "
                         "that rule; lowering it discards real state.")
    ap.add_argument("--min-frames", type=int, default=5,
                    help="drop transmitters seen fewer than this many times. "
                         "Default 5, so a device that passed through the room "
                         "once does not become a partition. Raise it in a busy "
                         "capture; set it to 1 only when every transmitter "
                         "matters.")
    ap.add_argument("--min-interval", type=float, default=0.0,
                    help="do not print disagreement episodes shorter than this "
                         "many seconds. Default 0.0, printing all of them. "
                         "Raise it to suppress the sub-second churn around a "
                         "genuine handover; it affects the printout only and "
                         "never the totals.")
    ap.add_argument("--csv",
                    help="write one row per frame here, with every field the "
                         "analysis used. Default none, meaning nothing is "
                         "written. Give it whenever the numbers will be "
                         "quoted, so they can be recomputed independently.")
    args = ap.parse_args()
    exclude = {m.lower() for m in args.exclude}
    frames, counts = load(args.pcap, exclude, args.min_frames)
    if not frames:
        raise SystemExit("no AWDL frames with election TLVs in that capture")
    analyse(frames, counts, args.stale, args)


if __name__ == "__main__":
    main()
