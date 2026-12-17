# Rebuilding an AWDL election frame from a captured one

4 August 2026. Everything below was derived from the study's own capture,
`Pcap Pix to IP.pcapng` (584 frames, 544 AWDL action frames, 5 peers,
channel 44). No guessing from documentation.

---

## 1. The idea, in one line

Do not build a frame from scratch. **Take a real frame off the air, change the
handful of bytes under test, and send it back out.** Everything left untouched
stays byte-identical to a frame the victim has already accepted, so the rest of
the protocol never has to be got right.

This is the standard way to do protocol attacks on an undocumented format, and
it is why most "craft a packet with scapy" recipes are the wrong model here:
they teach building from scratch, which is the hard way round.

---

## 2. The frame layout, confirmed from the capture

An AWDL Master Indication Frame looks like this:

```
[ radiotap ][ 802.11 header 24 B ][ AWDL fixed header 16 B ][ TLV ][ TLV ][ TLV ] ...
```

- 802.11 header: byte 0 is `0xd0` (action frame), bytes 10-15 are the **sender
  MAC**, bytes 16-21 are always `00:25:00:ff:94:73` (the AWDL BSSID).
- AWDL fixed header: `7f 00 17 f2 08 10 <subtype> 00` then two 4-byte
  timestamps. Subtype 3 = Master Indication, 0 = Periodic Sync.
- Each TLV is: 1 byte type, 2 bytes length (little-endian), then the value.

Two TLVs matter. In this capture, type 5 is always 21 bytes and type 24 is
always 40 bytes, in all 544 frames.

### TLV 24, Election Parameters v2 (40 bytes): all offsets CONFIRMED

| Offset | Size | Field | Example (`fa:ce:00:00:00:01`) |
|---|---|---|---|
| 0 | 6 | master MAC | `fa:ce:00:00:00:01` |
| 6 | 6 | second MAC (self/other) | `fa:ce:00:00:00:01` |
| **12** | **4 LE** | **master counter** | `7b 1c 03 00` = 203899 |
| **16** | **4 LE** | **distance to master** | 0 |
| **20** | **4 LE** | **master metric** | `fe 01 00 00` = 510 |
| 24 | 4 LE | self metric | 510 |
| 28 | 8 | zero in every frame | |
| 36 | 4 LE | self counter | 203899 |

How this was confirmed, and the method repeats on any field: across that
peer's 45 frames, **the only bytes that change are offsets 12 and 36**. A
counter is the one field that must increment. Offsets 20 and 24 hold `0x01fe`
= 510, which is the metric Wireshark reports. A Wireshark reading of 203900
rather than 203899 is simply a slightly later frame.

### TLV 5, Election Parameters (21 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | flags (zero here) |
| 2 | 2 | id (zero here) |
| 4 | 1 | distance to master: **position not confirmed**, it is 0 in every frame in the capture so there is nothing to check it against |
| 5 | 6 | master MAC |
| 11 | 4 LE | master metric |
| 15 | 4 LE | self metric |
| 19 | 2 | reserved |

### Sanity check: the layout decodes all five peers coherently

| Sender | Says master is | Distance | Master metric | Master counter |
|---|---|---|---|---|
| `fa:ce:00:00:00:01` | itself | 0 | 510 | 203907 |
| `fa:ce:00:00:00:02` | itself | 0 | 520 | 73 |
| `fa:ce:00:00:00:03` | `aa:ce:…` | 1 | 510 | 203907 |
| `fa:ce:00:00:00:04` | `aa:ce:…` | 1 | 510 | 203906 |
| `fa:ce:00:00:00:05` | `16:32:…` | 1 | 520 | 72 |

Distance is 0 exactly for the two devices claiming to be their own master, and
1 for the three pointing at somebody else, whose counters track the real
master's. That is self-consistent, which is what makes the layout trustworthy.

Two useful side notes:

- The metrics 510 and 520 sit inside 505-536, the random range the MobiCom
  paper reports for this AWDL generation. So **nothing here is above 536, and
  a metric of, say, 600 would beat every device in the room** under the
  documented rule. That is the control condition.
- `fa:ce:00:00:00:05` reports self metric 1 and self counter 0, which is
  exactly the initial state mosey logs for itself. **Probably the Pixel**, so
  that is the peer to watch. Inference, not certain.

---

## 3. Minimal working example

Runs on the **laptop**, as root, with the adapter already in monitor mode on
channel 44.

```python
#!/usr/bin/env python3
# read one real frame, change three fields, send it back
import struct
from scapy.all import rdpcap, sendp, conf

TLV24_COUNTER  = 12   # 4 bytes little-endian
TLV24_DISTANCE = 16
TLV24_METRIC   = 20

def find_tlv(frame, want, tlv_start):
    """walk the TLV chain, return the absolute offset of the value bytes"""
    i = tlv_start
    while i + 3 <= len(frame):
        t = frame[i]
        (ln,) = struct.unpack_from("<H", frame, i + 1)
        if t == want:
            return i + 3, ln
        i += 3 + ln
    raise ValueError(f"TLV {want} not found")

pkt   = rdpcap("Pcap Pix to IP.pcapng")[0]      # or sniff one live
frame = bytes(pkt)[8:]                          # strip the 8-byte radiotap
off, ln = find_tlv(frame, 24, 24 + 16)          # 24 B 802.11 + 16 B AWDL header

buf = bytearray(frame)
struct.pack_into("<I", buf, off + TLV24_COUNTER,  900000)   # huge counter
struct.pack_into("<I", buf, off + TLV24_METRIC,   600)      # beats 505-536
struct.pack_into("<I", buf, off + TLV24_DISTANCE, 0)        # "I am the master"
buf[10:16] = bytes.fromhex("020202020202")                  # our sender MAC
buf[off:off+6] = bytes.fromhex("020202020202")              # master MAC = us

conf.iface = "wlan1"
sendp(bytes(buf), iface="wlan1", verbose=False)
```

Holding mastership requires repetition. **The daemon forgets a peer it has not
heard from for 96 availability windows, about 1.5 seconds** (that number is in
the MobiCom paper and was also recovered from Google's binary). Resending every
300 ms therefore leaves a comfortable margin. The two 4-byte timestamps in the
AWDL header are advanced and the counter incremented on each send, so the
transmission looks like a live device rather than a replay.

---

## 4. Do not do it blind: measure one thing at a time

The point of this task is a comparison, not just a takeover. The published
description says the **largest metric** wins. The Pixel's own log shows it
switching to a device with a *worse* metric and a much larger counter. So the
four cells below are run for 20 seconds each, recording which ones the Pixel
obeys:

| Cell | Counter | Metric |
|---|---|---|
| A | high | low (e.g. 500) |
| B | low | high (e.g. 600) |
| C | equal to incumbent | high |
| D | equal to incumbent | low |

If A wins and B loses, the counter is decided first. If B wins and A loses, the
largest-metric description holds and something else explains the log. C and D
show whether the metric is only a tie-break.

Both devices are logged at the same time. The Pixel from `adb logcat -v epoch -s
mosey_daemon`, and the iPad by capturing its own election TLVs in monitor mode
and decoding them with the offsets above. Whether the iPad follows the injected
claim as well is a separate and valuable question.

[Editor's note, August 2026: the sweep was run and the counter is decided first, so cell A wins and
cell B loses, but the inference drawn from that at the time, that Google had therefore diverged from
AWDL, was withdrawn: counter-first is exactly Equation 15 of Stute et al., USENIX Security 2019, so
Mosey conforms to the published description; the divergence the paper reports in Section 6 is a
different one, about which elements are treated as mandatory and which of the two co-present
election records is authoritative.]

---

## 5. `awdl_election.py` does all of the above

It sniffs, decodes these TLVs, finds field offsets by searching for values read
off logcat, injects, and runs the four-cell sweep, writing a CSV that lines up
against the log timestamps. It refuses to transmit unless
`--rf-isolated-confirmed` is passed.

```
sudo ./awdl_election.py listen --iface wlan1
sudo ./awdl_election.py inject --iface wlan1 --dry-run \
     --map v2.master_counter=12:4:little \
     --map v2.master_metric=20:4:little \
     --map v2.distance=16:4:little \
     --map v2.master_addr=0:6:mac \
     --map v1.top_master_addr=5:6:mac
```

---

## 6. Before transmitting

The capture contains **five AWDL peers**, and only two of them belong to the
study. Injecting election claims takes over mastership for every Apple device in
range, not just the test devices. Shielding, or an out-of-hours slot, has to be
settled before any transmission. Everything in sections 1 to 5 can be done with
`--dry-run` and a pcap file, no transmission at all.

---

## References worth having open

- Scapy: `rdpcap`, `sendp`, and the `RadioTap` / `Dot11` layers.
  <https://scapy.readthedocs.io/>
- Wireshark: right-click a packet, Copy, "…as a Hex Stream", to obtain bytes
  that paste directly into Python.
- OWL, the academic open AWDL implementation, has the frame and TLV structures
  in C, which serves as a second opinion on any field.
  <https://github.com/seemoo-lab/owl>
- Stute, Kreitschmann, Hollick, "One Billion Apples' Secret Sauce: Recipe for
  the Apple Wireless Direct Link Ad hoc Protocol", MobiCom 2018. Section 6.1
  is the election, and it is where the 96-availability-window timeout and the
  505-536 metric range come from.
