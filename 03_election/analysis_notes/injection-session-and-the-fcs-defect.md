# The first injection session: what happened, what it exposed, and what it gave us anyway

10 August 2026. Five agents on `session_20260810_111910.zip`. Nothing was transmitted, so there is
no divergence result. There is something more useful instead.

---

## 1. Why it stopped: my bug, and it was total

The script refused to transmit five of six variants, saying the frame was corrupt. The frame was
not corrupt. **My TLV walker was reading the frame's own checksum as if it were protocol data.**

Every 802.11 frame ends with a four-byte frame check sequence, and the radiotap header says so
with a flag. I never stripped it. So the walker consumed the eight zero padding bytes an Apple
frame carries, then hit the checksum and read it as a TLV of type 0 declaring 47,872 bytes.

Proved twice, independently. An agent computed CRC32 over captured packet 9 and got
`0xe6b145bb`, exactly the four trailing bytes. And running the corrected walker on that same
packet:

```
as the run held it (FCS on)   len=354  chain_ok=False  overruns at offset 348
with FCS stripped             len=350  chain_ok=True   types=[4,5,18,6,24,12,7,17,21,33]
```

**The old check rejected 12,417 of 12,417 real AWDL frames across all twelve captures we hold.**
A hundred per cent false-rejection rate. It could never have passed on any frame from any device.
That is an error in the analysis tooling, it cost a morning of radio time, and it was not detectable from the message the script
printed.

**Fixed and verified.** The corrected walker now accepts 11,173 of 12,417. The 1,244 it still
rejects are all our own injector replaying a stale checksum as payload, which is exactly the
double-FCS defect the project has carried since 6 August, and refusing them is correct.

**One free consequence.** Frames now go out four bytes shorter, because the template's checksum is
stripped before anything is built from it. **The clean-frame control, open since 6 August and
listed as a blocking experiment in three documents, is now the default.** Every frame we transmit
from here on is well formed.

---

## 2. What the failure exposed, and this is the important part

**Each variant was building its own template from whatever it happened to hear.** From the run
files:

| variant | template size | subtype | heard from |
|---|---|---|---|
| V0 | 354 bytes | 0, a Periodic Sync Frame | the iPad |
| V1 | 354 bytes | 0 | the iPad |
| V2 | **283 bytes** | **3, a Master Indication Frame** | **the Pixel** |
| V3 | **271 bytes** | **3** | the Pixel |
| V4 | 357 bytes | 0 | the iPad |

**Four different frames, from two different devices, of two different types.** The entire
experiment is "send the same frame twelve times and change exactly one thing". It would have sent
four different frames and attributed the differences to our one variable.

The result would have looked clean. Twelve runs, a tidy table, opposite outcomes in some cells.
And it would have meant nothing, and nothing in the output would have said so.

**We only found this because the run failed.** If my checksum bug had not fired, we would have a
beautiful, meaningless dataset and quite possibly a paper built on it. That is the second time in
four days that a bug has saved us from a result we would have believed.

Fixed: one template is now sniffed once, checked, saved to `out/template.bin`, and used for all
twelve runs. A Master Indication Frame is preferred over a Periodic Sync Frame, and the subtype
and source are recorded in the manifest.

---

## 3. What was actually wrong with the radio

Two separate things, and I got this wrong in my first reading.

**I said the Pixel was never heard. That was wrong.** It was heard, six frames, under two
different addresses. I had looked only at V0's twenty-second window rather than the whole capture.
Correcting myself before it propagates.

**Cause one: the adapter is deaf, by about 32 dB.** The decisive number is in the phone's own log
against the capture, same device, same moment, same room:

```
phone's log :  New peer at 5a:d2:75:29:16:76  -34 dBm
our capture  :  the same device at            -66 dBm
```

The Pixel, sitting on the bench, hears the iPad thirty-two decibels louder than our adapter does.
That is not distance and not a quiet room. That is the adapter's receive path: an aerial missing,
loose, or on the wrong port. In a known-good capture from the same lab the median was -34 dBm and
the frame rate was 30 per second; here it was -66 dBm and 0.23 per second, a factor of 131.

**Cause two: the master splits its time between two channels.** Decoding the Channel Sequence TLV
from the capture: the iPad allocates slot 0 to channel 6 and slot 2 to channel 44 and is idle
elsewhere, so roughly two of sixteen windows on the channel we were watching. The Pixel and its
rotated address are on channel 44 in all sixteen slots. So the channel explains the iPad being
sparse; only the signal deficit explains the Pixel being sparse. Both are real.

**The adapter is not the one we thought.** MAC `08:be:ac` is Edimax, not Alfa, whose OUI is
`00:c0:ca`. The interface name ends in `u2`, so it is USB, not the built-in card. The radiotap
layout is mac80211's, which the out-of-tree Realtek driver does not produce. So this is the new
stick, unproven in this lab, and most Edimax units ship a much smaller aerial than the AWUS1900.

**The transmit power failure has a fix.** `iw dev ... set txpower` returns `-95` because mac80211
refuses per-interface power on a monitor wdev. `iw phy phyN set txpower fixed 300` sets it
wiphy-wide and works. Worth noting the adapter sat at 23 dBm while the study country's limit is 20, which
suggests the regulatory domain was not set to XA. Nothing radiated, so no harm done this time.

---

## 4. What the session gave us for free

Nothing transmitted, so this is a clean baseline of Mosey with no attacker present. Four things
nobody has recorded.

**A SELinux denial in the privileged daemon, on every single start, not permissive:**

```
avc: denied { ioctl } for path="socket:[41633710]"
     scontext=u:r:mosey_server:s0 tclass=netlink_generic_socket permissive=0
```

**Enabling Quick Share knocks the phone off its Wi-Fi.** Twice, confirmed end to end:
`Disconnect Wi-Fi because STA and mosey are running on the same band`, then
`wpa_supplicant: CTRL-EVENT-DISCONNECTED bssid=48:8b:0a:6f:62:4d reason=3 locally_generated=1`.
The station was on campusroam at 5660 MHz, channel 132; Mosey took channel 44. Both 5 GHz, so
"same band" means the whole band, not the same channel. The phone loses its network connection for
about five seconds every time the feature starts.

**The daemon is not persistent, and the address rotates on its own.** It ran for 2.0 seconds, then
for 39.2 seconds, inside a 92-second log. The AWDL address changed from `7e:23:1c:6d:02:e3` to
`3a:c8:80:0e:92:bf` **12.1 seconds** after the driver read it, without anyone touching the phone.
So my instruction "do not toggle Quick Share and the address will hold" was wrong: it rotates on
every daemon restart and the daemon restarts by itself. V5 would have been aimed at a dead address.

**The baseline path works.** `NSD service found: name: a8e828ba44f5, type: _airdrop._tcp`, then
`Actor: Discover succeeded`, then `ReceiverDiscovered(deviceName=iPad)`, on port 8770. So
discovery and the HTTP exchange with a real iPad complete normally. That is the control the evil
twin will be compared against.

---

## 5. State of the code

`monday/matrix.py`, rewritten and validated:

- the checksum is stripped when radiotap declares it, before anything is built
- one walker, which stops on padding rather than parsing it, and reports an overrun as the only
  error
- one template for all twelve runs, saved to disk, Master Indication preferred, subtype recorded
- the listening window says which of five distinct things went wrong rather than "no frames"
- offline reconstruction over all twelve captures: V0, V1, V2, V3 and V5 pass on every capture, V4
  fails deliberately on every capture

`monday/RUNBOOK.md`, rewritten, now opens with a six-minute radio check that would have caught
this session before it started: can the adapter hear anything, can it hear both our devices, are
they loud enough, and which channel are they actually on. Each test gives a number and states the
range it must fall in.

---

## 6. What to do next

The six-minute gate is the whole point. If it fails, the day is not viable and we know within six
minutes rather than after three hours.

1. **Check the aerials by hand.** Thirty-two decibels is a physical fault, not a setting.
2. Devices within 30 cm of the adapter, not a metre.
3. Run the gate. Test C must show -30 to -45 dBm. Last time it was -58 to -70.
4. Sweep channels 6, 44 and 149 and use whichever hears most. Note that channel 149 is not
   available under the study country's regulation at all, so if the devices are there we have a different
   problem.
5. Set power with the `iw phy` form, and set the regulatory domain to XA first.

If the gate passes, run the session. If it does not, stop, and spend the remaining days on the
jamming experiment, which needs no radio at all.
