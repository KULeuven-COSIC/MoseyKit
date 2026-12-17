# 14 August. V6 closed the headline. And V10/V11 found something better.

## The four things

1. **What we were trying to find out.** Whether Android refuses the *relabelled* frame the same way
   it refuses the *deleted* one. That was the last alternative explanation for our headline finding.
2. **What actually happened.** It refuses it, **186 frames out of 186**, and its own log says why.
   And a second experiment that has never run before found something sharper.
3. **Positive, negative or nothing?** **Two positives.** One closes the headline. One may replace it.
4. **Does it help the paper?** **Yes, more than any single day since the evil twin.** With one
   ethics question that must be settled before anything is written.

---

## 1. THE HEADLINE IS CLOSED. V6 was refused.

V3 **deletes** a radio-capability block. V6 **relabels the same block** to an unassigned type: same
1,033 bytes, one byte different at offset 278, `0x07` becoming `0xE0`.

**Android refused every single V6 frame.** Across the day:

| variant | frames sent | frames rejected with "didn't have required TLVs" |
|---|---|---|
| V0 control | 1,020 | **0** |
| V3, block deleted | 552 | **552 of 552** |
| **V6, block relabelled** | **186** | **186 of 186** |
| V10 | 280 | 0 |
| V11 | 187 | 0 |
| V12 | 368 | 0 |

Every rejection names our forged sender. **Zero rejections for any real device, all day.**

### Why this is stronger than a behavioural result

The Android daemon prints its own parser's view of the frame:

```
02:02:02:02:02:02 - AF didn't have required TLVs: Ok(Known(SyncParams)),
Ok(Known(ElectionParams)), Ok(Known(ChannelSeq)), Ok(Known(ElectionParamsV2)),
Ok(Known(DataPathState)), Ok(Unknown(224)), Ok(Known(VhtCaps)), ...
```

Under V6 the chain **walked cleanly**. Every other block parsed as `Known`. The relabelled block
parsed as `Ok(Unknown(224))`, in the same position, the same nine bytes. **And it was rejected
anyway.**

**So the rule is about which block types are present. Not length, not chain structure, not
malformation.** Length was already dead by arithmetic. Structure is now dead by the implementation's
own diagnostic. There is nothing left.

### The replication, stated honestly

| claim | clean runs | sessions | frames |
|---|---|---|---|
| Android at hop 1 under a frame with the block present | **14 of 14 runs** | 7 | 2,786 of 2,805, with **one** hop-2 frame all day |
| Android never at hop 1 when the block is deleted or relabelled | **0 of 6 runs** | 3 | 0 of 1,607 at hop 1 |
| Android rejects V6 | 2 runs | **1 session** | 186 of 186 |

**V6 ran in one session only.** The rejection evidence survives that, because rejection happens at
parse time and both runs show 93 of 93. The hop evidence rests on one clean run. **It should be
repeated once before submission.** The result is right; the replication is thin.

---

## 2. THE NEW FINDING, and it may be better than the headline

V10 and V11 have never been transmitted before. Every AWDL frame carries **two** election records,
and on real devices they always agree, which is why passive watching can never tell you which one
governs. These variants make them disagree.

**In V11 the v2 record advertised a LOSING metric, 60, against the iPad's 526. Only the v1 record
carried the winning 900. Android adopted us anyway, in 258 to 260 of about 265 frames, and then
copied the losing 60 into its own record. V10 is the mirror image and also succeeded.**

**Either record winning on its own is sufficient to take over. The two are never checked against
each other.**

That is a cleaner statement of the vulnerability than the frame-shape result, and it needs no
comparison with Apple to stand up. It is one sentence and it is measured.

---

## 3. What else the day produced

**Count to infinity, confirmed again and cleanly.** After we stop transmitting, both devices climb
1, 2, 3 ... up to 15 over about four seconds, incrementing every 0.3 s, each naming the other as its
source. Present in three sessions. **A disturbance that outlives the attacker.**

**Two runs must be dropped.** In session 134222 runs 3 and 5 the sniffer latched onto a faint
stranger claiming to be leader and built our counter from it, so we transmitted a counter about
2,400 behind the real one and nobody adopted us, including the iPad. That is a transmission defect,
not a protocol result. Their *rejection* counts still stand, because rejection happens before any
counter arithmetic.

**One label is wrong and must be reworded.** The tool prints "only by following the other device"
for the hop-2 cases. But the Android's own record names **us**, not the iPad, in the field saying
who it heard the leader from. The record is internally inconsistent. The timing supports the tool,
Android switches 0.0 to 0.1 s after the iPad every time, but **the paper must say "never adopts
directly", not "adopts via the iPad"**. The first is what the bytes show; the second is an
inference the bytes partly contradict.

**One earlier correction is withdrawn for this data.** The 0.9 ms transmit-side echo found on
10 August **does not exist here**. Smallest gap between consecutive frames of ours across 2,662
gaps: 0.31 s. Frames captured match frames sent one for one. **Counts must not be halved.**

**Seven sessions transmitted, not eight.** One reached the consent prompt and the operator declined.

---

## 4. The five refused sessions, and why they are a strength

All five have one cause and it is provable. The capture adapter's USB link was failing. The refused
session retained its capture file: **112 packets, of which 98 had corrupt radiotap headers, 87.5 per
cent.** The adapter was not deaf. It was hearing the room and delivering damaged frames.

Applying the same parser to every session: the refused one is 87.5 per cent corrupt, and **every
successful session is 0.0 per cent corrupt**. The instrument was in one of two states, broken or
perfect, with nothing in between anywhere in the day.

The operator moved the adapter from a USB 3.0 port to a USB 2.0 port between attempts four and five,
proved by three independent identifiers changing together. It worked for the rest of the day.

**The answer to the reviewer who asks about bias:** the difference between refused and successful
sessions is the health of a USB link, which sits between the aerial and the disk. It is upstream of
the phone, the iPad and every measured outcome, and it destroyed 87.5 per cent of everything in the
air indiscriminately rather than selectively. It cannot choose which result gets recorded.

**One honest sentence belongs in the methods section:** the guard fired correctly and named the
wrong cause. It said "an aerial is loose". The real cause was the USB link.

---

## 5. THE ONE THING THAT MUST BE SETTLED BEFORE ANYTHING IS WRITTEN

**Two independent analyses disagree about whether we affected bystanders, and I will not report
either as fact.**

**One analysis says yes:** eight third-party devices adopted our forged leader, two of them at hop 1,
meaning they received our frames directly off the air. It attributed them by self metric, treating
510 as neither our iPad at 526 nor our Pixel at 1.

**The other says no**, and gives the reason the first may be wrong: **a single Apple device shows
metrics of 505, 510, 514, 522, 526 and 540 at different moments.** 41 of 45 addresses showing an
unusual metric also show a normal one elsewhere. **Attributing by metric alone mislabels devices.**

So the eight "third parties" may be our own iPad under rotated addresses.

**This is exactly the class of error that has cost this project three retractions.** It must be
settled by address, not by metric, before a word of the ethics section is written.

**How to settle it, and it needs no hardware:** take the iPad's known address in each session, build
the full set of addresses it used by following its rotations through the capture, and re-run the
attribution against that whitelist. Half a day of analysis on data we already hold.

Until then the ethics section says nothing about bystanders either way.

[Editor's note, August 2026: this was settled by address, as the note demanded. The Ethics
Considerations section states that the injection session reported in Section 6 contains 25 addresses
belonging to two devices and one injector, and that no third-party device appears in that data.]

---

## 6. The apparatus gap closed, and the one that did not

**Closed today.** `meta/pixel.txt` is present and identical in all thirteen sessions:

- Pixel 9a, Android release **17**
- fingerprint `google/tegu/tegu:17/CP2A.260705.006/15641320:user/release-keys`
- security patch **2026-07-05**
- Mosey version code **27391**, version name **1.0.927074190**, daemon build **20260204**
- the phone's own log confirms country **XA** and channel **44**

**The three-adapter confusion is resolved.** One MediaTek MT7612U, driver `mt76x2u`, firmware
`0.0.00-b1`, for all thirteen sessions. The Realtek appears on the bus for the last two sessions and
was explicitly not used. The laptop's Intel card was never selected.

**Regulatory:** domain XA, channel 44 permitted to 23 dBm indoors. **Transmit power 1.00 dBm in
every session**, 22 dB below the ceiling.

**Total transmission for the day: 2,692 frames over 14.5 minutes, in thirty bursts of about thirty
seconds, at 3.10 frames per second.** The transcripts under-report by 132 frames, because three runs
were transmitting when the adapter dropped off the bus.

**Still missing, and it is now the single largest gap: the iPad.** No model, no iPadOS version, in
any of the thirteen sessions. The tool asks the operator to type it in by hand and no `ipad.txt`
exists anywhere. **The iPad is half the comparison and the paper cannot currently name it.**

---

## 7. What to do next, in order

| # | what | time | why |
|---|---|---|---|
| 1 | Type the iPad's model and iPadOS version into a file | 2 min | largest gap, blocks the Apple disclosure |
| 2 | Re-attribute the bystander question by address, not metric | half a day, no hardware | blocks the ethics section |
| 3 | One more V6 session | 15 min | the headline's replication is one session |
| 4 | `adb shell dumpsys package com.google.android.mosey` | 1 min | confirm the version read from crash traces |
| 5 | Record the git revision of the tooling | 1 min | not recoverable later |

V12 is inconclusive rather than negative: on channel 6 we captured zero of our own frames in every
window, so we cannot say whether anyone would have followed a schedule change.
