# RETRACTED. See the notice below before reading any of this.

> ## RETRACTION, 12 August 2026
>
> **The central conclusion of this document is wrong, and the retraction it makes is itself wrong.**
>
> This document says that under V3 both platforms obeyed us, that "the two platforms agreed on every
> single variant, there is no divergence in this data", and that the binary analysis was therefore
> contradicted. All three statements are false.
>
> The error: it did not distinguish **the Pixel naming our forged address** from **the Pixel having
> heard it from us**. Those are different bytes. Every AWDL frame carries a hop count. One means "I
> heard the leader myself", two means "I heard about it from a neighbour".
>
> Re-derived from this session's own capture, independently, on 12 August:
>
> | | frames naming our address | at hop count 1, direct | at hop count 2, second-hand |
> |---|---|---|---|
> | V0, the control, Pixel | 264 | **264** | 0 |
> | **V3, Pixel** | **162** | **0** | **162** |
>
> Not one exception. Under V3 the Pixel never adopted our claim directly. It followed the iPad, which
> had. The 15:29 session shows the identical pattern, 252 at hop count 2 and zero at hop count 1, and
> the two sessions used entirely different source frames.
>
> The Pixel's own log says so in words, 92 times in this session and 93 of 93 in the next:
> `AF didn't have required TLVs`. It received our frames, parsed every block successfully, listed
> them, and discarded the frame for a missing required one. It created no peer entry and held no
> election.
>
> **So the binary analysis was right and this document withdrew a correct finding.** The divergence is
> real. What follows is kept as a record of the mistake and must not be cited.
>
> Two further corrections. The frame counts quoted below, "140 to 177 messages", cannot be reproduced
> under any counting rule; the real per-cell counts are 162 to 384. And every one of our own
> transmitted frames appears twice in this capture, 466 pairs about 0.9 ms apart, which are
> transmit-side echoes, so raw counts of our own frames here must be halved.
>
> Current reading: `mosey/RESULT_12AUG_DIVERGENCE_SETTLED.md`.

---

# First real result. 10 August 2026, 14:38 session.

The experiment ran. Five of twelve runs completed before the script stopped itself.

**Correction, made after the analysis below was written.** The script said it stopped because three
strangers' devices were in the room. That was wrong, and it was our fault, not the room's. Both
devices change their wireless address every few seconds, so our own iPad appeared as two separate
devices and our own Pixel as two more. Read from the capture:

| address | frames | own metric | what it actually was |
|---|---|---|---|
| 8e:cf:2c:e8:bb:6f | 4,594 | 1 | our Pixel |
| 76:03:9b:b4:1b:60 | 2,898 | 541, name "iPad" | our iPad |
| 9e:86:e0:5d:b1:c5 | 2,301 | 513, name "iPad" | our iPad, new address |
| 0e:b7:f8:3f:30:2b | 306 | 1 | our Pixel, new address |
| 86:3e:6e:b0:fa:4a | 15 | 65 | the only outsider, present for one second at the very end |

So the room was effectively ours throughout. There was **one** outsider, audible for one second out
of 562, contributing 15 frames out of 10,674.

The check now identifies a device by the name it broadcasts for itself, which does not rotate, and
by its own advertised metric, where 1 means it is running Google's stack. It also requires an
unrecognised device to be heard at least 40 times before it can stop a session, on the reasoning that
we transmit at about a thousandth of a watt and a device we can barely hear cannot hear us at all.
Replayed over every twenty-second window of the 14:38 capture, the repaired check would have let all
twelve runs finish. Replayed against nine constructed scenarios, it still stops for a genuine
outsider and still stops for two.

Everything below stands as originally written.

---

## The result

Read from the radio capture, not from the phone's log. Every device announces who it thinks the
group leader is, in the clear, in every message it sends. So the capture tells us what **both**
devices decided, which is the whole point.

| run | what we changed | the Apple device | the Pixel |
|---|---|---|---|
| **V0** | nothing, the control | **obeyed us** | **obeyed us** |
| V1 | one byte: the protocol version | refused | refused |
| V2 | one byte: the protocol type | not present | refused |
| **V3** | removed a capability block | **obeyed us** | **obeyed us** |
| V4 | put a broken block at the front | refused | refused |

Counts behind each cell are 140 to 177 messages, so these are not marginal readings.

**The two platforms agreed on every single variant.** There is no divergence in this data.

---

## What that means for the paper

**It removes a claim rather than adding one.** The divergence hypothesis, which has been the
spine of this work since 7 August, is not supported by the first proper test of it. That is a
loss, and it is the correct outcome to have found now rather than after submission.

It is not a null result, though. Two things came out of it that matter.

**Both platforms check the protocol header.** V1 and V2 change a single byte in the header, and
both devices refuse the message. My analysis of Google's binary said there is no such check
anywhere: no vendor check, no type check, no version check. **The measurement contradicts the
binary analysis, and the measurement wins.**

**Neither platform requires the capability block.** V3 removes it and both devices obey the
message anyway. My analysis of the binary said that block is mandatory and that a message
without it is discarded whole. **Contradicted as well.**

So two of the findings in `ATTACK_SCOREBOARD_10AUG.md` are now doubtful. That is worth more than
the divergence result would have been, because both were on the list of things we were going to
write down as facts.

---

## What is wrong with this data, stated plainly

**One run per variant.** Twelve were planned, five happened.

**The room was not controlled.** The Apple device that was group leader changed during the
session: one address in V0 and V1, a different one in V3 and V4. By V5 three strangers' devices
were audible, which is why the script stopped.

**The operator at the bench reported that the iPad switched itself to Contacts mode between runs 2 and 3**, and
switched it back. That is exactly the window covering V1 and V2, the two runs that refused. It
is a plausible alternative explanation for both and it cannot be separated from the data we have.

**Each run built its own message.** My code was meant to build one and reuse it, and it did not,
because of a mistake in how the two scripts talk to each other. So the five runs are not strictly
the same message with one thing changed. They came from the same device and are the same length,
but the counters and timestamps differ. Fixed now.

**The frames were still sent at low power on an adapter we now know to be poor.** The whole
session ran on the Realtek, not the MediaTek.

---

## What to do next, in order

1. **Rerun it properly.** The template bug is fixed. Do all twelve runs, forward and reverse. Do
   it when the floor is empty, so the leader does not change under us and no strangers are hit.
2. **Do not let the iPad change mode.** Re-arm it every few minutes and note the times.
3. **Then settle the two contradictions.** V1, V2 and V3 disagree with what I read in the binary.
   Either my reading is wrong or something else explains the behaviour, and that question is now
   more interesting than the divergence question was.

The honest position: the divergence story is weaker than it was this morning, and the binary
analysis has two holes in it that only appeared because we finally went and measured.
