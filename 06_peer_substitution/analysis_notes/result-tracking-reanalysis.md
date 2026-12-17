# 12 August. The tracking re-analysis and three matrix sessions.

[Editor's note, August 2026: the tracking line was cut from the paper. The address-rotation
measurement it rests on survives, as the observation in Appendix A that both implementations rotate
the link-layer address while leaving the device name in place.]

Six agents. Everything below is traced to a byte in the data.

---

## In four lines

**What we wanted to know.** Whether the matrix confirms the divergence, and how strong the tracking
result really is.

**What happened.** All three matrix sessions stopped without transmitting, both times because of my
code. The tracking analysis found what it was meant to find, and then a hostile review took most of
the strength out of it.

**Negative.** The tracking result was reported as strong on the previous day. It is not. That was an error and it
is the most important thing in this document.

**It hurts the paper, mildly, and it hurts it much less now than it would have in a reviewer's email.**

---

## 1. The tracking result is weaker than I said. Here is exactly how much.

Yesterday I called it "roughly one in ten thousand" and "the strongest single thing in the project".
A hostile review this afternoon found five problems. Four of them stand.

**It is not a new observation.** The 12 August run is a **re-analysis of the same 11 August capture**,
row for row identical to the microsecond. One observation analysed twice. It is not confirmation.

**The probability was wrong by two to three orders of magnitude, and the error was mine.** The figure
of 2e-04 is the chance of the particular counter value we happened to see. That is a statistic about
the outcome, not the error rate of the method. The rule as written accepts **any** counter inside a
window 2,035 wide out of a 9,924 range, which is **about one pair in five**. Nineteen pairs were
tested and three were accepted, which is close to what chance alone predicts. The counters observed
are also strongly clustered rather than spread evenly, four of seven below 500, so the honest
empirical figure is nearer **one in three**.

**The rate agreement is worthless and I quoted it as evidence.** I said the two counter rates agreed
to 0.15 per cent, as if that identified a device. The counter increments on a schedule the **protocol
fixes**, 3,072 time units, 3.145728 seconds. Every Apple device in the world agrees to about that. An
unrelated device in the same capture, five frames at -85 dBm, agrees to 0.59 per cent. Deleted.

**The signal strengths mildly argue against.** The two addresses sit at -34 and -37 dBm, which sounds
close, but their distributions barely overlap: 94 per cent of the first is at exactly -34 with a
spread of 0.36 dB, and only 0.1 per cent of the second's frames fall anywhere the first was ever seen.

**And the counter resets often.** Two Apple devices in the same capture were seen with counters below
6, i.e. under sixteen seconds of accumulated time. Whatever resets it happens often enough to catch
twice in one afternoon, and we cannot observe it.

**One more, and it is the one a reviewer will hold against us.** The linking rule was changed *after*
the first rule returned nothing. That is analytic flexibility, and it has to be disclosed with both
rules stated, or the result will not survive.

### What survives, and it is not nothing

Three things are solidly established and they are worth having.

**The counter is a non-rotating, device-specific state variable transmitted in the clear alongside
identifiers Apple does rotate.** Measured: it advances at a fixed protocol interval, only while the
device is election master and on air, freezes otherwise, and is per-device rather than shared across a
cluster. One device was observed freezing across a 96-second gap and resuming at exactly the right
rate. That is a real property of the protocol, measured, and it is the basis of the argument whether
or not this particular pair is a real link.

**The Android half is stronger than the Apple half.** Google's stack transmits the counter pinned at
zero on all 8,370 observed frames, **including 351 seconds during which it was itself election master
and an Apple device would have advanced by 112**. That answers the obvious objection that it simply
never became master. It reproduces across three separate captures and 25 addresses. Confidence:
**moderate**, and it can be made certain in an afternoon by reading Google's code, which we already
have.

**One candidate link, honestly labelled.** One rotation, one device, one capture, with the false
positive rate of the test stated as one in five rather than one in five thousand.

**Confidence: weak for the Apple link, moderate for the Android asymmetry.** Not strong. I was wrong
yesterday.

### The tool now says all of this itself

I corrected it rather than leaving the correction in a document. It now leads with the false positive
rate of the test, prints the post hoc figure beside it with a note not to quote it alone, states that
the rate agreement is not evidence and why, and refuses to describe the counter as long lived.

---

## 2. The matrix: three sessions, nothing transmitted, both faults mine

**Session one, 11:18.** Stopped saying the adapter would not turn its transmit power down. **It had
turned it down.** The card reports its power with a lag: it read 20 dBm the instant after the command
succeeded, and the next session read 3 dBm before issuing anything at all. My check read once,
immediately, and stopped the session. That was the fifth session I have cost in three days.

**Sessions two and three, 11:36 and 11:42.** Heard zero AWDL frames on every channel. The reason, from
the capture files themselves: **all twenty-eight windows recorded 2412 MHz**, channel 1, while the
transcript reported sweeping fourteen different channels. AWDL only ever appears on 6, 44 and 149, so
finding nothing was arithmetically guaranteed. The four commands that set up the radio threw away
their exit codes, including the one whose failure destroys the experiment.

Everything else was healthy. The receiver captured 84 per cent of the beacons it should have, heard 42
transmitters and frames down to -68 dBm. My frame matcher still finds all 287 AWDL frames in
yesterday's capture and all 11,178 in Monday's. There is no evidence at all against the phones, and
the message the script printed at the operator, "the other device is asleep", was a guess it had no basis for.

The likely underlying trigger is a wedged adapter: the radio index has climbed from 13 yesterday to 84
today, which means dozens of unplug and replug cycles. That is a suspicion, not a fact, and one
forty-second command settles it.

### Fixed, and covered by tests

- The power check reads eight times over 3.5 seconds and **never stops on the read-back alone**. It
  stops only when the kernel refused every command, which is the real failure of 10 and 11 August when
  the card sat at 23 dBm and transmitted anyway. Both behaviours are now regression tests.
- Setting up the radio checks its own exit codes, verifies the channel took, and **cross-checks it
  against the frequency recorded in the capture itself** rather than what the adapter claims. A
  mismatch stops the session with one line naming both numbers.
- Eleven new self-test checks in `session.py` cover exactly this: channel 44 is 5220 MHz, a capture
  entirely on 2412 MHz does not satisfy a request for 44, and the setup function no longer discards
  exit codes.

Totals: `matrix.py` 58 checks, `session.py` 44, `track.py` 113, `dos_test.py` 120. The regression rig
is at **38 tests, 292 checks, all green**, including four that replay the historical failures and fail
against the code that produced them.

---

## 3. Personal data. This needed doing today and is done.

The review found, in this repository:

- three **real personal names bound to wireless addresses** in a tracking output file
- 35 and 6 hostname and service UUIDs in the clear, in three `frames.csv` files, belonging to people
  who did not consent to being recorded

All of it captured passively from neighbours and passers-by. None of it ours.

`scrub_personal_data.py` has been written and run. Every identifier is replaced by a hash salted with
32 random bytes that were never written down, so it cannot be rejoined to any other copy. The
display-name file is deleted. Verified: **zero UUIDs in the clear anywhere, no restricted files left.**
The analysis is unaffected, because it compares identifiers for equality and a hash compares for
equality just as well.

**Two things still to do by hand.** The raw 169 MB four-hour capture is on the bench machine and syncing
to OneDrive; it should be deleted or moved to encrypted local storage today. And the study group's ethics
contact should be told: a passive capture of non-consenting third parties in a residential building is
a materially different activity from a lab measurement of our own two devices, and reviewers at S&P or
USENIX will ask what approval it had.

---

## 4. Where the paper stands, corrected

| finding | confidence | change since yesterday |
|---|---|---|
| V3 divergence between the two implementations | **strong**, reproduced across two different source frames | unchanged. Still one control run from confirmation |
| Unauthenticated peer admission and service-record hijack | **strong** for the network-layer event, with two named confounds | unchanged |
| Address rotation does not protect the Android side | **moderate**, one run | unchanged |
| The counter is a non-rotating, device-specific state variable in the clear | **strong** | new, and it survives the review |
| Google pins that counter at zero, Apple does not | **moderate**, reproduces across three captures | unchanged |
| One candidate address link across a rotation | **weak**, one rotation, one device, one capture, test false positive rate about one in five | **downgraded from strong. My error** |
| Transient, peer-created, residual attack surface | **strong** | unchanged |

**Net effect: slightly worse than yesterday, and the difference is honesty rather than data.** Nothing
we measured changed. What changed is that one claim is now stated at the strength the evidence
supports rather than at the strength I wanted it to have.

The tier position is unchanged: five measured findings and no demonstrated end-to-end consequence. The
gap is still the V3 control run and one photograph.

---

## 5. What to do next, in order

1. **The forty-second adapter command**, to settle whether the channel fault is the hardware.
2. **The matrix, one hour.** V6 against V3 is the only thing this week has been for.
3. **Read Google's code for the counter field.** We already have the binary. One afternoon turns
   "observed pinned at zero" into "pinned by design", which upgrades the Android half from moderate to
   certain and is the cheapest strengthening available to us.
4. **Delete or move the raw capture, and email the ethics contact.**
5. The Apple linking claim needs device-side ground truth to go beyond "candidate": our own iPad,
   captured with a second machine on channels 6 and 44 at once, over six to eight hours, with the true
   identity known before the capture is read. Realistically one working week, and it should only be
   spent if the V3 result lands.
