# The first measured divergence. 10 August 2026, 15:29 session.

Two agents worked on this independently. This is what survives.

---

## In one paragraph

We have been trying, since 7 August, to show that Google's and Apple's implementations of the same
wireless protocol behave differently when handed the same message. Until today they always agreed.
In this session **they disagreed twice**, and one of the two disagreements also appears in the earlier
14:38 capture, which used a completely different starting message. That is the spine of the paper
existing in measured bytes rather than in argument, for the first time.

**Positive. It helps the paper.** It does not yet finish it: each finding rests on one run and each
has a second possible explanation that has to be closed off. Two extra messages, already written,
close them off in one more session.

---

## What happened mechanically

Six of twelve runs transmitted. The seventh did not start because the USB adapter fell off the bus in
the middle of run six with `Network is down`. That has now happened twice and it is hardware, not
software. The reverse half never ran, so **every cell below is a single run**.

The session transcript under-reports itself: it shows five runs, because run six transmitted 80 frames
and then crashed before its record was written. The frames are in the capture and run six turned out
to be one of the two interesting ones.

---

## The result

Read from the radio capture, independently of the phone's log. Every device broadcasts, in the clear,
in every message it sends, both who it thinks the leader is and how many hops away that leader is.
Zero hops means "I am the leader", one hop means "I heard the leader myself", two hops means "I heard
about the leader from a neighbour". The distinction between one hop and two is what makes this result
readable.

| | what changed | the iPad | the Pixel |
|---|---|---|---|
| V0 | nothing, the control | **obeyed us directly** (306 msgs) | **obeyed us directly** (248) |
| V1 | protocol version byte | refused (0 of 388) | refused (0 of 241) |
| V2 | protocol type byte | refused (0 of 366) | refused (0 of 259) |
| **V3** | **one capability block deleted** | **obeyed us directly** (317) | **never directly. Only second-hand, through the iPad** (255) |
| V4 | a broken block put first | refused (0 of 371) | refused (0 of 267), and logged a parse error for each of our 93 messages |
| **V5** | **addressed to the Pixel's old address** | never directly (135, all second-hand) | **obeyed us directly within 50 ms** (225) |

Every cell rests on between 135 and 388 messages. None is marginal.

---

## Divergence one: the capability block. This is the valuable one.

V3 deletes a block that describes the radio's capabilities. It carries no information about
leadership whatsoever. The message is otherwise identical and 12 bytes shorter.

**Apple accepted it and made us the leader. Google's stack did not.** It logged no parse error, never
created an entry for us at all, and arrived at our leadership only by following the iPad, announcing
its own confusion once a second for the whole thirty seconds.

**Stated as a security property:** Google's implementation conditions acceptance of a leadership claim
on the presence of an unrelated radio-capability block. Apple's does not. Two implementations of one
protocol disagree about which fields are mandatory.

**It reproduces.** The same signature is in the 14:38 capture: same behaviour, and the two sessions
used entirely different starting messages, 279 bytes copied from the Pixel versus 1,033 bytes copied
from the iPad, with different addresses and different metrics. A reproduction across two different
inputs is worth considerably more than a repeat.

**What could still explain it away.** V3 changes two things at once: which blocks are present, and how
long the message is. A rule about length rather than about that specific block is a poorer explanation
but is not formally excluded. Two new messages settle it, and both are written and tested:

- **V6** relabels the block instead of deleting it. The message stays **exactly** 1,033 bytes and
  differs from the control **in one single byte**. If the Pixel still refuses, length is dead as an
  explanation.
- **V7** deletes a different capability block of almost the same size, 13 bytes instead of 12. If the
  Pixel accepts that, length is dead from the other direction too.

---

## Divergence two: the discarded address. Weaker, but Google-side and easy to explain.

V5 was addressed to one specific AWDL address of the Pixel's. By the time it went out, the Pixel had
abandoned that address **488 seconds and 21 rotations earlier**.

**The Pixel accepted it anyway, directly, within 50 milliseconds.** The iPad did not, which is the
correct and boring 802.11 behaviour for a message not addressed to you.

**Stated as a security property:** address rotation exists so that a device cannot be singled out and
targeted. Against Google's implementation it does not achieve that. A stale address still steers the
leadership election eight minutes later.

**What could still explain it away.** Two possibilities fit equally: the destination is never examined
at all, or historical addresses stay valid. **V8** (addressed to an address nobody has ever held) and
**V9** (addressed to the iPad) separate them. Both are written and tested.

---

## What is wrong with this data

- **Every cell is one run.** The reverse half never happened. Only V3 has an independent replicate,
  from the 14:38 session.
- **V5 is truncated.** 80 of about 100 messages, 25.5 seconds, and the capture stops at the last one,
  so we never see either device release our leadership.
- **Our forged claim wins on two fields at once**, a counter of 6,141 against 1,141 and a metric of 600
  against 535. We have not isolated which one carries the takeover.
- **The driver's own verdict is not reliable and must not be quoted.** It reported five runs when six
  transmitted, and it called V3 "not obeyed" because it only looks for direct obedience. Fixed: it now
  reports three outcomes, and the middle one is exactly this case.
- **Clock skew.** The phone's log runs 0.94 s behind the laptop. Inside tolerance, but any tighter
  timing claim must correct for it.
- **Not a confound, for once.** Exactly two devices in the room, the iPad held one address throughout
  and never went quiet for more than 0.76 s, so the AirDrop sheet never timed out. Both devices ran at
  roughly thirty times the idle rate throughout, so the protocol was awake for every run.

---

## Two observations from the operator at the bench

**"Quick Share did not show the iPad icon for a while during run 1."** Correlation, and it points
somewhere better than where he looked. The Pixel lost the iPad's AirDrop service record, which is the
thing that draws the icon, **exactly twice in 530 seconds, and neither was during run 1**: once ten
seconds before anything was transmitted, once 2.2 seconds after a different run ended. Both under 1.1
seconds. The Pixel restarted its own wireless interface 22 times in the session, wiping its peer list
each time, and that rate is not raised by our transmissions (7 restarts inside 176 s of injection
against 7.3 expected by chance).

What we **did** cause during the control run is worth a sentence in the paper: the Pixel changed its
mind about who the iPad was following **21 times in 30 seconds**, against 2 under V3 and 6 under V5.
Sustained, measurable instability in one device's view of another, caused by an unauthenticated
broadcast.

**"Wi-Fi shouldn't influence the election, internet is off on both."** Correct, and verifiably so
here. The line from the earlier session, about disconnecting Wi-Fi because the station and Mosey share
a band, occurs **zero times** in this one. What occurs 20 times instead is the branch the daemon takes
when there is no station association to move out of the way, which is what "internet off" looks like
from inside. Mosey chose channel 44 every time and never moved. The election is not confounded by
Wi-Fi in this session. The 14:38 session does contain the "same band" line once, so that session had a
connection to tear down and this one did not.

---

## Where the paper stands

Before today: an implementation study with no measured consequence, predicted at reject for a top-4
venue.

After today: **one reproduced behavioural divergence between the two implementations, and one failure
of an anti-tracking mechanism.** Both are security properties, both are stated without reference to
addresses or code, both were measured rather than argued. That is not yet a top-4 paper. It is the
first thing in this project that could grow into one.

The honest confidence: the V3 divergence is **strong**, because it reproduces across two different
inputs, and the one alternative explanation is closed by a one-byte control that is already written.
The V5 finding is **moderate**, because it is one run and two hypotheses still fit.

---

## Next, in order

1. Run the seven-message follow-up set: V0, V3, V6, V7, V5, V8, V9, forward and reverse. One command,
   `sudo python3 session.py`. Different USB port.
2. If V6 refuses and V7 is accepted, write up divergence one.
3. Separately, isolate counter from metric: a claim that wins only on the counter, and one that wins
   only on the metric.
4. The DoS question is unresolved and cheap to settle: `python3 dos_test.py` with Quick Share
   receiving switched on.
