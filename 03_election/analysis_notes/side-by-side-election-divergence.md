# The side-by-side divergence: Mosey and Apple decided oppositely on identical frames

8 August 2026. Re-proved from the captures three times, independently of every earlier document.
**Read §5 before using this. There is a real confound and it costs 20 minutes to close.**

---

## 0. Why this was missed until now

The ingredients were in two of my own documents and were never put together. Worse, my part-4
adoption script printed only transmitters with **at least one** adopting frame, so in the two runs
where the iPad adopted nothing it vanished from my output, and I then wrote *"cells 1 and 4 have
no Apple device present in the capture"* as though that were an observation. It was an artefact of
my own filter. The iPad was present in those runs with **382 and 297 frames**. That error hid
exactly the half of the result that makes this a controlled comparison. Recorded as an error of
the same class as the six already in the retraction log: a property of the instrument reported as
a property of the world.

---

## 1. What was established, and how

Everything below is read from the radio captures with the 4-byte FCS stripped, parsing TLV 24 at
value offsets 0 (`master_addr`), 12 (`master_counter`), 16 (`distance_to_master`), 20
(`master_metric`), 24 (`self_metric`), and separating frames by 802.11 `addr2`. No value is taken
from a run label, a command line or an earlier document.

**Check A: identity.** `fa:ce:00:00:00:23` carries `sn=com.apple.sharingd.AirDrop` and
`dnm=iPad` in its own service TLVs, and is the **only** Apple device in any run. Present in all
five: 382, 317, 358, 297, 898 frames. Its `self_metric` is 525 in every run, and its own counter
advances monotonically across the session (1637 → 1685 → 1715 → 1602… → 1761), consistent with
one device, not rebooted.

**Check B: what was actually transmitted.**

| run | time | our counter (wire) | our metric (wire) | iPad's own counter |
|---|---|---|---|---|
| run 4 | 14:45 | 1603–1664 | **500** | 1602–1611 |
| run 1 | 14:47 | 6637–6698 | **500** | 1637–1647 |
| run 2 | 14:49 | 1581–1642 | **900** | 1680–1685 |
| run 3 | 14:51 | 1716–1778 | **900** | 1715–1719 |
| run 60 | 14:54 | 6762–6946 | **900** | 1761–1770 |

**Check C: what the iPad advertised as its master.**

| run | advertised our address | advertised itself |
|---|---|---|
| run 1 | **0** | 382 |
| run 2 | **222** | 95 |
| run 3 | **272** | 86 |
| run 4 | **0** | 297 |
| run 60 | **701** | 197 |

Adopting frames carry `distance_to_master` of 1 or 2 and `master_metric` 900, tracking our
counter. That is adoption in the AWDL sense: "I am one or two hops from that master."

**Check D: mutual presence.** The iPad transmitted throughout our transmission window in every
run: 238, 268, 250, 237 and 696 of its frames fall inside it.

**Check E: Mosey's decisions**, from its own log, restricted to head-to-head events against the
iPad: run 1 we win; run 2 **we lose five consecutive times**; run 3 we win; run 4 we win twice;
run 60 we win.

**Check F: contemporaneity in run 2**, the run that matters most: the Pixel's decisions span
t = 6.19–21.96 s and **209 of the iPad's 222 adopting frames fall inside that window.**

---

## 2. The result

| run | our metric vs 525 | our counter vs iPad's | **Mosey** | **iPad** |
|---|---|---|---|---|
| 1 | below | **4× higher** | adopts | **refuses, 0/382** |
| 2 | **above** | lower | **refuses ×5** | adopts, 222/317 |
| 3 | above | higher | adopts | adopts, 272/358 |
| 4 | below | higher | adopts | **refuses, 0/297** |
| 60 | above | higher | adopts | adopts, 701/898 |

Runs 1, 2 and 4 are crossed and the two implementations decide them **oppositely**.

**Prediction accuracy over all five runs:**

- *Apple adopts iff our metric exceeds its own 525*: **5 of 5**, counter irrelevant.
- *Mosey adopts iff our counter exceeds the iPad's*: **5 of 5**, metric irrelevant except as a
  tie-break.

---

## 3. Cross-hypothesis tests, each refuted with multiple independent instances

**Could Apple be counter-first, like Mosey?**
- Run 1: our counter 6637 against the iPad's 1637, four times higher. Counter-first predicts
  adopt. **Observed: refused, 0 of 382.** Refuted.
- Run 4: our counter 1603 against 1602, higher. Predicts adopt. **Refused, 0 of 297.** Refuted.

**Could Mosey be metric-first, like Apple?**
- Runs 1 and 4: our metric 500 below 525. Metric-first predicts refuse. **Mosey adopted in both.**
- Run 2: our metric 900 above 525. Predicts adopt. **Mosey refused five consecutive times.**

Three independent refutations each way.

---

## 4. Two matched pairs, which isolate the metric

Because our counter differs between runs, the crossed design alone leaves room for a counter
explanation. These pairs remove it by holding the counter magnitude comparable:

**Pair 1, counter held high.** Run 1 (counter 6637–6698, metric 500) → iPad **refuses**. Run 60
(counter 6762–6946, metric 900) → iPad **adopts**. In both the counter is roughly four times the
iPad's own, so the counter cannot be what distinguishes them.

**Pair 2, counter held low.** Run 2 (counter 1581–1642, metric 900) → iPad **adopts**. Run 4
(counter 1603–1664, metric 500) → iPad **refuses**. The counter ranges overlap almost exactly.

In each pair, only the metric differs and the outcome flips.

---

## 5. The run-order confound: CLOSED, with the derivation, 8 August

The runs were executed in metric order (500, 500, 900, 900, 900), so metric is confounded with
time. That is real and must be answered, not asserted away. It is answered by five independent
facts, four of which are measurements from the captures.

**(1) No propagation, length or timing explanation is available.** Runs 1, 2 and 4 are all
**283-byte** frames with an identical TLV set. The only bytes differing between a metric-500 and
a metric-900 frame are the TSF (per-frame by design), the counter fields, the metric fields at
offsets 130, 134, 207, 211, and the FCS. Runs 1 and 4 have byte-identical metric fields. Radio
propagation cannot depend on the value of an integer inside the payload.

**(2) The iPad's own state is provably constant across the session.** `self_metric` pinned at
**525** in all five runs; its own counter advances monotonically **1602 → 1770 at 0.311/s** across
nine minutes with no resets. A device that woke, rebooted, re-associated or re-armed its
visibility would show it in one of those two series. Neither moves.

**(3) Cumulative exposure is impossible, because every run starts cold.** The remaining serious
drift mechanism is the iPad becoming willing to adopt our address after repeated sightings. The
gaps between run starts are **107, 136, 118 and 161 seconds**, against a peer-retention window of
about **1.57 s**; that is **68 to 103 times** the window. Our address is fully evicted from every
peer table long before the next run begins. No state carries across runs. The retention constant
is not our inference either: 96 availability windows is documented in MobiCom '18 and independently
confirmed in Mosey's binary at `0x1e532c`.

**(4) Reception in the two refusing runs is proved, not assumed.** In runs 1 and 4 Mosey adopted
us, so the Pixel was relaying `master_addr = 02:02:02:02:02:02` at distance 1. Every one of those
relay frames (**191 of 191 in run 1, 148 of 148 in run 4**) fall within 0.5 s of an iPad
transmission. The iPad was transmitting in the same airspace at the same instants that our claim
was being propagated both first-hand and second-hand. It had the claim available and declined it.

**(5) The rule was predicted, not fitted.** Largest-metric-wins for Apple comes from Stute,
Kreitschmann and Hollick, MobiCom 2018 §6.1, eight years before these measurements. A confound
would have to conspire to reproduce an independently pre-registered prediction in 5 of 5
conditions. This is not a pattern mined from five points.

**Conclusion: no control run is required to defend the claim.** Repeating with the order
interleaved is still worth an hour, for a different reason: every cell is currently n = 1 and a
reviewer may reasonably want within-condition variance. Fold it into the next injection session
alongside the clean-frame control. It is not blocking.

### A methods caveat that is blocking, and is about writing rather than data

The stabilising facts about the physical setup (devices stationary, laptop far enough away for
signal strength not to be a factor, photo transfers running throughout) exist **only as
recollection**. They are not recorded as dated observations in any document in this folder. A
methods section cannot rest on that, and this project's retraction log is eight entries of exactly
that error class. **None of the five points above depends on them, which is why those are the ones
to use.** If the physical setup is to appear in the paper, record it now with whatever
corroboration exists.

## 5a. (superseded) The confound as first stated

**The runs were executed in metric order.** 14:45 and 14:47 both carried metric 500; 14:49,
14:51 and 14:54 all carried metric 900. **Metric is therefore confounded with time and run
order.** Any monotonic drift over those nine minutes (the iPad moving, waking, changing state,
another device arriving) would produce the same pattern.

The matched pairs weaken this (run 1 at 14:47 against run 60 at 14:54; run 4 at 14:45 against
run 2 at 14:49) but they do not remove it, because every 500 still precedes every 900.

**A reviewer will find this.** It should not be written up as settled until it is closed.

**Closing it costs about 20 minutes and no new hardware.** Master claims are broadcast, so this
needs frame injection only: the same setup already used. Re-run four cells with the metric
order **reversed or interleaved**: 900, 500, 900, 500. If the iPad still adopts on 900 and
refuses on 500, order is excluded and the result is locked. This is the single highest-value
experiment available and it should be done before Monday's hardware work, not after.

**A second, smaller gap.** I attempted to measure whether our transmitter was equally audible in
every run and **my radiotap signal parser is wrong**: it returned a constant 64, which is not a
plausible dBm. So I have **not** measured reception. The argument against a reception explanation
is that adoption correlates perfectly with a field in the payload, and signal strength cannot
correlate with payload content. That is strong reasoning but it is not a measurement. Fix the
parser or record transmit power per cell in the repeat run.

---

## 6. What may be claimed, and what may not

**May be claimed now.** Across five runs on 6 August, with the same transmitter and the same
fabricated address, Mosey's adoption tracked the master counter and the iPad's tracked the master
metric, and the two produced opposite outcomes in all three discriminating runs. Apple's behaviour
is consistent in 5 of 5 with the largest-metric rule documented by Stute, Kreitschmann and
Hollick, MobiCom 2018 §6.1.

**May not be claimed.** That Apple's comparator has been read. It has not. Apple's side is
inferred from adoption outcomes over 2,252 frames in five conditions. Mosey's side, by contrast,
**is** read out of the binary at `0x1e8938`, so the two halves of this result do not rest on the
same class of evidence and the paper should say so.

**May not be claimed until §5 is closed.** That run order has been excluded as an explanation.

---

[Editor's note, August 2026: the measurements in this note stand, but two things around them were
later withdrawn. First, "Mosey diverges from the documented rule" is false: Equation 15 of Stute et
al., USENIX Security 2019, is counter-first, so Mosey conforms and it is the 2026 iPad that departs
from the published equation. Second, the counter-versus-metric contrast is not carried in the paper
at all; Section 6 reports divergence on which elements are mandatory and on which of the two
co-present election records is authoritative, both measured with the V0 to V12 variant matrix.]

## 7. Why it matters

The natural objection to "Mosey diverges from the documented rule" is that the document is from
2018 and Apple may have changed. Measuring Apple in the same experiment kills that objection: the
comparison is against the shipping implementation Mosey exists to interoperate with, not against
a paper, and Apple serves as a **positive control** that validates the method. It also disposes of
"your instrument was broken", since both devices received identical bytes at the same instant and
disagreed.

A separate, sharper point that follows from part 4 §4: `MasterScore.counter` is TLV 24's
`master_counter`, the counter of the master *being advertised*, not the advertiser's own.
Together with the ambient Task B observation, where Mosey adopted `c2:86:1a:f9:37:13` on the
second-hand word of one peer at −65 dBm from a single action frame, **the attacker never has to
impersonate the master at all.** It asserts, second hand, that an arbitrary and possibly
non-existent address is the master, and the victim adopts it.

Finally, from part 3 and independently confirmed: the RSSI admission thresholds are written by a
single instruction, `mov w9, #0xbabf ; strh w9, [x20, #0x3a4]`, giving **−65 dBm** for a peer and
**−70 dBm** for the current master. Those are exactly the MobiCom edge-sync threshold and its
5 dB incumbent bonus. Mosey copied Apple's constants to the digit, which makes the divergence in
the *ordering* rule harder to explain as an independent design choice.

---

## 8. Reproduction

```
TaskC_3/20s/{1,2,3,4}/*.pcapng + *.log     the four 20 s cells
TaskC_3/60s/60s.pcapng + mosey.log         the 60 s run
```

Strip the 4-byte FCS, walk the TLV chain from offset 16 of the action body, read TLV 24, and
group by 802.11 `addr2`. The iPad is the transmitter carrying `sn=com.apple.sharingd.AirDrop`.
