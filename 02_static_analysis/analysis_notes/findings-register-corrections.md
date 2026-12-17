# Corrections to the findings register, 7 August 2026

Written while verifying `HANDOVER_DISCLOSURE.md` §3 against the raw artefacts before drafting
the VRP report. Three items below change `FINDINGS_CLEAN_7AUG.md` and
`pillar1_analysis_notebook.md` session 8. One of them changes the headline result.

Nothing here is new experimental work. It is all re-derivation from `TaskC_3.zip`,
`taskc_inject_fixed.py` and `Task A.zip`, which were already in the folder.

---

## C-1. Finding 1.5 is wrong as written. The injector advances the counter every frame.

**Affects:** `FINDINGS_CLEAN_7AUG.md` §1.5, `pillar1_analysis_notebook.md` session 8
("The sweep result", "Q14 is answered"), and `HANDOVER_DISCLOSURE.md` §3 Item 2.

`taskc_inject_fixed.py`, transmit loop:

```python
while time.time() - t0 < args.duration:
    f = advance(claim, seq, int((time.time() - t0) * 1_000_000))
    sendp(rt + f, iface=args.iface, verbose=False)
    sent += 1
    seq = (seq + 1) & 0x0FFF
    counter += 1                                            # <-- here
    claim = build_claim(template, our_mac, counter, args.metric)
```

Confirmed on the air. Decoding `TaskC_3/20s/4/4.pcapng` and reading TLV 24 at value offsets
12 (master counter) and 20 (master metric):

- our frames carry 1603, 1604, 1605 … 1664, one increment per frame, 62 distinct values,
  about 3.3 per second;
- the iPad carries 1602 to 1611, roughly 34 frames per value, about 0.45 per second.

So "counter equal to the incumbent" was true for one frame only. Cells 3 and 4 are not the
equal-counter cells the sweep was designed around, and mosey's own log at the decisive
instant of run 4 reads our counter as **1604** against the incumbent's **1603**.

**Consequence:** "cell 4 was better on nothing" is false, and
"no ordering over the election parameters was observed" is false. If we had sent that to
Google they would have found it within a day of reproducing.

**Root cause, and it is the same one as all five entries in the retraction log:** we treated
an artefact *about* the experiment, in this case the `--counter-delta 0` command line, as
evidence of what was *on the air*. The pcap was in the folder the whole time and settles it in
one query. Worth adding as retraction number 6 with that framing, because it is the first
instance where the misleading artefact was one of our own tools rather than a string, a name,
a document or a screenshot.

---

## C-2. What replaces it, and it is stronger

**Model:** mosey adopts candidate X over incumbent Y if and only if
`(X.counter, X.metric) > (Y.counter, Y.metric)` lexicographically, counter dominant.

**Fit, over every `New master has been elected` line in all five TaskC_3 runs, using the
scores mosey prints for both sides of each decision:**

| | events | fit | violate |
|---|---|---|---|
| inside the transmission window plus the 1.6 s stale margin | 25 | **25** | **0** |
| outside it (stale-peer eviction sweep, a different code path: `0x1e502c` calls `0x1df948`) | 5 | n/a | n/a |

**Corrected reading of the four cells:**

| cell | our counter as scored | our metric | outcome | matches "largest metric wins"? |
|---|---|---|---|---|
| 1 | 6637 vs 1637, higher | 500 vs 525, lower | we win, 1.16 s | no |
| 2 | 1596 to 1637 vs 1682 to 1685, lower | 900 vs 525, higher | **we never displace the iPad, 5 attempts** | no |
| 3 | 1716 vs 1716 | 900 vs 525, higher | we win, 1.17 s | yes |
| 4 | 1604 vs 1603, higher by one | 500 vs 525, lower | we win, 1.50 s | no |

**Cell 2 was also mis-recorded.** §1.5 and the session 8 table both say cell 2 was "adopted
at 13.7 s". It was not adopted over the incumbent. The election at 16:49:44.465 displaced
`fa:ce:00:00:00:28` with score `(0, 1)`, which is mosey's own idle self-master state after
one of its restarts. Against the actual incumbent, cell 2 lost five times in a row:

```
16:49:36.867  fa:ce:00:00:00:23 (1683, 525)  over  02:02:02:02:02:02 (1596, 900)
16:49:38.818  fa:ce:00:00:00:23 (1683, 525)  over  02:02:02:02:02:02 (1602, 900)
16:49:40.754  fa:ce:00:00:00:23 (1684, 525)  over  02:02:02:02:02:02 (1608, 900)
16:49:47.899  fa:ce:00:00:00:23 (1685, 525)  over  02:02:02:02:02:02 (1630, 900)
16:49:50.139  fa:ce:00:00:00:23 (1685, 525)  over  02:02:02:02:02:02 (1637, 900)
```

A metric 71 per cent higher than the incumbent's, losing on the counter, five times. That is
now the single cleanest falsification of the documented rule in the whole dataset, and it was
sitting in the log being read as a success.

**Why the new claim is better than the old one for the paper:**

- It is a positive, falsifiable model rather than a negative claim. "No ordering" is
  unfalsifiable in practice and invites a reviewer to say "you did not look hard enough".
  "Lexicographic on (counter, metric), 25 of 25" is a prediction anyone can check.
- It contradicts the documented rule in **both** directions, which "no ordering" does not do
  any better.
- It explains Task B exactly, with no attacker present: counter 146272 vs 225 beat metric
  510 vs 532 and distance 1 vs 0.
- It makes the attack primitive sharper, not weaker: the attacker's free parameter is a 32
  bit counter with no plausibility, monotonicity or rate check, and a one-unit margin is
  enough.

---

## C-3. Q20, the RSSI confound, is substantially narrowed by data already in hand

Run 4, three reversals in 325 ms while transmitting continuously at constant power:

```
16:45:29.926  us   (1604, 500)  displaces  iPad (1603, 525)     our counter higher
16:45:30.245  iPad (1604, 525)  displaces  us   (1604, 500)     counters tie, metric breaks it
16:45:30.251  us   (1605, 500)  displaces  iPad (1604, 525)     our counter higher again
```

A monotone preference for the stronger transmitter is a function of a quantity that did not
change over those 325 ms, so it cannot produce alternation. The comparator predicts all
three, including the middle one where the metric acts as tie-break in the incumbent's favour.

**What this does and does not do.** It excludes RSSI as *the discriminator in the ordering*.
It does not exclude RSSI as a *gate on admission to the peer table*, which is what
`peer_signal_min_threshold` and `peer_master_signal_min_threshold` most likely are. Q20 goes
from "blocking the write-up" to "worth doing, and now a robustness check rather than a
load-bearing experiment", and the radio time available for it is limited.

The stated confound in §1.5, "if the implementation simply prefers the stronger transmitter,
that alone explains all four runs", is no longer true. It does not explain run 4's middle
event.

---

## C-4. The `CAP_NET_ADMIN` / `CAP_NET_RAW` claim is not evidenced anywhere

`HANDOVER_DISCLOSURE.md` §1 and `pillar1_analysis_notebook.md` (sessions 3, 4 and 7) all
state that `mosey_server` holds `CAP_NET_ADMIN` and `CAP_NET_RAW`. The UID is evidenced
(`Task A.zip/ps_mosey.txt` shows `system 987 ... mosey_server`). The capability set is not.
`mosey_maps.txt` and `mosey_selinux.txt` are both zero bytes, because of the `pgrep -f`
collision already recorded in session 4, and `/proc/987/status` was never captured.

It is very probably true, and it is the obvious way to implement a raw 802.11 transmitter,
but it is an inference presented as a fact and it is currently in three documents. Either
capture it or label it INFERRED:

```
adb shell su -c 'grep Cap /proc/987/status'
adb shell su -c 'cat /proc/987/attr/current'
```

It has been left out of the VRP report entirely.

---

## Suggested edits

| File | Edit |
|---|---|
| `FINDINGS_CLEAN_7AUG.md` §1.5 | Replace wholesale with C-2. Retitle: "The election is ordered by the master counter, not the metric, contradicting the documented rule". Keep MEASURED, note 25 of 25, move the RSSI paragraph to C-3's weaker form. |
| `FINDINGS_CLEAN_7AUG.md` §2 | Add a §2.5 for the counter-increment error, or fold it into §3. |
| `FINDINGS_CLEAN_7AUG.md` §3 | Add item 6: the capability claim. |
| `pillar1_analysis_notebook.md` session 8 | Correct the sweep table and the cell 2 reading. Correct "Q14 is answered: none" to the lexicographic model. Downgrade Q20 from blocking to robustness. |
| `pillar1_analysis_notebook.md` retraction log | Add entry 6, with the "our own tool as the misleading artefact" framing. |
| `HANDOVER_DISCLOSURE.md` §3 Item 2 | Superseded by `VRP_report_draft.md` Report B. |
| Radio experiment queue | Q23, the clean-frame control run, is now more valuable than Q20. It separates B1 from B2, which are currently entangled because every injected frame carried the trailing FCS. Also: the fixed-counter sweep, which is a two-line edit to the injector. |
