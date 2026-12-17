# Adjudication of the corrections to the election findings, 7 August 2026

Every disputed point was re-derived from the raw artefacts, independently, with fresh scripts,
rather than from any earlier summary. This document records the verdict on each, so that none of
them has to be relitigated.

---

## Verdict 1: C-1 is CORRECT. The earlier analysis was wrong.

**Upheld in full.** Verified two ways.

`taskc_inject_fixed.py` contains `counter += 1` inside the transmit loop. I wrote that line,
and it was stated in writing on 5 August that the injector's counter was "climbing roughly eight
times faster because it increments once per transmitted frame". A sweep with an "equal counter"
condition was then designed and analysed as though the counter stayed equal.

Re-reading the logs directly gives, for run 4:

```
t +1.50s  WINNER 02:02:02:02:02:02 (c=1604, m=500, d=0)   LOSER fa:ce:00:00:00:23 (c=1603, m=525, d=0)
```

Our counter was one higher. **"Cell 4 was better on nothing" is false. "No ordering over the
election parameters was observed" is false.** Both statements are withdrawn.

Two further errors in the earlier analysis, which C-1 identified and which are also upheld:

- **Cell 2 was recorded as a success and was not one.** It never displaced the incumbent. Five
  consecutive elections went the other way, `ce:27` at (1683, 525) beating us at (1596, 900)
  and so on. The single adoption at 13.7 s displaced `fa:ce:00:00:00:28` scoring (0, 1), which
  is mosey's own idle self-state after a restart.
- **The "six milliseconds apart, evidence of non-determinism" claim is false.** The three
  reversals are exactly what a deterministic comparator produces when one side's counter
  advances 3.3 times per second and the other's 0.45 times per second.

---

## Verdict 2: C-2 is CORRECT in substance, but the headline needs a caveat before it is used

**The model is upheld:** adopt X over Y iff `(X.counter, X.metric) > (Y.counter, Y.metric)`,
counter dominant.

**The "25 of 25, zero violations" figure is upheld for TaskC_3 and is not true of the whole
corpus.** Tested independently across every log we hold:

| dataset | events | fit | violate |
|---|---|---|---|
| TaskC_3, in-window | 25 | 25 | 0 |
| Task B, no attacker | 29 | 28 | 1, explained by stale-peer eviction one millisecond earlier |
| Task C_2 | 3 | 3 | 0 |
| **Task C_1** | 15 | 8 | **3 genuine, plus 4 restart events that are not comparisons** |

The three Task C_1 violations all involve `e6:7b:cd:b0:44:4d` losing despite a much higher
counter. That file is a filtered extract of election lines only and lacks the eviction messages
needed to test whether the same explanation applies. **They are unresolved and the report must
say so.** Presenting "25 of 25, zero violations" without this caveat would repeat, in a new
form, exactly the error C-1 corrects.

The correct formulation for the report: the rule fits every controlled injection event and
every unattended event other than those attributable to peer eviction, with three outstanding
exceptions in one filtered log that we cannot currently test.

**The counter-check of the documented rule is upheld and is the strongest part.** Counting
directly, "largest metric wins" is violated in **10 of the 25** in-window events, in both
directions: we win with a metric 25 lower, and we lose five times running with a metric 375
higher.

---

## Verdict 3: C-3 is CORRECT

The three reversals within 325 ms at constant transmit power cannot be produced by a monotone
preference for the stronger signal, because that quantity did not change over the interval, and
the comparator predicts all three including the one we lose. Q20 drops from blocking to a
robustness check. A signal threshold gating participation remains possible, so the
reduced-power run stays on the list.

---

## Verdict 4: the capabilities claim is EVIDENCED. That correction is itself wrong.

The correction stated that the `CAP_NET_ADMIN` / `CAP_NET_RAW` claim appears in three project
documents and is evidenced in none, citing `mosey_maps.txt` and `mosey_selinux.txt` being zero
bytes.

Those two files are indeed empty, from bad commands in Task A, but they are not where this
evidence lives. `mosey.rc`, the Android init script inside `Mosey Archive.tar.gz`, reads in
full:

```
on boot
    start mosey_server

service mosey_server /system_ext/bin/mosey_server
    user system
    group system inet
    disabled
    capabilities NET_ADMIN NET_RAW
```

That is the device's own service declaration and it is the normal citation for this claim, the
same evidence class as an application manifest. **It stays in the report.**

One precision worth carrying: this is the configured capability set. Confirming the running
process's *effective* set would need the `CapEff` line from `/proc/<pid>/status`, which we do
not have. State it as configured, not as observed.

---

## Root cause, and the change of practice

All six retractions in this project share one shape: an artefact *about* the work was treated
as evidence *of* the work. A string, a name, an official document, a screenshot, and now a
command line and a script's intent.

This instance is the worst of them, because the misleading artefact was our own tool, the
correct evidence was a capture sitting in the same folder, and the person who wrote the
offending line and who had already explained its behaviour to the intern was the one who then
ignored it.

**Practice change, mechanical:** before any experiment is interpreted, decode the capture and
verify that the independent variables as transmitted match what the command line claimed. Do
not reason from the invocation. This is a scripted check, not a resolution.

Recorded as retraction number 6.
