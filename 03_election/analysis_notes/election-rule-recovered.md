# The election rule. Settled. 7 August 2026, third and final pass

Supersedes the version written earlier today, which was **too pessimistic**. That version
claimed no rule fits and that the behaviour is non-deterministic. Both statements were wrong,
and they were wrong because I pooled three kinds of log line that are not comparisons at all.

---

## The mistake in the previous pass

The daemon prints one line, `New master has been elected`, for three different events:

1. **Initialisation.** The phone restarts and replaces its own idle self-state, score
   `(counter 0, metric 1)`. Not a comparison. **45 of 66 events in the full logs.**
2. **Eviction.** A peer aged out of the table, so the remaining candidate wins by default.
   The `Removing stale peer` line sits within milliseconds. **3 events.**
3. **An actual comparison between two live candidates.** **18 events.**

I tested my model against all 66 and reported 20 of 29. Testing it against the 18 that are
comparisons gives a completely different picture.

---

## The result

Separating claims heard **directly** (the sender says it is the master, distance 0) from claims
heard **second hand** (a peer reporting somebody else's mastership, distance ≥ 1):

### Both claims heard directly: 13 comparisons, no exceptions

| rule | fits |
|---|---|
| **counter first, metric as tie-break** | **13 / 13** |
| metric first, the documented AWDL rule | 3 / 13 |

```
 6637/500  beats   1637/525     counter decides
 1683/525  beats   1596/900     counter decides
 1683/525  beats   1602/900     counter decides
 1684/525  beats   1608/900     counter decides
 1685/525  beats   1630/900     counter decides
 1685/525  beats   1637/900     counter decides
 1716/900  beats   1716/525     counters tie, metric decides
 1604/500  beats   1603/525     counter decides
 1604/525  beats   1604/500     counters tie, metric decides
 1605/500  beats   1604/525     counter decides
 6762/900  beats   1762/525     counter decides
 2347/400  beats   2250/529     counter decides
 2347/400  beats   2257/529     counter decides
```

Eleven where the counters differed: the counter decided, every time. Two where the counters
tied: the metric decided, both times. So the metric is not ignored, it is the second key.

### The 2 × 2 is complete, and replicated across two days

| our counter | our metric | outcome | where |
|---|---|---|---|
| above | **below** theirs | **we win** | 6 Aug run 1, and 7 Aug condition A |
| below | **above** theirs | **we lose** | 6 Aug run 2 (five times), and 7 Aug condition B (30 s, 92 frames received, never adopted) |
| equal | above | we win | 6 Aug run 3 |
| equal | below | we lose | 6 Aug run 4, middle event |

Both quadrants that discriminate were reproduced on two different days with different devices
acting as incumbent. The documented rule predicts the opposite in both.

### Claims heard second hand: 5 comparisons, 3 fit, 2 do not

Both failures are at the very end of a run, after our transmission stopped and our claim was
going stale. **Second-hand claims are not characterised and no claim should be made about them.**

---

## Why condition B is a genuine rejection and not a reception failure

This was the biggest hole in the design and it is closed three ways.

- The phone logged **92 `TLV parse error` entries** during condition B. Only our frames produce
  those, because our frames carry four trailing bytes no legitimate frame has.
- The phone logged `Removing stale peer 02:02:02:02:02:02 master = false` at the end of
  condition B, so we were **in its peer table** the whole time, as a peer that was not the master.
- The same outcome was already obtained on 6 August at metric 900, a value the phone
  demonstrably parsed and stored, since it prints `metric: 900` in its own election lines. So
  the result does not depend on whether metric 1200 is within some accepted range.

## Why signal strength is not the explanation

The phone measured us at **−44 dBm in condition A and −43 dBm in condition B**. Same
transmitter, same power, same position, ninety seconds apart. We won one and lost the other.
A monotone preference for the stronger signal cannot produce that.

---

## What is claimable

> Mosey orders master claims by the 32-bit master counter first and uses the master metric only
> as a tie-break. Established over 13 comparisons between directly-heard claims, with no
> exceptions, covering all four quadrants of the counter and metric design and replicated on two
> days. The documented AWDL behaviour, that the node announcing the largest metric becomes
> master, holds in only 3 of those 13, and is contradicted in both directions: a claim with a
> metric 129 below the incumbent's was adopted in 1.5 s, and a claim with a metric 375 above it
> was rejected five consecutive times.

[Editor's note, August 2026: the ordering recovered here is correct and was later confirmed by
reading the comparator out of the binary, but the framing of it as a departure from the documented
AWDL behaviour was withdrawn: the 2018 MobiCom prose about the largest metric winning is a loose
statement that the same authors made precise in USENIX Security 2019, whose Equation 15 is
counter-first with the metric as a tie-break, so Mosey conforms to the published rule rather than
diverging from it. The counter hijack is also stated in that same 2019 paragraph and is not novel
here. The divergence the paper reports in Section 6 is a different one.]

**The attack primitive that follows:** the deciding field is an unauthenticated 32-bit integer
in a broadcast frame, subject to no plausibility, monotonicity or rate check. Legitimate
counters advance at roughly 0.3 per second. A single large value therefore wins against any
legitimate device indefinitely.

## What is not claimable

- Anything about second-hand (distance ≥ 1) claims. 3 of 5, uncharacterised.
- That the counter is the *only* thing that matters. Signal thresholds and peer-table
  membership both demonstrably gate participation; they gate *whether* a claim is considered,
  not *how* two considered claims are ordered.
- That the frames need to be well formed. Every frame we have ever injected is malformed and
  the phone acts on them anyway. That control has still never been run.

## Retraction log, entry 7

Claimed this morning that no rule fits and that the election is non-deterministic. Wrong. The
error was pooling initialisation and eviction events, which outnumber the real comparisons
three to one, with the comparisons. Same root cause as the other six: an artefact of the
measurement, here a log line that means three different things, taken as evidence about the
system. The fix is the same as always, classify before counting.
