# The DoS run of 10 August, 15:58. What it shows and what it does not.

The script printed `head-of-line signature CONFIRMED`. That verdict is wrong. Two agents worked the
raw data independently, one reconstructing it and one attacking it, and they agree.

**Verdict: a well-evidenced throughput limit. Not a denial of service. Not yet.**

**Positive, but smaller than it looked. It helps the paper, and it would have hurt us badly if we had
quoted the printed verdict.**

---

## What actually survives, and it is worth having

On 246 seconds of complete, per-second, on-device data with no gaps:

- **Every incoming connection is handled by one thread.** The thread is called `AsyncServer` and it was
  the busiest thread in **all 246 samples**, with no exceptions. No second thread ever exceeded 9.4 per
  cent of a core anywhere in the run.
- **That thread saturates.** 97.3 per cent mean, 98.2 per cent median of one core at 8 connections per
  second, while the whole process used at most 16.5 per cent of the eight-core device.
- **The waiting queue fills.** From 1 connection waiting at 4 per second to 47 at 8 per second, against
  a hard limit of 50, still climbing when the load stopped.
- **The cost is per connection and cannot depend on what is sent**, because not one byte of payload was
  ever sent. Somewhere between 0.12 and 0.22 seconds of one thread per empty connection.
- **The knee is between 4 and 8 connections per second.**

That is a real serialisation bottleneck, measured, on the real device, on the real build. It holds
independently of every part of the run that broke.

---

## What does not survive

**1. The denial of service itself. This is the important one.**

The little test client that exists solely to show a real person being unable to receive files
**received an answer zero times, at every rate, including against a completely idle app**. It was
never a working instrument. Cause: it offered only TLS 1.2 and carried no version-negotiation
extension, and the listener pins itself to TLS 1.3, so the phone closed on it every time. The script
nonetheless printed "legitimate transfers stall: Observed", on the strength of four timeouts at a rate
where the instrument had never once worked. The line "worst time to first response byte: 0 ms" is not a
measurement at all, it is the default value of an empty maximum.

**Had we published that, it would have been the end of the paper.**

There is a salvageable signal buried in it. The probe issues one request every 2 seconds, so the number
of probes per window gives the round-trip time by arithmetic: 0.22 s at 1 to 4 connections per second,
rising to 3.00 s at 8. A fourteen-fold rise, from a clean fully sampled window. Suggestive, inferred
rather than measured, and not quotable.

**2. Anything at 16, 32 or 64 connections per second.**

The diagnostic channel drowned. Mosey spawns roughly one thread per connection and reached 2,239 of
them, so the once-a-second command that enumerates threads was returning about 800 kB and timing out.
It failed 13 times in a row at 16 per second and then 27 times in a row to the end of the run. The 32
and 64 steps were never measured at all.

**3. "Achieved rate collapsed to 1.28 connections per second at 16."**

An arithmetic artefact: five surviving samples divided by a sixty-second window. The counters
reconcile exactly, 81 + 879 = 960 = 16 x 60. **Every single offered connection was delivered.** The
load never faltered; only the instrument did.

**4. "The listening socket disappeared, so we killed it."**

No evidence either way. The `pid` column is a constant written once at startup, so it cannot show
survival or death. The socket vanished somewhere inside a 3.5-minute window during which the phone
could not be reached at all, and "listener disappeared" is exactly what the script prints when it
cannot reach the phone. The elapsed time to the report was 12 minutes 2 seconds from the start of the
run, and Android reverts "Receiving: Everyone" after ten minutes. **The ordinary timer is the simplest
explanation and the timing fits.**

**5. The RSA-2048 attribution.**

Nothing in the run observed a key being generated. The anchor figure of 0.21 s per key comes from a
different phone. The implied per-connection cost is about 0.21 s at low rates and about 0.12 s at high
rates, and the difference is fully explained by the busiest thread migrating from the small cores to
the big ones partway up the sweep. So the observed 8.14 against the predicted 4.76 is neither
confirmation nor refutation. It is not a test of anything. The candidates that cannot be excluded from
this data are the keystore's password-based key derivation, the TLS context setup, and Conscrypt
initialisation, and `ConscryptStatsL` was in fact the busiest thread in 42 samples.

**6. The wildcard bind.** The socket is bound to every interface, which is the claim that would make
this reachable from an ordinary network rather than only from radio range. **It was never exercised**,
because the phone had no Wi-Fi address for the entire run.

**7. Statistical weight.** One run. One device. One drain measurement, from which "8.14 conn/s" was
quoted to three significant figures despite a sampling resolution of about 20 per cent. Rates in
increasing order with no repeats, so rate is perfectly confounded with elapsed time and with the app's
accumulating thread count.

**8. The attacker model, which a reviewer will press on.** The effect stops within five seconds of the
attacker stopping, with no user action. It needs the victim to have receiving set to Everyone, which is
a user-initiated ten-minute window. Against that, jamming the channel achieves the same denial with no
vulnerability at all. The arguments that beat the jamming baseline are **selectivity** (this hits one
victim and leaves neighbours alone) and the **wildcard bind** (it works from off the radio link), and
neither has been tested.

---

## What has been changed in the tool

- The test client now offers TLS 1.3 with the version and key-share extensions, and it times a
  connection being closed as well as a byte being received, since both require the accept loop to have
  reached it. That recovers 106 of the 110 observations the old version threw away.
- **The run now refuses to proceed** if the test client gets no response while the app is idle. It stops
  in about a minute instead of eleven, and it says why.
- The verdict cannot be `CONFIRMED` unless the client was shown to work at idle. There is a new verdict,
  `THROUGHPUT LIMIT, NO DENIAL OF SERVICE`, which is what this run should have printed.
- Rates are 1, 2, 4, 5, 6, 7, 8, so the knee is resolved to the nearest connection per second rather
  than to a factor of two, and the whole sweep now takes 8 minutes rather than 11, which fits inside
  the ten-minute receiving window.
- Thread enumeration is thinned when the process is heavily threaded, and the path prefix is dropped
  from every line, so the sampler stops strangling the channel it measures over.
- Rates are computed over the seconds actually observed, and any window with under 80 per cent coverage
  is flagged and must not be quoted.
- The whole device's CPU is now sampled per core from `/proc/stat`, so "seven of eight cores were idle"
  becomes an observation rather than an inference.
- Process liveness and start time are recorded every sample, so an app that is killed can be told from
  one that is not, and "the socket is gone" can be told from "I cannot reach the phone".
- 120 built-in checks pass, including a new regression test that reproduces the exact defect of
  10 August and requires the tool to refuse the claim.

---

## Next

[Editor's note, August 2026: the further runs were made and the verdict did not move past a
throughput limit, so no denial of service is claimed and this line does not appear in the paper.]

One command, `python3 dos_test.py --transport direct`, with the phone on a **2.4 GHz** Wi-Fi network so
the load does not have to go down the USB cable, and with receiving armed immediately before starting.

If that comes back `THROUGHPUT LIMIT, NO DENIAL OF SERVICE`, that is an honest and publishable
sentence, and it is where this stands today. To go beyond it we need, in order: a probe that is
answered, a bystander phone that keeps working while the victim does not, and a direct measurement of
where the 0.12 to 0.22 seconds actually goes.
