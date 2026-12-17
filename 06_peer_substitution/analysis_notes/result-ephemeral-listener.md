# The door is not always open. 10 August 2026, five runs between 17:32 and 17:46.

**What we wanted to know:** whether the phone has a network door standing open that a stranger can
knock on, which is the precondition for the whole denial-of-service attack.

**What happened:** the door was found, then it vanished, then it was nowhere for eleven minutes, then
it reappeared on **a different port** the instant an incoming transfer was attempted.

**Negative, for the attack. Positive, for the science.** It removes an assumption we had been carrying
since the static analysis, and it does so cheaply and before we wrote it down as fact.

---

## The observation

| time | run | listening socket |
|---|---|---|
| 17:32:34 | dry run | **found, port 43113**, bound to every interface |
| 17:34:00 | full run, socket check | found, port 43113 |
| 17:34:02 | full run, two seconds later | **gone**, and gone for all 63 samples of the baseline |
| 17:35:38 and 17:35:48 | full run | nothing |
| 17:39:08 and 17:39:11 | dry run | nothing |
| 17:46:27 | dry run | nothing |
| 17:46:32 | same dry run, after a photo was sent from the iPad | **found, port 40141** |

The process never restarted: same pid, 28818, throughout, and the same process start time in every
sample. So this is the app opening and closing the socket deliberately, not a crash and not a restart.

The trigger was found at the bench: "when I tried a transfer from iPad to Pixel, a listening port was
identified".

---

## Why this matters, stated as a security property

The connection-flood attack assumed a standing, wildcard-bound, unauthenticated service that anyone in
range can reach for as long as receiving is switched on. That assumption is now wrong in two ways.

**The door is transient.** It exists around an incoming transfer, not for the whole of the receiving
window. In the 15:58 run it stayed up for at least eight and a half minutes, so it is not simply
per-connection either. What governs it is not yet known and is the next thing to measure.

**The port number changes.** 43113, then 40141. An attacker cannot hard-code it. It has to be
discovered, and the natural way is the service announcement the phone broadcasts on the link, which is
in the clear. So the attack is still reachable, but it now needs a discovery step and it needs the
victim to be in the right state.

Both of these narrow the attack. They do not kill it: the socket is still bound to every interface,
still unauthenticated, and still does about 0.12 to 0.22 seconds of single-threaded work per empty
connection. But "a phone that has Quick Share receiving on can be denied service by any laptop in
range" is not a sentence we can currently defend, and it is roughly what we were about to write.

---

## One thing that went wrong in the tool, now fixed

The 17:33 run reported "14 probes at idle, 14 got a response", which is exactly the check I added this
afternoon to stop us claiming a denial of service with a broken instrument. It passed anyway, and it
should not have: the socket had already gone, and what answered was the USB tunnel closing on us, not
the phone. Over `adb forward` a failed connection on the device side looks identical to the
application closing on us.

Fixed: the probe only counts as validated if the socket was actually present for at least half the
baseline. That is a second, independent illustration of the point the 15:58 run made, which is that
tunnelling the attack down the same cable as the measurement makes several different failures
indistinguishable.

---

## What is being run next, and why it is worth an evening

One command, `python3 door.py`, eight minutes, nothing transmitted and nothing attacked. It walks the
operator through nine states, one variable at a time, watching the socket twice a second: phone idle,
phone unlocked, receiving switched on, receiving on but idle, one accepted inbound transfer, the
minute after it, one declined inbound transfer, the minute after that, Quick Share closed.

It reports which states open the door, **how many seconds each opening lasts**, and whether the port
number changes between openings.

Every possible answer is useful:

- **The door only opens during a transfer, for a few seconds.** The flood attack is largely dead, and
  we say so. That is a publishable negative and it is far better found now than by a reviewer.
- **The door opens whenever receiving is on and stays open for minutes.** The attack is alive, we know
  the precondition precisely, and the 15:58 measurements become interpretable.
- **The door never opens at all.** Cleanest of the three. The attack does not exist on this build.

Until that is answered, no further load sweep is worth anyone's time: there is nothing steady enough
to load.
