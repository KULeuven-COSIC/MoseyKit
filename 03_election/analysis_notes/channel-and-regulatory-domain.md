# Regulatory domain, channel selection, and a channel-steering primitive

12 August 2026. Written to settle a question about regions: if a phone in the study country sits
on channel 44 and a phone in the United States sits on channel 149, can the two devices still
AirDrop to each other?

**They can, and working out why produced a new experiment.**

---

## Why the two devices still meet. Two separate reasons.

### 1. The country follows where the device is, not where it was sold

The chain in the phone's own log is unambiguous:

```
WifiManager: receive onDriverCountryCodeChanged: XA      <- the Wi-Fi driver decides
Mosey.A   : onActiveCountryCodeChanged: XA               <- and tells the sharing app
Mosey.A   : ===== Country code: XA
Mosey.A   : ===== Preferred channels: [44]               <- which looks it up
mosey_server: Starting mosey on channels [44]            <- and parks there
```

The country comes from the **Wi-Fi driver's own determination of where the device currently is**,
not from where it was sold. There is a second corroborating line in the log, from the mobile side:
`networkOperator on emergency mode: 001 for the country code: xa`, and 206 is the study country's
mobile network code.

So a handset sold in the United States, standing in the study country, reports **XA** and picks
channel 44, exactly as a locally sold handset does. Two phones in the same room converge on the
same answer, because they are in the same room.

### 2. Apple always keeps a foot on channel 6

Measured across every recording held: **7,472 Apple frames, and 100 per cent of them advertise a
schedule containing both channel 6 and channel 44.** Not most of them. All of them.

Channel 6 is 2.4 GHz, and 2.4 GHz is legal essentially everywhere in the world. So Apple devices
are permanently reachable on a channel that works in every country. That is almost certainly the
design: **channel 6 is the meeting point of last resort.**

And it fits the table. Google's mapping sends unknown countries to **6**: where the region cannot
be determined, the device goes to the channel on which everybody can always be found.

---

## The comparison the question exposed

The same measurement, seen from the other side:

| | channels advertised | frames |
|---|---|---|
| **Apple** | 6 **and** 44, always | 7,472, 100 per cent |
| **Google's Mosey** | 44 **only** | 5,555, 100 per cent |

**Apple keeps two channels. Google keeps one.** Google has no fallback and no meeting point of
last resort. It is on exactly the one channel its country table gave it, and nowhere else.

That matters because **the two vendors are not using the same map.** In the study country, Apple is
on 6 and 44, and Google is on 44. They overlap on 44, so everything works. But Google's table sends
most of the world, including the United States, Canada, Australia, China and India, to
**channel 149**, and **channel 149 does not appear in a single one of the 7,472 Apple frames held.**

So the obvious question is: **what happens to a phone whose country table says 149, next to an
Apple device that is only on 6 and 44?** On these measurements they would have no channel in common
at all.

This needs care. Every recording held is from the study country, so the behaviour of an Apple device
in the United States is not measured here. It may well move to 149 too. But **Google's side is
measured and it has no second channel**, so a mismatch cannot be absorbed by Google.

---

## The experiment the question produced. Twenty minutes, no radio.

If the phone's country comes from the network it is attached to, then **whoever controls the network
controls which channel the phone's sharing radio sits on.**

That is a channel-steering primitive, it needs no frame injection at all, and it has not been
attempted.

**How to test it.** Stand up an access point that advertises a different country, connect the Pixel
to it, restart Quick Share, and watch one line in the log:

```
adb logcat | grep -E "onDriverCountryCodeChanged|Preferred channels|Starting mosey on channels"
```

- If it still says `[44]`, the country cannot be set from the network and the idea stops there.
  Twenty minutes spent, question closed.
- If it says `[149]` or `[6]`, then **a nearby access point decides where the phone's sharing radio
  goes.** Combined with the fact that Apple never leaves 6 and 44, pushing the Pixel to 149 would
  separate the two devices entirely, which is a denial of service with no radio attack in it at all.
  And pushing a device onto a channel its actual country does not permit is a regulatory question as
  well as a security one.

**Two things to remember when running it.** The log says the change `will get applied the next time
mosey is started or stopped`, so Quick Share has to be toggled off and on afterwards. And the phone
must genuinely attach to the access point, not merely see it.

**What can be said either way.** Even a negative is worth a sentence: the sharing channel is derived
from a country code the device obtains locally, and it could not be influenced from the network.

[Editor's note, August 2026: the access-point test was never run, so channel steering remains an
untested hypothesis and the paper does not claim it; the measured channel comparison above is what
the paper carries, in Section 8.3 and Appendix C.]

---

## What this establishes

**It does not change the headline finding.** It is a new, small, cheap line of enquiry.

**It does give a sharper statement about the design**, available from what is already measured: the
two implementations do not agree on where to meet. Apple's devices maintain presence on two
channels, one of them the globally available 2.4 GHz channel, in 100 per cent of 7,472 observed
frames. Google's implementation maintains presence on exactly one channel, chosen from a
server-supplied country table, in 100 per cent of 5,555 observed frames, and holds no fallback.

**If the access-point test were to work it would be a second demonstrable attack**, obtained without
a radio, without injection, and without any of the equipment that had been failing that week.
