# 14 August, 21:30. The port question is answered. Five out of eight.

## The four things

1. **What we were trying to find out.** Whether an ordinary laptop, with no root and no cable, can
   find the phone's listening port in the seconds it exists. This was the biggest hole in the paper
   and the thing both reviewers said decides the venue.
2. **What actually happened.** The phone opened eight sharing sockets. **An unprivileged scan found
   five of them, with no false alarms at all.**
3. **Positive, negative or nothing?** **Positive.** Not the best case, the middle one, and it is the
   case both reviewers scored as good enough.
4. **Does it help the paper?** **Yes, and it is the largest single improvement since the evil twin.**

---

## 1. The result

| | |
|---|---|
| sharing sockets the phone opened | **8** |
| found by an ordinary program with no root and no cable | **5** |
| false alarms | **0** |
| hit rate | **62 per cent** |
| ports probed in total | about 356,000 |
| sweeps run | 25, of which **23 inside an open window** |
| seconds per full sweep | **4.6 to 8.1** |

Every one of the five matched the number read over the cable **exactly**. Across roughly 356,000
probes there was not one port that answered and turned out not to be the sharing socket. The
measurement is clean.

**What the attacker did was this and nothing more:** wait for the phone to disappear from the network
and come back, then knock on every port between 32,768 and 47,000. No root, no cable, no special
hardware, no radio work.

### Why three were missed, and why 62 per cent is a floor rather than a ceiling

The scan passes any given port once every eight seconds. The short sockets live about twelve. Two of
the three misses are pure timing: socket 34,743 opened at t+207.5 s and the sweep had passed that part
of the range at t+207.0 s, half a second earlier. The third opened while no sweep was running at all.

**None of the misses is a capability limit.** An attacker who narrowed the range, or ran two scanners
out of phase, or simply retried, would do better. That is an argument rather than a measurement and
must be written as one, but it means 62 per cent is the number for an unoptimised first attempt.

### The starting gun works, and this is a finding in its own right

Both reviewers, independently, said the paper was missing the composition of two results it already
had. It is now demonstrated rather than argued.

**The phone leaves the network when a transfer begins and rejoins about half a minute before the
socket closes. That rejoining is visible to anyone on the network and it is exactly the moment the
door is reachable.** Watching for it put **23 of 25 sweeps inside an open window**. Without it the
scan would have been firing blind, which is precisely why the first attempt found nothing.

So the victim's own network behaviour hands the attacker the timing signal. The two findings that
looked like a reliability complaint and a caveat are, together, the attack's clock.

## 2. The phone does NOT announce its sharing port. That door is closed.

Twenty-nine service records were captured. **Not one contained any port the phone actually opened.**
The best case, where no search is needed at all, does not happen. The scan is required.

The phone does publish a Quick Share service, under a name that changes on every announcement:
`Android_352HJYEW`, `Android_TCJ3QPT8`, `Android_3H1557BO`, and four more, all within five minutes.
The listening port is never in it.

That is worth a sentence: **the listener is reachable on the ordinary network but advertised only on
the peer-to-peer link.** The exposure is not something Google published. It is something Google left
open, which is exactly the paper's argument.

## 3. ONE THING I CANNOT SETTLE FROM THIS DATA, AND IT MATTERS

**The iPad announced `_airdrop._tcp.local.` on the ordinary Wi-Fi network. Four times.** With rotating
twelve-character instance names: `dc9bfbd9cf12`, `560a419a23a0`, `8ea725f009cf`.

If Apple is genuinely publishing AirDrop on the ordinary network, then "Apple keeps AirDrop in the
room" is weaker than we have been writing, and thesis B needs rewording. If the iPad is merely
*asking* rather than *announcing*, nothing changes.

**I cannot tell which from what was recorded.** The tool kept only printable text, not the raw bytes,
so the record type is lost. This is exactly the class of question that has cost this project three
retractions and **it must not be guessed at.** Fifteen minutes with a proper capture settles it.

Note that this does not touch the port result at all. It touches only how the Apple comparison is
worded.

## 4. The apparatus record is now complete

Nothing is missing any more.

- **Pixel 9a**, Android 17, API 37, build `CP2A.260705.006`, security patch 2026-07-05,
  kernel 6.1.157, Mosey 1.0.927074190
- **iPad Pro 12.9-inch, 6th generation, A2436, iPadOS 26.5**
- **Alfa AWUS036ACM**, MediaTek MT7612U, driver `mt76x2u`, firmware `0.0.00-b1`
- StarTech USB433WACDB, Realtek 8812AU/8821AU, `rtw88_8821au`, recorded and explicitly not used
- Fedora 42, kernel 6.19.14

## 5. The score, honestly

The result landed in the middle scenario the two reviewers were asked about, at 62 per cent against
their assumed 67.

| | pessimistic | **what happened** | optimistic |
|---|---|---|---|
| hostile reviewer | 2, WiSec | **3, NDSS** | 4, USENIX |
| neutral reviewer | 3, NDSS coin flip | **4, USENIX** | 4, USENIX |

**So: three and four. Comfortable at NDSS, borderline at USENIX.** Both of those are top four.

Three things push the real position slightly above that box, and they are honest rather than hopeful:
zero false alarms across 356,000 probes, the starting gun now demonstrated rather than argued, and
the misses being timing granularity rather than capability. None of them is worth more than half a
point, and I am not going to claim otherwise.

**The one thing that could pull it back down is the iPad question in section 3.**

## 6. A small observation from the operator, and what it means

Receiving reverted from "Everyone for 10 minutes" to "Contacts only" **immediately after each
completed transfer**, rather than after ten minutes.

This is consistent with a deliberate mitigation and it should be reported as observed behaviour, not
as a bug, since we have not found it documented either way.

**It does not weaken the finding.** The window we exploit is created by the transfer itself, and the
phone opened eight sockets in five minutes despite re-arming between each one. What it does mean is
that the threat model must say the victim receives a file, not that the victim leaves a setting on.
That is a fair and unremarkable precondition, and stating it ourselves is better than having a
reviewer find it.

## 7. What is now possible that was not

**The home network carries IPv6 on both machines**, on the same prefix:

- phone `2001:db8:2:0:6b7b:9b6b:9622:f3d2`
- laptop `2001:db8:2:0:857:2e89:ee64:599f`

The campus network did not, which is why the outbound attack was ruled impossible on 14 August at
17:50. **On this network it is possible.** Both reviewers, asked independently for the single
experiment that would raise the score most, named the outbound direction: the victim opens their own
share sheet, sees the attacker under a chosen name, taps it, and their file arrives at the attacker.
It is a confidentiality break rather than a nuisance, and it does not depend on the port question at
all, because in that direction the phone dials out to us.
