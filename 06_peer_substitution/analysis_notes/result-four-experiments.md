# Tuesday 11 August. Four experiments, seven agents, and where we actually stand.

Everything below is traced to a byte in the data returned from the bench. Nothing is inferred silently.

**Short version: the week did not come out worse across the board. Two of the four experiments
produced real, publishable findings. The other two produced nothing because of defects in the
analysis scripts. Net, the work is better than it was on Monday, but it is a different paper from
the one that was expected.**

---

## The scoreboard

| experiment | outcome | for the paper |
|---|---|---|
| **The door** | **positive**, and it replicates | it kills one claim and hands us a better one |
| **Tracking** | **positive**, and the tool hid it from us | the strongest single privacy finding in the corpus |
| The matrix | nothing, twice by my bug and once by my abort logic | neither, and it is the one that matters most |
| Evil twin | nothing, untested rather than blocked | neither |

---

## 1. The door. Positive, and it replicates.

The bench summary said the socket is open 0 per cent of the time in four states and 100 per cent in
four others. Verified independently from the 564 raw samples; every percentage reproduces exactly.

**Switching Quick Share receiving on does not open a network door.** Zero of 139 samples over 119.8
seconds, across "receiving on with the screen on" and "receiving on and idle". Independently
corroborated on 10 August by a different tool: receiving switched on at 15:22, still no socket at
15:23:33.

**An incoming transfer opens it, and it then does not close.** It stayed open for at least 252 seconds,
through a second transfer being declined and through the sharing screen being dismissed, on a port the
user has no way to know. On 10 August a leftover listener was caught twice, at 17:32 and 17:34, in runs
where no transfer was performed at all.

**What this costs us.** "A phone with Quick Share receiving on can be denied service by any laptop in
range" is false on this build. That was roughly the sentence we had. Better found by us than by a
reviewer.

**What it gives us, and it is worth more.** The attack surface is created by the attacker's own
peer-initiated session and persists for minutes afterwards, unauthenticated, bound to every interface,
on a port the phone itself broadcasts in the clear in its mDNS record. That is a sharper claim than the
one it replaces.

**One measurement decides how big this is, and it has not been made.** Does the socket appear when the
peer makes the *offer*, or only after the victim taps *Accept*? The procedure as run bundled the two together.
If it is the offer, an attacker sends one unsolicited AirDrop offer, creates their own attack surface,
reads the port off the broadcast, and the denial of service needs no victim interaction at all. That
would be a better attack than the one we started with. Nothing in the data distinguishes the two.

---

## 2. Tracking. Positive, and my tool reported the opposite.

The bench report said "no observable rotation". The capture contains a rotation, and a good one.

An Apple device at `8e:27:72:c7:35:a1` was heard from 13:44 to 13:54, election counter running 4470 to
4658. An Apple device at `2a:e2:b1:71:90:6f` was heard from 15:35 to 15:45, counter **4659** to 4851.
Between them, **101 minutes, and the counter advanced by exactly one**. Its rate inside each burst is
identical to four significant figures, 0.3189 and 0.3193 per second. All four of the device's rotating
identifiers were redrawn: the address, the hostname UUID, the service identifier and the pairing token.
Only the counter carries across, because **it freezes while the device is idle and resumes where it
left off**.

Chance of that counter landing exactly right by coincidence: about one in ten thousand under a stated
uniform model, and zero out of seven empirically.

**That is the tracking claim, observed in the wild, on a device we do not control.**

**Why my tool said the opposite.** Two hard-coded choices. It only tested pairs less than sixty seconds
apart, and the real gap is 6,076 seconds, so it tested zero pairs and reported the empty set as a
finding. And its rotation detector looked for a changed identifier on an *unchanged* address, which is
exactly the case that cannot happen when the address is one of the things that rotates.

**A second, cleaner finding underneath.** Google's stack pins its own counter at zero, on 8,370 frames
out of 8,370, across both addresses it used. **The counter attack does not work against Mosey.** Apple
leaks a monotone counter that outlives its own anti-tracking measure; Google does not. That asymmetry
between two implementations of one protocol is exactly the shape of argument this paper is built on.

**One thing we must give up.** The "address changes every twelve seconds" figure from 10 August is not
a privacy rotation. It is twenty-two full restarts of the Mosey daemon, each drawing a fresh random
address, caused by us repeatedly starting file transfers. It cannot be published as a rotation interval.

**Ethics, and it needs deciding today.** The four-hour capture is 169 MB of a residential building,
445,325 frames including neighbours' ordinary traffic, currently syncing to OneDrive. Nine addresses,
four hostname UUIDs, two service identifiers and two pairing tokens belong to people who have not
consented. The tool now hashes every identifier before anything is shipped and keeps the clear text in
a separate restricted file, but the raw capture on the bench machine should be deleted or moved to
encrypted local storage, and this is worth a note to the study group's ethics contact before any further
passive capture.

---

## 3. The matrix. Nothing, three times, and all three were my fault.

**Sessions one and two** stopped saying four devices were in range. Of the four:

- `bd73384ef9b1` is **our own Pixel**, proved from its own log: same port 45051, same TXT record.
- `X$acc33ed6-b3b8-48b9-b430-2` is **not a device name at all**. It is an AirPlay service record whose
  port number, 7000, my name reader consumed as a label length, then ate 25 characters of a UUID. My
  parser resynchronised byte by byte on anything it did not understand, so it could read binary fields
  as text and invent a name from nothing.
- `CLink-285ba4d8f8bb` and `CLink-e48fcd13f76e` are real strangers' Apple devices, at -75 and -67 dBm
  against our own kit at -17 to -18 dBm. A difference of 50 to 58 dB, roughly a factor of a hundred
  thousand in power. We transmit at about a thousandth of a watt.

So the check stopped two sessions for a room that, on any honest reading, was ours.

**Session three** reached the dry runs and stopped because V7 could not be built from the frame we had
copied. That was correct in itself: V7 deletes a block that only Apple devices emit, measured at 7,235
of 7,235 Apple frames and 0 of 4,851 Google frames, and the frame we had copied came from the Pixel.
But my driver treated "cannot be built" as "failed", and abandoned the session. **V6, the one-byte
control that separates "this block matters" from "short frames fail", had already been built, verified
byte for byte, and was thrown away.**

**And one worse thing that did not fire only by luck.** My driver passed every device name it had heard
to the injector as "these are ours", including a genuine stranger's. The injector then exempted that
stranger from the bystander check. Had session three not stopped on V7, the safety check would have
been switched off for the one device it exists to protect. Nothing was transmitted, so no harm was
done, and it is fixed.

---

## 4. The evil twin. Untested, not blocked. Say that carefully.

Four gate runs and two inbound runs, all reporting "highest rung reached: 0".

**In gate mode the script never attempts rungs 1 to 5**, so 0 and 6 were the only numbers it could
print, and "the data path is the blocker" was a claim about AirDrop drawn from a run that tested
nothing. Beyond that:

- **Our own AWDL stack transmitted not one frame in any of the six runs.** Zero hits for our address
  across 344 captured frames. The phone, listening on the same channel a metre away and logging a real
  peer at -42 dBm, heard nothing from us either. Two independent observers heard silence, and there is
  no record of why, because owl's own log has never once been kept.
- The gate asks whether the phone will route to us, and the phone's routing table for that link is
  built solely from its AWDL peer table. Testing reachability before announcing ourselves asks a
  question whose answer is fixed by construction.
- Active monitor mode **is** supported, as reported from the bench. The preflight line saying otherwise was probing
  before the link was brought down.
- Inbound stopped at a step telling the operator to rerun with `--port`, and `--port` did not exist.

**The real result is from Monday's logs and is stronger than anything the gate was designed to show.**
On 10 August the Pixel accepted a fabricated AWDL peer with no authentication, elected it master within
one millisecond, installed a kernel neighbour entry for the attacker's address, **bound a genuine
iPad's AirDrop service record to that address**, and then spent 19.6 seconds making nine attempts to
open an AirDrop connection to hardware we controlled. The same target reverted to the real iPad ninety
seconds later, which is the cleanest single piece of evidence in the corpus.

Two caveats a reviewer will find, so we should find them first. The election win and the record hijack
are confounded, because the effect appears only in the variant that also won the election. And there is
no user-visible consequence yet, because we had nothing listening.

---

## What was wrong with my code, and what has changed

Fifteen defects, of which four had already cost a session and three were safety inversions that had not
yet fired.

**The safety ones, which are the ones I mind about.**

- A name could confer ownership, so a stranger could switch off the guard protecting it by being
  called something. Names are now printed and never counted; ownership is decided by evidence.
- A loudness comparison was written the wrong way round, so it accepted everything *quieter* than the
  median. A stranger 57 dB away would have been adopted as our iPad.
- Telling the guard which devices were ours made it adopt the next unclaimed Apple device as ours.
  Handing it the truth switched it off.
- The transmit power was reported as reduced on the exit status of a command, with a fallback that
  could set the power on a different adapter. It is now read back and verified, and the bring-up script
  no longer prints "(continuing)" when it fails to turn the power down.
- V9, the only message that names a target, could be aimed at a stranger.

**The session-killing ones.** The name parser; the abort on an inapplicable message; the template
chosen without knowing what the session would ask of it; a channel that heard nothing winning the
sweep; the shared frame built and then not saved; the radio-check evidence file overwritten so all
three of Tuesday's contained no AWDL traffic at all.

**What stops it happening again.** `matrix.py` and `session.py` now carry `--self-test`, 58 and 32
checks, no phone and no radio, under two seconds. `track.py` carries 113. `dos_test.py` already carried
120 and they have caught real bugs, which is precisely why the matrix scripts had lost four sessions
and the DoS script had lost none.

Beyond that there is a regression harness at `_harness/`, which runs the real scripts against the real
captures with the radio, the phone and the network stubbed out. **38 tests, 290 checks, all green.**
Four of them reproduce the four historical failures exactly and fail against Tuesday's code. It also
found four more defects in my fixes, which are the four safety items above.

---

## Where the paper stands

**Better than Monday, and it is a different paper.**

What we have that is measured, not argued:

1. **One reproduced behavioural divergence between the two implementations** (V3, iPad obeys a claim
   with a capability block deleted, Mosey does not), across two sessions and two entirely different
   source frames. One control run from confirmation.
2. **Unauthenticated peer admission and service-record hijack**, with the victim's own stack making
   nine connection attempts to attacker-controlled hardware.
3. **Address rotation does not protect Mosey**: a message addressed to an address the Pixel abandoned
   eight minutes and twenty-one rotations earlier was obeyed within 50 milliseconds.
4. **The election counter survives Apple's identifier rotation** and links two addresses 101 minutes
   apart at about one in ten thousand, while **Google pins the same counter at zero**. A privacy
   asymmetry between the two implementations.
5. **A transient, peer-created, residual attack surface**: no listener until a peer starts a session,
   then one for minutes afterwards, unauthenticated, bound to every interface, on a port the phone
   broadcasts in the clear.

What we do not have: a demonstrated denial of service; the evil twin above rung 5; a user-visible
consequence photographed on a screen.

Two of the five are one confirmation run each. The screenshot is ten minutes of work. That is where the
week's remaining time should go.
