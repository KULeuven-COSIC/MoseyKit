# 13 August: the file landed. And the window exists.

Three experiments analysed in depth. One is the best result the project has produced, one overturns
something we believed this morning, one produced nothing at all.

---

## 1. The four things

1. **What we were trying to find out.** Whether the phone will accept a file from a device that does
   not exist, whether the socket is ever reachable, and whether the load sweep shows a denial of
   service.
2. **What actually happened.** The file landed. The socket is reachable for about half a minute at a
   time. The load sweep never started.
3. **Positive, negative or nothing?** **Two strong positives and one nothing.**
4. **Does it help the paper?** **Substantially.** The evil twin is now a completed attack at the
   application layer, and the door result opens the path to the network-layer half. One number
   currently in the paper is in doubt.

---

## 2. THE EVIL TWIN. Complete, end to end.

**At 14:07:48 a Fedora laptop presenting no certificate and with no prior relationship to the phone
caused a Pixel 9a to display a consent prompt attributing an incoming transfer to
"Study-MacBook-Pro". A human tapped Accept. At 14:08:03 the phone had written and
rendered a 2,621,193-byte photograph that came from no such device. Fifteen seconds, start to finish.**

Everything on that prompt was the attacker's: the device name, rendered verbatim including its punctuation;
the laptop icon, derived from an attacker-supplied model string; the file count; the file type icon;
and the byte count, all displayed **before a single byte of the file had arrived**. The user consents
on the strength of numbers the attacker chose.

No client certificate was presented. None was requested. No nonce, no challenge, nothing tied to the
`/Discover` exchange. `SenderID` was 48 random bits, different every run.

**Evidence.** `/Discover 200`, `/Ask 200`, `/Upload 200` on the first attempt, exit code 0. Two
photographs from the phone's own screen: the prompt at 14:07:55, and at 14:08:03 the completed card
showing `Received`, a rendered thumbnail of the transferred image, and an `Open` button into Photos.
The phone unpacked the gzip, unpacked the cpio, recognised the JPEG and decoded it.

### Two things about this that must be written correctly

**The `ls` check did not confirm the file, the photograph did.** `/sdcard/Download/` does not contain
`payload.jpg`; the file went into the `Quick Share` subdirectory. The listing we captured shows
nothing useful. One command fixes this permanently and should be run before submission:

```
adb shell ls -l "/sdcard/Download/Quick Share/" && adb shell md5sum "/sdcard/Download/Quick Share/payload.jpg"
```

**No photograph exists of the moment of acceptance in the successful run.** There is a prompt at
14:07:55 and a completed transfer at 14:08:03. The tap is established by the fact that the Quick
Share card has no route from `Accept request?` to `Received` that does not pass through a human
pressing Accept. That is sound, but it is an inference from the interface's state machine and must
be written as such. **Do not write "the log shows the user accepted."** One more run capturing the
`Receiving...` state would remove the inference entirely.

### What still costs Claim B everything

Every session ran over `adb forward`: a USB cable, Developer Options on, USB debugging on, the
laptop's key already authorised, and root used to find the port. An attacker with all four already
owns the phone.

The application-layer finding does not depend on the transport and stands completely. The
reachability claim is a separate experiment and has not been run.

---

## 3. The TransferID reading was wrong, and it sent the work down the wrong path

**The successful transfer sent no TransferID at all.** It ran `--tid none`. The mode I predicted
would work, `--tid upload`, never reached `/Upload`, because its `/Ask` returned 401.

The 88 failed uploads and the one success differ by exactly one thing on the wire, and it is not the
TransferID. Sessions 1 to 3 ran a 437-line build of the tool. Session 4 ran the 491-line build. In
`--tid none` mode the only wire-visible difference between them is a **`TotalBytes` header**, which I
added alongside the TransferID without singling it out.

So the fix worked, and my explanation of why was wrong. That is worth ten minutes to settle properly:
one run of `--tid none` with `TotalBytes` deleted, against a freshly opened socket. It converts an
inference into a controlled result.

**The 88 HTTP 400s were never a refusal by the user.** Photographs from sessions 1 and 3 show the
phone already in the receiving state while the 400s continued.

**The 401 in run B is unexplained and I will not invent a reason.** It is not the Ask body, because
`--tid upload` puts nothing there. The most likely account, on the timing, is that run B fired within
seconds of run A while the completed card was still on screen. That is a hypothesis. Dismiss the
card and run `--tid upload` alone to test it.

---

## 4. THE DOOR. The attack window exists, and it is larger than the drop.

This morning I said the phone leaving the network might make the over-Wi-Fi route structurally
impossible. **That is wrong, and today's data is decisive against it.**

**Across 1,019 samples in two runs, with zero failed looks, there are 146 samples in which the
socket is OPEN and the phone HAS an ordinary Wi-Fi address at the same time.** Five separate windows,
each between 25 and 31 seconds wide, 141.81 seconds in total.

| run | port | wildcard | duration of overlap |
|---|---|---|---|
| 1 | 46777 | yes | 27.38 s |
| 1 | 39919 | yes | 28.34 s |
| 1 | 35417 | yes | 28.42 s |
| 2 | 38439 | yes | 25.24 s |
| 2 | 46199 | yes | 27.51 s |

The pattern is consistent: the address vanishes, the socket opens on a fresh wildcard port, the
transfer completes, **the address comes back, and the socket stays open for another 26 to 29 seconds
on a routable interface**, then closes on its own.

**So there is a window of roughly half a minute, after every transfer, in which a wildcard-bound
unauthenticated socket sits on a phone that is on the network.** That is the path to Claim B.

### What the Wi-Fi drop actually is

It happens, but not on the trigger the operator named. Five outages across the two runs, of which
**four of four are triggered by a transfer arriving**, not by arming receiving. Durations 23.53,
50.85, 43.92, 46.63 and 44.26 seconds. Merely having receiving armed and idle cost the address in
zero of 127 samples.

### Two things this contradicts that are currently in the paper

**"The socket stays open for at least 252 seconds."** Contradicted. Every one of the seven openings
today closed by itself. The longest was 73.41 seconds; the longest continuous episode, counting a
port swap, was 79.99 seconds. The 252-second figure was a lower bound from a run that ended while the
socket was still open, so it may be right about that occasion, but it cannot be generalised and the
paper must not say the surface persists for minutes.

**"Enabling receiving opens no socket, zero of 139 samples."** Now one of three. Run 1 contradicts it:
54 of 127 samples open, on a wildcard port, for 51.99 seconds. Run 2 confirms it exactly: 0 of 126
over 120.35 seconds. Run 2's step is possibly invalid, because the app never restarted between runs
and the phone may already have been in the Everyone state. **This must be repeated cleanly with a
power cycle between runs.**

### Ports

Seven openings, seven distinct ephemeral ports, none reused within or between runs, none equal to
the 42181 seen earlier in the day. Whether that port is discoverable by an attacker is now the
load-bearing question for the whole network-layer claim.

---

## 5. THE DENIAL OF SERVICE. Nothing.

**Four runs in four minutes. All four aborted before offering a single connection. Zero of seven
rates measured in every run. Zero connections attempted in total.**

The fourth run got furthest: it reached the phone directly over Wi-Fi at 10.20.33.216:36373, held a
30-second idle baseline, and then stopped because its probe never got an answer.

**The probe was refused 14 times out of 15, at connect time.** That is a TCP reset in answer to the
SYN: nothing was listening. This is a different failure from 10 August, when the probe was at fault
for offering the wrong TLS version. Today it never reached the layer that was fixed, **so that fix
remains unverified**.

The door logs explain it completely: the socket had opened at 13:54:43 when the reachability check
connected, and had shut by 13:54:46.

**The tool refused to print a verdict**, saying `INCOMPLETE: the run was cut short (probe unusable:
probe unanswered at idle) | 0 of 7 rates measured | no verdict, rerun it`. That is the right
behaviour and it is a methods-section point, not a result.

### One number in the paper is now in doubt

The paper says the accept queue fills **"from 1 waiting connection at four per second to 47 at eight
per second, against a backlog limit of 50."** Today's only reading of that field on Mosey's own
listener says:

```
accept queue    : 0 currently queued, backlog limit 0
```

Backlog limit **0**, not 50, in three separate runs. The only place 50 appears in today's data is a
different process entirely. **"47 out of 50" is a claim about proximity to a limit, and the limit is
now uncertain.** Resolve it before submission.

---

## 6. Where this leaves the three claims

| claim | before today | after today |
|---|---|---|
| The phone renders an attacker-chosen name and a user accepts | prompt only, no file | **complete: file written and rendered** |
| A stranger can reach the socket | thought possibly impossible | **a 26 to 29 second window exists after every transfer** |
| The load sweep shows a denial of service | a throughput limit | **nothing measured; one existing figure in doubt** |

---

## 7. The one experiment that finishes this

**Run the evil twin over ordinary Wi-Fi inside the post-transfer window.**

The sequence is now known precisely. Arm receiving, have the iPad send a photo and accept it, wait
for the Wi-Fi address to return, and then dial the phone's ordinary address on the port that is
already open. The window is roughly 26 to 29 seconds wide and it opens reliably.

If the prompt appears over that path, Claim B is proven and the paper has a complete attack from a
stranger on the same network. If it does not, we learn whether Android's firewall or client isolation
is what actually protects it, which is also a result.

Two smaller ones, ten minutes each: the `TotalBytes` control, and the md5 of the delivered file.
