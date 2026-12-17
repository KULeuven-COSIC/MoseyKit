# MOSEY PROJECT NOTEBOOK

Single consolidated reference. Everything the paper needs that is not a result.
Last updated 14 August 2026, 22:40.

---

## 1. APPARATUS. Complete. Nothing outstanding.

### The phone under test

| | |
|---|---|
| device | **Google Pixel 9a** |
| Android | **17**, API level 37 |
| build ID | `CP2A.260705.006` |
| fingerprint | `google/tegu/tegu:17/CP2A.260705.006/15641320:user/release-keys` |
| security patch | **2026-07-05** |
| kernel | `6.1.157-android14-11-gbd23337e42e7-ab14791245`, aarch64, built 2026-01-28 |
| Mosey version name | **1.0.927074190** |
| Mosey version code | **27391** |
| daemon build | 20260204 |
| regulatory domain | **XA**, AWDL channel **44**, permitted to 23 dBm indoors |

### The Apple device

| | |
|---|---|
| device | **iPad Pro 12.9-inch, 6th generation** |
| model number | **A2436** (retail part number withheld: its suffix names the sales region) |
| iPadOS | **26.5** |
| Wi-Fi address, 14 Aug home network | 192.168.0.161 |
| AWDL address, 14 Aug lab | `ba:0d:7a:e9:26:ee` (one of several, rotates) |

### Radio adapters

| | adapter A, used | adapter B, recorded and NOT used |
|---|---|---|
| product | **Alfa AWUS036ACM** | StarTech USB433WACDB |
| chipset | **MediaTek MT7612U** | Realtek 8812AU/8821AU |
| driver | **`mt76x2u`** | `rtw88_8821au` |
| firmware | **`0.0.00-b1`** | N/A |
| USB ID | **`0e8d:7612`** | `0bda:0811` |
| bus | 3-2:1.0 | 3-1:1.0 |

The laptop's internal Intel card was never selected. Adapter B appears on the bus for the last two
sessions of 14 August and was explicitly not used.

### The attacking machines

| | |
|---|---|
| intern's laptop | **Fedora Linux 42 Workstation**, kernel `6.19.14-108.fc42.x86_64`, x86_64 |
| supervisor's laptop | **MacBook Pro, Apple Silicon M3 Max**, macOS |

### Transmission record, 14 August

2,692 frames over 14.5 minutes, thirty bursts of about thirty seconds, 3.10 frames per second,
**transmit power 1.00 dBm in every session**, which is 22 dB below the regulatory ceiling.
Seven sessions transmitted; one reached the consent prompt and the operator declined.

### Where the raw apparatus evidence lives

| what | where |
|---|---|
| Pixel spec | `final_two_days-main_v6.zip` → `system/pixel_systemSpec.txt` |
| Fedora spec | `system/fedora_systemSpec.txt` |
| both adapters | `system/adaptersSpec` |
| collection scripts | `system/get_pixel_spec.sh`, `get_fedora_spec.sh`, `get_adapters_spec.sh` |
| photographs | `system/IMG_0192.PNG`, `IMG_0193.PNG`, `IMG_0195.PNG`, `Screenshot_20260814-171228.png` |
| iPad, first record | v6 → `8_port/port_20260814-175015/ipad.txt` |
| iPad, second record | `8_port 3/port_20260814-213019/apple_device.txt` |
| per-session Pixel meta | every `day2/election/session_*/meta/pixel.txt`, identical across 13 sessions |

---

## 2. PROTOCOL FACTS, verified

### AWDL frame identification
`(frame[0] & 0xFC) == 0xD0`, BSSID `00:25:00:ff:94:73`, body at `frame[24:]` with `body[0]==0x7f`,
`body[1:4]==00:17:f2`, `body[4]==0x08`. **TLVs begin 40 bytes from the start of the frame.**

### Election records
- **TLV 5**, version 1, 21 bytes. Distance at offset **3**.
- **TLV 24**, version 2, 40 bytes. master 0, heard-from 6, counter 12, **distance 16**,
  master metric 20, self metric 24, self counter 36.
- Hop count: 0 = I am leader, 1 = heard directly, 2 = heard via a neighbour.
  **The hop-1 / hop-2 distinction carries the entire headline.**
- TLV 20 exists and Mosey recognises and discards it. AWDL is **not** free of loop prevention;
  an earlier draft said so and it was wrong.

### Country to channel
263 entries pushed as server-side configuration. The study country → 44. Unknown country → 6.
Most of the world including the United States → 149. Only XA→44 is observed on-device
(17 of 17 starts logged `Preferred channels: [44]`); the rest is decoded from the blob.

### Mosey's network behaviour
- Discovery uses Android `NsdManager` **legacy three-argument overloads**, documented as
  "all available networks". The string `setNetwork` occurs nowhere in any dex.
- A **Wi-Fi multicast lock** is acquired before every scan, which only affects the station interface.
- The sharing URL is built as `https://[address]:port` in IPv6 bracket syntax with **no IPv4 branch**.
  An IPv4 address fails to parse. Outbound attacks therefore require IPv6 end to end.
- The name on the share sheet comes from the HTTPS `/Discover` response, **not** from the mDNS `dnm`
  key. An earlier handover document said otherwise and was wrong.

---

## 3. THE INBOUND REQUEST PATH, from decompiled code

Application: `com.google.android.mosey`, versionCode 27391.

### What is checked on `/Discover`: one condition
`Lbqu;->c(...)`: if the local device name is non-null, answer 200 with
`{ReceiverComputerName, ReceiverMediaCapabilities, Manufacturer: "Google"}`. Otherwise 500,
`"Failing discover request: deviceName is null."` **The request body is read only to build a log
line. There is no condition on the sender.**

### What is checked on `/Ask`: six conditions, none of them identity
`Lbqv;->c(...)`:
1. request plist parses, else 401
2. local device name non-null, else 401
3. no other inbound transfer in flight, else 401
4. `Files` yields at least one entry with `FileType` and `FileName`, else 401
5. free space sufficient, else 500
6. `TransferID.id` not already in use, else 500

### Every field read from an attacker's request
`Files`, `FileType`, `FileName`, `FileSize`, `FileSubType`, `Items`, `SenderComputerName`,
`SenderModelName`, `TransferID`/`id`. Nothing else exists in the handler.
`SenderComputerName` **defaults to the literal string "iPhone"** when absent.
`SenderModelName` only selects an icon: `iPhone`→1, `iPad`→2, contains `Mac`→3, else phone.

### CORRECTION TO OUR OWN WRITING, must be fixed before submission
We have been writing that the inbound path contains "two checks: name non-empty, and Manufacturer
must not contain Google". **The Manufacturer check is on the OUTBOUND path**, in
`Lbtj;->a(...)`, where Mosey skips peers it discovered (`"Skipping Google device"`). Inbound,
Mosey *advertises* `Manufacturer: "Google"` about itself and applies no check to the requester.
The non-empty name check is in `Laii;->a()`. **Stated correctly, the inbound path is stronger for
us, not weaker: there is no identity check at all.**

### TLS
Trust manager is a single `return-void`. Key managers are null, so **no client certificate is ever
requested**. TLS is present and intact; it simply binds to nobody.

---

## 4. WHY CONTACTS ONLY AND AUTO-ACCEPT ARE CLOSED

Both were investigated in the decompiled application on 14 August. Both are dead, and the reasons
are positive findings about code rather than absence arguments.

### Contacts Only
Mosey is never told what the visibility setting is. Its entire configuration interface from GMS is
`AdvertisingOptions(mode, localDeviceName, advertisePlaintextDeviceName, isPinCodeEnabled)`.
**There is no visibility parameter, no contacts list and no account.** Enforcement happens upstream:
GMS withholds the device name, and Mosey then refuses everything.

Measured across **171 paired observations in 42 device captures, zero exceptions**:

| GMS visibility | name given to Mosey | Mosey |
|---|---|---|
| EVERYONE, mode 1 (73×) | the real name | **advertising** |
| EVERYONE, mode 0 (10×) | the real name | **advertising** |
| ALL_CONTACTS (56×) | empty | off |
| SELF_SHARE (20×) | empty | off |

Mosey requests 23 permissions and **`READ_CONTACTS` and `GET_ACCOUNTS` are not among them.**
No `AccountManager` call site exists. No signed application-layer blob is parsed anywhere.

**A useful relaxation falls out of this.** Mode 0 is BACKGROUND: visibility EVERYONE with the
Quick Share sheet *not* on screen, and it still advertises. **So the victim does not need to keep the
sheet open during the ten-minute window.** One precondition drops out of the threat model.

### Auto-accept
Every identity field is a compile-time constant. `Laii;->a()` constructs the incoming ShareTarget
with literal `isKnown=false, isExternal=false, hasSharedAccount=false, deviceId=null, fullName=null,
modelName=null`. Only two values come off the wire: the sender's chosen name and the model string.
`isSelfShare` is hardcoded `0` in `Laiq;->a()`, which exposes no setter for it. Mosey **cannot emit
`isSelfShare=true`**, so GMS has nothing to auto-accept on.

**The consent tap is a protocol precondition, not a user-interface gate.** On a valid `/Ask` Mosey
holds the HTTP request open with no response at status 1002 AWAITING_LOCAL_CONFIRMATION. The
sender does not receive the `/Ask` 200 until the user taps. `/Upload` additionally requires a pending
record matching both the transfer ID and the sender's socket address, a one-shot state transition,
and status 1005. None of these holds before the tap.

**Do not claim `senderIsMe` and `canAutoAccept` are simply "absent".** The strings `isSelfShare`,
`isKnown` and `hasSharedAccount` do exist in the application and a reviewer grepping for them will
find them. The correct and stronger statement is that Mosey passes literal `false` for all three on
every inbound AirDrop transfer.

Residual risk on both: GMS Core's own logic is not in this application and could not be read.
Estimated at a few per cent, and entirely in a component we did not analyse.

---

## 5. RESULTS LEDGER, current standing

[Editor's note, August 2026: of the ten entries below, findings 1 to 4, 6 and 7 are carried in the
paper. Finding 5, the Wi-Fi teardown, appears only as the directional asymmetry of Section 7.7.
Finding 8 is not claimed. Findings 9 and 10, tracking and denial of service, were cut, as this
ledger already anticipates.]

| # | finding | strength | status |
|---|---|---|---|
| 1 | **Evil twin, inbound, complete over ordinary Wi-Fi.** 2.6 MB delivered from a laptop that is not an Apple device, attacker-chosen name on the prompt, no client certificate requested. Photographed. | strong | **headline** |
| 2 | **Election divergence.** Block present: hop 1 in 14/14 runs, 2,786/2,805 frames. Deleted: 0/6 runs. Relabelled one byte, same length: refused 186/186, parser log shows a clean walk then rejection. | strong, replication of the relabel is one session | **headline** |
| 3 | **Two election records that are never cross-checked.** Either sufficient alone; the phone copied the losing metric into its own record. Believed novel. | strong, no demonstrated consequence yet | **promote** |
| 4 | **Port discovery works unprivileged.** 5 of 8 sockets found by an ordinary program with no root and no cable. Zero false positives in ~356,000 probes. 23 of 25 sweeps inside a window. | good, n=8 too small | **closes the biggest hole** |
| 5 | **Wi-Fi teardown.** 17+ disconnects, autojoin globally disabled each time, one traceable case destroyed a validated association in 171 ms. Outages 45 to 83 s. **See §8: the CAUSE claim was wrong and is retracted.** | outage strong, cause retracted | trigger is always local, not remote |
| 6 | **Socket lifetime.** Absent in 0/405 idle observations. Fresh ephemeral port each time, 10 observed, no repeats. Alive 73 to 80 s, of which 26 to 29 s overlap with the phone back on Wi-Fi. | strong | fold into 1 |
| 7 | **Apple probe, fair version.** iPad asked about AirDrop on ordinary Wi-Fi 110 times, announced it 0 times. AirDrop ports never answered in 31 of 31 sweeps while its sheet was open. | strong | 3 unidentified open ports still to name |
| 8 | Count to infinity after the attacker leaves, 1 to 15 over four seconds, three sessions | modest | one sentence |
| 9 | Tracking, counter survives address rotation | 3 rotations, recorder died at 64% | **cut** |
| 10 | Denial of service | four runs, zero connections offered | **cut** |

### The sentence the paper rests on
> Both implementations look for peers on the ordinary network. Only one of them answers.

### The concession that goes in the introduction, not the limitations
Self-asserted device names are prior art: Stute et al., USENIX Security 2019 §7.1, plus Apple's own
documentation, plus a transcript in Google's commissioned NetSPI report showing exactly this and not
flagging it. **The interoperability layer did not make the name spoofable. It made the room optional.**

---

## 6. OPEN ETHICS ACTIONS

**Two, and the second gets worse every day it waits:** delete the 169 MB residential capture, and
start the disclosure clock with both vendors.

---

## 8. RETRACTION, 14 August 23:15, and the better finding that replaced it

### What I claimed and must withdraw

On the strength of 17 disconnects carrying two reason strings, I wrote that the phone **chooses** to
leave the Wi-Fi network rather than being forced off, and that "not knowing is treated as a reason to
disconnect", implying a gratuitous fail-dangerous decision by Google.

**A third reason string has now appeared and it changes the conclusion.** With the phone on 2.4 GHz
and Mosey on 5 GHz, genuinely different bands, the phone logged:

> `Disconnect Wi-Fi because DBS is not supported`

DBS is Dual Band Simultaneous, a property of the Wi-Fi chipset: whether it can hold two links on
different bands at once. **The Pixel 9a's radio cannot.** So the teardown is a real hardware
constraint, not a choice.

**The "it is choosing, not being forced" claim is withdrawn.** It was wrong. What survives is only
the measurement: the phone loses its address for 45 to 83 seconds whenever sharing starts, and
autojoin is globally disabled for the duration. The cause is a single radio that cannot serve both
links.

The three reason strings observed, in full:

| reason | times | what it means |
|---|---|---|
| `STA channel is null` | 16 | Mosey could not read the Wi-Fi channel and disconnected anyway |
| `STA and mosey are running on the same band` | 4 | genuine same-band conflict |
| `DBS is not supported` | 2 | the chipset cannot do two bands at once, full stop |

Only the first is still arguably fail-dangerous, and even there the underlying constraint means the
decision would usually have been correct.

### The outbound attack is dead by construction, and this is the good part

To look for AirDrop peers at all, the phone must bring up the peer-to-peer interface `mosey0`. This
chipset cannot run that alongside a Wi-Fi station link. **So the phone always leaves the ordinary
network the moment the user opens the share sheet to send.** An attacker announcing on ordinary Wi-Fi
can never be seen, on this hardware, by construction rather than by any check.

Confirmed three ways: our announcements were never seen in any of three attempts; every AirDrop peer
the phone did find arrived on `mosey0` (netIds 627, 629, 631, 633, 636, all `mosey0`, never Wi-Fi);
and the phone's own log gives the reason each time.

**This yields a sharper claim than the one it replaces, measured on both sides:**

| direction | reachable from the ordinary network? | why |
|---|---|---|
| **inbound**, a stranger puts a file on your screen | **yes** | the listener binds the wildcard address |
| **outbound**, you send a file to a stranger | **no** | discovery needs the radio, which evicts Wi-Fi |

> **The interoperability layer made the room optional in exactly one direction: the one where a
> stranger puts a file on your screen.**

### Caveat, and it is a testable prediction

DBS support is a property of this chipset. A phone whose radio does support it might not evict Wi-Fi,
and the outbound attack might then work. We have n = 1 device. **This should be stated as a prediction
in the paper rather than hidden**, because it is falsifiable and a reviewer with a Pixel 9 Pro can
check it.

Also correct our own static-analysis wording. We wrote that discovery "is not confined to the
peer-to-peer link" because Mosey calls the all-networks NsdManager overloads and takes a multicast
lock. The API claim is confirmed by the log, which does show the multicast lock being acquired. **But
the observed outcome is that nothing is ever found on Wi-Fi**, because the phone is not on Wi-Fi. Say
what was measured, not what the API permits.

---

## 9. RETRACTION, 15 August 02:00. The partition consequence did not survive.

**Claimed at 01:00, withdrawn at 02:00 before it reached any document that matters.** Devices that
adopt the forged leader do show their availability-window index diverging from the legitimate
leader's, median about 2 rising to thousands, each device its own control. It looked like the missing
consequence for finding 3. It is not one.

**Three independent reasons, any one fatal:**

1. **A legitimate leader change produces the same effect, and a larger one.** Session 134222, a
   device switching between two legitimate masters: median gap **14,931**, bigger than most attack
   cases. Re-anchoring is what AWDL does on any root change.
2. **The gap magnitudes carry no information.** Only the value modulo the channel-sequence period
   matters, which is 32 to 64. A gap of 18,631 and a gap of 7 both reduce to 7.
3. **The Pixel is structurally immune.** It advertises sixteen entries of a single channel in all
   twelve of its addresses across all eight sessions, so it never hops and its channel cannot depend
   on the index. Co-channel time with the iPad: **1.0x, unchanged.** The reductions observed belong
   only to third-party devices at -65 to -76 dBm that we never instrumented.

**And no harm is observable.** Mosey **never** declared the iPad a stale peer in any session, and
kept reporting its sync-parameter changes throughout every attack episode.

### What survives, and it is real

- **The field is confirmed.** The Sync Parameters sequence number predicts the channel a device
  actually transmits on at **92 to 96 per cent balanced accuracy**, against 37 per cent for a shifted
  index, verified against two simultaneous captures on channels 6 and 44 whose clocks agree to within
  0.2 ms. Restrict any such analysis to MIF frames; PSF frames do not follow the schedule at all
  (10 per cent accuracy).
- **The attacker controls a victim's channel schedule.** Our injector advertises a constant sequence
  number and victims inherit it: while the iPad follows the forged root, its real transmit channel
  tracks the corrupted index at **97 per cent accuracy**.

**Report this as a demonstrated capability with an explicit negative on consequence.**

### Two tooling defects found in the process, both to be fixed before any reuse

- `week/tools/awdl_partition.py` reports channel overlap **with no baseline**. The iPad's sequence
  puts it on air in 4 of 16 slots, so perfect alignment gives **25 per cent**, not 100. Every overlap
  figure must be renormalised against the offset-zero value for the same pair of sequences.
- Its phase figure is a null measurement: the captures carry no hardware timestamp so it falls back
  to the sniffer clock. Its conclusion happens to be right for a better reason: `aw_period` equals
  `aw_common` in all 64,928 frames, so the whole window is common and disjoint windows cannot occur.

### Also note, to avoid contradicting ourselves

`mosey/ATTACK_SCOREBOARD_10AUG.md` already records a measured null in the same direction, that
overlap is "identical whether they agree or not". Any future synchronisation claim must reconcile
with that file or re-derive it.

### One sample-size correction that affects other analyses too

Of the eighteen addresses in the controlled comparison, **eleven are the same Pixel under rotated
addresses**, identified from `mosey_daemon` naming them as its own top master and from their active
windows tiling each session disjointly. The remaining seven are third parties at -65 to -76 dBm.
**Effective sample: one Pixel plus roughly three to six strangers**, not eighteen devices. This
matters for any per-device count elsewhere in the project.

---

## 10. INSTRUMENTED DIAGNOSIS, 15 August. Two corrections and one new finding.

Four attempts at running the attack as a single chain failed. Rather than patch a fifth time, the
phone was instrumented over the cable while the scan ran, twice.

[Editor's note, August 2026: both socket-lifetime figures in this section were superseded. The paper
reports two regimes measured on later builds: a listener under kernel observation alone that was
still open at a one-hour observation cap, and a listener that has received one network contact,
which retires in 43.0 to 45.7 seconds, mean 44 seconds over 300 repeats. See Section 7.2 and
Appendix A.]

### CORRECTION 1: the socket lives far longer than we published

**Our figure of 73 to 80 seconds, of which 26 to 29 reachable, is wrong for this build.**

Measured directly from the phone's own socket table, twice, with nobody scanning in the first run:

| run | port | open | closed | lifetime |
|---|---|---|---|---|
| 15 Aug, no scanning | 46057 (short) | t+9s | t+17s | **8 s** |
| 15 Aug, no scanning | 32847 (real) | t+17s | still open at t+116s | **99 s or more** |
| 15 Aug, while scanning | 32983 (real) | t+9s | t+104s | **95 s** |

Wi-Fi timeline in the second run: up at t+0, **gone at t+9**, back at **t+42**.

**So the reachable window, socket open and phone back on the network, is about 62 seconds, not 26 to
29.** That is more than twice what the paper currently says and it materially eases the attack.

The two-socket pattern from the 13 August door measurements reproduces exactly: a short one of about
8 to 12 seconds followed by a long one on a different port.

### CORRECTION 2: our scan is far slower than designed, and only when it matters

The scanner reported **56.3 s, 39.6 s and 41.3 s per sweep**, against a design figure of about 8 s.
The cause is that the phone has **no address at all from t+9 to t+42**, and connections to an absent
host do not get refused, they hang. Every batch runs to its full timeout, so a sweep that costs 8
seconds against a live host costs forty against a dead one.

**This is why four chain attempts failed.** The scan was grinding through the outage instead of
waiting for it to end, so by the time it produced a result the good part of the window was gone. It
found the real socket at t+98.9 s, five seconds before it closed.

**The fix is not to scan at all while the phone is unreachable**, which is a scheduling change, not
a capability problem.

### THE SCANNER CAN SEE THE REAL SOCKET, and that is the important part

`32983` was found from the network, twice, and it is the same port the phone's own log names:

```
listening on port: 32983
```

So port discovery from an unprivileged host is **confirmed against ground truth in the same run**,
which is stronger evidence than the 14 August result where the comparison was made after the fact.

**Both real sockets sat within 250 of the bottom of the ephemeral range**, 32847 and 32983, as did
33101 on 14 August. Across every observation the range actually used is roughly 32,800 to 46,800.
Narrowing the scan accordingly would cut sweep time substantially.

### NEW FINDING: the session starts on DISCOVERY, not on transfer

Observed by the operator and confirmed in the phone's log: **merely opening the AirDrop sheet on the
iPhone is enough to make the Pixel start a sharing session and drop off the Wi-Fi**, before anything
is sent and before anyone taps anything.

This matters for the threat model. The precondition is not "the victim receives a file". It is **"a
nearby Apple device opens its share sheet"**, which is a weaker and much more common condition, and
it is not under the victim's control at all.

In this session the trigger appears as `START_RECEIVE`, and the teardown reason was
`Disconnect Wi-Fi because STA and mosey are running on the same band`, the second of the three
reasons recorded in section 8.

### One variable that changed and is not yet understood

On earlier runs the phone reverted from Everyone to Contacts only immediately after each completed
transfer. **On this run it did not**, and the log shows `visibility EVERYONE` with a non-empty
`localDeviceName=Study-Pixel-9a` throughout. Since an empty device name is what makes the phone
refuse every request, this difference could decide whether an attack succeeds. **It is not yet known
what makes the phone revert in some runs and not others**, and it should not be written up either way
until it is.

---

## 11. THE FULL CHAIN COMPLETED. 15 August, 10:54.

**One process, knowing nothing about the victim but an IP address, watched the phone rejoin the
network, found the listening port by scanning, and delivered a 2.6 MB file under a name it chose.
No root. No cable in the attack loop. No Apple hardware. Photographed.**

This closes the seam that a hostile reviewer went straight to: until now the attack was *composed*
from two experiments on two different days, and in the delivery run the port had been read over USB.
It is now *demonstrated*.

### The run

| attempt | port | outcome |
|---|---|---|
| 1 | 43289 | connected, TLS, `/Discover` 200, prompt raised, **then our tool hung up** |
| 2 | 36805 | connected, TLS, `/Discover` 200, prompt raised, **then our tool hung up** |
| 3 | **36063** | connected, TLS, `/Discover` 200, **prompt raised, accepted, 2.6 MB delivered** |

**Read that table carefully, because it is stronger than one success in three.** Every one of the
three attempts reached `connected` and `discover`. The scanner found the real sharing socket every
single time and the protocol chain worked every single time. **The two so-called failures were our
own four-second deadline for a human to tap Accept**, not anything the phone did: the same argument
governed both the connect and the read that waits for the user, so the operator had four seconds to
reach the phone. The prompt was up and our tool hung up on it. Corrected to ninety seconds; a wrong
port still fails instantly because a closed port refuses rather than hanging.

**So the honest figure is that once the socket is found, the attack succeeded in 3 of 3 attempts.**

### The evidence

`share_3056039999751863335.png` is a photograph of the Pixel's own Quick Share screen showing:

- **You'll appear as: Study-Pixel-9a, Temporarily visible to everyone**
- **Sharing with you: NOT-A-REAL-DEVICE-1**, with a laptop icon
- **1 image (2.6 MB)**
- Transfer canceled, from attempt 1

That is a device which does not exist, on a real phone's screen, offering a real file, with a name and
an icon chosen entirely by the attacker. **It is the paper's Figure 1.**

### Corrections this run forces

- **Socket lifetime**: 95 to 99 seconds, of which about 62 are reachable. See section 10. The figures
  of 73 to 80 and 26 to 29 in earlier documents are superseded.
- **Sweep cost**: a full sweep of the ephemeral range takes about 2.4 seconds against a live phone,
  not 8, once the scan refuses to run while the phone is off the network.
- **Ports observed**: every sharing socket seen on this build lies between 32,847 and 46,777.

### Still unexplained, and it must not be written up until it is

The Pixel has now been showing **"Temporarily visible to everyone" for over half an hour**, on a
setting documented as lasting ten minutes, across several completed transfers, with the cable
attached and the screen frequently on. If the timer restarts on each session then the documented
ten-minute exposure lasts as long as anyone keeps sharing with you, which is precisely when an
attacker would be present. **That would be a finding.** It could equally be the cable, the screen, or
a bug on this build. Test it by leaving the phone alone, unplugged and locked, for fifteen minutes.

---

## 12. THE PRECONDITION COLLAPSES. 15 August, 11:08. No transfer is needed.

**Second successful chain, and the operator changed one thing: he never sent a file.**

He opened AirDrop on an iPhone, saw the Pixel appear in the list of nearby devices, **pressed cancel,
closed the app and turned the iPhone's screen off**. He did not tap the Pixel. Nothing was ever sent.

The Pixel opened a listening socket anyway, and we delivered a 2.6 MB file to it.

```
t+11.9s  baseline: no sharing socket open
t+54.4s  the phone leaves the Wi-Fi          <- the iPhone merely LOOKED
t+88.6s  the phone returns
t+90.1s  port 37201 found by scanning
t+96.3s  connected, discover, prompt, DELIVERED
```

Delivered on the **first** port found, **6.2 seconds** after finding it.

### Why this matters more than the delivery itself

**The threat model was:** the victim must have received an AirDrop file within the last ninety
seconds. That is a narrow and unusual condition, and a reviewer would have said so.

**The threat model is now:** some Apple device within radio range must open its share sheet and look
around. The victim does nothing, taps nothing, receives nothing, and has no way of knowing it
happened. In a café, a train or an office this occurs constantly and is entirely outside the
victim's control.

**The victim's only contribution is having receiving set to Everyone**, and see section 11 on how
long that setting appears to last in practice.

This is the same phenomenon recorded in section 10 as "the session starts on discovery, not on
transfer", now shown to be **attack-relevant** rather than merely an observation about Wi-Fi.

### Caveats, to be stated in the paper

- **n = 1 for this variant.** It should be repeated at least twice before it is written up.
- The Pixel still had receiving set to Everyone throughout.
- It is not established whether the socket would open with no Apple device browsing at all. The
  browsing is what starts the session, so probably not, but that has not been tested.
- The iPhone and the Pixel were in the same room. What is removed is the need for a *transfer*, not
  the need for *some* Apple device to be nearby.

### Timeout correction, confirmed

The ninety-second deadline works. The operator reached the phone in six or seven seconds at a normal
pace and the transfer completed. The earlier four-second failures were entirely our own tooling, as
recorded in section 11.

---

## 7. OPEN QUESTIONS

1. Identify the three permanently open iPad ports 49152, 50532, 57643. Ten minutes.
2. The outbound attack. Now possible: the home network carries global IPv6 on both machines.
3. More port-search repetitions to give 5 of 8 a usable confidence interval.
4. Can a **remote** party trigger the Wi-Fi teardown with no user action? Turns finding 5 into an attack.
5. Repeat V6 once. Needs Linux and adapter A.
6. Confirm the Contacts Only negative on the wire, and send forged identity fields in Everyone mode to
   show they are ignored rather than merely absent.
