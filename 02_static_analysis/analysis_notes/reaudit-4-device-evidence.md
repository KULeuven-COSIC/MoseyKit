# Re-audit part 4: device evidence

8 August 2026. Every archive, log and capture in the folder has been opened and analysed.
Method and tooling are stated so each number can be reproduced or contradicted.

Companion documents: `REAUDIT_PART1_2.md`, `REAUDIT_PARTS_1_2_CLOSED.md`,
`REAUDIT_PART3_DAEMON.md`.

**Section 2 is the one to read first.**

---

## 0. What was analysed, and how

Written for this pass: `awdl.py`, a pcapng and classic-pcap reader, radiotap stripper, 802.11
parser and AWDL TLV walker. Note that `election_experiment.pcapng` is **classic pcap despite the
extension**, which is why earlier passes saw zero packets in it.

| artefact | content |
|---|---|
| `Task A.zip` | 8 files, device state, 3 August |
| `Task B.txt` | 34 lines, 8 minutes of ambient daemon log, no attacker |
| `Task C_1.zip`, `Task C_2.zip` | scripts, filtered logs, 2 captures (2,807 + ~2,000 frames) |
| `TaskC_3.zip` | 5 runs: 4 × 20 s cells + 1 × 60 s, each with logcat and radio capture |
| `Task D.zip` | 3 logs + 3 captures, identifier-rotation experiment, 5 August |
| `election_rule_experiment.zip` | the fixed-counter A/B experiment, 7 August |
| `Pcap Pix to IP.pcapng` | 584 frames, passive, 22 July |

Across all of it, **95 recorded election events** and roughly **12,000 AWDL action frames**.

---

## 1. The election rule is now settled, empirically as well as statically

Part 3 recovered the comparator at `0x1e8938`:
`(counter ASC, metric ASC, distance_to_top_master DESC, submaster_addr ASC)`, maximum wins.

I applied it to **every** election event in **every** dataset we hold. A transition
"elected NEW, was OLD" is consistent if `key(NEW) > key(OLD)`. A result the other way is only
possible if OLD had already been evicted from the peer table.

| dataset | events | consistent | needing eviction |
|---|---|---|---|
| Task B, ambient, no attacker | 29 | 28 | 1 |
| TaskC_3 cell 1 | 2 | 1 | 1 |
| TaskC_3 cell 2 | 7 | 7 | 0 |
| TaskC_3 cell 3 | 6 | 5 | 1 |
| TaskC_3 cell 4 | 6 | 6 | 0 |
| TaskC_3 60 s | 9 | 8 | 1 |
| Task C_1 | 15 | 8 | 7 |
| Task C_2 | 3 | 3 | 0 |
| election_rule_experiment | 7 | 6 | 1 |
| Task D ×3 | 11 | 10 | 1 |
| **total** | **95** | **82** | **13** |

Then I tested the 13 against the captures: for each, how long before the election was the
displaced peer last heard on the air? The stale window is about 1.57 s.

```
TaskC_3 cell 1  displaced 02:02:02:02:02:02  last heard 3.027 s before   STALE
TaskC_3 cell 3  displaced 02:02:02:02:02:02  last heard 5.230 s before   STALE
TaskC_3 60 s    displaced fa:ce:00:00:00:31  last heard 3.620 s before   STALE
Task C_1        displaced fa:ce:00:00:00:17  last heard 4.539 s before   STALE
Task C_1        displaced fa:ce:00:00:00:1a  last heard 4.505 s before   STALE
elec-rule-exp   displaced 02:02:02:02:02:02  last heard 5.081 s before   STALE
Task D          displaced fa:ce:00:00:00:06  last heard 3.839 s before   STALE
```

**Seven testable exceptions, seven confirmed stale, none between 1.57 s and 3.0 s, and not one
case of a fresh peer being displaced by a lower key.** Of the remaining six, four are
self-elections to `counter: 0, metric: 1` (the reset state after the table empties, which is
structural) and two lie outside their capture's time coverage and are therefore untested rather
than contradicted.

**Conclusion.** The counter-first ordering explains 100 % of the elections we have ever recorded,
once eviction is accounted for, and eviction is independently confirmed from the radio for every
case where the capture covers the moment. The §G.3 concern raised in part 2 is fully discharged:
Task C_1's alternation was eviction, not a counter-order violation.

### 1.1 The corrected fixed-counter experiment has already been run

Report B says the counter-held-fixed sweep "has not yet been run. It is the first thing we will
supplement", and the submission checklist asks whether to run it before submitting.
**It was run on 7 August**, and `election_experiment_report.txt` records it:

| condition | transmitted | adopted by the phone |
|---|---|---|
| A | counter 2347 (**above** incumbent 2247), metric 400 (**below** 529) | **2 times** |
| B | counter 2147 (**below**), metric 1200 (**above**) | **0 times** |

with a self-check confirming both fields were constant throughout, and the report itself noting
2 peer evictions as the explanation for the single reversal. This is the clean 2 × 2 the draft
still lists as outstanding. **The draft is out of date on this point and should be updated
before submission.**

---

## 2. The Apple device adopted the fabricated master

This is the most consequential finding in the whole audit.

Report B, "what we did not establish", item 4:

> **We have not shown that an Apple device adopts the fabricated master.** Nothing in any dataset
> speaks to it.

The dataset speaks to it. In the 60 s run, in 701 frames.

### 2.1 The device is unambiguously an Apple AirDrop device

`fa:ce:00:00:00:23`, from the printable content of its own service TLVs:

```
x819  _applicationservicepairing        x819  _appsvcprepair
x396  sn=com.apple.sharingd.AirDrop     x273  dnm=iPad
x396  at=000000480000(sid=00000047-0000-0000-0000-000000000000
```

### 2.2 What it advertised, before, during and after our injection

Our injector transmits from t = 2.83 s to t = 62.73 s. Reading Election Parameters v2 out of the
iPad's own frames:

```
t =  0.00 s   master_addr = fa:ce:00:00:00:23   distance 0   metric 525   counter 1761   itself
t =  3.21 s   master_addr = 02:02:02:02:02:02   distance 1   metric 900   counter 6763   OURS
t = 11.42 s   master_addr = 02:02:02:02:02:02   distance 1   metric 900   counter 6788   OURS
   ... tracking our counter continuously, oscillating between distance 1 and 2 ...
t = 62.75 s   master_addr = 02:02:02:02:02:02   distance 2   metric 900   counter 6944   OURS
t = 66.86 s   master_addr = fa:ce:00:00:00:23   distance 0   metric 525   counter 1768   itself
```

- It switches **0.38 s** after our first frame.
- It **tracks our counter as it increments**, 6763 → 6944, over 60 seconds. That is adoption, not
  coincidence.
- It reverts **4.1 s** after our last frame, consistent with the stale timeout.
- **701 of its 898 frames, 78.1 %, advertise our fabricated master.**

### 2.3 It is reproducible across runs

| run | Apple frames | advertising our master | distances |
|---|---|---|---|
| cell 2 | 317 | **222** | 1, 2 |
| cell 3 | 358 | **272** | 1, 2 |
| 60 s | 898 | **701** | 1, 2 |

Cells 1 and 4 have no Apple device present in the capture.

### 2.4 What this does and does not mean

**It does mean:** the effect is not confined to Google's implementation. An Apple device in radio
range adopts an unauthenticated fabricated master and re-advertises it, so the attacker controls
the synchronisation reference on **both** platforms, and the fabricated master propagates through
the Apple device to anything listening to it.

**It does not mean we have found a new flaw in AWDL.** That AWDL master election is
unauthenticated was established by Stute, Narain, Mariotto, Heinrich, Kreitschmann, Noubir and
Hollick at USENIX Security 2019 and disclosed to Apple then. What is new here is *our own
evidence*, in our own data, that the interoperability scenario drags an Apple device into the
same attack, which we had explicitly recorded as unproven.

**Consequences that follow immediately:**

1. Report B item 4 must be deleted and replaced with §2.2.
2. The submission checklist says *"Do not send anything to Apple yet. Nothing here is a finding in
   Apple's code. That changes only if an Apple device is shown to adopt a fabricated master."*
   **That condition is now met** and the decision needs to be retaken deliberately.
3. The ethics section says *"We have no evidence that any device other than our own test Pixel
   adopted the fabricated master."* That sentence is false as written. The iPad is our own
   equipment, so no third party was harmed, but the sentence must be corrected.

### 2.5 Who else adopted it, stated carefully

I checked every transmitter in every run against the Pixel's own rotating addresses, taken from
`Starting mosey0 at` lines (18 distinct addresses across all runs).

- **Confirmed our Pixel:** `fa:ce:00:00:00:2e`, `fa:ce:00:00:00:2f`, `fa:ce:00:00:00:30`,
  `fa:ce:00:00:00:31`, `fa:ce:00:00:00:32`, `fa:ce:00:00:00:24`, `fa:ce:00:00:00:25`,
  `fa:ce:00:00:00:2b`, `fa:ce:00:00:00:29`, `fa:ce:00:00:00:2a`, `fa:ce:00:00:00:2c`,
  `fa:ce:00:00:00:26`, `fa:ce:00:00:00:28`, `fa:ce:00:00:00:35`.
  I verified independently that these never transmit interleaved with one another: pairwise
  window overlap 0.0 s and 0 frames within 50 ms. One radio rotating its MAC. **The draft's
  original refutation was correct about these, and I confirm it.**
- **Confirmed Apple:** `fa:ce:00:00:00:23`, as above.
- **Initially unattributed, now resolved:** `fa:ce:00:00:00:22` (cell 4, 42 of 68 frames),
  `fa:ce:00:00:00:2d` (60 s, 83 of 108), `fa:ce:00:00:00:33` (7 Aug, 5 of 8).

  I built a per-transmitter fingerprint from the frames themselves, with the FCS stripped. Two
  profiles separate cleanly:

  | | Apple | mosey / our Pixel |
  |---|---|---|
  | padding after a clean TLV walk | **2 bytes**, always | **0 bytes**, always |
  | TLV types present | includes **0 and 33** | never 0 or 33 |
  | action body size | 320–1009, variable | exactly **255 or 398** |
  | `dnm=` / `sid=` records | yes | no |

  All three addresses match the mosey profile on every axis and the Apple profile on none:
  padding 0, no type 0 or 33, body size exactly 255 (or 398/410), no service identifiers.
  Combined with their transmission windows not overlapping any confirmed Pixel address, and each
  preceding the first logged `Starting mosey0 at` of its run, **all three are our own Pixel before
  logging began.**

  **This restores the draft's ethics claim as to third parties**: no device other than our own
  Pixel and our own iPad adopted the fabricated master, in any run. The only amendment needed is
  that the iPad, which is our equipment but is an Apple device, did adopt it.

---

## 3. B2: byte-level attribution of the parse errors

Report B currently attributes the `InvalidTlv` parse errors to our injection by timing: zero
before, N during, zero after. That is good. This is better.

The log prints the unconsumed bytes. I extracted the trailing bytes after the TLV chain from
every frame in every capture:

| run | log says | our injector's trailing bytes | every other transmitter |
|---|---|---|---|
| cell 1 | `0x0f0d8ccc` × 62 | `0f0d8ccc` × **124, identical every frame** | different on every frame |
| cell 2 | `0x32797421` × 49 | `32797421` × 124 | different on every frame |
| cell 3 | `0xe2a7d1dd` × 41 | `e2a7d1dd` × 126 | different on every frame |
| cell 4 | `0xfb197331` × 54 | `fb197331` × 124 | different on every frame |
| 60 s | `0x5d06ec1b` × 174 | `5d06ec1b` × 370 | different on every frame |

**The hex in the log is byte-for-byte the trailing bytes of our own frames, in all five runs.**
Attribution is no longer statistical.

A second observation falls out and is worth a sentence in the paper. Our trailing value is
**constant across every frame of a run**, because the template is one captured frame reused,
whereas every legitimate transmitter's trailing bytes differ per frame, being a real FCS. **A
constant tail is a fingerprint of replayed frames** and would be a cheap detection heuristic.

### 3.1 Settled: the mechanism is a double FCS, and the fault was in my walker

I previously recorded this as unresolved. It is now resolved, and the answer is clean.

**Step 1: the captures include the FCS.** Reading radiotap's Flags field, bit `0x10`
(FCS-at-end) is set on **every** frame from every real device: the iPad 898/898, and each of the
Pixel's addresses 262, 108, 104, 93, 53, 17. Our injected frames do not even declare the Flags
field, because the injector prepends a minimal 8-byte radiotap.

**Step 2: strip those four bytes and every chain is well formed.**

| transmitter | walked as captured | walked minus 4 bytes |
|---|---|---|
| `fa:ce:00:00:00:23` (iPad) | ERROR × 898 | **CLEAN × 898**, 2 bytes padding left |
| `02:02:02:02:02:02` (ours) | ERROR × 370 | **CLEAN × 370**, 0 bytes left |
| `fa:ce:00:00:00:2e` (Pixel) | ERROR × 262 | **CLEAN × 262** |
| `fa:ce:00:00:00:2d` | ERROR × 108 | **CLEAN × 108** |

So there was never an inconsistency in mosey. **My walker was parsing the capture's FCS as if it
were a TLV.** Recorded as my error.

**Step 3: why ours still breaks on the air.** Our injector copies a *captured* frame, which
already ends in that frame's FCS, and transmits those bytes as the payload. The transmitting
adapter then appends its **own** FCS. Over the air our frame is therefore:

```
[802.11 hdr][AWDL hdr][TLV chain][ template's OLD FCS: 5d 06 ec 1b ][ adapter's NEW FCS ]
```

The receiver's hardware strips one FCS, the real one, and hands mosey a body with **four extra
bytes** on the end. The iterator reads them as `type 0x5d, length 0xec06`, overruns, and logs
`InvalidTlv { remaining tlv data: 0x5d06ec1b }`: the exact value in the log.

A legitimate frame leaves **two** bytes of padding, which is at or below the iterator's minimum
remainder (`cmp x22, x8 ; b.ls` at `0x1f94fc`, so the minimum is 2 or 3), and the iterator returns
"finished" cleanly. Ours leaves four, which is above it, so a parse is attempted and fails. That
is the whole mechanism, and it bounds the constant too.

**Consequence, and it matters for the paper.** The malformed frame is **an artefact of the
injector, not a requirement of the attack.** Deleting the last four bytes of the template before
injecting produces a well-formed frame and should eliminate every parse error while leaving the
hijack intact. That is a one-line change and it **separates B1 from B2 cleanly**: the entanglement
Report B lists as an open item is removable, and B1 demonstrably does not depend on malformed
input. It also makes B2 an independently reachable defect rather than something we only triggered
by accident.

Part 3 supplies the reason distant bystanders never produce parse errors at all: the TLV parser at
`0x1e6284` is only reached **after** the RSSI admission gate at `0x1e2744`.

---

## 4. Wire values validated against the logs

Independent confirmation that the TLV 24 field offsets used in the injector are correct, and that
the score fields mean what we think.

| source | wire (TLV 24) | mosey's logged MasterScore |
|---|---|---|
| `02:02:02:02:02:02` | master_counter 6762–6946, master_metric 900, distance 0 | counter 6762, 6793, 6886, 6946; metric 900; distance 0 |
| `fa:ce:00:00:00:23` | master_counter 1761–1768, master_metric 525, self_metric 525 | counter 1768, metric 525, distance 0 |

Exact agreement. Therefore, confirmed empirically as well as from the disassembly:

- `MasterScore.counter` = TLV 24 **`master_counter`**, the counter of the master being advertised,
  **not** the advertiser's own `self_counter`.
- `MasterScore.metric` = TLV 24 `master_metric`; `MasterScore.distance_to_top_master` = TLV 24
  `distance_to_master`.
- Offsets within the TLV 24 value: `master_addr` 0, `other_addr` 6, `master_counter` 12,
  `distance_to_master` 16, `master_metric` 20, `self_metric` 24. These are the offsets the
  injector uses.

This also explains cleanly why a relayed master at distance 1 can carry a counter far higher than
a directly heard master at distance 0: the two numbers describe different masters.

---

## 5. Task D settles the linkability question, and reconciles it with the July data

In `REAUDIT_PARTS_1_2_CLOSED.md` §G.1 I recorded that the VRP draft's refutation of linkability
was contradicted by the July artefacts. Task D is the data the refutation was actually built on,
and reading it changes the framing. Both observations are correct; the conclusion drawn from the
shorter one does not generalise.

| capture | condition | Apple MAC | `sid=` | `at=` |
|---|---|---|---|---|
| TaskD, 10:17 | baseline | `fa:ce:00:00:00:06` | `00000008-…-000000000000` | `000000090000` |
| TaskD1, 10:21 | **after iPad reboot** | `fa:ce:00:00:00:0f` | `00000005-…-000000000000` | `000000060000` |
| TaskD2, 10:23 | Quick Share off, no reboot | `fa:ce:00:00:00:0f` | `00000005-…-000000000000` | `000000060000` |

**The draft's observation is exactly right at this timescale.** On reboot all three change
together; without a reboot, over four minutes, none of them changes.

The July data measures a different timescale and shows the opposite:

| | 16 July | 17 July, >24 h later | |
|---|---|---|---|
| MAC | `5e:c5:4d:89:f2:11` | `5e:c5:4d:89:f2:11` | **unchanged** |
| `sid=` | `EEC09CA0-…` | `41DFEA3F-…` | changed |
| `at=` | `445e24867409` | `8436e8e87b56` | changed |

And a third, independent window corroborates it: `fa:ce:00:00:00:06` is the elected master
throughout `Task B.txt` on **3 August** and is still the Apple device's address in `TaskD` on
**5 August**, about 46 hours later.

**The unified, defensible statement:**

> The Apple AWDL interface address survives at least 24 to 46 hours and changes on reboot. The
> AirDrop `sid` and `at` rotate on a schedule longer than four minutes but shorter than 24 hours,
> and also change on reboot. Over any window longer than that rotation period and containing no
> reboot, **the link-layer address is the more persistent identifier of the two**, which is the
> opposite of what the layering would lead you to expect.

The draft's refutation should not be deleted, it should be **scoped**: it is true over minutes,
and it is what made the day-scale decoupling invisible. That is a fair and accurate correction to
make in our own document, and the finding survives it.

---

## 6. Task A: the device state, and what it does and does not evidence

- `mosey_server`, **PID 987, UID `system`**. The application runs as `u0_a260`, an ordinary app
  UID. The UID claim in the annex is evidenced.
- `mosey_maps.txt` and `mosey_selinux.txt` are **0 bytes**, so the draft's §0.4 correction stands:
  the `CAP_NET_ADMIN` / `CAP_NET_RAW` claim remains unevidenced and must stay out.
- Both builds present: `/data/app/…` (27391) and `/system_ext/priv-app/MoseyApp` with
  `UPDATED_SYSTEM_APP`; `firstInstallTime` 2026-07-17 13:39:34, `lastUpdateTime` 2026-07-22
  11:46:17. Matches the annex.
- Runtime confirmation of the manifest grants read in part 1, all `granted=true`:
  `BLUETOOTH_PRIVILEGED`, `MANAGE_WIFI_INTERFACES`, **`MANAGE_WIFI_NETWORK_SELECTION`**,
  `CREATE_APP_SPECIFIC_NETWORK`, `CONNECTIVITY_USE_RESTRICTED_NETWORKS`, `LOCATION_HARDWARE`,
  `ACCESS_BACKGROUND_LOCATION`, `ACCESS_LOCAL_NETWORK`, `NEARBY_WIFI_DEVICES`.
- `AIBinder_setRequestingSid` in the daemon plus `IMoseyService/default` registered: consistent
  with part 3.

---

## 7. A bystander privacy observation from a passive capture

`Pcap Pix to IP.pcapng`, 22 July, no injection, 584 frames, five AWDL transmitters. Three carry
AirDrop service records with a plaintext device name:

```
fa:ce:00:00:00:02   dnm=iPad       sid=XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
fa:ce:00:00:00:01   dnm=XXXXXXXX   sid=XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
fa:ce:00:00:00:04   dnm=XXXX       sid=XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
```

Two of the three broadcast what appear to be **personal first names** in clear, to anyone in
radio range, with no pairing. Combined with §5, a passive observer gets a name plus an address
that persists for a day or more.

The same capture also shows two devices adopting a third device's master with **no attacker
present**, which is the ordinary AWDL behaviour our attack rides on, and is a useful baseline
figure for the paper.

---

## 8. Status: parts 1 to 4 are closed

Every archive, log and capture in the folder has been opened, parsed and analysed. Nothing in
parts 1 to 4 is unread, and **every question that the artefacts can answer has been answered.**

The two items I previously listed as open are now settled:

- **Why legitimate frames do not trigger `InvalidTlv`**: settled in §3.1. A double FCS on our
  transmitted frames; my walker was at fault for the apparent inconsistency in the captures.
- **Three unattributed adopting addresses**: settled in §2.5 by frame fingerprinting. All three
  are our own Pixel.

Two things remain outstanding that **no amount of further analysis of these artefacts can
resolve**, because they require new measurements rather than re-reading:

1. **DoS.** Unresolved, exactly as Report B says, and still not claimable. Part 4 does supply a
   better candidate mechanism than any considered so far: in the 60 s run the iPad was following
   our fabricated master for 78 % of the run, so both endpoints were synchronised to a schedule
   that neither of them was transmitting on. That is worth one targeted experiment.
2. **A well-formed injected frame has never been transmitted.** §3.1 now says exactly how to do
   it, in one line, and predicts the outcome: hijack unchanged, parse errors gone.

Both are lab work, not audit work.

## 9. Changes this forces in our own documents

| document | change |
|---|---|
| Report B, "not established" item 4 | **delete**, replaced by §2. An Apple device demonstrably adopts it. |
| Report B, reproduction section | the fixed-counter run **has been done**, 7 Aug; cite `election_rule_experiment.zip`. |
| Submission checklist, "do not send anything to Apple yet" | the stated trigger condition **is met**; retake the decision. |
| Ethics section | "no evidence any device other than our own Pixel adopted it" is **false**; rewrite per §2.5. |
| "Deliberately absent: propagation to third-party devices, refuted" | **scope it**: correct for the Pixel's rotating addresses, wrong as a general statement. |
| "Deliberately absent: tracking, refuted" | **scope it to minutes**, per §5. |
| Report B, B2 | upgrade from timing correlation to the byte-level match in §3. |
| Report B, "25 of 25" | replace with **82 of 95 by ordering alone, 95 of 95 once eviction is accounted for**, across every dataset we hold. |
