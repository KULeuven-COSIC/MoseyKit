# Mosey project: clean findings register, 7 August 2026

Written from the artefacts, not from the earlier notebooks, then compared against them.
Every entry states what the evidence physically is. The classification is strict:

| Label | Meaning |
|---|---|
| **PROVEN** | Read from bytes, instructions, or a device log. No inference step. |
| **MEASURED** | Observed on hardware. States how many times. |
| **INFERRED** | A reasoning step sits between the evidence and the claim. Says which step. |
| **UNRESOLVED** | Evidence is contradictory or insufficient. |
| **REFUTED** | Previously claimed, now disproved. |

Artefacts used: `Mosey Archive.tar.gz` (daemon, library, factory APK 20065, Phenotype file),
`com.google.android.mosey.zip` (shipped APK 27391 plus five splits), Task A device dump,
Task B log, Task C runs 1 to 3 with logs and captures, Task D captures and logs,
`Pcap Pix to IP.pcapng`, and the MobiCom 2018 AWDL paper.

---

## 1. What is solid

### 1.1 The AirDrop TLS client accepts any certificate and any hostname: PROVEN

Shipped build 27391. Class `Lbtr;` declares `implements javax.net.ssl.X509TrustManager`. Its
three methods, in full:

```
checkServerTrusted([X509Certificate; String)V     ->  return-void          (1 instruction)
checkClientTrusted([X509Certificate; String)V     ->  return-void          (1 instruction)
getAcceptedIssuers()[X509Certificate             ->  const/4 v0,0 ; new-array ; return-object
```

Class `Lbse;` declares `implements javax.net.ssl.HostnameVerifier`. Its `verify` method, in
full:

```
const/4 v0, 1
return  v0
```

Both are instantiated in `Lro;->p(Duration, Lblb;)Ldwr;`, which builds the HTTP client and
pins `TLSv1.3`. That method has exactly three callers, and all three are the AirDrop paths:
the send job (`ASK request accepted`, `UPLOAD request succeeded`) and the two discovery loops
(`Pinging /Discover for target %s`).

Neither `setNeedClientAuth` nor `setWantClientAuth` is called anywhere in the application, so
the receiving side never asks the sender for a certificate either.

**No inference anywhere in this finding.** It is a two-instruction method body.

### 1.2 The Apple identity layer is absent while everything else is present: PROVEN

The method that builds the AirDrop `/Ask` request, `Lbth;->a`, has these string constants:

```
'Sending ASK request', 'Ask', 'SenderID', 'SenderComputerName', 'SenderModelName',
'TransferID', 'BundleID', 'ConvertMediaFormats', 'com.apple.finder', 'application/octet-stream'
```

Absent from the entire application: `SenderRecordData`, `ReceiverRecordData`,
`TransferVersion`, `senderIsMe`, `canAutoAccept`, `ValidatedEmailHashes`,
`ValidatedPhoneHashes`, `AppleIDValidationRecord`.

So the cosmetic identity fields are implemented and the field that carries Apple's certificate
chain is not. This is the empirical backbone of the paper's central argument and it is now
established in the method that constructs the request, not merely by a string-table absence.

### 1.3 A fresh RSA-2048 key pair is generated for every accepted TCP connection: PROVEN, impact modest

`Lbqy;` implements interface `Lcur;`. Its method `b(Lcto;)V` is the connection-accepted
callback: `Lcto;` is the accepted socket, and the method's error string is
`Accepted a socket but listening port is unknown.` Instructions 7 to 12, at the very top of
the method:

```
const-string    v3, "RSA"
invoke-static   KeyPairGenerator.getInstance(String)
const/16        v4, 2048
invoke-virtual  KeyPairGenerator.initialize(2048)
invoke-virtual  KeyPairGenerator.generateKeyPair()
```

It then builds a self-signed certificate valid one year, loads a `KeyStore`, calls
`setKeyEntry("selfsigned", ...)`, initialises key and trust manager factories, creates an
`SSLContext("TLSv1.3")` and an `SSLEngine`, and attaches it to that socket.

**The challenge to this was correct and it should not have been framed as a battery attack.** The
honest statement is a work asymmetry: the attacker spends one TCP handshake, the victim spends
one RSA-2048 key generation, which on this class of hardware is of the order of tens to a few
hundred milliseconds and is highly variable. It happens before any TLS handshake and therefore
before any user consent. Whether that is exploitable at a rate that matters has **not been
measured** and must not be asserted. It is a hardening issue with a one-line fix, either an
ephemeral EC key or one cached key with a short lifetime, and it should be reported as such.

### 1.4 No cryptography in the radio daemon: PROVEN

Byte-level search of both native artefacts. The only crypto-adjacent strings are Wi-Fi AKM
suite names inside the netlink bindings (`FilsSha256AesSiv256`, `FtSaeApPeerKey` and similar),
which are protocol constant names, not implementations, plus `getrandom` and `rand_core`,
which are the random number source used for MAC randomisation. No cipher, no hash, no key
exchange, no signature, no certificate handling.

### 1.5 SUPERSEDED: see 1.5b. The original text is kept below the correction for the record.

> **CORRECTION, 7 August, verified independently against the raw logs and the capture.**
>
> The claim below is **false** and would have been refuted by Google on reproduction. The
> injector advances the master counter once per transmitted frame, a line I wrote myself and
> then failed to account for. Our frames carried 1603, 1604, 1605 and upward at 3.3 per
> second while the iPad advanced 1602 to 1611 at 0.45 per second, so "counter equal to the
> incumbent" held for a single frame. At the decisive instant of run 4 mosey scored us at
> **1604 against the iPad's 1603**: our counter was higher, not equal. "Better on nothing" is
> not supported by the data.
>
> Two further errors in the original text. **Cell 2 was not a success.** It never displaced the
> iPad; it lost five times in a row, and the one adoption at 13.7 s displaced
> `fa:ce:00:00:00:28` scoring (0, 1), which is mosey's own idle state after a restart.
> **The three reversals in run 4 are not evidence of non-determinism.** They are exactly what a
> deterministic comparator produces when our counter climbs seven times faster than the
> incumbent's.

### 1.5b The election orders by counter first, metric second: PROVEN, no longer merely MEASURED

[Editor's note, August 2026: the comparator reading below stands. The surrounding claim that this
ordering departs from the documented AWDL rule does not: Equation 15 of Stute et al., USENIX Security
2019, is counter-first, so Mosey conforms to it. The paper makes no spec-divergence claim.]

> **UPGRADED 8 August. This is no longer an inference from logs.** The comparator has been read
> out of `libmosey_daemon_ffi.so`: a 29-instruction leaf at **`0x1e8938`**, reached from the
> max-fold at `0x1d167c`. The ordering is
> **(counter ASC, metric ASC, distance_to_top_master DESC, submaster_addr ASC)**, maximum wins.
> The single deciding instruction is `csel w8, w8, w9, eq` at `0x1e897c`, consuming the flags set
> by the counter comparison at `0x1e8960`. **No plausibility, monotonicity, rate or range check
> on the counter exists anywhere in it.** See `REAUDIT_PART3_DAEMON.md` §1.
>
> **Counting, superseding both `ELECTION_FINAL`'s 13-of-13 and the table below.** The exact
> comparator was applied to **every election event in every dataset we hold, 95 in total**:
> 82 are explained by the ordering alone, 13 require that the displaced peer had been evicted,
> and **0 are unexplained**. Eviction was then confirmed independently from the radio captures:
> in all seven cases the captures cover, the displaced peer was last heard 3.0 to 5.2 s earlier
> against a 1.57 s stale window, with nothing in the ambiguous gap. **This closes the three
> Task C_1 exceptions** that were previously a known limitation, and it removes the need to treat
> second-hand claims separately: the comparator does not distinguish them.
>
> Use: *82 of 95 by ordering alone, 95 of 95 once eviction is accounted for.*
>
> **And see `HEADLINE_SIDE_BY_SIDE_8AUG.md`**, which shows Mosey and an Apple device deciding
> **oppositely on the same frames** in cells 2 and 4. That is now the headline result and this
> section supports it rather than standing alone.

**Model:** mosey adopts candidate X over incumbent Y if and only if
`(X.counter, X.metric) > (Y.counter, Y.metric)` lexicographically, the counter dominant.

**Tested by re-deriving both sides of every `New master has been elected` line from the logs,
using the scores mosey itself prints:**

| dataset | events | fit | violate |
|---|---|---|---|
| TaskC_3, all five runs, inside the transmission window plus the 1.6 s stale margin | 25 | **25** | 0 |
| Task B, 3 August, **no attacker present** | 29 | 28 | 1 |
| Task C_2 | 3 | 3 | 0 |
| Task C_1 | 15 | 8 | **3, plus 4 events that are restarts rather than comparisons** |

The single Task B violation is the reclaim at 12:31:42.884, which the log shows was preceded
one millisecond earlier by `Removing stale peer fe:a2:5d:f4:1e:8e`, the peer through which the
higher-scoring master was known. Eviction removes the candidate rather than losing a
comparison.

**The three Task C_1 violations are unresolved and must be disclosed as such.** All three
involve `e6:7b:cd:b0:44:4d` being displaced despite a much higher counter. That log is a
filtered extract of election lines only and does not contain the eviction messages needed to
test the same explanation. **So "25 of 25 with zero violations" is true of TaskC_3 and is not
true of the whole corpus.** The honest headline is: the model fits every controlled injection
event and every unattended event except those attributable to peer eviction, with three
outstanding exceptions in one filtered log.

**Corrected reading of the four cells:**

| cell | our counter, as mosey scored it | our metric | outcome | consistent with the documented "largest metric wins"? |
|---|---|---|---|---|
| 1 | 6637 against 1637, higher | 500 against 525, **lower** | we win in 1.16 s | **no** |
| 2 | 1596 to 1637 against 1682 to 1685, lower | 900 against 525, **higher** | **we lose, five times running** | **no** |
| 3 | 1716 against 1716, equal for one frame | 900 against 525, higher | we win in 1.17 s | yes |
| 4 | 1604 against 1603, higher by one | 500 against 525, **lower** | we win in 1.50 s | **no** |

Counted directly, the documented rule is violated in **10 of the 25** in-window events.

Cell 2 is now the cleanest falsification in the dataset: a metric 71 per cent above the
incumbent's, losing five consecutive times because the counter was lower. It was recorded as a
success in the original analysis.

**Why this is stronger than what it replaces.** It is a positive, falsifiable prediction rather
than an unfalsifiable negative. It contradicts the published rule in both directions. It
explains the spontaneous takeover in Task B with no attacker present, where counter 146272
against 225 overrode metric 510 against 532 and hop distance 1 against 0. And it sharpens the
attack primitive: the attacker's free parameter is a 32-bit counter carried in an
unauthenticated broadcast frame, subject to no plausibility, monotonicity or rate check, and a
margin of one is sufficient.

**The signal-strength confound is substantially reduced, though not eliminated.** In run 4,
three reversals occurred within 325 ms at constant transmit power:

```
16:45:29.926  us   (1604, 500)  displaces  iPad (1603, 525)     our counter higher
16:45:30.245  iPad (1604, 525)  displaces  us   (1604, 500)     counters tie, metric decides
16:45:30.251  us   (1605, 500)  displaces  iPad (1604, 525)     our counter higher again
```

A monotone preference for the stronger transmitter is a function of a quantity that did not
change across those 325 ms and cannot produce alternation. The comparator predicts all three,
including the middle event, which we lose. A signal threshold gating participation remains
possible, so the reduced-power run stays on the list as a robustness check rather than a
blocker.

### 1.5 (original text, superseded, kept for the record)

Four controlled 20 s runs on 6 August against a real Apple master, `fa:ce:00:00:00:23`,
metric 525, counter about 1600 to 1760.

| cell | our counter | our metric | accepted | latency |
|---|---|---|---|---|
| 1 | +5000, higher | 500, **lower** | yes | 1.16 s |
| 2 | −100, lower | 900, higher | yes | 13.7 s |
| 3 | equal | 900, higher | yes | 1.17 s |
| 4 | **equal** | **500, lower** | **yes** | 1.50 s |

Cell 4 is the one that matters: our claim was better on nothing, and it was adopted in one and
a half seconds with no warning logged.

The documented AWDL rule is that the largest metric wins. Cell 4 violates it.

**Open confound, and it is not pedantic.** The Pixel measures the real master at −22 to
−38 dBm, so it is physically close, and our own signal never appears in any log. Mosey has
configurable RSSI gates (`peer_signal_min_threshold`, `peer_master_signal_min_threshold`) and
the MobiCom paper documents an edge sync threshold of −65 dBm with a bonus for the incumbent.
If mosey simply prefers the stronger transmitter, that single mechanism explains all four
cells. **Until the low-power control run is done, the correct statement is "no ordering over
the election parameters was observed", not "there is no admission control".**

### 1.6 Mosey acts on frames its own parser rejects: PROVEN

Per run, injected frames against `TLV parse error: InvalidTlv` entries: 62/62, 49/62, 41/63,
54/62, 174/185. **Zero parse errors outside an injection window in any of the five runs**,
while the iPad transmitted continuously throughout. The cause is four trailing bytes, the
template's frame check sequence, carried as payload; his frames are the only ones the sniffer
records without the radiotap FCS flag yet still showing four spare bytes.

Mosey logs the parse failure and completes the election from the same frame.

### 1.7 Mosey does not implement AWDL's loop-prevention mechanism: INFERRED, strongly

The MobiCom paper: "each AF contains a list of all nodes up to the top master in the
Synchronization Tree TLV. Each node can then make sure that it does not adopt a non-election
master if it is already in that node's path."

Mosey's TLV type names, all present in the binary: `SyncParams`, `ChannelSeq`,
`ElectionParams`, `ElectionParamsV2`, `ServiceParams`, `ServiceResponse`, `DataPathState`,
`Version`, `HtCaps`. **`SynchronizationTree` does not appear.** The single occurrence of
`SyncTree` is inside a netlink route attribute enum (`Ipv4Exts SyncTree SsThresh Ieee1394 ...`),
unrelated to AWDL.

**The inference step:** these names come from derived `Debug` implementations on the TLV enum,
and every type mosey handles has one. Absence is therefore strong evidence of absence, but it
is not the same as reading a missing branch. To make it PROVEN, disassemble the TLV dispatch
and show there is no arm for type 20.

### 1.8 The victim opens AirDrop connections to a fabricated device: PROVEN

From the 60 s run's log:

```
Failed to discover target -1115001382, will retry.
  Error: Failed to connect to /[fe80::2:2ff:fe02:202]:34339 after 3 attempts.
```

`fe80::2:2ff:fe02:202` is the EUI-64 form of `02:02:02:02:02:02`, the injected identity. The
same log carries `ShareTarget<version: 0, id: 9, deviceName: NoName, type: TABLET, ...>`.

So the fabricated peer was entered in the peer table, resolved to a link-local address,
presented in the share sheet as an unnamed tablet, and the Pixel repeatedly attempted an
AirDrop HTTP exchange with it. It failed only because nothing was listening and because the
current adapter cannot acknowledge unicast frames.

**This is the evil twin's precondition, already satisfied.** It is the single most valuable
thing in the Task C data.

### 1.11 CORRECTED 8 August. The receiver authorises an Upload by address-and-port equality plus a one-shot state transition: PROVEN

> **Correction notice.** The original text of this section, written 7 August, said the consent
> record is "keyed by" the peer's network address and implied that the map lookup is the only
> thing authorising an Upload. **Both statements are wrong and I wrote them.** Reading
> `Lble;->c` end to end on 8 August shows authorisation is a conjunction of four checks, and
> that the stored address includes the TCP source port, which makes it a de facto
> same-connection requirement. Full working in `ANSWERS_TO_PAPER_CHAT_8AUG.md`. The corrected
> statement follows; the original is kept below it for the record.

**Authorisation on the `/Upload` path, all four conjuncts:**

1. **A key of one of two types.** With a `TransferID` header, the key is `Lbpz;`
   (`DvzipTransferId`) built from that sender-supplied string. Without one, and if the content
   type is cpio or zip, the key is `Lbpy;` (`CpioTransferId`) built from the remote address.
   Otherwise HTTP 400, `TransferID is missing.`
2. **Address equality**, in both iteration paths, at instructions 105 and 141:
   `Ldfm;->f(storedInetSocketAddress, currentRemoteAddress)`. No match, HTTP 500,
   `Share target entry is missing.`
3. **An atomic one-shot transition** `replace(key, ACCEPTED, IN_PROGRESS)` over the enum
   `Lbqb;{NOT_ACCEPTED, ACCEPTED, IN_PROGRESS}`. On failure the entry is removed and the
   request rejected, `Failed receiving files. %s was not accepted`.
4. **Two state checks**: `TransferMetadata->a == 1005`, and no transfer already in progress.

**The stored address includes the port.** Traced to `Socket.getRemoteSocketAddress()` in
`Lctn;->c`, stored via `Lcta;->d(SocketChannel, InetSocketAddress)` into `Lcta;->a`.
`InetSocketAddress.equals` compares address and port, and ephemeral ports differ per TCP
connection.

**What is left, and it is a difference of mechanism only.** The connection object `Lcta;`, which
holds the `SocketChannel` and `SelectionKey`, is in hand at the dispatch site; `Lble;->a`
extracts only the address value and passes that down. So mosey authorises on value equality over
an observable tuple where Apple authorises on possession of a session. **Do not present this as
a break.** Whether it is exploitable reduces to whether an attacker can complete a TCP handshake
from a chosen link-local address and source port, which is an experiment nobody has run, and it
is irrelevant to the evil twin, where the user consents to the attacker's own device.

**What still stands unchanged.** The application protocol carries no certificate, signature,
nonce, challenge or receiver-issued token; `TransferID` is sender-chosen; and the identity the
user is shown is unauthenticated. That is the part C1 and C4 rest on and it is untouched.

<details>
<summary>Original text of 1.11, 7 August, superseded</summary>

### The receiver identifies "the peer the user consented to" by its network address: SUPERSEDED

**This is the most important finding in the project and it needs no radio experiment.**

The complete AirDrop application protocol as mosey implements it, read from the string
constants of the six methods that build and handle the three endpoints:

| direction | fields carried |
|---|---|
| Discover request → response | `ReceiverComputerName`, `Manufacturer`, `ReceiverMediaCapabilities` |
| Ask request | `SenderID`, `SenderComputerName`, `SenderModelName`, `TransferID`, `BundleID`, `ConvertMediaFormats`, `Items`, `Files`, `FileName`, `FileSize`, `FileType`, `FileBomPath`, `FileIsDirectory`, `FileSubType` |
| Upload request | `TransferID`, `TotalBytes`, chunked body |

**No certificate, no signature, no nonce, no challenge, no receiver-issued token anywhere in
the protocol.** `TransferID` is chosen and sent by the sender, so it is an assertion, not a
capability.

Where the receiver records that the user tapped accept:

- Class `Lbpy;`, whose `toString` is `CpioTransferId(remote=...)`, holds one significant field,
  a `java.net.InetSocketAddress`. **Its `equals` compares that field and nothing else. Its
  `hashCode` is that field's hashCode.**
- The Ask handler `Lbqv;->c(InetSocketAddress, ...)` constructs `new Lbpy;(<the caller's
  address>)` and calls `putIfAbsent` on the map returned by `Lbrl;->d()`.
- The Upload handler `Lble;->c(InetSocketAddress, ...)` constructs `new Lbpy;(<its caller's
  address>)` and calls `get`, `replace` and `remove` on **the same map**.
- `Lbrl;->d()` returns a `java.util.concurrent.ConcurrentHashMap` held in a lazily initialised
  field of `Lbrl;`, a 33-field, 27-method long-lived AirDrop service object. **The map is
  therefore shared across connections, not scoped to one.**

Its error strings confirm the semantics: `TransferId %s already in use. Rejecting incoming
transfer.`, `Failed receiving files. %s was not accepted`, `Cannot receive upload, transfer
data for %s is missing.`, `Failed receiving files. Transfer not in progress`.

**Precision, so this is not overstated.** `InetSocketAddress.equals` compares *both* address
and port, so the key is (link-local IPv6 address, sender's source port). The sender sets
`Connection: keep-alive` on Ask and Upload, so in normal operation both arrive on one TCP
connection and therefore one source port. The binding is thus tighter than "any packet from
this IP". What it is *not* is cryptographic.

**Why it matters.** The user is shown `SenderComputerName` and `SenderModelName`, two
attacker-chosen strings, taps accept, and the receiver then recognises that sender by a network
address derived by EUI-64 from a MAC the attacker also chooses. Nothing in the chain involves a
credential. An attacker who is that peer from the outset faces no cryptographic barrier at all,
which is precisely the evil twin.

**Paired with 1.8**, which shows the Pixel already resolving a fabricated device to a link-local
address, listing it in the share sheet and opening AirDrop connections to it, the two findings
together are the paper's core and neither depends on any radio experiment succeeding.

</details>

### 1.9 Deployment, two country-to-channel tables that disagree: PROVEN

The table exists twice, compiled into the application as a base64 protobuf and pushed from
Google's configuration service. Both decoded, 263 entries each.

| source | ch 6 | ch 44 | ch 149 |
|---|---|---|---|
| application default, 27391 | 1 | 34 | 228 |
| server-pushed config | 1 | 36 | 226 |

Serbia and South Africa are on 44 in the server config and 149 in the built-in default.
Between builds the default moved Israel and Russia from 149 to 44, towards the server config.
The study country maps to 44 in both; unknown country falls back to channel 6 in the 2.4 GHz band.

### 1.10 Version drift closed: PROVEN

27391 against 20065: 23,935 methods against 23,947, 21,720 strings against 21,706, identical
permission set, R8 9.2.13-dev to 9.3.1-dev. A toolchain rebuild. Two small hardenings: the
filename filter gained NUL, `<`, `>` and form feed, and the filename length cap is no longer
behind a server flag. One addition: `isPinCodeEnabled` in the advertising options.

---

## 2. What is not solid

### 2.1 Denial of service: UNRESOLVED, previously claimed, retracted

Claimed on 6 August, retracted the same day. Run 3 shows a complete AirDrop transfer
succeeding during 22 continuous seconds of fabricated mastership. Run 4 the same. The 60 s run
shows the opposite: nine failed discovery attempts, zero transfers, and clean success three
seconds before and six seconds after.

Both escapes were tested and both fail. The iPad transmitted 898 frames across the 75 s
capture with a maximum silence of 0.3 s, so it did not go away. The Pixel was in an active
discovery retry loop throughout, so he was trying.

Note also that our injected frames advertise the *same* synchronisation parameters as the real
master, because the template is a copy of the iPad's own frame. On the face of it, adopting
our master should not change the victim's wake schedule at all, which argues against the
obvious mechanism.

**n=1 in each condition, opposite outcomes, no mechanism that explains both.** Not claimable.

### 2.2 Tracking via the AirDrop identifiers: SCOPE CORRECTED, not refuted

> **REWRITTEN 8 August after analysing all twelve captures rather than Task D alone.**

**The Task D observation stands and is correct at its own timescale.** After an iPad reboot the
MAC, `sid` and `at` all change together; with no reboot, over four minutes, none of them changes.

**The refutation drawn from it does not generalise**, because four minutes is shorter than the
rotation period. Across the whole corpus:

- 16 → 17 July: MAC `5e:c5:4d:89:f2:11` **unchanged** while `sid` went `EEC09CA0…` → `41DFEA3F…`
  and `at` went `445e24867409` → `8436e8e87b56`. The three decoupled.
- 3 August (`Task B.txt`) → 5 August (`TaskD`): MAC `fa:ce:00:00:00:06` unchanged, ~46 hours.
- `at` and `sid` are **always 1:1 paired and always rotate together**, on every device in every
  capture, and the same pair serves both `_appsvcprepair` and `_applicationservicepairing`. They
  are one identifier with two encodings, not two independent tokens.

**Honest limit, and it cuts against us.** On 5 August alone, devices advertising `dnm=iPad`
appear under six different MACs, three of them inside a single 138-second capture, each with its
own `sid`. I cannot tell whether that is one iPad rotating quickly or several iPads in the lab,
because without a stable identifier there is no way to attribute a MAC to a physical device,
which is itself the point. **So do not claim "the MAC is the more persistent identifier".** Claim
only what is corroborated: there exist windows of ≥24 and ≥46 hours in which the link-layer
address outlived the application-layer identifiers, so the two rotate on independent schedules.

What also survives, unchanged: the device name is broadcast in clear, and it is the string the
consent prompt shows the user. The 22 July passive capture shows two bystanders broadcasting
apparent personal first names (`dnm=XXXXXXXX`, `dnm=XXXX`) with no pairing and no interaction.

### 2.3 Third-party propagation: REFUTED for third parties, but the last sentence is now FALSE

> **REWRITTEN 8 August. The previous final sentence, "Nothing in any dataset shows an Apple
> device accepting our claim", is false and was false when written.** See
> `HEADLINE_SIDE_BY_SIDE_8AUG.md` and `REAUDIT_PART4_DEVICE_EVIDENCE.md` §2.

**Refuted, and now on stronger evidence: no genuine third party ever adopted the fabricated
master.** Every adopting address in every run was attributed either to our own Pixel or to our
own iPad, three ways: `Starting mosey0 at` log lines; pairwise transmission windows that never
overlap within 50 ms, as a single radio rotating its MAC must behave; and frame fingerprinting
(Apple frames leave 2 bytes of padding after a clean TLV walk, carry TLV types 0 and 33, and vary
in body size; mosey frames leave 0 bytes, never use those types, and are exactly 255 or 398
bytes).

**But an Apple device did adopt it, and it is our own iPad.** `fa:ce:00:00:00:23`, identified
from its own service TLVs (`sn=com.apple.sharingd.AirDrop`, `dnm=iPad`), advertised
`master_addr = 02:02:02:02:02:02` in **701 of 898 frames** in the 60 s run, switching 0.38 s
after our first frame, tracking our counter from 6763 to 6944, and reverting 4.1 s after our
last. Reproduced in cells 2 and 3 at 222/317 and 272/358 frames.

**This is not a footnote. It is the headline**, because cells 2 and 4 form a controlled
side-by-side in which Mosey and the iPad decided **oppositely on the same frames**: counter
lower / metric higher → Pixel refuses five times, iPad adopts 222 frames; counter higher / metric
lower → Pixel adopts, iPad adopts zero of 297. Contemporaneity verified: 209 of the 222 iPad
adoptions fall inside the window of the Pixel's five refusals. Full analysis and caveats in
`HEADLINE_SIDE_BY_SIDE_8AUG.md`.

**Disclosure consequence:** the submission checklist's stated trigger for contacting Apple,
"an Apple device is shown to adopt a fabricated master", **is met**. That decision must be
retaken and dated.

### 2.4 Attacker-induced crash: REFUTED

Five mosey restarts during the 60 s run looked like a crash. The log shows ordinary lifecycle
churn: `API: stop() called`, `API: start() called with options: DiscoveryOptions(...)`,
`Handling discovery restart. Updating tombstone timers.` No panic, no abort.

---

## 3. Corrections to the existing notebooks

1. **"Eight validation checks" is wrong. There are at least ten.** Two were never recorded:
   `Peer <> has higher master score than its master: <> vs <>` and
   `Unexpected AW/EW period: <>`. Also present and unrecorded:
   `! - AF didn't have required TLVs:`, `Bizarre timestamps in sync error calculation:`,
   `Peer <> sync params master_addr was <>, changed to <>`, and six distinct
   `Failed to deserialize <TLV>` messages.
2. **`Ignored trailing info` is a field of the parsed Sync Parameters structure**, so mosey
   explicitly records and tolerates trailing bytes inside that TLV. Consistent with 1.6.
3. **F-5 was overstated.** See 1.3.
4. **F-6's tracking claim is dead.** See 2.2.
5. **The stale-peer timeout, 96 availability windows, is not our discovery.** I derived it
   from the binary and it is correct, but the MobiCom paper states the same constant
   ("a certain no master timeout which is fixed to 96 AWs (≈ 1.5 s)"). It is a confirmation
   that mosey copied Apple's constant, not a new finding, and must be presented that way.

---

## 4. Where the paper stands

**The strongest asset is not an attack.** It is the structural argument, which depends only on
1.1 and 1.2 and on Apple's published trust model: every authenticated AirDrop mode is gated on
an Apple-issued credential that a non-Apple device cannot obtain, so interoperability mandated
by regulation is achievable only in the one mode with no peer authentication. That argument is
robust to every uncertainty in this document.

**The second asset is the implementation comparison**, and it is now concrete: Apple has a
comparison rule, a loop-prevention check and an explicit anti-flapping mechanism the paper
says was added for that purpose. Mosey has no observed ordering, does not appear to parse the
loop-prevention TLV, acts on frames it has rejected, and flaps with no attacker present.

**The third asset is deployment measurement**: two disagreeing channel tables, and the EU
pushed onto the band domestic access points occupy.

**What is missing is an end-to-end compromise.** No confidentiality or integrity break has
been demonstrated, and the denial of service is unresolved.

Honest judgement: with those three assets and no end-to-end attack, this is a borderline
submission at any of the four top venues, and the likely review is "interesting, but what
breaks". With the evil twin demonstrated, meaning a file transferred to us while the user
believes they are sending to a real device, it becomes competitive.

**And the evil twin is now the closest it has ever been**, because 1.8 shows the victim
already initiates connections to a fabricated peer unprompted. What is missing is a listener
and an adapter that can acknowledge unicast frames.
