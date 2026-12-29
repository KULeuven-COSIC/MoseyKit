# Mosey / Quick Share ↔ AirDrop: Consolidated Project Notebook

**Target.** Mosey, Google's implementation of the Apple AirDrop ↔ Android Quick Share
interoperability feature, shipped on Pixel and Samsung.
**Team.** A study lead, a second operator running the radio experiments, and an adviser on provable security.
**Last updated.** 3 August 2026.

> **PRE-DISCLOSURE. Team only.** Confirmed defects go to Google VRP before any writing.

[Editor's note, August 2026: the pre-disclosure banner above was true when this note was written.
Disclosure has since happened: both vendors were notified on 15 August 2026, as recorded in the
paper's Responsible Disclosure section.]

---

## 0. How to read this

This is written for a protocol-security reader. Every finding is stated as **a security
property, the adversary needed to break it, and what breaks it**, not as code. Raw binary
evidence is in Appendix A for anyone who needs to check it.

Confidence labels used throughout:

| Label | Meaning |
|---|---|
| **PROVEN** | Established from shipped code or observed on a real device. Safe to write. |
| **MEASURED** | Observed once on our devices. Needs repetition before publication. |
| **OPEN** | Hypothesis with a defined experiment. Not yet evidence. |
| **RETRACTED** | We claimed it and it turned out false. Kept deliberately. |

---

## 1. Primer: what the system actually is

Five layers, bottom to top. Understanding this is enough to follow every finding.

**1. AWDL (the radio layer).** Apple's proprietary peer-to-peer Wi-Fi protocol. No access
point; all devices are peers. Because a radio can only be on one channel at a time and devices
sleep, the group must agree a shared schedule (which channel, when awake). It does that by
electing a **master** whose clock and channel plan everyone follows. Election is by
unauthenticated broadcast claim: announce a score, highest wins.

Google reimplemented AWDL from scratch in Rust as a privileged Android daemon
(`mosey_server`, runs as `system` with raw-socket and network-admin capability). It transmits
raw 802.11 frames through a monitor-mode interface and presents a virtual network interface
upward. This is the same technique the academic OWL project used.

**2. IPv6 link-local.** Each peer derives an address from its (randomised) MAC. No identity.

**3. TLS 1.3.** The file transfer runs over TLS on TCP port 8770.

**4. AirDrop application protocol.** HTTP-like: `/Discover`, `/Ask`, `/Upload`. Discovery of
peers is mDNS records carried inside AWDL broadcast frames, advertising the device name in
clear.

**5. User consent.** A prompt showing the sender's device name. The user taps accept.

**The question the whole project asks:** when the user accepts a transfer from "iPad", is there
anything cryptographic tying that decision to the device that actually receives the file?

---

## 2. The thesis

> **AirDrop's security rests on an identity system that non-Apple devices cannot obtain by
> construction. Every strong AirDrop trust mode is gated on possessing an Apple ID certificate
> chain. DMA-mandated interoperability therefore cannot use any of them and is permanently
> confined to "Everyone" mode: the one mode with no cryptographic peer authentication.
> Interoperability, as deployed, is achievable only at the weakest point of the incumbent's
> trust model.**

Why this is the right framing rather than "Google shipped a bug":

Apple has three authenticated paths, all requiring an Apple ID certificate chain that is
hardware-bound to iCloud and unforgeable (CISPA tested 15+ forgery attempts, all rejected):

1. **Contacts Only**: sender presents the chain; receiver verifies it and resolves to a contact.
2. **Same-Apple-ID auto-accept**: chain must match the receiver's own iCloud identity.
3. **iOS 26.2 AirDrop codes**: a six-digit code bootstraps a non-contact's identity into the
   contact trust store for 30 days, after which mechanism (1) does the work.

**Mosey has no cryptographic identity at all.** We proved this three ways: no cryptography
anywhere in the daemon; the TLS client presents no certificate; and the AirDrop protocol field
that carries the Apple ID chain (`SenderRecordData`) is **entirely absent** from the
implementation, while every *cosmetic* identity field (`SenderID`, `SenderComputerName`,
`SenderModelName`) and the whole transfer machinery are present.

So Google implemented the transfer protocol and omitted the authentication protocol, not from
carelessness, but because it cannot participate in Apple's PKI. This is why Google's own
security post says it wants Contacts Only in future and needs Apple's help. It isn't a roadmap
choice; it's structural.

**This makes the result durable.** Apple can keep hardening Everyone mode and the gap stays
open for as long as identity is Apple-issued.

### A precision point that changes the claim

We drifted towards calling this "consent misbinding". That is wrong, and a reviewer would catch
it. AirDrop *does* bind consent to the session: the `/Ask` (consent) and `/Upload` (bytes) must
use the same TLS connection, and an Upload on a different connection is rejected.

The accurate statement:

> **Consent is bound to a TLS session that carries no authenticated identity. The binding is
> therefore vacuous: it guarantees the bytes go to the same anonymous endpoint the user
> tapped, not to the person the user believes they tapped.**

Consequences for what to attempt:
- *Get consent then swap the connection*: blocked by design. Don't pursue.
- *Be the peer from the outset (evil twin)*: should work. Easier, weaker result.
- *Transparent relay*: should work and is the strong result. Two sessions, each internally
  consistent and correctly bound, both users seeing the expected name. Session binding cannot
  detect it because each leg is legitimate.

---

## 3. Findings by pillar

### Pillar 1: Reverse engineering and static analysis

#### F-1. The file-transfer channel is encrypted but not authenticated: PROVEN

*Property:* the endpoint receiving the file should be cryptographically identified.
*Adversary:* anyone within radio range (10–30 m).
*What breaks it:* the AirDrop TLS client accepts **any** certificate and **any** hostname.

The certificate-checking routine has an empty body: it validates nothing and returns. The
hostname check returns unconditional true. No client certificate is presented, and the receiver
never asks for one. We confirmed by call graph that this is genuinely the AirDrop client and not
some other HTTP client in the app.

*Effect:* TLS protects against passive eavesdropping and provides **zero** protection against an
active attacker who impersonates the peer.

*Honest framing:* Apple's own AirDrop does the same in Everyone mode. Mosey is matching the peer
protocol, not being uniquely negligent. The finding is the composition, not the line of code.

#### F-2. The radio layer has no cryptography whatsoever: PROVEN

*Property:* peers on a shared link should be authenticated, or their traffic integrity-protected.
*Adversary:* anyone in radio range.
*What breaks it:* there is none. We searched both native binaries exhaustively, no cipher, no
hash, no key exchange, no signature, no certificate handling, no key management. The three
apparent hits were false positives we individually excluded.

*Effect:* any device in range can join the group, be entered in the peer table, and inject
frames. Data frames carry cleartext IPv6 with the 802.11 Protected bit clear.

*Framing:* inherited from AWDL's design (Apple's protocol), so a limitation of the chosen
interoperability mechanism rather than a Google defect. Its significance is that it is the
substrate making F-1 exploitable.

#### F-3. Contradictory election claims are detected and then accepted: PROVEN

*Property:* a peer's claims about group state should be rejected if internally inconsistent.
*Adversary:* anyone in radio range, transmitting broadcast frames only.
*What breaks it:* mosey validates, detects, logs a warning, and proceeds.

Eight distinct checks all behave this way. Two examples: a peer claiming to be zero hops from
the master while naming a *different* device as master; and mosey selecting a new master that
does not itself claim to be a master. In two of the sites the code copies the peer's
contradictory value into its own working state: it doesn't merely tolerate the inconsistency,
it adopts it.

Established twice, independently:
1. **Static.** The instruction-level control flow shows every anomaly branch jumping forward
   into the code that commits the change. No early return, no error path, no rejection anywhere.
2. **Observed live** (Task B, §5.2). Mosey logged the warning and committed the master change in
   the same millisecond on the same thread, during ordinary use, with no attacker present.

*Effect:* whoever is master controls when the victim's radio is awake and on what channel. That
yields denial of service and a timing primitive for the relay attack.

*Framing: important for the paper.* This is a defensible engineering trade-off, not
incompetence. When you reimplement someone else's undocumented protocol, rejecting input you
don't fully understand breaks interoperability with devices you cannot test. Google chose
robustness over validation. The security consequence follows from that choice.

#### F-4. Privilege and attack surface are mismatched: PROVEN

The daemon runs as `system` with raw-socket and network-admin capability, and its job is parsing
unauthenticated 802.11 frames off the air, hundreds of them before any user interaction.

Rust removes the memory-corruption class that made the equivalent Apple surface exploitable to
kernel code execution, which is a genuinely good design decision and should be credited. It does
not remove crashes, resource exhaustion, or logic errors, and a crash here kills a privileged
system service.

#### F-5. Asymmetric CPU exhaustion: PROVEN

The receiver generates a fresh RSA-2048 key pair **for every accepted connection**. That is
100 ms to several hundred ms of CPU per connection, triggerable by an unauthenticated stranger
in radio range. An ephemeral elliptic-curve key, or one cached key with a short lifetime, would
fix it.

#### F-6. Identity is broadcast in clear: PROVEN, lifetime MEASURED-pending

Discovery broadcasts the device name (`dnm=iPad`), a UUID (`sid`), a 12-hex-character token
(`at`) and the service name, unencrypted, over an unauthenticated link.

Two consequences. First, it hands an attacker the exact values needed to impersonate a peer, no
guessing required, which is what makes the evil-twin experiment cheap. Second, if `sid` and `at`
persist across MAC rotation and reboots, they defeat the MAC randomisation that is otherwise
correctly implemented, giving a tracking identifier. Measuring that lifetime is Task D.

#### F-7. Broad, non-revocable permissions: PROVEN

Confirmed granted at runtime, not merely requested: background location (with three restriction
exemptions), fine and coarse location, media location (which reads GPS coordinates from photo
EXIF), nearby-devices, Bluetooth scan and advertise. Plus the privileged set: manage Wi-Fi
interfaces, manage network selection, create app-specific networks, use restricted networks,
privileged Bluetooth, location hardware. `allowBackup` is enabled on a privileged system
component.

Arguably justified by the feature. Belongs in the privacy discussion, not the vulnerability list.

#### F-8. Radio behaviour is driven by server-pushed configuration: PROVEN

Google's remote-configuration file on the device contains ~250 flags, most of them a
**country-code → Wi-Fi channel** table:

| Region | Channel |
|---|---|
| unknown / default | **6** (2.4 GHz) |
| ETSI Europe + JP, IL, TR, RU, RS, ZA | **44** (5220 MHz) |
| everywhere else, incl. US, CA, AU, CN, IN | **149** (5745 MHz) |

Three things follow.

**It explains the Wi-Fi drop, and localises it to Europe.** Channel 149 is largely not permitted
under European regulation, so European devices are pushed to channel 44, squarely in the band
domestic and office routers use. Hence the daemon's own log line about disconnecting Wi-Fi
because the station and mosey are on the same band. On channel 149 in the US, that band is far
emptier and the clash is much less likely. **The feature the EU mandated works measurably worse
inside the EU than outside it, for a concrete regulatory reason.**

**The attacker's search space is one predictable channel.** With only three possible channels and
a public country mapping, an attacker anywhere in Europe knows the target channel a priori. No
scanning.

**A network-admin-capable daemon's radio configuration is remotely settable.** Not a
vulnerability, but it means every measurement is valid only for the flag state at the time, so
the configuration snapshot must be recorded alongside each experiment.

#### Defended: negative results worth publishing

These strengthen the paper: they show competent engineering elsewhere, which makes the missing
authentication a deliberate architectural consequence rather than general sloppiness.

- **Path traversal in received files: DEFENDED.** We chased this hard because an unauthenticated
  arbitrary file write in a privileged app would be critical. The filename is sanitised before
  the write, and `..` is globally replaced. Seven attack strings traced; none escape. Mild
  criticism: it's a deny-list rather than an allow-list, and the length cap is behind a remote
  flag.
- **Frame and record parsing: DEFENDED.** Safe parser combinators, no manual pointer arithmetic,
  and the DNS compression-pointer attack (the classic mDNS parser bug) is explicitly handled with
  dedicated error cases.
- **Decompression bomb: minor.** Decompressed size is uncapped, so a crafted archive can exhaust
  memory and crash the app. Per-chunk allocation is bounded, though accidentally. Likely
  post-consent, which limits severity, unless the receiver streams data while the prompt is
  displayed, which is an open dynamic question.

### Pillar 2: Attacks

Sequenced so each step de-risks the next.

**Step 1: master hijack (in progress, Task C).** Become the Pixel's AWDL master by broadcasting
election claims. Needs frame injection only, no active monitor mode, because election frames
are broadcast and 802.11 never acknowledges broadcast. Task B gave us the exact recipe (§5.2).
Deliverable: an unauthenticated node in radio proximity became master of a shipped Pixel, and
inconsistent claims were accepted.

**Step 2: evil twin.** Advertise the victim's expected device name and identifiers, present our
own certificate, and receive the file. Requires active monitor mode (the victim opens a TCP
connection to us, and unicast data must be acknowledged in hardware). Awaiting the MediaTek
adapter.

**Step 3, transparent relay: the strong result.** Sit between Pixel and iPad, holding a separate
session with each. Both users verify the expected name in person, exactly as Google's security
guidance instructs, and the bytes still flow through us. This is what defeats the
session-binding defence, because each leg is individually legitimate.

### Pillar 3: The cryptographic surface

**The hidden pairing services.** The iPad advertises two services alongside AirDrop
(`_appsvcprepair`, `_applicationservicepairing`) carrying `at` and `sid` tokens. The app contains
matching machinery: a PIN capability flag, QR-code session state, and a "handshake required"
setting whose shipped default is **false**. So a stronger pairing path exists but is **not
required** for the stranger transfers the interop uses.

The cryptographic questions are these:
- Are the tokens authenticated, or merely asserted?
- Are they replayable? Does cloning them merge attacker and victim identity?
- Are they per-session, per-boot, or persistent, i.e. tracking identifiers?
- Does the interop bypass the iOS 26.2 code path entirely, and can it be forced onto it?

This may be the most novel part of the project, and it's where a genuine cryptographic
contribution is available rather than a "there is no crypto" observation.

### Pillar 4, formal modelling: DROPPED

Two separate things were being conflated, and both resolve against doing the work.

**Game-based provable security does not apply.** A reduction needs a scheme to reduce to a hard
problem. There is no cryptography here. There is nothing to prove secure, and the provable-security expertise on the team
has nothing to bite on.

**Symbolic verification applies but earns nothing.** ProVerif would find the attack instantly and
trivially, because the protocol is unauthenticated. A reviewer would fairly ask why a tool was
needed to discover that an unauthenticated protocol is unauthenticated. Formal verification pays
off when a protocol is complex and a flaw is subtle; neither holds.

**What survives, as prose in the threat-model section:** the impossibility argument from §2, no
implementation can achieve peer authentication in this setting, because the only available
credential is Apple-issued. That depends only on credential facts we have proven, not on having
reverse-engineered every frame correctly, which makes it robust to exactly the uncertainty that
made the team sceptical of modelling in the first place.

Formal work becomes worthwhile if a future Contacts-Only interop or the 26.2 code mechanism
introduces real key material. Future work, not this paper.

---

## 4. Status board

| Finding | Confidence | Blocking? |
|---|---|---|
| F-1 no peer authentication in transfer TLS | PROVEN (static, v20065) | re-verify on v27391 |
| F-2 no cryptography in the radio layer | PROVEN | no |
| F-3 contradictory claims accepted | PROVEN (static + live) | no |
| F-4 privilege / surface mismatch | PROVEN | SELinux context wanted |
| F-5 RSA per connection | PROVEN (static, v20065) | re-verify on v27391 |
| F-6 identity broadcast in clear | PROVEN; lifetime pending | Task D |
| F-7 permissions | PROVEN (runtime) | no |
| F-8 country → channel table | PROVEN (config + live) | no |
| Path traversal | DEFENDED | no |
| Parser robustness | DEFENDED | no |
| Decompression bomb | minor; pre/post-consent OPEN | dynamic test |
| Consent-to-transport binding | OPEN | **the paper turns on this** |
| Master hijack demonstrated | OPEN | Task C |
| Evil twin / relay | OPEN | needs adapter |
| Pairing-token semantics | OPEN | Pillar 3 |

### Known problem, version drift: RESOLVED 6 August 2026

Closed in pillar-1 session 7. The Play build 27391 was pulled and analysed against the
factory build 20065. **Every app-layer finding survives unchanged**; only the obfuscated
identifiers moved, because the update is an R8 toolchain rebuild (9.2.13-dev to 9.3.1-dev)
with almost no content change: 23,935 methods against 23,947, 21,720 strings against 21,706,
and an identical permission set.

Confirmed against the shipped build: the accept-everything trust manager and hostname
verifier, that they are installed on the AirDrop client, the absence of any client-certificate
request, the per-connection RSA-2048 keypair, the unbounded chunked inflater, and the complete
absence of the Apple identity layer while the cosmetic name fields remain. Two small
hardenings were found (a wider sanitiser deny-list, and the filename length cap no longer
sitting behind a server flag), and both corresponding criticisms should be dropped from the
paper. One new finding: the country-to-channel table exists both compiled into the dex and as
a server-pushed override, and the two disagree for Serbia and South Africa.

**Disclosure is no longer blocked on this.** Nothing will be reported against a superseded
build. Full detail, including the old-to-new identifier mapping, is in the pillar-1 notebook.

### Original statement of the problem, kept for the record

The device runs app version **27391**; our static analysis used **20065** (the factory version
that the analysed archive was pulled from). The daemon is unaffected; it lives on the read-only
system partition, was not touched by the app update, and Task B independently confirmed every
one of its internal structure names. So **F-2, F-3, F-8 and the parser results carry over.**

The app-layer findings (F-1, F-5, path traversal, decompression) need re-verification against
27391 before disclosure. The running APKs are being pulled off the handset. Version-diffing the two is worth
doing anyway: it shows whether anything security-relevant changed, which is useful context for
the disclosure timeline.

---

## 5. Experiment log

### 5.1 Task A: device configuration

*Asked:* which permissions are actually granted, where is the remote configuration, is the
running daemon the one we analysed, what is its SELinux context.

*Got:* all privileged permissions confirmed granted at runtime (F-7). Remote configuration
located, and it turned out the original archive already contained it, which produced F-8. AIDL
service registered. **And the version-drift problem surfaced**, which is precisely what this
task existed to catch.

*Two files came back empty, both from errors in my commands*, not the intern's work: a process
lookup that matched the shell running the command itself, and SELinux paths that don't exist
because Android compiles policy into a binary blob. Corrected commands issued.

### 5.2 Task B: passive observation *(the important one)*

*Asked:* mosey detects several kinds of malformed peer data and then uses it anyway. Before we
try to trigger that, does it happen by itself? The office has Apple devices around.

*Method:* ordinary image sharing plus repeated toggling of AirDrop and Quick Share. **No attack
performed.** 34 lines of log over about eight minutes.

*Result:* it happened by itself. Two consecutive lines, same millisecond, same thread:

```
12:31:40.976 W  Selected new master that doesn't think it's a master:
                  Peer { fe:a2:5d:f4:1e:8e, signal −65 dBm, action_frame_count: 1,
                         claims master = c2:86:1a:f9:37:13, counter 146272, metric 510, distance 1 }
12:31:40.976 I  New master has been elected: c2:86:1a:f9:37:13 (counter 146272, metric 510, distance 1),
                  was fa:ce:00:00:00:06 (counter 225, metric 532, distance 0)
```

**Why this is evidence without an attack.** The warning is mosey's own code saying "I detected
something wrong". The next line shows it proceeded regardless. Mosey testified against itself.
If a legitimate device's inconsistent claim is accepted, an attacker's deliberately false claim
will be too, so we obtained the "accepts bad input" half for free. Task C only needs to show we
can generate the bad input on purpose.

**The bar is lower than we assumed.** The device that took over had transmitted exactly **one**
frame, at −65 dBm (weak, across a room). And mosey adopted `c2:86:1a:f9:37:13`, an address it
had **never received a frame from**. It simply believed a peer that said "the master is that
other device". So an attacker need not impersonate the master; it can assert that an arbitrary or
fabricated address is the master.

**What actually decides the election.** Three score components:

| Component | Meaning | Incumbent | Took over | |
|---|---|---|---|---|
| counter | how long this device has asserted mastership; higher wins | 225 | **146272** | winner |
| metric | how good a master it would be; higher is better | 532 | 510 | winner was **worse** |
| hop distance | 0 = "I am master", 1 = "master is one hop away"; lower is better | 0 | 1 | winner was **worse** |

The winner won while being worse on two of three. **Only the counter decided it.** Recipe for
Task C: maximise the counter, ignore metric and distance.

**Persistence requirement.** The hijack lasted 1.9 s (12:31:40.976 → 12:31:42.884) before the
incumbent reclaimed, because the claiming device sent one frame and went quiet. The log shows the
action-frame period as 110 time units; a time unit is 1024 µs, so ≈ 112 ms. **To hold mastership
rather than have it for two seconds, inject continuously at roughly that interval.**

**Secondary results.** 29 elections in eight minutes, each displacing a *different* address, all
showing the daemon's own initial self-master state, so each toggle restarted the daemon, which
re-randomised its MAC. **MAC re-randomisation confirmed working**, a positive privacy result.
Stale-peer eviction fired once, confirming it works. The channel sequence showed 15 slots on
channel 44 and one on channel 6, **independently confirming F-8's country table** (the study country → 44).
And every internal structure name matched the analysed binary, validating the daemon analysis
against the running build.

*Did not occur naturally:* the other five validation warnings. Those are the deliberate-injection
targets for Task C phase two.

### 5.3 Hardware: active monitor mode

The Alfa AWUS1900 is a Realtek RTL8814AU device. Its drivers provide monitor mode and frame
injection but do **not** implement the active-monitor feature, so the request returns
"operation not supported". **The card cannot do it and no driver change will fix that.** The
intern's diagnosis was correct, including his recognition that his first error was merely missing
root.

Cards that do support it: Atheros ath9k, or MediaTek mt76 on recent kernels.

**Task C is unaffected.** Election frames are broadcast and 802.11 never acknowledges broadcast,
so plain monitor plus injection suffices. Active monitor is needed only for Step 2 onward, where
the victim opens a TCP connection to us and unicast frames must be acknowledged within
microseconds: too fast for software, so the radio firmware has to do it.

OWL is nonetheless blocked because it requests active monitor at startup. A purpose-built
injector is now the better route regardless, since Task C phase two needs per-field control over
the election claims to reproduce specific contradictions.

---

## 6. Paper shape

**Working title.** *Interoperability at the Weakest Point: Security Analysis of Android's
AirDrop Interoperability Layer*

**Contributions.**
1. First independent reverse engineering of Mosey, a previously unanalysed userspace AWDL and
   AirDrop implementation now shipping on hundreds of millions of devices.
2. The structural argument (§2): the interop cannot use any authenticated AirDrop mode, because
   the credential required is Apple-issued. With supporting evidence that the identity field is
   absent from the implementation entirely.
3. A cross-layer security model connecting radio, transport, discovery, displayed identity and
   consent, and the observation that consent binds to a session with no identity.
4. Practical attacks: master hijack, and impersonation or relay.
5. Deployment findings: the regional channel table and its consequence that the EU-mandated
   feature degrades worse inside the EU.

**Venue.** Top-4 is realistic *if* the relay or impersonation attack lands. Without it, this is a
strong reverse-engineering and systematisation paper: WOOT or WiSec, which is where the
comparable AirDrop fuzzing work went.

**Deliberately not claimed.** That AWDL is insecure (established years ago). That AirDrop's app
layer is fuzzable (already published). That two devices can share a display name (a usability
observation, not a security break).

---

## 7. Disclosure

F-1, F-3, F-4 and F-5 are reportable defects in shipped code. Before any submission or preprint:

1. **Re-verify the app-layer findings against version 27391.** Do not report against a
   superseded build.
2. **Report to Google VRP** with decompiled evidence for F-1 and F-5, F-3 with both the static
   and live evidence, F-4 as an architectural observation. Ask explicitly whether these are
   known accepted risks: a "known and accepted" answer is itself a publishable data point about
   the interoperability threat model.
3. **90-day embargo**, extendable. Note that Google states the implementation had internal
   review, red teaming and an independent assessment, so expect scrutiny.
4. **Ethics.** All work on our own devices. The lab is **not** RF-isolated, five ambient AWDL
   peers were present in the July capture and the Task B log shows an active neighbouring
   cluster. This must be resolved before any transmitting experiment, both for ethics and because
   results will otherwise be noisy.
5. **Do not publish** internal source paths, symbol offsets, or reconstructed election logic in
   a form constituting a working attack tool. Describe at protocol level; release artefacts
   through the venue's process after embargo.

---

## 8. Retraction log

Kept deliberately. A paper's credibility depends on it, and the pattern is worth a paragraph in
the methodology section.

1. **Transport identification.** Argued AWDL → conceded Wi-Fi Aware on official EU documents →
   returned to AWDL when device data arrived. Root cause: the documents described the
   *sanctioned* mechanism, not the *deployed* one.
2. **"Consent misbinding".** Imprecise. AirDrop does bind consent to the session; the accurate
   claim is that the binding target has no identity.
3. **A reachable assertion as remote crash.** Inferred from two strings sitting next to each
   other in the binary. The instructions showed it was an ordinary log call. Retracted.
4. **"Master election implies AWDL".** Weak reasoning that reached a correct conclusion by luck.
   The real proof was the synchronisation structure and the frame format.
5. **A missing limit inferred from a diagnostic string**, with a value taken from a third-party
   screenshot never verified. Withdrawn.

**The pattern.** Every retraction came from treating an artefact *about* the system (a string, a
name, an official document, a screenshot) as evidence *of* its behaviour. Every correction came
from reading instructions, bytes, or device logs. For a paper on reverse-engineering an
undocumented protocol, that is a generalisable methodological lesson and stating it makes the
work more credible, not less.

---

## Appendix A: Technical evidence index

| Claim | Where the evidence sits |
|---|---|
| Privilege model, capabilities | daemon init script |
| AIDL service exposure | service manifest; confirmed live in `dumpsys -l` |
| Permissions | manifests; confirmed granted in `dumpsys package` |
| Internal module map, crate versions | panic-location strings in the native library |
| Absence of cryptography | exhaustive string search, both binaries, false positives excluded |
| F-1 accept-all trust manager and hostname verifier | decompiled classes `bth`, `brv`, installed in `po.r` |
| F-1 is the AirDrop path | call graph: `bte.a` / `bte.c` call `po.r` **and** emit `/Discover` |
| Receiver requests no client certificate | `setNeedClientAuth` / `setWantClientAuth` absent |
| F-5 RSA per connection | decompiled `bqp.b`, socket-accepted callback |
| F-3 static control flow | disassembly at `0x1dfb18`, `0x1e291c`, `0x1e2bb0` |
| F-3 live confirmation | Task B log, 12:31:40.976, PID 987 thread 14623 |
| Absent Apple ID field | `SenderRecordData` zero hits; `SenderID` etc. present |
| Filename sanitiser | `btq.c` prefix/suffix/global-replace lists; applied in `op.m` |
| Parser robustness | DNS error variants incl. compression-pointer cases |
| F-8 country → channel table | phenotype configuration protobuf, ~250 flags decoded |
| F-8 live corroboration | Task B `channel_seq`: 15 × ch 44, 1 × ch 6 |
| Adapter capability | RTL8814AU driver lacks the active-monitor feature |
