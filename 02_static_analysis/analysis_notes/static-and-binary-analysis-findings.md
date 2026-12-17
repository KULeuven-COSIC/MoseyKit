# Mosey: Static and Binary Analysis Findings

**Target:** Google Quick Share ↔ Apple AirDrop interoperability layer ("Mosey")
**Artefacts analysed:** `mosey_server`, `libmosey_daemon_ffi.so`, `MoseyApp.apk` (v1.0.922413470, versionCode 20065), `mosey.rc`, permission manifests, AIDL HAL manifest
**Date of analysis:** 29 July 2026
**Analyst context:** the study group, academic security research, pre-disclosure

> **Status: PRE-DISCLOSURE. Do not circulate outside the project team.** Findings 1–4 should
> go to Google VRP before any public writing. See §7.

[Editor's note, August 2026: the pre-disclosure banner above was true when this note was written.
Disclosure has since happened: both vendors were notified on 15 August 2026, as recorded in the
paper's Responsible Disclosure section.]


---

## 1. Executive summary

Mosey is Google's userspace re-implementation of Apple Wireless Direct Link (AWDL) plus the
AirDrop application protocol, shipped as a privileged Android system component. Static
analysis of the shipped binaries confirms the transport conclusion from the packet captures
and, more importantly, establishes the **authentication model** of the interoperability path.

The central result:

> **There is no cryptographic peer authentication anywhere in the Mosey stack.**
> The link layer has no cryptography at all. The application-layer TLS session is
> configured to accept **any** certificate and **any** hostname. The only thing standing
> between an attacker and a file transfer is a human reading a device name off a screen.

This is now established from the shipped code, not inferred from behaviour. It is the
empirical foundation for the consent-misbinding attack.

---

## 2. Architecture, as reconstructed

Internal Google source tree (leaked via Rust panic-location strings):
`location/nearby/protocolx/`

| Crate | Modules | Responsibility |
|---|---|---|
| `mosey_frame` | `af/mod.rs`, `tlv/mod.rs`, `tlv/cs.rs`, `tlv/sr.rs` | 802.11 action-frame and AWDL TLV parsing (channel sequence, service response) |
| `mosey` | `protocol/sy.rs`, `sy_tlv.rs`, `peer.rs`, `md/mod.rs`, `md/sr_lookup.rs`, `md/sy_res.rs`, `util.rs` | AWDL synchronisation, master election, peer table, embedded mDNS |
| `mosey_daemon` | `ifc/ic.rs`, `ifc/nl.rs`, `network_io.rs`, `sys_network_manager.rs` | netlink / nl80211, interface lifecycle, `mosey0` tun |
| `mosey_daemon_ffi` | `lib.rs` | FFI boundary (5 exports) |

Third-party Rust crates: `tokio v1`, `pcap v2`, `tun_rs v2`, `wl_nl80211 v0.3`,
`netlink_packet_route v0.25`, `netlink_packet_core v0.8`, `netlink_proto v0.12`,
`netlink_sys v0.8`, `netlink_packet_generic v0.4`, `genetlink v0.2`,
`crossbeam_channel v0.5`, `etherparse v0.18`, `lazy_static v1`, `rand_core v0.9`,
`signal_hook_registry v1`. Parsing uses `nom` combinators (positive: safe parser
construction). libpcap is statically linked.

Process and privilege model (`mosey.rc`):

```
service mosey_server /system_ext/bin/mosey_server
    user system
    group system inet
    disabled
    capabilities NET_ADMIN NET_RAW
```

Exposed as an AIDL HAL: `com.google.android.moseyservice` / `IMoseyService/default`,
`type="framework"`, version 9.0. `mosey_server` links `libbinder_ndk` and `dlopen`s
`libmosey_daemon_ffi.so`. FFI surface is small and clean: `mosey_start_5`, `mosey_stop`,
`mosey_update`, `mosey_reset`, `mosey_dump`.

Data flow:

```
radiotap0 (monitor mode, raw 802.11 inject/capture, libpcap)
  → Mosey Rust AWDL stack (sync, master election, TLV, embedded mDNS)
    → mosey0 (virtual tun iface, IPv6 link-local)
      → MoseyApp.apk: OkHttp 4.12.0 + TLS 1.3 → AirDrop HTTP (Discover / Ask / Upload)
```

App-layer confirmations: `AirDrop/1.0`, `_airdrop._tcp`, `/Upload`, `Discover`,
`okhttp/4.12.0`, `Ljavax/net/ssl/*`, `com/google/android/mosey/security/SslContextProvider`.

Channel set is restricted to **three** channels: `Ch6`, `Ch44`, `Ch149`.

---

## 3. Findings

### F-1. AirDrop TLS client disables certificate validation and hostname verification
**Severity: HIGH. CWE-295 (Improper Certificate Validation), CWE-297 (Improper Validation of
Certificate with Host Mismatch).**

The outgoing (sender-side) AirDrop HTTP client is built in `Lpo;->r(Duration, bkx)`, which
returns the OkHttp client. Decompiled:

```java
bth v0_1 = new bth();                          // custom X509TrustManager
SSLContext ctx = SSLContext.getInstance("TLSv1.3");
TrustManager[] tms = new TrustManager[1];
tms[0] = v0_1;
ctx.init(0, tms, new SecureRandom());          // keyManagers = null  → no client cert
SSLSocketFactory sf = ctx.getSocketFactory();
...
builder.l = sf;                                // sslSocketFactory
builder.m = v0_1;                              // trustManager
builder.p = new brv();                         // hostnameVerifier
return new dxw(builder);                       // OkHttpClient
```

The two installed objects:

```java
class bth implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] p1, String p2) { return; }   // empty
    public void checkServerTrusted(X509Certificate[] p1, String p2) { return; }   // empty
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
}

class brv implements HostnameVerifier {
    public boolean verify(String p1, SSLSession p2) { return 1; }                 // always true
}
```

`checkServerTrusted` has an empty body: **every** certificate is accepted, including one
generated by an attacker seconds earlier. `verify` returns true unconditionally: the
certificate is not bound to the peer's address or name. `keyManagers` is null, so no client
certificate is presented either.

Consequence: the TLS session provides confidentiality against a *passive* eavesdropper and
nothing at all against an *active* on-air attacker. There is no cryptographic identity
attached to either endpoint.

A second accept-all trust manager exists (`Lcul;`, which additionally strips the KeyUsage
critical-extension OID `198.51.100.18` before returning without validation) but it is installed
only in a fallback path in `Lcuo;-><clinit>` that triggers if
`SSLContext.getInstance("Default")` throws. On Android that does not normally happen, so
treat `Lcul;` as effectively dead code. `Lecb;` is OkHttp's legitimate `OkHostnameVerifier`,
used on other (Google backend) connections.

**Honest framing for the paper.** Apple's own AirDrop uses self-signed certificates without
peer verification in Everyone mode (CISPA's Protocol Prying, Table 2, layer 3). Mosey is
therefore *matching the peer protocol's design*, not being uniquely negligent. The correct
claim is not "Google shipped a broken TLS client" but:

> The cross-ecosystem interoperability path inherits AirDrop's unauthenticated-TLS design and
> adds no compensating authentication of its own, so for non-contact transfers the entire
> trust decision rests on a user comparing an attacker-controllable plaintext device name.

That is a protocol-composition finding, which is stronger and more defensible than a
bug report.

### F-2. No cryptography whatsoever in the link-layer daemon
**Severity: HIGH (as a composed risk). CWE-306 (Missing Authentication for Critical Function).**

Exhaustive search of `mosey_server` and `libmosey_daemon_ffi.so` for cryptographic
primitives returns **nothing**: no AES, GCM, ChaCha20, SHA-2, HMAC, ECDH, ECDSA, Ed25519,
X25519, RSA, HKDF, no TLS/DTLS library, no certificate handling, no signature verification,
no key management. Verified negatives:

- The two apparent "TLS" hits in `mosey_server` are Thread-Local Storage runtime errors
  (`the System allocator may not use TLS with destructors`, `out of TLS keys`).
- The apparent "Encryption" hits in the FFI library are `etherparse`'s IANA IP
  protocol-number name table (`IP with Encryption`, `any private encryption scheme`).
- The apparent "ring" hits are libpcap strings about token ring.
- No `NL80211_CMD_{NEW,SET,GET,DEL}_KEY` or `SET_PMK` usage; nl80211 cipher names appear
  only as enum definitions in `wl_nl80211`.
- `rand_core v0.9` is present for randomness (MAC/sequence generation), not for a cipher.

So the AWDL link layer as implemented has no authentication, no encryption and no integrity
protection. Any device within radio range that speaks AWDL can join the cluster, be entered
into the peer table, and inject frames. This is consistent with the monitor capture, where
AWDL data frames carried cleartext IPv6/ICMPv6 with the 802.11 Protected bit clear.

This is inherited from AWDL's design (an Apple protocol), so it is a **design limitation of
the chosen interoperability mechanism** rather than a Google implementation defect. Its
significance is that it is the substrate that makes F-1 practically exploitable.

### F-3. Master election accepts self-inconsistent parameters from unauthenticated peers
**Severity: MEDIUM–HIGH. Requires dynamic confirmation.**

`mosey/src/protocol/sy.rs` implements AWDL master election over unauthenticated broadcast
frames. The election state is attacker-supplied: `ElectionParams` / `ElectionParamsV2` carry
`master_counter`, `master_metric`, `self_counter`, `self_metric`, `distance_to_master`,
`top_master_addr`, `top_master_metric`, and `MasterScore { counter, metric,
distance_to_top_master, submaster_addr }`.

The code contains explicit consistency checks that detect contradictory state:

```
"Selected new master that doesn't think it's a master: "
"has higher master score than its master: "
"has zero distance to master, but master is "
"has zero distance to master, but has a different metric ("
"has zero distance to master, but has a different counter ("
"Failed to deserialize ElectionParams: "
"Failed to deserialize ElectionParamsV2: "
"New master has been elected: "
```

The phrasing of the first string is the important one: *"Selected new master that doesn't
think it's a master"* is written in the past tense of an action already taken. This strongly
suggests the implementation **logs the anomaly and proceeds with the selection** rather than
rejecting the peer.

If confirmed, an unauthenticated nearby attacker can advertise a winning master score and
take over cluster synchronisation, thereby controlling the availability-window schedule and
channel sequence that honest peers follow. That yields denial of service and a timing
primitive useful for the relay/misbinding attack.

**This finding is not proven by static strings alone.** Log strings show that the condition
is *detected*; they do not prove the control flow that follows. Confirming it requires either
decompiling `sy.rs`'s election routine in Ghidra or an on-air experiment with crafted
election parameters. Do not state it as fact in the paper until one of those is done.

Related robustness signals in the same area:

- `Missing ChannelSeq TLV; filled in with data from SyncParams`: missing attacker-controlled
  TLV is *substituted*, not rejected.
- `Unexpected presence mode / EW count / step`, `Unexpected fill channel / dup count`,
  `Ignored trailing info`, `InvalidTlv { remaining tlv data: 0x…}`, anomalies logged.
- `synthetic_mdns_services_with_muted_tlv_extraction_errors`: a peer-table field that
  explicitly counts synthetic mDNS services whose TLV extraction errors were **muted**.
  Deliberately suppressing parse errors on unauthenticated input is a robustness smell and a
  good lead.
- `peer_signal_min_threshold` / `peer_master_signal_min_threshold` / `AntennaSignalThreshold`:
  RSSI gating exists. This is a mild anti-spoofing measure (an attacker must be close
  enough / loud enough) but RSSI is trivially controllable by transmit power and proximity,
  so it is not a security control.
- `Dropping packet with mismatched src address`: some source-address consistency checking
  does exist on the data path. Worth characterising precisely; it may constrain naive
  spoofing.

### F-4. Privilege and attack-surface mismatch in `mosey_server`
**Severity: MEDIUM–HIGH (architectural).**

`mosey_server` runs as **UID `system`**, groups `system inet`, holding **`CAP_NET_ADMIN` and
`CAP_NET_RAW`**, and its job is to parse **unauthenticated 802.11 frames received from the
air** via a monitor-mode interface. Hundreds of broadcast action frames are processed before
any user interaction (the monitor capture shows 544 AWDL action frames in ~19 s).

Rust removes the memory-corruption classes that made the equivalent Apple surface
catastrophic (Beer's AWDL kernel exploit), which is a genuine and creditable design decision.
It does not remove:

- panics (`unwrap`/`expect`/indexing/arithmetic overflow) → process abort → **remote DoS of a
  privileged system service** reachable from radio proximity;
- resource exhaustion (CPU, memory, unbounded collections);
- state-machine and logic errors;
- unsafe/FFI boundary errors (libpcap and netlink are both C interfaces reached via FFI).

One concrete panic candidate is present in the string table: the message
`Unexpected extension window counts: ` sits adjacent to
`assertion `left == right` failed`, i.e. an `assert_eq!` on extension-window counts derived
from attacker-supplied synchronisation parameters. Also present: `social_channels should not
be empty`, `Channel list cannot be empty`, `Channel list cannot exceed u8::MAX + 1`.

With `NET_ADMIN`, the daemon can reconfigure networking; the app holds
`MANAGE_WIFI_NETWORK_SELECTION` and the logs show
`Disconnect Wi-Fi because STA and mosey are running on the same band`. A logic-level compromise
of the daemon therefore has network-control consequences beyond the transfer itself.

### F-5. RSA-2048 key generation on every accepted connection
**Severity: MEDIUM. CWE-400 (Uncontrolled Resource Consumption).**

In `Lbqp;->b(cuw)`, which is the socket-accepted callback (it begins by handling
`"Accepted a socket but listening port is unknown."`), the receiver performs, **per accepted
connection**:

```java
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
kpg.initialize(2048);
KeyPair kp = kpg.generateKeyPair();          // fresh RSA-2048 per connection
// build self-signed cert, validity now → now + 1 year, random 128-bit serial
KeyStore ks = KeyStore.getInstance("PKCS12");
ks.load(null, null);
ks.setKeyEntry("selfsigned", kp.getPrivate(), password, new X509Certificate[]{cert});
KeyManagerFactory kmf = KeyManagerFactory.getInstance(getDefaultAlgorithm());
kmf.init(ks, password);
TrustManagerFactory tmf = TrustManagerFactory.getInstance(getDefaultAlgorithm());
tmf.init(ks);                                 // trust store = its own self-signed cert
SSLContext ctx = SSLContext.getInstance("TLSv1.3");
ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), 0);
SSLEngine eng = ctx.createSSLEngine();
eng.setEnabledProtocols(new String[]{"TLSv1.3"});
```

RSA-2048 generation costs on the order of 100 ms to several hundred ms on a mobile CPU. An
unauthenticated attacker in radio range who repeatedly opens connections forces repeated
key generation, giving a cheap asymmetric CPU-exhaustion DoS against a privileged process.
Ephemeral ECDSA/X25519, or one cached key with a short lifetime, would be the obvious fix.

Positive notes in the same routine: **TLS 1.3 pinned** (`getInstance("TLSv1.3")` plus
`setEnabledProtocols(["TLSv1.3"])`), and a 128-bit random serial from `SecureRandom`. On the
receiver side the trust store is initialised with its own keystore, so if client
authentication is not requested this trust manager is simply unused, the receiver is
"encryption only" rather than actively accept-all. The active accept-all is on the sender
side (F-1).

### F-6. Hardcoded keystore password
**Severity: LOW (hygiene). CWE-798 in the literal sense, negligible in practice.**

The PKCS12 keystore password is the literal `"password"`, emitted as a char array
`{112, 97, 115, 115, 119, 111, 114, 100}`. The keystore is in-memory and ephemeral (created
and discarded per connection), so there is no meaningful secret to steal. It would
nonetheless fail a security code review and is worth one sentence in the paper as evidence
of the general "encryption without authentication" posture.

### F-7. Plaintext identity broadcast and linkability
**Severity: MEDIUM (privacy), pending lifetime measurement.**

Confirmed in the APK string table: `advertisePlaintextDeviceName=`, `deviceName=`,
`displayName=`, `localDeviceName=`. Combined with the mDNS records observed on air
(`dnm=iPad`, `sid=<UUID>`, `at=<12 hex>`, `sn=com.apple.sharingd.AirDrop`), the discovery
layer broadcasts a human-meaningful device name plus two stable-looking identifiers in clear
text over an unauthenticated link.

Two consequences:

1. **Spoofing primitive.** The attacker does not need to guess anything: name, instance name,
   `sid` and `at` are all sniffable and replayable. This is what makes the evil-twin and
   misbinding experiments cheap.
2. **Tracking.** If `sid` (a UUID, therefore per-device rather than a hash of the service
   name) and `at` persist across MAC rotation, AirDrop toggles and reboots, they defeat the
   MAC randomisation that is otherwise correctly implemented. Measure this: same device
   across reboot and toggle, plus a second device for cross-device uniqueness.

Also relevant: the app is granted, by default and **not user-controllable**
(`default-permissions` "fixed" grants), `ACCESS_BACKGROUND_LOCATION` and
`ACCESS_MEDIA_LOCATION`. The latter grants access to GPS coordinates embedded in photo EXIF.
Both are arguably justified by the feature (nearby-device discovery historically requires
location; EXIF access is needed to strip or preserve metadata on transfer), but they belong in
a privacy discussion, particularly since the shipped `liblivephoto_puller_jni.so` does parse
EXIF (see F-9).

### F-8. `allowBackup="true"` on a privileged system component
**Severity: LOW–MEDIUM.**

`AndroidManifest.xml` sets `android:allowBackup="true"` on the application, and no
`networkSecurityConfig` is declared (there is no `res/xml/` directory). For a privileged
`system_ext` component that handles received files and peer state, `allowBackup="true"` is a
questionable default. Worth verifying what is actually in the app's data directory before
claiming impact.

### F-9. Bundled media-parsing native library
**Severity: MEDIUM (attack surface, no specific bug identified).**

`lib/arm64-v8a/liblivephoto_puller_jni.so` (768 KB) exports
`Java_com_google_android_mosey_livephoto_LivePhotoPuller_writeImageContentId` and
`…_writeVideoContentId`, and its strings show parsers for **HEIF/HEIC, AVIF, JPEG, PNG, WebP,
TIFF, MP4/QuickTime** containers and a full **EXIF** tag table. This parses attacker-supplied
media received over AirDrop inside the privileged app process.

Rust idioms in the string table (`Utf8Error valid_up_to error_len`, `ParseIntError`,
`from_u8_vec_res`) suggest the library is Rust, so memory-safety bugs are unlikely; panics
and logic bugs remain possible. Flagging as surface, not as a finding.

### F-10. Undetermined: is consent bound to the transport peer?
**Severity unknown: this is the open question the paper turns on.**

The APK contains a rich consent/identity vocabulary, and this is where the next work should
concentrate:

```
ShareTarget<version, id, deviceName, fullName, imageUri, type,
  fileAttachmentSize, unredactedFileAttachmentSize, textAttachmentSize,
  wifiCredentialsAttachmentSize, appAttachmentSize, streamAttachmentSize,
  folderAttachmentSize, isKnown, isIncoming, groupName, action, isExternal,
  deviceId, hasSharedAccount, useCase, modelName,
  isOutgoingQrCodeMatching, isSharingOverCloud, vendorId, supportsPin>
```

plus `matchesLocalQrCode=`, `hasOngoingQrCodeSession=`, `qrCodeHandshakeRequired=false`,
`, secret=`, `AWAITING_REMOTE_ACCEPTANCE`, `AWAITING_REMOTE_ACCEPTANCE_FAILED`,
`ASK request accepted.`, `ASK request rejected by receiver.`,
`Failing ask request: localDeviceName is null`,
`Failing discover request: deviceName is null.`,
`TransferId %s already in use. Rejecting incoming transfer.`,
`Discovery result for %s does not match, stopping`,
`Skipping target %s because it's a Google device.`

Three things stand out.

1. **`supportsPin` and the QR-code fields are the PIN/pre-pairing mechanism.** This is almost
   certainly the app-side counterpart of the `_appsvcprepair._tcp` /
   `_applicationservicepairing._tcp` services seen on air, and plausibly of Apple's iOS 26.2
   AirDrop codes. `qrCodeHandshakeRequired=false` in the shipped default is the interesting
   part: the strong pairing path exists but is **not required** for the Everyone-mode
   stranger transfer. Establishing that precisely, and whether the interop can be forced onto
   or off the PIN path, is the most novel result available.
2. **`Discovery result for %s does not match, stopping`** proves *some* matching between a
   discovery result and a subsequent step exists. Characterising exactly what is compared
   (name? instance? `sid`? address?) is the direct answer to the binding question.
3. **`TransferId %s already in use. Rejecting incoming transfer.`** shows transfer IDs are
   tracked for uniqueness, which may or may not amount to session binding.

Static analysis cannot settle this because the class names are obfuscated (R8) and the
consent flow is spread across coroutine state machines. It needs Frida tracing on the FFI/JNI
boundary and the OkHttp call sites during a live transfer. **Do not assert "consent is
unbound" in the paper until this is traced.** The correct current statement is that no
cryptographic identity exists for consent to bind *to*, which is established, while whether
the implementation binds consent to a transport-level handle is still open.

---

## 4. Risk summary

Severity reflects exploitability from unauthenticated radio proximity (10–30 m) combined with
impact, in the deployed Everyone-mode configuration.

| # | Finding | Class | Severity | Confidence |
|---|---|---|---|---|
| F-1 | Sender-side TLS accepts any certificate and any hostname; no client cert | CWE-295 / CWE-297 | **HIGH** | Confirmed (decompiled) |
| F-2 | No cryptography at all in the AWDL link layer | CWE-306 | **HIGH** (composed) | Confirmed (exhaustive negative) |
| F-3 | Master election proceeds on self-inconsistent unauthenticated input | CWE-290 / CWE-345 | **MED–HIGH** | Strong inference; needs dynamic proof |
| F-4 | system-UID + NET_ADMIN/NET_RAW process parses unauthenticated air frames | Architectural | **MED–HIGH** | Confirmed |
| F-5 | RSA-2048 keygen per accepted connection → CPU exhaustion | CWE-400 | **MEDIUM** | Confirmed (decompiled) |
| F-7 | Plaintext device name + `sid`/`at` broadcast; linkability | Privacy | **MEDIUM** | Confirmed on air; lifetime unmeasured |
| F-9 | Bundled HEIF/EXIF/MP4 parser on attacker-supplied media | Surface | **MEDIUM** | Surface only, no bug found |
| F-8 | `allowBackup="true"` on privileged component; no network security config | Hardening | **LOW–MED** | Confirmed; impact unverified |
| F-6 | Hardcoded ephemeral keystore password `"password"` | CWE-798 | **LOW** | Confirmed; negligible impact |
| - | Channel set restricted to 6 / 44 / 149 | Attacker convenience | **LOW** | Confirmed |
| - | `ExternalSharingService` exported, guarded by `ACCESS_NEARBY_SHARE_API` | To verify | **LOW** | Verify protection level |
| F-10 | Consent-to-transport binding | Open question | **TBD** | Requires Frida tracing |

Composite risk, which is the paper's actual claim: F-2 gives an attacker a seat on the link,
F-1 removes any cryptographic peer identity above it, and F-7 hands over the exact identifiers
needed to impersonate a peer. The residual defence is a human comparing a device name. That
composition, not any single item, is the contribution.

### What Mosey gets right (needed for a balanced paper)

- **Rust throughout the link layer**, eliminating the memory-corruption class that made the
  equivalent Apple surface exploitable to kernel RCE.
- **`nom` parser combinators** rather than hand-rolled pointer arithmetic.
- **TLS 1.3 pinned** on both sides, with `setEnabledProtocols` explicitly narrowing.
- **MAC randomisation** on `mosey0` (locally administered addresses, fresh per start).
- **RSSI thresholds** and staleness eviction on the peer table.
- **Small, clean FFI surface** (5 exported functions).
- **`SecureRandom`** for certificate serial numbers.
- Anomaly detection *exists* in the election path: the issue is the response to it, not
  blindness to it.

---

## 5. What is missing from the artefact set

Worth collecting from the device, in rough priority order:

1. **SELinux policy** for the daemon (`mosey.te`, `file_contexts`, or the compiled
   `sepolicy` fragments). `NET_ADMIN` + `NET_RAW` + system UID is only half the story;
   SELinux is what actually bounds it. Needed for F-4 to be a rigorous claim.
2. **The AIDL interface definition** for `IMoseyService` (the `.aidl`, or
   `dumpsys -l | grep mosey` plus the interface descriptor). Defines the app→daemon boundary
   and whether any other process can reach it.
3. **`dumpsys package com.google.android.mosey`**: actual granted permissions at runtime and
   the protection level of `com.google.android.gms.permission.ACCESS_NEARBY_SHARE_API`
   (needed to close out the exported-service question).
4. **`adb shell pm path com.google.android.mosey`** output verbatim, to confirm there are no
   split APKs we are missing.
5. **`/proc/<pid>/maps`** from the *running* daemon, to confirm which libraries actually load
   (and whether anything beyond `libmosey_daemon_ffi.so` is pulled in).
6. **The GMS Nearby side.** Much of the consent/ShareTarget vocabulary is in this APK, but
   Quick Share proper lives in GMS (`com.google.android.gms`). If F-10 tracing shows the
   consent decision is taken in GMS rather than MoseyApp, we will need that module too.
7. **A second device's `sid`/`at`** plus the same device across reboot and AirDrop toggle, for
   F-7's lifetime measurement. (This is a capture task, not an extraction task.)

Low value, no need to chase: `MoseyApp-16-438144057` is an ART profile/metadata blob; the
`.pb` files are Phenotype feature-flag manifests (flag IDs only, no security content); the
`.vdex`/`.dex.staged` files are just the AOT artefacts of the APK we already have.

---

## 6. What this changes for the project

The static analysis has done something the captures could not: it has established the
**authentication model** from the shipped code. Three consequences.

**The attack is now motivated by code, not by hypothesis.** Previously "TLS may not
authenticate the peer" was an inference from Apple's behaviour. Now `checkServerTrusted` is
demonstrably an empty method and `verify` demonstrably returns true. Any evil-twin or relay
experiment is predicted to succeed at the TLS layer, and if it fails, the reason is
elsewhere (application-layer binding, F-10), which is itself the interesting result.

**The paper's framing should be protocol composition, not vulnerability disclosure.** Every
individual layer is defensible in isolation: AWDL has no security because Apple designed it
that way; the TLS client accepts anything because the peer only ever offers a self-signed
certificate; consent exists because the user is asked. The failure is in the composition, and
in the fact that the composed system's only authentication is a human string comparison that
Google's own security post explicitly relies on. That is a cross-layer result, which is what
top-tier venues reward.

**F-10 is the critical path.** Whether consent binds to a transport handle decides between
"usability weakness" and "cross-layer misbinding attack". It cannot be answered statically.
Frida tracing on the JNI/FFI boundary and the OkHttp call sites during a live transfer is now
the highest-value next step, and it is a task that suits the remaining internship time.

---

## 7. Responsible disclosure

Findings F-1, F-3, F-4 and F-5 are reportable defects in shipped code affecting a large
Android device population. Before any submission or preprint:

1. **Report to Google VRP** (`bughunters.google.com`) with the decompiled evidence for F-1
   and F-5 (both are concrete and confirmed), F-4 as an architectural observation, and F-3
   flagged as requiring confirmation. Apple is not implicated by these particular findings;
   the unauthenticated-TLS design is Apple's, but that is already public via CISPA's paper.
2. **Standard 90-day embargo** from report date, extendable by agreement, before public
   disclosure. Note that Google states the implementation underwent internal review, red
   teaming and an independent NetSPI assessment, so expect scrutiny of whether these are
   already-known accepted risks; ask explicitly, since a "known and accepted" answer is
   itself a publishable data point about the interoperability threat model.
3. **Ethics.** All work on devices we own, isolated RF environment, no bystander devices in
   range. If the evil-twin experiments proceed, use a shielded environment or a controlled
   channel and confirm no third-party AWDL peers are present in captures (the July capture
   already shows 5 ambient peers on channel 44, which is a real concern; the campus is not
   an isolated environment).
4. **Do not publish** the internal source-tree paths, exact symbol offsets, or the
   reconstructed election logic in a form that constitutes a working attack tool. Describe at
   the protocol level; release artefacts, if any, through the venue's artefact process after
   the embargo, following exactly the model CISPA used.
5. Keep a dated disclosure log from the first report onward; venues increasingly require the
   timeline.

---

## Appendix A. Evidence index

| Claim | Where |
|---|---|
| Privilege model, capabilities | `mosey.rc` |
| AIDL HAL exposure | `manifest_mosey.xml` |
| Privileged and default-granted permissions | `privapp-permissions-…xml`, `default-permissions-…xml`, `AndroidManifest.xml` |
| Internal source tree, module map | Rust panic-location strings in `libmosey_daemon_ffi.so` |
| Crate versions | `third_party/rust/<crate>/v<ver>` strings |
| Absence of cryptography | exhaustive string search, both native binaries |
| FFI export surface | `readelf --dyn-syms libmosey_daemon_ffi.so` |
| Accept-all trust manager and hostname verifier | decompiled `Lbth;`, `Lbrv;`, installed in `Lpo;->r` |
| Fallback accept-all TM (dead path) | `Lcul;`, `Lcuo;-><clinit>` |
| Receiver-side self-signed cert, per-connection RSA | decompiled `Lbqp;->b(cuw)` |
| Hardcoded keystore password | char array in `Lbqp;->b` |
| Election consistency checks | string table, `mosey/src/protocol/sy.rs` region |
| Panic candidate | `Unexpected extension window counts` + `assertion left == right failed` |
| Consent / ShareTarget / PIN vocabulary | `classes*.dex` string table |
| Media parser surface | `liblivephoto_puller_jni.so` exports and strings |
| App version | `versionName 1.0.922413470`, `versionCode 20065`, minSdk/targetSdk 36 |
