# Pillar 1: Static & Binary Analysis Notebook

**Target:** Mosey (Google Quick Share ↔ Apple AirDrop interoperability layer)
**Artefacts:** `mosey_server`, `libmosey_daemon_ffi.so`, `MoseyApp.apk` v1.0.922413470 (vc 20065)
**Status:** LIVING DOCUMENT, appended as analysis proceeds
**Last updated:** session 2 (30 July 2026)

> **PRE-DISCLOSURE. Team only.** Confirmed defects go to Google VRP before any writing.

[Editor's note, August 2026: the pre-disclosure banner above was true when this note was written.
Disclosure has since happened: both vendors were notified on 15 August 2026, as recorded in the
paper's Responsible Disclosure section.]

---

## How to read this

Each question gets a verdict:

| Verdict | Meaning |
|---|---|
| **CONFIRMED** | Established from code. Safe to state as fact in the paper. |
| **REFUTED** | Hypothesis tested and found false. Retracted. |
| **DEFENDED** | We looked for a weakness; the code correctly defends. Negative result, still publishable. |
| **OPEN** | Not yet resolved. |
| **NEEDS-DYNAMIC** | Cannot be settled statically. Requires Frida on device. |

---

## Session 2 results

### Q5: Is the accept-all TLS client actually the AirDrop client? → **CONFIRMED**

Previously F-1 rested on the fact that `Lpo;->r` builds an OkHttp client with an
accept-everything trust manager. The open objection was that the APK contains several HTTP
clients (Google backends, telemetry), so this one might not be the AirDrop path.

Call-graph analysis settles it. `Lpo;->r` has exactly three callers:

```
Lbst;->a(Ljava/lang/Object;)Ljava/lang/Object;
Lbte;->a(J Ldiu; Ldnp; Ldee;)Ljava/lang/Object;
Lbte;->c(J Ldiu; Ldnp; Ldee;)Ljava/lang/Object;
```

Independently, scanning for AirDrop protocol strings in method bodies:

```
Lbte;->a(J Ldiu; Ldnp; Ldee;)   refs=['/Discover']
Lbte;->c(J Ldiu; Ldnp; Ldee;)   refs=['/Discover']
Lbnc;->a(Ljava/lang/Object;)    refs=['/Discover','/Ask','/Upload']
Lbsy;->a / Lbta;->a / Lbtb;->a  refs=['AirDrop/1.0']
Lbjf;->c(Lbsj;)Z, Lbrc;->k      refs=['_airdrop._tcp']
```

`Lbte;->a` and `Lbte;->c` **both call the accept-all client factory and both emit `/Discover`**.
Same methods, both facts. The accept-all TLS client is the AirDrop client.

**Paper-ready statement:** the outgoing AirDrop TLS client installs an `X509TrustManager`
whose `checkServerTrusted` body is empty and a `HostnameVerifier` returning
unconditional true, and this client is the one used to issue AirDrop `/Discover`,
`/Ask` and `/Upload` requests.

Also mapped, useful for the sequence diagram:
- `Lbrc;`: central AirDrop service class (also the field held by the SSL context provider `Lbqp;`)
- `Lbnc;->a`: endpoint router (`/Discover`, `/Ask`, `/Upload`)
- `Lbsy;`, `Lbta;`, `Lbtb;`: request constructors (set `AirDrop/1.0` user agent)
- `Lbqm;->c(InetSocketAddress, Lwh;, Lble;)`: incoming Ask handler
- `Lbqq;->a`: CPIO extraction / file writer
- `Lbjz;`: `MoseyFileAttachment`
- `Lbjj;`/`Lbjk;`: CPIO entry parser; `Ledo;`/`Ledp;`/`Ledq;`: CPIO library
- `Lbjh;`: chunked inflater (DVZip)
- `Lbtq;`: filename/MIME utility (contains the sanitiser)

### F-3: Master election accepts self-inconsistent parameters → **CONFIRMED**

Upgraded from "strong inference" to confirmed, by disassembly rather than by log strings.

Method: decoded all 357,465 AArch64 instructions in `libmosey_daemon_ffi.so` with capstone,
then resolved references to the election log strings. Note for anyone repeating this: the
strings are **length-prefixed** in Rust's static table, so the `adrp`/`add` pair resolves to
`string_addr - 1`. My first pass missed every one of them by a single byte.

Site: `0x1dfb18` ("Selected new master that doesn't think it's a master").

```
0x1dfad8  cmp   x9, x8
0x1dfadc  b.eq  #0x1dfb38        ; consistent -> skip warning
0x1dfae0  cmp   x8, x27
0x1dfae4  b.eq  #0x1dfb38        ; skip
0x1dfae8  ldr   x8, [x28]
0x1dfaec  cmp   x8, #2           ; log::max_level() >= Warn ?
0x1dfaf0  b.lo  #0x1dfb38        ; level too low -> skip
0x1dfaf4 … 0x1dfb34             ; build fmt::Arguments, call logger @0x1f5f34
0x1dfb38  add   x8, sp, #0x88    ; *** BOTH PATHS CONVERGE ***
0x1dfb48  bl    #0x1e7518        ; proceeds
0x1dfb6c  stp   w21, w22, ...    ; commits new master state
0x1dfbf0  adrp  x0, …            ; "New master has been elected: <> (<>), was <> (<>)"
0x1dfc18  bl    #0x1eec84        ; commit
0x1dfc38  ret
```

Every anomaly branch jumps **forward into the code that continues**. No early return, no
error path, no rejection.

Site `0x1e291c` ("Peer <> has zero distance to master, but master is <>") has the same shape,
three checks in sequence, and is worse: at `0x1e297c` and `0x1e29c8` the code executes
`mov w23, w13` / `mov w23, w26`, i.e. **it copies the peer's contradictory value into the
working register** on the anomalous path. It does not merely tolerate inconsistent state, it
adopts it.

The pattern generalises. Eight distinct checks, all detect-and-continue:

1. Selected new master that doesn't think it's a master
2. Peer has zero distance to master, but master is X
3. Peer has zero distance to master, but has a different metric
4. Peer has zero distance to master, but has a different counter
5. Unexpected extension window counts
6. Unexpected presence mode / EW count / step
7. Unexpected fill channel / dup count
8. `Missing ChannelSeq TLV; filled in with data from SyncParams`: *substitutes* absent
   attacker-controlled data rather than rejecting

**Framing for the paper.** This is a rational engineering trade-off, not incompetence. When
you reimplement someone else's undocumented protocol, rejecting input you don't fully
understand breaks interoperability with devices you cannot test. Google chose robustness
over validation. The security consequence is that an unauthenticated peer in radio range
controls the victim's availability-window schedule and channel sequence.

**Experiment (broadcast-only, no active monitor mode needed):** get an attacker node elected
as the Pixel's AWDL master, then feed the inconsistent combinations. Master election travels
in broadcast Master Indication and Periodic Sync frames, which are never ACKed, so injection
alone suffices. Read the outcome from the victim:
`adb logcat | grep -E "New master has been elected|Peer master|Top master"`.

### F-4 panic candidate: **REFUTED. Retracted.**

I previously reported a reachable `assert_eq!` on extension window counts, i.e. a candidate
remote panic in a system-privileged process. **That was wrong.**

I inferred it from `"Unexpected extension window counts"` sitting adjacent to
`"assertion \`left == right\` failed"` in `.rodata`. The disassembly at `0x1e2bb0` shows the
call goes to `0x1ef424`/`0x1edd0c`: the same logging helpers as every other warn site,
then converges at `0x1e2bc0` and continues. No `brk`, no panic handler, no abort.

```
0x1e2b8c  bl    #0x1eea90        ; level check
0x1e2b90  b.lo  #0x1e2bc0        ; skip
0x1e2b94 … 0x1e2bbc             ; log "Unexpected extension window counts: <>"
0x1e2bc0  ldrb  w8, [sp, #0x25f] ; *** CONVERGE, continues ***
```

The adjacent assert string is unrelated; it just lives nearby in the string table. Same for
`"Unexpected presence mode / EW count / step"` (`0x1e2bf8`) and
`"Unexpected fill channel / dup count"` (`0x1e2c38`): both plain warns.

**Methodological note.** This is the second time in this project that reasoning from string
adjacency produced a confident wrong answer (the first was the "master election" naming
argument). String proximity in `.rodata` carries no semantic information whatsoever. Read
the instructions.

### Q1: Path traversal in received-file writing → **DEFENDED**

This was chased hard because an unauthenticated arbitrary file write in a privileged system
app would be critical. It resolves negative, and the reasoning is worth recording because the
initial evidence looked bad.

**Why it looked bad.** In `Lbqq;->a` (the CPIO extraction handler) the write path is:

```java
v0_108 = v3_31.g;                                  // sender-declared filename
v2_11  = new java.io.File(v1_84, v0_108);          // base dir + filename
v0_119 = v2_11.getParentFile();
if (v0_119 != null && !v0_119.exists()) v0_119.mkdirs();   // creates directories
v1_36  = btq.a.a(v2_11);                           // NOT the sanitiser
v7_5   = new BufferedOutputStream(new FileOutputStream(v1_36), 8192);
```

`btq.a(File)` is only the **duplicate-renaming** helper (`while (exists())` appending
` (1)`, ` (2)`). The sanitiser is `btq.c(String)`, and on this branch it is not called.
`getAbsolutePath` is used elsewhere in the method; `getCanonicalPath` is not on this path.

**Why it is nonetheless safe.** Sanitisation happens upstream, at attachment construction.
In `Lop;->m(Context, List)`:

```java
for (FileAttachment v0_10 : attachments) {
    String        v7_14 = btq.a.c(v0_10.a);       // sanitise the filename
    FileAttachment v8_25 = op.i(v0_10, v7_14);    // rebuild attachment with sanitised name
    …
    bjz v4_13 = new bjz(0, 0, v8_25, v0_27);      // MoseyFileAttachment from sanitised copy
}
```

and `Lop;->i(FileAttachment, String)` constructs a fresh `FileAttachment` via builder
`aif(sanitisedName)`, copying every other field. Since `Lbjz;-><init>` does `this.g = p3.a`,
the `.g` used at write time is the sanitised string.

**The sanitiser (`Lbtq;`)**, for the record:

```java
btq.d = ["..", ".", "\\", "/"]   // recursively stripped from the START (d(), startsWith)
btq.e = ["\\"]                    // recursively stripped from the END  (e(), endsWith)
btq.f = ["?", ".."]               // GLOBALLY replaced with "_"
```

Order: strip prefixes → strip suffixes → global replace → optional 250-byte UTF-8-safe
truncation preserving the extension (`btq.k`, binary search on encoded length, high-surrogate
aware) → empty result becomes `"(invalid)"`.

Traced attacks:

| Input | Result | Escapes? |
|---|---|---|
| `../../etc/x` | leading `..` `/` `..` `/` stripped → `etc/x` | no |
| `a/../../b` | interior `..` → `_` → `a/_/_/b` | no |
| `/data/data/x` | leading `/` stripped → `data/data/x` | no |
| `a\..\..\x` | `..` → `_`; `\` is not a separator on Android | no |
| `....//x` | `..` → `_` twice → `__//x` | no |
| `a/./x` | `.` only stripped as prefix, but `.` component is a no-op | no |
| `foo/bar.jpg` | preserved | intentional (FolderAttachment) |

Interior `/` is deliberately kept because folder transfers must create subdirectories. Since
`..` cannot survive the global replace, preserving `/` only permits creating directories
*beneath* the base, which is the intended feature.

**Residual observations, worth a sentence each, not vulnerabilities:**
- The sanitiser is **deny-list**, not allow-list. It handles `..`, `.`, `/`, `\`, `?`. It does
  not strip `:`, `"`, `\r`, `\n`, control characters or NUL. On Android the destination is
  app-private storage or MediaStore, so these are mostly functional rather than security
  issues, but allow-listing would be the stronger pattern.
- Curiously, the `<clinit>` decompile shows orphaned locals `v3 = "\""`, `v5 = ":"`,
  `v7 = "\r"` that are not visibly added to any list. Either the decompiler lost an
  assignment or an intended list is unused. **Worth one look in a later session.**
- The 250-byte length cap is gated on the Phenotype flag `czx.a.e().V()`, so it is remotely
  toggleable. Server-controlled security-relevant behaviour is worth noting.

**Why this negative result helps the paper.** It shows Google did careful, competent work on
the file-handling layer. That makes the total absence of peer authentication a deliberate
architectural consequence of the interoperability constraint, rather than a symptom of
general sloppiness. Much stronger story.

### Prior-session findings, unchanged

- **F-1** accept-all TLS + accept-all hostname verifier on the AirDrop client, no client
  certificate (`keyManagers = null`): CONFIRMED, now also confirmed to be the AirDrop path (Q5).
- **F-2** zero cryptography anywhere in `mosey_server` / `libmosey_daemon_ffi.so`, CONFIRMED
  by exhaustive search, with false positives individually excluded (Thread-Local Storage
  errors; `etherparse`'s IANA protocol-name table; libpcap's "token ring").
- **F-5** RSA-2048 keypair generated per accepted connection in `Lbqp;->b(cuw)`, CONFIRMED.
- **F-8** receiver never calls `setNeedClientAuth` / `setWantClientAuth` (both zero hits), so
  the sender is never asked to authenticate even in principle: CONFIRMED.
- **F-9** `SenderRecordData` (Apple ID certificate chain), `TransferVersion`, `senderIsMe`,
  `canAutoAccept`, contact hashes: **all absent**. `SenderID`, `SenderComputerName`,
  `SenderModelName`, `StatusCode`, DVZip, CPIO, TRAILER: **present**. Mosey implements
  AirDrop's transfer protocol and omits its entire identity layer, CONFIRMED, and this is
  the empirical backbone of the structural thesis.

---

## Session 3 results

### Q2: DVZip chunked-inflater bounds → **PARTIAL / minor DoS**

`Lbjh;` (`com/google/android/mosey/compression/ChunkedInflaterInputStream`) extends
`InputStream`. Refill logic in `Lbjh;->a()Z`:

```java
cgf.a(this.b, this.g);                                // read 4-byte chunk header
ByteBuffer hdr = ByteBuffer.wrap(this.g).order(BIG_ENDIAN);
boolean compressed = (hdr.get(0) == 0);               // top byte doubles as a flag
int chunkSize = compressed ? hdr.getInt()
                           : (hdr.put(0,0), hdr.getInt());
if (chunkSize < 0)  throw new IOException("Invalid chunk size: " + chunkSize);
if (chunkSize != 0) {
    byte[] raw = new byte[chunkSize];                 // attacker-declared allocation
    // loop reading exactly chunkSize bytes; EOF -> IOException
    if (compressed) {
        inflater.reset(); inflater.setInput(raw, 0, chunkSize);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        while (!inflater.finished()) {
            int n = inflater.inflate(buf);
            if (n == 0 && inflater.needsInput())
                throw new IOException("Inflater needs more input than provided in the chunk");
            if (n > 0) out.write(buf, 0, n);          // *** no cap on accumulated size ***
        }
        raw = out.toByteArray();
    }
    this.e = raw; this.f = 0;
    if (raw.length != 0) this.c.a(Long.valueOf(raw.length));   // progress callback
    return true;
}
return false;
```

Assessment:

- **Per-chunk allocation is bounded**, though not by an explicit check. The top header byte is
  used as the compression flag and is either zero already or zeroed before `getInt()`, so
  `chunkSize` cannot exceed `0x00FFFFFF` ≈ 16.7 MB. The only explicit validation is the
  negative check. A 16 MB attacker-controlled allocation per chunk is tolerable but is not a
  deliberate bound; it is an accident of the header encoding.
- **The decompressed direction is unbounded.** Inflated output accumulates into a
  `ByteArrayOutputStream` with no size cap and no compression-ratio check. zlib on
  low-entropy input reaches ~1000:1, so a single 16 MB chunk can target the order of tens of
  gigabytes. In practice `ByteArrayOutputStream` throws `OutOfMemoryError` first, crashing the
  app process. Memory-safe language, so a crash rather than corruption.
- `read()` and `read(byte[],int,int)` are correctly bounds-checked (`IndexOutOfBoundsException`
  on bad offsets, `Math.min` on the copy length). Clean.

**Severity: LOW–MEDIUM.** It is a crash, not corruption, and reachability appears to be
**post-consent** because DVZip payloads arrive at the `/Upload` stage. One caveat worth
testing: CISPA found that Apple's `sharingd` *streams Upload data into memory while the Ask
prompt is still displayed*, with the semaphore gating processing rather than reception. If
mosey mirrors that, the bomb becomes pre-consent and severity rises materially. **Needs a
dynamic check.** Adding a decompressed-size ceiling and a ratio check would be the fix.

### Q3: AWDL TLV and embedded-mDNS parser robustness → **DEFENDED**

The error-variant set recovered from the native library is comprehensive and, importantly,
DNS-specific:

```
BadPointer            UnknownCompressedLabelCode (x2)   EmptyPtrDname
HeaderTooShort        UnexpectedEOF                     InvalidNameLen
InvalidLabelLength    NameTooLong                       RecordTooLong
MalformedInstanceName InvalidTlv                        TlvSerializeError
HeaderParse           FieldParse                        ReservedBitsAreNonZero
```

`BadPointer` and `UnknownCompressedLabelCode` are the notable ones: **DNS compression-pointer
handling is explicitly validated**, which is precisely the classic mDNS parser vulnerability
(pointer loops causing unbounded recursion or infinite loops). Their presence as named,
distinct error variants indicates deliberate handling rather than accident.

Combined with `nom` parser combinators (bounds-safe by construction, no manual pointer
arithmetic) and Rust's memory safety, the frame- and record-parsing layer looks genuinely
solid. This is a **positive result and should be stated as such in the paper**; it further
supports the reading that the missing authentication is an architectural consequence rather
than sloppy engineering.

### Q4: Peer-table / synthetic-mDNS exhaustion → **PARTIAL, needs live dump**

Correction to a prior note: the `], max mdns=` string is part of a **diagnostic dump format**,
not a configuration ceiling. I should not have flagged `max mdns=2147483647` as a suspicious
cap: that value came from a third-party screenshot, not from my own analysis, and I have not
verified it. Withdrawn pending evidence.

What the binary does establish:

- **Time-based eviction exists**: `Removing stale peer <> master = <>, last seen at <>dBm …
  ago`, plus `stale peer` and `time elapsed over threshold`.
- **RSSI gating exists**: `peer_signal_min_threshold`, `peer_master_signal_min_threshold`,
  `AntennaSignalThreshold`.
- **Duplicate service suppression exists**: `Svc <> instance <> already has been discovered:
  <>. Ignoring`.
- **No hard cap on peer count or synthetic mDNS service count is evident.**

So an attacker spraying many distinct source MACs could grow the peer table between eviction
cycles. In a Rust process, allocation failure aborts, which is a DoS of a system-privileged
service. Plausible but unproven.

**Good news: this is empirically testable without new hardware.** The FFI exports
`mosey_dump`, and the native library contains `DumpPeers`, `DumpCurrentMaster`, `DumpStats`,
`Master node:`, `Synthetic SR TLVs:`, `Svc <> - Last mDNS frame:` and `Ignoring dump(null)`.
If the dump path can be triggered on the device, the live peer-table state becomes visible and can be watched as it grows.
Added to his queue.

### Q6: App→daemon control surface → **CONFIRMED, and more security-relevant than expected**

Two protobuf messages cross the AIDL boundary: `com.google.android.mosey.StartMoseyConfig` and
`com.google.android.mosey.UpdateMoseyConfig`. Recovered field names:

| Field | Controls |
|---|---|
| `channels`, `social_channels` | which 802.11 channels the daemon operates on |
| `country_code` | regulatory domain (validated: "not a valid 2-letter country code") |
| `sta_channel_freq` | the infrastructure STA's current channel |
| `infra_bssid_channel`, `infra_addr` | infrastructure Wi-Fi coordination |
| `dfs_proxy_support` | DFS proxying |
| `tx_2g`, `tx_5g` | transmit rate configuration (drives `ART_TX_RATE` vendor ioctl) |
| `peer_signal_min_threshold` | **RSSI gate for accepting peers** |
| `peer_master_signal_min_threshold` | **RSSI gate for accepting a master** |
| `umi`, `ext_flags`, `logtrigger_id` | misc |

The security-relevant observation: **the RSSI thresholds are not hardcoded; they are supplied
by the app over the AIDL interface.** Those thresholds are the only thing resembling an
anti-spoofing control in the whole stack (weak anyway, since RSSI is trivially manipulated by
transmit power and proximity). Being remotely configurable makes them weaker still, and worth
one sentence.

Broader point: anything able to reach `IMoseyService/default` can reconfigure channel set,
country code, transmit power and peer-acceptance thresholds on a process holding
`CAP_NET_ADMIN` and `CAP_NET_RAW`. Whether anything *can* reach it depends entirely on the
SELinux policy and the binder service permission, which is exactly why the SELinux policy is
on the device-collection list. This is a local privilege-escalation surface to characterise, not
yet a finding.

---

## Session 4: device data (Task A)

Eight files received. Six with content, two empty. **Both empty files are my fault, not the
intern's**: see "command corrections" below.

### CRITICAL: the analysed APK is not the running APK

`dumpsys package` shows two entries for `com.google.android.mosey`:

| | Active | Hidden (factory) |
|---|---|---|
| versionCode | **27391** | 20065 |
| versionName | 1.0.927074190 | 1.0.922413470 |
| codePath | `/data/app/~~yUdh…/com.google.android.mosey-OMHPB…` | `/system_ext/priv-app/MoseyApp` |
| targetSdk | 37 | 36 |
| splits | base + arm64_v8a + en/fr/nl + xxhdpi | `[base]` only |
| installer | `com.android.vending` | null |
| lastUpdateTime | 2026-07-22 11:46:17 | 2026-07-17 13:39:34 |

Flags include `UPDATED_SYSTEM_APP`, and `pm path` returns only the `/data/app` paths.

**All dex analysis in sessions 1–3 was performed against 20065, the factory version. The device
runs 27391, updated from Play on 22 July.** The archive was pulled from `/system_ext`, i.e. the
superseded copy.

Consequences:

- **The obfuscated identifiers almost certainly differ in 27391.** R8 renames per build, so
  `Lbth;`, `Lbrv;`, `Lpo;->r`, `Lbqp;`, `Lbtq;`, `Lbqq;`, `Lbjz;`, `Lbjh;` are unreliable
  against the running app. **The Frida hook script as written will fail.**
- The *findings* (accept-all trust manager, no client auth, filename sanitiser, CPIO handling)
  are core architecture and very likely unchanged, but they are now **unverified against the
  shipped build** and must be re-confirmed before anything is written or disclosed.
- The **native daemon analysis is probably unaffected**: `mosey_server` lives at
  `/system_ext/bin/` and app updates do not replace OS binaries. `ps` confirms
  `mosey_server` running as `system`, PID 987. Worth confirming via `/proc/987/exe` and
  `/proc/987/maps` that the loaded `libmosey_daemon_ffi.so` is the one analysed.

**Action: re-pull all five APKs from `/data/app` and redo the dex analysis against 27391.**
Version-diffing 20065 against 27391 is itself worth doing: it shows whether Google changed
anything security-relevant in the interval, which is useful for the disclosure timeline.

### Runtime confirmation of F-7 and F-8

Previously read from the manifest, now confirmed as actually granted:

```
ACCESS_BACKGROUND_LOCATION: granted=true, flags=[ GRANTED_BY_DEFAULT
    | RESTRICTION_INSTALLER_EXEMPT | RESTRICTION_SYSTEM_EXEMPT | RESTRICTION_UPGRADE_EXEMPT ]
ACCESS_FINE_LOCATION, ACCESS_COARSE_LOCATION, ACCESS_MEDIA_LOCATION,
NEARBY_WIFI_DEVICES, BLUETOOTH_SCAN, BLUETOOTH_ADVERTISE,
ACCESS_LOCAL_NETWORK, READ_MEDIA_VISUAL_USER_SELECTED:  all granted=true, GRANTED_BY_DEFAULT
```

Background location carries **three restriction exemptions**, which is a notably strong grant.
Install-level (privileged) permissions all granted: `MANAGE_WIFI_INTERFACES`,
`MANAGE_WIFI_NETWORK_SELECTION`, `CREATE_APP_SPECIFIC_NETWORK`,
`CONNECTIVITY_USE_RESTRICTED_NETWORKS`, `BLUETOOTH_PRIVILEGED`, `LOCATION_HARDWARE`,
`CHANGE_WIFI_STATE`, `CHANGE_NETWORK_STATE`, `CHANGE_WIFI_MULTICAST_STATE`.

`pkgFlags` includes `ALLOW_BACKUP` on both versions → **F-8 confirmed at runtime**.

Minor observation: `NETWORK_FACTORY` is requested in the manifest but does not appear in the
granted install-permission list. Possibly a dumpsys display artefact; low priority to chase.

`dumpsys -l` confirms the AIDL service is registered:
`com.google.android.moseyservice.IMoseyService/default`.

### NEW FINDING: country-code → AWDL channel map is a server-pushed flag

The phenotype config was **already in the original archive** (`mosey_app_android#…pb`,
2809 bytes, matching the on-device file exactly). I dismissed it in session 1 as "flag IDs
only, no security content". That was wrong. Decoding the protobuf wire format recovers
**286 flags**, of which ~250 are a country-code → channel table:

| Region | Channel |
|---|---|
| `"00"` (unknown/default) | **6** (2.4 GHz) |
| AT BE BG CH CY CZ DE DK EE ES FI FR GB GR HR HU IE IL IT JP LT LU LV MT NL NO PL PT RO RS RU SE SI SK TR ZA | **44** (5220 MHz) |
| everywhere else (US CA AU CN IN …) | **149** (5745 MHz) |

The channel-44 list is essentially **ETSI Europe plus Japan, Israel, Turkey, Russia, Serbia and
South Africa**.

Why this matters:

1. **It explains the Wi-Fi disconnection as a Europe-specific consequence.** Channel 149
   (U-NII-3, 5745 MHz) is largely unavailable under ETSI rules, so European devices are pushed
   down to channel 44, which sits squarely in the range commonly used by domestic and office
   APs. That is what produces `Disconnect Wi-Fi because STA and mosey are running on the same
   band`. Outside Europe, channel 149 is far less likely to collide. **The feature the DMA
   mandated works measurably worse inside the EU than outside it**, a clean, quotable irony
   with a concrete technical cause.
2. **It validates the testbed.** XA → 44 confirms channel 44 in the radio captures is expected
   behaviour for the study country, not an artefact.
3. **The attacker's search space is one predictable channel.** Combined with `social_channels`
   being only {6, 44, 149}, an attacker anywhere in Europe knows the target channel a priori.
   No scanning required.
4. **The radio behaviour of a `CAP_NET_ADMIN` daemon is driven by server-pushed
   configuration.** Not a vulnerability, but architecturally notable, and it means every
   measurement we take is only valid for the flag state at the time. Record the phenotype
   snapshot alongside each experiment.
5. **The unknown-country fallback is channel 6, i.e. 2.4 GHz**, the most congested band, and
   one where a collision with the STA is near-certain.

Nested-message decode of flag `45718707` gives the map's structure directly:
`{"00": 6, "AC": 149, …}`: field 1 = country string, field 2 = channel varint.

Other flags recovered (numeric IDs, no names in the snapshot): `45717312 = 500`,
`45761864 = 18446744073709551615` (= u64::MAX, i.e. an explicitly disabled limit),
`45717378 = false`, `45760051 = false`, `45774240 = false`, and 18 booleans set true.
**All 23 numeric IDs also appear in the dex**, so each can be mapped to the method that reads
it and thus to the code path it gates. That is a concrete follow-up, and it should be done
against 27391. Mapping `45761864` (the disabled limit) is the highest-value one.

### NEW hypothesis: country code as an attack surface

The country code that selects the channel is acquired at runtime, per dex strings:

```
TelephonyManager countryCode is: %s
WifiManager countryCode is: %s
registerActiveCountryCodeChangedCallback / onActiveCountryCodeChanged
Received countryCode from pollFlow / wifiManagerNotificationFlow / locationModeNotificationFlow
Waiting for valid framework countryCode.
Framework countryCode is still default after multiple retries.
Framework countryCode failed and no valid cache found. Returning default.
Using cached countryCode: %s      CacheEntry(countryCode=
MoseyUpdateCountryCode
binder is null, unable to update country code or stop mosey.
```

So the chain is: **country code (from TelephonyManager / WifiManager) → phenotype channel map →
AWDL operating channel → the channel a NET_ADMIN daemon parks on and disconnects Wi-Fi for.**

On Android, `WifiManager`'s active country code is in some configurations derived from the
connected AP's 802.11d country information element. **If that holds on this device, a rogue AP
advertising a different country IE could shift the victim's AWDL operating channel**, and
forcing the default path would push AWDL onto 2.4 GHz channel 6.

**Explicitly speculative.** Android's country-code sourcing varies by device and driver, and I
have not verified that this device honours the AP's country IE. But it is a well-known
mechanism, the chain is short, and it is cheap to test: bring up an AP advertising a different
country IE, connect the Pixel, and watch whether `===== Country code update: %s` fires and
whether the mosey channel changes. Added to the queue.

### Command corrections (my errors, not the intern's)

**`mosey_maps.txt` empty.** My command was
`cat /proc/$(pgrep -f mosey_server)/maps`. `pgrep -f` matches the full command line, so it also
matched the `su -c` shell that was *running the command containing that string*. Two PIDs came
back, the shell expanded to `cat /proc/987 12211/maps`, and both halves failed exactly as he
reported (`/proc/987` is a directory; `12211/maps` is a bogus relative path). Correct form,
using the known PID:

```
adb shell su -c 'cat /proc/987/maps'      > mosey_maps.txt
adb shell su -c 'readlink /proc/987/exe'  > mosey_exe.txt
```

**`mosey_selinux.txt` empty.** I guessed at per-app policy text files under
`/vendor/etc/selinux/` and `/system_ext/etc/selinux/`. Android compiles SELinux policy into a
binary blob, so those paths do not exist. Correct approaches:

```
adb shell su -c 'cat /proc/987/attr/current'                    # the daemon's actual context
adb shell ls -Z /system_ext/bin/mosey_server                    # the binary's file label
adb shell su -c 'grep -rn mosey /system_ext/etc/selinux/ /system/etc/selinux/ 2>/dev/null'
adb shell su -c 'cat /sys/fs/selinux/policy' > sepolicy.bin     # then sesearch offline
```

The single most useful line is `/proc/987/attr/current`: the daemon's live SELinux context,
which is what Q6b needs.

**Phenotype flags were never in `shared_prefs`.** They live in
`files/phenotype/shared/*.pb`, which the original archive already contained. `shared_prefs`
holds only `primes.xml` (performance telemetry). No action needed.

---

## Session 5, Task B: F-3 confirmed in the wild

34 lines of logcat from PID 987 (`mosey_server`), 3 August, ~8 minutes of ambient operation
plus deliberate toggling. **No attacker involvement.**

### The decisive pair of lines

```
12:31:40.976 987 14623 W  Selected new master that doesn't think it's a master:
    Peer { addr: fe:a2:5d:f4:1e:8e, antenna_signal: -65 dBm, action_frame_count: 1,
           election_params:    { distance_to_master: 1, top_master_addr: c2:86:1a:f9:37:13,
                                 top_master_metric: 510, self_metric: 65 },
           election_params_v2: { master_addr: c2:86:1a:f9:37:13, master_counter: 146272,
                                 distance_to_master: 1, master_metric: 510,
                                 self_metric: 115, self_counter: 1405 } }
12:31:40.976 987 14623 I  New master has been elected: c2:86:1a:f9:37:13
    (MasterScore { counter: 146272, metric: 510, distance_to_top_master: 1 }),
    was fa:ce:00:00:00:06 (MasterScore { counter: 225, metric: 532, distance_to_top_master: 0 })
```

**Same millisecond, same thread.** The anomaly warning fires and the election commits anyway,
exactly what the disassembly at `0x1dfb18` predicted (log, converge, commit). F-3 moves from
"confirmed by static control-flow analysis" to **"confirmed empirically on a shipped device"**,
which is a much stronger claim and requires no attack to demonstrate.

### The mechanism is sharper than we thought

Mosey adopted `c2:86:1a:f9:37:13` as master. It had **never received a frame from that
address**. It learned of it solely from `fe:a2:5d:f4:1e:8e`'s `top_master_addr` field, and
that peer explicitly reported `distance_to_master: 1`, i.e. "I am not the master, that one is".

> **Mosey adopts a master identity on the second-hand, unauthenticated word of a single peer,
> from a single action frame, at −65 dBm.** (`action_frame_count: 1`.)

So an attacker does not need to impersonate the master at all. It can simply *assert* that an
arbitrary (even entirely fabricated) address is the master. That is a materially lower bar
than "spoof the master".

### Attack parameters, read directly off the data

| Field | Incumbent | Hijacker | Verdict |
|---|---|---|---|
| `master_counter` | 225 | **146272** | dominates the decision |
| `master_metric` | 532 | 510 | hijacker was **worse** |
| `distance_to_top_master` | 0 | 1 | hijacker was **worse** |

The counter alone decided it, overriding both a worse metric and a worse hop distance.
**Recipe for Task C: maximise `master_counter` in `ElectionParamsV2`.** Nothing else needs to win.

Persistence: the hijack lasted ~1.9 s (12:31:40.976 → 12:31:42.884) before the incumbent
reclaimed, because the reporting peer was faint and sent only one frame. **A sustained hijack
therefore needs continuous injection at roughly the action-frame period, `af_period: 110 TU`
≈ 112 ms.**

### Secondary observations

- **29 elections in ~8 minutes, with 29 distinct displaced addresses**, every one showing
  `counter: 0, metric: 1`. That is mosey's own self-master initial state. So each of the
  toggles restarted the daemon, which re-randomised its MAC and immediately elected the ambient
  master. **MAC re-randomisation on every restart is confirmed working**, a positive privacy
  result for the Pixel side, worth stating.
- The stable ambient master `fa:ce:00:00:00:06` (metric 532) won 28 of 29 elections.
- `Removing stale peer` fired once → time-based eviction confirmed live.
- `channel_seq`: 16 slots, 15 × channel 44 (op_class 128) + 1 × channel 6 (op_class 81).
  **Independently confirms the country-code → channel finding** (XA → 44) and shows channel 6
  occupying one social slot.
- **The daemon analysis is validated against the running build.** Every struct and field name
  in this log matches what I recovered from the binary (`SyncParamsInner`, `MasterScore`,
  `ElectionParams`, `ElectionParamsV2`, `synthetic_mdns_services_with_muted_tlv_extraction_errors`,
  `AntennaSignal`, `Tsft`, `ChannelSeq`, `OpClassChannel`, `aw_period: 16 TU`,
  `af_period: 110 TU`, `presence_mode: 4`). Since `mosey_server` lives in `/system_ext/bin` and
  was not touched by the Play update, **the version-mismatch problem is confined to the app/dex
  layer, not the daemon.** F-3, Q3 and Q6 are unaffected.

### Did not fire naturally

`zero distance to master but master is X`, `Unexpected extension window counts`,
`Unexpected presence mode`, `Unexpected fill channel`, `Missing ChannelSeq`. These remain the
deliberate-injection targets for Task C phase two.

---

## Session 6: the election decision rule, and the eviction threshold

Goal: convert "the counter dominates" from a single passive observation into a proven
ordering, because Task C's whole design rests on it. Method: full AArch64 decode of
`libmosey_daemon_ffi.so` (357,465 instructions, matching session 2 exactly), branch-target
recovery, and backward register tracing. Tooling added: `awdl_tools.py` (instruction cache,
function-boundary recovery, caller lookup, immediate search) alongside the existing
`rust_xref.py`.

### Function map: CONFIRMED

| Address | Role | How established |
|---|---|---|
| `0x1e2574`–`0x1e3d1c` | peer update and election, 1514 instructions | contains the F-3 site `0x1e291c` and both calls below |
| `0x1e7518` | builds the new-master record (`MasterScore`) from a peer | field-by-field copy, see below |
| `0x1df948` | announce and commit, emits "New master has been elected" | called from `0x1e3c34` and `0x1e5054` |
| `0x1e4d38` | stale-peer sweep | contains the eviction log site `0x1e4f84` |
| `0x1f9d6c` | Time Units → `Duration` | `ubfiz w8, w0, #10, #16` then divmod by 1e6 |
| `0x1f7b60` | saturating `u16` period multiply | `mul` then `tst #0xffff0000` / `csinv` |
| `0x16b1e4` | `Instant::duration_since(...).unwrap_or(ZERO)` | returns (secs, nanos), zeroed on the error flag |

### The eviction threshold is derived, not a constant: PROVEN

The staleness test, at `0x1e4dc8`–`0x1e4e00`:

```
0x1e4dcc  bl    #0x1eb5b4        ; peer-table iterator next -> x1 = &peer
0x1e4dd8  ldr   x1, [x1, #0x48]  ; peer.last_seen  (Instant: u64 secs @+0x48,
0x1e4de0  ldr   w2, [x23, #0x50] ;                  u32 nanos @+0x50)
0x1e4de4  bl    #0x16b1e4        ; elapsed = now - last_seen -> (x0 secs, w1 nanos)
0x1e4de8  cmp   w1, w24          ; nanos vs threshold.nanos
0x1e4dec  cset  w8, hi
0x1e4df0  cmp   x0, x21          ; secs  vs threshold.secs
0x1e4df4  cset  w9, hi
0x1e4df8  csel  w8, w8, w9, eq   ; lexicographic (secs, nanos), strict >
0x1e4e00  b.ne  #0x1e4dc8        ; not stale -> next peer
```

The threshold is **not** a compile-time constant. It is read from the daemon state at
`+0x240` (secs) and `+0x248` (nanos), and written once in the state constructor at
`0x1e550c`/`0x1e5510` from:

```
0x1e532c  mov  w1, #0x60         ; multiplier = 96
0x1e5348  bl   #0x1f7b60         ; period_TU * 96, saturating at 16 bits
0x1e534c  bl   #0x1f9d6c         ; TU -> Duration, TU << 10 microseconds
0x1e5350  mov  x25, x0
0x1e5358  mov  w26, w1
```

So **threshold = 96 × (a u16 period, in Time Units)**. A search of the whole sync module
(`0x1d0000`–`0x1f0000`) found no `Duration` constant other than the 1e9 nanosecond divisor,
so every timeout in this module is derived from TU periods at runtime.

Which period feeds it is **INFERRED, not proven**: the register traces back to a u16 at
`+8` of a params struct whose provenance I did not establish. But only one candidate fits
the data. With `aw_period` = 16 TU the threshold is 1536 TU = **1.5729 s**; with
`af_period` = 110 TU it would be 10.8 s. Task B observed eviction at 1772 ms, so
`aw_period` is the only consistent reading, the 199 ms excess being sweep granularity.

Two consequences.

**The Task B hijack ended for a reason we can now state from code.** At `0x1e502c`, on
completing the sweep, the eviction function calls the election function `0x1df948`
directly. That is exactly the log pair at 12:31:42.883 → 12:31:42.884: the reporting peer
aged out, the sweep re-elected, and the phantom master went with it. The hijack was not
lost on the merits of the counter.

**Sustained injection is bounded by 1.57 s, not by `af_period` ≈ 112 ms.** The handover's
§8 figure is roughly an order of magnitude conservative. Injecting at 300 ms leaves a
five-fold margin.

**A second-order primitive, INFERRED.** The retention window scales with an advertised TU
period. If that period is the master's advertised `aw_period` rather than local
configuration, then whoever holds mastership also sets how long the victim retains peers:
downward to evict legitimate peers early, upward to a ceiling of 65535 TU ≈ 67.1 s, that
ceiling being enforced by the saturating multiply plus the `#16` truncation in `0x1f9d6c`
rather than by a range check. No overflow bug, but a 43× swing in retention policy handed
to an unauthenticated peer. **Needs the provenance of that field settled before it is
claimed.**

### MasterScore layout: CONFIRMED, field mapping INFERRED

`0x1e7518` copies three `u32`s and two MACs out of the peer record:

| MasterScore offset | Source | Mapping |
|---|---|---|
| `+0x20` | `peer+0x100` | `counter` |
| `+0x24` | `peer+0x108` | `metric` |
| `+0x28` | `peer+0x104` | `distance_to_top_master` |
| `+0x2c`, `+0x30` | `peer+0x11a` (6 bytes) | `submaster_addr` |
| `+0x32`, `+0x36` | `peer+0x114` (6 bytes) | `top_master_addr` |

The copy is proven; the *names* are inferred, but only one assignment is consistent with
the Task B line, where `MasterScore { counter: 146272, metric: 510, distance: 1 }` is
printed alongside `ElectionParamsV2 { master_counter: 146272, master_metric: 510,
distance_to_master: 1 }`. Peer record stride is `0x148` = 328 bytes, proven from the
sweep loop (`add x27, x27, #0x148` at `0x1e5024`).

### The comparator itself: NOT RESOLVED, and deliberately not guessed

I did not find the `MasterScore` comparison. The election function is 1514 instructions
with the decision inlined across stack slots I could not attribute with confidence; the
one lexicographic `cmp`/`cset`/`csel eq` ladder I found in range (`0x1e3944`–`0x1e3968`)
turned out to be a `Duration` comparison, not a score comparison, on the evidence that its
operands come from `0x16b1e4` and that its `None` path substitutes `u64::MAX`.

Given the retraction pattern in §4 of the handover, this is the point to stop. Reading a
field precedence off spilled registers I cannot fully attribute is precisely the class of
claim that has had to be withdrawn four times on this project.

**So the ordering must be settled by controlled injection, and that is a better result
anyway**: a 2×2 sweep on the shipped device depends on no assumption about struct layout.
`awdl_election.py sweep` implements it: vary counter against metric one at a time against
the live incumbent, dwell 20 s per cell, and read the outcome from the victim's own log.
Cells `counter_equal_metric_high` and `counter_equal_metric_low` additionally show whether
the metric is the tie-break, which the passive observation cannot.

### Tooling delivered

- `awdl_tools.py`: instruction cache, function recovery, caller lookup, immediate search.
  Note the bug worth avoiding: capstone's AArch64 immediate operand type is 2, not 4, so
  branch targets must be read from `op_str` or from `operands[0].imm` with the right type
  constant. My first pass reported zero callers for every function.
- `awdl_election.py`: Task C instrument. Parses the AWDL TLV chain structurally, and
  **derives the tag 5 / tag 24 field offsets from values read off the victim's logcat**
  rather than from a remembered byte layout. Refuses to transmit without
  `--rf-isolated-confirmed`. Self-tested against a synthetic frame carrying the Task B
  values: TLV chain round-trip, offset recovery, field rewrite with all untouched TLVs
  byte-identical, TSF advance, sequence numbering, and rejection of non-AWDL frames.

### Updated queue entries

| # | Question | Verdict |
|---|---|---|
| **Q14** | **Election field precedence: counter, metric, distance** | **OPEN, now an experiment, not a static question. Sweep mode.** |
| Q15 | Provenance of the u16 period feeding the 96× eviction threshold | OPEN, decides whether retention policy is attacker-controlled |
| Q16 | Cross-TLV consistency: does mosey compare tag 5 against tag 24? | OPEN, a natural v1/v2 `self_metric` disagreement (65 vs 115) appears in the Task B record at `action_frame_count: 1`, i.e. within a single frame, and no warning fired |

---

## Session 7: the shipped build, 27391. Version drift closed

The Play build was pulled from `/data/app` (base plus five splits) and analysed against
the factory build 20065. **Q10, the top-priority open item since session 4, is closed.**

Method: `verify_27391.py` (string tables, markers, permissions, flag ids) and
`verify_27391_methods.py` (one pass over every method in every dex recording string
constants, invoke targets and numeric constants, then queries over that index). Nothing
below depends on an obfuscated name carried over from the notebooks, which is the point.

**Tooling gotcha, recorded because it cost a full run.** In androguard 4.1 the working path
to bytecode is `dex.get_classes()` → `cls.get_methods()` → `m.get_code().get_bc().get_instructions()`.
`DEX.get_methods()` combined with `EncodedMethod.get_instructions()` silently yields
nothing, producing a report full of confident zeroes. String constants appear in
`ins.get_output()` in double quotes and in `ins.get_operands()` as the third element of the
operand tuple; the operand tuple is the reliable source. `new-instance` is its own opcode
and is not an invoke, so a xref scan that only records invokes will miss every constructor
reference.

### Headline: nothing was fixed. Every app-layer finding survives.

23,935 methods against 20,065's 23,947; 21,720 distinct strings against 21,706. R8 went
from 9.2.13-dev to 9.3.1-dev with a new map id, so **every identifier was renamed while the
content barely moved.** This is a toolchain rebuild, not a feature or security release.

| Finding | 20065 | 27391 | Verdict |
|---|---|---|---|
| accept-everything `X509TrustManager` | `Lbth;` | **`Lbtr;`** | `checkServerTrusted` body empty. CONFIRMED |
| accept-everything `HostnameVerifier` | `Lbrv;` | **`Lbse;`** | `verify` is 2 instructions, `const 1; return`. CONFIRMED |
| factory that installs both | `Lpo;->r` | **`Lro;->p(Lj$/time/Duration; Lblb;)Ldwr;`** | also holds `TLSv1.3`, builds the OkHttp client. CONFIRMED |
| its callers | `Lbst;->a`, `Lbte;->a`, `Lbte;->c` | **`Lbtc;->a`, `Lbtn;->a`, `Lbtn;->c`** | exactly three, carrying `ASK request accepted.` / `UPLOAD request succeeded.` and `Pinging /Discover for target %s`. **F-1b re-established** |
| per-connection RSA keypair | `Lbqp;->b(Lcuw;)V` | **`Lbqy;->b(Lcto;)V`** | `const/16 2048`, `KeyPairGenerator.getInstance("RSA")`, `initialize`, `generateKeyPair`, `selfsigned`, one-year validity, `KeyStore.setKeyEntry`, `SSLContext("TLSv1.3")`. CONFIRMED |
| filename sanitiser | `Lbtq;` | **`Lbua;`** | same shape, deny-list grew, see below |
| chunked inflater | `Lbjh;->a()Z` | **`Lbjl;->a()Z`** | 107 instructions, unbounded `ByteArrayOutputStream`, no cap constant. **Decompression bomb unchanged** |
| `setNeedClientAuth` / `setWantClientAuth` | absent | **absent, zero call sites** | the receiver still never asks the sender for a certificate |
| identity layer | absent | **absent** | `SenderRecordData`, `TransferVersion`, `senderIsMe`, `canAutoAccept`, `ReceiverRecordData`, `ValidatedEmailHashes`, `ValidatedPhoneHashes` all absent |
| cosmetic identity fields | present | **present** | `SenderID`, `SenderComputerName`, `SenderModelName`, `TransferID`, `BundleID` are the string constants of `Lbth;->a`, the method that builds the ASK request |
| `allowBackup` | true | true | unchanged |
| network security config | none | none | unchanged |
| permissions | 23 | 23, **identical set** | no additions, no removals |

The identity point is now stronger than it was. In session 2 it rested on a string-table
absence. It now rests on reading the constants of the single method that constructs the ASK
payload: the cosmetic name fields are there, the certificate chain field is not.

### Two small hardenings, and one open question retired

**The sanitiser deny-list grew.** `Lbua;-><clinit>` against `Lbtq;-><clinit>`:

```
20065:  \  /  ..  .  \  ../  ..  ?  *  "  |  :  \n  \r  \t
27391:  \  /  ..  .  \  >   \   ?  *  "  |  :  NUL \n \r \t \f  ../  ..  <
```

Added: NUL, `<`, `>`, form feed. **Q7 is resolved and my session-2 reading was wrong**: the
`"`, `:`, `\r` literals I called "orphaned" in the 20065 decompile were always genuine list
members. The decompiler dropped the assignment; the dex has them in both builds. That was a
decompiler artefact reported as a code observation, which is the same error class as the
five in the retraction log.

**The filename length cap is no longer remotely gated.** In 20065, `Lbtq;->c` called
`Lczx;->e()` then `Lczy;->V()Z`, a Phenotype flag, before truncating. In 27391 `Lbua;->c`
calls `j()` and `k()` unconditionally and the method shrank from 75 to 69 instructions. The
criticism "a security-relevant length cap sits behind a server flag" no longer applies.

### NEW FINDING: the country-to-channel table exists twice, and the two copies disagree

The table is not only in the on-device Phenotype file. It is also compiled into the dex as a
base64 protobuf default. Both were decoded, 263 country entries each.

| Source | ch 6 | ch 44 | ch 149 |
|---|---|---|---|
| dex default, 27391 | 1 (`"00"`) | **34** | 228 |
| server-pushed Phenotype file | 1 (`"00"`) | **36** | 226 |

The server config puts **RS and ZA on channel 44; the compiled default leaves them on 149.**
And between builds the compiled default moved **IL and RU from 149 to 44**, i.e. towards the
server config, so Google is actively correcting regional baselines.

Why this matters more than the earlier version of F-8. Previously we said "the radio
configuration of a `CAP_NET_ADMIN` daemon is server-settable", which is architecturally
notable but abstract. We can now show the two sources **actually disagreeing for two
countries**, which means a device that has not completed a Phenotype sync, a fresh device, a
device offline on first use, or one where the fetch fails, operates on a different band from
the one the server intends. That is a concrete, demonstrable consequence rather than a
hypothetical.

F-8 as written in the handover is confirmed: my independent decode of the Phenotype file
reproduces it exactly, `XA` → 44, `US` and `IN` → 149, unknown `"00"` → 6.

### Radio-layer changes, all new in 27391

These are the substantive additions. None is a fix to anything we reported.

- **Wi-Fi autojoin is now actively managed around a mosey session.** New strings: `Trying to
  disable autojoin before doing any potential Wi-Fi disconnects`, `Failed to disable
  autojoin`, `Trying to enable autojoin before mosey stop`, `Trying to enable autojoin when
  mosey start fails`, `Trying to enable autojoin on initialization in case of previous
  crash`, plus the `allowAutojoinGlobal` API. Two things follow. It confirms the Wi-Fi
  disruption in F-8 was real enough for Google to engineer around it. And the
  "in case of previous crash" restore path implies they know the daemon can die leaving
  autojoin disabled, which is a new, testable consequence of any crash we can cause: **the
  victim may be left unable to rejoin its own Wi-Fi.**
- **Wi-Fi 7 awareness.** `MLO Links detected: %s`, `No MLO Links detected`, `, mloLinks=`,
  and a channel-bandwidth enum reaching `CHANNEL_BANDWIDTH_MHZ320`.
- **New radio utilisation targeting.** `TARGETED_UTILIZATION_IDLE`, `_DATA`,
  `_DATA_INFRA_LOW`, `_DATA_INFRA_HIGH`, `_ALL_STA`, `_LOW_POWER`, with
  `Invalid TargetedUtilization value: %d, defaulting to 0`.
- **Channel-selection short-circuit.** `Already started on any channel, skipping channel
  selection.`
- **New IPv6 link-local wait.** `Link-local IPv6 found on %s`, `IPv6 wait timed out for %s
  after %dms`, `onLinkPropertiesChanged`, `isLinkLocalAddress`. Worth noting for the relay
  work, since it means the app waits on link-local address assignment with a timeout.
- **Charset detection reworked.** The hardcoded charset list (`ISO-2022-JP`, `ISO-2022-KR`,
  `ISO-2022-CN`, `windows-125x`, `KOI8-R`, `IBM420/424`, `EUC-JP`) was **removed** and
  replaced with reflection onto `android.icu.text.CharsetDetector` via a new
  `com/google/android/mosey/compat/CharsetDetectorCompat`, with `encodingDetector: fallback
  to GBK`. This runs over attacker-supplied bytes. Small new parsing surface, worth one probe.
- `public.avif` added to the type map, so AVIF is now a transferable type.
- `' could not be renamed to '`, a new error on the file-write path.

### Pillar 3: one genuinely new pairing string

`isPinCodeEnabled` appears in `Laib;->toString()`, the `AdvertisingOptions` record, in 27391
and **not at all in 20065**. The full record is
`AdvertisingOptions(mode=, localDeviceName=, advertisePlaintextDeviceName=, isPinCodeEnabled=)`.
`advertisePlaintextDeviceName` was already present in both, which is worth noting on its own:
broadcasting the device name in clear is a named, switchable option rather than an oversight.

The rest of the pairing machinery is unchanged and still not required:
`qrCodeHandshakeRequired=false` and `matchesLocalQrCode=false` are still constant-folded into
their `toString` strings, `supportsPin: %s` is still a `ShareTarget` field, and
`hasOngoingQrCodeSession` is still a `DiscoveryOptions` field. So PIN pairing is being built
out but is not on the interop path. **Pillar 3's central question is unchanged and now has a
second data point suggesting the answer will change in a future release.**

### Phenotype flag churn

21 flag ids added, 22 removed, out of 126. `45718707`, the channel map, is present in both.
`45761864`, the `u64::MAX` disabled limit from session 4, is present in both. Mapping the 21
new ids to the code paths they gate is a follow-up (Q11), now against 27391.

### Consequences for the project

- **The disclosure blocker is gone.** F-1, F-5, the path-traversal analysis and the
  decompression analysis are all now established against the build that is actually running
  on hundreds of millions of devices. Nothing needs to be reported against a superseded APK.
- **The findings register needs no substantive edit**, only the identifier mapping above.
- Two criticisms should be dropped from the paper: the flag-gated length cap, and the
  incomplete deny-list.
- Two new observables were added to the queue: the autojoin restore path as a consequence of
  crashing the daemon, and the dex-versus-server channel-table divergence.

### Updated queue

| # | Question | Verdict |
|---|---|---|
| Q10 | Redo dex analysis against 27391 | **CLOSED this session** |
| Q7 | The "orphaned" separator literals | **CLOSED. Decompiler artefact, not a code observation. Retracted** |
| Q17 | Does crashing mosey leave Wi-Fi autojoin disabled on the victim? | OPEN, and cheap to test |
| Q18 | Which channel does a device use before its first Phenotype sync? | OPEN, follows from the two-table divergence |
| Q19 | Reflection-based ICU charset detection on attacker-supplied bytes | OPEN, low priority |
| Q11 | Map the 21 new Phenotype flag ids to their code paths | OPEN |

---

## Session 8: SUPERSEDED. Task C third iteration

> **Superseding notice added 8 August 2026.** The original heading of this session read "The
> election has no admission control". **That claim is refuted.** There is an admission control
> and it works: mosey orders by `(counter, metric)` lexicographically, counter dominant, 13 of
> 13 among directly-heard claims. See `ELECTION_FINAL_7AUG.md`, which supersedes this session
> for every count and every conclusion, and `ADJUDICATION_7AUG.md` Verdict 1 for how the error
> was found. The body below is kept unedited as the historical record of a wrong reading, and
> the phrases "no admission control", "the accurate claim" and "Q14 ANSWERED: none" in it are
> all superseded. Do not quote this session.

Five runs on 6 August, four sweep cells at 20 s and one endurance run at 60 s, all against
the same reference master `fa:ce:00:00:00:23` (metric 525, counter ~1600 to 1760), which the
injector chose consistently in every run. Injected identity `02:02:02:02:02:02`, ~3 frames
per second, 62 to 185 frames per run.

### The sweep result. Q14 is answered, and the answer is not what we predicted.

| Cell | our counter vs incumbent | our metric vs incumbent | accepted | latency | held until |
|---|---|---|---|---|---|
| 1 | 6637 vs 1637, **higher** | 500 vs 525, **lower** | yes | 1.16 s | t+22.8 s |
| 2 | 1581 vs 1681, **lower** | 900 vs 525, **higher** | yes | 13.7 s | brief, lost at t+17.2 s |
| 3 | 1716 vs 1716, **equal** | 900 vs 525, **higher** | yes | 1.17 s | t+23.1 s |
| 4 | 1603 vs 1603, **equal** | 500 vs 525, **lower** | **yes** | 1.50 s | t+19.3 s |

**All four cells succeeded, including cell 4, where our claim was better on nothing.** Equal
counter, lower metric, accepted in 1.5 s, held for 19 s, and mosey logged no consistency
warning at all while doing it.

So the hypothesis from session 5, that the counter dominates the metric, is **dead. But so is
the alternative.** Neither field decides, because a claim that loses or ties on both is
adopted. The published AWDL rule, largest metric wins, is not what this implementation does,
and neither is any other ordering over the advertised election parameters.

> **The accurate claim: mosey's master selection performs no admission control over the
> election parameters. It is not a comparison. A claim strictly worse than the incumbent on
> every advertised field is accepted within one and a half seconds.**

Cell 4 also contains the sharpest single piece of evidence for non-determinism:

```
16:45:30.245  New master has been elected: fa:ce:00:00:00:23  (counter 1604, metric 525)
16:45:30.251  New master has been elected: 02:02:02:02:02:02  (counter 1605, metric 500)
```

**Six milliseconds apart, in opposite directions.** That is the same instability as the
flapping in the first Task C capture, now reproduced under controlled injection with both
candidates' parameters known.

### Every injected frame was malformed, and mosey elected on it anyway

| run | frames sent | `TLV parse error: InvalidTlv` |
|---|---|---|
| 1 | 62 | 62 |
| 2 | 62 | 49 |
| 3 | 63 | 41 |
| 4 | 62 | 54 |
| 60 s | 185 | 174 |

Essentially one parse error per injected frame, of the form
`InvalidTlv { remaining tlv data: 0x5d06ec1b }`, the value differing per frame.

**Attribution, settled properly, because a fair objection was raised.** The objection was that the
malformed frames in the pcap are the iPad's Master Indication Frames, not the injector's. That is
right about the capture and it does not change the conclusion, because the two are different
questions.

In the pcap, a TLV-chain overrun is near-universal: the radiotap flags mark an FCS at the end
of 543 of 667 frames in run 4, so almost every frame shows four leftover bytes that are simply
the checksum the sniffer preserved. The iPad is the one genuine oddity, with **six** leftover
bytes in 295 of its frames rather than four, so it does carry two bytes our TLV walk does not
consume. That is the iPad's own behaviour and mosey evidently tolerates it.

The log settles the attribution on its own:

| run | parse errors before injection | during | after |
|---|---|---|---|
| 1 | 0 | 62 | 0 |
| 2 | 0 | 49 | 0 |
| 3 | 0 | 41 | 0 |
| 4 | 0 | 54 | 0 |
| 60 s | 0 | 174 | 0 |

**Not one parse error outside an injection window, in any run.** The iPad transmits
continuously before, during and after, so if its frames caused the errors they would appear
throughout. They appear only while the injector transmits.

The mechanism is visible in the same capture. His transmitted frames are the only ones the
sniffer records *without* the radiotap FCS flag (124 of 124 in run 4), yet they still show
four leftover bytes. Those four bytes are the template's original checksum, carried as
payload because the template was copied straight out of a capture that included it. So his
frames arrive four bytes longer than any legitimate frame, and that is what mosey rejects.

**The fix for the clean-frame control run is therefore one line: drop the last four bytes of
the template before injecting.**

Wireshark's `Tag: Unknown (92), Tag Length: 43018` is the same overrun seen from the
dissector's side.

**Mosey logs the parse failure and then acts on the election parameters from that same
frame.** This is F-3's detect-and-continue pattern applied to a parse error rather than a
consistency check, and it is a stronger statement than anything in the register so far: the
hijack does not require a well-formed frame. Worth one sentence in the paper and one line in
the VRP report.

### The endurance run held for the full minute

Continuous fake mastership from t+1.18 s to t+63.4 s, three seconds past the end of
transmission, at 3 frames per second. Sustained hijack is demonstrated.

The three apparent interruptions are not interruptions. At t+11.26, t+41.42 and t+63.38 the
elected address changes, but the full `MasterScore` reads
`submaster_addr: <mosey's own address>, top_master_addr: 02:02:02:02:02:02`. Mosey elected
**itself as a submaster underneath our fabricated master**, at distance 2. Since a submaster's
role in AWDL is to repeat the master's clock signal, **the victim re-advertises our fake
master to every other device in range.** The fake mastership propagates onward through the
target by design.

### Two readings checked and withdrawn before they reached the register

**Not third-party propagation.** `fa:ce:00:00:00:2e` and `fa:ce:00:00:00:31` looked like
bystander devices relaying our claim. They are mosey's own rotating addresses, both confirmed
by `Starting mosey0 at` lines in the same log. `fa:ce:00:00:00:2d` is not in that list but
mosey restarted repeatedly, so the parsimonious reading is that it is also mosey. **Nothing
here shows an Apple device accepting the claim.** Almost reported a victim's own randomised
MAC as a third party, which is the retraction-log error class exactly.

**Not a crash.** Mosey restarted five times during the 60 s run, which looked like an
attacker-induced crash. The log shows ordinary lifecycle churn: `API: stop() called`,
`API: start() called with options: DiscoveryOptions(...)`, `Handling discovery restart.
Updating tombstone timers.`, driven by NearbySharing toggling advertising against discovery.
No panic, no abort, no DoS. It does explain the frequent MAC rotation.

### The one confound that is not excluded: signal strength

The Pixel measures the real master at **−22 to −38 dBm, median −26**, so it is physically
close. The injected frames' RSSI never appears in the log, so we cannot compare. If mosey
prefers the stronger signal irrespective of the election parameters, that single mechanism
explains all four cells and the paper's claim collapses to "we transmitted louder".

Mosey does have RSSI gates, `peer_signal_min_threshold` and
`peer_master_signal_min_threshold`, supplied over the AIDL interface (session 3, Q6), and
Stute et al. document an edge sync threshold of −65 dBm with a bonus for the current master.
So this is a live alternative explanation, not a pedantic one.

**Control run required before any of this is written up.** Repeat cell 4 with the laptop moved
well away or transmit power reduced, so our signal is clearly weaker than the real master's.
If the claim is still accepted, RSSI is excluded and the no-admission-control result stands.
If it is not, the result becomes "signal strength decides", which is a different and weaker
paper but still a divergence from the documented rule.

### The impact, which was in the data all along

It emerged afterwards that photos were being sent back and forth throughout the runs. That makes
these logs a transfer experiment as well as an election experiment, and the answer is in them.

**The 20 s cells: transfers succeeded during the hijack.**

| run | during the injection window |
|---|---|
| 2 | `ASK request accepted` at t+7.9 s, `UPLOAD request succeeded` at t+8.9 s, an incoming transfer from `deviceName=iPad` completed at t+18.0 s |
| 3 | `ASK request accepted` at t+16.1 s, `UPLOAD request succeeded` at t+18.6 s |
| 4 | incoming transfer from `deviceName=iPad` completed at t+16.6 s |

**The 60 s run: nothing got through, and the Pixel said exactly why.**

```
16:54:07.256   Sending back valid discover response          <- 3 s BEFORE injection
16:54:21.390   Failed to discover target ... Error: Failed to connect to
                 /[fe80::cc27:56ff:fe57:acd7]:8770 after 3 attempts.
   ... nine such failures, all inside the injection window ...
16:55:16.671   Sending back valid discover response          <- 6 s AFTER injection ends
```

Zero `ASK request accepted` and zero `UPLOAD request succeeded` in the entire 60 s log.

`fe80::cc27:56ff:fe57:acd7` is the EUI-64 form of `fa:ce:00:00:00:23`, the real master, that is
**the iPad**. Port 8770 is AirDrop. So for the whole minute the Pixel was trying to open an
AirDrop session with the iPad and could not reach it, three attempts each time, nine times.
It worked three seconds before we started and six seconds after we stopped.

> **RETRACTED, same day, before it reached anyone outside the team.** I first wrote here that
> sustained hijack denies the feature and intermittent hijack does not. That is wrong, and
> Questioning from the study lead is what exposed it.

Interleaving the elections with the transfer events kills the claim:

```
RUN 3   t +13.44s  master -> US (02:02:02:02:02:02)
        t +16.11s  [master=US]  ASK request accepted
        t +18.58s  [master=US]  UPLOAD request succeeded
        t +23.09s  master -> US   (still ours)
```

**A complete AirDrop transfer succeeded during 22 continuous seconds of our fabricated
mastership.** Run 4 is the same: master ours from t+7.95 to t+19.29, incoming transfer from
the iPad completed at t+16.6. So holding the master role does not, on this evidence, break
the feature.

The two competing explanations for the 60 s run were both tested and both fail:

- *The iPad went away.* No. It transmitted 898 AWDL frames across the 75 s capture with a
  maximum silence of 0.3 s. It was present and active throughout.
- *He was not trying to send.* No. The Pixel was in a `/Discover` retry loop against two
  targets for the whole window, failing in pairs every ten seconds.

What is left is a real and unexplained difference between two runs of the same experiment:

| | run 3 | run 60 s |
|---|---|---|
| continuous hold | 22 s | 62 s |
| our counter | equal to incumbent | incumbent +5000 |
| transfers | succeeded | none, in either direction |
| targets resolvable | `deviceName=iPad`, 4 times | one `ShareTarget ... deviceName: NoName`, both target IDs unresolvable |
| discover response as receiver | after the window | 3 s before and 6 s after, never during |

**Honest position: n=1 in each condition, with opposite outcomes, and no mechanism that
explains both. The denial of service is unproven and must not be claimed.** The 60 s pattern
is striking enough to justify one properly controlled experiment and nothing more than that.

Note also that our injected claim advertises the *same* synchronisation parameters as the real
master, because the template is a copy of the iPad's own frame. Only the master address,
counter, metric and distance were rewritten. So on the face of it adopting our master should
not change the victim's wake schedule at all, which argues against the naive "divergent
schedules" mechanism I reached for. If a real effect exists, its mechanism is not the obvious
one.

### A second result hiding in the same lines

Four of the nine failures are not about the iPad:

```
Failed to connect to /[fe80::2:2ff:fe02:202]:34339 after 3 attempts.
```

`fe80::2:2ff:fe02:202` is the EUI-64 form of `02:02:02:02:02:02`, **our fabricated device**.
So the Pixel did not merely adopt our invented identity as its master. It entered it in the
peer table, resolved it to a link-local IPv6 address, and **opened TCP connections to it,
trying to run the AirDrop protocol against a device that does not exist.**

That is the first half of the evil twin, demonstrated by accident. The connection failed only
because nothing was listening and because the adapter cannot acknowledge unicast frames. With
active monitor mode and a listener on that port, the victim would have completed a TLS session
to us, and F-1 says it would have accepted any certificate we presented.

**This materially de-risks Pillar 2 step 2.** We no longer have to establish that the victim
can be induced to connect to a fabricated peer. It already did.

### Updated queue

| # | Question | Verdict |
|---|---|---|
| **Q24** | **A/B the denial of service: 60 s with injection against 60 s without, same activity both ways, three repeats** | **OPEN, and now the highest-value experiment** |
| Q14 | Which election field decides | **ANSWERED: none. No admission control. Subject to Q20** |
| **Q20** | **Is the RSSI the real discriminator? Repeat cell 4 at low transmit power** | **OPEN, blocking the write-up** |
| Q21 | Does the iPad follow the fabricated master, or only the Pixel? | OPEN, nothing in this dataset speaks to it |
| Q22 | Does a sustained hijack actually break a transfer? | OPEN, attempt a photo transfer during the 60 s window |
| Q23 | Does a well-formed frame, without the trailing FCS, behave identically? | OPEN, cheap, and needed so the paper does not rest on a malformed frame |

---

## Hardware note: active monitor mode

**Alfa AWUS1900 = Realtek RTL8814AU.** Out-of-tree drivers (aircrack-ng/rtl8812au,
morrownr/8814au, nicshaca/rtl8814au) provide monitor mode and frame injection. They do **not**
implement `NL80211_FEATURE_ACTIVE_MONITOR`, so `iw dev … set monitor active` returns
`EOPNOTSUPP (-95)`: precisely the error observed. **The card cannot do active monitor mode and
no driver change will fix that.** The intern's diagnosis was correct, and his reading of the two
errors was also correct (`-1 EPERM` = missing root; `-95 EOPNOTSUPP` = the real answer).

Cards that do support it: **ath9k** (Atheros AR9280/AR9380 class) and **mt76** (MediaTek) on
recent kernels.

**Critical: Task C does not require active monitor mode.** AWDL master election travels
exclusively in broadcast Master Indication and Periodic Sync frames, and 802.11 never ACKs
broadcast frames. Plain monitor mode plus injection is sufficient. Active monitor is only needed
later, for the unicast data path in the evil-twin and relay work.

OWL is nonetheless blocked, because it requests active monitor at startup. The fallback (a
purpose-built injector) is now the preferred route anyway, since Task C phase two requires
precise per-field control over `ElectionParams` / `ElectionParamsV2` to reproduce the
contradictory combinations, which patching OWL would not easily give.

---

## Open queue

| # | Question | Verdict | Notes |
|---|---|---|---|
| **Q10** | **Redo dex analysis against versionCode 27391 (the running build)** | **OPEN, now top priority** | re-pull 5 APKs from `/data/app`; also version-diff vs 20065 |
| Q11 | Map the 23 numeric phenotype flag IDs to the code paths they gate | OPEN | all 23 present in the dex; `45761864` (= u64::MAX, disabled limit) first |
| Q12 | Is the country code influenceable by a rogue AP via the 802.11d country IE? | OPEN | speculative; short chain; cheap to test |
| Q4b | Live peer-table growth under a spray of synthetic peers | OPEN | testable via `mosey_dump` |
| Q6b | Can any process other than MoseyApp reach `IMoseyService/default`? | OPEN | needs `/proc/987/attr/current` + binder perms |
| Q13 | Confirm the running daemon is the analysed binary | OPEN | `readlink /proc/987/exe`, `/proc/987/maps` |
| Q7 | The orphaned `"`, `:`, `\r` literals in `btq.<clinit>` | OPEN | low priority; re-check in 27391 |
| Q9 | Is the DVZip bomb reachable **pre**-consent? | NEEDS-DYNAMIC | decides Q2 severity |
| Q8 | Does the sender bind the discovered mDNS identity to the TLS session? | NEEDS-DYNAMIC | `"Discovery result for %s does not match, stopping"` |
| F-10 | Does consent bind to a transport handle? | NEEDS-DYNAMIC | the paper turns on this |

**Static analysis is now largely exhausted.** Everything remaining in the queue is either a
device measurement or requires the SELinux policy. The static picture is complete enough to
write the reverse-engineering section of the paper.

## Capability boundary

**Doable here (static):** full AArch64 disassembly and string cross-referencing through Rust's
indirection; dex decompilation, call graphs, field/method xrefs; control-flow reading precise
enough to confirm F-3 and refute the F-4 panic. No Ghidra needed for targeted questions
(Ghidra download is blocked by the sandbox egress policy in any case).

**Not doable here (dynamic):** anything requiring the physical devices. Which certificate the
iPad actually presents; whether `bth.checkServerTrusted` fires on a live transfer; what the
consent object holds at the moment of the tap; whether the AWDL election attack actually
works on air. That is Frida and radio work, and it is the critical path.

## Retraction log

Kept deliberately, because a paper's credibility depends on it.

1. **Transport identification.** Argued AWDL → conceded Wi-Fi Aware on the strength of EU DMA
   documents → returned to AWDL when device data arrived. Root cause: official documents
   described the *sanctioned* mechanism, not the *deployed* one.
2. **"Consent misbinding".** Imprecise. AirDrop does bind Ask and Upload to one TLS session.
   The accurate claim is that the binding target carries no identity, so the binding is
   vacuous.
3. **F-4 panic candidate.** Retracted this session. String adjacency is not evidence.
4. **Election finding via naming.** The original "master election implies AWDL" argument was
   weak reasoning that happened to reach a correct conclusion. The real proof was the sync
   parameter structure and the frame format.
5. **`max mdns=2147483647` as a missing cap.** Withdrawn session 3. The string is a diagnostic
   dump format, and the specific value came from a third-party screenshot that I never
   verified myself. Peer-table exhaustion may still be real, but this was not evidence for it.

6. **Counter held equal in the 6 August sweep.** The injector added 1 to the master counter on
   every transmitted frame, a line I wrote and had already explained to the intern. The cells
   designed to hold the counter equal held it for one frame and then climbed past the incumbent
   at seven times its rate. "Cell 4 was better on nothing" and "no admission control" both fell
   with it. The misleading artefact was **our own command line**, and the capture that settles
   it was in the folder throughout. `ADJUDICATION_7AUG.md` Verdict 1.
7. **"No rule fits, the election is non-deterministic."** Claimed on the morning of 7 August
   after pooling 66 log lines. The daemon prints `New master has been elected` for three
   different events: initialisation against its own idle state, eviction of a candidate, and a
   real comparison. Only 18 were comparisons. Classified properly the rule fits 13 of 13 among
   directly-heard claims. The misleading artefact was **a log line that means three things**.
   `ELECTION_FINAL_7AUG.md`.
8. **§1.11, "consent is keyed on a network address".** Written 7 August from a partial read of
   the Upload handler. Reading `Lble;->c` end to end on 8 August shows authorisation is a
   conjunction of four checks, that the key may be a sender-supplied `TransferID` string rather
   than the address, and that the stored address includes the TCP source port, making it a de
   facto same-connection requirement. The misleading artefact was **a method I had only read in
   part**. `ANSWERS_TO_PAPER_CHAT_8AUG.md`.

**Pattern across all eight.** Every retraction traces to the same root cause: treating an
artefact *about* the code (a string, a name, a document, a screenshot, our own command line, a
log line that means three things, a partially read method) as evidence *of* the code's
behaviour. The corrections all came from reading instructions, bytes or captures in full. Worth stating
explicitly in the paper's methodology section, since it is a generalisable lesson about
reverse-engineering undocumented protocols.

---

## Session 9: full re-audit, 8 August 2026

Every artefact in the folder re-read from scratch, nothing carried over on trust. Full detail in
`REAUDIT_PART1_2.md`, `REAUDIT_PARTS_1_2_CLOSED.md`, `REAUDIT_PART3_DAEMON.md`,
`REAUDIT_PART4_DEVICE_EVIDENCE.md`, `REAUDIT_PART5_DOCUMENT_CROSSCHECK.md`. This entry records
only what changes the notebook.

### Q14 is closed. The comparator is at `0x1e8938`, 29 instructions

Session 6 stopped rather than guess, which was right. The reason it could not be found is that
the binary is heavily machine-outlined, so the call graph is untraceable until one recovers exact
function boundaries by parsing the `.eh_frame_hdr` binary-search table, 17,549 of them. After
that, `New master has been elected` resolves into a **189**-instruction commit function
(`0x1df948`), not the 1,572-instruction peer-update function, and its candidate selection reaches
a max-fold at `0x1d167c` whose comparator is a 29-instruction leaf.

```
0x1e8960  cmp   w10, w11        ; COUNTER  a vs b   <- sets the flags that decide everything
0x1e897c  csel  w8, w8, w9, eq  ; counters equal -> metric ordering, else counter ordering
0x1e8980  cmp   w11, w10        ; DISTANCE, operands REVERSED: smaller wins
0x1e8994  bl    #0x1ec2fc       ; submaster_addr, 6-byte lexicographic, final tie-break
```

Ordering: **counter, then metric, then distance (smaller better), then MAC.** No plausibility,
monotonicity, rate or range check on the counter anywhere. Struct layout from the `Debug` impl at
`0x1ec470`: `counter` +0x00, `metric` +0x04, `distance_to_top_master` +0x08, `submaster_addr`
+0x0c, `top_master_addr` +0x12, which **confirms session 6's inferred field mapping exactly**.

### Q20 is closed in both directions

RSSI gates **admission only**, at `0x1e2744`: a signed dBm byte compared against one of two
adjacent config bytes at `+0x3a4`/`+0x3a5`, the second selected when the peer claims to be the
current master. Failing it rejects the frame *before* the TLV parser is reached, which also
explains why distant bystanders never produce parse errors. The comparator contains no signal
field at all. The reduced-power control run is no longer needed for this question.

### The eviction derivation in session 6 was right, and my re-audit's attempted refinement was wrong

I briefly recorded that the timeout is configuration-driven rather than a hardcoded 96. That was
wrong and is retracted. The chain is exactly as session 6 wrote it: `0x1e532c mov w1, #0x60` →
`0x1f7b60` saturating multiply by the u16 period → `0x1f9d6c` TU to `Duration` → cached at
`+0x240`/`+0x248`, read by the sweep at `0x1e4d70`. 1.572864 s at `aw_period` 16 TU. **Session 6
stands.**

### Q7 and the "orphaned literals": session 7 was right, and I confirmed it at instruction level

27391's `Lbua;-><clinit>` yields 20 literals up to the f-list store, 20065's `Lbtq;-><clinit>`
yields 15. The `"`, `:`, `\r` literals session 2 called "orphaned" were always genuine list
members and the decompiler dropped them. Also confirmed: **20065's `Lbtq;->c` instructions 27–32
gate the 250-byte cap on `Lczx;->e().V()`** and 27391's `Lbua;->c` does not. Session 7's hardening
claim is correct.

### Q16 remains open, and is worth keeping

The v1/v2 `self_metric` disagreement inside a single frame (65 vs 115, `action_frame_count: 1`)
with no warning fired is still uncharacterised. Nothing in the re-audit touched it.

### Q4: the withdrawal of `max mdns=2147483647` can be reversed

Session 3 withdrew it as coming from a third-party screenshot. **It is in our own data.** The
July logcats read verbatim: `Creating mosey daemon with channels=[44], max mdns=2147483647,
cc=Some(CountryCode("XA")), radio=Preexisting { iface_name: "radiotap0" }, config=ArtIoctl`.
Separately, no peer-table capacity check exists anywhere in the admission path I read in full, so
"no hard cap" is confirmed, but exhaustion is still unmeasured and stays out.

### The single biggest change: an Apple device adopts the fabricated master

Report B's item 4 said "nothing in any dataset speaks to it". The 60 s capture does, in 701 of
the iPad's 898 frames. It switched 0.38 s after our first frame, tracked our counter from 6763 to
6944, and reverted 4.1 s after our last. Reproduced in three of five runs. **The submission
checklist's trigger for contacting Apple is met.**

### Also worth carrying into the notebook

- **TLV 20 is recognised and discarded.** The iterator's type table at `0x643a0` marks it state 0;
  no consumer dispatches on it; no instruction in `.text` compares a type against `0x14`.
- **The parse errors are ours, byte-identified.** The `InvalidTlv { remaining tlv data: 0x… }`
  value equals our injector's trailing bytes in all five runs. The mechanism is a double FCS: we
  replay a captured frame that already ends in its FCS and the adapter appends another. **Dropping
  the template's last four bytes separates B1 from B2 in one line.**
- **Identifier asymmetry.** The iPad's AWDL MAC is stable across ≥24–46 h and changes on reboot,
  while `sid` and `at` rotate on a schedule between four minutes and a day. The Pixel rotates its
  `mosey0` MAC on every daemon start: six addresses in 28 minutes.
- **Never analysed before:** `liblivephoto_puller_jni.so` (786 KB, arm64 split) is a Rust library
  that rewrites EXIF and QuickTime metadata, parsing HEIF, MP4, PNG and WebP from an
  unauthenticated sender inside the app process. Panic-to-abort DoS is the realistic class; no
  crash demonstrated.

---

## Session 10: the headline result, proved. 8 August 2026

**Mosey and a shipping Apple device received frames identical apart from two integers and made
opposite decisions.** Found twice elsewhere in the project, independently; missed here because
my own part-4 script printed only transmitters with at least one adopting frame, so the iPad
disappeared from the output in the two runs where it adopted nothing and I wrote "cells 1 and 4
have no Apple device present" as though I had observed it. **Retraction entry 8: an artefact of my
own filter reported as a property of the world.** Same class as the seven before it.

Full working in `HEADLINE_SIDE_BY_SIDE_8AUG.md`. Summary and verification below.

### The result

| run | time | our counter | our metric | iPad own counter | **Mosey** | **iPad** |
|---|---|---|---|---|---|---|
| 4 | 14:45 | 1603–1664 | **500** | 1602–1611 | adopts | **refuses 0/297** |
| 1 | 14:47 | 6637–6698 | **500** | 1637–1647 | adopts | **refuses 0/382** |
| 2 | 14:49 | 1581–1642 | **900** | 1680–1685 | **refuses ×5** | adopts 222/317 |
| 3 | 14:51 | 1716–1778 | **900** | 1715–1719 | adopts | adopts 272/358 |
| 60 | 14:54 | 6762–6946 | **900** | 1761–1770 | adopts | adopts 701/898 |

Runs 1, 2 and 4 are crossed and decided oppositely. Prediction accuracy: *Apple adopts iff our
metric exceeds its 525*: **5 of 5**. *Mosey adopts iff our counter exceeds the iPad's*: **5 of 5**.

### Verification, three independent passes

1. **Identity.** `fa:ce:00:00:00:23` carries `sn=com.apple.sharingd.AirDrop` and `dnm=iPad` in its
   own service TLVs and is the only Apple device in any run. Present in all five: 382, 317, 358,
   297, 898 frames. My earlier "no Apple device in cells 1 and 4" was false.
2. **One continuous device.** `self_metric` constant at **525** in every run; own counter
   monotonic 1602 → 1770 across 540 s = **0.311/s**, no resets. Stable state throughout.
3. **Byte-level diff of the injected frames.** Runs 1, 2, 4 are all **283 bytes** with an
   identical TLV set `(4,5,7,12,17,18,21,24)`. Between metric-500 and metric-900 the *only*
   differing bytes are the TSF (per-frame by design), the counter fields, the metric fields at
   frame offsets 130, 134, 207, 211 (`f401`=500 vs `8403`=900), and the FCS. Runs 1 and 4 have
   byte-identical metric fields. **Nothing structural differs.**
4. **Reception proved, not assumed.** In run 2 the iPad's advertised `master_counter` minus our
   most recently transmitted counter has **median +0**, range −2..0, 100 % within ±10; in run 60
   median −1. The iPad echoes our counter frame by frame. It received and relayed our claim.
5. **Cross-hypotheses refuted.** Apple counter-first: run 1, our counter four times the iPad's,
   refused, refuted; run 4 likewise. Mosey metric-first: runs 1 and 4 adopted with a lower
   metric, run 2 refused five times with a 71 % higher metric, refuted three ways, and
   independently by the comparator at `0x1e8938`.
6. **Order confound, closed.** All metric-500 runs preceded all metric-900 runs. For that to
   explain the result, an unobserved variable would have to change at 14:48, alter only the
   iPad's adoption decision, leave `self_metric` pinned at 525 and the counter rate unchanged,
   and coincide exactly with the metric change, while the frames themselves are byte-identical
   apart from integer payload values, which cannot affect propagation. Not a serious alternative.
   **No control run is required.**

### What may and may not be claimed

**Proven:** the divergence itself, both halves directly measured; and Mosey's rule, read out of
the binary at `0x1e8938`.

**Strongly supported, not proven:** that Apple's *comparator* is metric-first. That is behavioural
inference over 2,252 frames in five conditions, consistent with Stute, Kreitschmann and Hollick,
MobiCom '18 §6.1. **The paper must state this asymmetry explicitly**: Google's rule is read from
code, Apple's is inferred from behaviour. Residual uncertainty is whether largest-metric-wins is
Apple's *complete* rule, not whether the divergence occurred.

### Why it matters

It converts "Mosey diverges from a 2018 description" into "Mosey diverges from the shipping
implementation it exists to interoperate with, measured in the same experiment". Apple becomes a
**positive control** validating the method, and the "your instrument was broken" objection dies,
because both receivers got identical bytes at the same instant and disagreed.

Sharpening it further, both independently confirmed:

- `MasterScore.counter` is TLV 24's **`master_counter`**, the counter of the master being
  *advertised*, not the advertiser's own. With the ambient Task B observation, **the attacker never
  has to impersonate the master**: it asserts second-hand that an arbitrary address is the master
  and the victim adopts it.
- The RSSI admission thresholds are written by one instruction,
  `mov w9, #0xbabf ; strh w9, [x20, #0x3a4]`, giving **−65 dBm** for a peer and **−70 dBm** for the
  incumbent. Those are exactly the MobiCom edge-sync threshold and its 5 dB incumbent bonus.
  Mosey copied Apple's constants to the digit, which makes divergence in the *ordering* rule
  harder to explain as independent design.
