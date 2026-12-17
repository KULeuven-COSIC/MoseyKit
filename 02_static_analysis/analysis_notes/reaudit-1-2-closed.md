# Re-audit, parts 1 and 2: CLOSED

8 August 2026. This document closes parts 1 and 2. Every artefact previously marked "never read"
has now been opened. Where a file is binary or large, I state exactly what coverage I achieved
and by what method, so that "read" is never a bare assertion.

Companion document: `REAUDIT_PART1_2.md`, which holds the earlier passes. This one supersedes
its "Not yet read" sections and corrects one of its conclusions.

---

## A. Correction to my own earlier work in this audit

### A.1 I used unsound arithmetic, then checked it and the conclusion survived

In `REAUDIT_PART1_2.md` I annotated the sanitiser branch in the Ask handler as
`264 if-nez v2, +008h  # flag true -> SKIP sanitiser`. I derived that by eyeballing the printed
offset. **Androguard prints branch offsets in 16-bit code units, not instruction indices**, so
that arithmetic was not valid. I have now recomputed every relevant target properly, by
accumulating instruction byte lengths and mapping code-unit addresses back to indices.

Result: the annotation was right. `Lbqv;->c[264] if-nez +008h` resolves to code-unit address
`0x0218`, which is **instruction 268**. Instructions 265 to 267, the sanitiser call, are skipped
when the flag is true. The conclusion stands; the method that produced it did not. Both facts
are recorded.

### A.2 A conclusion of mine that was right for the wrong reason

`REAUDIT_PART1_2.md` says: *"the write path sanitises regardless of the flag"* and *"several of
those calls are not behind the flag"*. **That is wrong**, and reading `Lbqz;->a` end to end shows
why.

The two sites have **opposite polarity** and are two halves of one migration:

| flag `45778882` | Ask handler `Lbqv;->c[262-267]` | Write path `Lbqz;->a[478-486]` |
|---|---|---|
| **false** (the compiled default) | `if-nez` not taken → **sanitiser runs** | `if-eqz` **taken** to [484] → sanitiser skipped |
| **true** | `if-nez` taken to [268] → skipped | not taken → **sanitiser runs** at [481-482] |

Exactly one of the two fires in either setting. The flag moves *where* sanitisation happens, it
does not switch it off. I verified the data path that makes this safe rather than assuming it:

```
/Ask plist filename
 -> v0                       [261 raw | 265-267 sanitised]   flag-selected
 -> Laif;-><init>(v0)        [308]  -> lands in Laif;->l      (verified, Laif;-><init> ins 7)
 -> Laif;->h()               [436]  -> FileAttachment->a      (verified, Laif;->h ins 40,43)
 -> Lbkd;-><init>            [439]  -> Lbkd;->g               (verified, Lbkd;-><init> ins 8-9)
 -> Lbqz;->a[476] v2 = Lbkd;->g
 -> [480] flag-selected: sanitise here, or not
 -> [486] v0 = v2  -> [508] new File(parent, v0)
```

I also confirmed v0 is not reassigned anywhere between [268] and [308], by checking every
instruction in that window for a write to v0. None.

**Net effect on the record: the path-traversal defence is not defeatable by the flag. The
outcome in `FINDINGS_CLEAN_7AUG.md` is unchanged. My stated reason for it was wrong and is
replaced by the table above.**

### A.3 A lead I opened and closed

`Lbqz;->a[1187-1192]` joins `FileAttachment->h` onto the download root with **no sanitiser call**
and then `mkdirs()`. That looked like a real gap. It is not, and here is the check rather than an
assurance: `Laif;->h` is assigned in exactly two places in the whole APK, `Lbps;-><init>` and
`Lpo;->h`. Neither is on the `/Ask` receive path. `Lbqv;->c` never touches it, so for every
`FileAttachment` that reaches `Lbqz;->a` the field is null and `[1190] if-eqz v8` jumps over the
join. **Not a finding.** If a future build populates that field from the wire, it becomes one.

---

## B. Part 2 code, now complete

Read end to end this session, on top of what `REAUDIT_PART1_2.md` already records:

| method | ins | what it settles |
|---|---|---|
| `Lbqi;->a` | 133 | Ask **response** = exactly `ReceiverComputerName` + `ReceiverModelName` (`Build.MODEL`). No nonce, token, key or certificate. |
| `Lro;->p` | 95 | `SSLContext.init(keyManagers = **null**, {Lbtr;}, SecureRandom)` at [11-12]. Client holds no key material. |
| `Lbqy;->b` | 360 | RSA-2048 per accepted socket; self-issued cert (issuer register == subject register, [44]); 128-bit random serial; 1-year validity; in-memory KeyStore. **`setNeedClientAuth` and `setWantClientAuth` appear nowhere.** |
| `Lbth;->a` | 547 | Eight plist keys, zero credential APIs. |
| `Lbua;->c,d,e,j,k` + `<clinit>` | 185 + | Full sanitiser semantics and list membership (below). |
| `Lbjl;->a` | 107 | Chunk length bounded ≤ 0x00FFFFFF (~16.7 MB); decompressed output **unbounded**. |
| `Lbqv;->b`, `Lble;->b` | 108, 126 | Cancel paths. |
| `Lbrl;->i` | 184 | Completion path. |
| `Lbua;->a`, `Lbua;->i` | 48, 24 | Duplicate renamer; path-suffix extractor. |
| `Lbqz;->a` | **1396** | CPIO extraction and file writing, in full. |

### Sanitiser list membership, from `<clinit>` rather than from a decompiler's guess

| list | role | members |
|---|---|---|
| `Lbua;->d` | recursive **prefix** strip | `\`, `/`, `..`, `.` |
| `Lbua;->e` | recursive **suffix** strip | `\` |
| `Lbua;->f` | **global** replace with `_` | `>`, `\`, `?`, `*`, `"`, `\|`, `:`, NUL, `\n`, `\r`, `\t`, `\f`, `../`, `..`, `<` |

`..` and `../` are in the global list, so an **interior** `..` is replaced: `a/../b` → `a/_/b`.
`/` is in the prefix list only, so an interior `/` survives by design, which is what permits
folder transfers. Any future traversal argument must go through that asymmetry. The notebooks
list `f` as two entries; it has fifteen.

### Cancel and completion, which settle the Q-B consent lifecycle

Both cancel paths locate the transfer by **`InetSocketAddress` equality** on `Lbpv;->b`
(`Lbqv;->b[23-24, 46-47]`, `Lble;->b` likewise), then `ConcurrentHashMap.remove(transferId)`.
Since that address carries the TCP source port, a third party cannot cancel another peer's
transfer without matching the full address and port. `Lble;->b` additionally checks
`TransferMetadata->a == 1021` and selects status 1009 versus 1018.

`Lbrl;->i[29-34]` removes the consent entry on completion and asserts the removed value was
`IN_PROGRESS`, logging `TransferId %s was not transferring` otherwise. **Consent is consumed at
completion, not retained.** Final metadata is status 1006 at 100.0f.

### New constants worth recording

- `Lbqz;->a[912-916]` and `[1241-1245]`: an attachment-count threshold of **500** is passed as
  the boolean fourth argument to `Lbud;->a(...)`, changing MediaStore insertion behaviour.
- `Lbqz;->a[1377]`: a null transfer ID aborts with `NoSuchElementException`.
- `Lbqz;->a[1382-1391]`: a cleanup loop deletes written files on the failure path.

---

## C. The four APK splits

Opened, first time. **Three language splits (`en`, `fr`, `nl`) and the density split (`xxhdpi`)
contain only `resources.arsc`, `AndroidManifest.xml`, PNGs and a stamp certificate. No code, no
native libraries.** They are closed and carry no security content.

The `arm64_v8a` split contains exactly one file of substance.

### `liblivephoto_puller_jni.so`, 786,416 bytes: never analysed by anyone until now

- aarch64 ELF, stripped, BuildID `3dd3cfede1330902719d8a950481ec7d`.
- **Written in Rust**: `rustc 1.96.0-nightly (bcf3d36c9 2026-03-19)`, Android clang 21.0.0.
- Links only `libdl`, `libc`, `libm`. **33 dynamic symbols, all imports, all libc.** Zero
  network symbols (`socket`, `connect`, `recv`, `send`, `inet`, `ssl`, `tls` all absent). No
  `dlopen`, `system`, `popen`, `execve`, `fork`.
- **Exactly two JNI entry points**:
  `Java_com_google_android_mosey_livephoto_LivePhotoPuller_writeImageContentId` and
  `..._writeVideoContentId`.
- Purpose, from its own strings: it writes `com.apple.quicktime.content.identifier` into
  QuickTime/MP4 metadata and an **Apple MakerNote** Content Identifier into image EXIF, which is
  what pairs a Live Photo's still with its video.
- Vendored third-party crates, with paths left in the binary:
  `third_party/rust/little_exif/v0_6/...` and `third_party/rust/mp4box/v0_6/...`, plus an XML
  parser and serde_json.
- **It parses attacker-supplied container formats**: HEIF/HEIC/AVIF (`meta`, `iloc`, `iinf`,
  `iref`, `ipma`, `idat`), PNG including zTXt/iTXt inflate, WebP RIFF/VP8X, JPEG, TIFF, JXL, MP4
  boxes, XMP.
- **It rewrites files in place and grows them**: `Growing box and shifting data to accommodate
  new metadata...`, `No suitable free box found. Shifting file to accommodate growth...`, with
  `ftruncate64`, `lseek64`, `readv`, `write` imported.

**Assessment, stated at the strength the evidence supports.** This is a new, previously
unexamined attack surface: an unauthenticated AirDrop sender hands the receiver arbitrary
HEIC/MP4/PNG/WebP, and it is parsed and rewritten by a native library inside the Mosey process,
reached from `Lbqz;->a[1212]` via `Lbly;->a(File, File, Continuation)`. Rust gives memory safety
for the parsing logic, so the realistic class is **panic-to-abort denial of service**, not memory
corruption: `abort@LIBC` is imported and many strings read as panic sites
(`Invalid version for ItemLocationBox decode!`, `Invalid base_offset_size!`,
`Box size is smaller than header size for iref box`). **I have not demonstrated a crash and I am
not claiming one.** The ~786 KB is partly an embedded English text compression dictionary.

---

## D. The four logcats, opened for the first time

4,147 lines total. Every line is accounted for: each file parses cleanly into **exactly seven
tags** under `logcat -v uid,threadtime`, and the only unparsed line per file is the
`--------- beginning of main` banner. All 221 `mosey_daemon` lines were read verbatim; all 732
`Mosey.A` lines were read as their complete set of distinct templates (53, 126, 47 and 92
templates respectively, every one printed).

### D.1 The identifier asymmetry, quantified

**Pixel `mosey0` address, one per daemon start:**

| run | time (16 Jul) | address |
|---|---|---|
| Baseline Pix→IP | 11:55:21 | `66:85:8f:4b:e8:04` |
| Baseline Pix→IP | 11:55:22 | `56:ae:70:2b:99:bd` |
| Baseline IP→Pix | 11:57:55 | `da:17:fc:56:20:5b` |
| Airgapped Pix→IP | 12:22:20 | `f2:9f:31:f3:9f:8c` |
| Airgapped Pix→IP | 12:22:23 | `aa:2d:e7:c6:73:63` |
| Airgapped IP→Pix | 12:23:32 | `46:ec:b3:2b:38:15` |

Six distinct locally-administered addresses in 28 minutes, rotating on **every** daemon start,
twice within three seconds in two of the runs. A seventh, `da:b4:c5:85:a7:63`, appears in the
17 July capture.

**The iPad's AWDL address is `5e:c5:4d:89:f2:11` in all four runs**, and its link-local
`fe80::5cc5:4dff:fe89:f211` is the EUI-64 of it. The same address appears in
`PCAPdroid blinePix to IP.pcap` on **17 July, 12:42–12:43 UTC**.

**So: constant Apple link-layer identifier across two observation windows more than 24 hours
apart, against seven Android addresses in the same period.** Stated precisely: I observed no
rotation of the Apple address across those two windows. I cannot claim it never rotates, and I
have not established what the device was doing between them.

### D.2 The Apple application-layer identifiers *do* rotate, and I nearly got this wrong

| | 16 July (logcat mDNS goodbye) | 17 July (pcap mDNS TXT) |
|---|---|---|
| `sid=` | `EEC09CA0-E6AD-498E-9C06-86527D14F1F9` | `41DFEA3F-F46E-4BB2-B3C5-CB74B1F72CA8` |
| `at=` | `445e24867409` | `8436e8e87b56` |
| `sn=` | `com.apple.sharingd.AirDrop` | `com.apple.sharingd.AirDrop` |
| `dnm=` | `iPad` | `iPad` |

The service UUID looked like a stable tracking identifier in the 16 July data alone. It is not:
it differs on 17 July. **The finding is specifically that the link-layer address is stable while
the application-layer identifiers rotate**, which is the opposite of what a privacy design would
want and is the sharper claim.

Both sides broadcast a device name in clear text: Apple `dnm=iPad`, Android
`localDeviceName=Study-Pixel-9a` with **`advertisePlaintextDeviceName=true`** in all four
runs.

Android's own identifiers rotate: service names `67117e7029d1` and `50d40a0bcebf`, hostnames
`Android_C62GBV3G` and `Android_UGVRPN0R`, with an explicit `Rotating service name to:` log line.

### D.3 Wi-Fi disconnection is a measured side effect, not a hypothesis

Verbatim from the logs:

- `Disconnect Wi-Fi when STA channel is null, this will help disconnect some ongoing WiFi connection.`
- `Disconnect Wi-Fi because STA and mosey are running on the same band`
- `Starting targeted Wi-Fi scan on channel N to shorten Wi-Fi recovery time.`
- `Found target BSSID in targeted scan. Enable this network directly to avoid potential bssid blocklist`
- and in the airgapped run: `Full Wi-Fi scan request failed: -N, Scan aborted` then
  `Target SSID not found in full scan.`

The associated network is `campusroam`. **Using Quick Share towards an Apple device drops the
Pixel's infrastructure Wi-Fi association, and in one of the four runs it did not come back within
the capture.** This is the runtime counterpart of the `MANAGE_WIFI_NETWORK_SELECTION` grant whose
manifest comment is "Needed for WiFi autojoin disable/enable".

### D.4 The election data, and a problem with our current characterisation

Every run shows the same opening: peer discovered, then within roughly 0.1 ms
`New master has been elected: <peer> (counter N, metric 533|539) ... was <self> (counter 0,
metric 1)`. **Self starts at counter 0, metric 1, so any peer with a non-zero counter wins
immediately.** Six independent instances.

The iPad's `self_metric` is **539 in both baseline runs and 533 in both airgapped runs**. A
six-point drop that tracks the presence of infrastructure association. That is a concrete,
testable hypothesis about what the metric encodes, and it matters because the metric is the
tie-break.

The last entry of `Airgapped IP to Pix.log` dumps a complete peer structure and gives the field
layout as Mosey itself parses it:

```
ElectionParams   { flags, id[2], distance_to_master, top_master_addr, top_master_metric, self_metric }
ElectionParamsV2 { master_addr, other_addr, master_counter, distance_to_master,
                   master_metric, self_metric, self_counter }
```

with `SyncParamsInner` and `ChannelSeq` fully expanded. This independently corroborates the TLV
offsets used in Task C. It also shows two further Apple devices, `3e:25:57:22:86:db` (submaster)
and `f2:91:d4:3e:4c:38` (top master, metric 541, counter 1133) at `distance_to_master: 2`, and
Mosey logging the warning **`Selected new master that doesn't think it's a master`**.

**The problem.** Re-reading `Task C_1/out_TaskC.txt` in full, the elections at 14:43:11 through
14:43:18 alternate between `e6:7b:cd:b0:44:4d` (counter **8418**, distance 1, metric 510) and
`02:49:58:ab:6c:d7` (counter **466**, distance 0, metric 527), four times, in both directions.
A counter-466 device repeatedly displaces a counter-8418 device. **A counter-first rule does not
explain that.** Either `distance_to_master` is ordered ahead of the counter, or the counter being
compared is not the peer's own `self_counter`. Our "counter-first with metric tie-break, 13/13"
characterisation needs to be re-derived with this alternation included, and I am flagging it
rather than leaving the earlier statement to stand unqualified.

Separately, the three previously "unexplained violations" are explained: at 14:43:22, 14:47:06
and 14:48:42 the elected master is the Pixel's own address with **counter 0, metric 1**, which is
the reset self-state after the incumbent aged out. Those are evictions, not rule violations.

`metric: 65` recurs as a first-sight value for several peers that later show 505–540, so 65
appears to be an unlearned placeholder rather than a real metric.

**In both Task C_1 and Task C_2 the injected address `02:02:02:02:02:02` appears in zero election
events.** Neither injection ever won. Task C_1's script strips a fixed 8-byte radiotap header,
which is my error; Task C_2's reads the length from bytes 2–3 correctly and still did not win.

---

## E. `PCAPdroid blinePix to IP.pcap`, opened for the first time

2,483 packets, Ethernet linktype, 17 July 2026 12:42:46–12:43:27 UTC, 2,196 IPv6 and 287 IPv4.

- **Four AirDrop-advertising devices**: the iPad `fe80::5cc5:4dff:fe89:f211`, the Pixel
  `fe80::d8b4:c5ff:fe85:a763`, and two others, `fe80::ac11:ebff:fec1:b140` and
  `fe80::9c4a:7ff:fe54:a3f8`.
- **The AirDrop server port is 8770** on the iPad. Three separate clients completed TLS
  handshakes to it during the 41-second window, including the unrelated
  `fe80::ac11:ebff:fec1:b140`.
- The payload flow is 2,356,601 bytes from the Pixel to the iPad on port 8770.
- **TLS 1.3, cipher `0x1301` (TLS_AES_128_GCM_SHA256).**

**What this capture can and cannot show.** In TLS 1.3 the `CertificateRequest` message is
encrypted, so the capture **cannot** directly demonstrate its absence, and I am not claiming it
does. What it does support is an inference: the Android side is the client here, `Lro;->p` builds
that client with `keyManagers = null`, and the 2.3 MB transfer completed. So either the iPad did
not request a client certificate, or it requested one and accepted an empty response. **Either
way no client authentication took place.** That is stronger than the static analysis alone, and
it is the correct way to state it.

`Pcap Pix to IP.pcapng` is confirmed as pcapng, one interface, linktype 127
(IEEE802_11_RADIOTAP), 584 packet blocks.

---

## F. The two PDFs, read directly for the first time

### `Prying Protocols Vulnerability Research.pdf`

14 pages, 62,292 characters extracted, LaTeX/pdfTeX, created 2026-06-23.
**"Protocol Prying: Systematic Vulnerability Research in the Apple AirDrop and Android Quick
Share Proximity Transfer Protocols", Arash Ale Ebrahim and Nils Ole Tippenhauer, CISPA Helmholtz
Center for Information Security.**

**The identifier `2606.26967` does not appear anywhere in this PDF, and the PDF contains no
arXiv identifier at all.** Every citation of this work in our documents came from the 3 August
handover, not from the file. Until we have a verifiable venue or preprint identifier, it must be
cited as an unpublished manuscript with title, authors, affiliation and the 2026-06-23 date, and
nothing more. This closes D5 in the negative.

Term counts in the paper: `AirDrop` 66, `Quick Share` 60, `AWDL` 29, `election` 2, **`master` 0,
`Mosey` 0**. The closest related work does not analyse Mosey and does not analyse AWDL master
election. That is a clean differentiation for our contribution and it is now sourced from the
document rather than assumed.

### `One Billion Apples' Secret Sauce`

15 pages, 70,182 characters. Milan Stute, David Kreitschmann, Matthias Hollick, SEEMOO TU
Darmstadt, 2018. **arXiv `1808.03156`, present in the document itself, so citable.**
`AWDL` 145, `master` 73, `election` 22. This is our reference for the documented election rule.

---

## G. `VRP_report_draft.md`, read in full, all 889 lines

Now read. **Nothing in this folder is unread.** Three of its statements do not survive contact
with the artefacts I opened above.

### G.1 The linkability refutation is contradicted by the July data

Line 881 records tracking and linkability as **refuted**, on the stated ground that *"after an
iPad reboot the MAC, the service UUID and the `at` token all changed together; with no reboot
all three were unchanged."*

The 16 and 17 July artefacts do not fit either branch of that model:

| | 16 July logcat | 17 July pcap | |
|---|---|---|---|
| AWDL MAC | `5e:c5:4d:89:f2:11` | `5e:c5:4d:89:f2:11` | **unchanged** |
| `sid=` | `EEC09CA0-E6AD-498E-9C06-86527D14F1F9` | `41DFEA3F-F46E-4BB2-B3C5-CB74B1F72CA8` | **changed** |
| `at=` | `445e24867409` | `8436e8e87b56` | **changed** |

The three identifiers **decoupled**. If there was a reboot, the MAC should have changed and did
not. If there was no reboot, the sid and `at` should have been unchanged and were not. Either
way the stated model is falsified, and the refutation it supports does not hold.

What the data supports instead: **the link-layer address and the application-layer identifiers
rotate on different schedules, and the link-layer address persisted across a window of more than
24 hours during which the application-layer identifiers rotated.** That is a linkability
observation, not a refutation of one.

**Bound on the claim, from this same document.** Line 183 records the iPad as
`fa:ce:00:00:00:23` with metric 525 on 6 August, against `5e:c5:4d:89:f2:11` with metric
533/539 in July. So the Apple address is **not** stable over three weeks. The defensible claim is
narrow and I am stating it narrowly: stable across the 16 to 17 July window, more than 24 hours,
while the Android side used seven addresses. I cannot say whether the 6 August device is even the
same iPad.

### G.2 The path-traversal entry describes a mechanism that is not the mechanism

Line 889: *"Actively defended. Sanitisation happens upstream at attachment construction."*
Correct in outcome, incomplete in mechanism. Per section A.2 above, sanitisation happens at
attachment construction **or** at write time, selected by flag `45778882`, with exactly one of
the two firing. If we tell Google "sanitisation happens upstream" and they read the write path on
the default configuration, they will find the sanitiser skipped there and conclude we did not
read the code. The entry needs the flag table.

### G.3 Report B's 25-of-25 model was never tested against Task C_1, which contains counterexamples

Report B (lines 492 to 496) states the model `(counter, metric)` lexicographic, counter dominant,
fits **25 of 25** election events. That fit was computed over TaskC_3 only.

`Task C_1/out_TaskC.txt`, read in full this session, contains events the model does not fit:

```
14:43:11  e6:7b:cd:b0:44:4d (counter 8418, metric 510, dist 1) displaces 02:49:58:ab:6c:d7 (465, 527, dist 0)   fits
14:43:13  02:49:58:ab:6c:d7 (counter  466, metric 527, dist 0) displaces e6:7b:cd:b0:44:4d (8418, 510, dist 1)  VIOLATES
14:43:16  e6:7b:cd:b0:44:4d (counter 8419, ...)                displaces 02:49:58:ab:6c:d7 (467, ...)           fits
14:43:18  02:49:58:ab:6c:d7 (counter  468, ...)                displaces e6:7b:cd:b0:44:4d (8420, ...)          VIOLATES
```

A counter-466 device repeatedly displaces a counter-8418 device, alternating four times. Note the
distances differ, 0 against 1, so a plausible reading is that the 8418 figure is the **relayed
top master's** counter rather than the peer's own, in which case the two sides of the comparison
are not the same quantity and the model is comparing incommensurable fields. **I cannot resolve
that from the data and I am not going to guess.**

What this means practically: the 25-of-25 figure is true of the dataset it was computed on and
**is not a general characterisation of the rule**. A reviewer who obtains our artefacts will find
Task C_1 and will find these events. The claim must either be scoped explicitly to TaskC_3
conditions, or the model must be re-derived over both datasets before submission.

The three previously "unexplained" Task C_1 violations are separately explained and are not
these: at 14:43:22, 14:47:06 and 14:48:42 the winner is the Pixel's own address with
`counter: 0, metric: 1`, the reset self-state after the incumbent aged out. Eviction path, not a
comparison.

### G.4 One open question in Report C2 that I can now partially close

Lines 828 to 839 ask whether mosey buffers or decompresses any part of an Upload body before
consent, which decides C2's severity. From `Lble;->c`, read end to end earlier in this audit: the
**handler** performs its four authorisation conjuncts, including the atomic
`replace(key, ACCEPTED, IN_PROGRESS)` and the `TransferMetadata->a == 1005` check, before any
body processing, and `ACCEPTED` is reachable only from `Lbqi;->a`, the user-accept path. So the
handler gates before it processes.

**What remains genuinely open** is whether the HTTP server layer beneath the handler reads the
request body off the socket before dispatching to it. I have not read that layer. The question to
Google should be narrowed to exactly that, because the handler half is now settled from the
bytecode and asking about it weakens the report.

### G.5 Items in the draft that my reading corroborates

- Report A's trust manager, hostname verifier, three-caller argument, and the zero call sites for
  `setNeedClientAuth`/`setWantClientAuth`: all independently confirmed, and now strengthened by
  `keyManagers = null` at `Lro;->p[11-12]` and by the wire inference in section E.
- Report C1's RSA-2048 per accepted connection: confirmed at `Lbqy;->b[7-13]`, and the "work
  asymmetry, nothing more" framing is the right one.
- Report C2's bound analysis: confirmed, and my reading agrees that the 16.7 MB input bound falls
  out of the header encoding rather than a deliberate check.
- The correction notice's own two retractions (0.1 counter-per-frame, 0.4 unevidenced
  capabilities) are sound and match the artefacts.

---

## H. What remains

Nothing in parts 1 and 2. Every file in the folder has been opened and read, including the four
logcats, the PCAPdroid capture, both PDFs, all four APK splits, the native library, both Task C
archives and the VRP draft.

Part 3, the daemon and the two native binaries, has not started.

---

## I. Consequences for the paper

1. **The identifier decoupling is now the strongest empirical result we hold**, and it came
   entirely from files nobody had opened. The Apple AWDL MAC persisted across a window of more
   than 24 hours while the AirDrop `sid` and `at` both rotated inside that window, against seven
   Android addresses in 28 minutes. This also **overturns the "linkability refuted" entry** in
   the VRP draft, which must not be submitted in its current form.
2. **The Wi-Fi disconnection side effect is measured**, with a failure-to-reassociate case
   captured.
3. **A new attack surface exists that no document mentioned**: a Rust native media-metadata
   rewriter, parsing HEIF/MP4/PNG/WebP from an unauthenticated sender, inside the app process.
4. **The election characterisation is not settled and is weaker than we have been writing.** The
   25-of-25 model was fitted on TaskC_3 and has counterexamples in Task C_1. Scope it or
   re-derive it before submission.
5. **The CISPA citation cannot carry an arXiv number**, and that paper covers neither Mosey
   (0 occurrences) nor master election (`master`: 0). Good for differentiation, but cite it as an
   unpublished 2026-06-23 manuscript only.
6. **The metric appears to encode infrastructure association**: 539 in both baseline runs, 533 in
   both airgapped runs, same device, same day. Cheap to test and it bears directly on the
   tie-break.
