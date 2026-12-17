# Full re-audit, pass 1: inventory and application layer (partial)

8 August 2026. Every line below is read from an artefact in this folder in this pass. Where I
have not read something, it is listed as not read. No claim here rests on memory of earlier
sessions.

---

## PART 1: INVENTORY. Complete.

### Top level, 19 files

| sha256 (first 16) | bytes | file | read in this pass? |
|---|---|---|---|
| `5fe065b4ad66453f` | 78,493 | `Airgapped IP to Pix.log` | **NO, never read, any pass** |
| `b700136234ede6f1` | 170,945 | `Airgapped Pix to IP.log` | **NO, never read, any pass** |
| `5ff66a526d67a407` | 98,871 | `Baseline IP to Pix.log` | **NO, never read, any pass** |
| `2e41e049b43713fb` | 222,587 | `Baseline Pix to IP.log` | **NO, never read, any pass** |
| `b8dc89ecf90782fe` | 12,554,930 | `Mosey Archive.tar.gz` | contents listed, see below |
| `a657c90ac1b4b16b` | 1,785,909 | `One Billion Apples Secret Sauce.pdf` | §6.1 only, not the whole paper |
| `34819a6799b2d8d0` | 2,823,840 | `PCAPdroid blinePix to IP.pcap` | **NO, never opened, any pass** |
| `e91c4977c98ebafc` | 368,240 | `Pcap Pix to IP.pcapng` | analysed pass 4 target |
| `5319e93ba027fee0` | 2,651,550 | `Prying Protocols Vulnerability Research.pdf` | **NO, never read directly. Every citation of it in our documents comes from the 3 August handover, not from the PDF** |
| `22a62309cd1ea94b` | 5,115 | `Task A.zip` | yes |
| `785e44c213b9479c` | 20,080 | `Task B.txt` | yes |
| `5b7ed55e10e58fe3` | 126,246 | `Task C_1.zip` | partially |
| `fe40090a5bfe07e4` | 92,994 | `Task C_2.zip` | partially |
| `b9e03a8a3e63c137` | 298,601 | `Task D.zip` | yes |
| `503ee980b60ff779` | 393,868 | `TaskC_3.zip` | yes |
| `5bb84f76dfb9b8da` | 2,435,992 | `com.google.android.mosey.zip` | base.apk yes, splits no |
| `85cb91a9fef54ea8` | 23,302 | `election_rule_experiment.zip` | yes |
| `afdbff80c2b658e4` | 131,302 | `mosey.zip` | duplicate of documents |
| `2b8ebdd3745d80ac` | 8,196 | `.DS_Store` | not relevant |

### `Mosey Archive.tar.gz`, 14 members

`mosey_server` 1,475,424 · `libmosey_daemon_ffi.so` 2,612,056 · `MoseyApp.apk` 26,903,018
(build 20065) · `mosey.rc` 168 · `manifest_mosey.xml` 279 ·
`default-permissions-com.google.android.mosey.xml` 1,667 ·
`privapp-permissions-com.google.android.mosey.xml` 1,531 · three Phenotype `.pb` files ·
`MoseyApp-16-438144057` 12,836 · a `.vdex.staged` 91,636 and a `.dex.staged` 49,920.

### Things nobody has ever opened, now opened in this pass

**`privapp-permissions-com.google.android.mosey.xml`**: read in full, first time. Grants:
`BLUETOOTH_PRIVILEGED`, **`LOCAL_MAC_ADDRESS`**, `MANAGE_WIFI_INTERFACES`, `NETWORK_FACTORY`
(comment: "Needed to create network agent"), `CREATE_APP_SPECIFIC_NETWORK`,
`CONNECTIVITY_USE_RESTRICTED_NETWORKS`, `LOCATION_HARDWARE`, and
**`MANAGE_WIFI_NETWORK_SELECTION` with the verbatim comment "Needed for WiFi autojoin
disable/enable"**.

That comment is direct evidence for the autojoin behaviour recorded in pillar-1 session 7,
and it refines it: the session-7 entry says autojoin management is **new in 27391** because
the log strings are new. This XML is from the **factory image**, so the platform grant existed
earlier. Correct statement: the grant is present in the factory image, the log strings that
exercise it appear in 27391.

**`default-permissions-com.google.android.mosey.xml`**: read in full, first time. Nine
default grants including `ACCESS_BACKGROUND_LOCATION`, `ACCESS_MEDIA_LOCATION`,
`ACCESS_LOCAL_NETWORK`, and **`BLUETOOTH_CONNECT`**, which does not appear in the F-7 list in
any notebook.

**`MoseyApp-16-438144057`**: opened, first time. Not a readable format; a binary profile blob
(`file` reports "data", header `7c 10 00 00` then arrays of small integers). Almost certainly
an ART baseline/startup profile. **No security content that I can identify. Not analysed
further, and I am not claiming to know what it is.**

**The two other Phenotype files**: opened, first time. `clearcut_client` (258 bytes) and
`primes` (1,304 bytes) are telemetry configuration for build **20065**: log source names, jank
metric names, federated query paths. Flag ids 45729445, 45729759, 453522262, 453528792 and
similar. **No radio or security content.**

**`.dex.staged`**: is not a dex file. `file` reports ELF 64-bit ARM aarch64, stripped. It is
the compiled odex. **`.vdex.staged`** is a genuine vdex (`vdex027`). Neither analysed.

### One file cited elsewhere in the project that does not exist here

`disclosure/vrp-status.md` is cited in the outstanding question list, §3 D5 and §4.
**There is no `disclosure/` directory in this folder.** The only vulnerability-report file present
is `mosey/VRP_report_draft.md`, 47,633 bytes, which **has never been read in any pass**. D5
therefore cannot be adjudicated against the document it names, and the earlier deferral of that
point stands only because `mosey.rc` independently settles the capability question.

---

## PART 2: APPLICATION LAYER. Substantial, not complete.

### Read end to end in this pass

**`Lbqv;->c(InetSocketAddress, Lwh;, Lbli;)V`, the Ask handler, all 864 instructions.** This
had never been read in full; §1.11 was written from grepped fragments of it, which is
retraction 8. Everything below is new to the record.

- **The consent entry is created in `NOT_ACCEPTED`.** Instruction 700 to 703:
  `Lbrl;->d().putIfAbsent(key, Lbqb;->a)` where `Lbqb;->a` is `NOT_ACCEPTED`. Collision gives
  `TransferId %s already in use. Rejecting incoming transfer.` and HTTP 500.
- **The key is chosen the same way as on the Upload side.** Instructions 597 to 615: read
  `TransferID` from the plist, then `id` inside it; if present the key is `Lbpz;(id)`, else
  `Lbpy;(InetSocketAddress)`. The two handlers are symmetric, which I had assumed but not
  verified.
- **The device identity the receiver builds comes entirely from the Ask payload.**
  Instructions 528 to 596: `SenderComputerName` with a hardcoded `"iPhone"` fallback, and
  `SenderModelName` mapped to a device type, 1 for `"iPhone"`, 2 for `"iPad"`, 3 if it contains
  `"Mac"`. These build `Lbpk;` then `Lbkc;`, the `DeviceMetadata` record. **No comparison
  against the discovery data, no certificate, no check of any kind on the claimed identity.**
- **A free-space check exists.** Instructions 650 to 686: `StatFs` available bytes against
  total transfer size × 1.5, rejecting with `Not enough space on the receiver.`
- **Defaults for missing sizes:** 4,000,000 for a live-photo bundle, 10,000,000 when
  `FileSize` is absent or non-positive.

**Whole-class reads:** `Lbpy;` (the key, `equals` compares one `InetSocketAddress`), `Lbpv;`
(`ShareTargetInfo`), `Lbqb;` (`{NOT_ACCEPTED, ACCEPTED, IN_PROGRESS}`), `Lcta;` (the connection
object, 14 fields, `a` holding the remote `InetSocketAddress`), `Lcyz;` and `Lczb;` (the flag
accessor chain).

### A lead I opened and then closed against myself

At instruction 262 to 267 of the Ask handler the filename sanitiser call is **conditional**:

```
262 invoke-static Lcyz;->e()Z
264 if-nez v2, +008h          # flag true  -> SKIP the sanitiser
265 sget-object v2, Lbua;->a Lbua;
266 invoke-virtual v2, v0, Lbua;->c(String)String
```

My first reading was that the path-traversal defence is behind a remote flag, which would have
been a finding. **It is not, and I established that by reading further rather than stopping.**

- The flag is Phenotype id **`45778882`**, read via `Lczb;->f()` as
  `Lbcv;->c(4, "45778882", false)`. The literal third argument is `false`, so on the default
  the branch is not taken and the sanitiser **does** run at this point.
- More importantly, the sanitiser has three call sites, and the third is the one that matters:
  **`Lbqz;->a`, the CPIO extraction and file-writing method, 1,396 instructions**, calls
  `Lbua;->c` at instructions 374, 472, 482, 498 and 506, immediately before
  `new File(parent, name)` at 508 and `FileOutputStream` at 545, and calls the duplicate
  renamer `Lbua;->a(File)` at 543. Several of those calls are **not** behind the flag.

So the write path sanitises regardless of the flag. **The path-traversal defence is not
flag-dependent and my initial reading was wrong.**

One correction to the record does follow. The notebooks describe the defence using the
**20065** structure, sanitisation upstream at attachment construction in `Lop;->m`. In 27391
the structure is different: sanitisation happens repeatedly, including immediately before file
construction in `Lbqz;->a`. The old description is stale, and the current arrangement is
stronger than the one we documented.

### Read end to end in this pass, continued

**`Lbth;->a`, the Ask *request* builder, all 547 instructions.** §1.2 previously rested on the
string constants of this method. It now rests on the instructions. The method puts exactly
eight top-level plist keys: `SenderID`, `SenderComputerName`, `BundleID` (constant
`"com.apple.finder"`), `ConvertMediaFormats`, `SenderModelName`, `TransferID{id}`, `Items`,
`Files`. Grepping the full instruction list for `Signature`, `MessageDigest`, `Cipher`, `Mac`,
`KeyStore`, `Certificate`, `PrivateKey`, `PublicKey`, `sign` and `digest` returns **zero hits**.
The sender attaches no credential to `/Ask`. This is now an instruction-level fact, not an
inference from the absence of a string.

**`Lbqi;->a`, the user-accept path, all 133 instructions.** New to the record:

- Instruction 25, `replace(key, Lbqb;->a NOT_ACCEPTED, Lbqb;->b ACCEPTED)`. Atomic, and it is
  the only transition into `ACCEPTED`. Failure logs `Pending %s not found. Cannot accept
  incoming transfer.` and returns HTTP 500.
- Instruction 60, `Lbrl;->m(J, 1005, …)`. This is where the `1005` that `/Upload` checks is
  set. The two halves of that check now both have a read source.
- Instructions 64 to 71, **the Ask response body**, which no document had ever established. It
  contains exactly two keys: `ReceiverComputerName`, and `ReceiverModelName` set from
  `android.os.Build.MODEL`. Sent at instruction 95 via `Lbli;->b`.

The second of those is worth stating plainly. The receiver's reply carries **no nonce, no
token, no key and no certificate**. Combined with `Lbth;->a` above, the protocol enumeration is
now complete in both directions and **no message in the AirDrop application layer carries
authentication material**. That is the backbone of F-1 and F-2 and it is now established from
full reads of both endpoints rather than from string evidence.

A minor observation, not a finding: `Build.MODEL` is disclosed to any unauthenticated party
that completes an `/Ask`.

**`Lro;->p`, the client factory, all 95 instructions.** Confirms F-1 and adds one fact I had
previously only inferred. Instruction 12 is
`SSLContext.init([KeyManager] = v6, [TrustManager]{Lbtr;}, SecureRandom)` and **v6 is `null`**,
set at instruction 11. The outbound client therefore holds no key material and cannot present a
client certificate even if asked. Instructions 41 to 50 install `Lbtr;` as the trust manager and
`Lbse;` as the hostname verifier on the OkHttp builder.

**`Lbqy;->b`, the per-socket TLS server setup, all 360 instructions.** F-5 confirmed, and the
same "no client authentication" fact confirmed independently on the server side:

- Instructions 7 to 13, `KeyPairGenerator.getInstance("RSA")`, `initialize(2048)`,
  `generateKeyPair()`, executed once per accepted socket. This is F-5 as written.
- Instructions 15 to 27, validity is now to now + 1 year. Instruction 36, the serial is
  `new BigInteger(128, SecureRandom)`.
- Instruction 44, `move-object v11, v7`, so the issuer and subject arguments to the certificate
  builder are **the same register value**, produced by a no-argument constructor at instructions
  28 and 29. Self-issued. I have **not** decompiled `Lehb;`, so I am not stating what a no-arg
  construction of it yields as a distinguished name.
- Instructions 297 to 310, an in-memory `KeyStore` (`load(null, null)`) with alias
  `"selfsigned"` and the hardcoded password `"password"`, visible as the UTF-16LE
  `fill-array-data` payload at instruction 359. The store never reaches disk. **This is not a
  finding and I am not recording it as one.**
- Instructions 311 to 331, `KeyManagerFactory` and `TrustManagerFactory` both initialised from
  that store, then `SSLContext("TLSv1.3").init(km, tm, null)`.
- Instructions 332 to 336, `createSSLEngine()` and `setEnabledProtocols(["TLSv1.3"])`.
- **`setNeedClientAuth` and `setWantClientAuth` appear nowhere in the 360 instructions.** The
  server never requests a client certificate. Independent of `Lro;->p`, and on the opposite side
  of the connection.

**`Lbua;` sanitiser, methods `c` (69), `d` (26), `e` (30), `j` (14), `k` (46), plus the list
construction in `<clinit>`.** The behaviour, now read rather than described:

`c` strips prefixes recursively via `d`, strips suffixes recursively via `e`, globally replaces
every member of list `f` with `_`, maps the empty result to the literal `"(invalid)"`
(instruction 67), then enforces a **250-byte** UTF-8 cap that preserves the extension, with `k`
doing a surrogate-safe binary search on the encoded length. `d` and `e` recurse into themselves
at instructions 22 and 26, so repeated prefixes such as `..\..\` are stripped to exhaustion.

The list membership, which no document had ever pinned down, is set in `<clinit>`:

| list | role | members |
|---|---|---|
| `Lbua;->d` | recursive **prefix** strip | `\`, `/`, `..`, `.` |
| `Lbua;->e` | recursive **suffix** strip | `\` |
| `Lbua;->f` | **global** replace with `_` | `>`, `\`, `?`, `*`, `"`, `\|`, `:`, NUL, `\n`, `\r`, `\t`, `\f`, `../`, `..`, `<` |

Two consequences. First, `..` and `../` are in list `f`, so an **interior** `..` is replaced,
not merely a leading one: `a/../b` becomes `a/_/b`. The traversal defence holds against interior
sequences and I have now verified that rather than assumed it. Second, **`/` is in `d` only, not
in `f`**, so an interior `/` survives sanitisation by design, which is what permits folder
transfers. Any future traversal argument has to go through that asymmetry.

This also corrects the notebooks, which list `f` as two entries. It has fifteen.

**`Lbjl;->a`, the chunked inflater, all 107 instructions.** The decompression-bomb claim holds,
and I can now bound it properly:

- Instructions 11 to 24, the 4-byte big-endian header. If byte 0 is zero the chunk is
  compressed and the length is read as-is; otherwise byte 0 is explicitly zeroed at instruction
  22 before the length is read. **Either way the declared chunk length cannot exceed 0x00FFFFFF,
  about 16.7 MB.** The per-chunk allocation at instruction 28 is therefore bounded, and in the
  uncompressed case that bound is deliberate rather than incidental.
- Instruction 25 rejects a negative length, instruction 26 returns on zero.
- Instructions 47 to 68, the inflate loop writes into a `ByteArrayOutputStream` created with no
  size argument at instruction 48, in 8,192-byte steps, **with no check on the accumulated
  output size anywhere in the loop**. The only exits are `Inflater.finished()`, a
  `DataFormatException`, and the "needs more input" guard at instruction 62.

So: input bounded per chunk at roughly 16.7 MB, output unbounded. That is the correct shape of
the claim and it is now read rather than reconstructed.

### Not yet read, and therefore not claimed

Within part 2 these remain outstanding. I am not making or confirming any claim that rests on
them until they are read end to end:

- `Lbqv;->b` and `Lble;->b`, the two cancel paths
- `Lbrl;->i`, the completion path
- `Lbua;->a` (48) and `Lbua;->i` (24), the duplicate-renamer and one unclassified helper
- `Lbqz;->a` in full. I filtered it to file and sanitiser operations; the other roughly 1,200
  instructions are unread
- The four language and density splits, and `liblivephoto_puller_jni.so`, 786,416 bytes, in the
  arm64 split. **Never analysed. It is a native library shipped inside the app and nobody has
  looked at it.**
- `MoseyApp.apk` from the archive, build 20065, re-verification of the diff

---

## Status

Part 1 complete. Part 2 substantially complete: every method that a finding in
`FINDINGS_CLEAN_7AUG.md` rests on has now been read end to end. What remains in part 2 is the
cancel and completion paths, which bear only on the Q-B consent-lifecycle answer already given,
the bulk of `Lbqz;->a`, and the never-examined native library.

Nothing in either pass overturns a current claim. The changes to the record are:

1. Autojoin grant provenance: the platform grant is in the **factory** image; only the log
   strings are new in 27391.
2. The path-traversal defence description in the notebooks is stale, and list `f` has fifteen
   members, not two.
3. §1.2 and the "no authentication material" backbone now rest on full reads of `Lbth;->a`,
   `Lbqi;->a`, `Lro;->p` and `Lbqy;->b`, on both sides of the connection, rather than on strings.
4. The Ask **response** contents are newly established and were absent from every document.
5. The decompression bound is 16.7 MB in, unbounded out. Previously stated without the input
   bound being verified.
