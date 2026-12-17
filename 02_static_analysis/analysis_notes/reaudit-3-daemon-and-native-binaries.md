# Re-audit part 3: the daemon and the native binaries

8 August 2026. Same rule as parts 1 and 2: nothing is asserted that I have not read, and
everything not yet read is listed at the end.

Companion documents: `REAUDIT_PART1_2.md`, `REAUDIT_PARTS_1_2_CLOSED.md`.

---

## 1. Headline result: the election comparator is recovered

`VRP_report_draft.md`, Report B, "What we did not establish", item 1, states:

> **We have not read the comparator out of the disassembly.** The ordering is inferred from
> mosey's own printed scores agreeing with outcomes in 25 of 25 cases. The election function at
> `0x1e2574` to `0x1e3d1c` is 1514 instructions with the decision inlined across stack slots we
> could not attribute with confidence, and we stopped rather than guess.

**That item can now be deleted.** The comparator is not in that function. It is a separate
29-instruction leaf at **`0x1e8938`** in `libmosey_daemon_ffi.so`, and it is read in full below.

### 1.1 How it was found

The earlier attempt looked in the wrong place because the 1,514-instruction function is the
*peer-update* path, not the decision. The route that works:

1. Parse `.eh_frame_hdr`'s binary-search table to recover **17,549 exact function boundaries**.
   Without this, the machine outliner's fragments are indistinguishable from real functions.
2. Resolve ADRP+ADD page-relative references, matching against a **window** below each string,
   because Rust literals start before the substring being searched for.
3. `New master has been elected` and `Selected new master that doesn't think it's a master` both
   resolve into **`0x1df948 .. 0x1dfc3c`, only 189 instructions**. That is the commit function.
4. Inside it, `bl 0x1ec9c8` at `0x1df9ec` is the candidate selection. Through two thin wrappers
   it reaches **`0x1d167c`**, the max-fold over the peer table, which calls the comparator.

### 1.2 The struct, decoded from the `Debug` implementation

`MasterScore`'s `Debug` impl at `0x1ec470` passes field-name pointers and value pointers in
order. Reading them off gives the layout exactly:

| offset | size | field |
|---|---|---|
| `0x00` | u32 | `counter` |
| `0x04` | u32 | `metric` |
| `0x08` | u32 | `distance_to_top_master` |
| `0x0c` | 6 B | `submaster_addr` |
| `0x12` | 6 B | `top_master_addr` |

Total 0x18. In the fold it is carried as a 32-byte value: the 24-byte score plus a peer pointer
at `0x18`.

### 1.3 The fold, `0x1d167c`

Peer stride **`0x150` = 336 bytes**. For each peer it materialises a score, calls the comparator
with `x0` = current best and `x1` = candidate, sign-extends the result as a byte, and:

```
0x1d1740  bl    #0x1e8938        ; comparator -> Ordering in {-1,0,1}
0x1d1744  sxtb  w8, w0
0x1d174c  cmp   w8, #0
0x1d1750  csel  x8, x23, x24, gt  ; > 0 keep current best, else take candidate
```

A plain maximum under the comparator's ordering.

### 1.4 The comparator, `0x1e8938`, all 29 instructions

```
0x1e8944  ldp   w11, w8, [x1]      ; w11 = b.counter   w8  = b.metric
0x1e8948  ldp   w10, w9, [x0]      ; w10 = a.counter   w9  = a.metric
0x1e894c  add   x2, x1, #0xc       ; &b.submaster_addr
0x1e8950  mov   w3, #6
0x1e8954  cmp   w9, w8             ; METRIC:  a vs b
0x1e8958  cset  w8, hi
0x1e895c  csinv w8, w8, wzr, hs    ; w8 = Ord(a.metric, b.metric)
0x1e8960  cmp   w10, w11           ; COUNTER: a vs b     <-- sets the flags used at 0x1e897c
0x1e8964  ldr   w10, [x0, #8]      ; a.distance
0x1e8968  cset  w9, hi
0x1e896c  ldr   w11, [x1, #8]      ; b.distance
0x1e8970  add   x0, x0, #0xc       ; &a.submaster_addr
0x1e8974  csinv w9, w9, wzr, hs    ; w9 = Ord(a.counter, b.counter)
0x1e8978  mov   w1, #6
0x1e897c  csel  w8, w8, w9, eq     ; counters EQUAL -> metric ordering, else COUNTER ordering
0x1e8980  cmp   w11, w10           ; DISTANCE, operands REVERSED: b vs a
0x1e8984  cset  w9, hi
0x1e8988  csinv w9, w9, wzr, hs    ; w9 = Ord(b.distance, a.distance)
0x1e898c  tst   w8, #0xff
0x1e8990  csel  w19, w9, w8, eq    ; still tied -> distance ordering
0x1e8994  bl    #0x1ec2fc          ; <[u8]>::cmp(a.submaster_addr, b.submaster_addr, 6)
0x1e8998  tst   w19, #0xff
0x1e899c  csel  w0, w0, w19, eq    ; still tied -> MAC ordering
```

The flags consumed by the `csel` at `0x1e897c` are those set by `cmp w10, w11` at `0x1e8960`,
the **counter** comparison, because `ldr`, `cset`, `csinv` and `add` do not write NZCV. That one
instruction is the whole result.

### 1.5 The ordering, stated exactly

A candidate beats the incumbent under the lexicographic order, larger wins:

| rank | field | direction |
|---|---|---|
| 1 | `counter` | ascending, **larger wins** |
| 2 | `metric` | ascending, larger wins, **only when counters are equal** |
| 3 | `distance_to_top_master` | **descending, smaller wins**, only when 1 and 2 tie |
| 4 | `submaster_addr` | 6-byte lexicographic, larger wins, only when 1–3 tie |

**The counter is the primary key. The metric is a tie-break.** This is what Report B claimed
from 25 log events; it is now read out of the shipped binary and is no longer an inference.

Two further points, both from the same 29 instructions:

- **There is no plausibility, monotonicity, rate or range check on `counter` anywhere in the
  comparator.** It is a raw `u32` compare on a field taken from an unauthenticated broadcast.
- The `metric` is compared but never bounded either. A device is ordered entirely by two
  attacker-writable 32-bit integers before any address is consulted.

`0x1ec2fc` is confirmed as a slice comparison: shorter-length select, `bl 0x2622e0` (memcmp),
length difference as fallback, converted to an `Ordering`.

### 1.6 This resolves the Task C_1 anomaly recorded in `REAUDIT_PARTS_1_2_CLOSED.md` §G.3

Part 2 flagged four alternating events in `Task C_1/out_TaskC.txt` where a counter-466 peer
repeatedly displaced a counter-8418 peer, which no counter-first model could explain, and I said
I would not guess. The comparator settles the mechanism: it is **deterministic and total**, so it
cannot alternate on a fixed candidate set. The candidate set must therefore be changing.

That mechanism exists and I have read it. **`0x1e4d38`**, 211 instructions, is the stale-peer
sweep: it walks the peer collection, computes an elapsed `Duration` per peer via `0x16b1e4`,
compares it against a configured timeout held as `(u64 secs, u32 nanos)` at `[x19+0x240]` and
`[x19+0x248]`, removes peers that exceed it, and then calls the election commit **once** at
`0x1e5054  bl 0x1df948`.

The Task C_1 alternation intervals are 2.6, 2.1 and 2.9 seconds, all longer than the ~1.57 s
stale window. A peer heard, elected, aged out, re-heard and re-elected produces exactly this
pattern.

**Stated at the strength I can support:** the comparator rules out a comparator-level violation,
and an eviction mechanism with the right time constant exists in the same binary. I have **not**
tied individual Task C_1 events to individual sweep executions, so I am calling this the leading
explanation and not a demonstrated one. The practical consequence is the same either way: the
counter-first result is not contradicted by Task C_1, and §G.3's warning that the model needed
re-deriving is discharged.

### 1.7 The detect-and-continue structure, confirmed by direct read

Report B's B2 cites `0x1dfb18` for the warning, convergence at `0x1dfb38`, commit at `0x1dfb6c`.
Reading `0x1df948` end to end confirms the shape, with slightly different addresses:

- `0x1dfac0`–`0x1dfadc`: compares the peer's own address against the master address it claims.
- `0x1dfae0`: compares the claimed master against the incumbent.
- `0x1dfae8`–`0x1dfaf0`: `ldr x8,[x28]; cmp x8,#2; b.lo 0x1dfb38`, **the anomaly branch is gated
  on the log level, not on any behavioural decision.**
- `0x1dfb1c`: emits `Selected new master that doesn't think it's a master`.
- `0x1dfb38`: **both the warning path and the skip path converge here**, and
  `0x1dfb48  bl 0x1e7518` computes the score and commits.

So the anomalous state changes what is printed and nothing else. Correct as reported, now with a
direct read behind it.

`0x1dfb70`–`0x1dfb80` explains an artefact we have relied on without understanding it: the
`New master has been elected` line is emitted **only when the newly selected `submaster_addr`
differs from the incumbent's**, and only at log level ≥ 3. Elections that re-confirm the same
master are silent. Any count of "election events" from logcat is a count of *changes*, not of
decisions, and our per-run event counts should say so.

---

## 2. Binary inventory

| | |
|---|---|
| `mosey_server` | 1,475,424 B, aarch64 **PIE executable**, stripped, BuildID `9f0370a6ab3af8b09fadb104fa0e2c8c`. Links `libbinder_ndk`, `liblog`, `libc`, `libdl`. **Only 74 dynamic symbols.** It is the AIDL service shell. |
| `libmosey_daemon_ffi.so` | 2,612,056 B, aarch64 shared object, stripped, BuildID `55b3559ed6c4cfc7b369e7524e97744e`. **Rust 1.95.0-nightly**, Android clang 21.0.0. Links `libdl`, `liblog`, `libc`, `libm`. **Exports exactly five functions**: `mosey_start_5`, `mosey_stop`, `mosey_update`, `mosey_reset`, `mosey_dump`. |

`.text` is 1,429,860 bytes, **357,465 instructions**, 17,549 functions recovered from
`.eh_frame`. `.rodata` 305,236 B.

Note for the record: `mosey_dump` is an exported debug-dump entry point. I have not looked at
what it dumps or whether anything reachable can call it.

## 3. TLV type 20 has no dispatch arm. This is now a positive result, not an absence of string

Report B question 2 asks whether TLV type 20, AWDL's loop-prevention Synchronisation Tree, is
parsed, and based the question on a derived `Debug` name list, which is weak evidence.

The parser is `0x1e6284 .. 0x1e6a5c`, 502 instructions, **read in full**. Its dispatch is:

```
0x1e636c  ldrb w8, [sp, #0x119]     ; TLV type byte
0x1e6370  sub  w9, w8, #2
0x1e6374  cmp  w9, #5
0x1e6378  b.hi #0x1e63ec            ; outside 2..7 -> explicit chain
0x1e6380  add  x11, x11, #0x2e6     ; jump table at 0x612e6, entries [40,0,142,99,0,121]
0x1e6390  br   x8                   ; types 2,3,4,5,6,7
0x1e63ec  cmp  w8, #0x12  -> handler  ; 18  ChannelSeq
0x1e63f4  cmp  w8, #0x15  -> handler  ; 21  Version
0x1e63fc  cmp  w8, #0x18  -> handler  ; 24  ElectionParamsV2
          b.ne #0x1e62f4            ; ANYTHING ELSE: back to the loop head, skipped
```

The handlers tag themselves `0x200`, `0x400`, `0x500`, `0x700`, `0x1200`, `0x1500`, `0x1800`,
i.e. types 2, 4, 5, 7, 18, 21, 24.

**Correction to my first pass.** I originally wrote that type 20 is unrecognised. That is wrong,
and the truth is more precise. The TLV *iterator* at `0x1f94c8` classifies every type through a
table at `0x643a0`, indexed by `type - 2`, 0x17 entries:

```
type   2  3  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24
state  0  1  0  0  0  0  1  1  1  1  0  1  1  1  0  0  0  1  0  0  1  1  0
                                                          ^^ type 20 = state 0
```

State 0 means "meaningful, hand to the consumer"; state 1 means "skip". So **type 20 is known to
the TLV layer**. It is the consumer that drops it: `0x1e6284`'s switch has arms for 2, 4, 5, 7,
18, 21 and 24 only, so 12, 16, 17 and 20 fall through to `b 0x1e62f4`.

I then checked whether any *other* consumer handles it. There are exactly three callers of the
iterator: `0x1e6284` (this one), `0x1d8244` (41 instructions) and `0x1ed344` (53 instructions).
The latter two compare only against `#3`, the iterator's "finished" state, and have no per-type
dispatch at all. And **no instruction anywhere in `.text` compares a TLV type against `0x14`.**

**Correct statement for Report B:** the Synchronisation Tree TLV is recognised as a valid type by
mosey's TLV layer and is then discarded unread by every consumer. That is stronger than "not
parsed", because it shows the type is known to the implementation and deliberately not acted on.
The absence of the string `SynchronizationTree` from the binary is consistent with there being no
struct to decode it into.

## 3a. The parse-error path provably continues

B2 currently rests on log timing: a parse error at `.925` and an election at `.926`. The branch
itself is now read:

```
0x1e6300  ldrb w8, [sp, #0x118]     ; parser state
0x1e6304  cmp  w8, #3               ; 3 = finished
0x1e6310  cbz  w8, #0x1e636c        ; 0 = ok -> dispatch
0x1e6314  cmp  w8, #2               ; 2 = ERROR
0x1e6318  b.ne #0x1e62f4
0x1e6320  ldr  x8, [x19]            ; log level
0x1e6324  cmp  x8, #1
0x1e6328  b.ls #0x1e62f4            ; quiet build: skip logging, CONTINUE ANYWAY
   ...
0x1e6354  add  x0, x0, #0xb99       ; "TLV parse error"
0x1e6364  bl   #0x1f5f34
0x1e6368  b    #0x1e62f4            ; <-- back to the loop head
```

**A malformed TLV logs, if the log level permits, and then resumes parsing the same frame.** The
loop only exits on state 3, and the accumulated fields are written into the peer record at
`0x1e6994`–`0x1e6a2c`. B2 is no longer a timing inference.

## 3b. The RSSI gate is at admission and is not in the ordering

Report B's "what we did not establish" item 2 says signal strength is narrowed but not excluded,
and that RSSI *may* still gate admission. Both halves are now settled.

`0x158a9c` turned out to be only the `Debug` impl for a config struct `AntennaSignalThreshold`
with fields `peer_signal_min_threshold` (25 chars) and `peer_master_signal_min_threshold` (32).
The gate itself is in the peer-update function:

```
0x1e24dc  ldrsb w28, [sp, #0x3f9]     ; received signal, SIGNED byte, dBm
   ...
0x1e2734  cmp   x8, x27               ; is this peer the current master?
0x1e2738  mov   w8, #0x3a4
0x1e273c  cinc  x8, x8, eq            ; select config byte 0x3a4 or 0x3a5
0x1e2740  ldrsb w8, [x22, x8]         ; the threshold
0x1e2744  cmp   w28, w8
0x1e2748  b.ge  #0x1e2790             ; >= threshold -> admit; otherwise reject
```

So `peer_signal_min_threshold` and `peer_master_signal_min_threshold` are two adjacent signed
bytes at config offsets `0x3a4` and `0x3a5`, and the master threshold is selected when the peer
claims to be the current master. **RSSI decides admission to the peer table and nothing else.**
The comparator at `0x1e8938` reads only `counter`, `metric`, `distance_to_top_master` and
`submaster_addr`; there is no signal field anywhere in it. The confound is closed in both
directions, affirmatively.

## 3c. Peer record layout and the eviction rule

The peer-update function, `0x1e246c .. 0x1e3cfc`, 1,572 instructions, **read in full**.

Score fields are lifted from the peer record at `0x1e3bbc`–`0x1e3bfc` and again in the score
builder `0x1e7518`:

| peer offset | becomes |
|---|---|
| `0x100` | `counter` |
| `0x104` | `distance_to_top_master` |
| `0x108` | `metric` |
| `0x114` (6 B) | `top_master_addr` |
| `0x11a` (6 B) | `submaster_addr` |

Eviction, `0x1e3928`–`0x1e3968`, is a two-part condition:

```
elapsed = now - peer.last_seen                       ; via 0x16b1e4
stale   = (elapsed >= config.timeout)                ; Duration compare, secs then nanos
          AND (peer.count < config.threshold)        ; [x20+0x260]
```

with the timeout held as a `(u64 secs, u32 nanos)` pair read from `[x19+0x240]` and `[x19+0x248]`.

> **RETRACTION, made in part 5.** I originally wrote here that the timeout is
> "configuration-driven, not a hardcoded 96 availability windows", and that our derivation of
> 1.5729 s "describes the value, not the mechanism". **That is wrong. The notebooks were right
> and I was not.** Cross-checking the documents' citation of `0x1e532c` against the binary shows
> the full chain:
>
> ```
> 0x1e532c  mov  w1, #0x60          ; 96, hardcoded
> 0x1e5348  bl   #0x1f7b60          ; ldrh w8,[x0] ; mul w8, w8, w9  -> 96 x u16 aw_period,
>                                   ;   saturating at 0xFFFF
> 0x1e534c  bl   #0x1f9d6c          ; -> Duration
> 0x1e550c  str  x25, [x20, #0x240] ; secs   <-- exactly what the sweep reads at 0x1e4d70
> 0x1e5510  str  w26, [x20, #0x248] ; nanos  <-- and at 0x1e4d8c
> ```
>
> So the timeout **is** 96 availability windows, computed once at start from the hardcoded 96 and
> the advertised `aw_period`, then cached. At `aw_period` 16 TU that is
> 96 × 16 × 1024 µs = **1.572864 s**, exactly the figure in the notebooks. The fields at
> `+0x240`/`+0x248` are a cache, not a configuration knob. The original derivation stands and
> Report B's item 7 should keep saying what it says.

**Peer-table capacity: no cap found.** I read the whole admission path and there is no capacity
comparison before insertion. That is a negative result from a full read rather than from a
search, but it is still not proof of unboundedness, and peer-table exhaustion stays out of the
paper as unmeasured. The two strides seen earlier are two different collections: `0x150` (336 B)
records in the election fold, `0x148` (328 B) records in the sweep's second loop.

## 3d. Detect-and-continue, enumerated

Every consistency check in the peer-update function follows one shape: compare, and on mismatch
check the log level and emit, then fall through to the same successor. Sites read:
`0x1e28dc`, `0x1e2944`, `0x1e29c0`, `0x1e2a8c` (bound `#0x65` = 101), `0x1e2afc` (three values
against 16), `0x1e2b74` (four bytes against 3), `0x1e2bc0`, `0x1e2c0c` (`-1` sentinel),
`0x1e2fe0` (`sync params master_addr was`), `0x1e3050` (`election params v2 master_addr was`),
`0x1e3390`. Eleven, plus the election-commit one at `0x1dfae8`. **None rejects the frame.** The
draft's "at least ten such checks" is accurate.

## 3e. `mosey_server`

Rust, built on `frameworks/native/libs/binder/rust`, source revision string
`fd5f0a3ddad1085d5e231bafbe06f6feb9b80f58`. It registers `com.google.android.moseyservice.IMoseyService`
under the service name `mosey_server`, calls `AIBinder_markVintfStability`,
`AIBinder_setRequestingSid`, `AIBinder_setInheritRt`, and `__system_property_get`. It loads the
daemon entry points dynamically, failing with `Could not load mosey daemon symbols:`.

Two surfaces worth noting, neither analysed further and neither claimed as a finding:
`AIBinder_Class_setHandleShellCommand` and `AIBinder_Class_setOnDump` are both installed, so the
service has a shell-command handler and a dump handler, and the FFI library exports
`mosey_dump`.

## 3f. Staged artefacts and the 20065 Phenotype file

- `classes.dex.staged` is **not a dex file**: aarch64 ELF shared object, `.rodata` 47,512 B. It
  is the compiled odex of the factory APK.
- `classes.vdex.staged` is a genuine `vdex027`, verifier-deps size 60, two dex sections.
  Both are derived compilation artefacts of `MoseyApp.apk`, which we hold; no independent content.
- `mosey_app_android#com.google.android.mosey.pb`, read: Phenotype configuration for build
  **20065**, carrying 23 flag ids from `45717312` to `45776868`. **Flag `45778882`, the
  sanitiser-placement flag identified in part 2, is not in this list**, which is consistent with
  it being introduced after 20065.

---

## 4. Not yet read in part 3

Nothing. Every function named in the earlier draft of this document has been read end to end, and
every file in `Mosey Archive.tar.gz` has been opened.

`MoseyApp.apk` (build 20065) inside the archive is the factory build of the application, and it
belongs to part 2's scope rather than part 3; it was covered there through the shipped 27391
splits and the recorded per-build identifier mapping. Re-verifying the 20065 dex method by method
rather than by the mapping table would be a separate pass, and it is not claimed here.

---

## 5. What this changes for the paper and the disclosure

Four of Report B's seven "what we did not establish" items are now closed, all in our favour.

| Report B item | status after part 3 |
|---|---|
| 1. Comparator not read from disassembly | **Closed.** `0x1e8938`, 29 instructions, §1.4. |
| 2. Signal strength narrowed but not excluded | **Closed.** RSSI gates admission at `0x1e2744` and appears nowhere in the comparator. §3b. |
| 6. B1 and B2 entangled, no well-formed frame tested | **Closed structurally.** The parse-error branch at `0x1e6368` returns to the loop head regardless. §3a. |
| Q2. Is TLV 20 parsed? | **Closed.** Recognised by the TLV layer, discarded unread by every consumer. §3. |
| 3. DoS unresolved | unchanged, still not claimable |
| 4. No Apple device shown to adopt | unchanged |
| 5. No crash caused | unchanged |
| 7. The 96-AW timeout is not ours | **unchanged, and my attempted refinement was retracted in part 5.** The 96 is hardcoded at `0x1e532c`, multiplied by `aw_period`, cached at `+0x240`. See the retraction box in §3c. |

Other consequences:

1. **§G.3's warning is discharged.** The counter-first claim does not need re-scoping; Task C_1's
   alternation has a mechanism that is not a comparator violation.
2. **New facts for the paper**: the full four-level ordering including the reversed distance term
   and the MAC tie-break; the absence of any bound on the counter in the comparator; the exact
   set of parsed TLV types (2, 4, 5, 7, 18, 21, 24) with 20 absent.
3. **A methodological correction we owe our own numbers**: `New master has been elected` fires
   only on a *change* of `submaster_addr` and only at log level ≥ 3, so all our event counts are
   counts of master changes, not of election decisions.
4. **One thing to stop claiming as written**: peer-table exhaustion remains unmeasured despite no
   capacity check being present in the admission path. (The 96-availability-window item that stood
   here has been withdrawn; see the retraction in §3c.)
