# Re-audit part 5: cross-check of our own documents against the artefacts

8 August 2026. Sixteen documents, about 370 KB, checked against the binaries and captures.

Companion documents: `REAUDIT_PART1_2.md`, `REAUDIT_PARTS_1_2_CLOSED.md`,
`REAUDIT_PART3_DAEMON.md`, `REAUDIT_PART4_DEVICE_EVIDENCE.md`.

---

## 1. Method

Prose review does not scale to 370 KB and misses precisely the errors that matter. So every
*mechanically checkable* assertion was extracted and resolved against the artefacts:

- every hexadecimal daemon address, resolved against the 17,549 function boundaries recovered
  from `.eh_frame`;
- every `Class;->member` identifier, resolved against **both** builds, distinguishing methods
  from fields;
- every asserted instruction count, checked;
- the load-bearing constants, traced in the disassembly.

---

## 2. What holds

### 2.1 No document cites a fabricated address or identifier

- **68 distinct daemon addresses** appear across the documents. **Every one resolves to real code
  inside `.text`.** None is out of range, none is invented.
- **46 distinct `Class;->member` identifiers** are cited. **All 46 resolve**: 35 are methods in
  build 27391, 7 are *fields* in 27391, and 4 exist only in build 20065 and are correctly
  labelled as 20065 names in the documents. **Zero unresolved.**

  (My first automated pass reported 11 failures. That was my error: the regex conflated field
  references such as `Lbqb;->a`, which is an enum constant, with method references, and compared
  20065 names against the 27391 index. Recorded so nobody repeats it.)

### 2.2 The 20065 re-verification, now done properly

At the end of part 3 I flagged that I had treated the factory build as covered by the
per-build mapping rather than re-verified. That was a judgement call and it is now discharged by
indexing `MoseyApp.apk` (20065, 4,377 classes) directly:

| finding | 20065 identifier | result |
|---|---|---|
| F-1 trust manager | `Lbth;->checkServerTrusted` | present, **1 instruction** (matches 27391's `Lbtr;`) |
| F-1 hostname verifier | `Lbrv;->verify` | present, **2 instructions** |
| F-1 client factory | `Lpo;->r` | present, **95 instructions** (identical to 27391's `Lro;->p`) |
| C2 chunked inflater | `Lbjh;->a` | present, **107 instructions** (identical to 27391's `Lbjl;->a`) |
| C1 RSA per connection | `Lbqp;->b` | present, **371 instructions** (27391's `Lbqy;->b` is 360) |

And the single most load-bearing negative claim in the annex, verified by walking every
instruction of every dex in both APKs:

> **`setNeedClientAuth` and `setWantClientAuth`: 0 call sites in build 27391, 0 call sites in
> build 20065.**

The annex's "zero call sites anywhere in any dex of either build" is exactly right.

The RSA method differs by 11 instructions between builds, so it is not byte-identical. The
documents say findings were "independently confirmed in both builds", which remains true, but if
anyone asks whether the code is unchanged the answer is no, only the behaviour is.

### 2.3 The `96` constant, and a retraction of my own

The documents cite `0x1e532c` for the 96-availability-window stale timeout. Checking it produced
a correction **to part 3, not to the documents**:

```
0x1e532c  mov  w1, #0x60           ; 96, hardcoded
0x1e5348  bl   #0x1f7b60           ; ldrh w8,[x0] ; mul w8,w8,w9  -> 96 x u16 aw_period,
                                   ;   saturating at 0xFFFF
0x1e534c  bl   #0x1f9d6c           ; -> Duration
0x1e550c  str  x25, [x20, #0x240]  ; secs   <- read by the eviction sweep at 0x1e4d70
0x1e5510  str  w26, [x20, #0x248]  ; nanos  <- read by the eviction sweep at 0x1e4d8c
```

In part 3 I wrote that the timeout is "configuration-driven, not a hardcoded 96 availability
windows". **That was wrong.** The 96 is hardcoded, multiplied by the advertised `aw_period`, and
cached; the fields at `+0x240`/`+0x248` are a cache, not a knob. At `aw_period` 16 TU the product
is 96 × 16 × 1024 µs = **1.572864 s**, exactly the notebooks' figure. The original derivation was
right and mine was not. Retraction recorded in `REAUDIT_PART3_DAEMON.md` §3c.

---

## 3. Errors found in our documents

All four are in `VRP_report_draft.md`, the document closest to leaving the building.

| # | claim | actual | severity |
|---|---|---|---|
| 1 | "the election function at `0x1e2574` to `0x1e3d1c` is 1514 instructions" | the function is **`0x1e246c`–`0x1e3cfc`, 1,572 instructions**. `0x1e2574` is 0x108 inside it; `0x1e3d1c` is in a different function altogether | factual, would not survive a reviewer with the binary |
| 2 | "the new master state is committed at `0x1dfb6c`" | `0x1dfb6c` is `stp w21, w22, [sp, #0x48]`, a stack store. The score is computed by `bl 0x1e7518` at **`0x1dfb48`** and the state committed by `bl 0x1eec84` at **`0x1dfc18`** | imprecise |
| 3 | "`0x1e502c` calls `0x1df948`" | `0x1e502c` starts the argument setup; the `bl` is at **`0x1e5054`** | imprecise |
| 4 | the "has zero distance to master" check is cited at one address | there are **two distinct checks** with two distinct strings: `0x391eb` "*…but master is…*" and `0x2a238` "*…but has a different counter…*" | incomplete, not wrong |

None of these changes a finding. All four should be corrected before submission, because the
whole credibility of Report B rests on the reader being able to follow the addresses.

---

## 4. Corrections already logged in parts 2 to 4 that belong to this register

Consolidated so there is one list, in priority order.

| # | document | correction | source |
|---|---|---|---|
| 1 | VRP draft, Report B "not established" item 4 | **Delete.** An Apple device demonstrably adopts the fabricated master: 701 of 898 frames in the 60 s run | part 4 §2 |
| 2 | VRP draft, submission checklist | the stated trigger for contacting Apple **is met**; retake the decision deliberately | part 4 §2.4 |
| 3 | VRP draft, ethics section | "no evidence any device other than our own test Pixel adopted it" is false; the iPad did. Third-party claim otherwise **restored** by fingerprinting | part 4 §2.5 |
| 4 | VRP draft, "deliberately absent: tracking, refuted" | **scope to minutes.** True after reboot and over 4 minutes; the day-scale decoupling is real | part 4 §5 |
| 5 | VRP draft, Report B reproduction | the fixed-counter run **has been done**, 7 August; cite `election_rule_experiment.zip` | part 4 §1.1 |
| 6 | VRP draft, Report B "25 of 25" | replace with **82 of 95 by ordering alone, 95 of 95 once eviction is accounted for**, across every dataset | part 4 §1 |
| 7 | VRP draft, Report B item 1 | comparator now read from the disassembly: `0x1e8938`, 29 instructions | part 3 §1 |
| 8 | VRP draft, Report B item 2 | RSSI gates **admission** at `0x1e2744` and appears nowhere in the comparator | part 3 §3b |
| 9 | VRP draft, Report B item 6 | B1/B2 entanglement is removable in one line: drop the template's last 4 bytes | part 4 §3.1 |
| 10 | VRP draft, Report B Q2 | TLV 20 is recognised by the TLV layer and discarded unread by every consumer | part 3 §3 |
| 11 | VRP draft, "path traversal actively defended, sanitisation upstream" | mechanism is wrong: the flag **moves** the sanitisation point, exactly one of two sites fires | part 2 §A.2 |
| 12 | notebooks | sanitiser global-replace list has **fifteen** members, not two | part 2 §B |
| 13 | notebooks | autojoin platform grant is in the **factory** image; only the log strings are new in 27391 | part 1 |
| 14 | all documents | the CISPA paper carries **no arXiv identifier**; `2606.26967` is unverifiable and must not be cited | part 2 §F |

---

## 5. `pillar1_analysis_notebook.md`, read end to end and verified

The largest document, 74,827 B, sessions 2 to 7. **It holds up extremely well**, and three of my
own criticisms elsewhere were misdirected. Correcting them here.

### 5.1 Verified correct

- **Session 2's F-3 disassembly listing** (`0x1dfad8`–`0x1dfc38`) is accurate **instruction for
  instruction** against my own dump. Every address, every mnemonic, every branch target.
- **Session 6's eviction derivation** (`mov w1, #0x60`, saturating multiply, TU→Duration, stored
  at `+0x240`/`+0x248`) is correct, and it is what forced the retraction of my part-3 claim.
- **Session 6's `MasterScore` layout** (`+0x20`←`peer+0x100`, `+0x24`←`peer+0x108`,
  `+0x28`←`peer+0x104`, MACs at `peer+0x11a` and `peer+0x114`) matches my part-4 findings exactly.
  It carefully labels the copy "proven" and the field *names* "inferred"; part 4 confirmed the
  names empirically from the wire.
- **Session 6's peer stride `0x148` = 328 bytes**, proven from the sweep loop. Correct.
- **Session 6 declined to guess the comparator** and said so explicitly: *"Reading a field
  precedence off spilled registers I cannot fully attribute is precisely the class of claim that
  has had to be withdrawn four times on this project."* That was the right call with the tooling
  then available. Part 3 resolved it by parsing `.eh_frame` for exact function boundaries, which
  is what made the outlined call graph traversable.
- **Session 7's whole 20065↔27391 diff table**, verified mechanically: trust manager 1 ins / 1 ins,
  hostname verifier 2 / 2, client factory 95 / 95, inflater 107 / 107, RSA 371 / 360,
  sanitiser entry 75 / 69. Identity-layer field names absent from **both** builds.

### 5.2 Three criticisms of mine that were wrong

1. **"The notebooks list the sanitiser's global-replace list as two entries; it has fifteen."**
   Session 2 did say two. **Session 7 already corrected it**, and correctly: the 20065 list has
   ten members and the 27391 list fifteen, and session 7 lists both accurately. My part-2
   criticism was aimed at a section the notebook had already superseded. Verified: 20065
   `<clinit>` yields 15 literals up to the f-store, 27391 yields 20.

2. **Session 2's "orphaned locals `\"`, `:`, `\r`" uncertainty**, flagged as "worth one look in a
   later session". **Session 7 resolved it**: they were always genuine list members and the
   decompiler dropped the assignment. My part-2 instruction-level read of 27391 independently
   confirms it. Nothing left open.

3. **"The 250-byte cap is gated on a Phenotype flag."** I nearly recorded session 7's claim that
   this changed between builds as unsupported, because my automated filter found no flag call.
   **My filter was wrong**: it searched only `invoke-static`, and the call is `invoke-virtual`.
   Reading 20065's `Lbtq;->c` in full shows instructions 27–32:
   `sget Lczx;->a ; invoke-virtual Lczx;->e() ; invoke-interface Lczy;->V()Z ; if-eqz → skip the
   entire cap block`. **Session 7 is exactly right**: the cap was remotely disableable in 20065
   and is unconditional in 27391. That is a genuine hardening and we should say so.

### 5.3 Genuinely open items the notebook itself raised, now answerable

| notebook item | status after this re-audit |
|---|---|
| Q14, election field precedence | **closed**, comparator at `0x1e8938`, part 3 §1.4 |
| Q15, provenance of the u16 period feeding the 96× threshold | **still open.** The notebook is right that it decides whether an unauthenticated peer controls the victim's retention window. Worth settling. |
| Q16, does mosey compare tag 5 against tag 24? | **still open.** The notebook spots a v1/v2 `self_metric` disagreement (65 vs 115) inside a single frame with no warning. Good catch, unresolved. |
| `max mdns=2147483647` withdrawn "pending evidence" | **evidence exists.** It appears verbatim in our own July logcats: `Creating mosey daemon with channels=[44], max mdns=2147483647`. The withdrawal was over-cautious and can be reversed. |

### 5.4 The other three large documents

`HANDOVER.md` (43,450 B) and `mosey_static_analysis_findings.md` (30,793 B) are **byte-identical**
to their copies in `mosey.zip`, i.e. unchanged 3 August snapshots, superseded by
`FINDINGS_CLEAN_7AUG.md`. `mosey_project_notebook.md` grew only from 30,045 to 31,426 B.
All of their mechanically checkable content resolves (§2). They are historical, not live
deliverables, and nothing should be cited from them in preference to the 7–8 August registers.

---

## 5.5 Which build is each finding actually verified against?

Asked directly, so answered directly.

**Build 27391, the shipped build, is the primary audit target.** Every method read end to end in
parts 1 and 2 was 27391: `Lble;->c` (367), `Lbqv;->c` (864), `Lbqz;->a` (1,396), `Lbth;->a` (547),
`Lbqy;->b` (360), `Lro;->p` (95), `Lbqi;->a` (133), `Lbua;` in full, `Lbjl;->a` (107), the cancel
and completion paths. The 20065 pass was an **additional** check, not the main one.

| finding | 27391 | 20065 |
|---|---|---|
| accept-all trust manager | read in full | verified, 1 instruction |
| accept-all hostname verifier | read in full | verified, 2 instructions |
| client factory, `keyManagers = null` | read in full, 95 ins | verified, 95 ins |
| `setNeedClientAuth`/`setWantClientAuth` | **0 call sites**, every instruction walked | **0 call sites**, every instruction walked |
| identity-layer fields absent | verified across all dex | verified across all dex |
| per-connection RSA-2048 | read in full, 360 ins | verified, 371 ins (**not identical**) |
| filename sanitiser + lists | read in full, 69 ins, 15-member f-list | verified, 75 ins, 10-member f-list, **cap flag-gated** |
| chunked inflater | read in full, 107 ins | verified, 107 ins |
| daemon: comparator, TLV parser, RSSI gate, eviction | `libmosey_daemon_ffi.so`, **one binary, not replaced by the Play update** | same binary |

**What we cannot say anything about.** Build 27391 has `lastUpdateTime` 2026-07-22. Today is
8 August: **seventeen days in which Google may have shipped again, and nobody has re-pulled.**
Every app-layer finding is therefore stated as of 27391 and is unverified against whatever is
live now. This is the same class of gap that session 4 caught the first time, when the team
discovered it had been analysing 20065 while the device ran 27391.

Also still missing, and flagged by the VRP draft itself: `ro.build.fingerprint` and
`ro.build.version.security_patch` were never captured, so we cannot state the platform build the
measurements were taken on.

**Three commands close all of it**, and they should be run before submission:

```
adb shell pm path com.google.android.mosey        # is 27391 still the installed build?
adb shell getprop ro.build.fingerprint
adb shell getprop ro.build.version.security_patch
```

If the version has moved, the diff is cheap: the harness in `verify_27391_methods.py` plus the
20065↔27391 method-count comparison reruns in minutes, and §5.1 shows exactly what to compare.

---

## 6. Overall assessment of our own documentation

The documents are in better shape than the number of corrections suggests. Nothing is fabricated:
every address and every identifier resolves. The errors are of three kinds, and only the third
matters much:

1. **Imprecision in addresses** (§3). Cosmetic, but fix it before Google reads it.
2. **Conclusions drawn from too short an observation window** (tracking, §4 item 4). The
   observation was right and the generalisation was not.
3. **One "we did not establish" that we had in fact established and not noticed** (§4 items 1
   and 5). The Apple adoption evidence sat in the 60 s capture for two days, and the corrected
   fixed-counter experiment had already been run. Both were missed because nobody re-opened the
   captures after collecting them.

Point 3 is the lesson worth carrying: the gap was not in the analysis, it was in nobody going
back to the raw data once a conclusion had been written down.

---

## 7. The remaining registers, read end to end

`ELECTION_FINAL_7AUG.md`, `ADJUDICATION_7AUG.md`, `CORRECTIONS_7AUG_from_disclosure_chat.md` and
`FINDINGS_CLEAN_7AUG.md` are now read in full. They are the strongest documents in the project.
Three things follow.

### 7.1 A conflict between our own documents, settled

`CORRECTIONS…` §C-4 says the `CAP_NET_ADMIN` / `CAP_NET_RAW` claim is "not evidenced anywhere"
and must be labelled INFERRED. `ADJUDICATION` verdict 4 says that correction is itself wrong,
because `mosey.rc` carries the declaration. `VRP_report_draft.md` §0.4 followed `CORRECTIONS`
and struck the claim from the report.

**`ADJUDICATION` is right.** `mosey.rc` (168 B, sha256 `4c4bf2ae46a316c1…`) reads, verbatim:

```
service mosey_server /system_ext/bin/mosey_server
    user system
    group system inet
    disabled
    capabilities NET_ADMIN NET_RAW
```

That is the device's own service declaration, the same evidence class as an application manifest.
The claim goes back into the report **as configured**, since the effective set is unobserved.
`VRP_report_draft.md` §0.4 has been updated accordingly.

### 7.2 Two open items these documents flag are now closed

- `ELECTION_FINAL` says *"second-hand claims are not characterised and no claim should be made
  about them"* (3 of 5 fit). The comparator does not distinguish direct from second-hand claims
  at all (it compares four fields and nothing else), and part 4 shows both failures are eviction.
  **The distinction can be dropped; the rule is uniform.**
- `ADJUDICATION` verdict 2 correctly refuses to publish "25 of 25" without flagging three
  unresolved Task C_1 exceptions. **Part 4 resolves them**: two are confirmed stale at 4.5 s from
  the capture, the rest lie before that capture starts. The caveat can be replaced by the
  95-event result.

### 7.3 What these documents got right that is worth preserving

`ELECTION_FINAL`'s core insight, that `New master has been elected` means three different things
and must be classified before counting, is exactly right, and part 4 independently rediscovered
it as the eviction/self-election split. Its retraction log discipline, and `ADJUDICATION`'s root
cause ("an artefact *about* the work treated as evidence *of* the work"), are the reason this
project's error rate is as low as it is. The one instance the re-audit adds to that pattern is my
own: I treated my TLV walker's output as evidence about mosey when the walker was including the
capture's FCS.

---

## 8. Status of the whole re-audit

**Parts 1, 2, 3 and 4: nothing open.** Every file opened, every claim-bearing method read end to
end, every capture parsed, every exception chased to a mechanism.

**Part 5: complete.** All sixteen documents checked mechanically; `pillar1_analysis_notebook.md`,
`VRP_report_draft.md` and the four registers read end to end; `HANDOVER.md` and
`mosey_static_analysis_findings.md` confirmed byte-identical to their superseded 3 August
snapshots. Documents updated: `VRP_report_draft.md` (seven substantive edits) and
`pillar1_analysis_notebook.md` (session 9 appended).

**Open, and requiring new lab work rather than analysis:**

1. **DoS.** Unresolved and not claimable. Best candidate mechanism is now the 60 s run, where the
   iPad followed our fabricated master for 78 % of the run.
2. **A well-formed injected frame.** Never transmitted. One-line fix, predicted outcome stated.
3. **Q15**, provenance of the u16 period feeding the 96× threshold. Decides whether an
   unauthenticated peer controls the victim's retention window.
4. **Q16**, whether mosey cross-checks TLV 5 against TLV 24. A v1/v2 `self_metric` disagreement
   inside a single frame drew no warning.
5. **The Apple disclosure decision.** Not a technical question; the trigger condition is met and
   the decision needs taking and dating.
