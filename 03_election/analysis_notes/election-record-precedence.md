# Two election records, one frame: a mechanism for the divergence

9 August 2026. Written after reading Stute et al. USENIX Security 2019 in full, Apple's CVE
advisories, and OWL's source, and after re-reading the daemon's TLV dispatch.

**This document proposes a mechanism for a result the project already has, and specifies the
one experiment that would confirm or kill it. It claims nothing that is not read from bytes.**

---

## 1. The four CVEs, and what Apple actually changed

Slide 13 of Stute's USENIX Security '19 talk names four CVEs. The paper
itself contains none; I searched the full text. The slides and Apple's advisories are the
source, and they say this:

| CVE | What | Apple's own words | Shipped |
|---|---|---|---|
| **CVE-2019-8612** | desynchronisation DoS (§6, the attack that *requires winning the election*) | Wi-Fi. *"An attacker in a privileged network position can modify driver state."* **"A logic issue was addressed with improved state management."** | **iOS 12.3, 13 May 2019** |
| CVE-2019-8620 | passive tracking by MAC | *"A user privacy issue was addressed by removing the broadcast MAC address."* | iOS 12.3 |
| CVE-2019-8567 | hostname tracking | slide 17: hostname randomisation, found in iOS 13 beta 4 | iOS 13 |
| CVE-2018-4368 | selective blackout via corrupt frames | the §8 kernel panic | 30 Oct 2018 |

Two things follow, and only two.

**Apple did act on the election-dependent attack.** CVE-2019-8612 is §6, and §6 is built on
§6.1, the election. Apple shipped a logic change to Wi-Fi driver state management for it in
May 2019.

**No Apple advisory says the election ordering changed.** "Improved state management" is not a
description of a comparator. I am not going to claim Apple changed the election rule, because
no source I have read says so. What we have is our own measurement of a 2026 iPad.

---

## 2. The fact that reframes everything: there are two election TLVs, and one has no counter

Read from OWL's `src/frame.h`, which is the reference layout, and confirmed against 12 captures:

| TLV | name | length on the wire | carries a counter? |
|---|---|---|---|
| **5** | Election Parameters (v1) | **21 bytes** in all 544+ frames | **NO. Metric only.** `flags, id, distance, top_master_addr, top_master_metric, self_metric, pad` |
| **24** | Election Parameters v2 | **40 bytes** | **YES.** adds `master_counter` at offset 12 and `self_counter` at 36 |

**Every device on the air sends both, in every frame.** Measured across two independent
captures, 6 August and 22 July:

| transmitter | AWDL version (TLV 21) | TLV 5 present | TLV 24 present |
|---|---|---|---|
| iPad `fa:ce:00:00:00:23` | **10.0** | yes, 898/898 | yes |
| other Apple devices | 10.0, 10.1, 10.2 | yes | yes |
| every Mosey device | **3.4** | yes | yes |
| our injector | 3.4 (copied from the Pixel) | yes | yes |

**This dissolves the 2018/2019 contradiction that the whole project has been arguing about.**

- MobiCom 2018 §6.1 says the largest metric wins. **That is a correct description of TLV 5,
  which has nothing else to decide on.**
- USENIX Security 2019 §6.1 Equation 15 says `cA > cB ∨ (cA = cB ∧ mA > mB)`. **That is a
  correct description of TLV 24, which introduced the counter.**

Neither paper is wrong. They describe two different election records that coexist in the same
frame. The same authors wrote both, a year apart, as AWDL moved from v1 to v2 semantics.

---

## 3. What Mosey does, read from the binary

The TLV dispatch is a byte jump table at `0x612e6` covering types 2 to 7, plus a linear chain
for 18, 21 and 24. Recovered today:

```
0x1e636c  ldrb w8,[sp,#0x119]      ; TLV type
0x1e6370  sub  w9, w8, #2
0x1e6374  cmp  w9, #5
0x1e6378  b.hi 0x1e63ec            ; types outside 2..7 -> linear chain
0x1e6388  ldrb w10,[x11,x9]        ; jump table at 0x612e6 = 28 00 8e 63 00 79
0x1e6390  br   x8
```

| TLV | table byte | target | verdict |
|---|---|---|---|
| 2 ServiceResponse | 0x28 | `0x1e6394` | handled |
| 3 | 0x00 | `0x1e62f4` | ignored |
| 4 SyncParams | 0x8e | `0x1e652c` | handled |
| **5 ElectionParams v1** | **0x63** | **`0x1e6480`** | **handled** |
| 6 ServiceParams | 0x00 | `0x1e62f4` | ignored |
| 7 EDRCapabilities | 0x79 | `0x1e64d8` | handled |

**Mosey parses both election TLVs, into separate slots.** The two arms are structurally
identical: v1 calls parser `0x1db86c` and stores 0x18 bytes at `sp+0x60`; v2 calls parser
`0x1dbb0c` and stores a larger record at `sp+0x80`. Both set the same presence flag at
`sp+0x2a0`.

**I hypothesised that Mosey ignored TLV 5 the way it ignores TLV 20. That was wrong and I
checked before writing it down.** It parses it.

**What I have NOT established:** which of the two slots feeds the comparator at `0x1e8938`.
The comparator's `MasterScore` is `{counter@0, metric@4, distance@8, submaster_addr@0xc}`, and
only TLV 24 can supply a counter, so v2 must reach it. Whether the v1 record reaches it at all,
and what happens when the two disagree, is unread. **The two consumer paths at `0x1e6630` and
`0x1e67b8` have not been followed downstream.**

---

## 4. The hypothesis, stated so it can be killed

> **The two implementations disagree about which election record is authoritative.** A 2026
> iPad resolves the election consistently with the v1 metric. Mosey resolves it on the v2
> counter. Both records are present in every frame from both devices, and in all traffic
> captured to date the two agree, so no observation we hold can distinguish this from any other
> explanation.

Evidence for: the iPad is metric-determined 5 of 5 over 2,252 frames, counter irrelevant;
Mosey is counter-first, read from the comparator; Mosey advertises AWDL 3.4 while the iPad
advertises 10.0. A device announcing a seven-major-version-old protocol generation is the
natural candidate for holding the older election semantics.

Evidence against, recorded honestly: metric-determined behaviour is equally consistent with
Apple using TLV 24 and simply ignoring the counter. Nothing observed separates the two.

---

## 5. The experiment that settles it. One line, no new hardware.

**Inject a frame in which TLV 5's metric and TLV 24's metric disagree.**

In every frame ever transmitted or captured in this project, `TLV5.top_master_metric` equals
`TLV24.master_metric` and `TLV5.self_metric` equals `TLV24.self_metric`. That is why seven
weeks of measurement cannot answer this. Break the equality and both platforms answer at once,
from the same frame, in the clear.

| cell | TLV 5 metric | TLV 24 metric | TLV 24 counter | predicts |
|---|---|---|---|---|
| P1 | **900** (beats iPad's 525) | **500** (loses) | below incumbent | iPad adopts if it uses v1; Mosey refuses |
| P2 | **500** (loses) | **900** (beats) | below incumbent | iPad refuses if it uses v1; Mosey refuses |
| P3 | **500** | **500** | **far above** | Mosey adopts; iPad refuses |
| P4 | control, both 900, counter high | | | both adopt, as in run 60 |

Read the answer straight off the monitor capture: each device's own advertised
`master_addr`, exactly as `election_rule_experiment.py` already does. **No iPad
instrumentation, no MediaTek adapter, no listener.** Turn the Pixel off for the Apple cells,
per the procedure already written in `ANSWERS_TO_PAPER_CHAT_8AUG.md`.

Do it in the same session as the clean-frame control, since both are edits to the same
template. Strip the stale FCS first so the frames are well formed.

**What each outcome means.**

- **P1 adopted by the iPad and refused by Mosey:** hypothesis confirmed. The two
  implementations read different records. This is the paper.
- **P1 and P2 both refused by the iPad:** the iPad is not using v1 metrics; it is using TLV 24
  and ignoring the counter. Still a divergence, weaker mechanism, and it must be reported that
  way.
- **The iPad adopts in both:** something else decides on Apple's side and we characterise
  nothing further without more work.

---

## 6. Why this is worth more than the framing it replaces

The thesis until 8 August was that Google got the rule wrong. Equation 15 killed that: Mosey
conforms to the 2019 model exactly.

This replaces it with something that needs nobody to be wrong.

> Two independent implementations of an undocumented protocol, each conforming to a published
> description, disagree about **which of two co-present records governs a security decision**.
> The consequence needs no attacker: a cluster whose members resolve the same advertisements
> differently settles on two masters, which is two clusters, and the partition falls exactly
> between the two platforms the feature exists to connect.

That is the partition consequence the external review identified as the best unclaimed idea in
the project (`mosey-paper-draft-1-claude/EXTERNAL_REVIEW_RESPONSE_8AUG.md` §4), and it now has
a mechanism rather than a correlation.

It also makes both Stute papers correct, which removes the single largest submission risk:
a paper that contradicts a numbered equation by a probable reviewer.

---

## 7. Prior claims in this folder that this document corrects

1. **`THESIS_REBUILD_9AUG.md` §4** opens "The DMA compelled Google to reimplement". That is the
   exact causal claim `FRAMING_CORRECTION_8AUG.md` refutes from primary sources. **My error,
   made after the correction was already written and filed. It must come out.**
2. **`HEADLINE_SIDE_BY_SIDE_8AUG.md`** is falsified by Equation 15 and should not be cited.
3. Earlier today I presented the AWDL 3.4 version gap and the OWL constant match as new.
   **Neither is new.** `HANDOVER.md` §16 recorded the version gap on 3 August and flagged it
   verbatim as "a strong lead [that] has never been pursued". `OWL_LINEAGE_8AUG.md` made the
   comparator and RSSI argument on 8 August, including both mismatches. What is new today is
   only the source confirmation that `awdl_version(3, 4)` is hardcoded in OWL's `src/state.c`,
   and §2 to §5 of this document.

---

[Editor's note, August 2026: the experiment this note specifies was run, as variants V10 and V11 of
the injection matrix. Mosey adopted the forged master when only the version-1 record carried the
winning metric and again when only the version-2 record did, and then published the losing metric in
its own record. That is the result reported in Section 6.5. The mechanism proposed here is therefore
confirmed as far as Mosey is concerned; the partition consequence was never demonstrated and is not
claimed.]

## 8. Sources, all read directly today

- Stute, Narain, Mariotto, Heinrich, Kreitschmann, Noubir, Hollick. *A Billion Open Interfaces
  for Eve and Mallory.* USENIX Security 2019. §5 to §9 and the Responsible Disclosure statement.
  Equation 15 verified verbatim.
- Stute. Conference slides, USENIX Security '19, slide 13 and slide 17.
  `usenix.org/sites/default/files/conference/protected-files/sec19_slides_stute.pdf`
- Apple. *About the security content of iOS 12.3.* support.apple.com/en-us/103101. Released
  13 May 2019. CVE-2019-8612 and CVE-2019-8620 entries quoted verbatim in §1.
- OWL, github.com/seemoo-lab/owl, `src/frame.h`, `src/election.c`, `src/election.h`,
  `src/state.c`, `src/state.h`, `src/version.h`, `src/rx.h`, `src/wire.h`, all read in full.
- `libmosey_daemon_ffi.so`, BuildID `55b3559ed6c4cfc7b369e7524e97744e`, TLV dispatch at
  `0x1e636c`, jump table at `0x612e6`, arms at `0x1e6480` and `0x1e6404`.
- `TaskC_3/60s/60s.pcapng` and `Pcap Pix to IP.pcapng`, TLV 5, 21 and 24 decoded per
  transmitter.
