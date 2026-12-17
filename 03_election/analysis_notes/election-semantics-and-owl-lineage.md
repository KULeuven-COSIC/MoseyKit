# Mosey's election semantics match OWL, not Apple

8 August 2026. Written to test the hypothesis that Apple supplied Google with
an older AWDL implementation under DMA obligations.

**The hypothesis is not supported, and the evidence points somewhere far more interesting.**

---

## 1. The hypothesis, and why it fails on our own strongest finding

The proposal was: Apple could not satisfy the DMA through Wi-Fi Aware, so it handed Google an
older AWDL implementation or specification, and Quick Share to AirDrop is the sanctioned result.

Four things count against it, and the fourth is decisive.

1. **Google's announcement gives no regulatory reason and no mention of Apple's involvement**, and
   says only that it *"welcome[s] the opportunity to work with Apple to enable 'Contacts Only'
   mode in the future"*, which is the language of a party that is not currently working with Apple.
2. **The Commission's own record of Apple's compliance names iOS-side frameworks**, AccessorySetupKit,
   Wi-Fi Aware and DeviceDiscoveryUI, not an AWDL specification. Those are APIs for applications
   running on iOS; they give an Android process no route to AirDrop at all.
3. **Neither native binary carries any Apple-derived artefact.** All Rust source paths in
   `libmosey_daemon_ffi.so` are Google-internal: `location/nearby/protocolx/mosey/src/...`,
   `mosey_frame`, `mosey_daemon`, `mosey_daemon_ffi`. This is Google's own code.
4. **If Apple had supplied a specification, the election rule would be right.** It is not. Mosey
   orders by counter; the shipping iPad we measured orders by metric, 5 of 5. Handing over a
   document and having the recipient implement the central decision rule backwards is not a
   plausible outcome of cooperation. **Our own headline result is the strongest evidence against
   the cooperation hypothesis.**

---

## 2. What the evidence does support

OWL is the open-source AWDL implementation released by Stute, Kreitschmann and Hollick at SEEMOO,
TU Darmstadt, alongside the MobiCom 2018 paper and the USENIX Security 2019 paper. It is the only
public reimplementation of AWDL in existence.

### 2.1 OWL's election comparator, from its public source

`src/election.c`, `awdl_election_compare_master`:

```c
int result = compare(a->master_counter, b->master_counter);
if (!result)
    result = compare(a->master_metric, b->master_metric);
```

and in `awdl_election_run`, on a metric tie: reject if the peer's `height` is greater, i.e.
**smaller height wins**; and on a height tie, reject if the peer's address compares less than or
equal, i.e. **larger address wins**.

So OWL's full ordering is: **counter, then metric, then height (smaller wins), then address
(larger wins).**

### 2.2 Mosey's election comparator, from our disassembly

`0x1e8938`, 29 instructions, recovered in `REAUDIT_PART3_DAEMON.md` §1.4: **counter, then metric
only on a counter tie, then `distance_to_top_master` (smaller wins, operands reversed at
`0x1e8980`), then `submaster_addr` 6-byte lexicographic (larger wins).**

### 2.3 The three-way comparison

| behaviour | Apple, measured and documented | OWL, public source | Mosey, disassembly |
|---|---|---|---|
| election ordering | **metric first**; 5 of 5 on air, and MobiCom '18 §6.1 states the largest metric wins | **counter, metric, height smaller-wins, address larger-wins** | **counter, metric, distance smaller-wins, submaster address larger-wins** |
| Synchronization Tree TLV, type 20 | used for loop prevention, MobiCom '18 §6.1 | recognised as a type and deliberately not used: *"seems to be buggy, not used in our election process"* | recognised as meaningful by the TLV iterator's state table at `0x643a0`, then **discarded unread by every consumer** |
| RSSI gate | −65 dBm edge sync, 5 dB bonus for the incumbent | `rssi_threshold`, with `rssi_grace` added for an already-known peer | −65 dBm peer, −70 dBm current master, written by `mov w9, #0xbabf` |
| initial election state | metric 60, then random 505–536 | `AWDL_ELECTION_METRIC_INIT` 60, `AWDL_ELECTION_COUNTER_INIT` 0, both static thereafter | self-state observed as counter 0, metric 1 |

**Mosey agrees with OWL and disagrees with Apple on the two behaviours that matter.**

---

## 3. Confidence, stated strictly

**PROVEN.** Everything in the table above. OWL's code is public and quoted; Mosey's comparator was
read out of the shipped binary; Apple's behaviour was measured over 2,252 frames in five
conditions and matches its own published description.

**INFERRED, strongly, and the step is named.** That Mosey's AWDL semantics derive from OWL rather
than from independent observation of Apple. The step is that two implementations agreeing on a
four-level ordering, including the direction of two non-obvious terms, *and* on the same
idiosyncratic treatment of TLV 20, is better explained by derivation than by coincidence.

**Not excluded, and it must be said.** Independent convergence is possible. "Highest counter wins"
is a defensible heuristic on its own terms, since a counter that has been incrementing longer marks
a more established master, and any implementer who does not want to build loop prevention will
ignore the Synchronization Tree. Two teams could reach both shortcuts separately.

**REFUTED, by direct search.** Code copying, and any attribution. No occurrence of `seemoo`,
`darmstadt`, `owl` or `open wireless` appears in any of the six APK splits or in either native
binary. The languages differ, C against Rust. Nothing textual is shared.

**Out of scope and not to be touched.** OWL is GPLv3. The paper has no business making a licensing
claim, and I am not going to imply one.

---

## 4. What the paper can claim without any derivation argument

> Mosey's master election matches the semantics of OWL, the public academic reimplementation of
> AWDL, and not those of the protocol it exists to interoperate with. We establish all three sides:
> Apple's behaviour by measurement on a shipping device, OWL's by reading its published source, and
> Mosey's by reading the comparator out of the shipped binary.

That is a statement about three artefacts, every one of it evidenced, and it needs no claim about
who read what.

---

## 5. Why this is the discussion section, and why it makes the paper

The paper's thesis was that a reimplementation built by observation gets the observable right and
the unobservable wrong. Until now the evidence for that was the copied RSSI constants against the
wrong ordering rule, in a single implementation, which invites the reading that one team was
careless.

**Two independent reimplementations, seven years apart, one academic and one industrial, made the
same split.** Both got the constants right. Both got the ordering wrong, in the same direction.
Both declined to implement loop prevention. That is no longer a story about anyone's carelessness.
It is evidence that the divergence is a property of **what is recoverable from outside a system**:
constants can be read off the wire, decision rules cannot, because in ordinary operation the
counter and the metric usually point the same way and the discriminating cases never occur.

That is a general claim about undocumented protocols, it is supported by two independent data
points rather than one, and it is what raises this above a vulnerability report. It also gives the
regulatory framing its teeth: the remedy specified *documented* interfaces precisely because
undocumented reimplementation produces this, and here is a measurement of what it produced.

---

[Editor's note, August 2026: the lineage question was left open and the paper makes no derivation
claim either way. It describes Mosey as an observational reimplementation and reports what the two
shipped stacks do with identical frames, which is what the evidence in this note supports.]

## 6. Checks still worth running

1. **Does OWL, or any public dissector, name the fields the way Mosey's Rust structs do?** Mosey's
   `Debug` output uses `master_counter`, `self_metric`, `distance_to_master`, `top_master_addr`,
   `submaster_addr`, `aw_period`, `af_period`. OWL's struct uses `master_counter`, `self_metric`,
   `height`, `master_addr`, `sync_addr`. The Wireshark AWDL dissector, also from SEEMOO, is a third
   candidate source of names. **`submaster_addr` is the interesting one**, because OWL calls that
   field `sync_addr`; if `submaster_addr` appears in the Wireshark dissector, that pins the naming
   lineage without needing OWL at all.
2. **Does Mosey implement OWL's `rssi_grace` structure or Apple's?** OWL adds grace for an already
   known peer; Mosey selects a different threshold when the peer claims to be the master. These
   are not the same condition, which is a point *against* direct derivation and should be recorded
   honestly.
3. **Mosey's self-state is counter 0, metric 1.** OWL initialises metric to 60. Apple initialises
   to 60 then randomises. Metric 1 matches neither, and is worth one line.

Items 2 and 3 are evidence against the derivation reading. They belong in the paper alongside the
matches, not omitted.
