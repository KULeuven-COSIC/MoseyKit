# Seven adversarial agents against my own claims. What broke.

9 August 2026. Independent re-verification was commissioned because this project had overclaimed
repeatedly. Seven agents were told to falsify, not confirm. They falsified six things,
including the finding I called the sharpest of the day.

---

## 1. What was REFUTED

### R1. `unicast_options` is not an election field. My "sharpest finding" is dead.

I claimed Google's Rust struct for Election Parameters v2 contains a field named
`unicast_options` for wire bytes 28..31, which the public literature calls "unknown", and that
this showed Google holds protocol knowledge the academic work does not.

**Wrong on every part.** The agent found the actual `#[derive(Debug)]` field-name arrays rather
than reasoning from string adjacency:

- `ElectionParamsV2` Debug impl at `0x1eb338`, names array at `0x2734c0`, **seven fields**:
  `master_addr, other_addr, master_counter, distance_to_master, master_metric, self_metric,
  self_counter`. **`unicast_options` is not among them.** Wire bytes 28..31 and 32..35 have no
  name in Mosey at all; the struct simply skips them.
- `unicast_options` belongs to **`DataPathState`**, TLV type 12, Debug impl at `0x1e9a64`,
  `debug_struct_field2_finish(f, "DataPathState", "inner", &inner, "unicast_options", &opts)`.
- The name is **public**. Wireshark's dissector has carried `awdl.datastate.unicast_options`
  since version 3.0.0 in February 2019.

**And the evidence points the opposite way to my conclusion.** `DataPathStateInner`'s field set
(`flags, country_code, social_channels, infra_bssid_channel, infra_addr, p2p_addr, umi,
ext_flags, logtrigger_id, rlfc, dfs_proxy_support`) is close to a transliteration of Wireshark's
`hf_awdl_datastate_*` names, including `umi` and `rlfc`. `ElectionParamsV2` mirrors OWL and
Wireshark field order and skips exactly the two dwords the public work marks unknown and
reserved. **That is what an implementation built against SEEMOO's published work looks like.**

My reasoning step, which I did name at the time, was that Rust deduplicates string literals so
only v2-unique names appear in that run of the pool. The premise is false: `master_metric`
appears twice in the pool and `master_addr` three times. Adjacency in a suffix-merged `&str`
pool carries no information about struct membership.

### R2. "TLV 5 is never read by any code" is false.

It is read, in the peer dump path at `0x1e0dc4`, which formats
`"EP top master addr / metric / distance:"` from `value+0x136`, `value+0x12c` and `value+0x13d`.
The agent found it with an `add`-propagating abstract interpretation across all 17,549
functions, which is a better method than my constant-offset scan.

**The correct statement:** the TLV 5 record is parsed, stored, and read only by a diagnostic
formatter. It never reaches the comparator. That is still the substantive point, but "never read
by any code anywhere" was an absolute claim I had not earned.

### R3. There are five mandatory TLV gates, not four. I missed one.

```
0x1e6990  b.eq  0x1e6a30   ; TLV 4  SyncParams absent      -> discard frame
0x1e6998  cbz   0x1e6a30   ; TLV 5  ElectionParams absent  -> discard frame
0x1e69a0  tbz   0x1e6a30   ; TLV 24 ElectionParamsV2 absent -> discard frame   <-- MISSED
0x1e69a8  b.eq  0x1e6a30   ; no channel sequence           -> discard frame
0x1e69b0  cbz   0x1e6a30   ; TLV 7  HtCaps absent          -> discard frame
```

TLV 7 is confirmed genuinely mandatory, and it is HT Capabilities (error string
`"Failed to deserialize HtCaps: "`), not EDR Capabilities as I wrote. The channel sequence has a
fallback derived from TLV 4 at `0x1e6844`; the other four have none.

### R4. "Reordering TLVs cannot change the outcome" is false, and the truth is better.

First-writer-wins on the Option-shaped TLVs is confirmed. But:

1. **TLV 2 is applied, not merged.** Its handler calls `0x1e0458` on the mutable context for
   every occurrence.
2. **A malformed TLV fuses the iterator.** At `0x1f9574` the iterator sets a fused flag, and
   `0x1f94f0` then returns end-of-iteration on every subsequent call. **So placing a malformed
   TLV early suppresses every TLV after it, which can flip the mandatory-TLV gate.**

That second one is a better primitive than the one I had. One malformed byte early in the frame
silently deletes the election record.

### R5. "No broadcast address constant in the binary" is false, and I misreported my own output.

There are **166** occurrences of `ff:ff:ff:ff:ff:ff`. My own tool printed
`FOUND at file offsets 0x3a7e8, ...` and I wrote the opposite into the synthesis document. That
is a straight writing error on top of a search that had worked.

The AWDL BSSID and the Apple OUI really are absent, confirmed far more thoroughly than I managed:
no bytes in either order, no reconstructed `movz`/`movk` immediate, no `cmp`/`and`/`orr`/`eor`
immediate, and not one `mov w?, #0xf2` anywhere.

### R6. MasterScore has five fields, not four.

From the Debug impl at `0x1ec470`: `counter@0x00, metric@0x04, distance_to_top_master@0x08,
submaster_addr@0x0c, top_master_addr@0x12`. I missed the fifth because it is deduplicated from
the v1 name pool.

---

## 2. What survived, and got sharper

**The comparator and its keys: CONFIRMED, by an independent route.** The agent decoded the
Debug field-name arrays rather than following my working, and reached the same four-key order.
It also independently confirmed the correction I made yesterday: the 6-byte memcmp key is
`other_addr`, wire bytes 6..11, and the advertised `master_addr`, wire bytes 0..5, lands at score
offset `0x12` and is never compared.

**Mosey elects a peer its own code has just flagged as not a master: CONFIRMED, airtight.**
No branch out of the log block at `0x1dfaf4..0x1dfb34`; `0x1dfb34` is a `bl` and control falls
into the install path at `0x1dfb38`, which receives the flagged peer in `x0`.

**A genuinely new finding, and the best thing to come out of today.**
Mosey identifies AWDL frames with a libpcap BPF program compiled from the format string
`"wlan addr3 {}"` at `0x31f51`, filled at runtime from a six-byte global at `0x280ae4`.
**That is the whole discriminator.** There is no vendor-category check, no OUI check, no AWDL
type check and no version check anywhere in the binary.

Compare OWL, `src/rx.c`, which checks all four:

```c
valid = af->category == IEEE80211_VENDOR_SPECIFIC &&
        !memcmp(&af->oui, &AWDL_OUI, sizeof(AWDL_OUI)) &&
        af->type == AWDL_TYPE &&
        af->version == AWDL_VERSION_COMPAT;
```

**And no destination-address check exists.** Three independent exhaustive searches: every 6-byte
MAC comparison idiom (172 `orr ..., lsl #32` sites, 31 followed by a register compare), every
`memcmp` with length 6 (40 sites), and every MAC-shaped load pair grouped by function. **No
function in the binary loads a MAC at 802.11 wire offset 4, which is address 1.** So Mosey
accepts unicast action frames.

The string `"Dropping packet with mismatched src address"` turns out to guard the **transmit**
path for data frames off the tun interface, checking the Ethernet source against the daemon's own
interface MAC at `state+0x3ce`. It is not an ingress filter and anyone citing it as one is wrong.

---

## 3. The CVE hypothesis: mostly killed, and replaced by something better

**The hypothesis was: Apple patched, Google reimplemented the unpatched behaviour.**

Stute et al. 2019 §6.3 proposed discarding unicast action frames as the desynchronisation
mitigation, verbatim:

> "Devices can mitigate our desynchronization attack by discarding unicast AFs. Not accepting
> unicast frames is an extremely effective and practical countermeasure..."

**Apple appears not to have adopted it.** Ian Beer, Project Zero, December 2020, working against
**iOS 13.3 and macOS 10.15.2**, a year after CVE-2019-8612 shipped:

> "With some experimentation it turned out that all AWDL frames can also be sent to unicast
> addresses and devices would still parse them."

His entire injection framework depends on it. So "Google reproduces pre-patch behaviour" is not
supported for unicast: **neither vendor discards unicast frames.** SEEMOO's own OWL carries the
comment `(void) dst; /* TODO ignore destination address for now, could be used to mitigate
desynchronization attack */` with the promiscuity filter commented out.

Three corrections to the CVE timeline while we are here. CVE-2019-8612 shipped first on
**25 March 2019** in macOS Mojave 10.14.4, not May. CVE-2019-8567 is a March 2019 issue, not May.
CVE-2018-4368 shipped in iOS 12.1, not 12.1.1. And beware CVE-2019-8564, same component, same
Impact string, different Description and a different researcher.

### But a better version of the instinct emerged, and it is the strongest thread we have

**Equation 15 has no basis in any Apple design document, and it contradicts the standard AWDL
spawned.**

- **Every Apple patent in the family describes one scalar and a MAC tie-break, and no counter.**
  US9473574B2, US10206190B2, US10271293B2, US10003642B2: "master preference value", ties resolved
  by MAC address, IMSI or IMEI. No counter, no sequence number, no freshness value anywhere.
- **NAN, the Wi-Fi Alliance standard derived from AWDL, orders preference first and freshness
  second.** Master Rank is `preference * 2^56 + random_factor * 2^48 + MAC[5..0]`, one 64-bit
  unsigned compare. The freshness value (AMBTT) only breaks a rank tie.
- **Equation 15 inverts that**: freshness (counter) first, preference (metric) on a tie.
- **Equation 15 has no stated derivation.** It appears for the first time in a 2019 attack
  section. MobiCom 2018 §6.1 never mentions a counter at all.
- **MobiCom 2018 is itself internally inconsistent**, naming the v2 TLV and then the v1 TLV two
  paragraphs later for the same quantity.
- **OWL's author annotated the election loop `/* probably not fully correct */`.**
- **Beer's published TLV dispatch table lists `IO80211AWDLPeer::parseAwdlElectionParamsV1` for
  TLV 5 and no handler at all for TLV 24.** Suggestive but not conclusive, because he states some
  TLVs are extracted before the loop via `getTlvPtrForType` and never enumerates which.
- **Nobody has measured AWDL master election on any Apple device newer than iOS 11.** The 2018
  and 2019 experiments both used a MacBook Pro on macOS 10.13 and an iPhone 8.

**So our five runs on a 2026 iPad, metric-determined 5 of 5, are the only public measurement of
this behaviour in eight years, and they agree with Apple's own patents and with NAN, and
disagree with the one equation everybody cites.**

That reframes the paper. It is not "Apple patched and Google did not". It is: **the only formal
statement of AWDL's election rule in the literature has no derivation, contradicts the vendor's
patents and the derived standard, and is contradicted by measurement on current hardware. Google
implemented it faithfully. Apple appears never to have behaved that way.**

---

## 4. The vendor assurances are thinner than reported, including by me

**The NetSPI report is nine pages, not two, and its security analysis is three sentences.**
Structure: cover, contents, objectives, scope and findings summary, methodology table, CVSS
boilerplate, one paragraph of analysis plus one finding, then two pages of raw `adb logcat`.

Its scope statement, in full, is:

> "The scope of this engagement was limited to Google's implementation of Quick Share and risks
> relevant to the use of the application from supported devices when transmitting and receiving
> information. All other applications and servers were out of scope."

**Correction to my own wording:** the scope does not *exclude* the link layer, it is *silent* on
it. And NetSPI expressly carves out "the known weaknesses inherent to the underlying protocol"
without naming a single one. Term search of the full text: `AWDL` appears once, only inside a
logcat line as the interface token `awdl0`; `master election`, `synchronisation`, `TLV`,
`action frame`, `802.11`, `Wi-Fi` and `wireless` are all absent.

**The finding has no CVE, no issue tracker ID, no bounty and no bulletin entry**, only NetSPI's
internal ID 3574602898, and the report does not say which build fixed it.

**The tension is Google's, not NetSPI's.** NetSPI wrote "the process of file exchange is notably
stronger, as it doesn't leak any information". Google dropped the qualifier and published "the
interoperability between Quick Share and AirDrop is secure ... and does not leak any
information", in a post that does not mention that the same assessment found image thumbnails and
SHA-256 hashes of phone numbers and email addresses in the device log.

**On the third-party expert perspective Google cites: Google never claimed a review was performed.**
The verbatim framing is:

> "we also sought expert third-party perspective on our approach from Dan Boneh"

and his quotation is about a design choice:

> "Google's work on this feature, including the use of memory safe Rust for the core
> communications layer, is a strong example of how to build secure interoperability..."

No report, no scope, no methodology, no dates. Google reserves "deep technical audit" for NetSPI.
The "independent architectural review" framing comes from press coverage, not from Google, so there
is no such review on the record. The cited academic page was down for maintenance when checked and
the check has not been repeated.

---

## 5. The scoop risk is real and unresolved

Almon, Krause, **Oliver** Fietze (not Fritz), Hollick, MobiWac '21. **Full text not obtained.**
Closed access, no arXiv, no thesis, ACM DL blocked, TUbiblio behind an anti-bot wall, owlink.org
lapsed to a domain-sale page.

From the verbatim abstract, they own two things outright:
- **Leader election hijack in a NAN-family protocol**: "any malicious node can manipulate the
  Anchor Master Selection to become the Anchor Master."
- **Unicast desynchronisation**: "a malicious Anchor Master can desynchronize individual nodes by
  sending synchronization beacons as unicast."

**What they structurally cannot own:** NAN has no versioned election records. Its entire
attribute space contains one `MASTER_INDICATION_ATTRIBUTE = 0x00` and one
`CLUSTER_ATTRIBUTE = 0x01`. The v1 versus v2 question is AWDL-only.

Two of the four questions that decide the novelty of this work cannot be settled without the body
of that paper, which has not been obtained.

---

## 6. Where the paper actually stands now

**Dead:** the `unicast_options` finding; "TLV 5 never read"; "reordering is harmless"; "Google
reimplemented pre-patch unicast behaviour"; and any suggestion that Google holds non-public
protocol knowledge.

**Alive and proven from the binary:** the four-key comparator with no sanity check on the
counter; five mandatory TLVs, three of which have no bearing on the election; a malformed TLV
fusing the iterator and silently deleting everything after it; frame identification by BPF on
address 3 alone, with no category, OUI, type or version check; no destination-address check at
all; and a peer elected after the code has flagged it as not claiming to be a master.

**Alive and now much better supported:** Equation 15 is an unsourced 2019 inference that
contradicts Apple's patents and the NAN standard, and no one has measured Apple's election since
iOS 11.

**The experiments have not changed.** Drop TLV 7 and see whether the iPad still adopts. Make TLV 5
and TLV 24 disagree. Put a malformed TLV early. Unicast a frame to each device. All four are one
template and one capture.
