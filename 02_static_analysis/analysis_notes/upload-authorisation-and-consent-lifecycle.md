# Upload authorisation, the consent record, and four precision points

8 August 2026. Every claim below is read from build 27391 bytecode or measured from a capture in
this folder. Where a reasoning step is taken, the step is named.

**Headline: Q-A is refuted, and §1.11 as written is wrong.** The bad news is at the top, because
an earlier contribution statement had been built on that error.

---

## Q-A. Is `/Upload` bound to the connection that carried `/Ask`? REFUTED as a break, and §1.11 must be corrected

### What the hypothesis assumed

That the `Lbpy;` map lookup is the *only* thing authorising an Upload, so a second connection
presenting the same key would be authorised.

### What the code actually does

Full body of `Lble;->c(Ljava/net/InetSocketAddress; Lebg; Lbli; Lcwh;)V`, 367 instructions,
read end to end. Parameters: the remote socket address, the request body as an okio source, a
response sink, and the HTTP **request** object (`Lcwh;`, immediately cast to `Lcwj;`, from which
only `->n Lcvd;`, the header collection, is ever read).

Authorisation is a **conjunction of four things**, not one lookup:

1. **A key, of one of two types.** If the request carries a `TransferID` header, the key is
   `Lbpz;`, whose `toString` is `DvzipTransferId(transferId=...)`, constructed from that
   sender-supplied string. If it does not, and the content type is `application/x-cpio` or
   `application/zip`, the key is `Lbpy;`, constructed from the remote address. Otherwise the
   request is rejected with `TransferID is missing.` and HTTP 400.
2. **An explicit address equality check**, present in *both* of the two iteration paths
   (`Lcyp;->n()` selects between them). Instructions 105 and 141:
   `iget-object v5, v5, Lbpv;->b Ljava/net/InetSocketAddress;` followed by
   `Ldfm;->f(v5, v0)`, that is, `equals` between the address **stored when the Ask was
   accepted** and the address **of the connection now carrying the Upload**. If no entry
   matches both the identity and the address, the request is rejected with
   `Share target entry is missing.` and HTTP 500.
3. **An atomic, one-shot state transition.**
   `Lbrl;->d().replace(key, Lbqb;->b, Lbqb;->c)`. The enum `Lbqb;` is
   `{a=NOT_ACCEPTED, b=ACCEPTED, c=IN_PROGRESS}`. The entry must be exactly in **ACCEPTED**. If
   `replace` returns false the entry is **removed** and the request rejected with
   `Failed receiving files. %s was not accepted`. A second Upload therefore finds IN_PROGRESS
   and fails.
4. **Two further state checks**: `TransferMetadata->a` must equal 1005, else
   `Failed receiving files. Transfer not in progress`; and `Lbpr;->d` must be null, else
   `Failed receiving files. Transfer already in progress`.

### The detail that decides it

The stored address is not an address, it is an address **and port**. Traced to source:

```
Lctn;->c(...)   ServerSocketChannel.accept()
                SocketChannel.socket()
                Socket.getRemoteSocketAddress()        <- includes the ephemeral source port
                check-cast Ljava/net/InetSocketAddress;
                Lcta;->d(SocketChannel, InetSocketAddress)   -> stored in Lcta;->a
```

`java.net.InetSocketAddress.equals` compares address **and** port. Ephemeral source ports
differ between TCP connections. **So requiring stored-address equality is, in normal operation,
a de facto same-connection requirement.** An Upload arriving on a different TCP connection has a
different source port, fails the lookup, and is rejected.

### Verdict

**The hypothesis is dead and should be dropped.** Mosey's Upload is not authorised
by a bare lookup on a forgeable key. It is authorised by (identity key) AND (socket address and
port equality against the accepted Ask) AND (an atomic one-shot ACCEPTED → IN_PROGRESS
transition). That is not weaker than requiring the same TLS session in any way I can
demonstrate.

### What survives, stated conservatively

One difference of *mechanism* remains, and it is real but I would not build a paper on it. The
connection object `Lcta;` is **in hand at the dispatch site** and carries the `SocketChannel`
and the `SelectionKey`; `Lble;->a` extracts only `Lcta;->a`, the address value, and passes that
down. So mosey authorises on **value equality over an observable tuple** where Apple authorises
on **possession of a session object**. Whether that difference is exploitable reduces to
whether an attacker can complete a TCP handshake from a chosen link-local address and a chosen
source port on an AWDL link. That is an experiment, not a static question, it is not cheap, and
it is **irrelevant to the evil twin**, where the user consents to the attacker's own device and
the attacker's own Upload matches trivially.

### The correction §1.11 needs

As written it says the consent record is "keyed by" the address and implies the lookup is the
only authorisation. Both are wrong. It understates the check in three ways and misdescribes the
key. It has been rewritten in the register, and the contribution statement built on it was
withdrawn.

---

## Q-B. What removes the consent entry, and when? No simpler attack here either

Complete lifecycle, from every method that touches `Lbrl;->d()`:

| method | operation | meaning |
|---|---|---|
| `Lbqv;->c` (Ask handler) | `putIfAbsent` | entry created on Ask. `TransferId %s already in use. Rejecting incoming transfer.` if one exists |
| `Lbqi;->a` | `replace` | the **user-accept** path. `Pending %s not found. Cannot accept incoming transfer.`, then `ASK response status: 200` |
| `Lble;->c` (Upload handler) | `replace(k, ACCEPTED, IN_PROGRESS)`, else `remove` | one-shot authorisation |
| `Lbqv;->b(InetSocketAddress)` | `remove` | cancel on the Ask side |
| `Lble;->b(InetSocketAddress)` | `remove` | cancel on the Upload side. `Transfer is already cancelling.` |
| `Lbrl;->i(...)` | `remove` | completion. `TransferId %s was not transferring` |
| `Lbrl;->j`, `Lbrl;->p` | `clear()` | shutdown |

**The specific worry, that an entry survives an aborted transfer and a later connection reuses
an ephemeral port to inherit consent, does not hold.** Abort removes the entry on both sides,
and a failed `replace` removes it too.

**One residue, low value.** An entry that reaches ACCEPTED and is never uploaded against appears
to persist until cancel or shutdown; I found no timeout on this map. Exploiting it would still
require the exact 4-tuple. Worth one sentence in the register, not in the paper.

---

## The election number: one sentence, one population

1. **Does `ELECTION_FINAL`'s 18-comparison corpus include Task C_1? No.** It was built from
   full logs only: Task B, TaskC_3 runs 1 to 4, TaskC_3 60 s, and the 7 August run. Task C_1 and
   Task C_2 are filtered extracts containing election lines only, so they cannot be tested for
   eviction and were excluded by construction.
2. **Where did the three Task C_1 violations go?** Outside the corpus entirely. They are neither
   among the 13 nor among the 5. They remain unresolved and untestable in a filtered log. The
   paper should not mention them; the register should keep them as a known limitation.
3. **The sentence, with its population:**

   > Across all elections in the full logs we retain, and counting only the 18 events that are
   > comparisons between two live candidates rather than initialisation or eviction, mosey
   > adopted the claim with the greater `(counter, metric)` lexicographically in 13 of 13 cases
   > where both claims were heard directly. The documented rule that the largest metric wins
   > holds in 3 of those 13. The remaining 5 comparisons involve a claim heard second hand and
   > are not characterised.

4. **§1.5b has been rewritten to point at `ELECTION_FINAL` as the authoritative count**, so the
   register stays authoritative without carrying a second population.

---

## Divergences D1 to D7

| # | Resolution | Action taken |
|---|---|---|
| D1 | Upheld, and this is the worst of the seven. `pillar1` session 8 still carries the refuted "no admission control" as a heading, as the "accurate claim", and in its queue | **Fixed.** Session 8 now opens with a superseding notice pointing at `ELECTION_FINAL` |
| D2 | Correct. F-5 is a work asymmetry with no measured rate | **Flagged in this document.** The two notebooks are historical records; the register §1.3 governs. The notebooks' F-5 text is not retro-edited; a pointer is added instead |
| D3 | **Neither figure is right, and it is not a constant.** Measured across five captures: 0.362, 0.119, 0.327, 0.508 and 0.328 increments per second. The correct statement is **"between roughly 0.1 and 0.5 increments per second, median about 0.33, measured over five captures"**. The derived claim is unaffected: at 0.33 per second a 32-bit counter takes over four centuries to reach, so a single large value wins indefinitely either way | **Measured today.** The range supersedes both earlier figures |
| D4 | `pillar1` session 6 is right, the project notebook §5.2 is stale. The eviction threshold is 96 × `aw_period` = 1.5729 s, so 300 ms injection has a fivefold margin and 112 ms is unnecessary | Use session 6. The 112 ms figure predates the derivation |
| D5 | `ADJUDICATION` Verdict 4 is right: `mosey.rc` contains `capabilities NET_ADMIN NET_RAW` verbatim. The correct wording is *configured* capabilities, not observed, until `/proc/<pid>/status` `CapEff` has been captured | Recorded; the wording is corrected wherever the claim appears |
| D6 | The register is right. Cell 2 carried 1596 to 1637 across the run because the injector was incrementing; "1581 vs 1681" is the value at the moment of launch only | Minor. Register governs |
| D7 | Correct, the log stops at 5. Entries 6 and 7 exist only in the two 7 August documents | **Fixed.** The log now carries all seven |

---

## Precision points P1 to P4

**P1, "listed in the share sheet". The objection is right and the earlier wording was sloppy.** The evidence is a
`ShareTarget` object being constructed in a log line. Whether it was rendered is a separate
question and the step is an inference of exactly the kind in our retraction log. **The safer
wording is the one to use.** The claim that carries the argument is that the fabricated peer was
entered as a `ShareTarget` of type `TABLET` and that the Pixel repeatedly attempted `/Discover`
against its link-local address, which is fully sufficient. A screenshot would make it PROVEN and
is worth ten minutes during any run.

**P2, which string the prompt renders.** Not yet established and I am not going to guess. It is
a static question on the consent-prompt path and I have put it in the plan as a desk item. Note
the dex string `Discovery result for %s does not match, stopping` sits in `Lbtn;->a` and
`Lbtn;->c`, which are the **sender-side** discovery loops, so the notebook's Q8 placement is
right and it is not a receiver-side consistency check.

**P3, `advertisePlaintextDeviceName`.** Its shipped default is not established. Until it is, the
"broadcast in clear" claim should rest on what we observed on air, which is direct: `dnm=iPad`
appears in plaintext in our own captures. That is stronger evidence than a flag default anyway.

**P4, the 10-minute window.** Precision matters here. Google's mode
statement bounds the **iOS** side. Our two core findings concern the **Android receiver**, whose
visibility is governed by Quick Share, not by AirDrop's Everyone-for-10-minutes. State which
side is exposed, for how long, and under whose visibility model, in the threat model section.

**The CISPA arXiv identifier.** I cannot verify `2606.26967` from anything in this folder. The
PDF carries no arXiv stamp, unlike the Stute PDF. **Treat it as unverified and do not cite it
until someone has the record in front of them.** Cite the paper by title, authors and venue, and
resolve the identifier before submission.

---

## The outstanding experiments, and the procedure for each

Item 1, `/Upload` connection binding, is desk work and is closed above with a negative result.
Item 5, the clean-frame control, is not desk work: it is an injection run and needs the radio,
though not *new* radio. The remaining items and what each needs:

| # | Item | Kind |
|---|---|---|
| 1 | `/Upload` connection binding | desk, **closed, negative** |
| 2 | Evil twin | new hardware, a MediaTek adapter |
| 3 | What does a current Apple device do | **existing hardware** |
| 4 | Relay | new hardware, aspirational |
| 5 | Clean-frame control | **existing hardware** |
| 6 | Denial of service A/B | existing hardware |
| 7 | RF isolation | procurement, and it gates everything ethically |

Item 3 is the objection most likely to sink the work and it is one experiment on hardware
already held, so it comes first, then 5, then 2, then 6, then 4.

### Item 3, in full, because it is now first

**The insight that makes it cheap: we do not need to instrument the iPad at all.** The iPad
broadcasts its own Election Parameters v2 TLV continuously. If it adopts our fabricated master,
its advertised master address changes to our address, in the clear, in the monitor capture we
are already taking. So the experiment is the one we have already run, with the analysis pointed
at the capture instead of at logcat.

**Prerequisites, and one of them is not obvious.** Existing Realtek adapter in monitor mode on
channel 44. iPad with the AirDrop sheet open.

**Turn the Pixel off, or disable Quick Share on it, for the whole of item 3.** I built the
analysis into the script, ran it against the 7 August capture as a test, and it reported a
"third-party device" adopting our master. That device was almost certainly the Pixel under an
earlier rotated address, from before the log capture started. This is retraction 3 happening
again inside a tool I had just written. Two defences are now in place: the script excludes every
address the daemon announced in a `Starting mosey0 at` line, and this procedure removes the
victim from the room entirely. **With the Pixel absent, any device that adopts our fabricated
master is an Apple device, and the result is unambiguous.**

If the Pixel must stay on for some reason, then start `adb logcat` **before** the sniffer rather
than after, so that every `Starting mosey0 at` line in the listening window is captured, and
treat any address not in that set with suspicion rather than as a third party.

**Procedure.** Two conditions, thirty seconds each, exactly the A and B of
`election_rule_experiment.py`: counter above with metric far below, then counter below with
metric far above. Fixed counters. Continuous transmission. Three repeats of each condition, so
six runs, roughly twenty minutes.

**What to capture.** The pcapng, and the adb log too if the Pixel is present, purely so the
script can exclude the victim's own addresses. With the Pixel off, the pcapng alone suffices.

**What the output looks like.** For each thirty-second window, the iPad's advertised
`ElectionParamsV2.master_addr` over time. Either it changes to `02:02:02:02:02:02` or it does
not.

**What refutes what.**

- If the iPad **never** adopts our master in either condition: Apple's implementation rejects
  the claim outright, our finding is squarely a divergence in Google's reimplementation, W3
  dies, and this is the good outcome for the paper.
- If the iPad adopts in condition A but not B: **Apple also orders by counter.** Our result
  becomes a correction to prior work's account of AWDL v3 rather than a divergence introduced by
  the reimplementation. That is publishable but much less, and it sits in Stute's territory.
  This is the outcome that would hurt, and it is why the experiment must be run before the paper
  is framed.
- If the iPad adopts in B but not A: Apple orders by metric as documented, Google by counter.
  **This is the result that makes C3 a genuine finding about what mandated reimplementation
  produces**, and it is the best outcome available.
- If the iPad adopts in both: something other than these fields decides on Apple's side, and we
  characterise nothing without more work.

**Done.** `election_rule_experiment.py` now decodes every sender's advertised master address
over time, excludes the victim's announced addresses, and prints the item-3 verdict itself. It
runs automatically at the end of a live run and can also be pointed at an existing pcapng.

### Item 5, clean-frame control

Same session as item 3. One change: strip the last four bytes of the template before injecting,
which removes the stale frame check sequence carried as payload. Rerun condition A once. Success
criterion: the phone elects us **and** the daemon logs no `TLV parse error` during the window.
If the election still succeeds with zero parse errors, W4 dies. If it fails, that is itself a
finding and a much more interesting one.

### Item 2, evil twin, with the new adapter

**Prerequisites.** MediaTek adapter, `iw dev … set monitor active` succeeding, a listener bound
to the AirDrop port on the link-local address we advertise, RF isolation settled.

**Procedure.** Advertise as a device with a chosen name. Let the Pixel discover and `/Discover`
us, which §1.8 shows it already does unprompted. Answer `/Discover` with a plausible response,
answer `/Ask` with the file metadata, and see whether the user prompt appears and whether an
accepted transfer results in `/Upload` reaching us.

**What refutes it.** If the Pixel refuses to complete TLS, or refuses the Ask, or the prompt
never appears, record exactly which step failed. A negative here is still a result, because it
would mean something authenticates that we have not found.

### Item 6, denial of service A/B

Sixty seconds injecting against sixty seconds not, someone actively sending a photo each way in
both halves, timestamps written down, three repeats. Full daemon log, not a grep. This is the
lowest-value of the hardware items now, because it may well produce a clean negative, but a
clean negative is publishable and closes an open question in the register.

---

## Where this leaves the register

Item 1 came back negative, so the `/Upload` question is a description of the authorisation
mechanism rather than a break, and the remaining value sits in item 3 and the evil twin. Nothing
else in the register moved.

[Editor's note, August 2026: item 3 was run and a 2026 iPad does adopt a fabricated master, with the
side-by-side comparison in `03_election/analysis_notes/`; item 2 was completed over ordinary Wi-Fi
rather than over the radio and became the peer-substitution attack of Section 7; items 4 and 6 were
never run, and neither the relay nor the denial-of-service arm is claimed in the paper.]
