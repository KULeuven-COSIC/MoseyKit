# Analysis notes: the master election and the injected frames

## What these documents are

Twelve working notes covering the AWDL master election: how the election records
are laid out, how a captured frame was turned into an injectable variant, what
the recovered comparator does, and what each injection session actually measured.
They are the analysis behind the injector and session driver in the directory
above.

**They are working notes, not finished prose.** They were written during the
study, for the authors, at the moment each question was being worked on. The
election is the part of this work whose interpretation changed most often, and
these notes show that happening: a rule declared non-deterministic and then
recovered exactly, a divergence claimed, retracted, and then re-established from
the raw bytes of two independent captures, and a framing about departure from the
published specification that was withdrawn once the specification was read
properly.

They are included so that a reader can follow how a conclusion was reached, not
only what the conclusion was. **Where a note disagrees with the paper, the paper
is the later statement and the paper governs.** Where a note recorded an open
question or a hypothesis that was later settled, an editor's note in square
brackets says so at the point where it is raised. Nothing has been silently
promoted from hypothesis to finding, and no wrong turning has been deleted:
`result-variant-matrix-retracted.md` is kept precisely because its central
conclusion was wrong.

## What was changed before publication

- **Anonymity.** Personal names, the institution and the research group are
  replaced by the same pseudonyms used throughout the shipped evidence: `the
  study lead`, `Operator-2`, `the study group`, `Study-Pixel-9a`,
  `STUDY-WLAN-5G`, `<STUDY_ROOT>` for a home directory, and `XA` for the study's
  country code. See [`../../docs/VERIFICATION.md`](../../docs/VERIFICATION.md).
- **Cross-session chatter.** These notes were written to be read by other
  working sessions and address them in the second person. Those sentences are
  rewritten as plain technical statements, and paragraphs that were purely about
  who would do what next are removed.
- **Nothing else.** Every TLV offset, field width, frame length, instruction
  address, frame count and link-layer address is exactly as it was written.
  Those are the findings.

Original filenames are recorded in [`MAPPING.txt`](MAPPING.txt).

## Cross-references between notes

The notes refer to each other by their original filenames, as they did when they
were written: `FINDINGS_CLEAN_7AUG.md`, `REAUDIT_PART3_DAEMON.md`,
`pillar1_analysis_notebook.md` and so on. [`MAPPING.txt`](MAPPING.txt) resolves
each of those to the file in this package. A handful of references point at
documents that are **not** in this package, because they were about writing the
paper rather than about the target and were excluded: the handovers between
working sessions, the hostile-review rehearsals, the contribution statement, the
framing corrections, the thesis rebuilds and the status notes. Those references
are left as they were written rather than removed, so that the record of what
each note was responding to stays intact.

## The documents

| file | what it covers | paper section |
|---|---|---|
| [`rebuilding-an-election-frame.md`](rebuilding-an-election-frame.md) | The method: take a real frame off the air, change the handful of bytes under test, send it back. Full confirmed layout of TLV 24 and TLV 5, how each offset was confirmed, the five-peer coherence check, a minimal injector, and the four-cell sweep design. | S6.1, S6.2, App. B |
| [`election-rule-recovered.md`](election-rule-recovered.md) | The ordering rule, settled: counter first, metric as tie-break, over 13 comparisons between directly-heard claims with no exceptions. Opens by superseding an earlier pass that had declared the behaviour non-deterministic, and names the error that caused it. | S6.1, App. B |
| [`adjudication-of-election-corrections.md`](adjudication-of-election-corrections.md) | Verdicts on four disputed corrections to the election findings, each re-derived independently from the raw artefacts. Verdict 1 upholds a correction that falsifies an earlier headline. | S6.1, methodology |
| [`side-by-side-election-divergence.md`](side-by-side-election-divergence.md) | Mosey and a shipping Apple device given frames identical apart from two integers, deciding oppositely. Six independent checks, two matched pairs isolating the metric, and a run-order confound closed with five arguments, four of them measurements. | S6, App. B |
| [`election-record-precedence.md`](election-record-precedence.md) | Two election records in one frame, and a mechanism for the divergence: what the four 2019 CVEs actually changed, how the daemon's TLV dispatch treats the two records, and the one experiment that would confirm or kill it. | S6.1, S6.5 |
| [`election-semantics-and-owl-lineage.md`](election-semantics-and-owl-lineage.md) | Whether Mosey's election semantics were derived from Apple or from the published academic implementation. Tests the hypothesis that Apple supplied an older AWDL implementation, and records the evidence against derivation as carefully as the evidence for a semantic match. | S6, S9 |
| [`channel-and-regulatory-domain.md`](channel-and-regulatory-domain.md) | How the handset's country code is obtained and what it selects: the log chain from driver to sharing channel, the 263-entry country table, and the measured contrast between Apple keeping a 2.4 GHz fallback in every frame and Mosey holding exactly one channel. | S8.3, App. C |
| [`injection-session-and-the-fcs-defect.md`](injection-session-and-the-fcs-defect.md) | The first injection session, `session_20260810_111910`, which transmitted almost nothing. The cause was in the analysis tooling: the TLV walker read the frame check sequence as protocol data. Proved twice, independently. A wrong turning, kept. **Note that this is not one of the five sessions stored under `../results/injection_sessions/`**, which are later the same day and the day after, and it must not be read as a statement about them. | S6.2, methodology |
| [`result-first-measured-divergence.md`](result-first-measured-divergence.md) | The first session in which the two stacks disagreed on the same input, with both disagreements traced to bytes, and both alternative explanations named rather than dismissed. | S6.3, S6.4 |
| [`result-variant-matrix-retracted.md`](result-variant-matrix-retracted.md) | **Retracted in full**, with the retraction at the top. Concluded that both platforms obeyed the forged claim and that the binary analysis was therefore contradicted. The error was not separating a device naming the forged address from a device having heard it directly, which the hop count distinguishes. | S6.3, methodology |
| [`result-divergence-settled.md`](result-divergence-settled.md) | Settles the contradiction between the two documents above, by re-deriving the hop counts from both captures with a decoder written from scratch. The divergence is real; one document had misread one capture. | S6.3 |
| [`result-election-variants-v6-v10-v11.md`](result-election-variants-v6-v10-v11.md) | The variant campaign: V6, a one-byte relabel of the same 1,033-byte frame, refused 186 times out of 186, and V10 and V11, in which either election record alone determines the outcome. Also the bystander-attribution question, and why it could not be answered by metric. | S6.3, S6.5, Ethics |

## Reading order

`rebuilding-an-election-frame.md` for the frame layout, then
`election-rule-recovered.md` for the ordering, then the three result notes on the
divergence in date order: `result-first-measured-divergence.md`,
`result-variant-matrix-retracted.md`, `result-divergence-settled.md`. Those three
read together are the clearest record in the package of a claim being made,
withdrawn and then re-established from raw data.
