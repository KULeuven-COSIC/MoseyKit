# Analysis notes: the managed-code and native reverse engineering

## What these documents are

Thirteen working notes written while the binaries were being read, covering the
managed-code half of Mosey (the shipped application packages) and the native
half (`mosey_server`, `libmosey_daemon_ffi.so` and
`liblivephoto_puller_jni.so`). They are the analysis that the tooling in the
directory above was written to check.

**They are working notes, not finished prose.** They were written during the
study, for the authors, at the moment each question was being worked on. They
argue with themselves, they change their minds, they carry hypotheses that were
later killed, and several of them open by retracting something the same author
wrote a day earlier. That is what a laboratory notebook looks like and it is why
they are worth shipping.

They are included so that a reader can follow how a conclusion was reached, not
only what the conclusion was. **Where a note disagrees with the paper, the paper
is the later statement and the paper governs.** Where a note recorded an open
question that was later settled, an editor's note in square brackets says so at
the point where the question is raised. Nothing has been silently promoted from
hypothesis to finding, and no wrong turning has been deleted.

## What was changed before publication

- **Anonymity.** Personal names, the institution and the research group are
  replaced by the same pseudonyms used throughout the shipped evidence: `the
  study lead`, `Operator-2`, `Operator-3`, `the study group`, `Study-Pixel-9a`,
  `Study-MacBook-Pro`, `STUDY-WLAN-5G`, `<STUDY_ROOT>` for a home directory, and
  `XA` for the study's country code. See [`../../docs/VERIFICATION.md`](../../docs/VERIFICATION.md).
- **Cross-session chatter.** These notes were written to be read by other
  working sessions and address them in the second person. Those sentences are
  rewritten as plain technical statements, and paragraphs that were purely about
  who would do what next are removed.
- **Nothing else.** Every obfuscated class and method name, instruction offset,
  byte layout, count, digest and address of the analysed binary is exactly as it
  was written. Those are the findings.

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
| [`static-analysis-notebook.md`](static-analysis-notebook.md) | The main notebook, ten working sessions: the accept-all trust manager, the endpoint router, path traversal, the DVZip inflater, the TLV and embedded-mDNS parsers, the peer-table surface, the app-to-daemon control surface, the election comparator, the eviction threshold, the country-to-channel table, and the version drift between builds 20065 and 27391. Carries its own retraction log. | S4.2 to S4.4, S5, S6.1, App. F |
| [`static-and-binary-analysis-findings.md`](static-and-binary-analysis-findings.md) | The first structured write-up of the static analysis: authentication model, the absent Apple identity layer, the RSSI gate, the permission and privilege surface, and what was missing from the artefact set at that point. | S4, S5, App. F |
| [`consolidated-project-notebook.md`](consolidated-project-notebook.md) | The early consolidated notebook, written for a protocol-security reader rather than a reverse engineer. States each finding as a security property, the adversary needed to break it, and what breaks it. Findings F-1 to F-8 plus the negative results. | S4, S5, App. F |
| [`findings-register.md`](findings-register.md) | The strict findings register, with every entry labelled PROVEN, MEASURED, INFERRED, UNRESOLVED or REFUTED, and stating its own weakest point. Includes the superseded and retracted entries in full. | S4, S5, S6 |
| [`findings-register-corrections.md`](findings-register-corrections.md) | Three corrections to the register, re-derived from the raw artefacts. One of them changes a headline result: the injector advanced the election counter on every transmitted frame, so an experiment analysed as an "equal counter" condition was nothing of the kind. | S6, methodology |
| [`reaudit-1-inventory-and-application-layer.md`](reaudit-1-inventory-and-application-layer.md) | Re-audit pass 1: complete inventory of the artefact set with digests, the privileged and default permission manifests, and the application layer as far as it went. Lists what had not been read, by name. | S4.1, S4.2, App. A |
| [`reaudit-1-2-closed.md`](reaudit-1-2-closed.md) | Closes pass 1 and 2. Every artefact previously marked never read is opened, with the coverage achieved and the method stated. Opens by correcting the author's own unsound branch-offset arithmetic. | S4.2, App. F |
| [`reaudit-3-daemon-and-native-binaries.md`](reaudit-3-daemon-and-native-binaries.md) | Re-audit pass 3: the daemon and the native binaries. Recovers the election comparator as a 29-instruction leaf and reads it in full, having previously looked in the wrong function. | S4.3, S6.1 |
| [`reaudit-4-device-evidence.md`](reaudit-4-device-evidence.md) | Re-audit pass 4: every archive, log and capture opened and analysed, with the parser written for the pass described so each number can be reproduced or contradicted. | S4.4, S6 |
| [`reaudit-5-document-crosscheck.md`](reaudit-5-document-crosscheck.md) | Re-audit pass 5: every mechanically checkable assertion in the project's own documents resolved against the binaries and captures. Addresses against recovered function boundaries, identifiers against both builds, instruction counts, load-bearing constants. | S4, methodology |
| [`reaudit-6-native-deep-dive.md`](reaudit-6-native-deep-dive.md) | Re-audit pass 6: the two binaries nobody had disassembled. `mosey_server` and its AIDL boundary, and `liblivephoto_puller_jni.so`. | S4.3, App. F |
| [`upload-authorisation-and-consent-lifecycle.md`](upload-authorisation-and-consent-lifecycle.md) | Reads `Lble;->c` end to end, 367 instructions, and refutes the hypothesis that an Upload is authorised by a bare map lookup. Also the complete lifecycle of the consent record, and four precision points on what may and may not be claimed. | S5.1, S5.2 |
| [`adversarial-recheck-of-binary-claims.md`](adversarial-recheck-of-binary-claims.md) | Seven adversarial re-verifications instructed to falsify rather than confirm. Six claims broke, including the one the author had called the sharpest finding of the day. Records what survived and got sharper. | S4.3, S6, methodology |

## Reading order

For a reviewer with an hour, `findings-register.md` first: it states every claim
with its evidence class and its weakest point. Then
`adversarial-recheck-of-binary-claims.md`, which is the best single view of what
the project got wrong and how it was caught. `static-analysis-notebook.md` is
the long one and is best read against a specific question.
