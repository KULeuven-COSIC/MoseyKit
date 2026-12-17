# Analysis notes: the attack paths, and the run-by-run record

## What these documents are

Fourteen working notes covering the attack side of the study: which attack paths
were considered and what became of each, the apparatus and the standing results
ledger, and one note per experimental session recording what that session
actually produced. They are the analysis behind the attack client and the
end-to-end chain in the directory above.

**They are working notes, not finished prose.** They were written during the
study, for the authors, in the hours after each run. Most of them are structured
around four questions the study asked of every experiment: what were we trying to
find out, what actually happened, was it positive or negative or nothing, and
does it help the paper. Several of them report that a week of results meant
nothing because of a defect in the study's own instruments, and one reports that
the transmitter had been silent for two days without anybody noticing.

They are included so that a reader can follow how a conclusion was reached, not
only what the conclusion was. **Where a note disagrees with the paper, the paper
is the later statement and the paper governs.** Where a note recorded an open
question that was later settled, an editor's note in square brackets says so at
the point where the question is raised. Nothing has been silently promoted from
hypothesis to finding, and no wrong turning has been deleted. Two lines that
these notes worked on at length, the head-of-line-blocking denial of service and
the tracking result, were cut from the paper; the notes that record them are kept
here because a reader is entitled to see what did not survive.

## What was changed before publication

- **Anonymity.** Personal names, the institution and the research group are
  replaced by the same pseudonyms used throughout the shipped evidence: `the
  study lead`, `Operator-2`, `the study group`, `Study-Pixel-9a`,
  `Study-MacBook-Pro`, `STUDY-WLAN-5G`, `<STUDY_ROOT>` for a home directory, and
  `XA` for the study's country code. The iPad's retail part number is withheld
  because its suffix names the sales region. See
  [`../../docs/VERIFICATION.md`](../../docs/VERIFICATION.md).
- **Cross-session chatter.** These notes were written to be read by other
  working sessions and address them in the second person. Those sentences are
  rewritten as plain technical statements, and paragraphs that were purely about
  who would do what next are removed.
- **Nothing else.** Every port number, byte count, timing, address, digest and
  log line is exactly as it was written. Those are the findings.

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
| [`attack-path-scoreboard.md`](attack-path-scoreboard.md) | Ten candidate attack paths, each built into its strongest constructible form and then given the experiment that would kill it and an honest probability. Three of the ten conclude that the attack is dead. | S7, S9 |
| [`apparatus-and-results-notebook.md`](apparatus-and-results-notebook.md) | The consolidated notebook for the attack phase: full apparatus, protocol facts, the inbound request path from decompiled code, why Contacts Only and auto-accept are closed, the standing results ledger, two retractions, the instrumented diagnosis of four failed chain runs, and the two sessions in which the complete chain succeeded. | S5, S7.1 to S7.6, App. A |
| [`test-inventory.md`](test-inventory.md) | Every test in the study, what question it asks, and whether it is settled or open, with what would close each open one. | S7, S8 |
| [`address-family-experiment.md`](address-family-experiment.md) | The procedure that settled which of the handset's own addresses the receive endpoint answers on, and why the first eight deliveries were all IPv4 (a flag in the study's own script, not a property of the handset). | S7.5 |
| [`result-ephemeral-listener.md`](result-ephemeral-listener.md) | Five runs establishing that the listening socket is not permanently open: found, gone, absent for eleven minutes, then back on a different port the instant a transfer was attempted. Negative for the attack as then conceived, positive for the science. | S7.1, S7.2 |
| [`result-head-of-line-blocking.md`](result-head-of-line-blocking.md) | The load experiment. The tool printed `head-of-line signature CONFIRMED` and the verdict was wrong. What survives is a well-evidenced throughput limit on a single saturated thread, and not a denial of service. Not claimed in the paper. | not claimed |
| [`result-four-experiments.md`](result-four-experiments.md) | Four experiments in one day: the exposure window, tracking, the variant matrix and the outbound direction. Two produced publishable findings, two produced nothing because of defects in the analysis scripts. | S7.1, S7.2, App. A |
| [`result-tracking-reanalysis.md`](result-tracking-reanalysis.md) | The tracking re-analysis, and a hostile review that took most of the strength out of it. Also three variant-matrix sessions that transmitted nothing. Records that the previous day's report of a strong tracking result was an error. | cut from the paper |
| [`result-delivery-and-exposure-window.md`](result-delivery-and-exposure-window.md) | The session in which a file first landed on the handset from a device that does not exist, plus the measurement of how long the socket is reachable, and a correction to the study's own reading of the `TransferID` header. | S7.4, S7.2 |
| [`result-peer-substitution-complete.md`](result-peer-substitution-complete.md) | The complete attack over ordinary Wi-Fi: a laptop with no Apple hardware raising a consent prompt under an attacker-chosen name and delivering a 2.6 MB photograph after acceptance, timed from the record. | S7.4, S7.6 |
| [`result-inbound-runs-and-a-silent-transmitter.md`](result-inbound-runs-and-a-silent-transmitter.md) | Four inbound runs that all timed out, and the discovery that the study's own radio had put no frame on the air for two days, so a week of results had been recording the study's silence as the handset's refusal. | methodology |
| [`result-port-search.md`](result-port-search.md) | The port question: whether an unprivileged process on another host can find the listening port in the seconds it exists. Eight sharing sockets opened, five found, no false alarms. | S7.3 |
| [`result-apple-reachability-control.md`](result-apple-reachability-control.md) | The matched Apple control, run fairly: the iPad asked about AirDrop on the ordinary network 110 times and announced it zero times, and its AirDrop ports never answered across 31 sweeps. | S8.1, S8.2, App. C |
| [`result-experiment-scoreboard.md`](result-experiment-scoreboard.md) | The week's experiments scored together, including the code reading that explains why the handset drops its Wi-Fi association when sharing starts, and a retraction of the claim that the handset chooses to leave rather than being forced off. | S7.7, App. A |

## Reading order

`result-peer-substitution-complete.md` is the attack, and
`apparatus-and-results-notebook.md` §11 and §12 are the two runs that closed it
end to end. `attack-path-scoreboard.md` is the best single view of what was
considered and discarded. `result-inbound-runs-and-a-silent-transmitter.md` is
short and is the clearest example in the package of an instrument fault being
read as a result.
