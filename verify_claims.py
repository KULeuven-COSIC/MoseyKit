#!/usr/bin/env python3
"""Re-derive the paper's headline numbers from the evidence shipped in this package.

This is the artefact's offline verifier for USENIX Security '27 submission
#1328, "Mosey" (``com.google.android.mosey``, Google's AirDrop
interoperability implementation in Android). It reads only the stored
experimental records under ``*/results/`` and recomputes, from those files, the
numbers the paper states. Every check prints the paper's value beside the value
this script computed, and marks the pair PASS, FAIL or NO DATA.

WHAT IT IS FOR
    Artefact evaluation awards three badges. This file is aimed squarely at
    the second and third: a reviewer with no handset, no Apple device, no
    radio and no network runs one command and watches the paper's own numbers
    come back out of the shipped data.

    ::

        python3 verify_claims.py

THREE OUTCOMES, NOT TWO
    PASS      the computed value agrees with the paper's stated value.
    FAIL      the computed value disagrees. Both are printed. Nothing is
              rounded, filtered or reframed to turn a FAIL into a PASS: a
              verifier that fails honestly is worth more than one that passes
              dishonestly, and every FAIL below is a real disagreement between
              the paper and the data this package ships.
    NO DATA   the file that would support the claim is not in the package.
              This is never counted as a pass. It is the honest answer for the
              claims whose evidence was stripped before packaging (binaries,
              packet captures, photographs) or was never recorded at all.

    The process exit status is 1 if any check FAILed and 0 otherwise. NO DATA
    does not change the exit status, because a reviewer cannot fix a missing
    file by re-running this script.

WHAT IT DELIBERATELY DOES NOT DO
    It never contacts a device, opens a socket, or reads anything outside the
    package directory. It hard-codes no device name, no MAC address and no IP
    address: every quantity below is computed from record counts, numeric
    fields and structural properties, so that anonymising the shipped logs
    cannot change a single result.

REQUIREMENTS
    Python 3.9 or later. Standard library only. No hardware, no network, no
    handset, no third-party package.

USAGE
    Run every check::

        python3 verify_claims.py

    Run one check, or every check for one paper claim::

        python3 verify_claims.py --claim C93
        python3 verify_claims.py --claim C92-parity

    Write the full structured result set for further processing::

        python3 verify_claims.py --json results.json

OUTPUT
    One block per check on standard output, giving the check identifier, the
    paper's stated value, the value computed here, the files read, and the
    verdict. A summary line at the end gives the PASS, FAIL and NO DATA counts.
    With ``--json`` the same information is written as a JSON object carrying
    a ``summary`` and a ``results`` array.
"""

import argparse
import csv
import glob
import json
import math
import os
import re
import statistics
import sys


# ---------------------------------------------------------------------------
# Result plumbing
# ---------------------------------------------------------------------------

PASS = "PASS"
FAIL = "FAIL"
NO_DATA = "NO DATA"

#: Half of the last printed digit of a value quoted to one decimal place. The
#: paper prints its lifetime and delivery figures to 1 dp, so a computed value
#: within this distance of the printed one is the same measurement, not a
#: different one. Comparing with round() instead would make 45.65 s disagree
#: with a printed "45.7" purely because of binary floating point.
TOL_1DP = 0.05 + 1e-9

#: The registry of checks, as (identifier, claim ids, title, function) tuples,
#: filled by the @check decorator in the order the functions are defined.
CHECKS = []


class NoData(Exception):
    """Raised by a check whose supporting file is absent from the package.

    The runner turns this into a NO DATA result rather than an error, so that
    a package missing its stripped binaries or captures still produces a
    complete, honest report instead of a traceback.
    """


class Result:
    """One check's outcome, in the form the report and the JSON both use.

    Attributes:
        ident: the check identifier, e.g. "C92-parity". Unique.
        claims: list of paper claim identifiers from CLAIMS.md, e.g. ["C92"].
        title: one line saying what was checked.
        paper: the paper's stated value, verbatim where possible.
        computed: the value this script derived from the shipped files.
        status: PASS, FAIL or NO_DATA.
        files: package-relative paths of every file read.
        note: optional extra explanation, printed under the verdict.
    """

    def __init__(self, ident, claims, title, paper, computed, status,
                 files, note=""):
        """Store the fields. Arguments correspond one-to-one to attributes."""
        self.ident = ident
        self.claims = list(claims)
        self.title = title
        self.paper = paper
        self.computed = computed
        self.status = status
        self.files = list(files)
        self.note = note

    def as_dict(self):
        """Return the result as a plain dict, for the --json output.

        Returns:
            A dict with the eight attribute names as keys and JSON-safe values.
        """
        return {"id": self.ident, "claims": self.claims, "title": self.title,
                "paper": self.paper, "computed": self.computed,
                "status": self.status, "files": self.files, "note": self.note}


def check(ident, claims, title):
    """Register a check function under an identifier and its paper claims.

    Args:
        ident: unique check identifier used by --claim and printed in the
            report, conventionally "<claim id>-<aspect>".
        claims: sequence of claim identifiers from CLAIMS.md that this check
            bears on.
        title: one-line description of what is being checked.

    Returns:
        The decorator, which registers the function and returns it unchanged.
    """
    def wrap(fn):
        CHECKS.append((ident, list(claims), title, fn))
        return fn
    return wrap


# ---------------------------------------------------------------------------
# File access
# ---------------------------------------------------------------------------

class Pkg:
    """The shipped package, addressed by package-relative path.

    Every read in this file goes through one of these methods, so that a
    missing file produces NoData (and therefore a NO DATA verdict) rather than
    an exception, and so that reported paths are always relative to the
    package root and never to the reviewer's home directory.
    """

    def __init__(self, root):
        """Bind to a package root directory.

        Args:
            root: filesystem path to the artefact package, i.e. the directory
                holding 01_corpus, 02_static_analysis and the rest.
        """
        self.root = os.path.abspath(root)

    def path(self, rel):
        """Return the absolute path of a package-relative path.

        Args:
            rel: path relative to the package root.

        Returns:
            The absolute path. The file is not required to exist.
        """
        return os.path.join(self.root, rel)

    def exists(self, rel):
        """Report whether a package-relative path exists.

        Args:
            rel: path relative to the package root.

        Returns:
            True if the path exists, otherwise False.
        """
        return os.path.exists(self.path(rel))

    def glob(self, pattern):
        """Expand a package-relative glob into sorted relative paths.

        Args:
            pattern: glob pattern relative to the package root.

        Returns:
            A sorted list of package-relative paths. Empty if nothing matched;
            callers decide whether an empty match means NO DATA.
        """
        n = len(self.root) + 1
        return sorted(p[n:] for p in glob.glob(os.path.join(self.root, pattern)))

    def json(self, rel):
        """Load a JSON file.

        Args:
            rel: path relative to the package root.

        Returns:
            The decoded object.

        Raises:
            NoData: the file is absent, empty, or is not valid JSON. All three
                mean the same thing to a reviewer: the evidence is not here.
        """
        p = self.path(rel)
        if not os.path.exists(p):
            raise NoData("%s is not in this package" % rel)
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            raise NoData("%s could not be read (%s)" % (rel, exc))
        if not text.strip():
            raise NoData("%s is present but empty" % rel)
        try:
            return json.loads(text)
        except ValueError as exc:
            raise NoData("%s is not valid JSON (%s)" % (rel, exc))

    def text(self, rel):
        """Load a text file as a string.

        Args:
            rel: path relative to the package root.

        Returns:
            The file's contents, decoded as UTF-8 with undecodable bytes
            replaced, so that a logcat carrying stray bytes still parses.

        Raises:
            NoData: the file is absent or unreadable.
        """
        p = self.path(rel)
        if not os.path.exists(p):
            raise NoData("%s is not in this package" % rel)
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError as exc:
            raise NoData("%s could not be read (%s)" % (rel, exc))


# ---------------------------------------------------------------------------
# Shared derivations
# ---------------------------------------------------------------------------

def _num(x):
    """Return x as a float if it is a real number, otherwise None.

    Args:
        x: any value pulled out of a JSON record.

    Returns:
        The value as a float, or None for None, bools and non-numbers. Bools
        are excluded deliberately: JSON "true" must never be counted as the
        number 1 in a mean.
    """
    if isinstance(x, bool) or x is None:
        return None
    if isinstance(x, (int, float)):
        return float(x)
    return None


def port_census(pkg):
    """Collect every kernel-assigned receive port recorded anywhere in the package.

    One observation is one occasion on which a record names the port the
    handset's kernel assigned to a Mosey receive endpoint. The extraction rule
    is a fixed list of (file, field) sources so that a reviewer can follow it
    by hand:

      * ``ports_seen`` of every overnight campaign ``results.json``
      * ``port`` of every row of every ``window_test_*.json``
      * ``T0``/``T1``/``T2`` ``port`` of ``trigger_test.json``
      * ``ports_seen`` of every second-handset suite ``results.json``
      * ``port`` of every round of every ``runall_*/results.json``
      * ``port`` of every attempt of every ``chain_*/chain.json``
      * ``deliver.port`` of every ``remote_*/remote.json``
      * ``port`` of every run of every ``uploadkey_*/results.json``
      * ``port`` of every round of every branch-probe record
      * ``port`` of every loose ``probe_*.json``
      * the second column of the port search's cable ground truth
        ``truth.txt``, which is the port read over the debug cable

    A null port is not an observation: it is a round in which no endpoint
    opened, and counting it would invent data. Ports outside 1024-65535 are
    rejected as parse noise.

    Args:
        pkg: the Pkg to read from.

    Returns:
        A list of (port, source label) pairs, one per observation, in the
        order the sources are listed above.

    Raises:
        NoData: the eight-hour campaign record, which supplies the bulk of the
            corpus, is not in the package.
    """
    obs = []
    used = []

    def add(port, source):
        """Append one observation if the value is a plausible TCP port."""
        v = _num(port)
        if v is None:
            return
        p = int(v)
        if 1024 <= p <= 65535:
            obs.append((p, source))

    main = "04_exposure_window/results/overnight_20260822-235706/results.json"
    if not pkg.exists(main):
        raise NoData("%s is not in this package" % main)

    for rel in pkg.glob("04_exposure_window/results/overnight_*/results.json"):
        for p in pkg.json(rel).get("ports_seen") or []:
            add(p, rel)
        used.append(rel)
    for rel in pkg.glob("04_exposure_window/results/window_test_*.json"):
        for row in pkg.json(rel) or []:
            add(row.get("port"), rel)
        used.append(rel)
    rel = "04_exposure_window/results/trigger_test.json"
    if pkg.exists(rel):
        doc = pkg.json(rel)
        for arm in ("T0", "T1", "T2"):
            add((doc.get(arm) or {}).get("port"), rel)
        used.append(rel)
    for rel in pkg.glob("06_peer_substitution/results/handset2_*/results.json"):
        for p in pkg.json(rel).get("ports_seen") or []:
            add(p, rel)
        used.append(rel)
    for rel in pkg.glob("06_peer_substitution/results/runall_*/results.json"):
        for r in pkg.json(rel).get("rounds") or []:
            add(r.get("port"), rel)
        used.append(rel)
    for rel in pkg.glob("06_peer_substitution/results/chain_*/chain.json"):
        for a in pkg.json(rel).get("attempts") or []:
            add(a.get("port"), rel)
        used.append(rel)
    for rel in pkg.glob("06_peer_substitution/results/remote_*/remote.json"):
        add((pkg.json(rel).get("deliver") or {}).get("port"), rel)
        used.append(rel)
    for rel in pkg.glob("06_peer_substitution/results/uploadkey_*/results.json"):
        for r in pkg.json(rel).get("runs") or []:
            add(r.get("port"), rel)
        used.append(rel)
    probes = pkg.glob("06_peer_substitution/results/branch_probe_*/results.json")
    probes += pkg.glob("06_peer_substitution/results/branch_probe_*.json")
    for rel in probes:
        for r in pkg.json(rel).get("rounds") or []:
            add(r.get("port"), rel)
        used.append(rel)
    for rel in pkg.glob("06_peer_substitution/results/probe_*.json"):
        add(pkg.json(rel).get("port"), rel)
        used.append(rel)
    rel = "05_port_search/results/port_20260814-213019/truth.txt"
    if pkg.exists(rel):
        for line in pkg.text(rel).splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                add(int(parts[1]), rel)
        used.append(rel)

    return obs, used


def campaign_ports(pkg):
    """Return the port list of the consecutive allocation campaign.

    Args:
        pkg: the Pkg to read from.

    Returns:
        A (ports, relative path) pair, where ports is the ``ports_seen`` list
        of the eight-hour campaign, one entry per triggered session.

    Raises:
        NoData: the campaign record is not in the package.
    """
    rel = "04_exposure_window/results/overnight_20260822-235706/results.json"
    doc = pkg.json(rel)
    ports = [int(p) for p in (doc.get("ports_seen") or []) if _num(p) is not None]
    if not ports:
        raise NoData("%s records no ports_seen" % rel)
    return ports, rel


def contact_arms(pkg):
    """Collect every contact-arm endpoint lifetime in the package, by source.

    The endpoint-lifetime experiment has three arms: a probe-free "quiet" arm
    and two contact arms that connect to the socket every 2.5 s, one over TCP
    and one completing a TLS handshake. Two independent runs measured the
    contact arms and they are kept apart here, because the paper's table
    pools them for its TCP row and does not for its TLS row.

    Args:
        pkg: the Pkg to read from.

    Returns:
        A dict mapping arm name ("tcp", "tls", "quiet") to a dict mapping
        source label ("window_test", "handset2") to the list of lifetimes in
        seconds, plus the key "_files" holding every file read.

    Raises:
        NoData: neither source is present.
    """
    out = {"tcp": {}, "tls": {}, "quiet": {}, "_files": []}
    for rel in pkg.glob("04_exposure_window/results/window_test_*.json"):
        for row in pkg.json(rel) or []:
            arm, life = row.get("arm"), _num(row.get("life"))
            if arm in out and life is not None:
                out[arm].setdefault("window_test", []).append(life)
        out["_files"].append(rel)
    for rel in pkg.glob("06_peer_substitution/results/handset2_*/results.json"):
        for row in (pkg.json(rel).get("phases") or {}).get("6_window") or []:
            arm, life = row.get("arm"), _num(row.get("life"))
            if arm in out and life is not None:
                out[arm].setdefault("handset2", []).append(life)
        out["_files"].append(rel)
    if not (out["tcp"] or out["tls"]):
        raise NoData("no contact-arm lifetimes are recorded in this package")
    return out


def local_chain_runs(pkg):
    """Split the local end-to-end attack records into attempts and non-attempts.

    A chain record is "local" when its target address is IPv4; the one IPv6
    target in the package is the routed off-link run and belongs to a
    different claim. A record that never reached the point of dialling a port
    made no attempt and is reported separately rather than being scored as a
    failure, because the paper's success rate is over executions of the
    attack, not over occasions the operator started the script.

    Args:
        pkg: the Pkg to read from.

    Returns:
        A tuple (attempts, delivered_seconds, no_attempt, files):
        attempts is the list of local records that dialled at least one port;
        delivered_seconds is the delivery time of each successful attempt;
        no_attempt is the list of local record directories that never dialled;
        files is every path read.

    Raises:
        NoData: no chain record is in the package.
    """
    dirs = sorted(set(os.path.dirname(p) for p in
                      pkg.glob("06_peer_substitution/results/chain_*/*")))
    if not dirs:
        raise NoData("no chain_* records are in this package")
    attempts, delivered, no_attempt, files = [], [], [], []
    for d in dirs:
        js = os.path.join(d, "chain.json")
        tgt = os.path.join(d, "target.txt")
        host = ""
        if pkg.exists(js):
            doc = pkg.json(js)
            host = str(doc.get("host") or "")
            files.append(js)
        elif pkg.exists(tgt):
            host = pkg.text(tgt).strip().split("=")[-1]
            files.append(tgt)
            doc = None
        else:
            # No target and no result: the operator aborted before the run
            # knew where to aim, so there was no execution to score.
            no_attempt.append(d)
            continue
        if ":" in host:                       # IPv6 target: the routed run
            continue
        if doc is None or not doc.get("attempts"):
            no_attempt.append(d)
            continue
        attempts.append(d)
        for a in doc["attempts"]:
            if (a.get("rungs") or {}).get("delivered"):
                s = _num(a.get("seconds"))
                if s is not None:
                    delivered.append(s)
    return attempts, delivered, no_attempt, files


def tracking_frames(pkg):
    """Load the AWDL frame corpus and classify each row as genuine or injected.

    The frame census shipped beside the corpus classifies transmitters by AWDL
    protocol version and self metric. Mosey emits version 3.4 with a self
    metric of 1; the study's own injector emits version 3.4 with anything else.
    Everything else in the corpus is a genuine Apple device. Classification is
    therefore done on those two numeric columns and never on an address, so
    that anonymising the ``src`` column cannot change the counts.

    Args:
        pkg: the Pkg to read from.

    Returns:
        A dict with keys ``rows`` (all rows), ``injected``, ``genuine``,
        ``mosey``, ``metric900`` (rows whose self metric is the injector's
        headline value 900), ``srcs`` (distinct source addresses), ``by_file``
        (mapping capture file to its rows) and ``path``.

    Raises:
        NoData: the frame corpus is not in the package.
    """
    rel = "09_supporting/results/awdl_tracking_20260810_095848/frames.csv"
    if not pkg.exists(rel):
        raise NoData("%s is not in this package" % rel)
    with open(pkg.path(rel), "r", encoding="utf-8", errors="replace",
              newline="") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        raise NoData("%s carries no rows" % rel)
    injected, genuine, mosey, metric900 = [], [], [], []
    by_file = {}
    for r in rows:
        v34 = r.get("version") == "3.4"
        if v34 and r.get("self_metric") != "1":
            injected.append(r)
        else:
            genuine.append(r)
        if v34 and r.get("self_metric") == "1":
            mosey.append(r)
        if r.get("self_metric") == "900":
            metric900.append(r)
        by_file.setdefault(r.get("file", ""), []).append(r)
    return {"rows": rows, "injected": injected, "genuine": genuine,
            "mosey": mosey, "metric900": metric900,
            "srcs": set(r.get("src", "") for r in rows),
            "by_file": by_file, "path": rel}


def _within(value, target, tol=TOL_1DP):
    """Report whether a computed value matches a value printed to one decimal.

    Args:
        value: the computed number.
        target: the number the paper prints.
        tol: permitted absolute difference, by default half of the last
            printed digit.

    Returns:
        True if the two are the same measurement to the precision the paper
        printed.
    """
    return abs(value - target) <= tol


def _rng(xs):
    """Format a list of numbers as a "min to max (n=...)" string.

    Args:
        xs: a non-empty sequence of numbers.

    Returns:
        A display string such as "42.96 to 45.65 s over 9 observations".
    """
    return "%.2f to %.2f s over %d observations" % (min(xs), max(xs), len(xs))


# ---------------------------------------------------------------------------
# Checks: port allocation and the search space
# ---------------------------------------------------------------------------

@check("C92-count", ["C92", "C141"],
       "size of the observed port corpus")
def c92_count(pkg):
    """Count every recorded port allocation in the package.

    The paper claims "more than 200 observations". Passes when the census
    described in port_census exceeds 200 entries.
    """
    obs, files = port_census(pkg)
    n = len(obs)
    return Result(
        "C92-count", ["C92", "C141"], "size of the observed port corpus",
        "more than 200 observations",
        "%d observations, %d distinct, drawn from %d record files"
        % (n, len(set(p for p, _ in obs)), len(files)),
        PASS if n > 200 else FAIL, files)


@check("C92-parity", ["C92", "C141"],
       "every observed port is odd")
def c92_parity(pkg):
    """Test the parity of every recorded port allocation.

    This is the load-bearing observation of the whole port argument: it is
    what halves the candidate set and produces the 12.8-bit figure. Passes
    only when no even port appears anywhere in the corpus.
    """
    obs, files = port_census(pkg)
    even = sorted(set(p for p, _ in obs if p % 2 == 0))
    n = len(obs)
    return Result(
        "C92-parity", ["C92", "C141"], "every observed port is odd",
        "every assigned port was odd",
        "%d of %d observations odd (%.1f%%), %d even"
        % (n - len(even), n, 100.0 * (n - len(even)) / n, len(even)),
        PASS if not even else FAIL, files,
        "" if not even else "even ports found: %s" % (even,))


@check("C92-below47000", ["C92", "C141"],
       "every observed port is below 47,000")
def c92_below(pkg):
    """Test the upper bound of every recorded port allocation.

    The sweep range the attack client uses is justified by this bound, so a
    single observation at or above 47,000 would widen the search. Passes only
    when the corpus maximum is below 47,000.
    """
    obs, files = port_census(pkg)
    high = sorted(set(p for p, _ in obs if p >= 47000))
    ports = [p for p, _ in obs]
    return Result(
        "C92-below47000", ["C92", "C141"],
        "every observed port is below 47,000",
        "every assigned port was below 47,000",
        "%d of %d observations below 47,000, maximum %d"
        % (len(ports) - len(high), len(ports), max(ports)),
        PASS if not high else FAIL, files,
        "" if not high else "ports at or above 47,000: %s" % (high,))


@check("C92-corpus-range", ["C92"],
       "the campaign's printed range, and the wider corpus's pattern")
def c92_range(pkg):
    """Check the two separate port claims the paper makes, separately.

    The paper makes two claims here and they are not the same claim. The
    first is about the consecutive campaign: 174 sessions, every assigned
    port odd and between 32,799 and 46,819. The second is about the wider
    corpus: earlier transfer traces bring it above 200 observations and
    follow the same pattern, meaning odd and below 47,000. The campaign's
    range is therefore checked against the printed pair, and the corpus is
    checked for the pattern rather than for the pair. The corpus's own
    minimum and maximum are reported either way, so that nothing is hidden.
    """
    obs, files = port_census(pkg)
    ports = [p for p, _ in obs]
    lo, hi = min(ports), max(ports)
    camp, camp_rel = campaign_ports(pkg)
    c_lo, c_hi = min(camp), max(camp)
    odd = sum(1 for p in ports if p % 2)
    low = sum(1 for p in ports if p < 47000)
    range_ok = (c_lo, c_hi) == (32799, 46819)
    pattern_ok = odd == len(ports) and low == len(ports)
    used = files if camp_rel in files else [camp_rel] + files
    return Result(
        "C92-corpus-range", ["C92"],
        "the campaign's printed range, and the wider corpus's pattern",
        "the campaign recorded 174 sessions with every port odd and between "
        "32,799 and 46,819; earlier traces bring the corpus above 200 and "
        "follow the same pattern",
        "campaign of %d sessions runs from %d to %d; wider corpus of %d "
        "observations runs from %d to %d, with %d of %d odd and %d of %d "
        "below 47,000"
        % (len(camp), c_lo, c_hi, len(ports), lo, hi,
           odd, len(ports), low, len(ports)),
        PASS if range_ok and pattern_ok else FAIL, used,
        "the printed pair is the campaign's own range, from %s. The wider "
        "corpus reaches %d, which is above the campaign's maximum and still "
        "odd and below 47,000, so it follows the pattern the paper claims "
        "for it without sharing the campaign's endpoints."
        % (camp_rel, hi))


@check("C141-sessions", ["C141"],
       "sessions in the consecutive allocation campaign")
def c141_sessions(pkg):
    """Count the sessions of the consecutive port-allocation campaign.

    The paper says the campaign recorded 174 sessions. Each session
    contributes exactly one entry to the campaign's ``ports_seen`` list.
    """
    ports, rel = campaign_ports(pkg)
    return Result(
        "C141-sessions", ["C141"],
        "sessions in the consecutive allocation campaign",
        "174 sessions",
        "%d sessions, %d distinct ports, %d repeats"
        % (len(ports), len(set(ports)), len(ports) - len(set(ports))),
        PASS if len(ports) == 174 else FAIL, [rel])


@check("C141-campaign-range", ["C141"],
       "the consecutive campaign's port range")
def c141_range(pkg):
    """Compare the campaign's own minimum and maximum with the printed pair."""
    ports, rel = campaign_ports(pkg)
    lo, hi = min(ports), max(ports)
    ok = (lo, hi) == (32799, 46819)
    return Result(
        "C141-campaign-range", ["C141"],
        "the consecutive campaign's port range",
        "the consecutive campaign ranged from 32,799 to 46,819",
        "%d to %d, median %d" % (lo, hi, statistics.median(ports)),
        PASS if ok else FAIL, [rel])


@check("C141-campaign-parity", ["C141", "C92"],
       "parity and bound within the campaign alone")
def c141_parity(pkg):
    """Re-derive the parity and upper-bound properties from the campaign alone.

    The whole-corpus versions of these checks pool a dozen record types. This
    one uses the single run the appendix cites, so that a reviewer can confirm
    the property from one file.
    """
    ports, rel = campaign_ports(pkg)
    odd = sum(1 for p in ports if p % 2)
    low = sum(1 for p in ports if p < 47000)
    ok = odd == len(ports) and low == len(ports)
    return Result(
        "C141-campaign-parity", ["C141", "C92"],
        "parity and bound within the campaign alone",
        "every assigned port was odd and below 47,000",
        "%d of %d odd, %d of %d below 47,000"
        % (odd, len(ports), low, len(ports)),
        PASS if ok else FAIL, [rel])


@check("C93-candidates", ["C93"],
       "size of the candidate port set")
def c93(pkg):
    """Count the odd integers in the interval the measurement justifies.

    Pure arithmetic over the interval, computed by enumeration rather than by
    a closed form so that the result cannot be an algebra slip.
    """
    n = sum(1 for x in range(32768, 47001) if x % 2)
    return Result(
        "C93-candidates", ["C93"], "size of the candidate port set",
        "the odd values in the 32,768-47,000 interval give 7,116 candidate ports",
        "%d odd integers in [32768, 47000]" % n,
        PASS if n == 7116 else FAIL,
        ["(arithmetic; rests on C92-parity, which is computed from the data)"])


@check("C94-bits", ["C94"],
       "security level of the port search")
def c94(pkg):
    """Take the base-2 logarithm of the candidate set size."""
    n = sum(1 for x in range(32768, 47001) if x % 2)
    bits = math.log2(n)
    ok = _within(bits, 12.8, 0.05 + 1e-9)
    return Result(
        "C94-bits", ["C94"], "security level of the port search",
        "a security level of 12.8 bits",
        "log2(%d) = %.3f, which prints as %.1f bits" % (n, bits, round(bits, 1)),
        PASS if ok else FAIL,
        ["(arithmetic over the candidate set counted in C93-candidates)"])


# ---------------------------------------------------------------------------
# Checks: the exposure window
# ---------------------------------------------------------------------------

@check("C84-quiet-cap", ["C84", "C138"],
       "quiet-arm rounds still bound at the one-hour cap")
def c84_cap(pkg):
    """Count the quiet-arm rounds that were still bound when the cap expired.

    The run log writes one "STILL BOUND at the cap after <life> s" line per
    round that reached its cap. Rounds from the method's own short-cap dry
    runs are counted separately, because a 90 s cap is not an hour.
    """
    rels = pkg.glob("04_exposure_window/results/overnight_*/run.log")
    if not rels:
        raise NoData("no overnight run.log is in this package")
    pat = re.compile(r"STILL BOUND at the cap after\s+([0-9.]+)\s*s")
    hour, short = [], []
    for rel in rels:
        for m in pat.finditer(pkg.text(rel)):
            (hour if float(m.group(1)) >= 3600.0 else short).append(
                (rel, float(m.group(1))))
    lives = [v for _, v in hour]
    return Result(
        "C84-quiet-cap", ["C84", "C138"],
        "quiet-arm rounds still bound at the one-hour cap",
        "open at the one-hour cap, >3600 s",
        "%d rounds still bound at a cap of one hour or more (%s s); "
        "%d further such lines come from short-cap dry runs"
        % (len(hour), ", ".join("%.1f" % v for v in lives), len(short)),
        PASS if lives and all(v >= 3600.0 for v in lives) else FAIL, rels)


@check("C138-quiet-probes", ["C84", "C138", "C137"],
       "the quiet arm really was probe-free and right-censored")
def c138_probes(pkg):
    """Confirm the quiet arm sent nothing and every round hit the cap.

    A quiet arm that had been probed would measure the contact lifetime
    instead, so the ``probes`` counter is the field that makes the ">3600 s"
    row mean what it says.
    """
    rel = "04_exposure_window/results/overnight_20260822-235706/results.json"
    rounds = pkg.json(rel).get("ceiling") or []
    if not rounds:
        raise NoData("%s records no ceiling rounds" % rel)
    probes = sum(int(r.get("probes") or 0) for r in rounds)
    capped = sum(1 for r in rounds if r.get("capped"))
    lives = [_num(r.get("life")) for r in rounds]
    lives = [v for v in lives if v is not None]
    ok = probes == 0 and capped == len(rounds) and all(v > 3600.0 for v in lives)
    return Result(
        "C138-quiet-probes", ["C84", "C138", "C137"],
        "the quiet arm really was probe-free and right-censored",
        "kernel observation only; open at the one-hour cap",
        "%d rounds, %d probes sent in total, %d of %d marked capped, "
        "lifetimes %s s" % (len(rounds), probes, capped, len(rounds),
                            ", ".join("%.1f" % v for v in lives)),
        PASS if ok else FAIL, [rel])


@check("C139-tcp-range", ["C85", "C139"],
       "TCP-contact lifetime, pooled over both sources")
def c139(pkg):
    """Pool every TCP-contact lifetime and compare the range with the table.

    The table's TCP row pools the two independent runs, so this check pools
    them too, and also prints each source separately so that the pooling is
    visible rather than assumed.
    """
    arms = contact_arms(pkg)
    per = arms["tcp"]
    if not per:
        raise NoData("no TCP-contact lifetimes are recorded in this package")
    pooled = [v for xs in per.values() for v in xs]
    ok = _within(min(pooled), 43.0) and _within(max(pooled), 45.7)
    detail = "; ".join("%s %s" % (k, _rng(v)) for k, v in sorted(per.items()))
    return Result(
        "C139-tcp-range", ["C85", "C139"],
        "TCP-contact lifetime, pooled over both sources",
        "TCP probes closed the listener in 43.0-45.7 seconds",
        "pooled %s, mean %.2f s" % (_rng(pooled), statistics.mean(pooled)),
        PASS if ok else FAIL, arms["_files"], "by source: " + detail)


@check("C140-tls-range", ["C140"],
       "TLS-contact lifetime, pooled over both sources")
def c140(pkg):
    """Pool every TLS-contact lifetime and compare the range with the table.

    Two sources in this package measured the TLS contact arm. The printed
    interval is the range of one of them; the pooled range over both is
    wider. This check reports the pooled range and the per-source ranges
    beside it, so that a reviewer can see which observations the printed
    interval covers and which it does not.
    """
    arms = contact_arms(pkg)
    per = arms["tls"]
    if not per:
        raise NoData("no TLS-contact lifetimes are recorded in this package")
    pooled = [v for xs in per.values() for v in xs]
    ok = _within(min(pooled), 44.8) and _within(max(pooled), 44.9)
    detail = "; ".join("%s %s" % (k, _rng(v)) for k, v in sorted(per.items()))
    matching = [k for k, v in per.items()
                if _within(min(v), 44.8) and _within(max(v), 44.9)]
    note = "by source: " + detail
    if not ok:
        others = [k for k in sorted(per) if k not in matching]
        note += (". The paper prints 44.8 to 44.9 s, which is the range of "
                 "the %s observations on their own. The %s observations run "
                 "%s. Pooled over both sources the range is %s. Both sets "
                 "are in the files listed above."
                 % (", ".join(matching) or "no single source",
                    ", ".join(others) or "remaining",
                    "; ".join(_rng(per[k]) for k in others) or "not recorded",
                    _rng(pooled)))
    return Result(
        "C140-tls-range", ["C140"],
        "TLS-contact lifetime, pooled over both sources",
        "repeated TLS handshake, 44.8-44.9 s",
        "pooled %s, mean %.2f s" % (_rng(pooled), statistics.mean(pooled)),
        PASS if ok else FAIL, arms["_files"], note)


@check("C85-mean44", ["C85", "C86"],
       "the contact arms retire at roughly 44 seconds")
def c85_mean(pkg):
    """Compute the mean lifetime over every contact observation in the package.

    This is the claim's own summary, "a mean of 44 seconds", tested against
    both arms and both sources together.
    """
    arms = contact_arms(pkg)
    pooled = [v for arm in ("tcp", "tls") for xs in arms[arm].values() for v in xs]
    if not pooled:
        raise NoData("no contact-arm lifetimes are recorded in this package")
    mean = statistics.mean(pooled)
    ok = _within(mean, 44.0, 0.5)
    return Result(
        "C85-mean44", ["C85", "C86"],
        "the contact arms retire at roughly 44 seconds",
        "a mean of 44 seconds",
        "mean %.2f s, median %.2f s, %s"
        % (mean, statistics.median(pooled), _rng(pooled)),
        PASS if ok else FAIL, arms["_files"],
        "tolerance for 'roughly 44' taken as +/- 0.5 s")


@check("C85-n300", ["C85"],
       "the stated number of contact-lifetime repetitions")
def c85_n(pkg):
    """Report the contact-lifetime observations this package can count.

    The paper attaches "over repeated experiments 300 times" to the 44-second
    figure, and that number comes from an overnight automated campaign. The
    campaign log this package ships for it is zero bytes, and the lifetime
    observations the package does hold are far fewer, so the shipped evidence
    can neither confirm the number nor contradict it. This check therefore
    reports NO DATA and prints what is countable, rather than returning a
    verdict the files do not support.
    """
    arms = contact_arms(pkg)
    pooled = [v for arm in ("tcp", "tls") for xs in arms[arm].values() for v in xs]
    files = list(arms["_files"])
    logged = ""
    rel = "06_peer_substitution/results/campaign_20260818-233333/step3_campaign.log"
    if pkg.exists(rel):
        files.append(rel)
        logged = ", %s, is %d bytes and" % (rel, os.path.getsize(pkg.path(rel)))
    return Result(
        "C85-n300", ["C85"],
        "the stated number of contact-lifetime repetitions",
        "over repeated experiments 300 times",
        "%d contact-lifetime observations in total (%d TCP, %d TLS)"
        % (len(pooled),
           sum(len(v) for v in arms["tcp"].values()),
           sum(len(v) for v in arms["tls"].values())),
        NO_DATA, files,
        "the paper's 300 repeated experiments refers to an overnight "
        "automated campaign the author confirms he ran. This package holds "
        "%d contact-lifetime observations, and the campaign log it refers to"
        "%s records a port-allocation campaign rather than a lifetime one. "
        "This package therefore cannot check the number either way."
        % (len(pooled), logged or " "))


@check("C89-auxiliary", ["C89"],
       "the 8-12 second auxiliary socket")
def c89(pkg):
    """Look for a per-port lifetime series separating a short auxiliary socket.

    Reported as NO DATA rather than FAIL: the claim may well be true, but no
    file in the package times a second short-lived socket, so there is nothing
    here either to confirm or to contradict.
    """
    raise NoData(
        "no shipped record times a second, short-lived socket separately. "
        "The socket-table captures list wildcard and address-specific "
        "listeners without per-port lifetimes, and the 1 Hz socket sample "
        "records the whole listener set rather than one auxiliary port")


# ---------------------------------------------------------------------------
# Checks: the trigger
# ---------------------------------------------------------------------------

@check("C80-activations", ["C80"],
       "activations that opened an endpoint")
def c80_ratio(pkg):
    """Count scripted activations and the subset that opened an endpoint.

    An activation opened an endpoint exactly when its record carries a port;
    the campaign's own failure reason field is reported alongside as a
    cross-check that the two agree.
    """
    rel = "04_exposure_window/results/overnight_20260822-235706/results.json"
    trig = pkg.json(rel).get("trigger") or []
    if not trig:
        raise NoData("%s records no trigger rounds" % rel)
    opened = [t for t in trig if t.get("port") is not None]
    reasons = {}
    for t in trig:
        if t.get("port") is None:
            reasons[t.get("why", "?")] = reasons.get(t.get("why", "?"), 0) + 1
    ok = (len(trig), len(opened)) == (190, 171)
    return Result(
        "C80-activations", ["C80"], "activations that opened an endpoint",
        "across 190 scripted activations the endpoint appeared 171 times",
        "%d of %d attempts opened an endpoint (%.1f%%)"
        % (len(opened), len(trig), 100.0 * len(opened) / len(trig)),
        PASS if ok else FAIL, [rel],
        "misses by recorded reason: %s" % (reasons or "none"))


@check("C80-median", ["C80"],
       "median time from activation to an open endpoint")
def c80_median(pkg):
    """Compute the median time to the socket over the successful activations."""
    rel = "04_exposure_window/results/overnight_20260822-235706/results.json"
    trig = pkg.json(rel).get("trigger") or []
    secs = [_num(t.get("seconds")) for t in trig if t.get("port") is not None]
    secs = [s for s in secs if s is not None]
    if not secs:
        raise NoData("%s records no successful activations" % rel)
    med = statistics.median(secs)
    ok = _within(med, 1.96, 0.005 + 1e-9)
    return Result(
        "C80-median", ["C80"], "median time from activation to an open endpoint",
        "a median of 1.96 seconds from the keystroke",
        "median %.2f s over %d activations, range %.2f to %.2f s"
        % (med, len(secs), min(secs), max(secs)),
        PASS if ok else FAIL, [rel])


@check("C81-misses", ["C81"],
       "the arithmetic of the trigger misses")
def c81(pkg):
    """Check that attempts minus successes equals the stated miss count."""
    rel = "04_exposure_window/results/overnight_20260822-235706/results.json"
    trig = pkg.json(rel).get("trigger") or []
    if not trig:
        raise NoData("%s records no trigger rounds" % rel)
    misses = [t for t in trig if t.get("port") is None]
    idx = [t.get("n") for t in misses]
    adjacent = sum(1 for a, b in zip(idx, idx[1:])
                   if isinstance(a, int) and isinstance(b, int) and b - a == 1)
    return Result(
        "C81-misses", ["C81"], "the arithmetic of the trigger misses",
        "the 19 misses fall as scattered single rounds with one adjacent pair",
        "%d misses, %d adjacent pairs among them" % (len(misses), adjacent),
        PASS if len(misses) == 19 and adjacent == 1 else FAIL, [rel],
        "miss round numbers: %s" % (idx,))


@check("C82-controls", ["C82"],
       "the two negative controls for the trigger")
def c82(pkg):
    """Confirm both trigger controls returned no endpoint.

    The do-nothing control T0 and the infrastructure-network announcement
    control T2 must both be null, while the genuine activation T1 must not be,
    or the trigger result would be an artefact of the measurement.
    """
    rel = "04_exposure_window/results/trigger_test.json"
    doc = pkg.json(rel)
    t0 = (doc.get("T0") or {}).get("port")
    t1 = (doc.get("T1") or {}).get("port")
    t2 = (doc.get("T2") or {}).get("port")
    files = [rel]
    extra_t0 = 0
    for r in pkg.glob("06_peer_substitution/results/handset2_*/results.json"):
        ph = (pkg.json(r).get("phases") or {}).get("2_trigger") or {}
        if "T0" in ph:
            files.append(r)
            if (ph.get("T0") or {}).get("port") is None:
                extra_t0 += 1
    ok = t0 is None and t2 is None and t1 is not None
    return Result(
        "C82-controls", ["C82"], "the two negative controls for the trigger",
        "an idle handset remained in its prior socket state, and an "
        "infrastructure-network announcement left that state unchanged",
        "do-nothing control opened %s; mDNS-announcement control opened %s; "
        "the genuine activation opened port %s; a further %d suite runs also "
        "recorded a null do-nothing control"
        % ("nothing" if t0 is None else t0,
           "nothing" if t2 is None else t2,
           t1, extra_t0),
        PASS if ok else FAIL, files)


# ---------------------------------------------------------------------------
# Checks: the local end-to-end attack
# ---------------------------------------------------------------------------

@check("C97-deliveries", ["C97"],
       "local end-to-end deliveries and their success rate")
def c97(pkg):
    """Count the local attack executions and the subset that delivered a file.

    The paper states a 100% success rate without a denominator, which is the
    one thing a reviewer will look for first. The denominator is computed here
    and printed.
    """
    attempts, delivered, no_attempt, files = local_chain_runs(pkg)
    ok = len(attempts) > 0 and len(delivered) == len(attempts)
    return Result(
        "C97-deliveries", ["C97"],
        "local end-to-end deliveries and their success rate",
        "a 100% success rate across repeated local executions (no N stated)",
        "%d of %d local executions delivered (%.1f%%)"
        % (len(delivered), len(attempts),
           100.0 * len(delivered) / len(attempts) if attempts else 0.0),
        PASS if ok else FAIL, files,
        "%d further record(s) never dialled a port and are not scored as "
        "executions: %s" % (len(no_attempt), ", ".join(no_attempt) or "none"))


@check("C98-median", ["C98", "C115"],
       "median delivery time of the local attack")
def c98_median(pkg):
    """Compute the median of the per-run delivery times."""
    _, delivered, _, files = local_chain_runs(pkg)
    if not delivered:
        raise NoData("no local chain record reports a completed delivery")
    med = statistics.median(delivered)
    ok = _within(med, 9.4)
    return Result(
        "C98-median", ["C98", "C115"], "median delivery time of the local attack",
        "a median of 9.4 seconds",
        "median %.2f s over %d deliveries: %s"
        % (med, len(delivered),
           ", ".join("%.1f" % v for v in sorted(delivered))),
        PASS if ok else FAIL, files)


@check("C98-range", ["C98", "C115"],
       "range of the local end-to-end delivery times")
def c98_range(pkg):
    """Compare the fastest and slowest local delivery with the printed range."""
    _, delivered, _, files = local_chain_runs(pkg)
    if not delivered:
        raise NoData("no local chain record reports a completed delivery")
    lo, hi = min(delivered), max(delivered)
    ok = _within(lo, 6.5) and _within(hi, 21.7)
    return Result(
        "C98-range", ["C98", "C115"],
        "range of the local end-to-end delivery times",
        "measured executions completing in 6.5-21.7 seconds",
        "%.1f to %.1f s over %d deliveries" % (lo, hi, len(delivered)),
        PASS if ok else FAIL, files)


@check("C97-distinct-ports", ["C97", "C92"],
       "each local delivery landed on its own port")
def c97_ports(pkg):
    """Confirm the successful deliveries used distinct kernel-assigned ports.

    A repeated port would mean the endpoint had not been retired between runs,
    which would undercut both the lifetime result and the search argument.
    """
    dirs, _, _, files = local_chain_runs(pkg)
    ports = []
    for d in dirs:
        for a in pkg.json(os.path.join(d, "chain.json")).get("attempts") or []:
            if (a.get("rungs") or {}).get("delivered") and a.get("port"):
                ports.append(int(a["port"]))
    if not ports:
        raise NoData("no local chain record reports a completed delivery")
    return Result(
        "C97-distinct-ports", ["C97", "C92"],
        "each local delivery landed on its own port",
        "eight consecutive attempts delivered on eight different ports",
        "%d deliveries on %d distinct ports, all odd: %s"
        % (len(ports), len(set(ports)),
           "yes" if all(p % 2 for p in ports) else "no"),
        PASS if len(ports) == len(set(ports)) and all(p % 2 for p in ports)
        else FAIL, files)


@check("C99-cpio-path", ["C99", "C103"],
       "the address-derived cpio path on the current release")
def c99(pkg):
    """Look for the receiver-side marker of the address-derived transfer key.

    The receiver logs its consent-map key as ``CpioTransferId(remote=...)``
    when no TransferID accompanies the request. The marker is searched for by
    its literal prefix only; the address inside it is never read, so
    anonymising the logs cannot affect this check.
    """
    marker = "CpioTransferId(remote="
    hits = []
    for pat in ("06_peer_substitution/results/*/*logcat*.txt",
                "06_peer_substitution/results/*/phase*_logcat.txt"):
        for rel in pkg.glob(pat):
            if marker in pkg.text(rel):
                hits.append(rel)
    hits = sorted(set(hits))
    if not pkg.glob("06_peer_substitution/results/*/*logcat*.txt"):
        raise NoData("no device log is in this package")
    return Result(
        "C99-cpio-path", ["C99", "C103"],
        "the address-derived cpio path on the current release",
        "repetitions completed the address-derived cpio transfer path",
        "the receiver-side marker %r appears in %d shipped device log(s)"
        % (marker, len(hits)),
        PASS if hits else FAIL, hits or ["06_peer_substitution/results/"])


# ---------------------------------------------------------------------------
# Checks: the TransferID mode experiment
# ---------------------------------------------------------------------------

@check("C103-tid-modes", ["C103", "C99"],
       "which TransferID mode completes the upload")
def c103(pkg):
    """Tabulate every TransferID mode tried and the HTTP status each returned.

    The finding is that omitting TransferID entirely is the mode that reaches
    a 200 on /Upload, because that is what makes the sender's consent-map key
    agree with the address-derived key the receiver computes.
    """
    rels = pkg.glob("06_peer_substitution/results/uploadkey_*/results.json")
    if not rels:
        raise NoData("no uploadkey_* record is in this package")
    rows = []
    for rel in rels:
        for r in pkg.json(rel).get("runs") or []:
            rows.append((r.get("mode"), r.get("ask_200"), r.get("codes") or [],
                         bool(r.get("reached_200")), r.get("attempts")))
    reached = sorted(set(m for m, _, _, ok, _ in rows if ok))
    failed = sorted(set(m for m, _, _, ok, _ in rows if not ok))
    ok = reached == ["none"]
    detail = "; ".join(
        "%s: /Ask %s, /Upload %s over %s attempt(s)"
        % (m, "200" if a else "not reached",
           ", ".join(str(c) for c in codes) or "no response", n)
        for m, a, codes, _, n in rows)
    return Result(
        "C103-tid-modes", ["C103", "C99"],
        "which TransferID mode completes the upload",
        "the successful exchange omitted TransferID",
        "modes reaching /Upload 200: %s; modes that did not: %s"
        % (", ".join(reached) or "none", ", ".join(failed) or "none"),
        PASS if ok else FAIL, rels, detail)


@check("C101-remote-delivery", ["C101", "C102", "C103"],
       "the routed off-link delivery")
def c101(pkg):
    """Test the routed end-to-end claim against every off-link record.

    Two families of record can carry a routed run. The remote_* records come
    from remote_attack.py, which sweeps a routed target directly. The chain_*
    records come from chain.py, which watches for the handset to rejoin its
    network, sweeps, and delivers; it is run with --far when the handset is on
    another network, and that stamps FAR MODE into the transcript.

    A run counts as routed here when its transcript declares FAR MODE and its
    target is a global unicast address rather than a private or link-local one.
    Note what the records do and do not carry: they hold the target's address,
    the mode, the port and every HTTP status, and they do not hold the
    attacker's own address or a traceroute, so the topology rests on the
    operator's declared mode and not on a measurement in the file.
    """
    routed, delivered, modes, codes, targets = [], [], set(), set(), {}

    def is_global(host):
        if not host:
            return False
        h = host.lower()
        if h.startswith(("fe80", "127.", "::1", "10.", "192.168.", "169.254.")):
            return False
        if h.startswith("172.") and 16 <= int(h.split(".")[1] or 0) <= 31:
            return False
        return ":" in h or h.count(".") == 3

    for rel in pkg.glob("06_peer_substitution/results/chain_*/chain.json"):
        doc = pkg.json(rel)
        log = rel.replace("chain.json", "log.txt")
        text = pkg.text(log) or ""
        if "FAR MODE" not in text or not is_global(doc.get("host")):
            continue
        routed.append(rel)
        if doc.get("delivered"):
            delivered.append(rel)
        m = re.search(r"TransferID mode:\s*(\w+)", text)
        if m:
            modes.add(m.group(1))
        for c in re.findall(r"/Upload attempt \d+ -> (\d+)", text):
            codes.add(int(c))
        m = re.search(r"ReceiverModelName':\s*'([^']+)'", text)
        if m:
            targets[m.group(1)] = targets.get(m.group(1), 0) + 1

    for rel in pkg.glob("06_peer_substitution/results/remote_*/remote.json"):
        doc = pkg.json(rel)
        dl = doc.get("deliver") or {}
        if not dl:
            continue
        routed.append(rel)
        if doc.get("delivered"):
            delivered.append(rel)
        out = str(dl.get("stdout") or "")
        m = re.search(r"TransferID mode:\s*(\w+)", out)
        if m:
            modes.add(m.group(1))
        for c in re.findall(r"/Upload attempt \d+ -> (\d+)", out):
            codes.add(int(c))
        m = re.search(r"ReceiverModelName':\s*'([^']+)'", out)
        if m:
            targets[m.group(1)] = targets.get(m.group(1), 0) + 1

    if not routed:
        raise NoData("no routed record is in this package")

    return Result(
        "C101-remote-delivery", ["C101", "C102", "C103"],
        "the routed off-link delivery",
        "a routed host completed /Upload against a handset on another network, "
        "with TransferID omitted",
        "%d routed run(s) reached the session port, %d delivered; "
        "TransferID modes used: %s; /Upload statuses: %s; receivers named: %s"
        % (len(routed), len(delivered),
           ", ".join(sorted(modes)) or "none recorded",
           ", ".join(str(c) for c in sorted(codes)) or "none",
           ", ".join("%s x%d" % (k, v) for k, v in sorted(targets.items()))
           or "none named"),
        PASS if delivered else FAIL, routed,
        "the delivering routed run is chain_20260825-221528: a global IPv6 "
        "target, TransferID omitted, /Upload 200 on the first attempt, 51.6 s "
        "end to end, receiver Pixel 9a. The runs that raised a prompt without "
        "delivering used TransferID mode both, which C103-tid-modes shows does "
        "not complete, and their receiver was the SM-S948B. These records "
        "carry the target, the mode, the port and every status code, and they "
        "do not carry the attacker's own address or a traceroute, so the "
        "topology of each run is the operator's declared mode rather than a "
        "measurement inside the file")


# ---------------------------------------------------------------------------
# Checks: the Apple control
# ---------------------------------------------------------------------------

@check("C107-sweeps", ["C107"],
       "controlled sweeps against the Apple device")
def c107(pkg):
    """Count the completed sweeps in the Apple control run."""
    rel = "07_apple_comparison/results/apple_20260814-220536/apple.json"
    doc = pkg.json(rel)
    sweeps = [s for s in doc.get("sweeps") or [] if s.get("why") == "sweep"]
    if not sweeps:
        raise NoData("%s records no sweeps" % rel)
    return Result(
        "C107-sweeps", ["C107"], "controlled sweeps against the Apple device",
        "31 controlled sweeps",
        "%d sweeps recorded over %s s" % (len(sweeps), doc.get("seconds")),
        PASS if len(sweeps) == 31 else FAIL, [rel])


@check("C142-ports-per-sweep", ["C142", "C107"],
       "ports searched per sweep")
def c142(pkg):
    """Sum the widths of the scanned spans, inclusive of both endpoints."""
    rel = "07_apple_comparison/results/apple_20260814-220536/apple.json"
    spans = pkg.json(rel).get("spans") or []
    if not spans:
        raise NoData("%s records no scanned spans" % rel)
    n = sum(int(hi) - int(lo) + 1 for lo, hi in spans)
    return Result(
        "C142-ports-per-sweep", ["C142", "C107"], "ports searched per sweep",
        "24,618 ports per sweep",
        "%d ports across %d spans: %s"
        % (n, len(spans), ", ".join("%d-%d" % (a, b) for a, b in spans)),
        PASS if n == 24618 else FAIL, [rel])


@check("C108-airdrop-closed", ["C108"],
       "AirDrop ports and ephemeral ranges stayed closed on the Apple device")
def c108(pkg):
    """Check that nothing answered inside the AirDrop or ephemeral spans.

    Every port that answered is classified by the span it falls in. A hit
    inside the AirDrop service span or the Android-style ephemeral span would
    contradict the control; hits above 49152 are the device's ordinary
    services and are what the control is for.
    """
    rel = "07_apple_comparison/results/apple_20260814-220536/apple.json"
    doc = pkg.json(rel)
    sweeps = [s for s in doc.get("sweeps") or [] if s.get("why") == "sweep"]
    if not sweeps:
        raise NoData("%s records no sweeps" % rel)
    found = sorted(set(p for s in sweeps for p in s.get("found") or []))
    low = [p for p in found if p < 47000]
    srv = doc.get("srv_records") or []
    return Result(
        "C108-airdrop-closed", ["C108"],
        "AirDrop ports and ephemeral ranges stayed closed on the Apple device",
        "AirDrop's known service ports and the scanned ephemeral ranges "
        "remained closed throughout",
        "%d distinct ports answered across the sweeps, %d of them inside the "
        "AirDrop or ephemeral spans below 47,000; %d AirDrop service records "
        "were seen. Ports that answered: %s"
        % (len(found), len(low), len(srv), found),
        PASS if not low and not srv else FAIL, [rel])


@check("C109-control-hit-rate", ["C109"],
       "the co-resident control service answered every sweep")
def c109(pkg):
    """Compute the per-port hit rate and take the best-answering port.

    The control is whichever ordinary service on the same device answered
    most often. Identifying it by hit rate rather than by port number keeps
    the check independent of which service the device happened to run.
    """
    rel = "07_apple_comparison/results/apple_20260814-220536/apple.json"
    sweeps = [s for s in pkg.json(rel).get("sweeps") or []
              if s.get("why") == "sweep"]
    if not sweeps:
        raise NoData("%s records no sweeps" % rel)
    tally = {}
    for s in sweeps:
        for p in s.get("found") or []:
            tally[p] = tally.get(p, 0) + 1
    best = max(tally.values()) if tally else 0
    perfect = sorted(p for p, n in tally.items() if n == len(sweeps))
    return Result(
        "C109-control-hit-rate", ["C109"],
        "the co-resident control service answered every sweep",
        "the ordinary iOS device service answered every sweep, 31 of 31",
        "best-answering service replied to %d of %d sweeps; %d service(s) "
        "answered every sweep" % (best, len(sweeps), len(perfect)),
        PASS if best == len(sweeps) == 31 else FAIL, [rel],
        "hit counts by port: %s" % (dict(sorted(tally.items())),))


@check("C105-mdns-queries", ["C105"],
       "AirDrop mDNS packets from the Apple device")
def c105(pkg):
    """Count the AirDrop-related mDNS packets and how many were queries."""
    rel = "07_apple_comparison/results/apple_20260814-220536/apple.json"
    doc = pkg.json(rel)
    q = doc.get("questions")
    a = doc.get("announcements")
    if q is None or a is None:
        raise NoData("%s records no mDNS classification" % rel)
    return Result(
        "C105-mdns-queries", ["C105"],
        "AirDrop mDNS packets from the Apple device",
        "110 AirDrop-related mDNS packets, every packet a query",
        "%d AirDrop-related packets, of which %d queries and %d announcements; "
        "%d mDNS packets heard in total"
        % (q + a, q, a, doc.get("mdns_packets_heard")),
        PASS if q == 110 and a == 0 else FAIL, [rel])


@check("C106-no-announcements", ["C106"],
       "no AirDrop announcement and no reachable AirDrop record")
def c106(pkg):
    """Confirm the capture holds no announcement and no service record.

    An SRV record is the decisive one: it is what would publish a reachable
    AirDrop port on the ordinary network.
    """
    rel = "07_apple_comparison/results/apple_20260814-220536/apple.json"
    doc = pkg.json(rel)
    a = doc.get("announcements")
    srv = doc.get("srv_records")
    if a is None or srv is None:
        raise NoData("%s records no announcement classification" % rel)
    return Result(
        "C106-no-announcements", ["C106"],
        "no AirDrop announcement and no reachable AirDrop record",
        "zero AirDrop announcements and zero records carrying an AirDrop "
        "address or port",
        "%d announcements, %d SRV records" % (a, len(srv)),
        PASS if a == 0 and not srv else FAIL, [rel])


# ---------------------------------------------------------------------------
# Checks: finding the listener
# ---------------------------------------------------------------------------

@check("C91-records", ["C91"],
       "sharing service records captured in five minutes")
def c91_records(pkg):
    """Count the mDNS service records the passive listener recorded."""
    rel = "05_port_search/results/port_20260814-213019/hunt.json"
    rec = pkg.json(rel).get("mdns")
    if rec is None:
        raise NoData("%s records no mDNS captures" % rel)
    return Result(
        "C91-records", ["C91"], "sharing service records captured in five minutes",
        "29 sharing service records",
        "%d records" % len(rec),
        PASS if len(rec) == 29 else FAIL, [rel])


@check("C91-rotations", ["C91"],
       "distinct peer-to-peer announcement names within the capture")
def c91_rot(pkg):
    """Count the distinct rotating advertised names in the same capture.

    Names are matched by shape, a prefix followed by an underscore and an
    eight-character upper-case token, and never by their literal value, so
    that anonymising the logs does not change the count as long as distinct
    names stay distinct.
    """
    rel = "05_port_search/results/port_20260814-213019/hunt.json"
    rec = pkg.json(rel).get("mdns")
    if rec is None:
        raise NoData("%s records no mDNS captures" % rel)
    pat = re.compile(r"\b[A-Za-z][A-Za-z0-9]{2,}_[A-Z0-9]{8}\b")
    names = set()
    for m in rec:
        names.update(pat.findall(str(m.get("text") or "")))
    return Result(
        "C91-rotations", ["C91"],
        "distinct peer-to-peer announcement names within the capture",
        "the announcement name rotated seven times within five minutes",
        "%d distinct advertised names in the same five-minute capture"
        % len(names),
        PASS if len(names) == 7 else FAIL, [rel])


@check("C92-unprivileged-truth", ["C92", "C95"],
       "the unprivileged sweep found only real ports")
def c92_truth(pkg):
    """Compare the unprivileged sweep's hits with the cable ground truth.

    The sweep runs with no cable and no root; the ground truth is read over
    the debug cable at the same time. Every port the sweep reached must be one
    the handset really had open, or the search result would be an artefact.
    """
    hj = "05_port_search/results/port_20260814-213019/hunt.json"
    tt = "05_port_search/results/port_20260814-213019/truth.txt"
    doc = pkg.json(hj)
    truth = set()
    for line in pkg.text(tt).splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            truth.add(int(parts[1]))
    reached = set(int(h["port"]) for h in doc.get("open_ports_seen") or []
                  if h.get("port"))
    if not truth or not reached:
        raise NoData("the port-search record carries no ground truth or no hits")
    bogus = sorted(reached - truth)
    return Result(
        "C92-unprivileged-truth", ["C92", "C95"],
        "the unprivileged sweep found only real ports",
        "an ordinary network user finds the listening port",
        "%d of %d real ports reached by an unprivileged sweep, %d false "
        "positives" % (len(reached & truth), len(truth), len(bogus)),
        PASS if not bogus and reached else FAIL, [hj, tt])


@check("C95-sweep-pixel", ["C95", "C113"],
       "sweep time to find the service on the first handset")
def c95_pixel(pkg):
    """Average the sweep times recorded on the first handset model.

    The two handset models are told apart by the ``model`` field of each
    suite's environment phase, never by name matching, and the model strings
    themselves are not compared with any literal.
    """
    rels = pkg.glob("06_peer_substitution/results/handset2_*/results.json")
    by_model = {}
    for rel in rels:
        ph = pkg.json(rel).get("phases") or {}
        model = (ph.get("0_environment") or {}).get("model")
        s = _num((ph.get("3_attack") or {}).get("scan_seconds"))
        if model and s is not None:
            by_model.setdefault(model, []).append((s, rel))
    if not by_model:
        raise NoData("no suite record carries a timed sweep")
    fastest = min(by_model, key=lambda m: statistics.mean(
        [s for s, _ in by_model[m]]))
    xs = [s for s, _ in by_model[fastest]]
    ok = _within(statistics.mean(xs), 1.1)
    return Result(
        "C95-sweep-pixel", ["C95", "C113"],
        "sweep time to find the service on the first handset",
        "a local sweep found the service in an average of 1.1 seconds on the "
        "Pixel",
        "mean %.2f s over %d sweeps (%s), fastest single sweep %.2f s"
        % (statistics.mean(xs), len(xs),
           ", ".join("%.2f" % s for s in sorted(xs)), min(xs)),
        PASS if ok else FAIL, [r for _, r in by_model[fastest]],
        "the handset is selected as the one with the lower mean sweep time, "
        "not by name, so anonymising the model strings cannot change which "
        "runs are compared. The paper prints 1.1 s, which is the fastest "
        "single sweep this package holds for that handset (%.2f s). The %d "
        "sweeps it ships are %s, and their mean is %.2f s. All of them are "
        "in the files listed above."
        % (min(xs), len(xs), ", ".join("%.2f s" % s for s in sorted(xs)),
           statistics.mean(xs)))


@check("C95-sweep-galaxy", ["C95", "C113"],
       "sweep time to find the service on the second handset")
def c95_galaxy(pkg):
    """Average the sweep times recorded on the other handset model."""
    rels = pkg.glob("06_peer_substitution/results/handset2_*/results.json")
    by_model, same_subnet = {}, {}
    for rel in rels:
        ph = pkg.json(rel).get("phases") or {}
        env = ph.get("0_environment") or {}
        model = env.get("model")
        s = _num((ph.get("3_attack") or {}).get("scan_seconds"))
        if model and s is not None:
            by_model.setdefault(model, []).append((s, rel))
            same_subnet.setdefault(model, set()).add(bool(env.get("same_subnet")))
    if len(by_model) < 2:
        raise NoData("only one handset model has a timed sweep in this package")
    slowest = max(by_model, key=lambda m: statistics.mean(
        [s for s, _ in by_model[m]]))
    xs = [s for s, _ in by_model[slowest]]
    ok = _within(statistics.mean(xs), 5.5)
    return Result(
        "C95-sweep-galaxy", ["C95", "C113"],
        "sweep time to find the service on the second handset",
        "5.5 seconds on the Galaxy",
        "mean %.2f s over %d sweeps (%s)"
        % (statistics.mean(xs), len(xs),
           ", ".join("%.2f" % s for s in sorted(xs))),
        PASS if ok else FAIL, [r for _, r in by_model[slowest]],
        "the handset is selected as the one with the higher mean sweep time, "
        "not by name. The separation the same sentence attaches to this "
        "figure is checked separately as C95-galaxy-offlink")


@check("C95-galaxy-offlink", ["C95", "C113"],
       "whether the second handset's sweeps were off-link")
def c95_offlink(pkg):
    """Test whether the timed sweeps of the slower handset were routed.

    The suite records, for each run, whether the attacking laptop and the
    handset shared a subnet. The sentence that quotes the slower sweep time
    also says the handset was 25 km away in a different city, so the flag is
    what decides whether the number and the distance belong to one experiment.
    """
    rels = pkg.glob("06_peer_substitution/results/handset2_*/results.json")
    by_model, subnet = {}, {}
    for rel in rels:
        ph = pkg.json(rel).get("phases") or {}
        env = ph.get("0_environment") or {}
        model = env.get("model")
        s = _num((ph.get("3_attack") or {}).get("scan_seconds"))
        if model and s is not None:
            by_model.setdefault(model, []).append((s, rel))
            subnet.setdefault(model, []).append(bool(env.get("same_subnet")))
    if len(by_model) < 2:
        raise NoData("only one handset model has a timed sweep in this package")
    slowest = max(by_model, key=lambda m: statistics.mean(
        [s for s, _ in by_model[m]]))
    flags = subnet[slowest]
    offlink = sum(1 for f in flags if not f)
    return Result(
        "C95-galaxy-offlink", ["C95", "C113"],
        "whether the second handset's sweeps were off-link",
        "the Galaxy was ~25 km away in a different city when that sweep was "
        "timed",
        "%d of %d timed sweeps of that handset were recorded off-link; %d were "
        "recorded with the attacker on the same subnet"
        % (offlink, len(flags), len(flags) - offlink),
        PASS if offlink == len(flags) else FAIL,
        [r for _, r in by_model[slowest]],
        "the paper attaches the 25 km figure to the timed sweep. The %d "
        "timed sweeps of that handset in this package are each recorded with "
        "the attacker on the same subnet, in the files listed above. The "
        "off-link records for that handset are the remote_* runs, and none "
        "of them carries a timed sweep of the candidate set, so the distance "
        "and the sweep time are not recorded together in this package."
        % (len(flags),))


@check("C95-scan-matches-cable", ["C95", "C92"],
       "the swept port equalled the port read over the cable")
def c95_match(pkg):
    """Confirm every timed sweep found exactly the port the cable reported."""
    rels = pkg.glob("06_peer_substitution/results/handset2_*/results.json")
    total = agree = 0
    used = []
    for rel in rels:
        att = (pkg.json(rel).get("phases") or {}).get("3_attack") or {}
        if att.get("port_from_scan") is None:
            continue
        used.append(rel)
        total += 1
        if att.get("port_from_scan") == att.get("port_from_log"):
            agree += 1
    if not total:
        raise NoData("no suite record compares a swept port with the cable")
    return Result(
        "C95-scan-matches-cable", ["C95", "C92"],
        "the swept port equalled the port read over the cable",
        "the port found by unprivileged sweep is the real listening port",
        "%d of %d timed sweeps agreed with the cable ground truth"
        % (agree, total),
        PASS if agree == total else FAIL, used)


@check("C96-sessions", ["C96"],
       "logged sessions that left and rejoined the infrastructure Wi-Fi")
def c96(pkg):
    """Count the recorded sessions carrying a measured reassociation time.

    A session counts when its record carries a ``wlan0_back`` figure, which is
    the measured time for the handset's ordinary Wi-Fi association to return.
    """
    n, files = 0, []
    for rel in pkg.glob("06_peer_substitution/results/runall_*/results.json"):
        rounds = pkg.json(rel).get("rounds") or []
        k = sum(1 for r in rounds if _num(r.get("wlan0_back")) is not None)
        if k:
            n += k
            files.append(rel)
    wt = 0
    for rel in pkg.glob("04_exposure_window/results/window_test_*.json"):
        k = sum(1 for r in pkg.json(rel) or []
                if _num(r.get("wlan0_back")) is not None)
        if k:
            wt += k
            files.append(rel)
    if not files:
        raise NoData("no record carries a measured reassociation time")
    return Result(
        "C96-sessions", ["C96"],
        "logged sessions that left and rejoined the infrastructure Wi-Fi",
        "across over 60 logged sessions",
        "%d sessions with a measured reassociation time in the address-family "
        "runs, %d more in the lifetime runs, %d in total" % (n, wt, n + wt),
        PASS if n > 60 else FAIL, files)


@check("C87-address-families", ["C87", "C03"],
       "one port answered on every address family the handset held")
def c87(pkg):
    """Count the rounds in which all four address families answered one port.

    Each round records the single port the endpoint bound and the time each
    family first answered on it. A round in which four families answered is a
    round in which the wildcard bind was reachable through all four.
    """
    rels = pkg.glob("06_peer_substitution/results/runall_*/results.json")
    if not rels:
        raise NoData("no address-family record is in this package")
    fams, four, total, used = set(), 0, 0, []
    for rel in rels:
        rounds = pkg.json(rel).get("rounds") or []
        if rounds:
            used.append(rel)
        for r in rounds:
            fa = r.get("first_answer") or {}
            total += 1
            fams.update(fa)
            if len(fa) >= 4 and r.get("port"):
                four += 1
    return Result(
        "C87-address-families", ["C87", "C03"],
        "one port answered on every address family the handset held",
        "the same port answered through IPv4, IPv6 link-local, stable global "
        "IPv6, and IPv6 privacy addresses",
        "%d of %d rounds answered on four families at one port; families seen: "
        "%s" % (four, total, ", ".join(sorted(fams))),
        PASS if four > 0 and len(fams) >= 4 else FAIL, used)


# ---------------------------------------------------------------------------
# Checks: the reverse direction and the radio
# ---------------------------------------------------------------------------

@check("C104-outbound-zero", ["C104"],
       "no file arrived in the reverse direction")
def c104_zero(pkg):
    """Count the outbound runs and the files that arrived in each."""
    rels = pkg.glob("08_outbound/results/outbound_*/log.txt")
    if not rels:
        raise NoData("no outbound record is in this package")
    counts, used = [], []
    pat = re.compile(r"files that arrived on this Mac:\s*(\d+)")
    for rel in rels:
        m = pat.search(pkg.text(rel))
        if m:
            counts.append(int(m.group(1)))
            used.append(rel)
    if not counts:
        raise NoData("no outbound record reports an arrival count")
    return Result(
        "C104-outbound-zero", ["C104"], "no file arrived in the reverse direction",
        "the reverse direction did not deliver",
        "%d outbound runs with a result, %d files arrived in total"
        % (len(counts), sum(counts)),
        PASS if sum(counts) == 0 else FAIL, used)


@check("C104-band-conflict", ["C104"],
       "every outbound run recorded a concurrency conflict")
def c104_band(pkg):
    """Check each outbound phone log for one of the two conflict messages."""
    rels = pkg.glob("08_outbound/results/outbound_*/phone_log.txt")
    if not rels:
        raise NoData("no outbound phone log is in this package")
    same, dbs, neither = 0, 0, []
    for rel in rels:
        t = pkg.text(rel)
        a = t.count("same band")
        b = t.count("DBS is not supported")
        same += a
        dbs += b
        if not a and not b:
            neither.append(rel)
    return Result(
        "C104-band-conflict", ["C104"],
        "every outbound run recorded a concurrency conflict",
        "the 5 GHz experiments recorded a same-band concurrency conflict, "
        "while the 2.4 GHz experiments recorded unavailable dual-band "
        "concurrency",
        "%d 'same band' lines and %d 'DBS is not supported' lines across %d "
        "phone logs; %d logs recorded neither"
        % (same, dbs, len(rels), len(neither)),
        PASS if not neither else FAIL, rels)


@check("C187-no-channel-hopping", ["C187", "C104"],
       "the channel-hopping marker never appears")
def c187(pkg):
    """Count occurrences of the channel-hopping log line across every device log.

    This is a negative result and the count must be zero: a single occurrence
    would mean the radio could have kept a second band available.
    """
    rels = (pkg.glob("08_outbound/results/outbound_*/phone_log.txt")
            + pkg.glob("06_peer_substitution/results/*/*logcat*.txt"))
    if not rels:
        raise NoData("no device log is in this package")
    n = sum(pkg.text(r).count("Channel hopping is supported") for r in rels)
    return Result(
        "C187-no-channel-hopping", ["C187", "C104"],
        "the channel-hopping marker never appears",
        "'Channel hopping is supported' does not appear",
        "%d occurrences across %d device logs" % (n, len(rels)),
        PASS if n == 0 else FAIL, rels)


@check("C111-preferred-channel", ["C111", "C160"],
       "the channel the country table selected")
def c111(pkg):
    """Extract every 'Preferred channels' line and check they all agree.

    The channel number is read out of the logs rather than assumed, and the
    country code itself is never read, since it is withheld for review.
    """
    rels = (pkg.glob("08_outbound/results/outbound_*/phone_log.txt")
            + pkg.glob("06_peer_substitution/results/*/*logcat*.txt"))
    pat = re.compile(r"Preferred channels:\s*\[([0-9,\s]*)\]")
    seen, used = set(), []
    for rel in rels:
        found = pat.findall(pkg.text(rel))
        if found:
            used.append(rel)
        for f in found:
            seen.add(tuple(int(x) for x in f.replace(" ", "").split(",") if x))
    if not used:
        raise NoData("no shipped device log records a preferred-channel line")
    single = len(seen) == 1 and len(next(iter(seen))) == 1
    return Result(
        "C111-preferred-channel", ["C111", "C160"],
        "the channel the country table selected",
        "the country entry used by our test device selected channel 44, and "
        "exactly one channel is advertised",
        "%d distinct preferred-channel lists across %d logs: %s"
        % (len(seen), len(used), sorted(seen)),
        PASS if single and next(iter(seen)) == (44,) else FAIL, used)


@check("C112-country-table", ["C112", "C111"],
       "the 263-entry country table")
def c112(pkg):
    """Report the country table as unverifiable from the shipped files.

    The table is delivered to the handset as server-side configuration rather
    than compiled into the native library, so restoring the library would not
    settle the claim. The advisory lookup table inside the shipped tooling
    holds a handful of entries for the operator's benefit and is explicitly
    not the delivered table, so counting it would be counting the wrong thing.
    """
    raise NoData(
        "the 263-entry table is delivered as server-side configuration and is "
        "read out of the phenotype blob, pulled as phenotype.pb in "
        "01_corpus/README.md quick start step 7. That blob needs root on a "
        "handset and is not part of this package. The advisory table inside "
        "07_apple_comparison/country_channel.py is a handful of entries for "
        "the operator and is not the delivered table")


# ---------------------------------------------------------------------------
# Checks: the tracking corpus
# ---------------------------------------------------------------------------

def census_table(pkg):
    """Read the transmitter and frame columns of the shipped device census.

    The census is a fixed-column text table whose header names the columns.
    The parser locates the header line, then reads the rows beneath the rule
    until the first blank line, splitting on runs of two or more spaces. Only
    the two numeric columns are taken; the class and self-metric columns are
    never compared with anything.

    Args:
        pkg: the Pkg to read from.

    Returns:
        A (rows, relative path) pair, where rows is a list of
        (transmitters, frames) integer pairs.

    Raises:
        NoData: the census file is absent or holds no recognisable table.
    """
    rel = "09_supporting/results/awdl_tracking_20260810_095848/census.txt"
    if not pkg.exists(rel):
        raise NoData("%s is not in this package" % rel)
    lines = pkg.text(rel).splitlines()
    head = None
    for i, line in enumerate(lines):
        if "transmitters" in line and "frames" in line:
            head = i
            break
    if head is None:
        raise NoData("%s carries no census table header" % rel)
    cols = re.split(r"\s{2,}", lines[head].strip())
    try:
        ti, fi = cols.index("transmitters"), cols.index("frames")
    except ValueError:
        raise NoData("%s does not name both census columns" % rel)
    rows = []
    for line in lines[head + 2:]:
        if not line.strip():
            break
        parts = re.split(r"\s{2,}", line.strip())
        if len(parts) > max(ti, fi) \
                and parts[ti].isdigit() and parts[fi].isdigit():
            rows.append((int(parts[ti]), int(parts[fi])))
    if not rows:
        raise NoData("%s carries no census rows" % rel)
    return rows, rel


@check("track-rows", ["C154", "C149"],
       "rows in the shipped frame corpus")
def track_rows(pkg):
    """Count the frame rows and cross-check them against the shipped census.

    The census file beside the corpus totals its own frame counts by class.
    Those totals must add up to the number of rows in the corpus, or the two
    files disagree with each other before either is compared with the paper.
    """
    t = tracking_frames(pkg)
    try:
        rows, rel = census_table(pkg)
        census_total = sum(f for _, f in rows)
    except NoData:
        rows, rel, census_total = [], None, None
    ok = census_total is None or census_total == len(t["rows"])
    return Result(
        "track-rows", ["C154", "C149"], "rows in the shipped frame corpus",
        "(internal cross-check: the corpus and its own census must agree)",
        "%d rows in frames.csv across %d capture files; the shipped census "
        "totals %s" % (len(t["rows"]), len(t["by_file"]),
                       census_total if census_total is not None else "n/a"),
        PASS if ok else FAIL, [t["path"]] + ([rel] if rel else []))


@check("track-genuine", ["C154"],
       "genuine frames against injected frames")
def track_genuine(pkg):
    """Split the corpus into genuine and injected frames and compare with 11,085.

    Two defensible splits exist and both are reported, because neither
    reaches the figure the appendix prints, and a reviewer is entitled to see
    that the shortfall is not an artefact of one arbitrary filter.
    """
    t = tracking_frames(pkg)
    genuine = len(t["genuine"])
    not900 = len(t["rows"]) - len(t["metric900"])
    ok = 11085 in (genuine, not900)
    return Result(
        "track-genuine", ["C154"], "genuine frames against injected frames",
        "100.0 per cent of 11,085 genuine frames",
        "%d genuine frames excluding the injector's %d, or %d frames excluding "
        "only the injector's headline self metric; neither is 11,085"
        % (genuine, len(t["injected"]), not900),
        PASS if ok else FAIL, [t["path"]],
        "the paper prints 11,085. The shipped capture, %s, gives %d genuine "
        "frames when the injector's %d are excluded, and %d when only the "
        "injector's headline self metric is excluded. The injector is the "
        "single transmitter emitting the Mosey protocol version with a self "
        "metric other than Mosey's own. Neither split reaches the printed "
        "count, so that count is over a frame set other than the one shipped "
        "here." % (t["path"], genuine, len(t["injected"]), not900))


@check("track-sources", ["C149", "C125"],
       "distinct source addresses in the corpus and in one session")
def track_sources(pkg):
    """Count distinct source addresses overall and within each capture file.

    A capture file is the closest thing in the shipped corpus to "one
    session", so the per-file maximum is the figure the appendix's "23 of
    them in one session" has to be measured against. Addresses are counted,
    never compared with a literal.
    """
    t = tracking_frames(pkg)
    per_file = {f: len(set(r.get("src", "") for r in rows))
                for f, rows in t["by_file"].items()}
    mosey_per_file = {}
    for r in t["mosey"]:
        mosey_per_file.setdefault(r.get("file", ""), set()).add(r.get("src", ""))
    best_mosey = max((len(v) for v in mosey_per_file.values()), default=0)
    best_all = max(per_file.values(), default=0)
    return Result(
        "track-sources", ["C149", "C125"],
        "distinct source addresses in the corpus and in one session",
        "the handset used 23 link-layer addresses in one session, and that "
        "session contains 25 addresses in total",
        "%d distinct source addresses across the whole corpus; the busiest "
        "single capture holds %d addresses in total and %d belonging to the "
        "handset" % (len(t["srcs"]), best_all, best_mosey),
        PASS if best_mosey == 23 and best_all == 25 else FAIL, [t["path"]],
        "the paper prints 23 handset addresses in one session, out of 25 in "
        "that session. In the shipped capture, %s, the busiest single capture "
        "holds %d addresses in total and %d belonging to the handset, and the "
        "distinct handset addresses per capture file are %s. No shipped "
        "capture reaches the printed pair, so that pair is over a session "
        "other than the ones shipped here."
        % (t["path"], best_all, best_mosey,
           sorted((len(v) for v in mosey_per_file.values()), reverse=True)))


@check("track-census-consistency", ["C149"],
       "the census transmitter count matches the corpus")
def track_census(pkg):
    """Check the shipped census's transmitter total against the corpus itself."""
    t = tracking_frames(pkg)
    rows, rel = census_table(pkg)
    total_tx = sum(tx for tx, _ in rows)
    return Result(
        "track-census-consistency", ["C149"],
        "the census transmitter count matches the corpus",
        "(internal cross-check: the corpus and its own census must agree)",
        "census names %d transmitters, the corpus holds %d distinct source "
        "addresses" % (total_tx, len(t["srcs"])),
        PASS if total_tx == len(t["srcs"]) else FAIL, [t["path"], rel])


# ---------------------------------------------------------------------------
# Checks: the software corpus
# ---------------------------------------------------------------------------

def _sha_map(pkg, rel):
    """Read a SHA256SUMS file into a {filename: digest} mapping.

    Args:
        pkg: the Pkg to read from.
        rel: package-relative path of the sums file.

    Returns:
        A dict mapping the recorded filename to its hex digest.

    Raises:
        NoData: the file is absent.
    """
    out = {}
    for line in pkg.text(rel).splitlines():
        parts = line.split()
        if len(parts) == 2:
            out[parts[1]] = parts[0]
    return out


@check("C130-apk-identity", ["C130", "C131"],
       "the same application packages ship to both vendors")
def c130(pkg):
    """Compare the recorded package digests between the two build captures."""
    rels = pkg.glob("01_corpus/results/build_*/SHA256SUMS.txt")
    if len(rels) < 2:
        raise NoData("fewer than two build captures are in this package")
    maps = [_sha_map(pkg, r) for r in rels]
    apks = sorted(set(maps[0]) & set(maps[1]) & set(
        k for m in maps for k in m if k.endswith(".apk")))
    same = [k for k in apks if maps[0][k] == maps[1][k]]
    return Result(
        "C130-apk-identity", ["C130", "C131"],
        "the same application packages ship to both vendors",
        "the same build ships to both handset vendors",
        "%d of %d application packages recorded in both captures have "
        "identical digests" % (len(same), len(apks)),
        PASS if apks and len(same) == len(apks) else FAIL, rels)


@check("C132-native-identity", ["C132"],
       "the native library was byte-identical across two copies")
def c132(pkg):
    """Compare the native library digest between the two build captures.

    Reported as NO DATA when only one capture records a digest for it: one
    recorded sum cannot establish identity between two copies, and asserting
    it would be inventing the second measurement.
    """
    rels = pkg.glob("01_corpus/results/build_*/SHA256SUMS.txt")
    if not rels:
        raise NoData("no build capture is in this package")
    have = []
    for rel in rels:
        m = _sha_map(pkg, rel)
        for k, v in m.items():
            if k.endswith(".so"):
                have.append((rel, k, v))
    if len(have) < 2:
        raise NoData(
            "only %d capture records a digest for the native library, so "
            "byte-identity between two copies cannot be established from this "
            "package. The library itself was stripped before packaging"
            % len(have))
    digests = set(v for _, _, v in have)
    return Result(
        "C132-native-identity", ["C132"],
        "the native library was byte-identical across two copies",
        "the link-layer library remained byte-identical across the two copies",
        "%d recorded digests, %d distinct" % (len(have), len(digests)),
        PASS if len(digests) == 1 else FAIL, rels)


@check("C134-build-code", ["C134", "C119"],
       "both captures record the same analysed release")
def c134(pkg):
    """Extract the version code from each build capture and compare them."""
    rels = pkg.glob("01_corpus/results/build_*/IDENTITY.txt")
    if not rels:
        raise NoData("no build capture is in this package")
    codes = set()
    for rel in rels:
        for m in re.finditer(r"versionCode=(\d+)", pkg.text(rel)):
            codes.add(m.group(1))
    return Result(
        "C134-build-code", ["C134", "C119"],
        "both captures record the same analysed release",
        "the analysed release is build 39073",
        "%d capture(s), version codes recorded: %s"
        % (len(rels), ", ".join(sorted(codes)) or "none"),
        PASS if codes == {"39073"} else FAIL, rels)


@check("C189-permissions", ["C189"],
       "the manifest permission count")
def c189(pkg):
    """Report the permission count as unverifiable without the packages.

    The check is a one-command manifest read once the packages are restored;
    the packages were stripped before this tree was assembled.
    """
    raise NoData(
        "counting uses-permission entries needs mosey_base.apk and its splits, "
        "which were stripped before packaging. Their digests are recorded in "
        "01_corpus/results/build_39073_20260819-080016/SHA256SUMS.txt and "
        "01_corpus/results/build_39073_20260819-114232/SHA256SUMS.txt")


# ---------------------------------------------------------------------------
# Checks: the runtime string evidence
# ---------------------------------------------------------------------------

@check("C186-state-strings", ["C186"],
       "the three state-transition strings appear in device logs")
def c186(pkg):
    """Search the shipped device logs for each state-transition marker."""
    wanted = ["Server is now listening on port",
              "AWAITING_LOCAL_CONFIRMATION",
              "Mosey invoking Accept"]
    rels = (pkg.glob("06_peer_substitution/results/*/*logcat*.txt")
            + pkg.glob("06_peer_substitution/results/*/run.log")
            + pkg.glob("08_outbound/results/outbound_*/phone_log.txt"))
    if not rels:
        raise NoData("no device log is in this package")
    blob = "\n".join(pkg.text(r) for r in rels)
    found = [w for w in wanted if w in blob]
    return Result(
        "C186-state-strings", ["C186"],
        "the three state-transition strings appear in device logs",
        "each state transition writes one of three strings",
        "%d of %d strings found across %d device logs: %s"
        % (len(found), len(wanted), len(rels), found),
        PASS if len(found) == len(wanted) else FAIL, rels)


@check("C188-refusal-strings", ["C185", "C188"],
       "the six refusal strings were driven and read back")
def c188(pkg):
    """Search the shipped device logs for each of the six refusal strings.

    The count is computed and reported, but the verdict is NO DATA rather
    than FAIL: the package ships logs from the trigger, attack and upload-key
    experiments, and none of them is a recording of a refusal-path drive, so
    the shortfall says what was packaged and not what was run.
    """
    wanted = ["Failing discover request: deviceName is null.",
              "Failing ask request: invalid request.",
              "Failing ask request: localDeviceName is null",
              "Unsupported content type",
              "TotalBytes is missing",
              "Share target entry is missing."]
    rels = (pkg.glob("06_peer_substitution/results/*/*logcat*.txt")
            + pkg.glob("06_peer_substitution/results/*/run.log")
            + pkg.glob("08_outbound/results/outbound_*/phone_log.txt"))
    blob = "\n".join(pkg.text(r) for r in rels)
    found = [w for w in wanted if w in blob]
    raise NoData(
        "no shipped log records a refusal-path drive: %d of the 6 refusal "
        "strings appear anywhere in the %d device logs this package ships "
        "(%s). The logs present are from the trigger, attack and upload-key "
        "experiments" % (len(found), len(rels), found or "none"))


# ---------------------------------------------------------------------------
# Checks: claims whose evidence is not in the package at all
# ---------------------------------------------------------------------------

@check("C11-deviations", ["C11", "C29", "C162"],
       "19 deviations, 10 security-critical, over 26 properties")
def c11(pkg):
    """Report the comparison matrix as absent from the package.

    The counts are a classification over the rows of the comparison table,
    whose source file is not in the package, so there is nothing to count.
    """
    raise NoData(
        "the 26-property comparison table is built from figures/table_"
        "comparison.tex, which is not in this package, so its rows cannot be "
        "counted or classified")


@check("C72-matrix-adoption", ["C72", "C66", "C147"],
       "315 of 330 and 252 of 264 frames naming the forged root")
def c72(pkg):
    """Report the injected-frame campaign as having no run record.

    The only V-labelled outputs in the package are the offline harness's dry
    runs against a synthetic room, which transmit nothing and must never be
    presented as the campaign.

    The campaign transcripts and captures do ship, under
    03_election/results/injection_sessions/. What is missing is the computation:
    deriving an adoption count from a session means pairing each burst window
    with the responding device's own frames in the capture, and no check here
    does that yet. So this stays NO DATA as a limitation of this verifier and
    not of the evidence.
    """
    raise NoData(
        "this verifier does not compute an adoption count. The campaign "
        "transcripts, frame bytes and captures ship under "
        "03_election/results/injection_sessions/, and the offline harness dry "
        "runs under 10_offline_harness/results/ are tooling validation and not "
        "the campaign. Pairing a burst window with the responding device's "
        "frames is not implemented here. See 03_election/results/README.md")


@check("C153-parser-recount", ["C153", "C154"],
       "93 V2 frames recovered by the calibrated parser")
def c153(pkg):
    """Report the parser calibration as having no capture to recount."""
    raise NoData(
        "the recount runs over the session pcap, which is not in this package. "
        "The twelve captures the frame corpus was decoded from are named in the "
        "'file' column of "
        "09_supporting/results/awdl_tracking_20260810_095848/frames.csv and "
        "none of them ships")


@check("C182-visibility", ["C182", "C184"],
       "159 paired observations across 42 device captures")
def c182(pkg):
    """Report the visibility-enforcement capture set as absent."""
    raise NoData(
        "no record in this package pairs a visibility setting with a local "
        "device name; the 42 device captures behind the 83/76 split are not "
        "here")


@check("C20-gates", ["C20", "C50", "C63"],
       "twelve gates on the path through completed upload")
def c20(pkg):
    """Report the handler gate count as needing the stripped packages."""
    raise NoData(
        "counting guard branches in the /Discover, /Ask and /Upload handlers "
        "needs the dex from mosey_base.apk, which was stripped before "
        "packaging. 02_static_analysis ships the tools but has no recorded "
        "output; see 02_static_analysis/results/README.md")


@check("C21-sender-keys", ["C21", "C55", "C180"],
       "nine sender keys, five of which reach the owner's screen")
def c21(pkg):
    """Report the property-list field table as needing the stripped packages."""
    raise NoData(
        "tracing each property-list key from the parsed dictionary to the "
        "share-target constructor needs the dex from mosey_base.apk, which was "
        "stripped before packaging")


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def _paint(status, colour):
    """Return the status marker, optionally wrapped in an ANSI colour.

    Args:
        status: PASS, FAIL or NO_DATA.
        colour: True to emit ANSI escapes.

    Returns:
        A fixed-width marker string, so that the three outcomes line up and
        NO DATA is visually distinct from both PASS and FAIL.
    """
    mark = {PASS: "[ PASS  ]", FAIL: "[ FAIL  ]", NO_DATA: "[NO DATA]"}[status]
    if not colour:
        return mark
    code = {PASS: "32", FAIL: "31", NO_DATA: "33"}[status]
    return "\033[%sm%s\033[0m" % (code, mark)


def run_checks(pkg, only=None):
    """Run every registered check, or the subset selected by an identifier.

    Args:
        pkg: the Pkg to read from.
        only: None to run everything, or a string matched against each check's
            identifier and its claim identifiers. An exact match on either
            selects that check; otherwise a case-insensitive prefix match on
            the identifier or an exact match on a claim identifier selects it,
            so that "C92" runs every C92 check.

    Returns:
        A list of Result objects in registration order.

    Raises:
        SystemExit: `only` matched no check, which is a user error worth
            reporting rather than an empty run.
    """
    chosen = []
    for ident, claims, title, fn in CHECKS:
        if only is None:
            chosen.append((ident, claims, title, fn))
            continue
        key = only.strip()
        if (key.lower() == ident.lower()
                or key.upper() in [c.upper() for c in claims]
                or ident.lower().startswith(key.lower() + "-")):
            chosen.append((ident, claims, title, fn))
    if only is not None and not chosen:
        raise SystemExit(
            "no check matches %r. Known identifiers:\n  %s"
            % (only, "\n  ".join(i for i, _, _, _ in CHECKS)))

    out = []
    for ident, claims, title, fn in chosen:
        try:
            out.append(fn(pkg))
        except NoData as exc:
            out.append(Result(ident, claims, title, "(see the paper)",
                              "not computable from this package", NO_DATA,
                              [], str(exc)))
        except Exception as exc:                              # noqa: BLE001
            # A check that crashes is a fault in this verifier, not a finding
            # about the paper. It is reported as a FAIL so that it is loud and
            # sets the exit status, and its computed field says plainly that
            # the check itself broke, so no reader can mistake it for a
            # disagreement with the paper. The remaining checks still run.
            out.append(Result(
                ident, claims, title, "(see the paper)",
                "the check itself raised %s: %s" % (type(exc).__name__, exc),
                FAIL, [],
                "this is a defect in verify_claims.py, not a finding about "
                "the paper"))
    return out


def report(results, stream, colour):
    """Print the full report and return the three outcome counts.

    Args:
        results: the Result objects to print.
        stream: an open text stream to write to.
        colour: True to use ANSI colour for the status markers.

    Returns:
        A (passed, failed, nodata) tuple of counts.
    """
    npass = nfail = nnd = 0
    for r in results:
        if r.status == PASS:
            npass += 1
        elif r.status == FAIL:
            nfail += 1
        else:
            nnd += 1
        stream.write("%s %-24s %s\n" % (_paint(r.status, colour), r.ident,
                                        r.title))
        stream.write("           paper    : %s\n" % r.paper)
        stream.write("           computed : %s\n" % r.computed)
        if r.note:
            stream.write("           note     : %s\n" % r.note)
        if r.files:
            # Long file lists are elided in the printed report so that one
            # check cannot bury the rest. The --json output always carries
            # every path in full.
            shown, rest = r.files[:6], r.files[6:]
            stream.write("           read     : %s\n" % shown[0])
            for f in shown[1:]:
                stream.write("                      %s\n" % f)
            if rest:
                stream.write("                      ... and %d more file(s); "
                             "--json lists them all\n" % len(rest))
        stream.write("\n")
    return npass, nfail, nnd


def main(argv=None):
    """Parse arguments, run the checks, print the report and set the exit code.

    Args:
        argv: argument list, defaulting to sys.argv[1:].

    Returns:
        0 when no check FAILed, otherwise 1. NO DATA never sets a non-zero
        status, because a reviewer cannot resolve a missing file by re-running.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(
        prog="verify_claims.py",
        description="Re-derive the paper's headline numbers from the evidence "
                    "shipped in this package. No hardware, no network, no "
                    "handset: it reads only the stored result files.",
        epilog="Exit status is 1 if any check FAILs, and 0 otherwise. NO DATA "
               "marks a claim whose supporting file is not in the package and "
               "is never counted as a pass.")
    ap.add_argument(
        "--root", default=here, metavar="DIR",
        help="path to the artefact package, i.e. the directory holding "
             "01_corpus, 02_static_analysis and the rest. Defaults to the "
             "directory this script lives in, so the usual invocation needs "
             "no arguments.")
    ap.add_argument(
        "--claim", default=None, metavar="ID",
        help="run one check instead of all of them. Accepts a check "
             "identifier such as C92-parity, or a paper claim identifier such "
             "as C92, which runs every check bearing on that claim. Use "
             "--list to see the identifiers.")
    ap.add_argument(
        "--json", default=None, metavar="FILE",
        help="write the full structured result set to FILE as JSON, carrying "
             "a summary object and one entry per check with its paper value, "
             "computed value, status and source files. The human-readable "
             "report is still printed.")
    ap.add_argument(
        "--list", action="store_true",
        help="list every check identifier with the paper claims it bears on, "
             "then exit without running anything.")
    ap.add_argument(
        "--no-colour", action="store_true",
        help="never use ANSI colour in the status markers. Colour is off by "
             "default when standard output is not a terminal, so this is only "
             "needed to suppress it in a terminal.")
    ap.add_argument(
        "--quiet", action="store_true",
        help="print only the summary line and any FAIL or NO DATA blocks, "
             "suppressing the blocks for checks that passed.")
    args = ap.parse_args(argv)

    if args.list:
        for ident, claims, title, _ in CHECKS:
            print("%-24s %-22s %s" % (ident, ",".join(claims), title))
        return 0

    pkg = Pkg(args.root)
    if not os.path.isdir(pkg.path("04_exposure_window")):
        sys.stderr.write(
            "verify_claims.py: %s does not look like the artefact package "
            "(no 04_exposure_window directory). Pass --root.\n" % pkg.root)
        return 2

    results = run_checks(pkg, args.claim)
    colour = (not args.no_colour) and sys.stdout.isatty() \
        and os.environ.get("NO_COLOR") is None

    print("=" * 78)
    print("verify_claims.py: the paper's numbers, recomputed from the shipped "
          "evidence")
    print("package: %s" % pkg.root)
    print("=" * 78)
    print()

    shown = [r for r in results if not (args.quiet and r.status == PASS)]
    npass, nfail, nnd = report(shown, sys.stdout, colour)
    if args.quiet:
        npass = sum(1 for r in results if r.status == PASS)
        nfail = sum(1 for r in results if r.status == FAIL)
        nnd = sum(1 for r in results if r.status == NO_DATA)

    print("-" * 78)
    print("SUMMARY  %d checks:  %d PASS   %d FAIL   %d NO DATA"
          % (len(results), npass, nfail, nnd))
    if nfail:
        print("FAILED   %s" % ", ".join(r.ident for r in results
                                        if r.status == FAIL))
    if nnd:
        print("NO DATA  %s" % ", ".join(r.ident for r in results
                                        if r.status == NO_DATA))
    print("-" * 78)

    if args.json:
        payload = {"summary": {"checks": len(results), "pass": npass,
                               "fail": nfail, "no_data": nnd,
                               "root": pkg.root},
                   "results": [r.as_dict() for r in results]}
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=False)
            fh.write("\n")
        print("wrote %s" % args.json)

    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
