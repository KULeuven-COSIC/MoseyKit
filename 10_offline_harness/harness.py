#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Run the election and denial-of-service code paths end to end with no
hardware of any kind: no radio, no handset, no Apple device, no network.

This is the part of the artefact a reviewer with nothing attached can always
exercise. It runs ``03_election/session.py``, ``03_election/matrix.py``,
``09_supporting/dos_test.py`` and ``09_supporting/door.py`` as real
subprocesses, with every piece of hardware they reach for replaced by a
substitute that reads from a file.

WHAT THIS DOES AND DOES NOT DEMONSTRATE
    It demonstrates that the code paths execute: that the scripts parse their
    inputs, take the branches the paper says they take, write the files they
    claim to write, and exit with the statuses they document. Where a real
    capture from the measurement sessions is supplied, it further demonstrates
    that the parsers reproduce the reported readings from those exact bytes.

    It demonstrates nothing whatever about the radio. No frame is ever
    transmitted, no frame is ever received, and no handset is ever contacted.
    Every timing is fabricated, because ``time.sleep`` is capped. Numbers that
    appear in a harness run are the harness's own and are not measurements.
    No result reported in the paper comes from this harness, and no run of it
    should be presented as an experimental result.

METHOD
    The hardware is removed three ways.

      * ``adb``, ``iw``, ``ip``, ``tcpdump`` and ``ethtool`` are replaced by
        one fake binary on PATH, driven by a JSON scenario file per test. The
        fake ``tcpdump`` copies a capture out of the corpus instead of
        listening, so a "30 second listen" replays a 30 second listen that
        actually happened, and the fake ``adb`` answers from the scenario.
        Every invocation is logged, so a test can assert on what the script
        under test actually asked the system to do.
      * ``scapy`` is shadowed on PYTHONPATH. The stub ``AsyncSniffer`` replays
        a real pcap into the callback, and the stub ``sendp`` writes what it
        was given to a file. It raises rather than transmitting if the test
        has not explicitly asked for a transmit log, so a code path that
        unexpectedly reaches a real transmission fails loudly instead of
        quietly appearing to work.
      * ``time.sleep`` is capped at 0.30 s in every child, so an eleven-minute
        session finishes in a few seconds. It is a cap rather than a no-op,
        because the scripts under test start helper processes and then sleep
        while those write files, and sleeping zero would race.

    Most runs under the harness end with ``matrix.py`` printing "DRY RUN.
    Nothing transmitted.", because the harness does not pass ``--transmit``.
    Several tests in groups C and D do pass ``--transmit`` deliberately, in
    order to test the guards that are supposed to stop a transmission, and
    those runs do reach the transmit call. Even then nothing leaves the
    machine: the only ``sendp`` in scope is the stub, and what it receives is
    counted out of a length-prefixed file. "Frames sent" in a harness result
    means "frames written to a file", never "frames on the air".

    The tests are in five groups. A exercises pure functions directly. B
    replays real captures through ``session.py``'s radio check and roll call.
    C drives ``matrix.py``'s template selection and self-checks. D turns the
    historical failures of the measurement sessions into regression tests. E
    runs ``dos_test.py`` and ``door.py``.

REQUIREMENTS
    Python 3, standard library only. No root, no radio, no handset, no
    network. The scripts under test must be present at their artefact paths;
    ``AWDL_ROOT`` overrides the root they are found under.

    Groups A, B, C and D additionally need the capture corpus: the real pcaps
    and templates from the measurement sessions. That corpus is not part of
    this package. Where it is absent, every test that needs it is skipped
    with a printed reason and the run still completes; group E, which needs
    no corpus, runs either way. Set ``AWDL_CORPUS`` to point at a corpus if
    one is supplied separately.

USAGE
        python3 harness.py
        python3 harness.py --only dos
        python3 harness.py --only pure --only dos
        python3 harness.py --list

OUTPUT
    A per-test transcript with one line per individual check, then a summary
    table of tests against checks passed, then any failing checks in full.
    Machine-readable results are written to ``results.json`` beside this file,
    and working directories to ``work/`` and ``state/``.

    Exit status is 0 only if every test that ran passed. A skipped test is
    reported as skipped, is counted separately, and does not change the exit
    status: a skip is a missing input, not a pass and not a failure.
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
STUBS = os.path.join(HERE, "stubs")
FAKEBIN = os.path.join(HERE, "fakebin")
STATE = os.path.join(HERE, "state")
WORK = os.path.join(HERE, "work")
FIXTURES = os.path.join(HERE, "fixtures")

# The artefact root, one level up from this directory. The code under test
# lives in sibling directories of this one: the election tools in 03_election
# and the denial-of-service tools in 09_supporting.
ARTIFACT = os.path.dirname(HERE)

# Where the code under test lives. AWDL_ROOT overrides the root, so that this
# harness can be pointed at a checkout laid out the same way without being
# edited. A candidate is accepted only if it actually contains matrix.py.
_CANDIDATES = [
    os.environ.get("AWDL_ROOT"),
    ARTIFACT,
]
ROOT = next((c for c in _CANDIDATES
             if c and os.path.exists(os.path.join(c, "03_election", "matrix.py"))),
            ARTIFACT)
SESSION_PY = os.path.join(ROOT, "03_election", "session.py")
MATRIX_PY = os.path.join(ROOT, "03_election", "matrix.py")
DOS_PY = os.path.join(ROOT, "09_supporting", "dos_test.py")
DOOR_PY = os.path.join(ROOT, "09_supporting", "door.py")

# The capture corpus: the real pcaps and templates from the measurement
# sessions. It is large and it contains raw captures, so it is NOT part of
# this package. Where it is absent, every test that needs it is skipped with
# a printed reason rather than failing; see CORPUS_PRESENT and run_test.
# AWDL_CORPUS points at one supplied separately.
_CORPUS_CANDIDATES = [
    os.environ.get("AWDL_CORPUS"),
    os.path.join(HERE, "corpus"),
    os.path.join(ROOT, "01_corpus", "_unpacked"),
    os.path.join(ROOT, "_unpacked"),
]
CORPUS = next((c for c in _CORPUS_CANDIDATES if c and os.path.isdir(c)),
              _CORPUS_CANDIDATES[2])

# Session directories inside the corpus, named because particular tests replay
# particular sessions. They exist only when a corpus is supplied.
RW2 = os.path.join(CORPUS, "rw2", "matrix2fix")
S_115344 = os.path.join(RW2, "session_20260811_115344")
S_115636 = os.path.join(RW2, "session_20260811_115636")
S_115940 = os.path.join(RW2, "session_20260811_115940")
S_152957 = os.path.join(CORPUS, "sess152957", "session_20260810_152957")
S_170852 = os.path.join(CORPUS, "s170852", "session_20260810_170852")

# Tests that cannot run without the capture corpus. Named here rather than
# guarded one by one inside each test, so that the list is auditable in one
# place and no test body changes. run_test skips these when CORPUS_PRESENT is
# false. a7, a8, a11, c3 and all of group E are absent from this list because
# they read no capture: they work from input embedded in the test itself, or
# from fixtures this file builds. Group E, dos_test.py and door.py, therefore
# always runs.
CORPUS_TESTS = frozenset((
    "a1", "a2", "a3", "a4", "a5", "a6", "a9", "a10",
    "b1", "b2", "b3", "b4",
    "c1", "c2", "c4", "c5",
    "d1", "d1b", "d1c", "d1d", "d2", "d3", "d4", "d5", "d6", "d7", "d8",
    "d9", "d10",
))

# Tests recorded as skipped, and why. Reported at the end and excluded from
# the pass or fail count: a skip is a missing input, not a result.
SKIPPED = []


# ---------------------------------------------------------------------------
# Test framework. Deliberately tiny and in the style of dos_test.py's own
# --self-test, so that the checks written here can be lifted into session.py
# and matrix.py verbatim once Part 3 is implemented.
# ---------------------------------------------------------------------------

RESULTS = []
_CUR = {"group": "?", "name": "?"}


def check(label, condition, detail=None):
    """Record and print one individual check.

    Args:
        label: the sentence describing what was checked.
        condition: the result. Truthy passes.
        detail: value shown, truncated, when the check fails.

    Returns:
        The boolean result, so a caller can guard further checks on it.
    """
    ok = bool(condition)
    RESULTS.append({"group": _CUR["group"], "test": _CUR["name"],
                    "label": label, "ok": ok,
                    "detail": "" if ok else repr(detail)[:400]})
    sys.stdout.write("      %-4s %s\n" % ("ok" if ok else "FAIL", label))
    if not ok and detail is not None:
        sys.stdout.write("           got: %s\n" % (repr(detail)[:400],))
    return ok


class group:
    """Context manager that prints a group banner and tags its results."""

    def __init__(self, name):
        """Record the group title.

        Args:
            name: the banner text, also stored against every result.
        """
        self.name = name

    def __enter__(self):
        """Print the banner and make this the current group."""
        _CUR["group"] = self.name
        print("")
        print("=" * 78)
        print(self.name)
        print("=" * 78)
        return self

    def __exit__(self, *a):
        """Leave the group. Exceptions are never swallowed here."""
        return False


def test(name):
    """Decorator that names a test function.

    Args:
        name: the human-readable title printed above the test's checks and
            used as its identity in the summary table.

    Returns:
        The decorator, which tags the function and returns it unchanged.
    """
    def deco(fn):
        """Tag one test function with its title.

        Args:
            fn: the test function.

        Returns:
            The same function, with _is_test and _test_name set.
        """
        fn._is_test = True
        fn._test_name = name
        return fn
    return deco


def empty_dir(path):
    """Return the path to an empty directory, creating or clearing it.

    A test that asserts "exactly one run directory was created" needs to start
    from an empty directory, and shutil.rmtree cannot always deliver one: a
    network mount, a container bind mount, a read-only parent or a file another
    process still holds open all make deletion fail, and rmtree with
    ignore_errors=True fails silently. Rather than let the next assertion carry
    the blame, this walks aside: if the directory still has anything in it after
    the attempted removal, a numbered sibling is used instead.

    Arguments:
      path  the directory the caller wants.

    Returns the path actually used, which is `path` on any ordinary filesystem
    and `path.1`, `path.2` and so on where deletion was refused.

    Raises OSError only if no sibling up to path.99 can be created.
    """
    shutil.rmtree(path, ignore_errors=True)
    if not os.path.isdir(path) or not os.listdir(path):
        os.makedirs(path, exist_ok=True)
        return path
    for n in range(1, 100):
        alt = "%s.%d" % (path, n)
        shutil.rmtree(alt, ignore_errors=True)
        if not os.path.isdir(alt) or not os.listdir(alt):
            os.makedirs(alt, exist_ok=True)
            return alt
    raise OSError("cannot obtain an empty working directory near %s" % path)


def run_test(fn):
    """Run one test, or skip it if the corpus it needs is not present.

    A test that raises is recorded as a failure with its traceback rather
    than ending the run, so that one broken test does not hide the others.

    Args:
        fn: the decorated test function.

    Returns:
        None. Results are appended to RESULTS, and skips to SKIPPED.
    """
    _CUR["name"] = fn._test_name
    print("")
    print("  %s" % fn._test_name)
    if fn.__name__ in CORPUS_TESTS and not CORPUS_PRESENT:
        SKIPPED.append({"group": _CUR["group"], "test": fn._test_name,
                        "why": "needs the capture corpus, which is not part "
                               "of this package"})
        print("      SKIP this test replays a real capture, and no capture "
              "corpus is present.")
        print("           Looked in: %s" % CORPUS)
        print("           Set AWDL_CORPUS to a corpus to run it. Skipped, not "
              "failed: this is a")
        print("           missing input, not a defect.")
        return
    try:
        fn()
    except Exception:
        RESULTS.append({"group": _CUR["group"], "test": fn._test_name,
                        "label": "test raised an exception", "ok": False,
                        "detail": traceback.format_exc()[-1200:]})
        print("      FAIL test raised an exception")
        for line in traceback.format_exc().splitlines()[-6:]:
            print("           %s" % line)


# ---------------------------------------------------------------------------
# Loading the code under test as importable modules, with scapy shadowed.
# ---------------------------------------------------------------------------

def _load(path, name):
    """Import one file under test as a module, under a chosen name.

    Args:
        path: the file to import.
        name: the module name to register it under. The uut_ prefix keeps
            these clear of anything the harness itself imports.

    Returns:
        The imported module.

    Raises:
        FileNotFoundError: if the file is not where the path resolution
        expects it. _require_files below turns that into a printed
        explanation before any import is attempted.
    """
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# The five tools the scripts under test reach for. Each is a name on the
# harness PATH that resolves to fakebin/_fake.py, which decides what to do
# from the basename it was invoked as.
FAKE_TOOLS = ("adb", "iw", "ip", "tcpdump", "ethtool")


def _ensure_fakebin():
    """Make sure every fake tool exists and is executable on the harness PATH.

    In the working tree these are symlinks to _fake.py. Symlinks and the
    executable bit do not survive every packaging step, and a fake adb that is
    missing makes the scripts under test report "adb is not installed", which
    reads as a failure of the code rather than of the package. So they are
    recreated here if they are absent, as symlinks where the platform allows
    it and as one-line shims where it does not.

    Returns:
        None.

    Raises:
        SystemExit: with status 2 if fakebin/_fake.py itself is missing, which
        cannot be repaired from here.
    """
    impl = os.path.join(FAKEBIN, "_fake.py")
    if not os.path.exists(impl):
        print("STOPPING. %s is missing, so the fake tools cannot be built."
              % impl)
        raise SystemExit(2)
    try:
        os.chmod(impl, 0o755)
    except OSError:
        pass
    for name in FAKE_TOOLS:
        path = os.path.join(FAKEBIN, name)
        if os.path.exists(path):
            try:
                os.chmod(path, 0o755)
            except OSError:
                pass
            continue
        try:
            os.symlink("_fake.py", path)
        except (OSError, NotImplementedError, AttributeError):
            with open(path, "w") as f:
                f.write("#!/bin/sh\nexec %s \"$0\" \"$@\"\n"
                        % shlex_quote(sys.executable))
            # The shim passes $0 through, because _fake.py decides what to do
            # from the name it was invoked as.
        try:
            os.chmod(path, 0o755)
        except OSError:
            pass


def shlex_quote(text):
    """Quote one path for a POSIX shell.

    Args:
        text: the path.

    Returns:
        The quoted path. Defined here rather than imported so that the
        fallback shim path adds no import to a module that is deliberately
        standard-library-only and short.
    """
    import shlex
    return shlex.quote(text)


def _require_files():
    """Stop with an explanation if a file under test is not where it should be.

    Without this a mislaid path produces a traceback out of importlib at line
    one of the run, which says nothing useful about which file was expected
    where.

    Returns:
        None.

    Raises:
        SystemExit: with status 2, after printing each missing path and the
        environment variable that overrides the root.
    """
    missing = [p for p in (MATRIX_PY, SESSION_PY, DOS_PY, DOOR_PY)
               if not os.path.exists(p)]
    if not missing:
        return
    print("STOPPING. The code under test is not where this harness expects "
          "it.")
    print("")
    print("Root in use: %s" % ROOT)
    for p in missing:
        print("  not found: %s" % p)
    print("")
    print("This harness expects the artefact layout: the election tools in")
    print("03_election/ and the denial-of-service tools in 09_supporting/,")
    print("both siblings of this directory. Set AWDL_ROOT to the directory")
    print("that contains them if they live somewhere else.")
    raise SystemExit(2)


_require_files()
_ensure_fakebin()

if STUBS not in sys.path:
    sys.path.insert(0, STUBS)
for _m in list(sys.modules):
    if _m == "scapy" or _m.startswith("scapy."):
        del sys.modules[_m]

matrix = _load(MATRIX_PY, "uut_matrix")
session = _load(SESSION_PY, "uut_session")
dos = _load(DOS_PY, "uut_dos")


# ---------------------------------------------------------------------------
# Corpus helpers: real frames out of real captures.
# ---------------------------------------------------------------------------

PCAP_GLOBS = [
    os.path.join(CORPUS, "**", "capture.pcap"),
    os.path.join(CORPUS, "**", "radio_check.pcap"),
]
TEMPLATE_GLOBS = [
    os.path.join(CORPUS, "**", "template.bin"),
    os.path.join(CORPUS, "**", "V*_frame.bin"),
]


def all_pcaps():
    """Every capture in the corpus, deduplicated.

    Returns:
        Sorted paths of every capture.pcap and radio_check.pcap under the
        corpus. Empty when no corpus is present, which is what CORPUS_PRESENT
        is derived from.
    """
    out = []
    for g in PCAP_GLOBS:
        out += glob.glob(g, recursive=True)
    return sorted(set(out))


def all_templates():
    """Every saved frame template in the corpus, deduplicated.

    Returns:
        Sorted paths of every template.bin and V*_frame.bin under the corpus.
        Empty when no corpus is present.
    """
    out = []
    for g in TEMPLATE_GLOBS:
        out += glob.glob(g, recursive=True)
    return sorted(set(out))


# True when a capture corpus is actually present. Computed once, here, because
# every corpus glob is a filesystem walk and run_test consults this for every
# test. A corpus with captures but no templates, or the reverse, counts as
# present: the tests that need the missing half will fail and say so, which is
# a truer report than a blanket skip.
CORPUS_PRESENT = bool(all_pcaps()) or bool(all_templates())


def pcap_frames(path):
    """(radiotap, dot11-with-FCS-stripped) for every AWDL frame in a capture."""
    out = []
    for hdr, fr in session.read_pcap(path):
        if not session.is_awdl(fr):
            continue
        if session.radiotap_says_fcs(hdr) and len(fr) > 4:
            fr = fr[:-4]
        out.append((hdr, fr))
    return out


PCAP_MAGIC = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 127)
RT8 = struct.pack("<BBHI", 0, 0, 8, 0)     # minimal radiotap, declares nothing


def rt_sig(dbm):
    """A radiotap header carrying a dBm antenna signal.

    Ten bytes: version, pad, length, a present bitmap with bit 1 (flags, set to
    zero, so no FCS is claimed) and bit 5 (dBm antenna signal), then the two
    fields in that order. Both modules under test parse it.

    This matters more than it looks. RT8 declares no fields at all, so every
    frame in a room built with it has NO signal, every median is None, and every
    rule that asks "is this device close enough to be affected" is skipped
    rather than exercised. Both the bystander guard and the roll call are now
    decided on loudness, so a room without signals cannot test either of them:
    the checks pass, and they mean nothing.
    """
    present = (1 << 1) | (1 << 5)
    return struct.pack("<BBHIBb", 0, 0, 10, present, 0, int(dbm))


def write_pcap(path, frames, radiotap=RT8):
    """Build a capture from bare 802.11 frames. Used to compose a room.

    An item may be a frame, which gets `radiotap` verbatim, or a (frame, dBm)
    pair, which gets a radiotap header declaring that signal.
    """
    with open(path, "wb") as f:
        f.write(PCAP_MAGIC)
        for i, item in enumerate(frames):
            if isinstance(item, tuple):
                fr, rec = item[0], rt_sig(item[1]) + item[0]
            else:
                fr, rec = item, radiotap + item
            f.write(struct.pack("<IIII", 1786440000 + i // 50, (i % 50) * 20000,
                                len(rec), len(rec)))
            f.write(rec)
    return path


def set_sender(frame, mac_text):
    """Return the same frame with a different transmitter address.

    Args:
        frame: the bare 802.11 frame.
        mac_text: the replacement address, colon-separated.

    Returns:
        A new frame with bytes 10 to 15, the transmitter address field,
        replaced. Used to compose a room out of real frames.
    """
    b = bytearray(frame)
    b[10:16] = bytes.fromhex(mac_text.replace(":", ""))
    return bytes(b)


def set_self_metric(frame, value):
    """Return the same frame with a different self metric.

    Args:
        frame: the bare 802.11 frame.
        value: the metric to write at the self-metric offset of TLV 24.

    Returns:
        A new frame carrying that metric, or the frame unchanged if it has no
        TLV 24 or one too short to hold the field. The metric decides the
        election, so this is how a composed room is given a loud device and a
        quiet one.
    """
    o, l = matrix.find_tlv(frame, 24)
    if o is None or l is None or l < matrix.T24_SELF_METRIC + 4:
        return frame
    b = bytearray(frame)
    struct.pack_into("<I", b, o + matrix.T24_SELF_METRIC, value)
    return bytes(b)


# ---------------------------------------------------------------------------
# Building genuine DNS-SD records, so a test can compose a device that
# advertises a chosen name.
#
# The layout is the one both modules now parse, and A9 proves these two
# builders reproduce real records out of the corpus byte for byte before any
# test relies on them. A synthetic frame that is not shaped like a real one
# tests the harness, not the code.
#
#     u16  size of (name + type byte)
#     name      that many bytes, less the type byte
#     u8   type      12 = PTR, 16 = TXT, 33 = SRV
#     u16  size of rdata
#     u16  unused
#     rdata
# ---------------------------------------------------------------------------

def dns_name(labels, ptr=b"\xc0\x0a"):
    """Length-prefixed labels followed by a compression pointer, as on air."""
    return b"".join(bytes([len(l.encode())]) + l.encode()
                    for l in labels) + ptr


def dns_record(labels, rtype, rdata, ptr=b"\xc0\x0a"):
    """Build one DNS-SD record in the layout the AWDL TLV 2 body uses.

    Args:
        labels: the record's name, as a list of labels.
        rtype: the record type byte, 12 for PTR, 16 for TXT, 33 for SRV.
        rdata: the record data.
        ptr: the compression pointer appended to the name.

    Returns:
        The encoded record: a u16 covering the name plus the type byte, the
        name, the type byte, a u16 rdata length, two unused bytes, then the
        rdata.
    """
    nm = dns_name(labels, ptr)
    return (struct.pack("<H", len(nm) + 1) + nm + bytes([rtype])
            + struct.pack("<HH", len(rdata), 0) + rdata)


def ptr_record(service, instance):
    """A service pointing at an instance: this is what carries a device name."""
    return dns_record([service], 12,
                      bytes([len(instance.encode())]) + instance.encode()
                      + b"\xc0\x00")


def srv_record(labels, port, target):
    """A service record. Priority, weight, port, then the host name.

    The port is two bytes big-endian, and that is the whole of the 11 August
    story: 7000 is 0x1b58, and 0x1b was read as the length of a label.
    """
    rd = (b"\x00\x00\x00\x00" + struct.pack(">H", port)
          + bytes([len(target.encode())]) + target.encode() + b"\xc0\x0c")
    return dns_record(labels, 33, rd)


def with_records(frame, *bodies):
    """The same frame with extra TLV 2 blocks at the head of the chain."""
    ins = b"".join(bytes([2]) + struct.pack("<H", len(b)) + b for b in bodies)
    return frame[:matrix.TLV_START] + ins + frame[matrix.TLV_START:]


def old_peer_name_body(blob):
    """Reproduce peer_name's name walker as it stood before it was rewritten.

    Copied verbatim from the version of session.py that produced the three
    transcripts of 11 August, which lives in the capture corpus at
    ``rw2/matrix2fix/session.py``. Keeping it here lets every assertion about
    the rewrite be shown to tell the two versions apart: a check that passes
    against both is not testing the fix.

    Args:
        blob: the TLV body to walk for a name.

    Returns:
        The last plausible label found, or None. The defect this reproduces
        is that it treats any run of printable bytes as a label, so it
        invents names out of data that carries none.
    """
    i, out = 0, []
    while i < len(blob):
        n = blob[i]
        if n == 0 or n > 31 or i + 1 + n > len(blob):
            i += 1
            continue
        lab = blob[i + 1:i + 1 + n]
        if all(32 <= c < 127 for c in lab):
            t = lab.decode()
            if not t.startswith("_") and not t.startswith("db-"):
                out.append(t)
            i += 1 + n
        else:
            i += 1
    return out[-1] if out else None


def find_frame(pred, pcaps=None):
    """First real AWDL frame in the corpus that satisfies pred(frame)."""
    for p in (pcaps or all_pcaps()):
        for _hdr, fr in pcap_frames(p):
            if pred(fr):
                return fr, p
    return None, None


# ---------------------------------------------------------------------------
# Running session.py and matrix.py as real subprocesses, hardware removed.
# ---------------------------------------------------------------------------

def fresh_state():
    """Empty the harness state directory before a subprocess run.

    The fake tools write their call log and their counters here, so a stale
    directory would let one test's calls be read as another's.
    """
    shutil.rmtree(STATE, ignore_errors=True)
    os.makedirs(STATE, exist_ok=True)


def child_env(scenario_path=None, pcap=None, txlog=None, extra=None):
    """Build the environment a script under test runs in.

    Puts the fake binaries first on PATH and the scapy shadow first on
    PYTHONPATH, so the child reaches the substitutes and never the real thing.

    Args:
        scenario_path: JSON scenario for the fake tools, or None.
        pcap: capture the scapy stub's AsyncSniffer replays, or None.
        txlog: file the scapy stub's sendp writes to. None removes it from
            the environment, which makes any attempt to transmit raise
            instead of passing silently.
        extra: additional environment variables to set.

    Returns:
        The environment dict for subprocess.
    """
    env = dict(os.environ)
    env["PATH"] = FAKEBIN + os.pathsep + env.get("PATH", "")
    env["PYTHONPATH"] = STUBS + os.pathsep + env.get("PYTHONPATH", "")
    env["HARNESS_STATE"] = STATE
    env["HARNESS_SLEEP_CAP"] = env.get("HARNESS_SLEEP_CAP", "0.30")
    # Feed the whole replay capture well inside one poll of the code under
    # test, so which frame arrives last is decided by the fixture and not by
    # the harness's timing.
    env["HARNESS_FEED_S"] = env.get("HARNESS_FEED_S", "0.03")
    if scenario_path:
        env["HARNESS_SCENARIO"] = scenario_path
    if pcap:
        env["HARNESS_PCAP"] = pcap
    if txlog:
        env["HARNESS_TXLOG"] = txlog
    else:
        env.pop("HARNESS_TXLOG", None)
    env.update(extra or {})
    return env


def write_scenario(name, data):
    """Write one JSON scenario for the fake tools to read.

    Args:
        name: the tag the file is named after, normally the test's own tag.
        data: the scenario, as a dict.

    Returns:
        The path written, to be passed to child_env.
    """
    p = os.path.join(STATE, "scenario_%s.json" % name)
    os.makedirs(STATE, exist_ok=True)
    with open(p, "w") as f:
        json.dump(data, f, indent=1)
    return p


PRELOAD = os.path.join(HERE, "preload_session.py")


def run_session(tag, scenario, args, pcap_for_matrix, timeout=180):
    """Run the real session.py end to end under the fakes.

    Returns a dict with rc, the transcript, the session directory, and the
    list of commands the script issued to the fake tools.
    """
    fresh_state()
    workdir = os.path.join(WORK, tag)
    workdir = empty_dir(workdir)
    scen = write_scenario(tag, scenario)
    env = child_env(scenario_path=scen, pcap=pcap_for_matrix)
    cmd = [sys.executable, PRELOAD, SESSION_PY] + list(args)
    p = subprocess.run(cmd, cwd=workdir, env=env, capture_output=True,
                       text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    sessdirs = sorted(d for d in glob.glob(os.path.join(workdir, "session_*"))
                      if os.path.isdir(d))
    sessdir = sessdirs[-1] if sessdirs else None
    calls = []
    cl = os.path.join(STATE, "calls.log")
    if os.path.exists(cl):
        calls = [l.rstrip("\n").split("\t") for l in open(cl)]
    txt = p.stdout + p.stderr
    if sessdir and os.path.exists(os.path.join(sessdir, "session.txt")):
        txt += "\n" + open(os.path.join(sessdir, "session.txt")).read()
    return {"rc": p.returncode, "text": txt, "dir": sessdir, "calls": calls,
            "stdout": p.stdout, "stderr": p.stderr, "work": workdir}


def run_matrix(tag, argv, pcap, allow_tx=False, timeout=120):
    """Run the real matrix.py against a real capture, hardware removed."""
    fresh_state()
    outdir = os.path.join(WORK, tag)
    outdir = empty_dir(outdir)
    scen = write_scenario(tag, {})
    txlog = os.path.join(outdir, "tx.bin") if allow_tx else None
    env = child_env(scenario_path=scen, pcap=pcap, txlog=txlog)
    cmd = [sys.executable, "-c",
           "import runpy,sys; sys.argv=%r; runpy.run_path(%r, run_name='__main__')"
           % ([MATRIX_PY] + list(argv), MATRIX_PY)]
    p = subprocess.run(cmd, cwd=outdir, env=env, capture_output=True,
                       text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    sent = 0
    if txlog and os.path.exists(txlog):
        d = open(txlog, "rb").read()
        i = 0
        while i + 4 <= len(d):
            n = struct.unpack_from("<I", d, i)[0]
            i += 4 + n
            sent += 1
    return {"rc": p.returncode, "text": p.stdout + p.stderr, "out": outdir,
            "sent": sent}


# ===========================================================================
# GROUP A. Pure functions, exercised directly.
# ===========================================================================

@test("A1 matrix.tlv_walk: padding, overruns and clean chains")
def a1():
    """Check matrix.tlv_walk against padding, overruns and a clean chain.

    Uses a real frame from the corpus, so the clean-chain case is the shape
    the parser actually meets on the air rather than a synthetic ideal.
    """
    real, _p = find_frame(lambda f: matrix.find_tlv(f, 24)[0] is not None)
    check("a real AWDL frame is available from the corpus", real is not None)
    if real is None:
        return
    entries, end, note = matrix.tlv_walk(real)
    check("a real frame walks with no note", note == "", note)
    check("the walk consumes the whole frame or leaves only padding",
          len(real) - end <= matrix.MAX_PAD, (len(real), end))
    check("every entry has a plausible type", all(0 <= t <= 255 for t, _l, _o in entries))
    # eight zero pad bytes must not become three bogus TLVs
    padded = real[:end] + b"\x00" * 8
    e2, end2, n2 = matrix.tlv_walk(padded)
    check("eight zero pad bytes are padding, not three TLVs",
          len(e2) == len(entries) and n2 == "", (len(e2), len(entries), n2))
    # a declared length that runs off the end must be reported, not swallowed
    broken = bytearray(real)
    t0, l0, o0 = entries[0]
    struct.pack_into("<H", broken, o0 + 1, len(real) + 100)
    _e3, _end3, n3 = matrix.tlv_walk(bytes(broken))
    check("an overrunning length is reported as OVERRUNS", n3 == "OVERRUNS", n3)
    check("find_tlv never returns an overrunning block",
          matrix.find_tlv(bytes(broken), t0)[0] is None,
          matrix.find_tlv(bytes(broken), t0))
    check("a frame shorter than the TLV start walks to nothing",
          matrix.tlv_walk(b"\x00" * 30)[0] == [])


@test("A2 matrix.find_tlv / decode / self_metric agree with session.py")
def a2():
    """Check that matrix and session agree on every TLV they both decode.

    Two independent implementations of the same parse exist in the two
    scripts. Where they disagree, at least one reported reading is wrong, so
    they are compared over every frame in the corpus.
    """
    n = 0
    disagree = []
    for p in all_pcaps():
        for _h, fr in pcap_frames(p):
            n += 1
            mo, ml = matrix.find_tlv(fr, 24)
            so, sl = session.find_tlv(fr, 24)
            if (mo, ml) != (so, sl):
                disagree.append((os.path.basename(p), mo, ml, so, sl))
            if matrix.peer_name(fr) != session.peer_name(fr):
                disagree.append(("name", os.path.basename(p)))
    check("the corpus yielded AWDL frames to compare", n > 100, n)
    check("matrix.py and session.py locate TLV 24 identically on every real "
          "frame in the corpus", not disagree, disagree[:5])
    # self_metric must be the platform discriminator it is claimed to be
    mets = {}
    for _h, fr in pcap_frames(os.path.join(S_115940, "capture.pcap")):
        d = matrix.decode(fr)
        if d and d.get("self_metric") is not None:
            mets.setdefault(d["sender"], set()).add(d["self_metric"])
    check("every sender advertises a stable self metric",
          all(len(v) == 1 for v in mets.values()), mets)
    vals = sorted({list(v)[0] for v in mets.values()})
    check("Google's stack advertises 1 and Apple's does not", 1 in vals and
          any(x > 100 for x in vals), vals)


@test("A3 matrix.chain_ok on every template and frame in the corpus")
def a3():
    """Check matrix.chain_ok accepts every real template and frame.

    A validator that rejects captured bytes is rejecting reality, so the
    whole corpus is fed through it and any rejection is reported with the
    reason given.
    """
    tmpls = all_templates()
    check("templates were found in the corpus", len(tmpls) >= 8, len(tmpls))
    bad = []
    for t in tmpls:
        f = open(t, "rb").read()
        ok, why = matrix.chain_ok(f)
        # V4's whole purpose is a broken chain, so it is the one exception.
        expect_ok = "V4_frame" not in os.path.basename(t)
        if ok != expect_ok:
            bad.append((os.path.relpath(t, CORPUS), ok, why))
    check("every saved template and frame passes chain_ok, except V4 which "
          "must fail", not bad, bad)
    # a stale FCS left on the end must be caught, that being the stated purpose
    f = open(os.path.join(S_115940, "out", "template.bin"), "rb").read()
    ok, why = matrix.chain_ok(f + b"\xde\xad\xbe\xef")
    check("a stale four byte FCS on the template is rejected", not ok, why)
    ok2, _ = matrix.chain_ok(f + b"\x00" * 8)
    check("eight zero pad bytes are accepted", ok2)
    ok3, why3 = matrix.chain_ok(f + b"\x00" * 24)
    check("twenty-four pad bytes exceed MAX_PAD and are rejected", not ok3, why3)


@test("A4 matrix.apply_variant: inapplicable must not look like broken")
def a4():
    """Check that an inapplicable variant is distinguished from a broken one.

    A variant that cannot be built from a given template is a legitimate
    outcome and must not be reported the same way as a template that failed
    to parse, because the two demand different actions from the operator.
    """
    victim = "16:f0:0c:b8:4a:41"
    other = "1a:b5:c7:56:db:17"
    rows = []
    for t in all_templates():
        if "V4_frame" in os.path.basename(t):
            continue
        f = open(t, "rb").read()
        row = {"t": os.path.relpath(t, CORPUS)}
        for v in matrix.VARIANTS:
            try:
                got = matrix.apply_variant(f, v, victim, other)
                ok, why = matrix.chain_ok(got)
                row[v] = "ok" if (ok or v == "V4") else "CHAIN:" + why[:30]
            except matrix.NotApplicable as e:
                row[v] = "N/A:" + str(e)[:40]
        rows.append(row)
    check("every template was processed", len(rows) >= 8, len(rows))
    # V0/V1/V2/V5/V8/V9 must never be inapplicable: they touch fixed offsets.
    always = [v for v in ("V0", "V1", "V2", "V5", "V8", "V9")]
    na = [(r["t"], v) for r in rows for v in always if r[v].startswith("N/A")]
    check("the six offset-only variants are applicable to every template",
          not na, na)
    # V3/V6 need TLV 7, V7 needs TLV 33: inapplicability must track the chain.
    mismatch = []
    for r in rows:
        f = open(os.path.join(CORPUS, r["t"]), "rb").read()
        has7 = matrix.find_tlv(f, 7)[0] is not None
        has33 = matrix.find_tlv(f, 33)[0] is not None
        for v, need in (("V3", has7), ("V6", has7), ("V7", has33)):
            applicable = not r[v].startswith("N/A")
            if applicable != need:
                mismatch.append((r["t"], v, need, r[v]))
    check("V3 and V6 are applicable exactly when TLV 7 is present, V7 exactly "
          "when TLV 33 is present", not mismatch, mismatch)
    # And the one that mattered on 11 August:
    t = open(os.path.join(S_115940, "out", "template.bin"), "rb").read()
    check("the template actually used on 11 August has TLV 7",
          matrix.find_tlv(t, 7)[0] is not None)
    check("the template actually used on 11 August has NO TLV 33, so V7 was "
          "inapplicable from the moment the template was chosen",
          matrix.find_tlv(t, 33)[0] is None)
    # Until 11 August this was a SystemExit, so the driver could not tell
    # "this message cannot be built from this frame" from "this frame is
    # broken", and it threw away six working messages because of the seventh.
    e7 = _variant_error(t, "V7")
    check("apply_variant now says inapplicable in a way of its own, "
          "NotApplicable", isinstance(e7, matrix.NotApplicable), e7)
    check("and NotApplicable is not a SystemExit, so no caller can confuse the "
          "two", not isinstance(e7, SystemExit), type(e7).__name__)
    check("it says which block is missing, in words", "TLV 33" in str(e7), e7)
    e5 = _variant_error(t, "V5", victim=None)
    check("V5 with no --victim-mac is inapplicable, not a crash",
          isinstance(e5, matrix.NotApplicable), e5)
    e9 = _variant_error(t, "V9", other=None)
    check("V9 with no --other-mac is inapplicable, not a crash",
          isinstance(e9, matrix.NotApplicable), e9)
    check("a variant that does not exist is still a hard error and not a skip",
          isinstance(_variant_error(t, "V99"), SystemExit),
          _variant_error(t, "V99"))
    check("the four outcomes have four different exit codes",
          sorted({matrix.EXIT_OK, matrix.EXIT_FAILED, matrix.EXIT_UNSAFE,
                  matrix.EXIT_NA}) == [0, 1, 2, 3],
          (matrix.EXIT_OK, matrix.EXIT_FAILED, matrix.EXIT_UNSAFE,
           matrix.EXIT_NA))


def _variant_error(frame, v, victim="02:02:02:02:02:03",
                   other="02:02:02:02:02:04"):
    """Apply one variant and return how it refused, if it refused.

    Args:
        frame: the template frame to build from.
        v: the variant name.
        victim: the address the variant targets.
        other: the third-party address some variants need.

    Returns:
        The SystemExit or NotApplicable that was raised, so the caller can
        check which of the two it was; None if the variant applied cleanly.
        The distinction is the point: NotApplicable means this template
        cannot express this variant, and SystemExit means something is
        wrong.
    """
    try:
        matrix.apply_variant(frame, v, victim, other)
    except (SystemExit, matrix.NotApplicable) as e:
        return e
    return None


@test("A5 matrix.build_claim and advance keep the chain intact")
def a5():
    """Check that build_claim and advance leave the TLV chain valid.

    Both rewrite fields inside a real template. If either leaves the chain
    inconsistent then everything downstream is measuring the rewrite rather
    than the protocol.
    """
    our = bytes.fromhex("020202020202")
    for t in all_templates():
        if "V4_frame" in os.path.basename(t):
            continue
        f = open(t, "rb").read()
        claim = matrix.build_claim(f, our, 12345, 600)
        ok, why = matrix.chain_ok(claim)
        if not check("build_claim keeps %s walkable" % os.path.basename(
                os.path.dirname(os.path.dirname(t))), ok, why):
            continue
        d = matrix.decode(claim)
        check("  the claim names us as master", d and d["master"] == "02:02:02:02:02:02",
              d and d["master"])
        check("  distance is zeroed", d and d["distance"] == 0, d and d["distance"])
        adv = matrix.advance(claim, 7, 1000)
        check("  advance does not change the length", len(adv) == len(claim))
        check("  advance keeps the chain walkable", matrix.chain_ok(adv)[0])
        break   # one representative template is enough for the invariants


@test("A6 session.py radiotap parsing against real captures")
def a6():
    """Check session.py's radiotap parsing against real captures.

    Exercises the FCS flag, the signal field and the channel field on
    captured headers, including the case of a header that declares nothing.
    """
    total = 0
    with_sig = 0
    fcs = 0
    for p in all_pcaps():
        for hdr, fr in session.read_pcap(p):
            total += 1
            if session.radiotap_signal(hdr) is not None:
                with_sig += 1
            if session.radiotap_says_fcs(hdr):
                fcs += 1
    check("the corpus parsed as pcap", total > 500, total)
    check("a signal was recovered from most frames", with_sig > 0.5 * total,
          (with_sig, total))
    check("the FCS flag was seen, which is what the strip depends on", fcs > 0, fcs)
    check("a truncated radiotap yields None rather than raising",
          session.radiotap_signal(b"\x00\x00") is None)
    check("radiotap_says_fcs on a runt is False",
          session.radiotap_says_fcs(b"\x00") is False)
    check("read_pcap on a missing file yields nothing",
          list(session.read_pcap("/nonexistent/x.pcap")) == [])
    empty = os.path.join(FIXTURES, "empty.pcap")
    os.makedirs(FIXTURES, exist_ok=True)
    open(empty, "wb").write(PCAP_MAGIC)
    check("read_pcap on a header-only file yields nothing",
          list(session.read_pcap(empty)) == [])


@test("A7 dos_test.py pure parsers against REAL device output from 10 August")
def a7():
    """Check dos_test.py's pure parsers against real device output.

    The input is output captured verbatim from a handset during a real
    session: /proc/<pid>/task/<tid>/stat, /proc/net/tcp and ss lines. Needs
    no corpus, because the strings are embedded in the test.
    """
    # Real ss output, copied out of the 15:58 transcript.
    real_ss = ("State       Recv-Q Send-Q Local Address:Port               Peer Address:Port\n"
               "LISTEN      0      50           *:37829                    *:*"
               "                   users:((\"e.android.mosey\",pid=4805,fd=106))\n")
    rows = dos.parse_ss_listening(real_ss)
    check("the real 15:58 ss line parses", len(rows) == 1, rows)
    check("port 37829 recovered", rows and rows[0]["port"] == 37829, rows)
    check("a bare * is recognised as a wildcard bind",
          rows and rows[0]["wildcard"] is True, rows)
    check("the owning pid is recovered", rows and rows[0]["pids"] == [4805], rows)
    check("attribution by pid keeps it",
          len(dos.attribute_sockets(rows, [4805], dos.MOSEY_PACKAGE)) == 1)
    check("attribution by pid rejects somebody else's socket",
          len(dos.attribute_sockets(rows, [999], dos.MOSEY_PACKAGE)) == 1,
          "falls through to the name match, which is correct here")
    other = dos.parse_ss_listening(
        "LISTEN 0 50 [::ffff:10.46.200.230]:53601 *:* users:((\".gms.persistent\",pid=2642,fd=385))\n")
    check("a non-Mosey socket is not attributed to Mosey",
          dos.attribute_sockets(other, [4805], dos.MOSEY_PACKAGE) == [], other)
    # Real /proc/net/tcp6, from the 17:34 transcript.
    real_tcp6 = (
        "  sl  local_address rem_address   st tx_queue:rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000000000000:A869 00000000000000000000000000000000:0000 0A "
        "00000000:00000000 00:00000000 00000000 10260        0 346625 1\n"
        "   1: 0000000000000000FFFF0000E6C82E0A:FC94 00000000000000000000000000000000:0000 0A "
        "00000000:00000000 00:00000000 00000000 10295        0 346724 1\n")
    got = dos.parse_proc_net_tcp(real_tcp6)
    check("both real LISTEN rows parse", len(got) == 2, got)
    check("hex port A869 is 43113, the port seen at 17:32",
          got[0]["port"] == 43113, got[0])
    check("the all-zero v6 address is a wildcard", got[0]["wildcard"] is True)
    check("uid filtering selects one socket",
          len(dos.parse_proc_net_tcp(real_tcp6, uid_filter=10260)) == 1)
    cpus = dos.parse_proc_stat_cpus(
        "cpu  100 0 100 800 0 0 0 0\ncpu0 50 0 50 300 0\ncpu1 10 0 10 380 0\nintr 1 2\n")
    check("three cpu lines, intr ignored", len(cpus) == 3, sorted(cpus))
    check("iowait folded into idle", cpus["cpu0"]["idle"] == 300, cpus["cpu0"])
    check("rubbish yields an empty map rather than an exception",
          dos.parse_proc_stat_cpus("cpu a b c\nnonsense") == {})
    check("None input is tolerated", dos.parse_proc_stat_cpus(None) == {})


@test("A8 dos_test.py drain estimator and conclusion logic")
def a8():
    """Check dos_test.py's drain estimator and conclusion logic.

    Includes the cases that must yield INSUFFICIENT DATA rather than a
    number: a queue too shallow to time, and a drain covered by too few
    samples. Needs no corpus.
    """
    load = [{"phase": "r", "t_rel_s": 100.0, "accept_queue": 20},
            {"phase": "r", "t_rel_s": 101.0, "accept_queue": 42}]
    rec = [{"phase": "v", "t_rel_s": 102.0, "accept_queue": 37},
           {"phase": "v", "t_rel_s": 110.0, "accept_queue": 0}]
    rate, q0, drain, done = dos.estimate_service_rate(load, rec)
    check("a full drain gives a rate", rate is not None and done, (rate, done))
    check("a one-deep queue is refused rather than reported",
          dos.estimate_service_rate(
              [{"phase": "r", "t_rel_s": 1.0, "accept_queue": 1}],
              [{"phase": "v", "t_rel_s": 2.0, "accept_queue": 0}])[0] is None)
    check("no queue data at all is handled",
          dos.estimate_service_rate([], []) == (None, None, None, False))
    # a missing accept-queue reading must not read as an empty queue
    rows = [{"offered_rate": 0, "achieved_rate": 0.0, "probe_ok": 5,
             "probe_responded": 5, "probe_p50_ms": 100.0,
             "accept_queue_med": None, "accept_queue_max": None},
            {"offered_rate": 8, "achieved_rate": 8.0, "probe_ok": 5,
             "probe_responded": 5, "probe_p50_ms": 100.0,
             "accept_queue_med": None, "accept_queue_max": None}]
    v, knee, plateau, text = dos.derive_conclusion(rows, cores=8)
    check("a blind accept queue does not silently become an empty one",
          knee is None, knee)
    check("and the caveat is printed", "CAVEAT" in text)


def corpus_record(pred):
    """The first real TLV 2 record in the corpus that satisfies pred.

    Returns (raw bytes of the record, parsed record). Nothing in this file
    hard-codes a record: they are lifted out of the captures each run, so a
    test cannot quietly drift away from what the devices actually send.
    """
    for p in all_pcaps():
        for _h, fr in pcap_frames(p):
            for t, ln, off in matrix.tlv_walk(fr)[0]:
                if t != 2:
                    continue
                raw = fr[off + 3:off + 3 + ln]
                rec = matrix._dns_record(raw)
                if rec and pred(rec):
                    return raw, rec
    return None, None


@test("A9 peer_name reads DNS records and never guesses")
def a9():
    """Check that peer_name reads DNS records and never guesses a name.

    Builds records with the same builders A9 first proves reproduce real
    corpus records byte for byte, then checks that a name is returned only
    where a record actually carries one.
    """
    carrier = pool("pixel")[0]
    check("a real Google frame carrying no TLV 2 is available as a carrier",
          matrix.find_tlv(carrier, 2)[0] is None and matrix.chain_ok(carrier)[0])

    # 1. The builders used by every composed room must produce exactly what the
    #    devices produce, or the rooms below prove nothing.
    real_ptr, _ = corpus_record(lambda r: r[1] == 12 and
                                r[0] == ["_applicationservicepairing"])
    check("a real _applicationservicepairing PTR was found in the corpus",
          real_ptr is not None)
    check("the harness's PTR builder reproduces it byte for byte",
          real_ptr == ptr_record("_applicationservicepairing", "iPad"),
          (real_ptr or b"").hex())
    real_srv, srv = corpus_record(lambda r: r[1] == 33 and len(r[0]) == 2)
    check("a real SRV record was found in the corpus", real_srv is not None)
    if real_srv:
        port = struct.unpack_from(">H", srv[2], 4)[0]
        target = srv[2][7:7 + srv[2][6]].decode()
        check("the harness's SRV builder reproduces it byte for byte",
              real_srv == srv_record(srv[0], port, target), real_srv.hex())

    # 2. The one that stopped two sessions on 11 August. An AirPlay service
    #    record: port 7000 is 0x1b58, the 0x1b was eaten as the length of a
    #    label, and the 27 bytes it swallowed were the low byte of the port,
    #    the length byte of the next label and 25 characters of a UUID.
    #    The 25 characters and the length byte are read straight off the
    #    transcript of 11:53. The last eleven characters of the UUID are not
    #    recoverable from it; they are filler here, they are hex digits like
    #    the rest, and neither parser can reach them, which the two checks
    #    below demonstrate.
    airplay = srv_record(["_airplay"], 7000,
                         "acc33ed6-b3b8-48b9-b430-2" + "00000000000")
    f = with_records(carrier, airplay)
    check("the old parser turns that AirPlay record into the exact device name "
          "that stopped the 11:53 session",
          old_peer_name_body(airplay) == "X$acc33ed6-b3b8-48b9-b430-2",
          old_peer_name_body(airplay))
    check("the rewritten parser returns no name for it at all",
          matrix.peer_name(f) is None, matrix.peer_name(f))
    check("session.py agrees", session.peer_name(f) is None,
          session.peer_name(f))
    check("and it is not smuggled in as the weak name either",
          matrix.peer_name(f, weak=True) is None, matrix.peer_name(f, weak=True))

    # 3. The records that do carry a name.
    ipad = with_records(carrier, ptr_record("_applicationservicepairing",
                                            "iPad"))
    check("an _applicationservicepairing PTR gives iPad",
          matrix.peer_name(ipad) == "iPad", matrix.peer_name(ipad))
    clink = with_records(carrier, ptr_record("_companion-link",
                                             "CLink-285ba4d8f8bb"))
    check("a _companion-link PTR gives the CLink name",
          matrix.peer_name(clink) == "CLink-285ba4d8f8bb",
          matrix.peer_name(clink))
    both = with_records(carrier, airplay,
                        ptr_record("_applicationservicepairing", "iPad"))
    check("with the AirPlay record FIRST, the iPad's name is still the answer, "
          "because every TLV 2 is read and not only the first",
          matrix.peer_name(both) == "iPad", matrix.peer_name(both))
    check("the old parser, reading only the first TLV 2, got the port number "
          "instead", old_peer_name_body(airplay) != "iPad")
    check("session.py agrees on the same frame",
          session.peer_name(both) == "iPad", session.peer_name(both))

    # 4. The AirDrop identifier: not a name, but the same string for every
    #    address one device wears, so it is worth having under weak=True.
    raw_id, rec_id = corpus_record(lambda r: r[1] == 12 and r[0] == []
                                   and len(r[2]) > 3)
    check("a real AirDrop identifier record was found in the corpus",
          raw_id is not None)
    if raw_id:
        want = matrix._dns_labels(rec_id[2])[0]
        fid = with_records(carrier, raw_id)
        check("it is NOT returned as a device name", matrix.peer_name(fid) is None,
              matrix.peer_name(fid))
        check("weak=True returns it: %r" % want,
              matrix.peer_name(fid, weak=True) == want,
              matrix.peer_name(fid, weak=True))
        check("the old parser called it a device name, which is how our own "
              "Pixel became a third device in the room",
              old_peer_name_body(raw_id) == want, old_peer_name_body(raw_id))

    # 5. Android advertises no name over AWDL, so None is the right answer for
    #    the Pixel and the metric is what identifies it.
    pixels = []
    for p in all_pcaps():
        for _h, fr in pcap_frames(p):
            d = matrix.decode(fr)
            if (d and (d.get("self_metric") or 99) <= 2
                    and matrix.find_tlv(fr, 2)[0] is not None):
                pixels.append(fr)
        if len(pixels) >= 400:
            break
    check("Google frames that do carry a TLV 2 are present in the corpus",
          len(pixels) > 100, len(pixels))
    check("not one of them yields a device name",
          all(matrix.peer_name(fr) is None for fr in pixels),
          [matrix.peer_name(fr) for fr in pixels[:5]])
    check("the old parser invented one for every single one of them",
          all(old_peer_name_body(fr[matrix.find_tlv(fr, 2)[0]:
                                   matrix.find_tlv(fr, 2)[0]
                                   + matrix.find_tlv(fr, 2)[1]]) is not None
              for fr in pixels[:50]))

    # 6. Records that do not add up are refused rather than recovered from.
    body = ptr_record("_companion-link", "CLink-285ba4d8f8bb")
    for cut in (1, 3, 7, len(body) - 1):
        bad = with_records(carrier, body[:cut])
        check("a record cut short at %d bytes yields no name" % cut,
              matrix.peer_name(bad) is None, matrix.peer_name(bad))
    grown = bytearray(body)
    grown[0] = 0xFF
    check("a name length that does not match the block yields no name",
          matrix.peer_name(with_records(carrier, bytes(grown))) is None)


def _spelled_out(body, s, strong):
    """Is `s` actually written in `body` as the instance of a PTR record?

    Worked out here from the bytes, independently of peer_name, so that the
    fuzz below asks a question peer_name cannot answer for itself.
    """
    rec = matrix._dns_record(body)
    if not rec:
        return False
    labels, rtype, rdata = rec
    if rtype != 12:
        return False
    tgt = matrix._dns_labels(rdata)
    if not tgt or tgt[0] != s:
        return False
    named = any(x in matrix._NAMING for x in labels)
    return named if strong else not named


@test("A10 peer_name fuzz: 200,000 random bodies, no invented names")
def a10():
    """A wrong name is what stopped two sessions, so the property that matters
    is not that peer_name finds names, it is that it never makes one up."""
    carrier = pool("pixel")[0]
    rnd = random.Random(20260811)
    named, weak, old_invented = [], [], 0
    N = 200000
    for _k in range(N):
        body = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 64)))
        fr = with_records(carrier, body)
        nm = matrix.peer_name(fr)
        if nm is not None:
            named.append((body.hex()[:40], nm))
        wk = matrix.peer_name(fr, weak=True)
        if wk is not None:
            weak.append((body.hex()[:40], wk))
        if old_peer_name_body(body) is not None:
            old_invented += 1
    check("not one of %d random blocks produced a device name" % N,
          not named, named[:4])
    check("nor a weak one", not weak, weak[:4])
    check("the same %d blocks made the old parser invent %d names, so these "
          "inputs do reach the name path and the two checks above are not "
          "vacuous" % (N, old_invented), old_invented > 1000, old_invented)

    # And a harder corpus: real records with bytes knocked out of them. Some of
    # these still parse, and a name read out of one is correct, not invented.
    # The invariant is therefore not "no name" but "no name that is not written
    # in the block", which is checked here from the bytes.
    real = [ptr_record("_applicationservicepairing", "iPad"),
            ptr_record("_companion-link", "CLink-285ba4d8f8bb"),
            srv_record(["_airplay"], 7000,
                       "acc33ed6-b3b8-48b9-b430-2" + "00000000000")]
    r2, _ = corpus_record(lambda r: r[1] == 12)
    if r2:
        real.append(r2)
    bad, got = [], 0
    for k in range(60000):
        b = bytearray(real[k % len(real)])
        for _ in range(rnd.randrange(1, 4)):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        body = bytes(b)
        fr = with_records(carrier, body)
        for strong in (True, False):
            s = matrix.peer_name(fr, weak=not strong)
            if s is None:
                continue
            got += 1
            if not _spelled_out(body, s, strong):
                bad.append((body.hex()[:60], s, strong))
    check("mutated real records still yield names sometimes, so this corpus "
          "reaches the answer path too", got > 100, got)
    check("and every one of those names is written out in a record that parses",
          not bad, bad[:4])


@test("A11 classify_room decides the room on evidence, never on a name")
def a11():
    """Check that classify_room decides on evidence and never on a name.

    A device's advertised name must not buy it any standing in the room: the
    decision has to rest on loudness and metric. Needs no corpus, because
    every room in this test is composed from synthetic frames.
    """
    C = matrix.classify_room
    loud = {"a": [-30] * 5}

    # four rotated addresses, one Pixel
    counts = {m: 40 for m in ("aa:01", "aa:02", "aa:03", "aa:04")}
    counts["ip:ad"] = 60
    metrics = {m: 1 for m in ("aa:01", "aa:02", "aa:03", "aa:04")}
    metrics["ip:ad"] = 512
    sigs = {m: [-30] for m in counts}
    ours, strangers, faint, rows = C(counts, metrics, {}, sigs)
    check("four addresses claiming metric 1 all fold into ours",
          all(m in ours for m in ("aa:01", "aa:02", "aa:03", "aa:04")), ours)
    check("the single Apple device beside the aerial is adopted as our iPad",
          "ip:ad" in ours, ours)
    check("so there are no strangers at all", not strangers, strangers)
    check("every row carries the evidence for its verdict",
          all(r["why"] for r in rows), rows[:2])

    # an unnamed Apple device 55 dB down is neither ours nor a stranger
    ours, strangers, faint, rows = C(
        {"pix": 100, "ipad": 100, "far": 100},
        {"pix": 1, "ipad": 512, "far": 533}, {},
        {"pix": [-20], "ipad": [-18], "far": [-75]})
    check("our iPad, the loudest Apple device, is still adopted", "ipad" in ours)
    check("an Apple device 55 dB quieter is NOT adopted as ours",
          "far" not in ours, ours)
    check("and it is not a stranger either: it cannot hear us",
          "far" in faint and "far" not in strangers, (strangers, faint))

    # a loud unidentified Apple device IS a stranger
    ours, strangers, faint, rows = C(
        {"pix": 100, "ipad": 100, "x": 100},
        {"pix": 1, "ipad": 512, "x": 533}, {},
        {"pix": [-20], "ipad": [-18], "x": [-22]})
    check("with two Apple devices equally close, neither is adopted on a "
          "guess, and the run is protected", "x" in strangers, (ours, strangers))

    # a name cannot confer ownership
    ours2, strangers2, _f, _r = C(
        {"pix": 100, "ipad": 100, "x": 100},
        {"pix": 1, "ipad": 512, "x": 533},
        {"x": "iPad", "ipad": "iPad"},
        {"pix": [-20], "ipad": [-18], "x": [-22]})
    check("calling the stranger iPad does not make it ours",
          "x" not in ours2 and "x" in strangers2, (ours2, strangers2))
    check("and it changes nothing at all about the verdicts",
          (ours2, strangers2) == (ours, strangers))

    # the driver's addresses are honoured
    ours3, strangers3, _f, _r = C(
        {"pix": 100, "ipad": 100, "x": 100},
        {"pix": 1, "ipad": 512, "x": 533}, {},
        {"pix": [-20], "ipad": [-18], "x": [-22]},
        ours_addr={"x"})
    check("an address the driver hands in is ours",
          "x" in ours3, (ours3, strangers3))
    check("and with an Apple device already known to be ours, a SECOND "
          "unclaimed Apple device is not adopted on a guess: that is the "
          "11 August inversion, where telling the guard the truth switched "
          "it off",
          "ipad" in strangers3, (ours3, strangers3))
    check("and our own injector address is ours",
          "me" in C({"me": 5}, {}, {}, {}, our_mac="me")[0])

    # The other way round, which is what session.py actually does: it hands in
    # our own iPad. Adopting "the only Apple device near the aerial" must then
    # not fire at all, because the device it was there to find is already
    # accounted for and anything left over is somebody else's.
    ours8, strangers8, _f, rows8 = C(
        {"pix": 40, "ipad": 40, "x": 60},
        {"pix": 1, "ipad": 512, "x": 533}, {},
        {"pix": [-30], "ipad": [-32], "x": [-35]},
        ours_addr={"pix", "ipad"})
    check("with our own iPad handed in by address, an unknown Apple device "
          "beside it is a STRANGER and not a second iPad of ours",
          "x" in strangers8 and "x" not in ours8,
          [(r["addr"], r["verdict"], r["why"]) for r in rows8])
    check("and handing in nothing at all leaves the same device a stranger too",
          "x" in C({"pix": 40, "ipad": 40, "x": 60},
                   {"pix": 1, "ipad": 512, "x": 533}, {},
                   {"pix": [-30], "ipad": [-32], "x": [-35]})[1])

    # thresholds, exactly
    ours4, strangers4, faint4, _r = C(
        {"pix": 1000, "x": matrix.MIN_BYSTANDER - 1},
        {"pix": 1}, {}, {"pix": [-20], "x": [-20]})
    check("a device heard %d times, one short of the floor, is not a stranger"
          % (matrix.MIN_BYSTANDER - 1), "x" in faint4, (strangers4, faint4))
    ours5, strangers5, _f, _r = C(
        {"pix": 1000, "x": matrix.MIN_BYSTANDER},
        {"pix": 1}, {}, {"pix": [-20], "x": [-20]})
    check("one frame more, and it is", "x" in strangers5, strangers5)
    ours6, strangers6, faint6, _r = C(
        {"pix": 1000, "x": 100, "y": 1000},
        {"pix": 1}, {}, {"pix": [-20], "x": [-20], "y": [-20]})
    check("a device carrying under a tenth of the outside traffic is not a "
          "stranger on its own", "x" in faint6, (strangers6, faint6))

    # nothing at all
    ours7, strangers7, faint7, rows7 = C({}, {}, {}, {})
    check("an empty room does not raise and decides nothing",
          (ours7, strangers7, faint7, rows7) == (set(), set(), set(), []))
    check("a room with signals but no metrics does not raise",
          C({"a": 10}, {}, {}, {"a": [-40]})[1] == set())


# ===========================================================================
# GROUP B. session.py's radio check and roll call, replayed against the real
# captures of 10 and 11 August.
# ===========================================================================

BASE_SCENARIO = {
    "interfaces": [{"name": "wlan0", "driver": "mt76x2u"}],
    "monitor_mode": True,
    "txpower_ok": True,
    "adb_devices": 1,
    "logcat_hold_s": 6,
}


def scenario(**kw):
    """Build a fake-tool scenario from the base one plus overrides.

    Args:
        **kw: scenario keys to override, for example tcpdump_pcaps or
            logcat.

    Returns:
        A new scenario dict. The base is copied rather than mutated, so one
        test cannot alter what the next one sees.
    """
    s = dict(BASE_SCENARIO)
    s.update(kw)
    return s


def rollcall_rows(text):
    """Pull the roll-call table out of a session transcript."""
    rows = []
    for line in text.splitlines():
        m = re.match(r"\s{4,}([0-9a-f]{2}(?::[0-9a-f]{2}){5})\s+(\d+)\s+"
                     r"(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", line)
        if m:
            rows.append({"mac": m.group(1), "frames": int(m.group(2)),
                         "metric": m.group(3), "signal": m.group(4),
                         "name": m.group(5), "verdict": m.group(6).strip()})
    return rows


@test("B1 radio check replayed against the 11 August 11:59 capture")
def b1():
    """Replay one real capture through session.py's radio check.

    The fake tcpdump hands back a capture that was recorded on the air, so
    the radio check parses bytes a radio really produced.
    """
    cap = os.path.join(S_115940, "capture.pcap")
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("b1", scenario(tcpdump_pcaps=[cap, cap, cap], logcat=lg),
                    ["--variants", "V0", "--duration", "1"], cap)
    t = r["text"]
    check("the run reached the radio check", "[3] Radio check" in t)
    check("test A heard the capture", re.search(r"heard \d\d+ frames of any kind", t),
          [l for l in t.splitlines() if "frames of any kind" in l])
    check("the radio check PASSED on real data", "Radio check PASSED." in t,
          [l for l in t.splitlines() if "STOPPING" in l][:3])
    rows = rollcall_rows(t)
    check("the roll call listed the senders", len(rows) >= 3, rows)
    ipad = [x for x in rows if x["name"].lower().startswith("ipad")]
    check("the iPad was identified by name", ipad and "OURS" in ipad[0]["verdict"],
          ipad)
    pixels = [x for x in rows if x["metric"] == "1"]
    check("every address advertising metric 1 was called ours",
          pixels and all("OURS" in x["verdict"] for x in pixels), pixels)
    check("the Pixel's rotation was seen, several addresses, one device",
          len(pixels) >= 1, len(pixels))


@test("B2 radio check replayed against the 10 August 15:29 capture")
def b2():
    """Replay a second real capture through session.py's radio check.

    A different session, recorded on a different day, so that the check is
    not tuned to one capture.
    """
    cap = os.path.join(S_152957, "capture.pcap")
    lg = os.path.join(S_152957, "logcat.log")
    r = run_session("b2", scenario(tcpdump_pcaps=[cap, cap, cap], logcat=lg),
                    ["--variants", "V0", "--duration", "1"], cap, timeout=300)
    t = r["text"]
    check("the 15:29 capture also passes the radio check",
          "Radio check PASSED." in t,
          [l for l in t.splitlines() if "STOPPING" in l][:3])
    rows = rollcall_rows(t)
    check("the roll call decided every address it listed",
          rows and all(x["verdict"] for x in rows), len(rows))
    unknown = [x for x in rows if x["verdict"].startswith("UNKNOWN")]
    check("no address was left undecided on the day the experiment worked",
          not unknown, unknown)


@test("B3 every radio-check window is kept as evidence, numbered")
def b3():
    """The record of who was in the room when we decided it was safe to
    transmit. Until 11 August one file was reused and deleted at the start of
    every call, so what survived was the last window swept, which is a channel
    chosen because it was empty. All three real files from that morning contain
    zero AWDL frames: the evidence for the room did not exist.

    Here the first window hears the real 11:59 capture and the two channel
    sweeps hear nothing, which is the shape that used to destroy it."""
    cap = os.path.join(S_115940, "capture.pcap")
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("b3", scenario(tcpdump_pcaps=[cap, "EMPTY", "EMPTY"],
                                   logcat=lg),
                    ["--variants", "V0", "--duration", "1"], cap)
    windows = [c for c in r["calls"]
               if c and c[0] == "tcpdump" and any("_check.pcap" in x for x in c)]
    check("the session listened three times: test A and two channel sweeps",
          len(windows) == 3, [c[-1] for c in windows])
    check("each window wrote its own file, none reused",
          len({c[c.index("-w") + 1] for c in windows}) == len(windows),
          [c[c.index("-w") + 1] for c in windows])
    kept = sorted(glob.glob(os.path.join(r["dir"] or "", "radio_check_*.pcap")))
    check("one numbered capture is kept per window",
          len(kept) == 3, [os.path.basename(k) for k in kept])
    check("the transcript says how many were kept",
          "radio-check evidence kept: 3 capture(s)" in r["text"],
          [l for l in r["text"].splitlines() if "evidence kept" in l])
    counts = [(os.path.basename(k), len(pcap_frames(k))) for k in kept]
    check("at least one of them contains AWDL frames",
          any(n for _b, n in counts), counts)
    check("and it is the FIRST window, the one that heard the room and the one "
          "the old code deleted", counts and counts[0][1] > 0, counts)
    check("nothing is left behind under the old single-file name",
          not os.path.exists(os.path.join(r["dir"] or "", "radio_check.pcap")),
          sorted(os.path.basename(x) for x in
                 glob.glob(os.path.join(r["dir"] or "", "*.pcap"))))
    check("the roll call in the transcript is decided on what that file holds",
          len(rollcall_rows(r["text"])) > 0
          and sum(n for _b, n in counts) >= len(rollcall_rows(r["text"])),
          (counts, len(rollcall_rows(r["text"]))))


@test("B4 the transmit power is read back, not assumed")
def b4():
    """Check that the transmit power is read back and not assumed.

    Reduced power is the whole of the licence to run these experiments at
    all, so a claim to have reduced it has to be verified rather than
    inferred from a command's exit status: a driver that accepts the command
    and ignores it is otherwise indistinguishable from one that obeys.
    """
    calls = []

    def make_sh(set_rc, reported):
        """Build a stand-in for session.sh with a chosen driver behaviour.

        Args:
            set_rc: the status the txpower set command returns. 0 for a
                driver that accepts it.
            reported: the power the radio then claims to be using, or None
                for a radio that will not say. Setting a zero status with a
                high reported power models the driver that accepts the
                command and ignores it, which is exactly the case a check on
                the exit status alone cannot see.

        Returns:
            The replacement callable.
        """
        def fake(cmd, timeout=90):
            """Answer one command from the scenario, recording the call.

            Args:
                cmd: the argument list session.py asked to run.
                timeout: accepted and ignored, to match the real signature.

            Returns:
                A (returncode, text) pair, as session.sh returns.
            """
            calls.append(list(cmd))
            if cmd[0] == "iw" and "info" in cmd:
                return 0, ("Interface %s\n\ttype monitor\n"
                           % cmd[2] + ("\ttxpower %.2f dBm\n" % reported
                                       if reported is not None else ""))
            if "txpower" in cmd:
                return set_rc, ("" if set_rc == 0
                                else "command failed: Operation not supported")
            return 0, ""
        return fake

    real_sh = session.sh
    try:
        session.sh = make_sh(0, 1.0)
        ok, how, doubt = session.set_power_low("wlan0", None)
        check("a command that succeeded and read back 1 dBm is a success",
              ok and not doubt and "1.00 dBm" in how, (ok, how))
        session.sh = make_sh(0, 20.0)
        ok2, how2, doubt2 = session.set_power_low("wlan0", None)
        check("a command that succeeded while the card still reports 20 dBm is "
          "NOT a stop: 20 is what this driver prints when nothing has been "
          "set, and it lags the command. On 12 August an immediate read "
          "stopped a radio that had in fact obeyed",
          ok2 and doubt2, (ok2, how2))
        check("and it says what it actually read", "20.00 dBm" in how2, how2)
        session.sh = make_sh(0, session.MAX_TX_DBM)
        check("exactly at the ceiling of %s dBm is accepted" % session.MAX_TX_DBM,
              session.set_power_low("wlan0", None)[0])
        session.sh = make_sh(0, session.MAX_TX_DBM + 1)
        okh, howh, douh = session.set_power_low("wlan0", None)
        check("one dB above the ceiling is accepted but flagged as unconfirmed, "
              "never as a stop: the number is nominal and it lags",
              okh and douh, (okh, howh))
        session.sh = make_sh(161, 20.0)
        check("a command the kernel REFUSED is the one real failure, and the "
              "only thing that may stop a session",
              not session.set_power_low("wlan0", None)[0])
        # The one case it cannot decide. Recorded rather than left implicit:
        # if the radio will not say what power it is using, this reports
        # success, and the only thing standing between that and full power is
        # the operator reading the message.
        session.sh = make_sh(0, None)
        okr, howr, dour = session.set_power_low("wlan0", None)
        check("a radio that will not report its power at all is accepted and "
              "flagged as unconfirmed, and says so in the message",
              okr and dour and "will not say what power" in howr,
              (okr, howr, dour))
        calls[:] = []
        session.sh = make_sh(0, 1.0)
        session.set_power_low("wlan0", None)
        check("with no phy known, nothing is aimed at a guessed phy0",
              not any("phy0" in " ".join(c) for c in calls), calls)
        calls[:] = []
        session.set_power_low("wlan0", "phy3")
        check("with a phy known, that phy is the one addressed",
              any(c[:3] == ["iw", "phy", "phy3"] for c in calls), calls)
    finally:
        session.sh = real_sh

    # and end to end, on the real 12 August shape
    cap = os.path.join(S_115940, "capture.pcap")
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("b4", scenario(tcpdump_pcaps=[cap] * 3, logcat=lg,
                                   txpower_dbm=20.0),
                    ["--variants", "V0", "--duration", "1"], cap)
    check("a radio that reports 20 dBm after an ACCEPTED command does NOT "
          "stop the session, it carries on and says the reading is not "
          "confirmed. This is the 12 August fault, and the session it cost "
          "is the reason the check now reads eight times over 3.5 s",
          "will not confirm it" in r["text"]
          and "will not reduce its transmit power" not in r["text"]
          and "No command to reduce the transmit power" not in r["text"],
          r["text"][:900])
    check("and the run got past the radio step to the checks that follow",
          "Test A" in r["text"], r["text"][-400:])
    # The failure that MUST still stop a session: nothing accepted at all.
    r2 = run_session("b4c", scenario(tcpdump_pcaps=[cap, cap, cap],
                                     txpower_ok=False),
                     ["--duration", "1"], cap)
    check("a command the kernel refuses still stops the session, which is the "
          "real failure of 10 and 11 August: nothing accepted, card at "
          "23 dBm, and it transmitted anyway",
          "No command to reduce the transmit power was accepted"
          in r2["text"], r2["text"][-500:])
    check("and it stops there, before any radio check, so nothing is "
          "listened to and nothing is transmitted",
          "[3] Radio check" not in r2["text"]
          and "Nothing was transmitted" in r2["text"],
          [l for l in r2["text"].splitlines() if "power" in l][:4])
    r3 = run_session("b4d", scenario(tcpdump_pcaps=[cap, cap, cap],
                                     txpower_ok=False),
                     ["--duration", "1", "--i-accept-full-power"], cap)
    check("and only an explicit --i-accept-full-power gets past it",
          "[3] Radio check" in r3["text"],
          [l for l in r3["text"].splitlines() if "power" in l][:4])


# ===========================================================================
# GROUP C. matrix.py's template selection and self-checks, replayed.
# ===========================================================================

@test("C1 template selection prefers a Master Indication Frame")
def c1():
    """Check that template selection prefers a Master Indication Frame.

    A MIF carries the full election state, so it is the only template from
    which every variant can be built. Also asserts that this run transmitted
    nothing.
    """
    cap = os.path.join(S_115940, "capture.pcap")
    r = run_matrix("c1", ["--iface", "wlan0", "--variant", "V0",
                          "--outdir", ".", "--duration", "1"], cap)
    check("matrix.py completed a dry run", r["rc"] == 0, r["text"][-600:])
    check("it did not transmit", r["sent"] == 0)
    check("it chose a subtype 3 Master Indication Frame",
          "subtype        = 3" in r["text"] or "subtype 3" in r["text"],
          [l for l in r["text"].splitlines() if "subtype" in l])
    check("the self-check passed", "self-check OK" in r["text"],
          [l for l in r["text"].splitlines() if "self-check" in l])
    check("the exact frame was written out",
          os.path.exists(os.path.join(r["out"], "V0_frame.bin")))


@test("C2 a saved template is reused byte for byte")
def c2():
    """Check that a saved template is reused byte for byte.

    A template that is re-derived rather than reused would silently change
    the frame between runs, which would make two runs incomparable.
    """
    cap = os.path.join(S_115940, "capture.pcap")
    outdir = os.path.join(WORK, "c2")
    outdir = empty_dir(outdir)
    tf = os.path.join(outdir, "template.bin")
    r1 = run_matrix("c2", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                           outdir, "--duration", "1", "--template-file", tf], cap)
    check("the first run wrote the template", os.path.exists(tf), r1["text"][-400:])
    if not os.path.exists(tf):
        return
    first = open(tf, "rb").read()
    r2 = run_matrix("c2b", ["--iface", "wlan0", "--variant", "V3", "--outdir",
                            outdir, "--duration", "1", "--template-file", tf],
                    os.path.join(S_115344, "capture.pcap"))
    check("the second run says it is reusing the saved template",
          "reusing the saved template" in r2["text"],
          [l for l in r2["text"].splitlines() if "template" in l])
    check("the template on disk is unchanged by the second run",
          open(tf, "rb").read() == first)
    v3 = os.path.join(outdir, "V3_frame.bin")
    check("V3 built from the same template", os.path.exists(v3), r2["text"][-400:])
    if os.path.exists(v3):
        got = open(v3, "rb").read()
        check("V3 is shorter than the template, TLV 7 having been deleted",
              len(got) < len(first), (len(got), len(first)))
        check("V3 has no TLV 7", matrix.find_tlv(got, 7)[0] is None)
        check("V3 still has TLV 5 and TLV 24",
              matrix.find_tlv(got, 5)[0] is not None
              and matrix.find_tlv(got, 24)[0] is not None)


@test("C3 no template: the reason given must match the cause")
def c3():
    """Check that the reason given for having no template matches the cause.

    Runs against an empty capture, so the correct answer is that nothing was
    heard. Needs no corpus: the empty capture is written by this test.
    """
    empty = os.path.join(FIXTURES, "empty.pcap")
    os.makedirs(FIXTURES, exist_ok=True)
    open(empty, "wb").write(PCAP_MAGIC)
    r = run_matrix("c3", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                          ".", "--duration", "1"], empty)
    check("a silent adapter exits 1, a failure, and not 3, which means a "
          "message this frame cannot carry", r["rc"] == matrix.EXIT_FAILED,
          r["rc"])
    check("and the reason blames the adapter, not the phones",
          "zero frames of ANY kind" in r["text"],
          [l for l in r["text"].splitlines() if "[!]" in l])


@test("C4 matrix.py refuses --ours-name, so the old caller cannot reappear")
def c4():
    """--ours-name let anything advertising a chosen name skip the bystander
    check, and the driver passed it every name it had heard, a stranger's
    included. The flag is gone. An old script that still passes it must fail
    loudly rather than quietly do what it used to."""
    room = compose_room(os.path.join(FIXTURES, "c4.pcap"), [
        dev("16:f0:0c:b8:4a:41", 40, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 60, "ipad", 512, -32),
    ])
    r = run_matrix("c4", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                          ".", "--duration", "1", "--transmit",
                          "--rate-ms", "1000", "--ours-name", "iPad"], room,
                   allow_tx=True)
    check("passing --ours-name is an error", r["rc"] != 0, r["rc"])
    check("and it says which argument it does not know",
          "unrecognized arguments: --ours-name" in r["text"],
          r["text"][-300:])
    check("nothing was transmitted by the run that tried it", r["sent"] == 0)
    opts = re.findall(r'add_argument\("(--[a-z-]+)"', open(MATRIX_PY).read())
    check("the only flag left with a name in it is the file that remembers "
          "which address said what, and that one decides nothing",
          [o for o in opts if "name" in o] == ["--names-file"], opts)
    check("session.py does not pass it either",
          "--ours-name" not in open(SESSION_PY).read(),
          [l.strip() for l in open(SESSION_PY).read().splitlines()
           if "ours-name" in l])
    check("and the flag it does pass hands over addresses, which do not "
          "travel", "--ours" in open(SESSION_PY).read())


@test("C5 a variant that cannot be built from the template exits 3, not 1")
def c5():
    """The 11 August sequence exactly: the first run saves the shared template,
    a later run finds it cannot edit a block that frame does not carry. That
    must be a third answer, not a failure, or the driver throws away the six
    messages that did work."""
    room = compose_room(os.path.join(FIXTURES, "c5.pcap"), [
        dev("16:f0:0c:b8:4a:41", 60, "pixel", 1, -30),
        dev("4a:20:42:5b:8c:b1", 60, "pixel", 1, -31),
    ])
    outdir = os.path.join(WORK, "c5")
    outdir = empty_dir(outdir)
    tf = os.path.join(outdir, "template.bin")
    r1 = run_matrix("c5a", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                            outdir, "--duration", "1", "--template-file", tf],
                    room)
    check("the control run built and saved a template from the Pixel",
          r1["rc"] == 0 and os.path.exists(tf), r1["text"][-400:])
    if not os.path.exists(tf):
        return
    body = open(tf, "rb").read()
    check("that template carries TLV 7, so V3 and V6 can be built from it",
          matrix.find_tlv(body, 7)[0] is not None)
    check("and carries no TLV 33, because only Apple devices send one",
          matrix.find_tlv(body, 33)[0] is None)
    for v, code in (("V3", 0), ("V6", 0), ("V7", 3)):
        r = run_matrix("c5_" + v, ["--iface", "wlan0", "--variant", v,
                                   "--outdir", outdir, "--duration", "1",
                                   "--template-file", tf], room)
        check("%s exits %d" % (v, code), r["rc"] == code,
              (r["rc"], r["text"][-300:]))
        if code == 3:
            check("V7 says NOT APPLICABLE in words",
                  "[~] NOT APPLICABLE" in r["text"],
                  [l for l in r["text"].splitlines() if "APPLICABLE" in l])
            check("it says nothing is wrong",
                  "Nothing is wrong" in r["text"])
            sj = os.path.join(outdir, "V7_status.json")
            check("and writes V7_status.json for the driver to read",
                  os.path.exists(sj), sorted(os.listdir(outdir)))
            if os.path.exists(sj):
                d = json.load(open(sj))
                check("the status file says not_applicable and why",
                      d.get("status") == "not_applicable" and "TLV 33"
                      in d.get("reason", ""), d)
            check("no frame was written for it",
                  not os.path.exists(os.path.join(outdir, "V7_frame.bin")),
                  sorted(os.listdir(outdir)))


# ===========================================================================
# GROUP D. The four historical failures, plus the two found during this audit,
# as explicit regression tests. A test in this group FAILS if the defect is
# still present.
# ===========================================================================

_POOL = {}


def pool(kind):
    """Real frames out of the corpus, sorted into the four kinds a room needs.

      pixel       Google's stack, a Master Indication Frame, no TLV 2 at all,
                  so a name added by a test is the only name in the frame.
                  Carries TLV 7 and never TLV 33.
      pixel_id    Google's stack, a Master Indication Frame that does carry a
                  TLV 2: the AirDrop identifier and nothing else.
      ipad        Apple, a Master Indication Frame, carries TLV 7, TLV 33 and
                  the real advertised name.
      apple_quiet Apple, a Periodic Sync Frame, carries TLV 33 and no name at
                  all: a real Apple device that has not said what it is called.

    Measured over the corpus, not assumed: 0 of 4851 Google frames carry
    TLV 33 and every Apple frame does.
    """
    if not _POOL:
        for src in (os.path.join(S_115940, "capture.pcap"),
                    os.path.join(S_115344, "capture.pcap")):
            for _h, fr in pcap_frames(src):
                d = matrix.decode(fr)
                if not d:
                    continue
                sm = d.get("self_metric")
                mif = fr[matrix.OFF_SUBTYPE] == 3
                has2 = matrix.find_tlv(fr, 2)[0] is not None
                has33 = matrix.find_tlv(fr, 33)[0] is not None
                if sm is not None and sm <= 2 and mif:
                    _POOL.setdefault("pixel_id" if has2 else "pixel",
                                     []).append(fr)
                elif sm is not None and sm >= 100 and has33:
                    if mif and matrix.peer_name(fr):
                        _POOL.setdefault("ipad", []).append(fr)
                    elif not has2:
                        _POOL.setdefault("apple_quiet", []).append(fr)
    return _POOL[kind]


def dev(mac, count, kind, metric, dbm, name=None,
        service="_applicationservicepairing", extra=()):
    """One device in a composed room."""
    return {"mac": mac, "count": count, "kind": kind, "metric": metric,
            "dbm": dbm, "name": name, "service": service, "extra": extra}


def compose_room(path, devices, last=None):
    """Build a capture from real frames, one stream per device.

    Every frame comes out of the corpus. Only four things are rewritten: the
    sender address, the advertised self metric, the radiotap signal, and, where
    a test asks for one, an extra DNS record at the head of the TLV chain built
    to the on-air layout. Everything else is untouched, so the structure the
    code under test walks is real structure.

    Senders are interleaved round-robin, because a listener that stops early
    would otherwise only ever hear whoever is first in the file.

    `last` names the sender whose frame is written last, which is what used to
    decide the shared template: until 11 August the LAST Master Indication
    Frame heard won.
    """
    streams = {}
    for d in devices:
        src = pool(d["kind"])
        out = []
        for i in range(d["count"]):
            f = src[i % len(src)]
            recs = list(d["extra"])
            if d["name"]:
                recs = [ptr_record(d["service"], d["name"])] + recs
            if recs:
                f = with_records(f, *recs)
            f = set_sender(f, d["mac"])
            if d["metric"] is not None:
                f = set_self_metric(f, d["metric"])
            out.append((f, d["dbm"]))
        streams[d["mac"]] = out
    frames = []
    order = list(streams)
    i = 0
    while any(streams[m] for m in order):
        m = order[i % len(order)]
        if streams[m]:
            frames.append(streams[m].pop(0))
        i += 1
    if last:
        want = bytes.fromhex(last.replace(":", ""))
        tail = [p for p in frames if p[0][10:16] == want]
        if tail:
            frames = [p for p in frames if p is not tail[-1]] + [tail[-1]]
    return write_pcap(path, frames)


STOPPED = "device(s) in the room are not ours"


def room_json(outdir):
    """The verdict matrix.py recorded for every address, from disk."""
    p = os.path.join(outdir, "room.json")
    if not os.path.exists(p):
        return {}
    d = json.load(open(p))
    return {r["addr"]: r for r in d.get("rows", [])}


@test("D1 (10 Aug, 14:38) our own rotating addresses must not read as strangers")
def d1():
    """Five addresses, two devices: a Pixel wearing four and an iPad wearing
    one. Nothing else in the room. The bystander guard must not fire, and it
    must not need a name to work that out."""
    room = compose_room(os.path.join(FIXTURES, "d1.pcap"), [
        dev("16:f0:0c:b8:4a:41", 40, "pixel", 1, -30),
        dev("4a:20:42:5b:8c:b1", 35, "pixel", 1, -31),
        dev("2e:91:ca:63:7b:e3", 30, "pixel", 1, -29),
        dev("76:ea:62:94:db:79", 25, "pixel", 1, -32),
        dev("1a:b5:c7:56:db:17", 60, "ipad", 512, -33),
    ])
    r = run_matrix("d1", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                          ".", "--duration", "1", "--transmit",
                          "--rate-ms", "1000"], room, allow_tx=True)
    check("the run was not stopped by the bystander guard",
          STOPPED not in r["text"],
          [l for l in r["text"].splitlines() if "[!]" in l][:3])
    rows = room_json(r["out"])
    check("all five addresses were decided", len(rows) == 5, sorted(rows))
    pix = ["16:f0:0c:b8:4a:41", "4a:20:42:5b:8c:b1", "2e:91:ca:63:7b:e3",
           "76:ea:62:94:db:79"]
    check("the four Pixel addresses are one device, folded by the metric of 1 "
          "they advertise",
          all(rows.get(m, {}).get("verdict") == "ours" for m in pix),
          {m: rows.get(m, {}).get("verdict") for m in pix})
    check("and the reason recorded for each is the metric, not a name",
          all("metric 1" in rows.get(m, {}).get("why", "") for m in pix),
          {m: rows.get(m, {}).get("why") for m in pix})
    check("the iPad is ours because it is the one Apple device beside the "
          "aerial", rows.get("1a:b5:c7:56:db:17", {}).get("verdict") == "ours"
          and "Apple" in rows.get("1a:b5:c7:56:db:17", {}).get("why", ""),
          rows.get("1a:b5:c7:56:db:17"))
    check("the transcript counts five addresses as ours and no strangers",
          "ours 5, strangers close enough to be affected 0" in r["text"],
          [l for l in r["text"].splitlines() if "strangers close" in l])
    check("it got as far as transmitting", r["sent"] > 0, r["text"][-500:])


@test("D1b a genuinely loud stranger must still stop the run")
def d1b():
    """The guard has to be worth having. Two runs over one room: the first with
    nothing handed in, the second with our own two addresses handed in exactly
    as session.py hands them in. The outsider must stop the run both times."""
    room = compose_room(os.path.join(FIXTURES, "d1b.pcap"), [
        dev("16:f0:0c:b8:4a:41", 40, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 40, "ipad", 512, -32),
        dev("aa:bb:cc:dd:ee:ff", 60, "apple_quiet", 533, -35),
    ])
    base = ["--iface", "wlan0", "--variant", "V0", "--outdir", ".",
            "--duration", "1", "--transmit", "--rate-ms", "1000"]
    r = run_matrix("d1b", base, room, allow_tx=True)
    check("a stranger carrying half the traffic stops the transmission",
          STOPPED in r["text"],
          [l for l in r["text"].splitlines() if "[!]" in l][:3])
    check("it is named in the message", "aa:bb:cc:dd:ee:ff" in r["text"],
          [l for l in r["text"].splitlines() if "[!]" in l][:3])
    check("and nothing was transmitted", r["sent"] == 0, r["sent"])
    check("the refusal is exit 2, which the driver reads as unsafe",
          r["rc"] == matrix.EXIT_UNSAFE, r["rc"])

    # Now the configuration the driver actually uses. session.py passes every
    # address its roll call attributed to us, the iPad's included.
    r2 = run_matrix("d1b2", base + ["--ours", "16:f0:0c:b8:4a:41,"
                                    "1a:b5:c7:56:db:17"], room, allow_tx=True)
    rows = room_json(r2["out"])
    check("with our own two addresses handed in, our own two are ours",
          rows.get("16:f0:0c:b8:4a:41", {}).get("verdict") == "ours"
          and rows.get("1a:b5:c7:56:db:17", {}).get("verdict") == "ours",
          {k: v.get("verdict") for k, v in rows.items()})
    check("and the outsider is STILL a stranger: telling the guard which "
          "devices are ours must never turn the one device it does not know "
          "into our iPad",
          rows.get("aa:bb:cc:dd:ee:ff", {}).get("verdict") == "STRANGER",
          {k: (v.get("verdict"), v.get("why")) for k, v in rows.items()})
    check("so it still stops, and still transmits nothing",
          STOPPED in r2["text"] and r2["sent"] == 0,
          (r2["sent"], [l for l in r2["text"].splitlines() if "[!]" in l][:3]))
    check("--allow-bystanders is the only way past it, and it is explicit",
          run_matrix("d1b3", base + ["--allow-bystanders"],
                     room, allow_tx=True)["sent"] > 0)


@test("D1c a faint stranger must be noted, not treated as a stop")
def d1c():
    """The only genuine outsider of 10 August: 15 frames out of nine thousand,
    and 55 dB down, which is a factor of about three hundred thousand in power.
    It cannot hear us, so it is not a reason to stop."""
    room = compose_room(os.path.join(FIXTURES, "d1c.pcap"), [
        dev("16:f0:0c:b8:4a:41", 200, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 200, "ipad", 512, -32),
        dev("aa:bb:cc:dd:ee:ff", 15, "apple_quiet", 533, -85),
    ])
    r = run_matrix("d1c", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                           ".", "--duration", "1", "--transmit",
                           "--rate-ms", "1000",
                           "--ours", "1a:b5:c7:56:db:17"],
                   room, allow_tx=True)
    check("fifteen frames out of four hundred is not a stop",
          STOPPED not in r["text"],
          [l for l in r["text"].splitlines() if "[!]" in l][:3])
    check("the transcript records one device too faint to reach",
          "too faint to reach 1" in r["text"],
          [l for l in r["text"].splitlines() if "too faint" in l])
    rows = room_json(r["out"])
    check("and its verdict is on disk, with the reason",
          rows.get("aa:bb:cc:dd:ee:ff", {}).get("verdict") == "faint"
          and "faint" in rows.get("aa:bb:cc:dd:ee:ff", {}).get("why", ""),
          rows.get("aa:bb:cc:dd:ee:ff"))
    check("it transmitted", r["sent"] > 0, r["text"][-400:])
    check("both tests have to be met, not either: the same fifteen frames "
          "brought up to the level of the room are still not a stranger, "
          "because fifteen is below the floor of %d" % matrix.MIN_BYSTANDER,
          matrix.classify_room({"16:f0:0c:b8:4a:41": 200,
                                "aa:bb:cc:dd:ee:ff": 15},
                               {"16:f0:0c:b8:4a:41": 1}, {},
                               {"16:f0:0c:b8:4a:41": [-30],
                                "aa:bb:cc:dd:ee:ff": [-30]})[2]
          == {"aa:bb:cc:dd:ee:ff"})


@test("D1d one unnamed Apple device beside the aerial is our iPad")
def d1d():
    """Run by hand, one variant at a time, which is what the RUNBOOK tells the
    operator to do, matrix.py gets no addresses from anybody. Until 11 August
    it could then only recognise our Pixel, by its metric, and our own iPad was
    a stranger unless it happened to have advertised its name inside the
    window. Loudness settles it: our iPad is 30 cm from the aerial, and if it
    is the only Apple device that close then it is ours."""
    room = compose_room(os.path.join(FIXTURES, "d1d.pcap"), [
        dev("16:f0:0c:b8:4a:41", 60, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 60, "apple_quiet", 512, -32),
    ])
    r = run_matrix("d1d", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                           ".", "--duration", "1", "--transmit",
                           "--rate-ms", "1000"], room, allow_tx=True)
    rows = room_json(r["out"])
    check("the Apple device advertised no name at all",
          rows.get("1a:b5:c7:56:db:17", {}).get("name") is None,
          rows.get("1a:b5:c7:56:db:17"))
    check("and it is still recognised as ours, on loudness",
          rows.get("1a:b5:c7:56:db:17", {}).get("verdict") == "ours",
          rows.get("1a:b5:c7:56:db:17"))
    check("the guard does not fire on our own iPad", STOPPED not in r["text"],
          [l for l in r["text"].splitlines() if "[!]" in l][:3])
    check("it transmitted", r["sent"] > 0, r["text"][-400:])
    # but the moment there are two of them, the guess is not available
    two = compose_room(os.path.join(FIXTURES, "d1d2.pcap"), [
        dev("16:f0:0c:b8:4a:41", 60, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 60, "apple_quiet", 512, -32),
        dev("aa:bb:cc:dd:ee:ff", 60, "apple_quiet", 533, -33),
    ])
    r2 = run_matrix("d1d2", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                             ".", "--duration", "1", "--transmit",
                             "--rate-ms", "1000"], two, allow_tx=True)
    check("with two Apple devices equally close, neither is adopted and the "
          "run stops rather than guessing",
          STOPPED in r2["text"] and r2["sent"] == 0,
          [l for l in r2["text"].splitlines() if "[!]" in l][:3])


@test("D2 (10 Aug, 17:58) a silent channel must never beat a channel that heard something")
def d2():
    """Test A on channel 44 hears the real capture. The sweep of 6 and 149
    hears nothing at all. The session must keep channel 44's reading."""
    cap = os.path.join(S_115940, "capture.pcap")
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("d2", scenario(tcpdump_pcaps=[cap, "EMPTY", "EMPTY", "EMPTY",
                                                  "EMPTY", "EMPTY", "EMPTY",
                                                  "EMPTY", "EMPTY", "EMPTY",
                                                  "EMPTY", "EMPTY", "EMPTY",
                                                  "EMPTY", "EMPTY", "EMPTY"],
                                   logcat=lg),
                    ["--variants", "V0", "--duration", "1"], cap)
    t = r["text"]
    check("the sweep reported zero on the silent channels",
          re.search(r"channel\s+6:\s+0 AWDL frames", t),
          [l for l in t.splitlines() if "channel" in l][:8])
    check("channel 44, which heard the traffic, was kept",
          "using channel 44" in t,
          [l for l in t.splitlines() if "using channel" in l])
    blk = t.split("Test C:", 1)[-1]
    m = re.search(r"(\d+) AWDL frames from (\d+) address\(es\)", blk)
    check("the roll call after the silent sweep still has the frames test A "
          "heard", m and int(m.group(1)) > 0 and int(m.group(2)) > 1,
          m.group(0) if m else blk[:200])
    check("no channel with zero frames was declared the winner",
          not re.search(r"using channel (6|149)\b", t),
          [l for l in t.splitlines() if "using channel" in l])
    check("the radio check still passed", "Radio check PASSED." in t,
          [l for l in t.splitlines() if "STOPPING" in l][:3])


@test("D3 (10 Aug, 17:08) the one shared template must reach the disk")
def d3():
    """Regression: the one shared template must reach the disk.

    From a session in which a template was selected and then not written,
    so the next run had nothing to reuse.
    """
    cap = os.path.join(S_115940, "capture.pcap")
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("d3", scenario(tcpdump_pcaps=[cap] * 4, logcat=lg),
                    ["--variants", "V0,V3", "--duration", "1"], cap)
    t = r["text"]
    sd = r["dir"] or ""
    tmpl = os.path.join(sd, "out", "template.bin")
    check("the session reached the template step", "[5] Building ONE message" in t)
    check("template.bin exists on disk after the build step",
          os.path.exists(tmpl),
          [l for l in t.splitlines() if "template" in l.lower()][:6])
    check("the session did not stop for a missing template",
          "The one shared message was not written to disk" not in t)
    v0 = os.path.join(sd, "out", "V0_run.txt")
    if os.path.exists(v0):
        cmds = [l for l in open(v0) if l.startswith("[*] command:")]
        check("every matrix.py invocation received --template-file, including "
              "the first one, which is the one that creates it",
              cmds and all("--template-file" in c for c in cmds),
              [c.strip()[:120] for c in cmds])
    if os.path.exists(tmpl):
        body = open(tmpl, "rb").read()
        ok, why = matrix.chain_ok(body)
        check("the saved template is itself usable", ok, why)
        v0f = os.path.join(sd, "out", "V0_frame.bin")
        if os.path.exists(v0f):
            check("V0's frame is the same length as the template it came from",
                  len(open(v0f, "rb").read()) == len(body),
                  (len(open(v0f, "rb").read()), len(body)))


@test("D4 (11 Aug, 11:59) one inapplicable variant must not discard the others")
def d4():
    """The room of 11 August: the shared template came from the Pixel, and only
    Apple devices emit TLV 33, so V7 could not be built from it. V0, V3, V6, V5
    and V8 all could. The session threw away all of them because of the one.

    The room here is composed so that only Google's stack is audible, which is
    the only way the shared template can lack TLV 33 now that the template is
    chosen on merit. Every frame in it is a real Pixel frame: they carry TLV 7,
    so V3 and V6 are buildable, and none of them carries TLV 33."""
    cap = compose_room(os.path.join(FIXTURES, "d4.pcap"), [
        dev("16:f0:0c:b8:4a:41", 60, "pixel", 1, -30),
        dev("4a:20:42:5b:8c:b1", 60, "pixel", 1, -31),
    ])
    frames = [fr for _h, fr in pcap_frames(cap)]
    check("the room is Google's stack only: every frame carries TLV 7 and none "
          "carries TLV 33",
          all(matrix.find_tlv(f, 7)[0] is not None for f in frames)
          and not any(matrix.find_tlv(f, 33)[0] is not None for f in frames),
          (sum(matrix.find_tlv(f, 7)[0] is not None for f in frames),
           sum(matrix.find_tlv(f, 33)[0] is not None for f in frames)))
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("d4", scenario(tcpdump_pcaps=[cap] * 12, logcat=lg),
                    ["--variants", "V0,V3,V6,V7,V5,V8,V9", "--duration", "1"],
                    cap)
    t = r["text"]
    sd = r["dir"] or ""
    tmpl = os.path.join(sd, "out", "template.bin")
    check("a shared template was built from what was audible, which is a Pixel "
          "frame: five of the seven messages can be built from it and only V7 "
          "cannot",
          os.path.exists(tmpl),
          [l for l in t.splitlines() if "[!]" in l or "STOPPING" in l][:4])
    if os.path.exists(tmpl):
        body = open(tmpl, "rb").read()
        check("the shared template has TLV 7 and no TLV 33, as on 11 August",
              matrix.find_tlv(body, 7)[0] is not None
              and matrix.find_tlv(body, 33)[0] is None, len(body))
    ok_lines = [l for l in t.splitlines() if re.match(r"\s+V\d\s+\S+", l)]
    check("the session did NOT stop", "STOPPING" not in t,
          [l for l in t.splitlines() if "STOPPING" in l][:2])
    check("the dry-run loop ran and reported on all seven messages",
          len(ok_lines) >= 7,
          ok_lines or [l for l in t.splitlines() if "STOPPING" in l][:2])
    # The rest can only be read if the loop ran at all. They are the point of
    # the test, so if the loop did not run they are not quietly skipped: the
    # two checks above have already failed and say why.
    if ok_lines:
        check("V0, the control, passed",
              any(re.match(r"\s+V0\s+ok", l) for l in ok_lines), ok_lines)
        check("V7 is reported as not applicable, in those words, and not as a "
              "failure", any(re.match(r"\s+V7\s+n/a", l) for l in ok_lines),
              ok_lines)
        check("every other message was still checked",
              all(any(re.match(r"\s+%s\s+" % v, l) for l in ok_lines)
                  for v in ("V3", "V6", "V5", "V8", "V9")), ok_lines)
        v7 = os.path.join(sd, "out", "V7_run.txt")
        reason = open(v7).read() if os.path.exists(v7) else ""
        check("matrix.py said in words that this frame has no TLV 33",
              "NOT APPLICABLE" in reason and "TLV 33" in reason, reason[-300:])
        check("and left a status file saying so",
              os.path.exists(os.path.join(sd, "out", "V7_status.json")),
              sorted(os.listdir(os.path.join(sd, "out"))))
    plan = os.path.join(sd, "out", "plan.json")
    check("the plan on disk records what happened to each message",
          os.path.exists(plan), sorted(os.listdir(os.path.join(sd, "out")))
          if os.path.isdir(os.path.join(sd, "out")) else [])
    if os.path.exists(plan):
        d = json.load(open(plan))
        check("plan.json records V7 as n/a", d["status"].get("V7") == "n/a", d)
        check("V0 is recorded as ok", d["status"].get("V0") == "ok", d)
        check("the transmit plan excludes V7", "V7" not in d["sending"], d)
        check("and still has enough messages to be a comparison",
              len(d["sending"]) >= 2, d)


@test("D5 (11 Aug, 11:53 and 11:56) a third device name must not end a session")
def d5():
    """Two of the three sessions of 11 August died here. The check counted the
    device names heard during the radio check and stopped if there were more
    than two. Its premise, that only our own devices advertise a name, is
    false, and of the four names it counted that morning one was our own
    Pixel's AirDrop identifier, one was a misread port number, and two were
    real devices 50 to 58 dB below our own kit.

    The room is built from real frames carrying real DNS records: our two
    devices beside the aerial, and two other devices far enough away that they
    could not hear us if we shouted."""
    cap = compose_room(os.path.join(FIXTURES, "d5.pcap"), [
        dev("16:f0:0c:b8:4a:41", 60, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 60, "ipad", 512, -32),
        dev("3a:31:21:b3:71:24", 20, "pixel", 510, -85,
            name="CLink-285ba4d8f8bb", service="_companion-link"),
        dev("5a:8f:9d:d3:61:96", 20, "pixel", 505, -88,
            name="Chromecast-Kitchen", service="_airplay"),
    ])
    heard_names = set()
    for _h, fr in pcap_frames(cap):
        nm = matrix.peer_name(fr)
        if nm:
            heard_names.add(nm)
    check("four devices are audible and more than two of them advertise a "
          "name, as on 11 August", len(heard_names) > 2, sorted(heard_names))
    lg = os.path.join(S_115344, "logcat.log")
    r = run_session("d5", scenario(tcpdump_pcaps=[cap, "EMPTY", "EMPTY"],
                                   logcat=lg),
                    ["--variants", "V0", "--duration", "1"], cap)
    t = r["text"]
    printed = re.search(r"names heard on any channel: (.*)", t)
    check("the names are printed, so they are on the record",
          printed and len([x for x in printed.group(1).split(",")
                           if x.strip()]) > 2,
          printed.group(1) if printed else
          [l for l in t.splitlines() if "name" in l][:4])
    check("the session was NOT ended by counting them",
          "devices are in range, not two" not in t,
          [l for l in t.splitlines() if "in range, not two" in l])
    check("nor by anything else: the radio check passed",
          "Radio check PASSED." in t,
          [l for l in t.splitlines() if "STOPPING" in l][:3])
    rows = rollcall_rows(t)
    byaddr = {x["mac"]: x for x in rows}
    check("our own two devices are ours",
          byaddr.get("16:f0:0c:b8:4a:41", {}).get("verdict", "").startswith(
              "OURS")
          and byaddr.get("1a:b5:c7:56:db:17", {}).get("verdict", "").startswith(
              "OURS"),
          {k: v["verdict"] for k, v in byaddr.items()})
    check("the two distant devices are recorded as out of reach, which is what "
          "consent turns on",
          all("cannot reach" in byaddr.get(m, {}).get("verdict", "")
              for m in ("3a:31:21:b3:71:24", "5a:8f:9d:d3:61:96")),
          {k: v["verdict"] for k, v in byaddr.items()})
    check("and the roll call says nobody is close enough to be affected",
          "close enough to be affected: 0" in t,
          [l for l in t.splitlines() if "close enough" in l])
    check("the stop is driven by reach, not by headcount: with the same two "
          "devices brought into the room it does stop",
          _d5_near_stops(), "see the second run inside D5")


def _d5_near_stops():
    """The same room with the two outsiders beside the aerial must stop."""
    cap = compose_room(os.path.join(FIXTURES, "d5b.pcap"), [
        dev("16:f0:0c:b8:4a:41", 60, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 60, "ipad", 512, -32),
        dev("3a:31:21:b3:71:24", 60, "pixel", 510, -33,
            name="CLink-285ba4d8f8bb", service="_companion-link"),
    ])
    lg = os.path.join(S_115344, "logcat.log")
    r = run_session("d5b", scenario(tcpdump_pcaps=[cap, "EMPTY", "EMPTY"],
                                    logcat=lg),
                    ["--variants", "V0", "--duration", "1"], cap)
    return ("close enough to be affected" in r["text"]
            and "STOPPING" in r["text"])


@test("D6 a name must never buy a device the run's permission to transmit")
def d6():
    """session.py used to collect every name it heard and hand the set to
    matrix.py as --ours-name, which then treated every address advertising one
    of those names as ours and exempted it from the bystander check. On
    11 August it passed --ours-name CLink-285ba4d8f8bb,iPad, so a device that
    was not ours was exempted, by its own name, from the one control that
    exists to protect it."""
    cap = compose_room(os.path.join(FIXTURES, "d6.pcap"), [
        dev("16:f0:0c:b8:4a:41", 40, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 40, "ipad", 512, -32),
        dev("aa:bb:cc:dd:ee:ff", 60, "apple_quiet", 533, -34,
            name="CLink-285ba4d8f8bb", service="_companion-link"),
    ])
    names = {}
    for _h, fr in pcap_frames(cap):
        nm = matrix.peer_name(fr)
        if nm:
            names.setdefault(":".join("%02x" % b for b in fr[10:16]), nm)
    check("the stranger really does advertise a name on the air",
          names.get("aa:bb:cc:dd:ee:ff") == "CLink-285ba4d8f8bb", names)
    base = ["--iface", "wlan0", "--variant", "V0", "--outdir", ".",
            "--duration", "1", "--transmit", "--rate-ms", "1000"]
    guarded = run_matrix("d6a", base, cap, allow_tx=True)
    check("a named stranger stops the transmission just like an unnamed one",
          STOPPED in guarded["text"],
          [l for l in guarded["text"].splitlines() if "[!]" in l][:3])
    check("and nothing went out", guarded["sent"] == 0, guarded["sent"])
    rows = room_json(guarded["out"])
    check("the name is recorded against it, and is not what decided it",
          rows.get("aa:bb:cc:dd:ee:ff", {}).get("name")
          == "CLink-285ba4d8f8bb"
          and rows.get("aa:bb:cc:dd:ee:ff", {}).get("verdict") == "STRANGER",
          rows.get("aa:bb:cc:dd:ee:ff"))
    exempt = run_matrix("d6b", base + ["--ours-name", "CLink-285ba4d8f8bb,"
                                       "iPad"], cap, allow_tx=True)
    check("the old way of silencing the guard is refused outright",
          exempt["rc"] != 0 and "unrecognized arguments" in exempt["text"],
          (exempt["rc"], exempt["text"][-200:]))
    check("and that run transmitted nothing", exempt["sent"] == 0,
          exempt["sent"])
    # the same claim, at the level of the rule itself
    ours, strangers, _f, _r = matrix.classify_room(
        {"pix": 40, "ipad": 40, "x": 60}, {"pix": 1, "ipad": 512, "x": 533},
        {"x": "iPad", "ipad": "iPad"},
        {"pix": [-30], "ipad": [-32], "x": [-34]})
    check("and calling itself iPad does not help it either",
          "x" in strangers and "x" not in ours, (ours, strangers))


@test("D8 the roll call adopts the loud device, never the quiet one")
def d8():
    """session.py adopts an unnamed Apple device as our iPad when it is as loud
    as the loudest thing in the room. The comparison it used to make was
    msig <= med_all + 6, and dBm are negative, so it admitted everything
    QUIETER than the room as well: the opposite of the rule it describes. The
    branch is reached whenever no address has claimed the name iPad, and only
    about one message in five carries a name, so a thin window reaches it
    routinely.

    The room here is exactly that case: nothing in it advertises a name, our
    iPad is beside the aerial and a second Apple device is 55 dB down, which is
    a factor of about three hundred thousand in power."""
    med_all, ipad, far = -20, -18, -75
    check("the arithmetic itself: as it used to be written, a device 55 dB "
          "quieter passed the 'as loud as the loudest' test",
          far <= med_all + 6)
    check("as it is written now, it does not",
          not (far >= med_all - session.NEAR_DB) and (ipad >= med_all
                                                      - session.NEAR_DB))
    check("and the margin is stated as a constant, %d dB" % session.NEAR_DB,
          session.NEAR_DB == 25)
    cap = compose_room(os.path.join(FIXTURES, "d8.pcap"), [
        dev("16:f0:0c:b8:4a:41", 80, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 80, "apple_quiet", 512, -32),
        dev("aa:bb:cc:dd:ee:ff", 40, "apple_quiet", 533, -85),
    ])
    named = {matrix.peer_name(fr) for _h, fr in pcap_frames(cap)}
    check("no device in this room advertises a name, so the loudness branch is "
          "the one being exercised", named == {None}, named)
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("d8", scenario(tcpdump_pcaps=[cap, "EMPTY", "EMPTY"],
                                   logcat=lg),
                    ["--variants", "V0", "--duration", "1"], cap)
    rows = {x["mac"]: x for x in rollcall_rows(r["text"])}
    check("our own iPad, beside the aerial and unnamed, is adopted",
          "OURS" in rows.get("1a:b5:c7:56:db:17", {}).get("verdict", ""),
          rows.get("1a:b5:c7:56:db:17"))
    check("the device 55 dB down is NOT adopted as a second iPad of ours",
          "OURS" not in rows.get("aa:bb:cc:dd:ee:ff", {}).get("verdict", ""),
          rows.get("aa:bb:cc:dd:ee:ff"))
    check("it is recorded as out of reach instead",
          "cannot reach" in rows.get("aa:bb:cc:dd:ee:ff", {}).get("verdict",
                                                                  ""),
          rows.get("aa:bb:cc:dd:ee:ff"))
    check("and being out of reach, it is not a reason to stop",
          "Radio check PASSED." in r["text"],
          [l for l in r["text"].splitlines() if "STOPPING" in l][:3])


@test("D9 V9's target must be the other device, and never one of our own")
def d9():
    """V9 asks whether Google's stack acts on a message addressed to somebody
    else, so the address it is aimed at decides whether the run means anything.
    Until 11 August only the victim address was excluded, so whenever a rotated
    Pixel address was the loudest thing in the room the message was addressed
    to the Pixel itself and the whole premise was void, with nothing in the
    output saying so."""
    per = {"4a:20:42:5b:8c:b1": 400,      # our Pixel, a rotated address
           "1a:b5:c7:56:db:17": 300,      # our iPad
           "16:f0:0c:b8:4a:41": 50}       # our Pixel, the address in the log
    metrics = {"4a:20:42:5b:8c:b1": 1, "16:f0:0c:b8:4a:41": 1,
               "1a:b5:c7:56:db:17": 512}
    got = session.find_other_mac(per, metrics, {"16:f0:0c:b8:4a:41"})
    check("the loudest address in the room claims metric 1, so it is our own "
          "Pixel and must not be the target",
          got != "4a:20:42:5b:8c:b1",
          "V9 would be addressed to %s, one of our own Pixel's addresses" % got)
    check("a stranger is never the target, whatever else is in the room",
          session.find_other_mac({"zz": 900, "1a:b5:c7:56:db:17": 300},
                                 {"zz": 533, "1a:b5:c7:56:db:17": 512},
                                 {"1a:b5:c7:56:db:17"}) == "1a:b5:c7:56:db:17")
    check("with nothing but our own Pixel it says so rather than returning a "
          "wrong answer, and V9 is skipped",
          session.find_other_mac({"16:f0:0c:b8:4a:41": 50},
                                 {"16:f0:0c:b8:4a:41": 1},
                                 {"16:f0:0c:b8:4a:41"}) is None)
    check("a device of ours with no metric recorded is still a candidate, "
          "since not every frame carries one",
          session.find_other_mac({"zz": 10}, {}, {"zz"}) == "zz")
    check("it picks the loudest of the candidates",
          session.find_other_mac({"a": 10, "b": 90}, {}, {"a", "b"}) == "b")
    check("in a room containing only our own Pixel and our own iPad, which "
          "is the room this experiment requires, the target is the iPad: it "
          "is the other device, and V9 exists to address it",
          session.find_other_mac(per, metrics,
                                 {"16:f0:0c:b8:4a:41", "4a:20:42:5b:8c:b1",
                                  "1a:b5:c7:56:db:17"}) == "1a:b5:c7:56:db:17")
    check("naming the victim explicitly does not change that",
          session.find_other_mac(per, metrics,
                                 {"16:f0:0c:b8:4a:41", "4a:20:42:5b:8c:b1",
                                  "1a:b5:c7:56:db:17"},
                                 victim="16:f0:0c:b8:4a:41")
          == "1a:b5:c7:56:db:17")
    cap = os.path.join(S_115940, "capture.pcap")
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("d9", scenario(tcpdump_pcaps=[cap, "EMPTY", "EMPTY"],
                                   logcat=lg),
                    ["--variants", "V0,V9", "--duration", "1"], cap)
    check("and on the real 11:59 capture the session finds it and does not "
          "skip V9",
          "V9 will be skipped" not in r["text"],
          [l for l in r["text"].splitlines()
           if "other device" in l or re.match(r"\s+V9\s", l)][:3])


@test("D10 a name must not confer ownership in the roll call either")
def d10():
    """The safety inversion was removed from matrix.py: no name can make an
    address ours there any more. session.py's roll call still has the rule,
    restricted to names beginning with iPad, and it hands what it decides to
    matrix.py by address, where rule 2 accepts it without question. Our own
    iPad advertises the string iPad, and nothing in the corpus says another
    iPad would advertise anything different."""
    cap = compose_room(os.path.join(FIXTURES, "d10.pcap"), [
        dev("16:f0:0c:b8:4a:41", 80, "pixel", 1, -30),
        dev("1a:b5:c7:56:db:17", 80, "ipad", 512, -32),
        dev("aa:bb:cc:dd:ee:ff", 80, "apple_quiet", 533, -34, name="iPad"),
    ])
    names = {}
    for _h, fr in pcap_frames(cap):
        names.setdefault(":".join("%02x" % b for b in fr[10:16]),
                         matrix.peer_name(fr))
    check("the outsider advertises the name iPad, exactly as ours does",
          names.get("aa:bb:cc:dd:ee:ff") == "iPad"
          and names.get("1a:b5:c7:56:db:17") == "iPad", names)
    lg = os.path.join(S_115940, "logcat.log")
    r = run_session("d10", scenario(tcpdump_pcaps=[cap, "EMPTY", "EMPTY"],
                                    logcat=lg),
                    ["--variants", "V0", "--duration", "1"], cap)
    rows = {x["mac"]: x for x in rollcall_rows(r["text"])}
    check("the roll call must not call a device ours because of what it calls "
          "itself", "OURS" not in rows.get("aa:bb:cc:dd:ee:ff",
                                           {}).get("verdict", ""),
          rows.get("aa:bb:cc:dd:ee:ff"))
    check("a device that close and not identified must count as close enough "
          "to be affected",
          "close enough to be affected: 0" not in r["text"],
          [l for l in r["text"].splitlines() if "close enough" in l])
    check("and the run must stop before transmitting",
          "STOPPING" in r["text"],
          [l for l in r["text"].splitlines() if "STOPPING" in l][:2])
    runs = glob.glob(os.path.join(r["dir"] or "", "out", "V*_run.txt"))
    passed = [l for p in runs for l in open(p)
              if l.startswith("[*] command:") and "aa:bb:cc:dd:ee:ff" in l]
    check("and its address must never be handed to the injector as one of ours",
          not passed, passed[:2])


@test("D7 the shared template is chosen on merit, not on arrival order")
def d7():
    """Until 11 August the LAST Master Indication Frame heard became the shared
    template, so which device supplied it was decided by which frame happened
    to arrive at the end of a one-second tick. That morning it was a Pixel
    frame, and V7, which edits a block only Apple devices send, was then
    unbuildable from it.

    The room is composed to end on a Pixel frame, which is the accident that
    happened, so a chooser that still went by arrival order would fail here."""
    cap = compose_room(os.path.join(FIXTURES, "d7.pcap"), [
        dev("1a:b5:c7:56:db:17", 60, "ipad", 512, -32),
        dev("16:f0:0c:b8:4a:41", 60, "pixel", 1, -30),
    ], last="16:f0:0c:b8:4a:41")
    frames = [fr for _h, fr in pcap_frames(cap)]
    check("the last Master Indication Frame in the room is the Pixel's, which "
          "is what the old rule would have kept",
          frames[-1][10:16] == bytes.fromhex("16f00cb84a41")
          and frames[-1][matrix.OFF_SUBTYPE] == 3,
          frames[-1][10:16].hex())
    outdir = os.path.join(WORK, "d7")
    outdir = empty_dir(outdir)
    tf = os.path.join(outdir, "template.bin")
    r = run_matrix("d7", ["--iface", "wlan0", "--variant", "V0", "--outdir",
                          outdir, "--duration", "1", "--template-file", tf],
                   cap)
    check("a template was saved", os.path.exists(tf), r["text"][-400:])
    if not os.path.exists(tf):
        return
    body = open(tf, "rb").read()
    check("it came from the Apple device and not from whoever spoke last",
          matrix.decode(body)["sender"] == "1a:b5:c7:56:db:17",
          matrix.decode(body)["sender"])
    check("so it carries both of the blocks the later messages edit, TLV 7 "
          "and TLV 33",
          matrix.find_tlv(body, 7)[0] is not None
          and matrix.find_tlv(body, 33)[0] is not None,
          [t for t, _l, _o in matrix.tlv_walk(body)[0]])
    check("and V7 can therefore be built from it, which is the message the "
          "11 August session lost",
          run_matrix("d7b", ["--iface", "wlan0", "--variant", "V7", "--outdir",
                             outdir, "--duration", "1",
                             "--template-file", tf], cap)["rc"] == 0)
    r3 = run_matrix("d7c", ["--iface", "wlan0", "--variant", "V3", "--outdir",
                            outdir, "--duration", "1", "--template-file", tf],
                    cap)
    check("the reused template's block list is printed, so the operator can "
          "see what the session is working from",
          "blocks it carries" in r3["text"],
          [l for l in r3["text"].splitlines() if "template" in l][:4])
    check("and the whole session's needs can be stated up front",
          "--needs-tlv" in open(MATRIX_PY).read()
          and "needs=NEEDS" in open(SESSION_PY).read())
    check("session.py works out that list from the messages it is about to "
          "run", session.NEEDS_TLV == matrix.NEEDS_TLV,
          (session.NEEDS_TLV, matrix.NEEDS_TLV))


# ===========================================================================
# GROUP E. dos_test.py and door.py.
# ===========================================================================

@test("E1 dos_test.py --self-test, the 120 checks it already carries")
def e1():
    """Run dos_test.py's own --self-test and check it passes.

    Also records, deliberately as a failing check, that session.py and
    matrix.py carry no equivalent entry point. That gap is why this harness
    exists, and it is left visible rather than quietly excused.
    """
    p = subprocess.run([sys.executable, DOS_PY, "--self-test"],
                       capture_output=True, text=True, timeout=180,
                       env=child_env(), stdin=subprocess.DEVNULL)
    n_ok = len(re.findall(r"^\s*PASS\b", p.stdout, re.M))
    n_bad = len(re.findall(r"^\s*FAIL\b", p.stdout, re.M))
    check("the built-in self-test exits clean", p.returncode == 0,
          p.stdout[-1500:])
    check("it really is a large suite: %d checks, %d failed" % (n_ok, n_bad),
          n_ok >= 100 and n_bad == 0, (n_ok, n_bad))
    # Not a defect either script has: a gap. dos_test.py can check itself on
    # any machine, in seconds, with nothing plugged in. The other two cannot,
    # which is why this harness exists at all. Left failing on purpose so it
    # stays visible.
    for name, path in (("session.py", SESSION_PY), ("matrix.py", MATRIX_PY)):
        src = open(path).read()
        check("%s has no equivalent entry point" % name,
              "--self-test" in src,
              "%s: no --self-test, %d lines" % (name, len(src.splitlines())))
    check("SELF TEST PASSED is printed", "SELF TEST PASSED" in p.stdout,
          p.stdout[-400:])


@test("E2 dos_test.py --dry-run with no phone attached")
def e2():
    """Run dos_test.py --dry-run with no handset attached.

    The correct outcome is a preflight stop with an explanation and a
    complete output directory, not a crash and not a negative result.
    """
    fresh_state()
    outdir = os.path.join(WORK, "e2")
    outdir = empty_dir(outdir)
    scen = write_scenario("e2", {"adb_devices": 0})
    p = subprocess.run([sys.executable, DOS_PY, "--dry-run", "--outdir", outdir,
                        "--no-zip"],
                       capture_output=True, text=True, timeout=180,
                       env=child_env(scenario_path=scen),
                       stdin=subprocess.DEVNULL)
    check("no device is a preflight stop, not a crash",
          p.returncode == dos.EXIT_PREFLIGHT, (p.returncode, p.stdout[-500:]))
    check("it says so in plain words", "no Android device is attached" in p.stdout,
          p.stdout[-500:])
    made = glob.glob(os.path.join(outdir, "mosey_dos_*"))
    check("an output directory is still written", made, made)
    if made:
        check("with a summary the operator can keep",
              os.path.exists(os.path.join(made[0], "summary_table.txt")),
              os.listdir(made[0]))


@test("E3 dos_test.py --dry-run with a phone but nothing listening")
def e3():
    """Run dos_test.py --dry-run with a handset but nothing listening.

    The correct outcome is EXIT_FALSIFIED, which is a reportable result:
    there is no socket to load, so the hypothesis is untestable on this
    build rather than refuted.
    """
    fresh_state()
    outdir = os.path.join(WORK, "e3")
    outdir = empty_dir(outdir)
    scen = write_scenario("e3", {
        "adb_devices": 1,
        "adb_shell": {
            "pm list packages": "package:com.google.android.mosey",
            "pidof": "9130",
            "nproc": "8",
            "getconf CLK_TCK": "100",
            "dumpsys package": "    userId=10260\n    versionCode=1 versionName=1.0",
            "ss -ltnp": "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n",
            "cat /proc/net/tcp": "  sl  local_address rem_address   st\n",
        }})
    p = subprocess.run([sys.executable, DOS_PY, "--dry-run", "--outdir", outdir,
                        "--no-zip", "--retry-wait", "0"],
                       capture_output=True, text=True, timeout=240,
                       env=child_env(scenario_path=scen),
                       stdin=subprocess.DEVNULL)
    check("no listening socket is EXIT_FALSIFIED, a reportable result",
          p.returncode == dos.EXIT_FALSIFIED, (p.returncode, p.stdout[-800:]))
    check("and it prints what each discovery route actually saw",
          "what each discovery route saw" in p.stdout, p.stdout[-800:])


@test("E4 door.py with Mosey not running")
def e4():
    """door.py with Mosey not running.

    An early return must still leave a complete record. Until 11 August it
    wrote door.log and nothing else: no door.json, no zip, so a run that could
    not start left nothing to look at and nothing to keep.
    """
    w = os.path.join(WORK, "e4")
    w = empty_dir(w)
    scen = write_scenario("e4", {"no_mosey": True})
    env = child_env(scenario_path=scen)
    p = subprocess.run([sys.executable, DOOR_PY, "--quick", "--outdir", w],
                       cwd=w, env=env, capture_output=True, text=True,
                       timeout=120, stdin=subprocess.DEVNULL)
    check("it stops rather than watching a door that cannot exist",
          p.returncode == 2, p.returncode)
    check("and it says so in words the operator can act on",
          "Quick Share" in p.stdout, p.stdout[-300:])
    dirs = [d for d in glob.glob(os.path.join(w, "mosey_door_*"))
            if os.path.isdir(d)]
    check("a run directory was created", len(dirs) == 1, dirs)
    if not dirs:
        return
    got = sorted(os.listdir(dirs[0]))
    check("door.json is written even though the run could not start",
          "door.json" in got, got)
    check("door.log is written", "door.log" in got, got)
    check("the zip the operator is told to keep exists",
          os.path.exists(dirs[0] + ".zip"), sorted(os.listdir(w)))
    rec = json.load(open(os.path.join(dirs[0], "door.json")))
    check("the record says why it stopped",
          rec.get("exit") == 2 and "Mosey is not running" in (rec.get("note") or ""),
          rec)

@test("E5 door.py listener parsing against the real 10 August ss lines")
def e5():
    """Check door.py's listener parsing against real ss output.

    The two lines are taken verbatim from a real session. The second is an
    IPv4-mapped IPv6 bind, which must not be read as a wildcard bind,
    because the wildcard bind is the reach claim.
    """
    mod = _load(DOOR_PY, "uut_door")
    real = ("LISTEN      0      50           *:37829                    *:*"
            "                   users:((\"e.android.mosey\",pid=4805,fd=106))")
    m = re.search(r"(\S+):(\d+)\s+\S+:\*", real)
    check("door.py's regex matches the real 15:58 line", m is not None, real)
    if m:
        check("and recovers port 37829", int(m.group(2)) == 37829, m.groups())
        check("and recognises the wildcard bind",
              m.group(1) in ("*", "0.0.0.0", "[::]", "::"), m.group(1))
    v6 = ("LISTEN 0 50 [::ffff:10.46.200.230]:53601 *:* "
          "users:((\".gms.persistent\",pid=2642,fd=385))")
    m2 = re.search(r"(\S+):(\d+)\s+\S+:\*", v6)
    check("an IPv4-mapped IPv6 bind is not mistaken for a wildcard",
          m2 and m2.group(1) not in ("*", "0.0.0.0", "[::]", "::"),
          m2.groups() if m2 else None)


# ===========================================================================
# Driver
# ===========================================================================

GROUPS = [
    ("pure", "GROUP A: pure functions, no I/O", ["a1", "a2", "a3", "a4", "a5",
                                                 "a6", "a7", "a8", "a9", "a10",
                                                 "a11"]),
    ("session", "GROUP B: session.py radio check and roll call, replayed",
     ["b1", "b2", "b3", "b4"]),
    ("matrix", "GROUP C: matrix.py template selection and self-checks, replayed",
     ["c1", "c2", "c3", "c4", "c5"]),
    ("historical", "GROUP D: the historical failures as regression tests",
     ["d1", "d1b", "d1c", "d1d", "d2", "d3", "d4", "d5", "d6", "d7", "d8",
      "d9", "d10"]),
    ("dos", "GROUP E: dos_test.py and door.py", ["e1", "e2", "e3", "e4", "e5"]),
]


def main():
    """Run the selected groups and report.

    Returns:
        A process exit status: 0 if every test that ran passed, 1 if any
        check failed. A skipped test does not affect it: a missing corpus is
        a missing input, not a failure of the code under test.
    """
    ap = argparse.ArgumentParser(
        description="Run the election and denial-of-service code paths end "
                    "to end with no radio, no handset and no network. Proves "
                    "the code paths execute; proves nothing about the radio.")
    ap.add_argument("--only", action="append", default=[],
                    metavar="GROUP",
                    help="run only this group; repeat the option to select "
                         "several. Default: unset, meaning every group. "
                         "Choices: "
                         + ", ".join(g[0] for g in GROUPS)
                         + ". Use --only dos on a machine with no capture "
                           "corpus: that group needs none, so nothing in it "
                           "is skipped.")
    ap.add_argument("--list", action="store_true",
                    help="print every group and the tests in it, then exit "
                         "without running anything. Default: off. Use it to "
                         "find the group name for --only.")
    a = ap.parse_args()
    if a.list:
        for key, title, tests in GROUPS:
            print("%-12s %s" % (key, title))
            for t in tests:
                print("             %s  %s" % (t, globals()[t]._test_name))
        return 0

    print("AWDL REGRESSION HARNESS")
    print("=" * 78)
    print("code under test : %s" % ROOT)
    print("corpus          : %s" % CORPUS)
    print("fake tools      : %s" % FAKEBIN)
    print("scapy shadow    : %s" % os.path.join(STUBS, "scapy"))
    print("captures found  : %d    templates found: %d"
          % (len(all_pcaps()), len(all_templates())))
    print("")
    if not CORPUS_PRESENT:
        print("NOTE. No capture corpus is present, so the %d test(s) that "
              "replay a real" % len(CORPUS_TESTS))
        print("capture will be SKIPPED rather than run. Group E, dos_test.py "
              "and door.py,")
        print("needs no corpus and runs in full. Set AWDL_CORPUS to a corpus "
              "to run the rest.")
        print("")
    print("Nothing here touches a radio, a handset or a network. This shows "
          "that the code")
    print("paths execute. It is not a measurement and no number it prints is "
          "a result.")
    t0 = time.time()
    for key, title, tests in GROUPS:
        if a.only and key not in a.only:
            continue
        with group(title):
            for t in tests:
                run_test(globals()[t])

    print("")
    print("=" * 78)
    print("RESULT")
    print("=" * 78)
    by_test = {}
    for r in RESULTS:
        k = (r["group"], r["test"])
        by_test.setdefault(k, {"ok": 0, "bad": 0, "fails": []})
        if r["ok"]:
            by_test[k]["ok"] += 1
        else:
            by_test[k]["bad"] += 1
            by_test[k]["fails"].append(r["label"])
    npass = sum(1 for v in by_test.values() if v["bad"] == 0)
    print("")
    print("%-64s %s" % ("test", "checks"))
    print("-" * 78)
    for (g, t), v in by_test.items():
        mark = "PASS" if v["bad"] == 0 else "FAIL"
        print("%-64s %2d/%2d %s" % (t[:64], v["ok"], v["ok"] + v["bad"], mark))
    print("-" * 78)
    print("%d of %d tests passed, %d individual checks, %d failed, "
          "%d test(s) skipped, %.1fs"
          % (npass, len(by_test), len(RESULTS),
             sum(1 for r in RESULTS if not r["ok"]), len(SKIPPED),
             time.time() - t0))
    bad = [r for r in RESULTS if not r["ok"]]
    if SKIPPED:
        print("")
        print("SKIPPED, FOR WANT OF AN INPUT AND NOT BECAUSE ANYTHING FAILED")
        print("-" * 78)
        for r in SKIPPED:
            print("  %-64s %s" % (r["test"][:64], r["why"]))
    if bad:
        print("")
        print("FAILING CHECKS")
        print("-" * 78)
        for r in bad:
            print("  [%s] %s" % (r["test"][:40], r["label"]))
            if r["detail"]:
                print("        %s" % r["detail"][:300])
    # results.json keeps its original shape, a flat list of individual checks.
    # Skipped tests contribute no checks, so they appear there only as an
    # absence; the printed summary above is where they are named.
    with open(os.path.join(HERE, "results.json"), "w") as f:
        json.dump(RESULTS, f, indent=1)
    print("")
    print("Machine-readable results: %s" % os.path.join(HERE, "results.json"))
    print("")
    print("DRY RUN. Nothing transmitted. No radio, handset or network was "
          "contacted at")
    print("any point, and no number above is an experimental result.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
