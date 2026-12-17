#!/usr/bin/env python3
"""fetch_evidence.py: restore MoseyKit's stored runs and Google's binaries.

The GitHub copy of MoseyKit holds the code, the documentation, the unit tests
and the offline-harness fixtures. Three things are archived only in the KU
Leuven RDR record of the paper:

  * every component's results/ directory, the stored runs behind the paper's
    numbers,
  * the six Mosey application packages and libmosey_daemon_ffi.so, which are
    Google's software and are not redistributed on GitHub, and
  * 12_superseded/, the first attempts, kept as provenance.

They are packed in one archive on RDR. This script downloads that archive,
checks its SHA-256 digest, and unpacks it over this repository, so that the
tree becomes the complete artefact.

USAGE
    python3 fetch_evidence.py                  download from RDR and unpack
    python3 fetch_evidence.py --archive FILE   unpack an archive you downloaded
    python3 fetch_evidence.py --check          report what is present, change nothing

    Run it from anywhere. It resolves the repository root from its own path.

REQUIREMENTS
    Python 3.9 or later. Standard library only. Network access to RDR for the
    download; none for --archive or --check.

EXIT STATUS
    0  the evidence is in place (or --check found it complete)
    1  something is missing or a digest did not match
    2  bad arguments, or the download could not be made
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile

# Filled in at release time. The DOI is the RDR record of the paper's artefact.
RDR_SERVER = "https://rdr.kuleuven.be"
RDR_DOI = "10.48804/7FJW70"
RDR_VERSION = "1.0"  # the dataset version that holds ARCHIVE_NAME
ARCHIVE_NAME = "MoseyKit-1.0.0-evidence.tar.gz"
RECORD_ZIP = "MoseyKit-1.0.0.zip"  # the record may keep the upload as this one zip
ARCHIVE_PREFIX = "MoseyKit-1.0.0-evidence/"
ARCHIVE_SHA256 = "654a04f49acf13affa5fdb9096b391441433582e4ef3cbdb1a1c7f3774d62166"  # SHA-256 of ARCHIVE_NAME, as listed in SHA256SUMS.txt on RDR

ROOT = os.path.dirname(os.path.abspath(__file__))

# What a complete tree holds after a successful restore.
EXPECTED = [
    "01_corpus/build_39073/mosey_base.apk",
    "01_corpus/build_39073/libmosey_daemon_ffi.so",
    "01_corpus/results",
    "02_static_analysis/results",
    "03_election/results",
    "04_exposure_window/results",
    "05_port_search/results",
    "06_peer_substitution/results",
    "07_apple_comparison/results",
    "08_outbound/results",
    "09_supporting/results",
    "10_offline_harness/results",
    "12_superseded",
]


def missing():
    """Return the expected paths that are not present in the tree."""
    return [p for p in EXPECTED if not os.path.exists(os.path.join(ROOT, p))]


def sha256(path):
    """Return the hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def download(dest):
    """Download ARCHIVE_NAME from the RDR record into dest.

    Uses the standard Dataverse API that RDR exposes: list the files of the
    dataset by its DOI, find the archive by name, then fetch it by file id.
    """
    if not RDR_DOI:
        print("RDR_DOI is not set in this copy of fetch_evidence.py.")
        print("Download %s from the RDR record linked in README.md and run:"
              % ARCHIVE_NAME)
        print("    python3 fetch_evidence.py --archive <path-to-%s>"
              % ARCHIVE_NAME)
        return False
    meta_url = ("%s/api/datasets/:persistentId/versions/%s?persistentId=doi:%s"
                % (RDR_SERVER, RDR_VERSION, RDR_DOI))
    try:
        with urllib.request.urlopen(meta_url, timeout=60) as r:
            meta = json.load(r)
        files = meta["data"]["files"]
        names = {f["dataFile"].get("filename"): f["dataFile"]["id"] for f in files}
        if ARCHIVE_NAME in names:
            fetch_file(names[ARCHIVE_NAME], dest)
        elif RECORD_ZIP in names:
            # The record keeps the upload as one zip: fetch it and take the
            # evidence archive out of it. unpack() still checks the digest.
            zpath = dest + ".zip"
            fetch_file(names[RECORD_ZIP], zpath)
            with zipfile.ZipFile(zpath) as z, z.open(ARCHIVE_NAME) as src, \
                    open(dest, "wb") as out:
                shutil.copyfileobj(src, out)
            os.remove(zpath)
        else:
            print("The RDR record lists neither %s nor %s."
                  % (ARCHIVE_NAME, RECORD_ZIP))
            return False
    except Exception as exc:  # network, HTTP or JSON shape
        print("download failed: %s" % exc)
        print("Download %s by hand from the RDR record and use --archive."
              % ARCHIVE_NAME)
        return False
    return True


def fetch_file(file_id, dest):
    """Download one data file of the record by its Dataverse file id."""
    file_url = "%s/api/access/datafile/%d" % (RDR_SERVER, file_id)
    print("downloading %s" % file_url)
    with urllib.request.urlopen(file_url, timeout=600) as r, \
            open(dest, "wb") as out:
        shutil.copyfileobj(r, out)


def safe_members(tar):
    """Yield archive members whose paths stay inside the repository."""
    for m in tar.getmembers():
        name = m.name
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError("unsafe path in archive: %s" % name)
        if m.issym() or m.islnk():
            target = m.linkname
            if target.startswith("/") or ".." in target.split("/"):
                raise ValueError("unsafe link in archive: %s" % name)
        yield m


def unpack(archive):
    """Check the digest, then unpack the archive over the repository root."""
    digest = sha256(archive)
    print("SHA-256 %s  %s" % (digest, os.path.basename(archive)))
    if ARCHIVE_SHA256 and digest != ARCHIVE_SHA256:
        print("digest does not match the published value %s" % ARCHIVE_SHA256)
        return False
    if not ARCHIVE_SHA256:
        print("(no published digest set in this copy; compare the value above"
              " with SHA256SUMS.txt on RDR)")
    with tarfile.open(archive, "r:gz") as tar:
        members = []
        for m in safe_members(tar):
            # The archive keeps every path under one top-level folder,
            # ARCHIVE_PREFIX, which is stripped so that the paths land at the
            # repository root.
            if not m.name.startswith(ARCHIVE_PREFIX):
                continue
            m.name = m.name[len(ARCHIVE_PREFIX):]
            if m.name:
                members.append(m)
        if not members:
            print("the archive holds nothing under %s" % ARCHIVE_PREFIX)
            return False
        if hasattr(tarfile, "data_filter"):
            tar.extractall(ROOT, members=members, filter="data")
        else:
            tar.extractall(ROOT, members=members)
        print("unpacked %d entries into %s" % (len(members), ROOT))
    return True


def main(argv=None):
    """Parse arguments, restore the evidence and report the result."""
    ap = argparse.ArgumentParser(
        description="Restore MoseyKit's stored runs and Google's binaries "
                    "from the RDR record.")
    ap.add_argument("--archive", help="a downloaded %s" % ARCHIVE_NAME)
    ap.add_argument("--check", action="store_true",
                    help="report what is present and change nothing")
    args = ap.parse_args(argv)

    if args.check:
        gone = missing()
        if gone:
            print("missing:")
            for p in gone:
                print("  " + p)
            return 1
        print("complete: every stored run and binary is in place")
        return 0

    if args.archive:
        if not os.path.isfile(args.archive):
            print("no such file: %s" % args.archive)
            return 2
        ok = unpack(args.archive)
    else:
        tmp = tempfile.mkdtemp(prefix="moseykit_")
        try:
            path = os.path.join(tmp, ARCHIVE_NAME)
            if not download(path):
                return 2
            ok = unpack(path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if not ok:
        return 1

    gone = missing()
    if gone:
        print("unpacked, but these are still missing:")
        for p in gone:
            print("  " + p)
        return 1
    print("done: stored runs, binaries and 12_superseded are in place")
    print("next: bash run_selftests.sh --tooling-only, then REPRODUCE.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
