#!/usr/bin/env python3
"""
Static verification of the shipped APK, instruction level. Reports the TLS
trust manager and hostname verifier bodies, the client authentication call
sites, and the AirDrop protocol handler strings.

Part of the artefact for the static analysis of com.google.android.mosey
("Mosey"), the Quick Share AirDrop interoperability component, versionCode
27391, versionName 1.0.927074190.

TARGET BUILD, AND WHY TWO BUILDS ARE COMPARED
  The build under report is versionCode 27391, the Play-delivered build
  installed under /data/app, which is what the device actually runs. The
  earlier factory build, versionCode 20065 from /system_ext, is put through
  the identical queries in the same run as a comparison point.

  Two builds are needed because R8 renames identifiers on every build: no
  obfuscated class or method name carries over, so a finding recorded against
  20065 cannot be located by name in 27391 and has to be re-established from
  the shipped build's own bytecode. Running both through the same queries
  shows what changed between them without depending on any recorded name.

  This script is the companion to verify_static.py, which works from the dex
  string tables. The work here is at instruction level, because the TLS
  findings, the key generation finding and the sanitiser analysis do not turn
  on whether a string is present in the APK but on how many instructions the
  method holding it actually executes.

ANDROGUARD 4.1: THE WORKING PATH TO BYTECODE
  This matters when reproducing the result. The path that works is:

      for c in dex.get_classes():
          for m in c.get_methods():
              code = m.get_code()
              if code:
                  for ins in code.get_bc().get_instructions():

  The apparent shortcut, DEX.get_methods() followed by
  EncodedMethod.get_instructions(), silently yields nothing. It raises no
  error and returns an empty iterator, so every instruction count comes back
  zero and the report reads like a clean negative result when in fact no
  bytecode was ever read. Before believing any section of this report, check
  that the "with bytecode" count printed for each build is non-zero.

  String constants need similar care. They appear in ins.get_output() wrapped
  in double quotes, and in ins.get_operands() as the third element of the
  operand tuple. The operand tuple is the reliable source and is what this
  script reads.

WHAT EACH SECTION ESTABLISHES
  F-1, trust manager
      Every X509TrustManager.checkServerTrusted implementation with its
      instruction count. This is the callback in which a TLS client validates
      the chain the peer presented. A body of two instructions or fewer
      returns without examining its arguments, and a trust manager that
      returns without throwing accepts any certificate, including a
      self-signed one minted by the connecting party.
  F-1, hostname verifier
      Every HostnameVerifier.verify(String, SSLSession) implementation, with
      its instruction count, its loaded constants and its calls. This is where
      a client checks that the name it connected to matches the name in the
      certificate. A body that loads the constant 1 and returns has accepted
      every hostname without comparing anything.
  F-1, client authentication call sites
      Call-site counts for setNeedClientAuth and setWantClientAuth. These are
      the only ways to make a JSSE server socket require or request a
      certificate from the connecting peer. A count of zero means the server
      side never asks the peer to authenticate, so the peer is unauthenticated
      at the TLS layer whatever the client-side trust manager does. The
      related probes (setUseClientMode, getAcceptedIssuers,
      setHostnameVerifier, setSSLSocketFactory) locate where the TLS
      parameters are assembled.
  F-1b, AirDrop protocol strings
      The methods carrying /Discover, /Ask, /Upload, AirDrop/1.0 and
      _airdrop._tcp. These tie the TLS code above to the AirDrop endpoints,
      establishing that the accept-everything TLS configuration belongs to the
      AirDrop client and server rather than to an unrelated component.
  F-5, key generation
      The KeyPairGenerator, KeyStore, SSLContext, KeyManagerFactory and
      TrustManagerFactory call sites, and the methods whose integer constants
      include 2048 while also touching a KeyPairGenerator. Together these
      locate where the per-connection key material and certificate are
      produced.
  filename sanitiser
      Methods holding ".." or "(invalid)", and static initialisers holding
      path separator literals, which is where a sanitiser's literal table
      lives.
  chunked inflater
      The decompression path that processes received archives, printed with
      its calls and integer constants.
  daemon control surface, pairing and PIN
      The interface strings for the application-to-daemon boundary, and
      whether a PIN or QR confirmation step exists on this code path.

REQUIREMENTS
  Python 3.8 or later, androguard 4.1 and loguru:

      python3 -m pip install 'androguard==4.1.*' loguru

  The version matters: see the androguard note above. loguru is imported
  directly, in order to silence androguard's per-structure parse warnings
  before the import that configures them. No device, no root access and no
  network are needed. Both APKs are pulled beforehand by
  ../01_corpus/pull_build.sh and analysed offline.

USAGE
  There is no argument parser. The two APK paths are the first two statements
  of main(); edit those two lines and nothing else, then redirect the report:

      python3 verify_static_methods.py > verify_static_methods_report.txt

  With the corpus in the neighbouring directory, the two lines read:

      new = "../01_corpus/base.apk"              # shipped build, 27391
      old = "../01_corpus/MoseyApp-20065.apk"    # factory build, 20065

  Change them again to compare a different pair of builds, for instance to put
  a later release in the `new` slot. Reading the report starts at the second
  line of each build's block: if "with bytecode" is zero or implausibly small,
  nothing below it means anything.

OUTPUT
  A plain-text report on stdout, one block per build. A JSON index of every
  method, with its strings, calls, fields, constants and instruction count, is
  also written to /tmp/index_<versionCode>.json so that further queries can be
  run without re-parsing the APKs. That path is fixed and is the only absolute
  path in this tool; the two files are roughly the size of the dex files they
  came from, so a temporary directory is where they belong.
"""

import collections
import json
import logging
import re
import sys
import zipfile

from loguru import logger

# Androguard logs a warning per malformed or unusual structure it meets while
# parsing. On an APK this size that is tens of thousands of lines, which would
# bury the report. Both logging back ends are silenced before the import that
# configures them.
logger.remove()
logging.disable(logging.CRITICAL)

from androguard.core.dex import DEX


def build_index(apk_path):
    """Walk every instruction of every method in every dex of one APK.

    Returns a dict mapping a method key of the form
    "Lclass/Name;->methodName(descriptor)" to a record holding that method's
    string constants, invoke targets, field accesses, integer constants,
    instruction count, class name and source dex.

    The traversal deliberately goes class first (get_classes, then
    get_methods, then get_code().get_bc().get_instructions()), which is the
    only path that returns instructions under androguard 4.1; see the module
    docstring. A method with no code, such as an abstract or native
    declaration, keeps an instruction count of zero.

    String constants are read from the operand tuple rather than from the
    formatted output line, because the formatted line quotes and escapes them.
    Integer constants are collected as well, since a key size such as 2048 or
    a boolean return value appears only as a constant, never as a string.

    Arguments:
        apk_path: filesystem path to the APK. Every .dex entry in the archive
            is walked, in sorted name order, not just classes.dex.

    Returns:
        The method index described above.

    Raises:
        FileNotFoundError: `apk_path` does not exist, which is what a reviewer
            sees when the two paths in main() have not been pointed at the
            corpus.
        zipfile.BadZipFile: `apk_path` is not a zip archive.
    """
    methods = {}
    with zipfile.ZipFile(apk_path) as z:
        for name in sorted(n for n in z.namelist() if n.endswith(".dex")):
            d = DEX(z.read(name))
            for c in d.get_classes():
                cname = c.get_name()
                for m in c.get_methods():
                    code = m.get_code()
                    key = f"{cname}->{m.get_name()}{m.get_descriptor()}"
                    rec = {"strings": [], "calls": [], "fields": [], "consts": [],
                           "n_ins": 0, "class": cname, "dex": name}
                    if code is not None:
                        for ins in code.get_bc().get_instructions():
                            rec["n_ins"] += 1
                            op = ins.get_name()
                            out = ins.get_output()
                            if op.startswith("const-string"):
                                for o in ins.get_operands():
                                    if isinstance(o, tuple) and len(o) == 3 and \
                                            isinstance(o[2], str):
                                        rec["strings"].append(o[2])
                            elif op.startswith("invoke"):
                                t = out.split(", ")[-1]
                                rec["calls"].append(t)
                            elif op.startswith("const"):
                                for o in ins.get_operands():
                                    if isinstance(o, tuple) and len(o) == 2 and \
                                            isinstance(o[1], int):
                                        rec["consts"].append(o[1])
                            elif op.startswith(("iget", "iput", "sget", "sput")):
                                rec["fields"].append(out.split(", ")[-1])
                    methods[key] = rec
    return methods


def with_string(mi, needle, exact=True):
    """Method keys whose string constants contain (or equal) `needle`.

    Arguments:
        mi: the method index returned by build_index().
        needle: the string to look for.
        exact: True to require equality, which is the default. Set False for
            format strings and message prefixes, where the constant in the dex
            carries a placeholder or trailing text.

    Returns:
        A list of method keys.
    """
    return [k for k, v in mi.items()
            if any((s == needle) if exact else (needle in s) for s in v["strings"])]


def calling(mi, needle):
    """Method keys that invoke a target whose signature contains `needle`.

    The count returned is itself evidence. Where an API is the only way to
    reach a behaviour, as setNeedClientAuth and setWantClientAuth are for
    requiring a peer certificate, a count of zero establishes that the
    behaviour is not reachable in this build.

    Arguments:
        mi: the method index returned by build_index().
        needle: substring matched against each invoke target signature, so
            either a bare method name such as "setWantClientAuth" or a
            qualified fragment such as "KeyPairGenerator;->initialize".

    Returns:
        A list of method keys.
    """
    return [k for k, v in mi.items() if any(needle in c for c in v["calls"])]


def show(mi, keys, limit=10, what=("strings", "calls")):
    """Print up to `limit` method records, with their strings and calls.

    Output is truncated per method as well as per list, since obfuscated
    builds contain methods with hundreds of constants and the report is meant
    to be read.

    Arguments:
        mi: the method index returned by build_index().
        keys: method keys to print, of which the first `limit` are shown.
        limit: how many methods to print; defaults to 10.
        what: which lists to print per method, any of "strings" and "calls";
            defaults to both. Pass ("strings",) where the call list adds
            nothing, as it does for the probe sections.

    Returns:
        None. Prints to stdout.
    """
    for k in keys[:limit]:
        v = mi[k]
        print(f"   {k}   [{v['n_ins']} ins]")
        if "strings" in what and v["strings"]:
            print(f"        strings: {v['strings'][:12]}")
        if "calls" in what and v["calls"]:
            print(f"        calls  : {v['calls'][:12]}")


def main():
    """Index both builds and print the instruction-level report for each.

    The two paths below are the only thing that needs changing to reproduce
    this: point them at the APKs pulled from the device, which
    ../01_corpus/pull_build.sh leaves in a build_<versionCode>_<timestamp>
    directory. The first is the shipped build under report (versionCode 27391,
    from /data/app) and the second is the earlier factory build used for
    comparison (versionCode 20065, from /system_ext). Both builds run through
    identical queries so that the two reports can be read side by side.

    The label given to each build supplies the version number in the JSON
    index filename, by taking the second whitespace-separated word, so a
    relabelled build changes where its index is written.

    Returns:
        None. Writes the report to stdout and one JSON index per build to
        /tmp.

    Raises:
        FileNotFoundError: either path does not name an existing APK.
    """
    new = "base.apk"
    old = "MoseyApp-20065.apk"

    for label, path in (("NEW 27391", new), ("OLD 20065", old)):
        print("\n" + "#" * 78)
        print(f"# {label}   {path}")
        print("#" * 78)
        mi = build_index(path)
        # CHECK THIS FIRST. If "with bytecode" is zero or implausibly small,
        # androguard returned no instructions and every count below is
        # meaningless. See the androguard note in the module docstring.
        n_code = sum(1 for v in mi.values() if v["n_ins"])
        print(f"methods: {len(mi)}, with bytecode: {n_code}")

        # ---------------- F-1: trust manager and hostname verifier ----------
        # Every checkServerTrusted implementation is listed, whether or not it
        # has a body, because an empty body is the result being looked for: a
        # trust manager that returns without inspecting the chain accepts any
        # certificate the peer presents.
        print("\n== F-1  X509TrustManager.checkServerTrusted implementations ==")
        for k, v in sorted(mi.items()):
            if "->checkServerTrusted" in k and v["n_ins"] or "->checkServerTrusted" in k:
                body = "EMPTY (returns immediately, accepts any certificate)" \
                    if v["n_ins"] <= 2 else f"{v['n_ins']} instructions"
                print(f"   {k}\n        {body}  calls={v['calls'][:6]}")
        print("\n== F-1  HostnameVerifier.verify implementations ==")
        for k, v in sorted(mi.items()):
            if k.endswith("Ljavax/net/ssl/SSLSession;)Z") and "->verify" in k:
                print(f"   {k}\n        {v['n_ins']} instructions, "
                      f"consts={v['consts'][:6]}  calls={v['calls'][:6]}")
        for probe in ("setNeedClientAuth", "setWantClientAuth", "setUseClientMode",
                      "getAcceptedIssuers", "setHostnameVerifier",
                      "setSSLSocketFactory", "hostnameVerifier", "sslSocketFactory"):
            hits = calling(mi, probe)
            print(f"\ncalls to {probe}: {len(hits)}")
            show(mi, hits, 4, what=("strings",))

        # ---------------- F-1b: does the TLS code serve AirDrop? ------------
        # Locating the AirDrop endpoint paths and service type in the same
        # build ties the TLS configuration above to the AirDrop client and
        # server rather than to an unrelated component of the package.
        print("\n== F-1b  methods carrying AirDrop protocol strings ==")
        for s in ("/Discover", "/Ask", "/Upload", "AirDrop/1.0", "_airdrop._tcp",
                  "/Discovery result for %s does not match, stopping"):
            hits = with_string(mi, s, exact=False)
            print(f"\n  {s!r}: {len(hits)} methods")
            show(mi, hits, 6)

        # ---------------- F-5: key generation and keystore ------------------
        # Where the per-connection key material and certificate are produced.
        # The 2048 filter below catches the RSA key size, which appears only
        # as an integer constant and never as a string.
        print("\n== F-5  key generation and keystore ==")
        for probe in ("KeyPairGenerator;->getInstance", "KeyPairGenerator;->initialize",
                      "KeyPairGenerator;->generateKeyPair", "KeyStore;->load",
                      "KeyStore;->setKeyEntry", "SSLContext;->getInstance",
                      "SSLContext;->init", "KeyManagerFactory;->init",
                      "TrustManagerFactory;->init"):
            hits = calling(mi, probe)
            print(f"\n  {probe}: {len(hits)}")
            show(mi, hits, 4)
        print("\n  methods whose constants include 2048 and that touch a KeyPairGenerator:")
        for k, v in mi.items():
            if 2048 in v["consts"] and any("KeyPair" in c or "KeyStore" in c or
                                           "SSLContext" in c for c in v["calls"]):
                print(f"   {k}\n        consts={sorted(set(v['consts']))[:12]}"
                      f"\n        calls={v['calls'][:14]}"
                      f"\n        strings={v['strings'][:10]}")

        # ---------------- filename sanitiser --------------------------------
        # A sanitiser's literal table is usually a static initialiser holding
        # ".." together with the separators it rejects, so both the methods
        # carrying those literals and the static initialisers are listed.
        print("\n== path traversal: the filename sanitiser ==")
        cands = [k for k, v in mi.items()
                 if ".." in v["strings"] or "(invalid)" in v["strings"]]
        print(f"  methods holding '..' or '(invalid)': {len(cands)}")
        show(mi, cands, 10)
        print("\n  static initialisers holding separator literals:")
        for k, v in mi.items():
            s = set(v["strings"])
            if {"..", "/"} <= s or {"..", "\\"} <= s or ({".."} <= s and "?" in s):
                print(f"   {k}\n        strings={v['strings']}")

        # ---------------- decompression: chunked inflater -------------------
        # The decompression path applied to received archives, printed with
        # its calls and integer constants so that any size or bound check is
        # visible.
        print("\n== decompression: chunked inflater ==")
        for s in ("Invalid chunk size: ",
                  "Inflater needs more input than provided in the chunk"):
            hits = with_string(mi, s, exact=False)
            print(f"\n  {s!r}: {len(hits)}")
            for k in hits:
                v = mi[k]
                print(f"   {k}  [{v['n_ins']} ins]")
                print(f"        calls={v['calls']}")
                print(f"        consts={sorted(set(v['consts']))[:20]}")

        # ---------------- application to daemon control surface -------------
        # Both interface names are probed because the package changed
        # namespace between builds; a hit on either locates the boundary.
        print("\n== app to daemon control surface ==")
        for s in ("com.google.android.moseyservice.IMoseyService",
                  "com.google.pixel.moseyservice.IMoseyService"):
            hits = with_string(mi, s, exact=False)
            print(f"\n  {s!r}: {len(hits)}")
            show(mi, hits, 6)

        # ---------------- pairing, PIN and QR -------------------------------
        # Whether any out-of-band confirmation step exists on this code path.
        # An absent marker here is as significant as a present one.
        print("\n== pairing, PIN and QR ==")
        for s in ("isPinCodeEnabled", "supportsPin", "qrCodeHandshakeRequired",
                  "matchesLocalQrCode", "hasOngoingQrCodeSession"):
            hits = with_string(mi, s, exact=False)
            print(f"\n  {s!r}: {len(hits)} methods")
            show(mi, hits, 4, what=("strings",))

        with open(f"/tmp/index_{label.split()[1]}.json", "w") as fh:
            json.dump({k: {kk: vv for kk, vv in v.items() if kk != "obj"}
                       for k, v in mi.items()}, fh)
        print(f"\n[index written to /tmp/index_{label.split()[1]}.json]")


if __name__ == "__main__":
    main()
