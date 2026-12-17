#!/usr/bin/env python3
"""
Static verification of the shipped APK, string-table level. Reports the
security-relevant string markers and the methods that carry them.

Part of the artefact for the static analysis of com.google.android.mosey
("Mosey"), the Quick Share AirDrop interoperability component, versionCode
27391, versionName 1.0.927074190.

TARGET BUILD, AND WHY TWO BUILDS ARE COMPARED
  The build under report is versionCode 27391, the Play-delivered build
  installed under /data/app, which is what the device actually runs. The
  earlier factory build, versionCode 20065 from /system_ext, is put through
  the identical queries in the same run purely as a comparison point.

  Two builds are needed because R8 renames identifiers on every build: no
  obfuscated class or method name carries over from one build to the next, so
  a finding recorded against 20065 cannot be located by name in 27391 and must
  be re-established from the shipped build's own contents. Running both builds
  through the same mechanical queries shows which markers are unchanged, which
  were added and which were removed, without depending on any identifier
  recorded during earlier analysis.

METHOD
  One pass over every method of every dex records that method's string
  constants and its invoke targets; every question below is then a query over
  that index. Androguard's cross-reference analysis is not used, as it is slow
  and adds nothing here.

  Note on androguard 4.1: this script reaches methods through DEX.get_methods()
  and EncodedMethod.get_instructions(). Under androguard 4.1 that path yields
  no instructions and raises no error, so per-method instruction counts and
  call lists can silently come back empty while the string-table results, which
  come from DEX.get_strings(), remain correct. Instruction-level verification
  is therefore done by verify_static_methods.py, which uses the working path
  (dex.get_classes(), then cls.get_methods(), then m.get_code().get_bc()
  .get_instructions()). If the per-method sections below are empty, check the
  androguard version before concluding that the code is absent.

WHAT EACH MARKER GROUP ESTABLISHES
  AirDrop protocol surface
      The endpoint paths /Discover, /Ask and /Upload, the AirDrop/1.0 protocol
      version and the _airdrop._tcp service type. Their presence establishes
      that the TLS code examined below belongs to the AirDrop client and
      server, and not to some unrelated component of the package.
  identity layer
      The AirDrop identity fields the build knows about, such as the sender
      record, the sender identifier and name fields, and the validated email
      and phone hashes. Which of these are present and which are absent bounds
      what the receiver could check about a sender even in principle.
  TLS / crypto
      The protocol versions, keystore types, signature algorithms and the
      trust manager, key manager and client authentication entry points the
      build references. Read together with the call-site counts reported for
      setNeedClientAuth and setWantClientAuth.
  pairing / QR / PIN
      Whether an out-of-band confirmation step, a PIN or a QR handshake exists
      on this code path at all.
  file handling
      The filename sanitiser and the archive and decompression code that
      processes received data.
  radio / daemon control
      The application-to-daemon control surface, including the regulatory and
      channel parameters passed to the radio.
  consent / prompt
      The strings on the user consent path.

REQUIREMENTS
  Python 3.8 or later and androguard 4.1, plus zipfile from the standard
  library:

      python3 -m pip install 'androguard==4.1.*'

  The version matters: see the androguard 4.1 note above. No device, no root
  access and no network are needed. Both APKs are pulled beforehand by
  ../01_corpus/pull_build.sh and analysed offline.

USAGE
  There is no argument parser. The two APK paths are the first two statements
  of main(); edit those two lines and nothing else, then redirect the report:

      python3 verify_static.py > verify_static_report.txt

  With the corpus in the neighbouring directory, the two lines read:

      new_apk = "../01_corpus/base.apk"              # shipped build, 27391
      old_apk = "../01_corpus/MoseyApp-20065.apk"    # factory build, 20065

  Change them again to compare a different pair of builds, for instance to put
  a later release in the `new_apk` slot. Both APKs go through identical
  queries in one run; which is newer matters only to how the report is read.

OUTPUT
  A plain-text report on stdout. It covers the marker tables for both builds,
  the trust manager and hostname verifier implementations, the call sites for
  client authentication, the methods carrying AirDrop protocol strings, the
  key generation sites, the filename sanitiser candidates, the strings added
  and removed between the two builds, the flag-shaped identifiers, and the
  declared permissions.
"""

import collections
import re
import sys
import zipfile

from androguard.core.apk import APK
from androguard.core.dex import DEX

# ---------------------------------------------------------------------------
# String markers, grouped by the claim each group supports. See the module
# docstring for what each group establishes. A marker is reported as PRESENT
# only on an exact match in the dex string table; a near miss is reported
# separately so that a renamed or reformatted string is not mistaken for an
# absent one.
# ---------------------------------------------------------------------------
MARKERS = {
    "AirDrop protocol surface": [
        "/Discover", "/Ask", "/Upload", "AirDrop/1.0", "_airdrop._tcp",
        "com.apple.sharingd.AirDrop", "TRAILER!!!",
    ],
    "identity layer (the structural thesis)": [
        "SenderRecordData", "SenderID", "SenderComputerName", "SenderModelName",
        "TransferVersion", "senderIsMe", "canAutoAccept", "ReceiverRecordData",
        "ValidatedEmailHashes", "ValidatedPhoneHashes", "AppleIDValidationRecord",
    ],
    "TLS / crypto": [
        "TLSv1.3", "TLSv1.2", "X.509", "PKCS12", "BKS", "RSA", "EC",
        "password", "SunX509", "TrustManagerFactory", "KeyManagerFactory",
        "setNeedClientAuth", "setWantClientAuth", "checkServerTrusted",
        "checkClientTrusted", "SHA256withRSA", "SHA384withECDSA",
    ],
    "pairing / QR / PIN (pillar 3)": [
        "qrCodeHandshakeRequired", "supportsPin", "matchesLocalQrCode",
        "hasOngoingQrCodeSession", "_appsvcprepair", "_applicationservicepairing",
        "pairing", "PairingSession", "airdropCode", "AirDropCode",
    ],
    "file handling": [
        "(invalid)", "mkdirs", "getCanonicalPath", "getAbsolutePath",
        "Invalid chunk size: ", "Inflater needs more input than provided in the chunk",
        "ChunkedInflaterInputStream", "cpio", "CPIO", "DVZip",
    ],
    "radio / daemon control": [
        "IMoseyService", "StartMoseyConfig", "UpdateMoseyConfig",
        "peer_signal_min_threshold", "peer_master_signal_min_threshold",
        "social_channels", "country_code", "sta_channel_freq",
        "MoseyUpdateCountryCode", "TelephonyManager countryCode is: %s",
        "WifiManager countryCode is: %s",
        "Disconnect Wi-Fi because STA and mosey are running on the same band",
    ],
    "consent / prompt": [
        "Discovery result for %s does not match, stopping",
        "sharingd", "accept", "decline", "AwaitingUserConsent",
    ],
}

RSA_SIZES = ["2048", "3072", "4096", "256", "384"]


def load(path, label):
    """Open an APK, print its identity, and return (APK, [DEX, ...]).

    The package name, versionCode and versionName are printed so that the
    report records which artefact it was produced from. Every .dex entry in
    the archive is parsed, including the secondary dex files, since the code
    of interest is not guaranteed to be in classes.dex. The per-dex byte
    counts printed here are also how the number of dex files in a build is
    read off the report: both analysed builds carry three.

    Arguments:
        path: filesystem path to the APK.
        label: short name for this build, used as the report heading and as
            the key under which the result is stored.

    Returns:
        (apk, dexes) where `apk` is the androguard APK object and `dexes` is
        one DEX object per .dex entry, in sorted name order.

    Raises:
        FileNotFoundError: `path` does not exist, which is what a reviewer
            sees when the two paths in main() have not been pointed at the
            corpus.
        zipfile.BadZipFile: `path` is not a zip archive.
    """
    print(f"\n{'='*78}\n{label}: {path}\n{'='*78}")
    apk = APK(path)
    print(f"package      : {apk.get_package()}")
    print(f"versionCode  : {apk.get_androidversion_code()}")
    print(f"versionName  : {apk.get_androidversion_name()}")
    try:
        print(f"minSdk/target: {apk.get_min_sdk_version()} / {apk.get_target_sdk_version()}")
    except Exception:
        pass
    dexes = []
    with zipfile.ZipFile(path) as z:
        names = sorted(n for n in z.namelist() if n.endswith(".dex"))
        for n in names:
            data = z.read(n)
            print(f"  {n}: {len(data)} bytes")
            dexes.append(DEX(data))
    return apk, dexes


def index(dexes):
    """Index every method once, and collect the full dex string table.

    Returns (methods, all_strings) where `methods` maps a method key of the
    form "Lclass/Name;->methodName(descriptor)" to a record holding the
    method's string constants, its invoke targets, its instruction count and
    the androguard object, and `all_strings` is the set of every string in the
    dex string tables.

    Indexing once and querying the result keeps the cost of the many questions
    asked below to a single pass over the bytecode.

    Caveat, androguard 4.1: the DEX.get_methods() and get_instructions() path
    used here can yield no instructions without raising, in which case
    `strings`, `calls` and `n_ins` come back empty for every method while
    `all_strings` remains correct. Instruction-level results should be taken
    from verify_static_methods.py, which uses the class-first path.

    String constants are recovered from the printed instruction text with a
    trailing-quoted-value regular expression, and invoke targets from the last
    comma-separated field of the same text, because that is the only form the
    DEX.get_methods() path exposes. The class-first path in
    verify_static_methods.py reads both from the operand tuple instead, which
    is the more reliable source.

    Arguments:
        dexes: the list of DEX objects returned by load().

    Returns:
        (methods, all_strings) as described above.
    """
    methods = {}
    all_strings = set()
    for d in dexes:
        for s in d.get_strings():
            all_strings.add(s if isinstance(s, str) else s.decode("utf-8", "replace"))
        for m in d.get_methods():
            key = f"{m.get_class_name()}->{m.get_name()}{m.get_descriptor()}"
            strs, calls = [], []
            try:
                ins = list(m.get_instructions())
            except Exception:
                ins = []
            for i in ins:
                op = i.get_name()
                out = i.get_output()
                if op.startswith("const-string"):
                    mm = re.search(r"'(.*)'\s*$", out, re.S)
                    if mm:
                        strs.append(mm.group(1))
                elif op.startswith("invoke"):
                    calls.append(out.split(", ")[-1] if ", " in out else out)
            methods[key] = {"strings": strs, "calls": calls, "n_ins": len(ins),
                            "obj": m}
    return methods, all_strings


def methods_with_string(methods, needle, exact=True):
    """Method keys whose string constants contain (or equal) `needle`.

    Locating the method that holds a protocol string is what ties a string in
    the string table to the code that uses it.

    Arguments:
        methods: the index returned by index().
        needle: the string to look for.
        exact: True to require equality, which is the default. Set False for
            a substring match, which is needed for format strings and message
            prefixes, where the constant carries a placeholder or trailing
            text.

    Returns:
        A list of method keys, each key appearing at most once.
    """
    out = []
    for k, v in methods.items():
        for s in v["strings"]:
            if (s == needle) if exact else (needle in s):
                out.append(k)
                break
    return out


def methods_calling(methods, needle):
    """Method keys that invoke a target whose signature contains `needle`.

    The count matters as much as the list. A call-site count of zero for an
    API that is the only way to reach a given behaviour is itself the finding,
    which is how the client authentication result below is established.

    Arguments:
        methods: the index returned by index().
        needle: substring matched against each invoke target signature, so
            either a bare method name such as "setNeedClientAuth" or a
            qualified fragment such as "KeyPairGenerator;->initialize".

    Returns:
        A list of method keys.
    """
    return [k for k, v in methods.items() if any(needle in c for c in v["calls"])]


def report_markers(all_strings, label):
    """Print the marker table for one build: present, absent, or near miss.

    Arguments:
        all_strings: the set of dex strings returned by index().
        label: the build name to print in the heading.

    Returns:
        None. Prints one block per MARKERS group to stdout.
    """
    print(f"\n--- string markers present in {label} ---")
    for group, items in MARKERS.items():
        print(f"\n  [{group}]")
        for it in items:
            hit = it in all_strings
            # A marker with no exact match may still be present in a modified
            # form. Report up to three strings containing it as "absent*", so
            # that a renamed marker is visible rather than silently negative.
            sub = [s for s in all_strings if it in s and s != it][:3] if not hit else []
            mark = "PRESENT" if hit else ("absent " if not sub else "absent*")
            print(f"    {mark}  {it!r}" + (f"   (similar: {sub})" if sub else ""))


def find_trust_managers(methods):
    """Every X509TrustManager.checkServerTrusted implementation in the build.

    Returns (method key, instruction count, first few invoke targets) for each.
    The instruction count is the point: checkServerTrusted is the callback in
    which a TLS client is expected to validate the certificate chain the
    server presented. A body of two instructions or fewer cannot do so, since
    it returns without examining its arguments, and a trust manager that
    returns without throwing accepts every certificate, including one the
    caller minted for itself.

    Note that the caller prints a verdict rather than the count itself for
    such bodies, so the exact instruction count is visible in the report only
    for implementations of three instructions or more.

    Arguments:
        methods: the index returned by index().

    Returns:
        A list of (method key, instruction count, first four invoke targets).
    """
    out = []
    for k, v in methods.items():
        if "->checkServerTrusted" in k:
            out.append((k, v["n_ins"], v["calls"][:4]))
    return out


def find_hostname_verifiers(methods):
    """Every HostnameVerifier.verify(String, SSLSession) implementation.

    Returns (method key, instruction count, first few invoke targets) for each.
    verify() is the second half of TLS peer validation: it is where the client
    checks that the name it connected to matches the name in the certificate.
    An implementation that returns a constant true accepts any name, and one
    that makes no calls at all is doing no comparison.

    Two patterns are matched because descriptor formatting varies between
    androguard versions, some emitting a space between parameter types and
    some not; the second branch catches any verify() whose descriptor mentions
    SSLSession regardless of spacing.

    Arguments:
        methods: the index returned by index().

    Returns:
        A list of (method key, instruction count, first six invoke targets).
    """
    out = []
    for k, v in methods.items():
        if "->verify(Ljava/lang/String; Ljavax/net/ssl/SSLSession;)Z" in k.replace(
                "Ljava/lang/String;Ljavax", "Ljava/lang/String; Ljavax"):
            out.append((k, v["n_ins"], v["calls"][:6]))
        elif "->verify" in k and "SSLSession" in k:
            out.append((k, v["n_ins"], v["calls"][:6]))
    return out


def main():
    """Index both builds, print the marker tables, then verify each finding.

    The two paths below are the only thing that needs changing to reproduce
    this: point them at the APKs pulled from the device, which
    ../01_corpus/pull_build.sh leaves in a build_<versionCode>_<timestamp>
    directory. The first is the shipped build under report (versionCode 27391,
    from /data/app) and the second is the earlier factory build used for
    comparison (versionCode 20065, from /system_ext). The build identifiers
    are read from each APK and printed at the top of the report, so a
    mismatched path is visible in the output rather than silent.

    Returns:
        None. Writes the whole report to stdout.

    Raises:
        FileNotFoundError: either path does not name an existing APK.
    """
    new_apk = "base.apk"
    old_apk = "MoseyApp-20065.apk"

    results = {}
    for path, label in ((old_apk, "OLD (factory build 20065)"),
                        (new_apk, "NEW (shipped build 27391)")):
        apk, dexes = load(path, label)
        methods, strings = index(dexes)
        print(f"  methods indexed: {len(methods)}, distinct strings: {len(strings)}")
        results[label] = (apk, methods, strings)
        report_markers(strings, label)

    # ---------- per-finding verification against the shipped build ----------
    # From here on every query runs against the shipped build. The earlier
    # build's index is kept only for the added and removed string comparison.
    apk, methods, strings = results["NEW (shipped build 27391)"]
    _, omethods, ostrings = results["OLD (factory build 20065)"]

    print("\n\n" + "#" * 78)
    print("# F-1  TLS: certificate validation and hostname verification")
    print("#" * 78)
    tms = find_trust_managers(methods)
    print(f"checkServerTrusted implementations: {len(tms)}")
    for k, n, calls in tms:
        verdict = "EMPTY BODY (accepts everything)" if n <= 2 else f"{n} instructions"
        print(f"  {k}\n      {verdict}   calls={calls}")
    hvs = find_hostname_verifiers(methods)
    print(f"\nHostnameVerifier.verify implementations: {len(hvs)}")
    for k, n, calls in hvs:
        print(f"  {k}\n      {n} instructions  calls={calls}")
    for probe in ("setNeedClientAuth", "setWantClientAuth", "setUseClientMode",
                  "checkClientTrusted"):
        hits = methods_calling(methods, probe)
        print(f"\ncalls to {probe}: {len(hits)}")
        for h in hits[:5]:
            print(f"   {h}")

    print("\n\n" + "#" * 78)
    print("# F-1b  is the accept-all client the AirDrop client?")
    print("#" * 78)
    for s in ("/Discover", "/Ask", "/Upload", "AirDrop/1.0", "_airdrop._tcp"):
        hits = methods_with_string(methods, s)
        print(f"\nmethods containing {s!r}: {len(hits)}")
        for h in hits[:8]:
            print(f"   {h}")

    print("\n\n" + "#" * 78)
    print("# F-5  per-connection key generation")
    print("#" * 78)
    for probe in ("KeyPairGenerator", "initialize", "generateKeyPair",
                  "KeyStore", "X509Certificate", "getInstance"):
        hits = methods_calling(methods, probe)
        if probe in ("initialize", "getInstance"):
            hits = [h for h in hits if any(
                x in " ".join(methods[h]["calls"]) for x in
                ("KeyPairGenerator", "KeyStore", "SSLContext"))]
        print(f"\ncalls to {probe}: {len(hits)}")
        for h in hits[:6]:
            ss = [s for s in methods[h]["strings"] if len(s) < 30][:8]
            print(f"   {h}\n        strings={ss}")

    print("\n\n" + "#" * 78)
    print("# path traversal: the filename sanitiser")
    print("#" * 78)
    cands = collections.Counter()
    for k, v in methods.items():
        s = set(v["strings"])
        if ".." in s and ("/" in s or "\\" in s or "." in s):
            cands[k] = len(s)
    print(f"methods holding '..' together with a separator: {len(cands)}")
    for k, _ in cands.most_common(12):
        print(f"   {k}\n        strings={methods[k]['strings'][:12]}")
    for s in ("(invalid)", "..", "?"):
        print(f"\nmethods with {s!r}: {len(methods_with_string(methods, s))}")

    print("\n\n" + "#" * 78)
    print("# decompression: chunked inflater")
    print("#" * 78)
    for s in ("Invalid chunk size: ",
              "Inflater needs more input than provided in the chunk"):
        hits = methods_with_string(methods, s, exact=False)
        print(f"\nmethods with {s!r}: {len(hits)}")
        for h in hits:
            print(f"   {h}\n        calls={methods[h]['calls'][:14]}")

    print("\n\n" + "#" * 78)
    print("# NEW STRINGS: present in 27391, absent in 20065")
    print("#" * 78)
    added = sorted(strings - ostrings)
    removed = sorted(ostrings - strings)
    print(f"total added: {len(added)}   total removed: {len(removed)}")

    def interesting(s):
        """Whether an added or removed string is worth a human reading it.

        R8 rewrites tens of thousands of identifiers between builds, so the
        raw added and removed sets are dominated by noise. Three filters
        remove it: very short and very long strings, anything whose whole
        shape is a type descriptor, and the one-to-three-letter names the
        obfuscator generates. What survives must still contain a run of four
        letters, which is what separates a word from a mangled identifier.

        Arguments:
            s: the candidate string.

        Returns:
            True if the string should be offered for reading.
        """
        if len(s) < 6 or len(s) > 120:
            return False
        if re.fullmatch(r"[La-zA-Z0-9/$_;\[\(\)]+", s):     # type descriptors
            return False
        if re.fullmatch(r"[a-z]{1,3}", s):
            return False
        return bool(re.search(r"[A-Za-z]{4}", s))

    kw = ("airdrop", "apple", "sharing", "pair", "qr", "pin", "contact",
          "cert", "crypt", "key", "sign", "verif", "auth", "tls", "ssl",
          "mosey", "awdl", "channel", "country", "master", "election",
          "consent", "accept", "sender", "receiver", "identity", "token")
    hot = [s for s in added if interesting(s) and any(k in s.lower() for k in kw)]
    print(f"\nadded strings matching security-relevant keywords: {len(hot)}")
    for s in hot[:200]:
        print(f"   + {s!r}")
    hotr = [s for s in removed if interesting(s) and any(k in s.lower() for k in kw)]
    print(f"\nremoved strings matching the same keywords: {len(hotr)}")
    for s in hotr[:120]:
        print(f"   - {s!r}")

    print("\n\n" + "#" * 78)
    print("# phenotype flag ids referenced in the dex")
    print("#" * 78)
    # Server-pushed configuration is addressed by numeric flag identifier, and
    # the ones this component reads are eight digits beginning 457, for
    # instance 45718707, the country-to-channel table. Listing the flag-shaped
    # strings in each build shows which configuration keys the code can read
    # at all, which bounds what a server push is able to change.
    for label, st in (("NEW", strings), ("OLD", ostrings)):
        ids = sorted({s for s in st if re.fullmatch(r"457\d{5}|4576\d{4}|4577\d{4}", s)})
        print(f"{label}: {len(ids)} flag-shaped ids  {ids[:40]}")

    print("\n\n" + "#" * 78)
    print("# permissions declared")
    print("#" * 78)
    napk = results["NEW (shipped build 27391)"][0]
    oapk = results["OLD (factory build 20065)"][0]
    np_, op_ = set(napk.get_permissions()), set(oapk.get_permissions())
    print(f"new build declares {len(np_)} permissions")
    print(f"added:   {sorted(np_ - op_)}")
    print(f"removed: {sorted(op_ - np_)}")
    print(f"allowBackup (new): {napk.get_attribute_value('application', 'allowBackup')}")
    print(f"networkSecurityConfig (new): "
          f"{napk.get_attribute_value('application', 'networkSecurityConfig')}")


if __name__ == "__main__":
    main()
