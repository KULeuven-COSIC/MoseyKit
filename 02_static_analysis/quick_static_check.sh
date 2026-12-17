#!/usr/bin/env bash
#
# quick_static_check.sh
#
# Checks the paper's string-level static claims against the shipped application
# package, in about thirty seconds, with no third-party package installed.
#
# WHY THIS EXISTS
#   The instruction-level analysis needs androguard, and the native analysis
#   needs Capstone and pyelftools. Installing those is reasonable but it is not
#   nothing, and a reviewer deciding whether this artefact is worth an hour
#   should not have to start with a package manager. This script needs only
#   python3 and unzip. It drives dexq.py, which parses the dex identifier and
#   string tables directly, and it reports each claim as PASS or FAIL against
#   the real binary rather than against a stored transcript.
#
#   The absence claims are the load-bearing ones. A name that appears in no
#   identifier table and no string constant of any dex in the package is not
#   referenced by the code at all, which is what turns an empty search result
#   into evidence.
#
# REQUIREMENTS
#   bash, python3 (3.8 or newer), unzip. No androguard, no network, no device.
#   The application package must be present at ../01_corpus/build_39073/, which
#   is where fetch_evidence.py, run from the repository root, puts it.
#
# USAGE
#   bash quick_static_check.sh [path-to-base.apk]
#
#   With no argument it uses ../01_corpus/build_39073/mosey_base.apk.
#
# EXIT STATUS
#   0  every claim held
#   1  at least one claim did not hold, and the table says which
#   2  the package or a required tool is missing
#
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
APK="${1:-$HERE/../01_corpus/build_39073/mosey_base.apk}"

command -v unzip  >/dev/null 2>&1 || { echo "unzip is not on PATH."; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is not on PATH."; exit 2; }
if [ ! -f "$APK" ]; then
  echo "no application package at:"
  echo "  $APK"
  echo
  echo "Run python3 fetch_evidence.py from the repository root first, or give the path as an argument."
  exit 2
fi

W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
unzip -o -q "$APK" 'classes*.dex' -d "$W" || { echo "could not extract the dex files."; exit 2; }
DEX=$(ls "$W"/classes*.dex 2>/dev/null)
[ -n "$DEX" ] || { echo "no classes*.dex inside $APK"; exit 2; }

echo "=============================================================================="
echo "  String-level static checks against $(basename "$APK")"
echo "  dex files: $(echo $DEX | tr ' ' '\n' | wc -l | tr -d ' ')   tooling: dexq.py, standard library only"
echo "=============================================================================="
printf '  %-26s %-8s %-8s %s\n' "name" "expect" "found" "claim"
echo "------------------------------------------------------------------------------"

rc=0
# needle, expectation (present|absent), what the claim is
check() {
  local needle="$1" expect="$2" claim="$3"
  local n
  n=$(python3 "$HERE/dexq.py" --all "$needle" $DEX 2>/dev/null | wc -l | tr -d ' ')
  local got verdict
  if [ "$n" -gt 0 ]; then got=present; else got=absent; fi
  if [ "$got" = "$expect" ]; then verdict=PASS; else verdict=FAIL; rc=1; fi
  printf '  %-26s %-8s %-8s %-4s %s\n' "$needle" "$expect" "$got($n)" "$verdict" "$claim"
}

echo "  the identity the caller supplies, and which the owner is shown"
check SenderComputerName  present "displayed verbatim as the sending device's name"
check SenderModelName     present "selects the icon by substring match"
check SenderID            present "an opaque sender identifier, unvalidated"

echo "  the transport"
check TLS_AES_256_GCM_SHA384 present "the cipher suite the receiver negotiates"
check selfsigned             present "the receiver's own certificate is self-signed"
check TLSv1.3                present "the protocol version pinned by the receiver"

echo "  what the receiver never asks for. These are the absence claims."
check setNeedClientAuth   absent  "no client certificate is ever required"
check setWantClientAuth   absent  "nor requested optionally"
check READ_CONTACTS       absent  "the contact permission is not held"
check GET_ACCOUNTS        absent  "nor the accounts permission"

echo "  the upload key, which the TransferID experiment settled"
check TransferID          present "the field whose omission lets the upload complete"

echo "------------------------------------------------------------------------------"
if [ "$rc" -eq 0 ]; then
  echo "  ALL CHECKS PASSED against the shipped package."
else
  echo "  AT LEAST ONE CHECK FAILED. The table above says which."
fi
echo
echo "  What this does and does not show. Every line above is a fact about which"
echo "  names the shipped code references. It establishes that the receiver names"
echo "  no client-authentication call and holds no identity permission, and that"
echo "  it does name the three sender-supplied identity fields. It does not show"
echo "  what the code does with them: that is the instruction-level analysis in"
echo "  verify_static_methods.py, which needs androguard."
echo "=============================================================================="
exit $rc
