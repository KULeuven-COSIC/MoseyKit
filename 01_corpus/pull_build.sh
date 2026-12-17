#!/usr/bin/env bash
# Archive the Mosey build currently installed on the attached handset, with
# enough device state to show that what was pulled is what was running.
#
# WHAT IT DOES
#   Reads versionCode and versionName for com.google.android.mosey from
#   dumpsys, creates a directory named after the version and the capture time,
#   and writes into it: IDENTITY.txt (capture time, device model, build
#   fingerprint, security patch, Mosey version), the full dumpsys output for
#   Mosey and for Google Play services, the package paths for both, every
#   split APK that pm path names, libmosey_daemon_ffi.so, and SHA256SUMS.txt
#   over the lot.
#
#   Capture has to happen before anything is measured on a build, because the
#   package updates without warning: 27391 became 39073 overnight during this
#   work. Naming the directory after the versionCode is what keeps a later
#   measurement attributable to the build it was taken on.
#
#   Two things this script does not pull, both deliberate:
#     * The factory build under /system_ext/priv-app/MoseyApp. The package is
#       flagged UPDATED_SYSTEM_APP, so pm path names only the /data/app copy
#       and the factory copy has to be fetched by hand. It is the cross-build
#       control the static analysis compares against:
#           adb pull /system_ext/priv-app/MoseyApp/MoseyApp.apk MoseyApp-20065.apk
#     * The server-pushed configuration under files/phenotype/, which needs
#       root on the handset.
#
# REQUIREMENTS
#   bash, adb on PATH, and shasum. On Linux without shasum, substitute
#   sha256sum in the checksum step. Root on the handset is NOT required for
#   the split APKs; without it the system library pulls fail silently, which
#   is handled, and the .so simply does not appear in the output directory.
#
# USAGE
#       bash pull_build.sh
#
#   No flags and no arguments. The output directory is created beside this
#   script, so run it from anywhere. Exit status 2 means no handset answered
#   over adb: check the cable, that USB debugging is on, and that this host is
#   authorised.
#
# OUTPUT
#   A directory build_<versionCode>_<YYYYmmdd-HHMMSS>/ beside this script. The
#   version line and the destination are echoed first, then each pulled file
#   as it arrives, then the checksums. The APKs and the .so in that directory
#   are the corpus that ../02_static_analysis/ reads.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
adb get-state >/dev/null 2>&1 || { echo "no phone over adb."; exit 2; }

VC="$(adb shell dumpsys package com.google.android.mosey 2>/dev/null | awk -F'versionCode=' '/versionCode=/{split($2,a," ");print a[1];exit}' | tr -d '\r')"
VN="$(adb shell dumpsys package com.google.android.mosey 2>/dev/null | awk -F'versionName=' '/versionName=/{split($2,a," ");print a[1];exit}' | tr -d '\r')"
OUT="$HERE/build_${VC:-unknown}_$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
echo "Mosey versionCode $VC   versionName $VN"
echo "into $OUT"

{
  echo "captured   $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "device     $(adb shell getprop ro.product.model | tr -d '\r')"
  echo "build      $(adb shell getprop ro.build.fingerprint | tr -d '\r')"
  echo "patch      $(adb shell getprop ro.build.version.security_patch | tr -d '\r')"
  echo "mosey      versionCode=$VC versionName=$VN"
} | tee "$OUT/IDENTITY.txt"

adb shell dumpsys package com.google.android.mosey > "$OUT/dumpsys_mosey.txt" 2>&1
adb shell dumpsys package com.google.android.gms   > "$OUT/dumpsys_gms.txt" 2>&1

echo; echo "code paths:"
adb shell pm path com.google.android.mosey 2>/dev/null | tr -d '\r' | tee "$OUT/paths_mosey.txt"
adb shell pm path com.google.android.gms   2>/dev/null | tr -d '\r' | tee "$OUT/paths_gms.txt"

# pm path emits one "package:<path>" line per split. The shipped release is
# split several ways (base, arm64_v8a, language and density), and the base
# split is the one carrying the dex the static analysis reads.
n=0
while read -r line; do
  f="${line#package:}"
  [ -n "$f" ] || continue
  b="$(basename "$f")"
  echo "  pulling $f"
  adb pull "$f" "$OUT/mosey_$b" >/dev/null 2>&1 && n=$((n+1))
done < "$OUT/paths_mosey.txt"
echo "pulled $n Mosey file(s)"

# The native library is not in the package. It ships in the system image, and
# which library directory holds it varies by device and build, so all four are
# tried and the first hit wins.
for lib in libmosey_daemon_ffi.so; do
  for d in /system/lib64 /system_ext/lib64 /vendor/lib64 /apex/com.android.runtime/lib64; do
    adb pull "$d/$lib" "$OUT/$lib" >/dev/null 2>&1 && echo "  pulled $d/$lib" && break
  done
done

# The checksums are what tie every later result to this exact capture. The
# library analysed in the paper is 2,612,056 bytes with SHA-256
# 7de30b96a0a413eb6348860e76fb2032edf7f350658857bea3c2862b666dd9e7 and was
# byte-identical across captures twenty-two days apart.
echo; echo "checksums:"
( cd "$OUT" && shasum -a 256 * 2>/dev/null | tee SHA256SUMS.txt )
echo
echo "done. $OUT"
echo "Retain this folder. Once the vendor ships a newer build, this is the"
echo "only copy of build $VC that remains available for analysis."
