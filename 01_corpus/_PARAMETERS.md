# 01_corpus: parameters

## pull_build.sh

`bash pull_build.sh`

| flag | default | what it does | change it when |
|---|---|---|---|
| none | n/a | no flags and no arguments. Reads `versionCode` and `versionName` for `com.google.android.mosey` from `dumpsys` and writes `build_<versionCode>_<YYYYmmdd-HHMMSS>/` beside the script, so it may be run from anywhere | never. Edit the library search list in the script if a device keeps the `.so` outside `/system/lib64`, `/system_ext/lib64`, `/vendor/lib64` or `/apex/com.android.runtime/lib64` |

Needs `bash`, `adb` on the `PATH`, and `shasum` or `sha256sum`. Root is not
required for the split APKs; without it the system library pull fails silently
and the `.so` simply does not appear. Exit 2 means no handset answered over
`adb`. Naming the directory after the `versionCode` is what keeps a later
measurement attributable to the build it was taken on.

### What it writes into that directory

| file | what it holds |
|---|---|
| `IDENTITY.txt` | capture time in UTC, device model, build fingerprint, security patch level, and the Mosey `versionCode` and `versionName` |
| `dumpsys_mosey.txt`, `dumpsys_gms.txt` | the full `dumpsys package` record for `com.google.android.mosey` and for Google Play services |
| `paths_mosey.txt`, `paths_gms.txt` | the `pm path` listing, one `package:<path>` line per split, for each of the two |
| `mosey_*.apk` | every split `pm path` names: base plus native, language and density splits. The base split carries the three dex files `../02_static_analysis/` reads |
| `libmosey_daemon_ffi.so` | the stripped AArch64 Rust library, pulled from whichever of the four library directories holds it. It is not in the application package: it ships in the system image |

## Captured by hand

Three things `pull_build.sh` deliberately does not pull.

| command | what it gets, and why the script cannot | needs |
|---|---|---|
| `adb pull /system_ext/priv-app/MoseyApp/MoseyApp.apk MoseyApp-20065.apk` | the factory comparison build. The package is flagged `UPDATED_SYSTEM_APP`, so `pm path` names only the `/data/app` copy | tier 2 |
| `PID=$(adb shell pidof mosey_server \| tr -d '\r')` then `adb shell su -c "readlink /proc/$PID/exe"`, and the same for `cat /proc/$PID/maps` and `cat /proc/$PID/attr/current` | proves the running daemon is the library that was pulled. The script captures no daemon binary and no `mosey.rc`. Use the numeric PID, never `pgrep -f` | root |
| `adb shell su -c 'cat /data/data/com.google.android.mosey/files/phenotype/shared/mosey_app_android#*.pb' > phenotype.pb` | the server-pushed configuration carrying the country-to-channel table, about 2809 bytes. It is not in `shared_prefs`, which holds only `primes.xml` | root |
| `adb shell cat /proc/sys/net/ipv4/ip_local_port_range` | the kernel's configured ephemeral range, `32768	60999`, which is 28,232 ports. `../05_port_search` quotes this as the defender's entitlement | tier 2 |
