# 01. Corpus

Pulls the installed Mosey build, its native library and both `dumpsys` records off an Android device, with SHA-256 digests. Every component that reads a binary reads it from here.

Paper Sect. 4.1. Tier 2 to capture, tier 1 to use the stored build.

## Run

```bash
bash pull_build.sh
```

**Expect.** `mosey      versionCode=39073 versionName=1.0.962636193`, then a new folder `build_<version code>_<time>/`.

## Files

| file | purpose |
|---|---|
| `pull_build.sh` | captures the build over `adb`. No flags |
| `build_39073/` | the build analysed in the paper: six application packages and `libmosey_daemon_ffi.so`, with `IDENTITY.txt` and `SHA256SUMS.txt` |
| `build_39073/BINARIES_NOT_IN_THIS_COPY.txt` | GitHub copy only. `../fetch_evidence.py` restores the binaries |

## Stored runs

| run | shows |
|---|---|
| `results/build_39073_20260819-080016/` | capture from the Pixel 9a, used in the analysis |
| `results/build_39073_20260819-114232/` | capture from the Galaxy (SM-S948B). Same version code, identical package digests |

Flags and details are in `_PARAMETERS.md`.
