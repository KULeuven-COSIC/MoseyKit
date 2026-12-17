# 09. Supporting measurements

Listener sockets sampled twice a second, head-of-line blocking on the accept path, and AWDL address rotation.

Paper Sect. 6.2 and App. A. Tier 1 to 4, depending on the tool.

## Run

```bash
python3 dos_test.py --self-test && python3 track.py --self-test && python3 rotate.py --self-test
python3 track.py --analyse results/awdl_tracking_20260810_095848    # stored capture, no hardware
python3 door.py --outdir ./results                                  # needs root on the device
```

**Expect.** From the analysis, `SUMMARY: 12949 AWDL frames from 57 addresses (57 device(s)), 2 rotation events, the election counter SURVIVED all 2 rotation events`.

## Files

| file | purpose |
|---|---|
| `door.py` | the device's listening sockets at 2 Hz beside its Wi-Fi address |
| `dos_test.py` | head-of-line blocking on the accept path |
| `track.py` | AWDL capture, and offline analysis of address rotation |
| `rotate.py` | rotation test with forced address changes on your own device |

## Stored runs

| run | shows |
|---|---|
| `results/awdl_tracking_20260810_095848/` | one passive capture, 12,949 frames. Addresses are pseudonyms and identifiers are hashed |

Flags and details are in `_PARAMETERS.md`.
