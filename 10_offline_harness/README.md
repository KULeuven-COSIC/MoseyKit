# 10. Offline harness

Runs the study's scripts as real processes against a fake `adb`, `iw`, `ip`, `tcpdump` and `ethtool`, and a `scapy` stub. It checks code paths, not devices. Run it first.

Tier 1, nothing to install.

## Run

```bash
python3 harness.py            # about 22 s
python3 harness.py --list     # list the tests
```

**Expect.** `9 of 9 tests passed, 64 individual checks, 0 failed, 29 test(s) skipped`, exit 0. The skipped tests need a live capture.

## Files

| file | purpose |
|---|---|
| `harness.py` | the tests and the driver |
| `fakebin/` | the fake `adb`, `iw`, `ip`, `tcpdump` and `ethtool`, all served by `_fake.py` |
| `stubs/scapy/` | the `scapy` stub |
| `fixtures/` | captures and device outputs the tests replay |
| `preload_session.py` | starts `session.py` as if run by root |
| `results.json` | the checks of the last run, rewritten on every run |

## Stored runs

| run | shows |
|---|---|
| `results/` | 58 stored dry runs from 11 and 12 August |

Flags and details are in `_PARAMETERS.md`.
