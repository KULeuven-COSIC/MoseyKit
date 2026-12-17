# 03. Election frames

Injects crafted AWDL election frames, V0 to V12, from a monitor-mode adapter and compares how Apple's stack and Mosey treat the same bytes. This is the only component that transmits. Run it only with no other Apple device in radio range.

Paper App. A. Tier 4, tier 1 for the self-test.

## Run

```bash
PYTHONPATH=../10_offline_harness/stubs python3 matrix.py --self-test
sudo AWDL_REGDOM=XX python3 session.py --iface wlan1 --channel 44 --variants V0,V6,V3 --duration 30 --gap 60
```

Replace `XX` with your regulatory domain. **Expect.** `[*] sent 94 frames in 30.2 s` or similar, then `[*] our own frames heard back on air:` with a count of at least 20.

## Files

| file | purpose |
|---|---|
| `matrix.py` | builds and sends one variant |
| `session.py` | runs a session: radio checks, transmit power, capture and device log |
| `awdl_election.py` | frame layout calibration (`calibrate`) |
| `awdl_chanseq_rewrite.py`, `awdl_sr_rewrite.py`, `awdl_partition.py` | offline rewriters and capture analysis. They transmit nothing |
| `analysis_notes/` | write-ups from the study |

## Stored runs

| run | shows |
|---|---|
| `results/injection_sessions/session_20260810_152957/` | V0 to V5 with the capture, the device log and one transcript per variant. The session in App. A |
| other `results/injection_sessions/session_*` | V0 alone, and three reruns |

Read the body of a transcript, not its header (`results/README.md`). Flags and details are in `_PARAMETERS.md`.
