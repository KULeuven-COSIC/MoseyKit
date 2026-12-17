# 04. Exposure window

Measures what opens Mosey's listener and how long it stays open, with and without a first connection.

Paper Sects. 6.1 and 6.2. Tier 3, on a Mac with the Android device on the cable.

## Run

```bash
python3 trigger_test.py                # what opens the listener, 15 min
python3 window_test.py                 # lifetime with and without contact, 20 min
python3 overnight.py --check-awake     # 90 s check before a night run
python3 overnight.py --hours 8 --ceiling-rounds 3 --cap 3600
```

**Expect.** `T1 PASSED` from `trigger_test.py`. In `window_test.py`, the contacted rounds close after about 44 s. The night run prints `every round hit the cap, so the endpoint outlives` the cap, and how many activations opened a listener. `overnight.py` changes two display settings and restores them, and its last line starts with `restored:`.

## Files

| file | purpose |
|---|---|
| `trigger_test.py` | three arms: nothing, the Mac's AirDrop window, an `_airdrop._tcp` announcement |
| `window_test.py` | listener lifetime when untouched, after a TCP connection and after a TLS handshake |
| `overnight.py` | night campaign: one-hour rounds, repeated activations, port statistics |
| `capture_state.sh` | snapshot of the device's sockets and interfaces |
| `heartbeat.py` | progress library used by the other scripts |

## Stored runs

| run | shows |
|---|---|
| `results/overnight_20260822-235706/` | the night run: three one-hour rounds, 171 of 190 activations, 174 ports |
| `results/window_test_20260818-211712.json` | lifetime run, five rounds per arm |
| `results/trigger_test.json` | `T0` no port, `T1` a port in 1.69 s, `T2` no port |
| `results/state_*` | the listener bound to the wildcard address while `mosey0` is up |
| other `results/overnight_*`, `results/diag*`, `results/window_test_20260818-234335.json` | rehearsals, awake checks, the scanner control and one failed round |

Flags and details are in `_PARAMETERS.md`.
