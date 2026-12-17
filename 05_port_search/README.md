# 05. Port search

Finds Mosey's listener port from another host on the same Wi-Fi, without root, and checks it against the port read over the cable.

Paper Sect. 6.3. Tier 3.

## Run

```bash
bash go_port.sh                       # about 6 min
python3 hunt.py --host <device address>
```

During `go_port.sh`, AirDrop one photo from the Apple device to the Android device, accept it, wait a minute and repeat. **Expect.** `>>> AN ORDINARY USER FOUND THE PORT.` The ports found are odd and below 47,000.

## Files

| file | purpose |
|---|---|
| `hunt.py` | the unprivileged sweep, started when the device rejoins the network |
| `go_port.sh` | runs `hunt.py` beside the port read over the cable |

## Stored runs

| run | shows |
|---|---|
| `results/port_20260814-213019/` | reference run: 25 sweeps against the port read over the cable |
| `results/port_20260814-212504/`, `-181622/` | runs stopped at the `adb` precheck |

Flags and details are in `_PARAMETERS.md`.
