# 11. Radio tooling

The Linux monitor-mode route for frame injection, with two patches. This route was not completed, and no number in the paper comes from it. Everything except `awdl_bridge.py` transmits.

Paper App. A and Sect. 6.7. Tier 4, Linux with two monitor-mode adapters.

## Run

```bash
sudo bash can_we_inject.sh wlan1 wlan2                     # check both adapters, about 100 s
sudo ./01_bringup.sh wlan1 wlan2 02:02:02:02:02:02 44 XX
sudo python3 run.py --mode gate
```

Replace `XX` with your regulatory domain. **Expect.** From the first command, frames accepted by the kernel and heard by the other adapter. Stop if no frames are heard.

## Files

| file | purpose |
|---|---|
| `can_we_inject.sh` | checks that each adapter can transmit and receive |
| `01_bringup.sh` | puts both adapters in monitor mode at 1 dBm |
| `awdl_bridge.py` | the AWDL data path as a TAP device, without `owl` |
| `inject_service.py` | announces a fabricated peer by replaying a captured frame |
| `run.py` | the driver. Only `--mode gate` runs from this folder as it stands |
| `airdrop_relay.py` | a two-leg relay. It has only run with `--sim-upstream` |
| `opendrop_mosey.patch`, `transferid.patch` | changes to OpenDrop and `inbound_ask.py`. Do not apply `transferid.patch` |

There are no stored runs. Flags and details are in `_PARAMETERS.md`.
