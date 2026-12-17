# 07. Apple control

Runs the same reachability test against an Apple device, and compares how the sharing channel is chosen.

Paper Sect. 7. Tier 3.

## Run

```bash
bash go_apple.sh                           # guided, about 17 min
python3 apple_watch.py --ipad <Apple device address> --seconds 300 --out apple.json
python3 country_channel.py --self-test     # no hardware
python3 country_channel.py --outdir .      # channel comparison, about 20 min
```

`--ipad` takes the address of any Apple device with AirDrop open. **Expect.** AirDrop queries from the Apple device, `packets where something ANNOUNCED AirDrop        : 0`, and no 8770 or 8771 among `ports that answered`.

## Files

| file | purpose |
|---|---|
| `apple_watch.py` | mDNS capture and port sweep against the Apple device |
| `go_apple.sh` | guided wrapper around `apple_watch.py` |
| `country_channel.py` | the sharing channel before and after a country change |

## Stored runs

| run | shows |
|---|---|
| `results/apple_20260814-220536/` | reference run: 31 sweeps, 110 AirDrop queries, no announcement, no AirDrop port |
| `results/apple_20260814-220506/` | void run, the Apple device did not answer |
| `results/apple_port_id_20260816/` | `openssl` probes of the ports that answered |

Flags and details are in `_PARAMETERS.md`.
