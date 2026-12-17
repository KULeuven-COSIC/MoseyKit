# 08. Outbound direction

Advertises a fake AirDrop peer on the Wi-Fi network and serves `/Discover`, `/Ask` and `/Upload`, to test whether Android sends a file to it. It does not, because raising `mosey0` drops the device's Wi-Fi association first.

Paper Sect. 6.7. Tier 2.

## Run

```bash
bash go_outbound.sh "NOT-A-REAL-DEVICE-1"     # guided, about 20 min
```

Then, on the Android device, open Quick Share, tap Send, pick a photo and watch the device list. **Expect.** `listening on :: (wildcard):8770`, then `Disconnect Wi-Fi because DBS is not supported` (2.4 GHz) or `STA and mosey are running on the same band` (5 GHz) in `phone_log.txt`, and `files that arrived on this Mac: 0`.

## Files

| file | purpose |
|---|---|
| `evil_twin.py` | the fake receiver: mDNS advertisement and the three requests over TLS |
| `go_outbound.sh` | guided wrapper with band and address checks |

## Stored runs

| run | shows |
|---|---|
| `results/outbound_20260819-175804/` | reference run, every precondition met |
| `results/outbound_20260814-225753/`, `-231213/` | the 5 GHz and 2.4 GHz runs |
| `results/outbound_20260819-143437/`, `-143616/`, `results/outbound_20260814-230027/` | void runs, a precondition not met |

Flags and details are in `_PARAMETERS.md`.
