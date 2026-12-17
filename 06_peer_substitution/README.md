# 06. Peer substitution

The attack. A host that is not on the peer-to-peer link sends `/Discover`, `/Ask` and `/Upload` to the Android device's listener, puts a sender name of its choice on the consent prompt and delivers a file after Accept.

Paper Sects. 6.4 to 6.6. Tier 3 local, tier 4 remote.

## Run

```bash
bash can_i_reach.sh <device address>     # reachability check, 15 s
bash go_chain.sh                         # local attack, about 5 min
bash go_chain.sh --far                   # remote attack, global IPv6 target
```

When asked, open AirDrop on the Apple device until the Android device appears, then leave the page. Accept the prompt from `NOT-A-REAL-DEVICE-1` on the Android device. **Expect.** `/Upload attempt 1 -> 200`, `RUNG REACHED: transfer accepted and delivered.` and `"delivered": true` in `chain_<time>/chain.json`. The script exits 0 only on delivery.

## Files

| file | purpose |
|---|---|
| `chain.py` | the whole attack from an IP address |
| `go_chain.sh` | guided wrapper around `chain.py` |
| `inbound_ask.py` | the AirDrop client: `/Discover`, `/Ask`, `/Upload` |
| `can_i_reach.sh`, `v6_selftest.py` | reachability check, and a check of this host's own IPv6 |
| `remote_attack.py` | attack on a device that stays on its network, or on another network |
| `upload_key.py` | the `TransferID` experiment |
| `run_all.py`, `run_all.sh`, `probe_families.py`, `branch_probe.py` | address families and receive-mode probes |
| `second_handset_suite.py` | every measurement on one device in one sitting |
| `run_campaign.sh`, `heartbeat.py` | overnight campaign and progress library |
| `payload.jpg` | the image delivered in the study |
| `analysis_notes/` | write-ups from the study |

## Stored runs

| run | shows |
|---|---|
| `results/chain_20260816-163832/` | reference local run |
| other `results/chain_2026081*` | seven more local deliveries, and three runs that did not deliver |
| `results/chain_20260825-221528/`, `results/remote_20260818-*` | routed runs |
| `results/uploadkey_*` | the `TransferID` experiment |
| `results/handset2_*` | `second_handset_suite.py` on both Android devices |
| `results/runall_*`, `results/probe_*`, `results/branch_probe_*` | address families and probes |
| `results/consent_evidence/` | the consent prompts shown in the paper |

Flags and details are in `_PARAMETERS.md`.
