# 04_exposure_window: parameters

Every tool here observes the handset through the debug cable with `adb`. No root on either machine. Sampling rates, as implemented: socket table 2.5 s in `window_test.py` (`GAP`), 3.0 s in `overnight.py` `phase_ceiling` and 2.0 s in `clear_endpoint`; device log 0.8 s in `overnight.py` `wait_for_port` and 1.5 s in `trigger_test.py` `wait_for_endpoint`; interface and socket snapshots every 12 s, six looks, in `capture_state.sh`; display state 5 s under `--check-awake`. **No tool here samples twice per second**, which the paper's Sect. 6.2 says of the listening sockets; that 2 Hz figure belongs to `09_supporting/door.py`.

## overnight.py

`python3 overnight.py --check-awake`, then `--dry-run`, then `python3 overnight.py --hours 8 --ceiling-rounds 3 --cap 3600`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--hours` | `8.0` | the total wall-clock budget. Arm 1 takes about `--ceiling-rounds` times `--cap`; the rest, less a five-minute margin, goes to arm 2 | sized for a night. Below about two hours at the default cap the trigger ratio will be thin |
| `--ceiling-rounds` | `3` | rounds of arm 1. Three hour-long observations suffice to show that the cap ended them rather than the handset. It is a request: it is cut back automatically if the rounds would eat the night, and the log says `ceiling cut from N rounds to M` | lower it to fit more arm-2 rounds into a short run |
| `--cap` | `3600.0` | seconds to watch an untouched socket in arm 1. One hour per round is what turns a minutes-scale censored bound into an hours-scale one | **every result at the cap is a lower bound.** Lower it only to fit more rounds into a short run; raising it moves the bound outwards and will never produce an upper one |
| `--dry-run` | off | one arm-1 round at a 90 s cap, then four minutes of arm-2 rounds. Ends with the RESULT banner and the `restored:` line but no `out of budget` line, which belongs to the timed path | run it before every unattended night. Four to eight minutes, and it still needs the handset attached |
| `--check-awake` | off | 90 s proof that the screen hold works, then stop. Exits 0 on PASS, 2 on FAIL | run it first on any handset that has not done an overnight run. Do not touch the handset while it watches, or you are testing your finger |

Writes `overnight_<YYYYmmdd-HHMMSS>/` beside the script, holding `run.log` and `results.json`; `results.json` is rewritten after every round, so a killed run keeps everything up to its last completed round. The four arms: **1** the ceiling, as above; **2** the trigger at scale, the rest of the night at roughly 60 to 95 s per round, most of it spent retiring the previous socket; **3** the port distribution, free, from the ports arms 1 and 2 observe; **4** the idle baseline, free, sampled before every fifth round of arm 2 and to be read sceptically, because an endpoint can outlive the gap between rounds.

### What it changes on the handset, and puts back

| setting | set to | restored to |
|---|---|---|
| `system screen_off_timeout` | `2147483647` | the value read at startup |
| `global stay_on_while_plugged_in` | `7`, meaning AC, USB and wireless | the value read at startup |
| `svc power stayon` | `true` | `false`, **before** the two settings above are written back |
| doze (`dumpsys deviceidle`) | `disable`, `disable all` | `enable` |
| host: `caffeinate -dimsu` | started | child terminated |

`restore()` is registered with `atexit` and also called from the `finally` block, so SIGTERM and SIGHUP exit through it, and a `DONE_RESTORE` guard makes the second call a no-op. **The order inside `restore()` is load-bearing:** `svc power stayon false` itself writes `stay_on_while_plugged_in=0`, so it must run before the saved value is put back, or the operator's real setting is silently clobbered with `0`. The same ordering appears in the `finally` block of `check_awake()`. Do not rearrange either, and do not weaken the guard. SIGKILL, a flat battery and the cable being pulled are the three cases `restore()` cannot cover.

## window_test.py

`python3 window_test.py --per-arm 5 --gap 25 --max-life 240 --arms quiet,tcp,tls`, or `python3 window_test.py --arms quiet --per-arm 2 --max-life 1800`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--per-arm` | `5` | rounds of each arm, interleaved to cancel drift | raise it to tighten the contact arms' spread. The quiet arm gains nothing, because every round of it is censored anyway |
| `--gap` | `25.0` | the settling pause between rounds, in seconds | enough after a contact arm, which retires the socket in about 44 s. **Not** enough after a quiet round, whose socket may still be open: run the quiet arm alone, or use `overnight.py`, which retires the old endpoint deliberately |
| `--max-life` | `240.0` | the cap on watching one socket, in seconds | every result at or just below this is right-censored and is a lower bound. Contact arms finish near 44 s and are never censored here. Raise it only to push the quiet arm's bound out, and prefer `overnight.py` for the ceiling |
| `--arms` | `quiet,tcp,tls` | a comma-separated subset | cut to one arm for a targeted sitting. The quiet-minus-tls comparison printed at the end needs both of those arms present |

Writes `window_test_<timestamp>.json`, rewritten after every round. `06_peer_substitution/run_campaign.sh` step 3 invokes this file as a sibling; it lives here, so that path needs correcting at assembly time.

## trigger_test.py, capture_state.sh

`python3 trigger_test.py` and `bash capture_state.sh`

| flag | default | what it does | change it when |
|---|---|---|---|
| none, either script | n/a | `trigger_test.py` runs three arms in about fifteen minutes and writes `trigger_test.json` beside itself: **T0**, no stimulus, 40 s deadline, expect no endpoint; **T1**, this Mac's own Finder AirDrop window (Cmd-Shift-R), 75 s, expect an endpoint; **T2**, `_airdrop._tcp` announced on the infrastructure network only, carrying the handset's own service attributes, 90 s, expect no endpoint. `capture_state.sh` captures the idle state, prompts once for the Apple-side action, then takes six looks at twelve-second intervals and greps the handset's log, writing `state_<timestamp>/state.txt` | never; neither takes a flag. T2 needs `zeroconf`: without it the arm is recorded as **skipped** rather than as a negative, which is the distinction that matters. `pip install --user zeroconf` |

## heartbeat.py

Imported by `window_test.py`. A library: no `__main__` guard, no flags.

| flag | default | what it does | change it when |
|---|---|---|---|
| none | n/a | provides `elapsed`, `tick`, `untick`, `bar`, `hold`, `watch` and `TTY`. Every importer wraps the import so a missing copy degrades to silence rather than to a crash. Byte-identical to the copy in `06_peer_substitution/` | never. Keep the two copies identical, or drop one and import from a single location at assembly time |
