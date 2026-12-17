# 09_supporting: parameters

## door.py

`python3 door.py --outdir ./results`, or `python3 door.py --quick --outdir ./results`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--outdir` | `.` | parent for the timestamped run folder and its zip | to keep a series together, or to write to a volume with room for a long sequence. Every path writes `door.log`, `door.json` and a zip, so a failure is recorded as data about the failure. Exit 0 for a completed or interrupted run, 2 for one that could not start |
| `--quick` | off | halves every step to a floor of 20 s: about five minutes rather than nine | for the first run against a new handset, to confirm root and the socket read work. **Window durations from a quick run are coarser and are not the measurement** |

The nine steps sum to 8 min 15 s: 45 s idle; 45 s wake and unlock; 60 s open Quick Share and set receiving to Everyone; 60 s leave it open and send nothing; 60 s send one photo from the Apple device and **accept** it; 60 s nothing, which is the timing; 60 s start a photo and **decline** it; 60 s nothing again; 45 s leave Quick Share for the home screen. The Apple device in steps 5 and 7 is what makes this tier 3 rather than tier 2.

## dos_test.py

`python3 dos_test.py --rates 1,2,4,5,6,7,8 --duration 45 --baseline 30 --recovery 20 --sample-hz 2 --package com.google.android.mosey --transport auto --connect-timeout 5.0 --eof-grace 0.25 --max-inflight 400 --probe-interval 2.0 --probe-timeout 10.0 --outdir ./results`. Offline: `--self-test`. Preflight only: `--dry-run`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--self-test`, `--dry-run` | off, off | 119 offline checks then exit, needing no handset; and preflight plus the falsifier with **no load offered** | `--self-test` on any new machine before trusting a run. **`--dry-run` is the right first command against any handset.** Exit 0 completed, 2 could not start, **3 preflight succeeded but nothing is listening, which is a reportable result and not a negative**, 4 the handset vanished or Ctrl-C |
| `--rates`, `--duration` | `1,2,4,5,6,7,8`, `45` | offered connection rates in conn/s, and seconds of load at each | the default bisects the interval the predicted knee falls in; rates above 8 add nothing, because the accept queue already collapses at 8, and above 16 the diagnostic channel drowns. Raising `--duration` means dropping rates: the whole sweep must fit inside the ten minutes Android allows receiving-from-Everyone to stay on |
| `--baseline`, `--recovery`, `--sample-hz` | `30`, `20`, `2` | idle sampling before the sweep, which is the comparison for every loaded reading; idle seconds between rates; and how often CPU and queue depth are read | raise `--baseline` on a handset with noisy background activity, and `--recovery` if the queue has not drained before the next rate starts, which the drain estimate shows. At 1 Hz a drain was covered by six samples end to end, about 20 per cent quantisation error; raising `--sample-hz` further loads the same channel the sampler measures over |
| `--package`, `--serial`, `--outdir` | `com.google.android.mosey`, `$ANDROID_SERIAL`, beside the script | the package under test, the adb serial, and the parent for the results directory | the package only to point the same instrument at a different application. Every reported result used the default. `--serial` with more than one device attached; `--outdir` to keep a series together or when the script is on a read-only path |
| `--transport`, `--target` | `auto`, unset | `auto` tries the handset's Wi-Fi address then falls back to an adb forward; `--target HOST:PORT` reaches it explicitly | `direct` to insist on the network path, which is what the attack model assumes; `adb` to remove the network as a variable. `--target` when the handset is off the local subnet, or to aim at an address discovery would not find |
| `--connect-timeout`, `--eof-grace`, `--max-inflight` | `5.0`, `0.25`, `400` | when a pending connect counts as a timeout; how long a connected socket is watched for an immediate close; and the cap on simultaneously pending connections from this host | lower the timeout on a fast link to declare failure sooner, raise it on a congested one. `--eof-grace 0` closes at once, cheaper but blind to the difference between a refusal and a service. `--max-inflight` is a local safety valve, not an experimental parameter: raise it only after raising the file-descriptor limit |
| `--probe-interval`, `--probe-timeout`, `--retry-wait` | `2.0`, `10.0`, `30.0` | seconds between runs of the well-behaved TLS probe, which is how the service stall is measured; how long it waits for a first byte before recording a stall; and how long the falsifier waits before retrying with no terminal to prompt at | lower `--probe-interval` for finer resolution, at the cost of the probe's own load. **`--probe-timeout` must exceed one key generation** or every probe records a stall regardless. `--retry-wait 0` in an automated run |
| `--no-zip`, `--verbose` | off, off | leave the results directory unzipped; echo every adb command | when results are read in place rather than transported; and when diagnosing why a read of the handset fails |

## track.py

`sudo python3 track.py --capture --iface-a wlan1 --iface-b wlan2 --channel-a 44 --channel-b 6 --duration 7200 --out ./results`. Offline: `--self-test`, or `--analyse results/awdl_tracking_20260810_095848`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--capture`, `--analyse FILE...`, `--self-test` | the default mode, unset, off | record from the radio then analyse; analyse stored `pcap`, `pcapng`, `frames.csv` or directories holding them; or 113 built-in checks then exit | `--capture` needs root and a monitor-mode adapter. **`--analyse` is the mode that needs no hardware and the one that reproduces a reported result.** `--self-test` first on any new machine: under a second, no radio. Exit 0 completed analysis, 1 the capture could not run, 2 the paths given hold nothing analysable |
| `--iface` / `--iface-a`, `--iface-b` | the first monitor-capable interface else `wlan0`, unset | receiver A's interface, and a second receiver watched at the same time | set A explicitly whenever the machine has more than one adapter; `--iface-a` wins if both spellings are given. **Use `--iface-b` whenever a second adapter exists:** an idle Apple device spends as little as two slots in sixteen on channel 44, so one receiver misses most of what it says |
| `--channel` / `--channel-a`, `--channel-b` | `44`, `6` | receiver A's channel, the 5 GHz social channel, and receiver B's | A only if the regulatory domain forbids 44, or to watch 149; `--channel-a` wins if both are given. `--channel-b` has no effect without `--iface-b` and is rarely worth changing |
| `--duration`, `--out` | `7200`, the current directory | capture seconds, and the parent for the results folder | raise the duration in a quiet environment: a short capture risks seeing each address once, which makes its counter rate unmeasurable. Point `--out` at a volume with room, because two hours on two receivers runs to hundreds of megabytes |
| `--max-gap` | 24 h | ceiling on the gap between two addresses for them to be tested as one device | rarely. It is a bound on the search and **not** a test: the counter freezes while idle, so gap length carries no evidence |
| `--link-window`, `--permutations` | unset, `500` | **accepted and ignored** | never. A wall-clock window is the wrong test for a counter that stops while idle, and the permutation test was replaced by a per-candidate chance estimate. Both are kept only so command lines in earlier run logs still execute |

## rotate.py

`sudo python3 rotate.py --iface-a wlan1 --iface-b wlan2 --channel-a 44 --channel-b 6 --rotations 10 --settle 25 --outdir .`. Offline: `--self-test`, or `--analyse <run folder>`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--iface-a`, `--iface-b` | `wlan1`, unset | monitor-mode adapters for the first and second channels | `--iface-a` to whatever `iw dev` calls your capture adapter. `--iface-b` strongly recommended whenever a second adapter exists, for the same channel-coverage reason as `track.py` |
| `--channel-a`, `--channel-b` | `44`, `6` | the channel each adapter sits on | A only if the regulatory domain forbids 44; B rarely |
| `--rotations`, `--settle` | `10`, `25.0` | forced address changes to collect, and seconds to listen either side of each | below 3 rotations the run reports that it cannot say anything; raise for a stronger claim, lower only for a rehearsal. Raise `--settle` if the device is quiet or far from the aerials, since lowering it risks an address being seen once and its advance being unmeasurable |
| `--outdir`, `--analyse FOLDER`, `--self-test` | `.`, unset, off | parent for the run folder and its zip; re-read a finished run folder instead of capturing; or 16 built-in checks then exit | point `--outdir` at a volume with room, because captures grow with `--rotations` and `--settle`. `--analyse` and `--self-test` need no hardware and no root. Exit 0 completed analysis, 1 nothing to test, 2 could not start or the capture cannot be read |

In capture mode `rotate.py` needs a real terminal, because each rotation is marked by pressing enter. It cannot be driven from `/dev/null`, from `nohup` or from the end of a pipe, and it stops with an explanation if it detects that it is.
