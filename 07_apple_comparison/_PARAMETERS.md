# 07_apple_comparison: parameters

## apple_watch.py

`python3 apple_watch.py --ipad <the control device's address> --seconds 300 --batch 6000 --timeout 1.5 --out apple.json`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--ipad` | `""` | the Apple control device's address on the ordinary Wi-Fi network | **always.** Left empty the tool watches up to 90 s and adopts the first address it hears AirDrop traffic from, which on a network with more than one Apple device may be the wrong one. The name is historical and any Apple device's address is accepted |
| `--seconds` | `300` | length of the whole run | 300 gives the operator time for two transfers with a pause between, and yields about 31 sweeps at the default batch and timeout. Below about 120 there are too few sweeps to demonstrate coverage and the run stops being able to support a negative |
| `--batch` | `6000` | ports attempted concurrently | a batch costs one timeout whatever its size, so larger is faster. The ceiling is `RLIMIT_NOFILE`, which the tool raises inside the existing hard limit and then clamps the batch to; lower it only where that clamp is still not enough |
| `--timeout` | `1.5` | seconds allowed **per batch**, not per port | generous on a local network. Raise only on a slow or lossy link, then confirm the co-resident control still answers on every sweep: a raised timeout that costs coverage weakens the null instead of strengthening it |
| `--out` | `apple.json` | path for the JSON run record | `go_apple.sh` directs it into the run's own timestamped folder |

**The port set is not a flag.** `SPANS` is fixed in the source at three inclusive ranges: 8000-9000 (1,001 ports, holding the documented 8770 and 8771 with headroom), 49152-65535 (16,384, the IANA dynamic range Apple platforms allocate ephemeral listeners from) and 32768-40000 (7,233, the ephemeral range other stacks use). That is the 24,618. Editing them changes the figure and **a run made with different spans is not comparable with the reference result**; they are recorded into the JSON so this can be checked afterwards.

## go_apple.sh

`bash go_apple.sh`

| argument | default | what it does | change it when |
|---|---|---|---|
| *(none)* | n/a | no flags and no arguments: every parameter is `apple_watch.py`'s own default, and PART 3 runs `--ipad "$IPAD" --seconds 300 --out "$OUT/apple.json"` | never. To vary anything, invoke `apple_watch.py` directly |

Writes `apple_<YYYYmmdd-HHMMSS>/` beside the script holding `log.txt`, `addresses.txt` and `apple.json`. About seven minutes end to end, five of them unattended. The PART 1 address prompt offers a default left over from the reference apparatus; type the control device's own address.

## country_channel.py

`python3 country_channel.py --self-test`, then `python3 country_channel.py --outdir .`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--outdir` | `.` | directory the timestamped run folder is created in | to keep this run beside the others from the same sitting. Writes `country_channel_<YYYYmmdd-HHMMSS>/` with `transcript.txt` and `result.json`, and a zip beside it |
| `--self-test` | off | run the offline checks and exit instead of measuring | before a session, and after any edit. Needs no handset, no cable and no radio |

The handset does not learn its sharing channel from the air: a country code its Wi-Fi driver derives from location is looked up in a 263-entry table delivered as server-side configuration, visible in the handset's log from `onDriverCountryCodeChanged` through `===== Preferred channels: [44]` to `Starting mosey on channels [44]`. Some entries give 44, most 149, the unrecognised-region entry 6, and those three are all the table produces. The question asked is whether the **first** link can be set from outside. Both readings **bounce the sharing service first**, because the log states a country change applies only at the next start or stop; reading without bouncing returns the previous answer and looks like a negative. The log is cleared **before** each restart, never after.

| verdict | meaning | what to write |
|---|---|---|
| `channel moved` | the country changed and the channel followed | a nearby network decides where the sharing radio sits: denial of service with no frame transmitted, and a regulatory question besides |
| `channel held` | the country changed, the channel did not | a compensating defence, and a real result. Report it as measured |
| `country unchanged` | both readings report the same country | not a test of anything yet. Retry with the SIM removed and an access point that definitely advertises a country element |
| `no answer` | a channel was missing from one reading | nothing can be concluded. Tested **first**, so an unobserved run can never be reported as a defence |

The `EXPECTED` country-to-channel table in the source is advisory: it tells the operator what to expect and no verdict consults it, which the self-test asserts by reading the file's own source. The test device's country code is withheld during anonymous review; the placeholder in the shipped logs is a user-assigned ISO 3166-1 code permanently reserved for private use, which can never be a real country. The script transmits nothing, but the wider procedure needs an access point advertising a country other than the operator's: run that only where you are entitled to, on hardware you own, at low power, for the minutes the test needs, because the country element governs the channels and powers every nearby device believes it may use.
