# 08_outbound: parameters

## evil_twin.py

`python3 evil_twin.py --iface en0 --addr <this host's global IPv6> --ports 8770 --name "NOT-A-REAL-DEVICE-1" --model MacBookPro18,3 --manufacturer "Apple Inc." --mdns --loot ./loot --certdir ./certs`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--iface` | `awdl0` | the interface the scope identifier comes from, and the address too when `--addr` is omitted | **always for the outbound test:** the default is the peer-to-peer interface, and this route needs the Wi-Fi interface, such as `en0`. `go_outbound.sh` fills it in from the default route |
| `--addr` | the first link-local on `--iface` | the address to bind and advertise | **always for the outbound test: pass this host's global IPv6 address.** The sender builds its URL as `https://[address]:port` with no IPv4 branch, so a host with no global IPv6 cannot be reached at all. Leave it unset only on the peer-to-peer route, where a link-local address is what is wanted |
| `--ports` | `8770,8771` | comma separated, one server thread per port | the documented AirDrop ports, both above 1024 so no root is needed. Add a session port seen in the handset's log (`failed to connect to /fe80::... (port N)`) to cover it in the same run. The wrapper passes `8770` alone |
| `--name` | `Meeting Room iPad` | the name shown in the sender's device list, and the certificate's common name | **always**, to something nobody could mistake for a real device belonging to somebody else. A name containing `iPad` also gets the tablet glyph, because the sender falls back to the name when the mDNS `_dc` key is absent. **Never empty:** the sender rejects that with `UnknownHostException("Empty device name")` |
| `--model` | `iPad13,4` | reported as `ReceiverModelName` and shown beside the name | cosmetic only. Nothing in the sender's path depends on its value; set it to match whatever the advertised name claims to be |
| `--manufacturer` | `Apple Inc.` | reported as `Manufacturer` | **never, and it must not contain "Google":** the sender drops any peer whose value contains that substring, logging `Skipping Google device`, and the tool refuses to start if it does. It is sent explicitly so the one sender-side filter is provably rather than accidentally satisfied |
| `--loot` | `./loot` | directory for received files, created on first upload | contents are written in the clear, so point it somewhere you will clear out. The wrapper puts it inside the run's own timestamped folder |
| `--certdir` | `./certs` | holds `certificate.pem` and `key.pem`, self-signed RSA 2048 for 365 days | an existing pair is reused, so the advertised identity stays stable across runs; delete the directory for a fresh one. None of it has to satisfy a verifier, because the sender accepts any certificate and any name |
| `--mdns` | off | also advertise over real mDNS on the interface | **always for the outbound test**, where mDNS is the only route by which the handset can learn of us. Off by default because the peer-to-peer route uses the injected Service Response TLV instead. Needs `zeroconf`; without it the flag logs a note and the run continues unadvertised, which is a **void** run |

## go_outbound.sh

`bash go_outbound.sh`, or `bash go_outbound.sh "NOT-A-REAL-DEVICE-2"`

| argument | default | what it does | change it when |
|---|---|---|---|
| `$1` | `NOT-A-REAL-DEVICE-1` | the name advertised in the handset owner's device list | only to distinguish two advertisers in one sitting, and only to another implausible placeholder. Never to a name that could be mistaken for somebody's real device |

Interactive: it stops for confirmation before advertising and runs until Ctrl-C. About twenty minutes including arranging a 2.4 GHz SSID, of which the run itself is twelve. PART 0 checks `python3`, `evil_twin.py`, `zeroconf` and `openssl`, printing the exact `pip` line if `zeroconf` is missing, which is fatal on this route because it is what announces us. PART 1 reads this host's default interface, IPv4 and global IPv6 and stops if there is no global IPv6; it also reads the handset's global IPv6 over the cable, diagnostically. **PART 1b decides whether the run is interpretable at all**, reading the handset's Wi-Fi frequency and the sharing service's channel and warning loudly if both are 5 GHz, with 5000 MHz as the band boundary. PART 2 prints the operator sequence and starts a filtered log tail. PART 3 runs the twin. PART 4 counts the loot and names the rung to look for. It runs `evil_twin.py` at the reference configuration with `--ports 8770` and `--mdns`.

Output lands in a timestamped folder: `log.txt` (the transcript with the ladder), `addresses.txt` (interface, both IPv6 addresses, the handset's Wi-Fi frequency and the sharing channel, the record of whether the preconditions held), `phone_log.txt` (the handset's filtered log, where the `Disconnect Wi-Fi` reasons appear) and `loot/` (expected to stay empty).

On the handset while it runs: open Quick Share, tap **Send**, pick any photo, watch the device list. If the chosen name appears, photograph it. A device that does not exist, offered as a place to send a file, is by itself a result. Then tap it.

| line in the handset's log | meaning |
|---|---|
| `startDiscovery() starting`, `Started nsd discover service successfully` | it is looking, and the browser is up |
| `Preferred channels: [44]` | the channel the sharing service came up on |
| `Disconnect Wi-Fi because STA and mosey are running on the same band` | the 5 GHz reason |
| `Disconnect Wi-Fi because DBS is not supported` | the 2.4 GHz reason, and the result |
| `Channel hopping is supported` | the condition that would change the answer. Neither handset printed it |
