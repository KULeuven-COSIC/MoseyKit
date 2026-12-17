# Every test we have, what it asks, and whether it is settled

18 August 2026.

---

## Settled

| Test | Script | The question | Answer |
|---|---|---|---|
| **The attack chain** | `11_chain/go_chain.sh`, `chain.py`, `inbound_ask.py` | Can one unprivileged process, knowing only an IP address, watch for the victim, find the port and deliver a file? | **Yes. 8 of 8 deliveries**, 8 distinct ports, median 9.4 s from port found to file landed. All on one subnet, over IPv4. |
| **Address families** | `11_chain/probe_families.py` | Which of the phone's own addresses does the receive endpoint answer on? | **IPv4 and link-local IPv6, simultaneously**, one socket, one session, TLS 1.3 on both. Ours, measured 18 August. |
| **Apple comparison** | `9_apple/go_apple.sh`, `apple_watch.py` | Does Apple's AirDrop answer on the ordinary network? | **No. 0 of 31 sweeps** on ports 8770 and 8771, while a control service on the same iPad answered **31 of 31** in the same sweeps. It emitted **110** AirDrop queries there and published nothing. |
| **The trigger** | `11_chain/capture_state.sh` | Who opens the endpoint? | Any nearby Apple device opening its share sheet. The phone's owner does nothing. Socket binds **54 ms** after `mosey0` gets its address. |
| **Port search space** | inside `run_all.py` phase 0 | How much secrecy does the port give? | `/proc/sys/net/ipv4/ip_local_port_range` = **32768–60999**, 28,232 ports, 14.8 bits. A full sweep takes about 2.4 s, so the number is not a secret. |
| **The election divergence** | the V0–V11 campaign | Where do the two stacks act differently on identical frames? | In the paper already. Element-type rule, and either election record winning alone. |

## Open

| Test | The question | Why it is open | What would close it |
|---|---|---|---|
| **Off-subnet reachability** | Does the attack work from outside the victim's subnet? | Every delivery has been same-subnet. `192.168.0.x` and `10.46.x` are private, so the internet cannot reach them, and the campus wireless network isolates clients. | A second subnet under the study's control, or a network that gives the phone a globally routable address **and** permits inbound. |
| **Global IPv6 acceptance** | Does the endpoint answer on a globally routable IPv6 address? | Only the iPhone hotspot has ever given the Pixel a global IPv6, and the hotspot broke after the phone rejoined. `STUDY-WLAN-5G` gives none. | One clean `run_all.py` on a network with global IPv6 where the Mac stays associated. |
| **Endpoint lifetime** | How long does the endpoint live and stay reachable? | Two observations disagree. 18 Aug capture: socket alive 93.8 s. Today: about 51 s with 23.4 s of confirmed answering. The paper currently publishes a single 95–99 s figure. | `run_all.py --rounds 5`, which prints min, max and median. |
| **Second handset** | Is this one Google image or the platform? | Every dynamic result is one Pixel 9a. | Twenty minutes with a Samsung S26 Ultra. |
| **iPad ports** | What are 49152, 50532, 57643? | They answered 31, 31 and 20 of 31 sweeps and are unidentified. | `openssl s_client -connect <ipad>:49152 -brief` on each. |
| **Outbound attack** | Can the victim be made to send us their file? | Never succeeded. Two causes now known: the Pixel evicts Wi-Fi when it browses, and Mosey's send path builds `https://[addr]:port` with no IPv4 branch, so it can only dial IPv6. | A handset that holds its Wi-Fi association while browsing, plus a global IPv6 on the attacker's machine. |

[Editor's note, August 2026: five of the six open questions were closed after this inventory was
written. Off-subnet reachability and global IPv6 acceptance were both settled by the routed attack,
which delivered over public IPv6 between two cities about 25 km apart. Endpoint lifetime was
re-measured on later builds and split into two regimes, a network-quiet listener still open at a
one-hour cap and a contacted listener retiring in 43.0 to 45.7 seconds; the 95 to 99 second figure
named here no longer appears in the paper. The second handset was tested and the offer was raised on
a second vendor's handset. The outbound attack still does not succeed and the paper states it as a
falsifiable prediction. The three unidentified iPad ports were never identified.]

## Retired

`family_test.sh` is superseded by `probe_families.py` and then by `run_all.py`.
`8_port/` is superseded by `11_chain/`. `can_i_reach.sh` is a precheck tool
rather than a test.

---

## On widening the window

The window is the gap between the phone rejoining the network and Mosey closing
the socket. Nothing an attacker does changes it, because it is set by the session
on the Apple device. Two things make that irrelevant.

The window does not need to be long. The median chain run took 9.4 s from finding
the port to landing the file, against a window measured at 23.4 s.

And the window recurs. Every share sheet any nearby Apple device opens creates a
new one, on a new port. `run_all.py --watch` models that adversary: it sits on the
network and takes every window that appears, with no cable and no fixed port.
That is a more honest threat model than a single 23-second opportunity.
