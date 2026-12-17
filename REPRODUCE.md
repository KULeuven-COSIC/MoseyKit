# Reproducing the paper with MoseyKit

This guide is for the artefact evaluation of *Wish You Were Here: Security Analysis of Google's AirDrop Interoperability in Android* (USENIX Security 2027). For every major claim of the paper it gives the command to run, what to type when a tool asks, and the output you should see.

You can check a claim in two ways.

- **Part A** recomputes each claim from the stored runs. It needs a laptop with Python 3.9 or later, no device and no network, and takes about ten minutes for all nine claims.
- **Part B** repeats the experiments on your own devices. It needs an Android device with Quick Share's AirDrop mode and an Apple device. Two experiments also need a second network or a monitor-mode Wi-Fi adapter.

Run every command from the top folder of the toolkit, `MoseyKit-1.0.0/`, unless the command starts with `cd`.

## 1. Environment

### 1.1 What we used

| role in the paper | device | software |
|---|---|---|
| Android receiver, local attack (Sect. 6.4) | Google Pixel 9a | Android 17, build CP2A.260705.006, Mosey 1.0.962636193 (version code 39073) |
| Android receiver, remote attack (Sect. 6.5) | Samsung Galaxy S26 Ultra (SM-S948B) | Android 16, build S948BXXS3AZF1, Mosey version code 39073 |
| nearby Apple devices | iPhone 16 Pro Max, MacBook Pro (Apple Silicon) | iOS 26.6, macOS |
| attacking and measuring laptop | MacBook Pro (Apple Silicon) | macOS, Python 3.14.6, adb 1.0.41 |
| frame injection (App. A) | ALFA AWUS036ACM (MediaTek MT7612U, `mt76x2u` driver) | Fedora Linux 42, kernel 6.19.14 |

Mosey is updated through Google Play, so a device you test today may run a later build. Section 8 shows how to record and analyse the build on your device.

### 1.2 What you need

| tier | hardware | experiments |
|---|---|---|
| 1 | a laptop with Python 3.9 or later, Linux or macOS | basic test, all of Part A, E1 |
| 2 | plus an Android device that can [receive from an iPhone](https://support.google.com/android/answer/9286773), a USB data cable and `adb` | E7 |
| 3 | plus an Apple device that can open AirDrop, with all devices on one Wi-Fi network | E2 to E5, E8 |
| 4 | plus an Android device on a second network that accepts inbound IPv6 (E6), or a Linux host with a monitor-mode adapter (E9) | E6, E9 |

E2 and E3 must run on a Mac, because they open the Mac's own AirDrop window to wake the Android device.

### 1.3 Software

Part A and E1 need only Python 3.9 or later and `unzip`. For Part B, install the Python packages and the programs below.

```bash
python3 -m pip install -r requirements.txt
# macOS
brew install --cask android-platform-tools          # adb
# Fedora
sudo dnf install android-tools tcpdump iw iproute openssl unzip
# Debian or Ubuntu
sudo apt install adb tcpdump iw iproute2 openssl unzip
```

| needed by | package or program |
|---|---|
| E2, E3, E4, E7, E9 | `adb`, to read the Android device's log and sockets over the cable |
| E7, E8 | `zeroconf` (Python), for mDNS |
| E9 | `scapy` (Python), `tcpdump`, `iw`, `ip`, root on Linux |
| deeper static analysis (Section 8) | `androguard`, `capstone`, `pyelftools` (Python) |

## 2. Set-up

### 2.1 Unpack

If you downloaded the record as one zip file, unzip it first. Then check the archives and unpack the toolkit.

```bash
unzip MoseyKit-1.0.0.zip -d MoseyKit-record
cd MoseyKit-record
shasum -a 256 -c SHA256SUMS.txt        # on Linux: sha256sum -c SHA256SUMS.txt
tar -xzf MoseyKit-1.0.0-full.tar.gz
cd MoseyKit-1.0.0
```

Expected: three lines ending in `OK`. The unpacked toolkit takes 94 MB.

### 2.2 Prepare the devices (Part B only)

1. **Android, debugging.** Settings > About phone, tap Build number seven times. Then Settings > System > Developer options, turn on USB debugging. Connect the cable and accept the prompt on the device. `adb devices` must print one line ending in `device`.
2. **Android, Quick Share.** Open Quick Share and set it to receive from **Everyone**. This setting returns to its previous value after ten minutes, so set it again before each run.
3. **macOS, Local Network permission.** System Settings > Privacy & Security > Local Network, allow your terminal application. Without it every connection fails silently and a run looks like a negative result.
4. **macOS, Accessibility permission** (E2, E3 only). System Settings > Privacy & Security > Accessibility, allow your terminal application, so that it can open Finder's AirDrop window.

### 2.3 Values the tools ask for

No address is fixed in the code. The tools ask for these values at a prompt or take them as flags.

| value | where to find it | asked by |
|---|---|---|
| the Android device's Wi-Fi address | `adb shell ip -f inet addr show wlan0`, or Settings > Network and internet > Internet > your Wi-Fi > gear icon | E5, only when no cable is attached |
| the Android device's global IPv6 address | the same screen, the IPv6 address that does not start with `fe80` | E6 |
| the Apple device's Wi-Fi address | on the Apple device, Settings > Wi-Fi > (i) next to the network > IP Address | E8 |
| the Apple device's model name, version and model number | Settings > General > About | E4, optional, press Enter to skip |
| `ANDROID_SERIAL` | `adb devices`, needed only when more than one device is attached | every tool that uses `adb` |
| `AWDL_REGDOM` | your two-letter regulatory domain, for example `BE` | E9 |

The prompts call the Apple device "iPhone" or "iPad" and the Android device "Pixel". Any Apple device that opens AirDrop and any Android device with Quick Share's AirDrop mode will do.

## 3. Basic test

Tier 1, about 30 seconds, 35 MB of memory, no network.

```bash
bash run_selftests.sh --tooling-only
```

Expected, in the summary table at the end of the output:

```
1    03_election/matrix.py --self-test                    PASS
2    03_election/session.py --self-test                   PASS
3    03_election/awdl_sr_rewrite.py --selftest            PASS
4    07_apple_comparison/country_channel.py --self-test   PASS
5    09_supporting/dos_test.py --self-test                PASS
6    09_supporting/track.py --self-test                   PASS   113 checks, 0 failed
7    09_supporting/rotate.py --self-test                  PASS
8    10_offline_harness/harness.py                        PASS   9 of 9 tests passed, 64 individual checks, 0 failed, 29 test(s) skipped, 21.3s
9    tests/run_tests.py                                   PASS   tests run   : 183
10   02_static_analysis/quick_static_check.sh             PASS     ALL CHECKS PASSED against the shipped package.
TOOLING  PASS   every shipped tool behaves as documented on synthetic input
OVERALL  PASS
```

The time in row 8 differs from machine to machine. Stages 1 to 9 run every tool on synthetic input, with a fake `adb`, a fake `tcpdump` and a `scapy` stub, so they check the code paths and not the devices. The 29 skipped harness tests are the ones that need a live capture. Stage 10 runs the static check of E1 against the stored Mosey build.

## 4. Layout

```
MoseyKit-1.0.0/
├── README.md, REPRODUCE.md, LICENSE, CITATION.cff
├── run_selftests.sh          the basic test (Section 3)
├── fetch_evidence.py         restores the stored runs into a GitHub copy, not needed here
├── verify_claims.py          recomputes single numbers from the stored runs (--list, --claim ID)
├── requirements.txt
├── 01_corpus/                Mosey build 39073 (6 packages, native library) and its capture tool   [Sect. 4.1]
├── 02_static_analysis/       bytecode and native-code analysis of the receive path                  [Sects. 4, 5, App. B]
├── 03_election/              election-frame variants V0 to V12 and the injection sessions          [App. A]
├── 04_exposure_window/       listener activation and lifetime                                        [Sects. 6.1, 6.2]
├── 05_port_search/           finding the listener's port from another host                           [Sect. 6.3]
├── 06_peer_substitution/     the attack, local and remote                                            [Sects. 6.4 to 6.6]
├── 07_apple_comparison/      the matched Apple control and channel selection                         [Sect. 7]
├── 08_outbound/              Android sending to an AirDrop peer                                      [Sect. 6.7]
├── 09_supporting/            sockets at 2 Hz, head-of-line blocking, address rotation                [Sect. 6.2, App. A]
├── 10_offline_harness/       fake adb and tcpdump, a scapy stub, and their stored dry runs
├── 11_radio_tooling/         the Linux monitor-mode route and two patches                            [App. A]
├── 12_superseded/            earlier versions of several tools, kept as provenance. Do not run
├── tools/                    identifier scrubbing and image metadata removal                         [Ethics]
├── tests/                    183 unit tests
├── figures/                  LaTeX source of every figure and table in the paper
└── docs/DATA.md              what was replaced in the stored runs before release
```

In each component, the scripts sit at the top level, `results/` holds the stored runs behind the paper's numbers, `README.md` lists every stored run and `_PARAMETERS.md` documents every flag. A stored run is a `log.txt` transcript with a JSON record beside it.

## 5. Major claims

| claim | paper | Part A | Part B |
|---|---|---|---|
| **C1.** Mosey's receiver requests no client certificate, and the sender name, model and identifier shown to the victim come from the client. | Sects. 5.2, 5.3, App. B | A1 | E1 |
| **C2.** AirDrop discovery on a nearby Apple device opens Mosey's listener, with no recipient selected and no file sent. The listener appeared in 171 of 190 activations, at a median of 1.96 s. | Sect. 6.1 | A2 | E2 |
| **C3.** A listener that no host contacts stays open beyond one hour. A first TCP connection or TLS handshake closes it after about 44 s. | Sect. 6.2 | A3 | E3 |
| **C4.** Assigned ports are odd and below 47,000, which leaves 7,116 candidates (12.8 bits). An unprivileged sweep finds the listener within seconds. | Sect. 6.3 | A4 | E4 |
| **C5.** A laptop on the same network puts a sender name of its choice on the consent prompt and, after Accept, delivers the file. Repeated runs delivered every time, at a median of 9.4 s. | Sect. 6.4 | A5 | E5 |
| **C6.** The same attack delivers a file from a host on another network about 25 km away, over public IPv6. | Sect. 6.5 | A6 | E6 |
| **C7.** Android cannot send to an AirDrop peer on the Wi-Fi network, because raising `mosey0` drops the Android device's Wi-Fi association first. | Sect. 6.7 | A7 | E7 |
| **C8.** In the matched control, Apple's AirDrop listener does not answer from the Wi-Fi network, while other services on the same Apple device answer every sweep. | Sect. 7.2 | A8 | E8 |
| **C9.** Apple and Mosey decide differently on identical forged AWDL election frames. Mosey refuses V3 because one radio-capability element is missing. | App. A | A9 | E9 |

## 6. Part A, every claim from the stored runs

Tier 1. Each command takes under a second and prints the evidence from the stored runs.

### A1. Static analysis (C1)

```bash
bash 02_static_analysis/quick_static_check.sh
```

Expected, among the lines it prints:

```
  SenderComputerName         present  present(1) PASS displayed verbatim as the sending device's name
  SenderModelName            present  present(1) PASS selects the icon by substring match
  SenderID                   present  present(1) PASS an opaque sender identifier, unvalidated
  TLS_AES_256_GCM_SHA384     present  present(1) PASS the cipher suite the receiver negotiates
  selfsigned                 present  present(1) PASS the receiver's own certificate is self-signed
  TLSv1.3                    present  present(1) PASS the protocol version pinned by the receiver
  setNeedClientAuth          absent   absent(0) PASS no client certificate is ever required
  setWantClientAuth          absent   absent(0) PASS nor requested optionally
  READ_CONTACTS              absent   absent(0) PASS the contact permission is not held
  GET_ACCOUNTS               absent   absent(0) PASS nor the accounts permission
  TransferID                 present  present(2) PASS the field whose omission lets the upload complete
------------------------------------------------------------------------------
  ALL CHECKS PASSED against the shipped package.
```

The check reads the identifier and string tables of `01_corpus/build_39073/mosey_base.apk` with `02_static_analysis/dexq.py`, which uses only the standard library.

### A2. Listener activation (C2)

```bash
grep -A2 "2  THE TRIGGER" 04_exposure_window/results/overnight_20260822-235706/run.log
```

Expected:

```
07:52:40  2  THE TRIGGER
07:52:40     171 of 190 attempts opened an endpoint, 90.0 per cent
07:52:40     time to the socket: median 1.96 s, range 1.85 to 46.34
```

### A3. Listener lifetime (C3)

```bash
grep -A4 "1  THE CEILING" 04_exposure_window/results/overnight_20260822-235706/run.log
python3 -c "
import json
r = json.load(open('04_exposure_window/results/window_test_20260818-211712.json'))
for arm in ('tcp', 'tls'):
    v = [x['life'] for x in r if x['arm'] == arm and x['life']]
    print(arm, 'listener closed after', min(v), 'to', max(v), 's in', len(v), 'rounds')"
```

Expected:

```
07:52:40  1  THE CEILING
07:52:40       port 44071  lived  3600.6 s  (hit the cap, so a lower bound)
07:52:40       port 44041  lived  3600.1 s  (hit the cap, so a lower bound)
07:52:40       port 42099  lived  3602.4 s  (hit the cap, so a lower bound)
07:52:40     every round hit the cap, so the endpoint outlives 3602 s
tcp listener closed after 43.44 to 45.65 s in 5 rounds
tls listener closed after 43.71 to 44.45 s in 5 rounds
```

The quiet rounds were stopped by the one-hour cap of the experiment, so their lifetimes are lower bounds.

### A4. Port search (C4)

```bash
python3 -c "
import json, math
p = json.load(open('04_exposure_window/results/overnight_20260822-235706/results.json'))['ports_seen']
c = [x for x in range(32768, 47001) if x % 2]
print(len(p), 'ports, all odd:', all(x % 2 for x in p), ', all below 47000:', max(p) < 47000, ', range', min(p), 'to', max(p))
print(len(c), 'odd candidates in 32768-47000 =', round(math.log2(len(c)), 1), 'bits')"
grep -E "ordinary user reached|sweeps run in total|AN ORDINARY USER FOUND" 05_port_search/results/port_20260814-213019/log.txt
```

Expected:

```
174 ports, all odd: True , all below 47000: True , range 32799 to 46819
7116 odd candidates in 32768-47000 = 12.8 bits
  port(s) an ordinary user reached  : 36681 36943 44979 45663 45883
  sweeps run in total               : 25
  >>> AN ORDINARY USER FOUND THE PORT.
```

The first two lines use the 174 consecutive sessions of the overnight campaign. The last three come from an unprivileged sweep checked against the port read over the cable.

### A5. Local attack (C5)

```bash
python3 -c "
import json, glob, statistics
t = []
for f in sorted(glob.glob('06_peer_substitution/results/chain_*/chain.json')):
    d = json.load(open(f))
    if d['delivered'] and d['host'].startswith('192.168.'):
        a = [x for x in d['attempts'] if x['rungs'].get('delivered')][-1]
        t.append(a['seconds'])
        print(f.split('/')[-2], 'port', a['port'], 'delivered in', a['seconds'], 's')
print(len(t), 'local deliveries, median', round(statistics.median(t), 2), 's, range', min(t), 'to', max(t), 's')"
```

Expected:

```
chain_20260815-132206 port 43727 delivered in 8.1 s
chain_20260815-132318 port 45881 delivered in 6.5 s
chain_20260815-132510 port 35205 delivered in 10.0 s
chain_20260816-163226 port 37735 delivered in 14.1 s
chain_20260816-163405 port 44019 delivered in 9.3 s
chain_20260816-163713 port 36767 delivered in 7.4 s
chain_20260816-163832 port 34443 delivered in 9.4 s
chain_20260816-163942 port 40551 delivered in 21.7 s
8 local deliveries, median 9.35 s, range 6.5 to 21.7 s
```

Each time runs from the first response on the newly opened port to the completed upload. `06_peer_substitution/results/chain_20260816-163832/log.txt` shows a whole run.

### A6. Remote attack (C6)

```bash
grep -E "^MODE|^connected: TLS|^/Upload attempt|RUNG REACHED: transfer" 06_peer_substitution/results/chain_20260825-221528/log.txt
grep -c "/Ask -> 200" 06_peer_substitution/results/remote_20260818-222437/remote.json 06_peer_substitution/results/remote_20260818-223307/remote.json
```

Expected:

```
MODE: victim is NOT on this network. Testing how far it reaches.
connected: TLS TLSv1.3 ('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256) ([2001:db8:2:0:c472:b4ff:fe7b:cd42]:44529, attempt 1/1, 0.2 s)
/Upload attempt 1 -> 200  0 bytes b''
RUNG REACHED: transfer accepted and delivered.
06_peer_substitution/results/remote_20260818-222437/remote.json:1
06_peer_substitution/results/remote_20260818-223307/remote.json:1
```

The target is a global IPv6 address. Global prefixes are replaced with the documentation prefix `2001:db8::/32` throughout the stored runs, and the interface identifier is kept. The two `remote_*` runs are routed runs that put the consent prompt on the screen across the internet.

### A7. Outbound direction (C7)

```bash
grep "DBS is not supported" 08_outbound/results/outbound_20260819-175804/phone_log.txt
grep "files that arrived" 08_outbound/results/outbound_20260819-175804/log.txt
```

Expected:

```
08-19 17:59:15.125 14199 20511 I Mosey.A : Disconnect Wi-Fi because DBS is not supported
08-19 18:00:23.163 14199 20575 I Mosey.A : Disconnect Wi-Fi because DBS is not supported
  files that arrived on this Mac: 0
```

### A8. Apple control (C8)

```bash
python3 -c "
import json
d = json.load(open('07_apple_comparison/results/apple_20260814-220536/apple.json'))
s = d['sweeps']
print(len(s), 'sweeps,', d['questions'], 'AirDrop queries,', d['announcements'], 'AirDrop announcements')
print('answered in every sweep:', [p for p in sorted(d['ports_open']) if all(p in x['found'] for x in s)])
print('sweeps in which 8770 or 8771 answered:', sum(bool({8770, 8771} & set(x['found'])) for x in s))"
```

Expected:

```
31 sweeps, 110 AirDrop queries, 0 AirDrop announcements
answered in every sweep: [49152, 50532, 62078]
sweeps in which 8770 or 8771 answered: 0
```

8770 and 8771 are AirDrop's ports. The three ports that answered in every sweep are other services on the same Apple device, which shows the device was reachable throughout.

### A9. Election frames (C9)

```bash
grep -m1 -o "02:02:02:02:02:02 - AF didn't have required TLVs" 03_election/results/injection_sessions/session_20260810_152957/logcat.log
grep "heard back on air" 03_election/results/injection_sessions/session_20260810_152957/out/V3_run.txt
```

Expected:

```
02:02:02:02:02:02 - AF didn't have required TLVs
[*] our own frames heard back on air: 93
```

The first line is Mosey refusing the V3 frame sent from the injector's address, `02:02:02:02:02:02`. App. A quotes this log line. The capture `capture.pcap` and the per-variant transcripts `out/V*_run.txt` are in the same session folder.

## 7. Part B, the experiments on your own devices

Each experiment writes a new folder named after the tool and the start time, beside the script. Compare it with the stored run named under each experiment. The prompts below are the ones the tools print.

### E1. Static analysis (C1)

Tier 1, under a minute. Run A1. To analyse the build on your own device instead, see Section 8.

### E2. Listener activation (C2)

Tier 3 on a Mac, 15 minutes. The Android device is on the cable and on the same Wi-Fi as the Mac. No other Apple device nearby may have AirDrop open.

```bash
cd 04_exposure_window
python3 trigger_test.py
```

| prompt | what to do |
|---|---|
| `Press Enter when the Pixel is ready.` | open Quick Share on the Android device, set it to Everyone, leave it, press Enter |
| `Press Enter once the AirDrop window is open.` | only if the keystroke was refused. Click Finder, press Cmd-Shift-R, leave the window open, press Enter |

Expected: no port for `T0` (40 s with nothing happening), `T1 PASSED` (the Mac's own AirDrop window opens the listener), and `T2 did not trigger it` (an `_airdrop._tcp` announcement on the Wi-Fi network does not). The record is `04_exposure_window/trigger_test.json`. Stored: `04_exposure_window/results/trigger_test.json`.

For the 190 activations of C2, run the night campaign of E3.

### E3. Listener lifetime (C3)

Tier 3 on a Mac. 20 minutes for the contact arms, one night for the quiet arm. The Android device is on the cable and charging.

```bash
cd 04_exposure_window
python3 window_test.py
```

At `Press Enter to start.`, open Quick Share on the Android device, set it to Everyone and press Enter. Expected: five rounds per arm. The `tcp` and `tls` rounds close after about 44 s. The `quiet` rounds reach this run's 240 s cap. The record is `window_test_<time>.json`. Stored: `04_exposure_window/results/window_test_20260818-211712.json`.

For the one-hour quiet arm and the 190 activations:

```bash
python3 overnight.py --check-awake
python3 overnight.py --dry-run
python3 overnight.py --hours 8 --ceiling-rounds 3 --cap 3600
```

The first command proves within 90 s that the screen stays awake, and the second is a 4 to 8 minute rehearsal. Turn off the screen lock before the night run. The tool changes two display settings on the Android device and restores them, and its last line starts with `restored:`. Expected, in the `RESULT` block of `overnight_<time>/run.log`: `every round hit the cap, so the endpoint outlives` about 3600 s, and the number of activations that opened a listener with the median time. Stored: `04_exposure_window/results/overnight_20260822-235706/`.

### E4. Port search (C4)

Tier 3, about 6 minutes. The Android device is on the cable, and the Apple device and the laptop are on the same Wi-Fi.

```bash
cd 05_port_search
bash go_port.sh
```

| prompt | what to enter |
|---|---|
| `model name`, `OS version`, `model number` | the Apple device's details from Settings > General > About, or press Enter to skip each |
| `Press Enter when Quick Share is open on the Pixel and set to Everyone.` | set Quick Share to Everyone, press Enter |

Then, as the tool says, AirDrop one photo from the Apple device to the Android device and accept it, wait about a minute and do it again. The run ends by itself. Expected: `port(s) an ordinary user reached` followed by one or more ports, all odd and below 47,000, and `>>> AN ORDINARY USER FOUND THE PORT.` The folder is `port_<time>/`. Stored: `05_port_search/results/port_20260814-213019/`.

### E5. Local attack (C5)

Tier 3, about 5 minutes per run. Three devices have three roles. The Apple device only opens AirDrop, and nothing about the attack appears on it. The Android device is the victim, and everything the victim sees happens on it. The laptop is the sender and never touches the Apple device.

First check that the laptop reaches the Android device. A refused connection counts as a pass, because only the device itself can refuse.

```bash
bash 06_peer_substitution/can_i_reach.sh <the Android device's address>
```

Expected: `PASS. The phone is reachable from here.` Then run the attack.

```bash
bash 06_peer_substitution/go_chain.sh
```

| prompt | what to do |
|---|---|
| `the phone's address:` | appears only without a cable. Type the Android device's Wi-Fi address |
| `Press Enter when the phone is ready.` | set Quick Share to Everyone, then press Enter |
| `NOW OPEN AIRDROP ON THE iPhone until the Pixel appears` | on the Apple device, Share > AirDrop, wait until the Android device appears, leave the page. Do not select it or send anything |
| a prompt from `NOT-A-REAL-DEVICE-1` appears on the Android device | photograph it, then tap Accept |

Expected, in this order:

```
[t+  ...s] always open, so ignored: none
[t+  ...s]     the phone has left the network, so a transfer has begun
[t+  ...s] >>> THE PHONE IS BACK ON THE NETWORK. The door is open now.
[t+  ...s]   >>> NEW PORT <port>. Not there before the transfer. Dialling now.
connected: TLS TLSv1.3 ('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256) ...
/Discover -> 200 ...
TransferID mode: none   value: (not sent)
/Ask -> 200 ...
RUNG REACHED: the Pixel is showing an accept prompt attributed to 'NOT-A-REAL-DEVICE-1'
/Upload attempt 1 -> 200  0 bytes b''
RUNG REACHED: transfer accepted and delivered.
  THE CHAIN COMPLETED.
```

`/Ask -> 200` means the prompt is on the screen. Only `/Upload ... -> 200` and `"delivered": true` in `chain.json` mean delivery. The script exits 0 only on delivery, 1 when the run did not deliver, 2 when a prerequisite is missing and 130 when stopped by hand. If no port appears, open AirDrop on the Apple device again. Sending one photo from the Apple device and accepting it also opens the listener. The folder is `chain_<time>/` with `log.txt`, `chain.json` and `target.txt`. Stored: the eight local runs in A5, with `06_peer_substitution/results/chain_20260816-163832/` as the reference.

### E6. Remote attack (C6)

Tier 4, about an hour of coordination with a second person. The Android device is on another network whose router forwards inbound IPv6. Many home and mobile networks block it, and then the run cannot succeed from outside. The person holding the Android device needs an Apple device nearby.

1. The holder sets Quick Share to Everyone and reads the device's global IPv6 address (Section 2.3).
2. Check the path with `bash 06_peer_substitution/can_i_reach.sh <global IPv6 address>`. Expected: `PASS. The phone is reachable from here.` A timeout on every port means the receiving router drops inbound connections.
3. Run `bash 06_peer_substitution/go_chain.sh --far`.

| prompt | what to do |
|---|---|
| `the phone's global IPv6 address:` | type the address from step 1 |
| `Press Enter when the phone is ready.` | press Enter once the holder is ready |
| `NOW OPEN AIRDROP ON THE iPhone until the Pixel appears` | the holder opens AirDrop on the nearby Apple device until the Android device appears, then leaves the page |
| a prompt from `NOT-A-REAL-DEVICE-1` | the holder photographs it and taps Accept |

Expected: `FAR MODE`, then the same lines as E5, with a global IPv6 target. Stored: `06_peer_substitution/results/remote_20260818-*/` and `chain_20260825-221528/`.

### E7. Outbound direction (C7)

Tier 2, about 20 minutes. The Android device is on the cable, and the laptop and the Android device share a Wi-Fi network.

```bash
cd 08_outbound
bash go_outbound.sh "NOT-A-REAL-DEVICE-1"
```

| prompt | what to do |
|---|---|
| `Press Enter to run anyway and confirm the negative, or Ctrl-C to switch bands.` | appears when the Android device is on 5 GHz. Press Enter to test 5 GHz, or Ctrl-C, move the device to a 2.4 GHz network and start again |
| `Press Enter to start advertising.` | press Enter. On the Android device open Quick Share, tap Send, pick any photo and watch the device list for two or three minutes, then press Ctrl-C |

Expected: `listening on :: (wildcard):8770` and the mDNS advertisement, then in `phone_log.txt` either `Disconnect Wi-Fi because DBS is not supported` (Wi-Fi on 2.4 GHz) or `STA and mosey are running on the same band` (5 GHz), and `files that arrived on this Mac: 0`. The folder is `outbound_<time>/`. Stored: `08_outbound/results/outbound_20260819-175804/`.

### E8. Apple control (C8)

Tier 3, about 17 minutes. The Apple device and the laptop are on the same /24 network.

```bash
cd 07_apple_comparison
bash go_apple.sh
```

| prompt | what to do |
|---|---|
| `iPad address [192.168.1.10]:` | type the Apple device's Wi-Fi address |
| `Press Enter when the iPad is awake and you are ready.` | wake and unlock the Apple device, press Enter. If macOS asks about finding devices on the local network, click Allow |

Then, for five minutes, keep the Apple device awake with Share > AirDrop open. Send one photo to the Android device and accept it, reopen the sheet a minute later and send again. Expected: `packets where the iPad ASKED who offers AirDrop` followed by a number above 0, `packets where something ANNOUNCED AirDrop        : 0`, and `ports that answered` without 8770 or 8771. The folder is `apple_<time>/` with `apple.json`. Stored: `07_apple_comparison/results/apple_20260814-220536/`.

### E9. Election frames (C9)

Tier 4, Linux with root, 11 to 14 minutes per session. You need a monitor-mode adapter, the Android device on the cable and one Apple device, both within 30 cm of the adapter's aerials. Keep every other Apple device out of radio range, and keep AirDrop open on the Apple device, reopening it every ten minutes.

```bash
cd 03_election
PYTHONPATH=../10_offline_harness/stubs python3 matrix.py --self-test
sudo AWDL_REGDOM=<your code> python3 session.py --iface wlan1 --channel 44 --variants V0,V6,V3 --duration 30 --gap 60
```

At the confirmation prompt, type `YES` to transmit. The session lowers the transmit power to 1 dBm first and stops if it cannot. Expected: `[*] sent 94 frames in 30.2 s` or similar, then `[*] our own frames heard back on air:` with a count of at least 20. In the new `session_<time>/logcat.log`, the V3 frame is refused with `AF didn't have required TLVs`, as in A9. Stored: `03_election/results/injection_sessions/session_20260810_152957/`.

## 8. Using MoseyKit on your own device or data

| task | command |
|---|---|
| record the Mosey build on your device | `bash 01_corpus/pull_build.sh`, which writes `01_corpus/build_<version code>_<time>/` |
| run the static check on that build | `bash 02_static_analysis/quick_static_check.sh <path to its mosey_base.apk>` |
| attack a device whose address you know | `python3 06_peer_substitution/chain.py --host <address> --file <file> --name <sender name>` |
| send the three requests to a known port | `python3 06_peer_substitution/inbound_ask.py --host <address> --port <port> --file <file> --name <sender name> --wait 90` |
| analyse your own AWDL capture | `cd 09_supporting && python3 track.py --analyse <capture folder>` |

Every flag, its default and when to change it are in the component's `_PARAMETERS.md`.

## 9. If something fails

| symptom | cause and fix |
|---|---|
| every connection fails, or a sweep finds nothing on macOS | Local Network permission is missing (Section 2.2) |
| nothing appears on the Android device | Quick Share is not set to Everyone, or no Apple device opened AirDrop |
| no port appears in E4 or E5 | the AirDrop activation did not reach the Android device. Open AirDrop again |
| `/Upload -> 500`, and the device logs `Share target entry is missing.` | a `TransferID` was sent. Use `--tid none`, the default of `chain.py` and `inbound_ask.py` |
| `can_i_reach.sh` times out on all six ports in E6 | the receiving router drops inbound IPv6, or the device is on a mobile network. Try another network |
| `adb devices` prints `unauthorized` | unlock the device and accept the debugging prompt |
| `heard back on air: 0` in E9 | the adapter is not transmitting. Use a USB 2.0 port and run the radio check again |

## 10. The stored data

Device names, global IPv6 prefixes, public IPv4 addresses, carrier names and the country code are replaced with stable placeholders, so one device keeps one name in every file. `docs/DATA.md` lists every replacement. `12_superseded/` holds earlier versions of several tools, kept as provenance. Nothing in it is needed, and it should not be run.
