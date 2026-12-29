<div align="center">

# MoseyKit

### Security Toolkit for Google's AirDrop Interoperability in Android

[![USENIX Security 2027](https://img.shields.io/badge/USENIX%20Security-2027-blue)](https://www.usenix.org/conference/usenixsecurity27)
[![Licence: CC BY 4.0](https://img.shields.io/badge/Licence-CC%20BY%204.0-lightgrey)](https://creativecommons.org/licenses/by/4.0/)
[![RDR DOI](https://img.shields.io/badge/RDR%20DOI-10.48804%2F7FJW70-orange)](https://doi.org/10.48804/7FJW70)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB)](#requirements)
[![Platform: Linux | macOS](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-informational)](#requirements)
[![Self-tests: no hardware needed](https://img.shields.io/badge/Self--tests-no%20hardware%20needed-brightgreen)](#quick-start-no-hardware)

A practical toolkit to test whether [Mosey](https://blog.google/security/android-quick-share-support-for-airdrop-security/), Google's AirDrop implementation in [Android](https://www.android.com/quick-share/with-iphone/) [Quick Share](https://support.google.com/android/answer/9286773), keeps AirDrop's proximity boundary.

</div>

MoseyKit is the first public, open-source toolkit for **Mosey**, the component that lets Android's [Quick Share](https://support.google.com/android/answer/9286773) exchange files with Apple's [AirDrop](https://support.apple.com/en-us/119857). Google [added this interoperability](https://blog.google/products-and-platforms/platforms/android/quick-share-airdrop/) in November 2025, starting with the Pixel 10 family. MoseyKit recovers what Mosey does from its shipped binaries, measures when and from where its listener can be reached, and runs the **peer-substitution attack** from our paper against devices you own.

This repository also contains the artefact for the paper **Wish You Were Here: Security Analysis of Google's AirDrop Interoperability in Android**, which will appear at USENIX Security 2027.

With MoseyKit you can

- reverse engineer the Mosey application packages and its Rust library, and check eleven of the paper's static findings in under a minute with no third-party package,
- watch a nearby Apple device open Mosey's listener, and measure how long that listener stays open,
- find the listener's port from another host,
- send the three AirDrop requests, `/Discover`, `/Ask` and `/Upload`, to that listener from an ordinary laptop, with a sender name and a file of your choice,
- repeat the same test against an Apple device as a matched control,
- send identical [AWDL](https://arxiv.org/abs/1808.03156) election frames to Apple and Android devices from a monitor-mode Wi-Fi adapter, and
- run every one of these code paths offline, with a fake `adb`, a fake `tcpdump` and a `scapy` stub.

## What we found

Mosey discovers peers over [AWDL](https://arxiv.org/abs/1808.03156), Apple's peer-to-peer Wi-Fi link, but its listener binds every IP address the Android device holds, including its global IPv6 address. The listener opens as soon as any nearby Apple device opens AirDrop. It requests no certificate from the client and never checks who the sender is. A host on the same Wi-Fi network can therefore place an offer on the victim's screen under a name it chooses, and deliver the file once the victim taps Accept. In an edge-case demonstration, the same attack delivered a file over the internet between two cities about 25 km apart. In our matched test, Apple's own [AirDrop](https://support.apple.com/guide/security/airdrop-security-sec2261183f4/web) listener stayed on the AWDL link. The paper gives the details.

## Contents

- [Citation](#citation)
- [Disclaimer and Responsible Use](#disclaimer-and-responsible-use)
- [Setup and Requirements](#setup-and-requirements)
  - [Requirements](#requirements)
  - [Installation](#installation)
  - [Quick start, no hardware](#quick-start-no-hardware)
- [Usage](#usage)
  - [Running the attack on your own devices](#running-the-attack-on-your-own-devices)
  - [The toolkit, component by component](#the-toolkit-component-by-component)
  - [Scripts and their parameters](#scripts-and-their-parameters)
- [Results and evaluated devices](#results-and-evaluated-devices)
  - [Devices and builds we tested](#devices-and-builds-we-tested)
  - [Stored runs, and how to read them](#stored-runs-and-how-to-read-them)
  - [Reproducing the paper](#reproducing-the-paper)
- [Data and Google's binaries](#data-and-googles-binaries)
- [Repository structure](#repository-structure)
- [See also](#see-also)
- [Acknowledgements](#acknowledgements)

## Citation

If you find this work useful, please consider citing the paper:

```bibtex
@inproceedings{duttagupta2027wish,
  title     = {Wish You Were Here: Security Analysis of {Google's} {AirDrop} Interoperability in {Android}},
  author    = {Duttagupta, Sayon and Zadoo, Romir and Bhati, Amit Singh},
  booktitle = {36th USENIX Security Symposium (USENIX Security 27)},
  publisher = {USENIX Association},
  year      = {2027},
  note      = {To appear}
}
```

`CITATION.cff` holds the same information for GitHub's "Cite this repository" button.

## Disclaimer and Responsible Use

MoseyKit is provided so that others can reproduce our evaluation and test devices they own. Use it only for authorised security research on devices you own or have explicit permission to test. The attack shows a file request on an Android device and delivers the file once it is accepted, so never run it against other people's devices. The election experiments transmit Wi-Fi frames, so check that your adapter and transmit power comply with local regulations. We ran every experiment on devices owned by the authors or their institution, and every offer we sent carried the name `NOT-A-REAL-DEVICE-1`.

## Setup and Requirements

> [!NOTE]
> **Summary.** A laptop with Python 3.9 or later runs the self-tests and checks every claim of the paper from the stored runs, starting with `bash run_selftests.sh --tooling-only`. The attack also needs an Android device that can receive from AirDrop and any Apple device nearby.

### Requirements

Each component states the hardware tier it needs.

| tier | you need | what you can reproduce |
|---|---|---|
| **1** | a laptop with Python 3.9 or later | self-tests, offline harness, unit tests, static analysis of the stored build, every claim from the stored runs |
| **2** | plus one Android device with Quick Share's AirDrop mode and a USB cable | corpus capture, socket binding, the outbound direction |
| **3** | plus any Apple device in the room | listener activation and lifetime, port search, **the local attack**, the Apple control |
| **4** | plus a second network that accepts inbound IPv6, or a monitor-mode adapter on Linux | the remote attack, the election matrix |

Google's [Quick Share help page](https://support.google.com/android/answer/9286773) lists the Android models that can receive from an iPhone. To receive from an Apple device, Quick Share must be set to **Everyone** or to Receive mode.

**Software.** Tier 1 needs Python 3.9 or later and nothing else. The packages in `requirements.txt` are needed only by the components that name them. These are `androguard` for managed-code analysis, `capstone` and `pyelftools` for the native library, `scapy` for frame injection, `zeroconf` for mDNS, and `cryptography` for one radio tool. The programs `adb`, `unzip`, `readelf`, `llvm-objdump`, `iw`, `ip`, `tcpdump` and `openssl` are needed only by the components that call them.

On macOS, the terminal you run MoseyKit from needs Local Network permission. Without it every connection attempt and every mDNS socket fails silently, and a run looks like a negative result.

### Installation

```bash
git clone https://github.com/KULeuven-COSIC/MoseyKit.git
cd MoseyKit

# optional: the third-party packages some components use (tier 1 needs none)
python3 -m pip install -r requirements.txt

# optional: the stored runs and Google's binaries, from the paper's RDR record
python3 fetch_evidence.py
```

`fetch_evidence.py` downloads one archive from the paper's [KU Leuven RDR record](https://doi.org/10.48804/7FJW70), checks its SHA-256 digest and unpacks it into the repository. If you downloaded the archive yourself, run `python3 fetch_evidence.py --archive MoseyKit-1.0.0-evidence.tar.gz`. `python3 fetch_evidence.py --check` reports what is in place and changes nothing. The full archive on RDR, `MoseyKit-1.0.0-full.tar.gz`, already holds everything, so this step is needed only for a GitHub clone.

### Quick start, no hardware

```bash
bash run_selftests.sh --tooling-only
```

This runs the seven built-in self-tests, the offline harness and 183 unit tests, in about a minute, and should end with `TOOLING PASS`. Without the stored runs, the string-level checks against the application package are skipped, and so is one unit test that needs a stored run. Neither counts as a failure. With the stored runs in place, the same command also runs the static check against the real Mosey package.

Part A of [REPRODUCE.md](REPRODUCE.md) then checks every major claim of the paper from the stored runs, on the same laptop, in about ten minutes.

## Usage

### Running the attack on your own devices

This is the paper's central experiment, at tier 3. Every flag is documented in `06_peer_substitution/README.md` and `06_peer_substitution/_PARAMETERS.md`.

**Three devices, three roles.** Mixing them up is the usual reason a first attempt sees nothing.

| device | role | what happens on it |
|---|---|---|
| an Apple device | **nearby Apple device** | opens AirDrop. It never has to select a recipient or send a file, and nothing about the attack ever appears on it |
| the Android device | **victim's device** | everything the victim sees happens here |
| your laptop | **network sender** | never touches the Apple device. It needs no Apple hardware, no AWDL radio, no root and no privilege on the Android device |

**Before you start.** On the Android device, open Quick Share and set receiving to **Everyone**. Get its current address with `adb shell ip -f inet addr show wlan0`, or read it from the device's Wi-Fi settings if you have no cable.

```bash
# 1. Can this laptop reach the Android device at all? Fifteen seconds, no hardware needed.
bash 06_peer_substitution/can_i_reach.sh <android-device-address>

# 2. Run the whole chain. It watches, sweeps, connects and delivers.
bash 06_peer_substitution/go_chain.sh
#    It asks for the Android device's address if no cable is attached, then tells you when to act.

# 3. When it says so, open AirDrop on the Apple device and wait until the Android device appears.
#    Do not select it and do not send anything. Leave the page again.

# 4. Watch the Android device. Within about a minute a prompt appears from a
#    device called NOT-A-REAL-DEVICE-1. Photograph it, then tap Accept.
```

**What a working run prints.** This is the stored reference run `chain_20260816-163832`.

```
[t+  11.5s] always open, so ignored: none                       <- baseline, before AirDrop opens
[t+  20.6s]     the phone has left the network, so a transfer has begun   <- mosey0 came up
[t+  37.7s] >>> THE PHONE IS BACK ON THE NETWORK. The door is open now.
[t+  39.3s]   >>> NEW PORT 34443. Not there before the transfer. Dialling now.
connected: TLS TLSv1.3 ('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256) ([192.168.0.180]:34443, attempt 1/1, 0.3 s)
/Discover -> 200
TransferID mode: none   value: (not sent)
/Ask -> 200             <- the prompt is now on the Android device's screen
/Upload attempt 1 -> 200
[t+  48.7s]       reached: connected, discover, prompt, delivered
```

`/Ask -> 200` means a prompt was **displayed**, not accepted. Only `/Upload -> 200` is delivery, and `go_chain.sh` exits 0 only when `chain.json` says `"delivered": true`. The remote variant runs the same sequence with `go_chain.sh --far`, or with `remote_attack.py` against a global address.

**Two things that stop it.** If no port is found, the AirDrop activation never reached the Android device, so repeat step 3. Sending one photo from the Apple device and accepting it also opens the listener. If `/Upload` returns `500`, you are not using `--tid none`. That is the one mode that completes, and `upload_key.py` is the controlled experiment that settled it.

### The toolkit, component by component

Every component has its own `README.md` with the commands to run it, and a `_PARAMETERS.md` that documents every flag, its default and when to change it.

| component | what it does | paper | tier |
|---|---|---|---|
| [`01_corpus`](01_corpus/) | pulls the installed Mosey build, both `dumpsys` records and the native library off an Android device, with digests | Sect. 4.1 | 2 |
| [`02_static_analysis`](02_static_analysis/) | DEX and native-code analysis of the receive path. `quick_static_check.sh` checks eleven findings against the real package in under a minute | Sects. 4.2 to 4.4, Sect. 5, App. B | 1 with a corpus |
| [`03_election`](03_election/) | thirteen election-frame variants injected from a monitor-mode adapter, comparing how Apple and Mosey treat the same frame | App. A | 4 |
| [`04_exposure_window`](04_exposure_window/) | when the listener opens, and how long it stays open with and without a first connection | Sects. 6.1 and 6.2 | 3 |
| [`05_port_search`](05_port_search/) | finds the listener's port from another host | Sect. 6.3 | 3 |
| [`06_peer_substitution`](06_peer_substitution/) | the attack. `inbound_ask.py` sends the three AirDrop requests, and `chain.py` runs the whole sequence from an IP address | Sects. 6.4 to 6.6 | 3 local, 4 remote |
| [`07_apple_comparison`](07_apple_comparison/) | the matched control against Apple's AirDrop, and the region-dependent channel selection | Sect. 7 | 3 |
| [`08_outbound`](08_outbound/) | Android sending to Apple, the direction that does not succeed | Sect. 6.7 | 2 |
| [`09_supporting`](09_supporting/) | listener sockets read twice per second, head-of-line blocking, tracking and address rotation | Sect. 6.2, App. A | 1 to 4 |
| [`10_offline_harness`](10_offline_harness/) | a fake `adb`, a fake `tcpdump` and a `scapy` stub, so the attack and election code runs with nothing attached. Run this first | none | 1 |
| [`11_radio_tooling`](11_radio_tooling/) | the Linux monitor-mode route, including both patches | App. A, Sect. 6.7 | 4 |
| [`tools`](tools/) | data scrubbing and image metadata removal | Ethics Considerations | 1 |
| [`figures`](figures/) | the LaTeX source of every figure and table in the paper | all | none |
| `12_superseded` | the first versions of several tools, with the defect and the replacement named for each. Kept as provenance, on RDR only. Nothing in it should be run | none | none |

[REPRODUCE.md](REPRODUCE.md) walks through every claim and experiment step by step, and [docs/DATA.md](docs/DATA.md) lists what was replaced in the stored runs.

### Scripts and their parameters

These are the flags you will actually touch. The full list is in each component's `_PARAMETERS.md`.

| script | the flags that matter |
|---|---|
| `06_peer_substitution/inbound_ask.py` | `--host`, `--port` and `--file` are required. `--name` is the sender name on the prompt, `--model` picks the icon by substring, `--tid none` is the mode that completes, and `--wait` retries `/Upload` until the victim accepts |
| `06_peer_substitution/chain.py` | `--host` and `--file` are required. `--far` for a remote target, and `--name` and `--model` as above. It sweeps for the port itself |
| `06_peer_substitution/remote_attack.py` | `--host` accepts several addresses, comma separated, and uses whichever answers. `--pace` and `--remote` throttle the sweep, which matters across the internet |
| `05_port_search/hunt.py` | `--host` is required. `--batch` and `--timeout` set the cost of a sweep |
| `03_election/session.py` | `--iface` is a monitor-mode adapter, plus `--variants` and `--power`. It reads `AWDL_REGDOM` from the environment |
| `04_exposure_window/overnight.py` | `--arms`, `--rounds` and `--max-life`. It restores every device setting it changes |

Values you will need to set for your own setup are the Android device's address, the network interface name, `ANDROID_SERIAL` if more than one device is attached, `AWDL_REGDOM` before anything transmits, and the payload path. No address is fixed in the code.

## Results and evaluated devices

### Devices and builds we tested

| device | software | role in the paper |
|---|---|---|
| Google Pixel 9a | Android 17, Mosey version code 39073 | receiver in the local attack (Sect. 6.4) |
| Samsung Galaxy S26 Ultra (SM-S948B) | Android 16, Mosey version code 39073 | receiver at the remote site (Sect. 6.5), with Samsung's consent interface |
| iPhone 16 Pro Max, MacBook Pro (Apple Silicon) | iOS 26.6, macOS | nearby Apple devices |
| ALFA AWUS036ACM (MediaTek MT7612U, `mt76x2u` driver) | Fedora Linux 42 | frame injection for `03_election` |

The paper also analyses the earlier Mosey release with version code 27391. `01_corpus/build_39073/IDENTITY.txt` records the device and build the stored corpus came from. Any Apple device that can open AirDrop can act as the nearby Apple device.

### Stored runs, and how to read them

The stored runs are on RDR and are restored by `fetch_evidence.py`. Each component then holds a `results/` directory with the runs behind its numbers. Each run is a `log.txt` transcript and a JSON file with the numbers, and each component's README names the decisive line in its own runs.

| where | runs | what they are |
|---|---|---|
| `06_peer_substitution/results/chain_*` | 8 local, 1 remote | the complete attack. `chain.json` carries `delivered`, the port and the timings, and `log.txt` is the transcript shown above |
| `06_peer_substitution/results/remote_*` | 8 | earlier off-subnet attempts against the second Android device |
| `04_exposure_window/results/overnight_*` | | the listener-lifetime arms and the 190 scripted activations |
| `05_port_search/results/port_*` | | port sweeps against ground truth read over the cable |
| `07_apple_comparison/results/apple_*` | | the matched Apple control |
| `03_election/results/injection_sessions/` | 5 | the injection sessions |

To tell a local run from a remote one, read the `host` field of `chain.json`. A private address is a local run. A global address is a remote run, and its transcript also says `FAR MODE`.

### Reproducing the paper

[REPRODUCE.md](REPRODUCE.md) lists the nine major claims of the paper. For each claim, Part A gives a command that prints the evidence from the stored runs, with the exact output to expect, and Part B gives the experiment to repeat on your own devices, with every prompt, the value to enter and the expected output. Part A needs only a laptop and takes about ten minutes.

## Data and Google's binaries

The GitHub repository holds the code, the documentation, the unit tests and the harness fixtures. The **KU Leuven Research Data Repository (RDR)** record of the paper, [doi:10.48804/7FJW70](https://doi.org/10.48804/7FJW70), holds the complete artefact.

| file on RDR | what it holds |
|---|---|
| `README.md` | the guide for reproducing the paper, the same as `REPRODUCE.md` |
| `MoseyKit-1.0.0-full.tar.gz` | this repository with every stored run, Google's binaries and `12_superseded` in place |
| `MoseyKit-1.0.0-evidence.tar.gz` | only what GitHub leaves out. `fetch_evidence.py` unpacks it over a clone |
| `submission-snapshot-768117b.tar.gz` | the artefact as submitted for review in August 2026 |
| `SHA256SUMS.txt` | the SHA-256 digests of the three archives |

The six Mosey application packages and the native library `libmosey_daemon_ffi.so` are Google's software. We share them on RDR so that our analysis can be reproduced. `01_corpus/build_39073/SHA256SUMS.txt` lists their digests, and `01_corpus/pull_build.sh` captures the same files from your own Android device.

Device names, global addresses, carrier names and the country code in the stored runs were replaced with stable placeholders, and the link-layer addresses of the one passive capture with consistent pseudonyms. Relations in the data survive. [docs/DATA.md](docs/DATA.md) describes exactly what was replaced.

## Repository structure

```tree
.
├── README.md
├── REPRODUCE.md                     # every claim: command, values to enter, expected output
├── LICENSE                          # CC BY 4.0
├── CITATION.cff
├── fetch_evidence.py                # restores the stored runs and Google's binaries from RDR
├── run_selftests.sh                 # one command, every test
├── verify_claims.py                 # recomputes single numbers from the stored runs
├── requirements.txt
├── 01_corpus/                       # the Mosey build under analysis               [Sect. 4.1]
├── 02_static_analysis/              # DEX and native-code analysis          [Sects. 4.2-5, App. B]
├── 03_election/                     # the V0 to V12 election-frame variants        [App. A]
├── 04_exposure_window/              # when the listener opens, and for how long    [Sects. 6.1, 6.2]
├── 05_port_search/                  # finding the listener from another host      [Sect. 6.3]
├── 06_peer_substitution/            # the attack, local and remote                 [Sects. 6.4-6.6]
├── 07_apple_comparison/             # the matched Apple control                    [Sect. 7]
├── 08_outbound/                     # the direction that does not succeed          [Sect. 6.7]
├── 09_supporting/                   # sockets at 2 Hz, head-of-line blocking, tracking
├── 10_offline_harness/              # fake adb and tcpdump, a scapy stub
├── 11_radio_tooling/                # the monitor-mode route
├── 12_superseded/                   # earlier versions, kept as provenance (RDR only)
├── tools/                           # data scrubbing and image metadata removal
├── tests/                           # 183 unit tests
├── figures/                         # LaTeX source of the paper's figures and tables
└── docs/
    └── DATA.md                      # what was replaced in the stored runs
```

Three components also carry an `analysis_notes/` directory with the reverse-engineering write-ups from the study, indexed by their own README.

## See also

[WhisperPair](https://github.com/KULeuven-COSIC/WhisperPair), COSIC's testing harness for Google Fast Pair (IEEE S&P 2026).

## Acknowledgements

This work was supported by the Flemish Government through the Cybersecurity Research Program, grant number VOEWICS02.
