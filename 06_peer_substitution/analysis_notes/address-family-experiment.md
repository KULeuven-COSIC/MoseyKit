# Settling the IPv4 and IPv6 question. About 30 minutes.

17 August 2026. Everything runs on the study laptop with the Pixel and the iPad.
The cable is in for reading ground truth only, and the attack itself never uses
it.

`C` is set once so the commands can be pasted:

```bash
C="<STUDY_ROOT>/Documents/codes/Claude Code Playground/Android <-> Apple AWDL Analysis/11_chain"
cd "$C"
```

---

## Why all eight runs were IPv4, and it was not the phone

`go_chain.sh` line 94 reads the phone's address over the cable like this:

```bash
adb shell ip -f inet addr show $d
```

`-f inet` means **IPv4 only**. So the script picked the IPv4 address every time
the cable was in, and the eight IPv4 runs are a property of the script.
`chain.py` and `inbound_ask.py` both handle IPv6 correctly, and `inbound_ask.py`
already takes `--iface` for the link-local scope. So the test below is only a
matter of feeding them the other address.

---

## Experiment 1. What addresses does the phone actually hold. Two minutes.

This has never been dumped, which is why the whole question is open.

Cable in, Pixel unlocked.

```bash
adb shell ip addr show wlan0
```

All three kinds of line are recorded:

| line looks like | what it is |
|---|---|
| `inet 192.168.0.180/24` | the IPv4 address, private, behind the router |
| `inet6 2001:db8:....  scope global` | a **global IPv6**, the phone's own internet address |
| `inet6 fe80::....  scope link` | a **link-local IPv6**, works on that Wi-Fi only |

If there is no `scope global` line, the network is handing out no IPv6 to the
phone at that moment, and Experiment 2 has to wait until it does.

Then, during a live sharing session, the peer-to-peer interface exists too:

```bash
adb shell ip addr show mosey0
```

This output is the single most useful thing missing from the record.

---

## Experiment 2. Does the receive endpoint answer over IPv6. Fifteen minutes.

This is the decisive one. Laptop and phone on the same Wi-Fi, so no router and no
NAT are anywhere in the path. If it works, IPv6 acceptance becomes a measurement
of the study's own. If it refuses, that is a finding too.

**Set-up, every time.**

- Pixel: on the laboratory Wi-Fi, Quick Share open, **Receive** tapped so it is
  visible to everyone. Cable in.
- iPad: in the same room, on or off Wi-Fi, it makes no difference.
- Laptop: on the same Wi-Fi.

**Round A, the control. Establish that the existing result still reproduces.**

```bash
adb shell ip -4 addr show wlan0          # note the 192.168.x.x
python3 chain.py --host 192.168.0.180 --file payload.jpg \
        --name "NOT-A-REAL-DEVICE-1" --iface en0
```

When it says it is waiting, the AirDrop share sheet is opened on the iPad, left
for five seconds, cancelled, and the iPad put down. The Pixel's screen is
watched.

Expected: the prompt appears, the file lands, and it prints `delivered`.

**Round B, the test. Same thing, IPv6 address.**

The phone leaves and rejoins the Wi-Fi during a session, so the address is read
**after** Round A finishes, while it is settled on the network:

```bash
adb shell ip -6 addr show wlan0 scope global
```

The address is taken without the `/64`, then:

```bash
python3 chain.py --host '2001:db8:PUT:THE:REAL:ADDRESS:HERE' --file payload.jpg \
        --name "NOT-A-REAL-DEVICE-1" --iface en0
```

Triggered with the iPad exactly as before.

**What each outcome means.**

| observation | what it means |
|---|---|
| the prompt appears and the file lands | the endpoint answers over IPv6. This is the study's own measurement and it goes in the paper |
| ports found, dial fails | the endpoint answers IPv4 alone. Also a real result, and it changes Fig. 2 |
| no ports found at all | the scan never reached the phone. Re-read the IPv6 address and retry, since Android rotates it |
| `no route from here` | the laptop has no IPv6 on that network. Check with `curl -6 https://ifconfig.co` and stop |

---

## Experiment 3. The link-local address, as a backstop. Five minutes.

If Round B could not run because there was no global IPv6, this works with no
IPv6 internet service at all, because a link-local address needs only the Wi-Fi.
It needs the port, so the port is read from the log during a live session.

Cable in. Clear the log, then trigger a session with the iPad:

```bash
adb logcat -c
# now open the AirDrop share sheet on the iPad, wait five seconds, cancel
adb logcat -d | grep -o 'Server is now listening on port: [0-9]*'
adb shell ip -6 addr show wlan0 | grep 'scope link'
```

Then dial it, keeping the `%en0` on the end, which tells the laptop which Wi-Fi
the address lives on:

```bash
python3 inbound_ask.py --host 'fe80::PUT:REAL:HERE%en0' --iface en0 \
        --port THE_PORT_FROM_ABOVE --file payload.jpg \
        --name "NOT-A-REAL-DEVICE-1"
```

The window is about 60 seconds from the trigger, so the command is typed and
ready with only the port to fill in.

---

## Experiment 4. The public IPv4 address. Five minutes, and it may be the good news.

A public address is present on the campus network. The question is which machine
holds it, and that decides everything.

```bash
ifconfig | grep 'inet '                  # on the laptop
adb shell ip -4 addr show wlan0          # on the Pixel
curl -4 https://ifconfig.co              # what the world sees
```

Read it like this:

- If `ifconfig` or the phone shows **`10.x`, `172.16`-`172.31.x`, or `192.168.x`**,
  that device is behind NAT and unreachable from outside.
- If either shows the **public address directly on the interface**, that device
  has a public address of its own with no NAT in front of it, and it is directly
  reachable from anywhere the network policy allows.
- If only `curl` shows the public address while the interfaces show `192.168.x`,
  then that is the router's address and the phone has none of its own.

**If the campus network puts a public address directly on the Pixel, the off-link
attack works over IPv4 and needs no IPv6 at all.** The Pixel goes to one
building, the laptop to another, and:

```bash
bash can_i_reach.sh 198.51.100.5         # refused is a PASS, timeout is a FAIL
bash go_chain.sh --far                   # it will prompt for the address
```

[Editor's note, August 2026: both questions were settled after this note was written. The receive
endpoint answers on IPv4 and link-local IPv6 simultaneously, on one socket in one session, with
TLS 1.3 on both, and the routed attack was later completed over public IPv6 between two cities about
25 km apart. See Section 7.5.]

---

## What the run leaves behind

The whole `chain_*` folder each run creates, plus the raw output of Experiment 1
and Experiment 4. None of it needs interpreting before it is filed.
