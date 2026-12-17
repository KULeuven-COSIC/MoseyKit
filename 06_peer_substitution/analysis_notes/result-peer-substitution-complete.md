# 13 August, 15:32. The evil twin is complete, over ordinary Wi-Fi.

## The four things

1. **What we were trying to find out.** Whether a stranger on the same ordinary network can make
   somebody's phone show a file offer from a device that does not exist, and get the file onto it.
2. **What actually happened.** They can. A laptop on the same Wi-Fi made a Pixel 9a display an offer
   from "Study-MacBook-Pro", a machine that does not exist, and after the user tapped Accept a
   2.6 MB photograph was written to the phone and rendered on its screen.
3. **Positive, negative or nothing?** **Positive, and it is the result the project has been chasing
   for three weeks.**
4. **Does it help the paper?** **It completes it.** The last box marked PENDING in the draft is now a
   measurement. No cable, no debugging, no root.

---

## What happened, from the record

| time | event |
|---|---|
| 15:31:10 | script starts. Phone at 10.20.33.216, reached out of `wlp0s20f0u1` |
| 15:31:1x | ping: **66.67 per cent loss, 1,322.640 ms average round trip.** The path is open but starved |
| | socket opens on port **45999**, wildcard bound |
| +25 s | Wi-Fi address returns while the socket is still open. **The window is open** |
| | TLS 1.3 connect over Wi-Fi, **9.0 seconds** for the handshake |
| | `/Discover -> 200`, `/Ask -> 200`. Prompt raised |
| 15:32:22 | prompt photographed: **"Study-MacBook-Pro"**, laptop icon, `1 image (2.6 MB)` |
| 15:32:28, 15:32:31 | transfer in progress, photographed twice |
| | archive 2,598,504 bytes, `/Upload attempt 1 -> 200`, exit code 0 |
| 15:32:35 | **"Received"**, with the phone's own rendering of the photograph and an `Open` button |

**Thirteen seconds from prompt to delivered file. Eighty-five seconds from launch, including the
twenty-five spent waiting for the window.**

Every field on that prompt was the attacker's: the device name, the laptop icon, the file type and
the byte count, all displayed before a single byte arrived.

## What the transport was, stated plainly

Ordinary IPv4 over a Wi-Fi network both devices were clients of. **No USB cable in the path. No
debugging authorisation. No root.** The laptop needed only an address on the same network.

Root and the cable were used to *read* the port number for the experiment. That is instrumentation,
not a precondition of the attack, and the port question is addressed below.

---

## What this actually is, and it is sharper than "an evil twin"

Google implemented AirDrop's **transfer protocol** and omitted its **identity layer**.

Apple's AirDrop binds a sender to a validated Apple ID: the fields `SenderRecordData`,
`ValidatedEmailHashes`, `AppleIDValidationRecord` and the contact hashes. **None of those fields
exists anywhere in Google's application, in either build we examined.** What survives is
`SenderComputerName` and `SenderModelName`, two strings, taken verbatim and drawn on the prompt.

That is not a coding error. It is the predictable shape of reimplementing a protocol by observation:
**you can implement what you can see on the wire, and you cannot implement what lives on the other
party's servers.** The transfer is observable. The identity validation is not.

**So the evil twin is not a separate attack from the paper's thesis. It is the thesis, at the
application layer**, and it is the cleanest instance of it we have.

---

## The real-world scenario, stated as a reviewer would want it

You are in a café, a library, an airport lounge or an open-plan office. Your phone is on the Wi-Fi.

A colleague AirDrops you a photograph. You accept it. Entirely normal.

That transfer opens a socket on your phone, bound to **every** interface, and it stays open for
tens of seconds afterwards.

During that window, anyone else on the same Wi-Fi can send you a file **and choose what name appears
on the prompt.** They pick something you trust: your own laptop's name, a colleague's, the office
printer's. You recognise it and tap Accept. You get their file.

**The prompt is the only thing the user ever sees, and every field on it is chosen by the attacker.**
There is nothing on that screen a careful user could check.

### The four conditions, honestly

1. The victim has received a transfer in roughly the last minute, so the socket exists.
2. The attacker is on the same IP network.
3. The victim taps Accept.
4. Receiving is set to Everyone. Whether Contacts-only mode behaves differently is untested.

Conditions 1 and 4 are what stops this being a remote unauthenticated attack. They should be stated
in the abstract, not buried.

---

## The second finding of the day, found at the bench

The Pixel's Wi-Fi is not switched off during a session. **It is starved.**

Measured twice today: at 15:25 the phone answered every ping with zero loss at **8.2 to 10.2
seconds**; at 15:31 it answered with 66.67 per cent loss at **1,322.640 milliseconds**. A normal link
on the same hotspot is 2 to 50 milliseconds. The phone remains associated and keeps its address, and
it answers in slices, because one radio is being time-shared between the infrastructure link and the
sharing protocol's own channel schedule.

**A user's network connection degrades by roughly three orders of magnitude while this feature is in
use, with no attacker present at all.** That is a cost of the interoperability arrangement and
nobody has written it down.

The control proposed at the bench is the right one and it takes five minutes: **does the same happen for an
Android to Android Quick Share transfer?** If it does not, the degradation is specific to the AWDL
path and belongs squarely in the paper.

---

## Disclosure

### To Google, and this is the substantial one

1. The AirDrop-compatible listener is bound to the wildcard address, so it is reachable from every
   network the device is attached to, not only the peer-to-peer link.
2. The sender identity shown on the consent prompt is taken verbatim from the request. No client
   certificate is requested or presented, there is no nonce, and nothing binds the request to
   anything learned during discovery. Apple's identity fields are absent from the application.
3. Consequence, demonstrated end to end on a Pixel 9a on 13 August 2026, with photographs: any host
   on the same IP network can, during the window when the socket exists, cause the device to display
   a file offer attributed to an arbitrary device name and icon, and deliver a file if the user
   accepts.
4. The socket persists for tens of seconds after the transfer that created it, on a wildcard bind,
   with a fresh ephemeral port each time.
5. Separately: the mandatory-field divergence in the election path, and the country-code channel
   table.

### To Apple

Only the election finding: Apple's stack accepts leadership claims omitting fields that its own
devices always send. That is a weaker item and it is not this attack. The evil twin is a Google
finding.

---

## What is still open

- The tracking run, never executed.
- V6, V10, V11 and V12 on the radio, none transmitted.
- V8 and V9, the stale-address pair.
- Does this work with receiving set to Contacts rather than Everyone.
- Does the Wi-Fi starvation also occur Android to Android.
- How an attacker discovers the port without root. This is the load-bearing open question for the
  attacker model and the answer is probably in the mDNS records the phone broadcasts in the clear.
- The three ethics actions: the residential capture, the ethics contact, and both disclosures.

---

## One flaw in this run, for the record

The script's own check of the delivered file failed on shell quoting, so `/sdcard/Download/Quick
Share/` was never listed. **The delivery is proven by the phone's own screen at 15:32:35, not by that
check.** The quoting is fixed. One run with the listing and an md5 would close it properly.
