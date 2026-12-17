# 14 August, evening. The week's experiments, scored

## The four things

1. **What we were trying to find out.** What the last five experiments produced, and whether the paper
   is still a top-four paper.
2. **What actually happened.** One unexpected win, two solid results, one that is nothing, and one
   that is too thin to publish. The paper's problem has not changed and is not any of these.
3. **Positive, negative or nothing?** **Two positives, one nothing, one weak, one that needs redoing.**
4. **Does it help the paper?** **Slightly better than this morning.** The thing that decides the venue
   was not tested this week and can still be tested in half an hour.

---

## The scoreboard

| experiment | verdict | keep it? |
|---|---|---|
| 1. Evil twin, inbound | **positive, and it is the paper** | headline |
| 2. Election variants | **positive, and V10/V11 is the novel part** | headline |
| 5. Wi-Fi teardown | **positive, and it was a surprise** | promote |
| 6. Socket lifetime (door) | **positive, but it is a caveat, not a finding** | fold into 1 |
| 7. Apple probe | **weak, the comparison is not fair** | fix or demote |
| 4. Tracking | **too thin, and partly already published** | cut |
| 3. Denial of service | **nothing at all** | one sentence, or nothing |

---

## 1. The surprise. Google's own code says why it drops the handset's Wi-Fi.

Not in the channel logs. In the phone's system log from the election sessions, which nobody had
searched for this.

**Seventeen times across eight captures, the sharing app tears down the phone's Wi-Fi connection and
also forbids Android from rejoining until sharing stops.** Every one of the seventeen is the same
shape: the app switches off automatic rejoining, calls disconnect, and afterwards switches rejoining
back on. All seventeen are attributed to the sharing app's own user id, not to the user.

And it logs its reason in plain English. Sixteen say the app could not read which channel the Wi-Fi
was on, so it disconnected. One says the Wi-Fi and the sharing link were on the same band.

In the one case we can follow end to end, a live, working, validated Wi-Fi connection was destroyed
**171 milliseconds** after the call. Measured outages of the phone's address: **47 s, 45 s, over 83 s,
over 178 s**.

**Why this matters.** The question was "is the phone forced off the network, or choosing to leave?"
It is choosing, and it says so in its own words. Sixteen of seventeen times it disconnects **because
it did not know something**, twenty milliseconds after starting. Not knowing is treated as a reason
to disconnect. That is a fail-dangerous default and it is now documented from the vendor's own code.

**The honest limit.** In every case we observed, the thing that started it was **the local user**
opening or arming sharing, never a remote party. So we can write "opening the sharing sheet removes
the phone from the network for 45 to 83 seconds". It cannot yet be written that an attacker causes it.
One test would settle it and it was not run.

## 2. The door. Better numbers than we had, and one of ours was wrong.

Seven complete open-and-shut cycles across two runs, none failed to read.

- The listener does not exist when the phone is idle or merely armed: **0 of 405 observations**.
- It appears only around a transfer, on a **fresh random port every time, 10 ports, no repeats**.
- It lives **73 to 80 seconds**, not 25 to 31. Our old number was measuring something else.
- The **25 to 31 seconds** figure is real but it is a different quantity: it is the overlap between the
  socket being open **and** the phone having rejoined the ordinary Wi-Fi. Five observations:
  **28.4, 29.3, 29.4, 26.2, 28.4 s.** That is the window an off-network attacker actually has, so it
  is the number the paper should quote, correctly labelled.

## 3. The denial of service produced nothing, and I want to be blunt about it.

Four runs. **Zero connections were ever offered to the phone.** Sixteen TCP contacts in total across
the whole dataset, all of them reachability probes. **No legitimate transfer was ever attempted, so
none was ever blocked.**

It supports neither a denial of service nor a throughput limit. It supports nothing.

Two things to fix rather than run again:

- The "backlog limit 0" worry is a **misread in our own tool**, not a property of the phone. It reads
  a kernel field that does not hold that value for a listening socket. The same socket reads 50 by a
  different method in our own data. No paper number depends on it.
- Every denial-of-service transcript **states as established fact** that the phone generates a fresh
  RSA key per connection and that this caps it at about 4.8 connections per second. Nothing in these
  runs tested that. It must not reach the paper in that voice.

## 4. Tracking. I would cut it.

The counter really does survive the address change, and I checked it independently rather than
trusting the tool: across all 2,168 frames the counter lies on a single straight line to within
**0.93 counts** over 253 seconds. The physics is right.

The experiment is not.

- **The recorder died two thirds of the way through and said nothing.** One capture file is 24 bytes
  and zero packets for the whole run despite the transcript announcing it was working. The other stops
  abruptly at 260 seconds while packets were still arriving every 0.11 s. **64 per cent of the session
  was never recorded.** That is why there are three rotations instead of the ten the draft promises.
- **One device, alone in the room.** No other Apple device, so there was nothing to confuse it with.
  It shows the counter persists. It shows nothing about whether the counter distinguishes.
- **The easy case.** The iPad was always election leader, which is the only state in which that counter
  runs freely. In a real room the target is usually not leader and the counter freezes.
- **The warning in our own output was a false alarm, and it hides a worse one.** The "unchanged
  identifier" is a service name shared by every Apple device, so it carries no information. But the
  same check missed that **the AirDrop display name is in the clear and never rotates either**. On a
  renamed device that is a stronger tracking handle than our counter, and it is published.

One piece of good news: the hostname field Stute et al. got Apple to fix in 2019 now genuinely carries
a fresh random value every rotation. So the counter is close to the last thing left, apart from the
name. That is a decent sentence, but it is not a section, and it is not worth defending on three
observations from a recording that failed.

## 5. Apple probe. The result is probably true and the experiment does not show it.

The iPad answered ping, answered on port 62078, and did not answer on AirDrop's two documented ports.
Port 62078 is the standard iOS device service, and because the peer-to-peer link only ever carries
link-local IPv6 addresses, anything answering on an ordinary IPv4 address is by construction answering
on the ordinary Wi-Fi interface. **So reachability is proven and the silence is real silence.**

**The problem is that the comparison is not fair, and the reviewer will spot it before we do.**

Our own Pixel's listener is on a **random high port** and exists for **73 to 80 seconds around a
transfer**. The Apple probe checked **two fixed guessed ports at an idle moment with no transfer
running**. Point that same probe at our Pixel and it also returns "closed". As run, the experiment
cannot tell "Apple is not bound to this interface" apart from "Apple was not sharing at 15:50".

Two smaller things that cost credibility on sight: the log tests port 5353 over TCP, and 5353 is a UDP
service, so that line could only ever have said "closed". And an earlier log in the same package prints
"6667% packet loss". Both are the kind of thing a reviewer points at to justify distrusting the rest.

Also: **the published literature already says AirDrop is reachable only over the peer-to-peer link via
link-local IPv6.** So the Apple half of our comparison confirms existing work. The novelty is entirely
on the Google side. Cite it, do not present it as ours.

---

## 6. The reviewer's verdict, and I am not going to soften it

**2 of 4. Major revision leaning reject. WiSec today, not USENIX.**

The three objections, in the order a reviewer writes them:

**One. The attack needs a number the attacker cannot get.** Every successful run read the port off the
phone with root over a cable. The door result makes it worse rather than better: random port, no
repeats, alive for about a minute, and only about 28 seconds of that with the phone on the network.
The adversary we demonstrated already has privileged access to the victim, and that adversary does not
need an evil twin. **This is answerable in half an hour and it decides the venue.**

**Two. Novelty is thin item by item.** The empty trust manager is Georgiev et al., CCS 2012. Name
spoofing is Stute et al. 2019 and Google's own report. A counter surviving address rotation is the
same family as Martin et al., PETS 2019. Election manipulation is Stute et al. section 5. Quick Share
manipulating the victim's Wi-Fi was shown at DEF CON in 2024. **What is left that nobody has published
is V10/V11: two election records that are never checked against each other, either one sufficient
alone, and the loser's number copied forward.** That is one contribution and it currently has no
demonstrated consequence.

**Three. The weak experiments will make the strong ones look weak.** The unfair Apple probe, the iPad
with no recorded model, three rotations, one V6 session, four runs of nothing. We have genuinely strong
numbers, 2,786 of 2,805 and 186 of 186 and 17 of 17, and a reviewer who trips over the probe will go
back and discount them.

**And the question that actually decides it.** Is the thesis surprising? **No.** "A reimplementation
without the vendor's servers loses the vendor's server-side guarantees" is what any wireless person
would predict before reading a line of our data. It is Samba against Active Directory. It is true, we
evidenced it beautifully, and it is not news.

**The surprising part is the one we keep calling a supporting detail.** Nobody would predict that the
interoperability layer also moves the attack surface **off the peer-to-peer radio and onto the ordinary
network**. That is not a lost invariant. That is a choice Google made and Apple did not, and it changes
the attacker from "in the room with a special radio" to "somewhere on the network". Our own closing
line is already better than our thesis: **it made the room optional.** The thesis should be that
sentence, and the port question is the one thing standing between that sentence and being provable.

---

## 7. What to do, in order

| # | what | time |
|---|---|---|
| 1 | **The port question**, plus iPad model and IPv6 in the same script | **25 min**, one command |
| 2 | Restate the argument around reachability, not identity | half a day |
| 3 | Cut tracking. Demote the Apple probe or rerun it symmetrically | 1 h |
| 4 | Give V10/V11 a demonstrated consequence | days |
| 5 | Repeat V6 once | 25 min, needs the radio |

**Drop entirely:** the outbound attack, and everything already set aside as unnecessary.

The outbound attack was never run, and not because it failed. **The bench copy of the folder is
missing the program the script calls**, so it exits on line 39 without doing anything. Beyond that,
the phone never obtained a global IPv6 address in any log held, and the app has no IPv4 path, so the
precondition is probably not met. Roughly one chance in eight.

`scrub_personal_data.py` has already been run and the data is clean: no cleartext identifiers survive
anywhere in the tree. It is not run again, because each run draws a fresh salt.
