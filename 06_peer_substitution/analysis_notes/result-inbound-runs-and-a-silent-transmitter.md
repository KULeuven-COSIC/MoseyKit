# The four inbound runs of 12 August, and the thing we had wrong all week.

Two agents. Everything below is traced to a byte.

---

## In four lines

**What we wanted to know.** Whether we can put a file offer with a name we chose onto the Pixel's
screen. That photograph is the one thing the paper lacks.

**What happened.** Four runs, all timed out. But the timeouts were not the phone refusing us. **Our
own radio has not put a single frame on the air for two days**, and we did not know, so we have been
writing up our own silence as the phone's refusal.

**Neutral for the paper, and a genuinely important discovery about our own kit.**

**It costs us nothing and it explains a week of results that meant nothing.**

---

## 1. Our radio is deaf and we have been misreading it as their defence

Across **eight captures on 11 and 12 August, not one frame carried our address**. The phone's own log,
which faithfully records every peer it hears, never mentions us once. Two independent receivers, two
days, silence.

Meanwhile our AWDL stack's log is full of "sending". I thought that meant it was transmitting. It does
not. Buried in the one log file nobody had opened is the reason:

```
ERROR: unable to inject packet (send: Resource temporarily unavailable)
ERROR: unable to inject packet (send: Network is down)
ERROR: unable to inject packet (send: No such device or address)
```

**640,821 transmit attempts, 639,795 refused by the driver. 99.84 per cent.** The stack believed it was
transmitting and the card was throwing every frame away.

So every conclusion of the form "the phone would not answer us" from 11 and 12 August is void. Not
wrong, void: we never asked the question. The correct sentence is "our transmitter was silent", and it
is very different from "Mosey refused us".

**This is a good discovery, not a bad one.** On 10 August, with a single adapter, the same phone in the
same room admitted a fabricated peer to its kernel routing table in two milliseconds, four separate
times, elected it master, and then dialled us nine times over nineteen seconds. The capability did not
disappear. **It regressed when we added a second adapter**, and the two sticks are very likely the
wrong way round: the MediaTek that transmitted successfully on 10 August is now being used as the
sniffer.

I have added a check that reads our own stack's log and **refuses to run when the driver is refusing
our frames**, with the swap-the-adapters instruction printed. It is verified against the real logs: it
flags the bad one and passes the three good ones. The full log is now kept at the end of a run rather
than four seconds in, which is why nobody had ever seen the failures.

## 2. My address-rotation hypothesis was wrong

I said the phone's address probably died before we dialled it. Checked properly against the timestamps:
the address we dialled had **40 seconds of life left**, and the first two of three attempts sat
entirely inside its lifetime. Wrong hypothesis, and worth saying so.

What the rotation did wreck is the gate test: the phone bound its ping to an address that was deleted
1.8 seconds later, so three of five probes never left, and the run then reported "gate failed, 100 per
cent packet loss". That is a claim about AirDrop drawn from our own timing. It now reports the gate as
**invalid rather than failed** when the probes never left.

The rotation itself is real and measured: **median address lifetime 11.1 seconds** across 32 intervals.
It is worth one sentence in a measurement section, not a finding. The replacement address is broadcast
in the clear immediately, so a passive attacker learns it as fast as a legitimate peer does. It is a
mitigation that does not mitigate.

## 3. The changes made at the bench: mostly good work, one thing that had to be corrected

His `pixel_link_local()`, which reads the phone's live address instead of the last line in a log, is
**the most useful change anyone made to this code today** and it is kept. His diagnostics are why this
analysis was possible at all. His exit-code fix replaced a raw traceback with a readable failure.

One correction, and it matters because it errs in the direction that flatters us. He marked
**rung 11, "the user chose to send"**, whenever the phone answered `/Ask` with a 200. A 200 from `/Ask`
only means the prompt was drawn. Mosey answers immediately and records the consent state as
NOT_ACCEPTED. The next successful run would have written down user consent that nobody gave, in the one
table the paper draws its claims from. Corrected: `/Ask` 200 marks **rung 10, the name on the screen**,
and consent is inferred only from a 200 on `/Upload`.

Also corrected: his retry dialled one address snapshot three times over 47 seconds against a median
address lifetime of 11 seconds. It now re-reads the address before every dial.

## 4. The cheapest path to the photograph, and it needs no radio at all

The phone's socket table reads `LISTEN 0 50 *:38979`. **The asterisk is the point.** Mosey's AirDrop
receive endpoint is bound to every interface the phone has, including ordinary Wi-Fi, whose address
does not rotate.

We have been claiming the wildcard bind since the first week and have never once exercised it. Doing so
needs no AWDL, no userspace stack, no monitor mode and no working injector. And it is a **stronger**
claim than the AWDL one: any host on the same office network can raise an accept prompt on the phone
under a name of the attacker's choosing.

One line on the phone: Quick Share open, receiving from Everyone, same Wi-Fi as the laptop. Then one
command. That is the whole experiment.

---

## Where the paper stands

Unchanged in substance. Nothing gained, nothing lost, and one week of apparent negatives revealed to
have measured nothing at all, which is better than believing them.

The evil twin moves from "blocked" to **"untested, with a named and fixable cause"**. The 10 August
event, where the phone admitted a fabricated peer and dialled attacker-controlled hardware nine times,
remains the strongest single thing in the corpus and is unaffected.

**Next, in order.** Dial the Pixel's ordinary Wi-Fi address on the Mosey port: it needs no radio and
could produce the photograph this afternoon. Then swap the two adapters and run the injection check,
which now stops the session by itself if the radio is still deaf. Then the matrix, once the channel
fault is settled.
