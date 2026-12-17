# 14 August, 22:05. The Apple question, answered fairly. It went our way.

## The four things

1. **What we were trying to find out.** Two things. Whether the iPad *announces* AirDrop on the
   ordinary Wi-Fi network, which would have damaged our headline. And whether any AirDrop port is
   reachable there when the iPad is in the same state our Pixel was in when it took a file from a
   stranger.
2. **What actually happened.** The iPad asked about AirDrop on the ordinary network **110 times** and
   announced it **zero times**. Its AirDrop ports never answered, across **31 sweeps**.
3. **Positive, negative or nothing?** **Positive, and it is the best of the three outcomes I set out.**
4. **Does it help the paper?** **Yes, and it gives us a sharper sentence than the one we had.**

---

## 1. The threat is gone, and the answer is measured rather than assumed

518 network announcements were captured. 110 of them mentioned AirDrop, every one from the iPad.

| | |
|---|---|
| the iPad **asking** who offers AirDrop | **110** |
| anything **announcing** AirDrop on the ordinary network | **0** |
| announcements carrying a port or an address | **0** |

The iPad repeatedly asked for the address and details of one specific AirDrop peer,
`2e52a5219aa5._airdrop._tcp.local`, 54 times, plus two general "who offers AirDrop" questions. **It
never once answered on its own behalf.**

So: **Apple looks for AirDrop peers on the ordinary Wi-Fi network but never publishes itself there.**

## 2. And this is a better sentence than the one we had

We had been writing that Apple confines AirDrop to the peer-to-peer link. That is now slightly wrong
in an interesting way, and the corrected version is stronger.

**Apple's discovery is not confined either.** It leaks its AirDrop queries onto the infrastructure
network exactly as Google's does, 110 times in five minutes. The two implementations behave
identically at the point everyone would look first.

**The divergence is one thing and one thing only: whether a listening socket exists there.**

> Both implementations look for peers on the ordinary network. Only one of them answers.

That is narrower, it is measured on both sides, and it survives the objection that we only compared
the halves that suited us.

## 3. The fair version of the port probe, and it also went our way

The earlier probe knocked on two guessed ports while the iPad sat idle. Our own Pixel would have
looked shut under those conditions, so the comparison was worthless. This one swept 24,618 ports
**while the iPad's AirDrop sheet was open and transfers were running**, 31 times over five minutes.

**AirDrop's documented ports 8770 and 8771 never answered. Not in one sweep out of 31.**

Four other ports did answer:

| port | answered in | what it is |
|---|---|---|
| 62078 | 31 of 31 | the ordinary iOS device service, expected, and it is our proof the iPad was reachable |
| 49152 | 31 of 31 | unidentified |
| 50532 | 31 of 31 | unidentified |
| 57643 | 20 of 31 | unidentified |

**The important property is that all four are permanently open, not transfer-linked.** Our Pixel's
sharing socket exists only around a transfer, on a fresh number every time, ten observed with no
repeats. Nothing on the iPad behaves like that. Three of these four were open before, during and
after every transfer, on the same number throughout.

**That is an argument, not a proof, and it is the one loose end in this result.** A reviewer will ask
what those three ports are, and we currently cannot say. Ten minutes with a handshake probe would
identify them, and it is worth doing before submission.

## 4. What it does to the score

The risk I flagged last night was that Apple might publish a reachable AirDrop endpoint on the
ordinary network, which would have cost us the headline and probably a review cycle. **It does not.**

Nothing about the port result changes. The paper stands where it stood after the 21:30 run, three from
the hostile reviewer and four from the neutral one, minus the outstanding risk that was hanging over
it. The comparison is now symmetric and both halves are measured under the same conditions, which was
the specific methodological complaint both reviewers made.

## 5. What is now worth doing, in order

1. **Identify those three ports.** Ten minutes. Open a connection and see whether it speaks TLS and
   whether it demands a client certificate. If one of them does demand a certificate, that is the
   perfect control: same tool, same network, Apple refuses and Google delivered a photograph.
2. **The outbound attack.** The confidentiality break, and the one experiment both reviewers named
   independently when asked what would raise the score most.
3. **More repetitions of the port search**, to turn five out of eight into a number with a usable
   confidence interval.
