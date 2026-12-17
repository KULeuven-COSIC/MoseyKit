# Ten agents, told to prove the attacks work. What actually survived.

10 August 2026. Each agent was given advocacy plus a burden of proof: build the strongest
constructible version, then name the experiment that kills it and give an honest probability.
Without that second half this exercise would have been the mirror image of yesterday's failure.

**Three of the ten concluded their own attack is dead.** That is the guard working, and it is the
reason the other seven are worth reading.

---

## The scoreboard

| # | attack | verdict | P(demonstrable) |
|---|---|---|---|
| 1 | **Pre-consent service denial by RSA keygen on the selector thread** | **DEPLOYABLE THIS WEEK** | **0.70** |
| 2 | **Tracking by the AWDL election counter across identifier rotation** | **DEPLOYABLE THIS WEEK** | 0.97 weak / 0.55 strong |
| 3 | AirDrop service identity takeover, name-theft denial of service | DEPLOYABLE THIS WEEK | 0.85 |
| 4 | Evil twin, file redirected to the attacker | needs the `ping6` result | 0.35 to 0.65 |
| 5 | Relay, cut down to the `/Ask` name exchange | conditional on the same test | 0.65 |
| 6 | Denial of service by AW phase shift | needs a shielded enclosure | 0.65 mechanism, 0.40 consequence |
| 7 | Local app abuses the privileged AIDL interface | ~5% on a stock device | 0.05, but 0.85 for a privileged caller |
| 8 | Denial of service by channel-sequence rewrite | **falsifier already realised in OWL** | 0.15 |
| 9 | Interoperability partition with no attacker | **consequence already dead in our own data** | 0.08 |
| 10 | Remote crash of the privileged daemon | **not deployable, structurally** | 0.05 |
| - | Frida instrumentation | **not worth the day** | n/a |

---

## The two attacks nobody in this project had

### 1. Pre-consent service denial. The best result available, and it is hours of work.

`Lbqy;->b` generates a fresh RSA-2048 key pair per accepted TCP connection. The project knew that
and downgraded it to "a work asymmetry" because nobody measured a rate. The measurement changes
the finding completely, and the mechanism is not the one we assumed.

**It is not CPU exhaustion. It is head-of-line blocking of a single-threaded selector.**

From the bytecode: `Lctn;->c` is the selector pump. At instruction 51 it calls
`ServerSocketChannel.accept()`, at 62 it constructs the connection, and at **instruction 72 it
calls `Lbqy;->b` inline, on the selector thread, inside the selected-keys loop.** So the keygen
runs before a single byte is read, before ClientHello, before consent, and it blocks every other
connection's I/O while it runs.

The cost is anchored to a published measurement rather than a guess: KeyDroid, PoPETs 2026,
benchmarked exactly this call on a Pixel 8 over 100 iterations and reports **0.21 s for
software-backed RSA-2048**. `KeyPairGenerator.getInstance("RSA")` is called with no provider, so
it resolves to Conscrypt in-process, which is that path. Serving capacity is therefore about
**four connections per second**. An attacker can open hundreds.

And `Ln;->run()` binds with `new InetSocketAddress(0)`, which is the **wildcard address**. The
port is reachable on every interface, not only AWDL. No pairing, no discovery, no peer status.

**Why it is publishable.** The claim is not "the phone gets warm". It is a service-capacity curve
with a knee at four to five connections per second that is independent of payload size and equals
1 over the keygen time, with one thread pinned at 100 per cent while the other seven idle. That
signature is measurable from `adb` alone and it distinguishes head-of-line blocking from diffuse
load.

**The falsifier, and it costs sixty seconds:** `adb shell su -c 'ss -ltnp' | grep mosey`. If no
socket is listening while the phone is merely discoverable, the whole thing collapses. Run it
before anything else on Monday.

### 2. The election counter survives identifier rotation

Apple randomised the AWDL hostname in iOS 13 in response to CVE-2019-8567 and CVE-2019-8620.
Nobody checked whether the election state machine rotates with it. It does not.

The self counter sits at TLV 24 value offset 36. It advances at **0.3146 counts per second while
the device is master** and freezes at distance one or more. Ground truth already exists in our own
corpus: `fa:ce:00:00:00:23` held its MAC while rotating its ARPA UUID, `sid` and `at` twice on
6 August. Across the first rotation the counter went 1606 to 1607. Across the second, 1763 to
1763. **The rotation does not touch the election state at all.**

Corpus-wide confirmation needs no chain hypothesis: observed counters reach 203,907, which at
0.3146 per second implies **7.5 days of accumulated master time**, across an estimated 3,200
rotations, without resetting.

Quantified: a linking rule of successor counter in `[c, c + 0.42 x delta_t]` over a 60 second
window gives **10 confusable pairs out of 870 corpus-wide, 1.1 per cent, and zero false candidates
within a single capture containing six Apple devices**.

**What is new against prior art, stated precisely.** Stute et al. own cleartext hostname tracking.
The "fourth identifier" is Apple's iOS 13 replacement UUID and is not a new leak. What is new is
that the election counter is rotation-surviving state that nobody has examined, and that Apple
randomised the hostname but **not** the AirDrop display name, so `dnm=XXXXXXXX` and `dnm=XXXX`
appear in the clear from non-interacting bystanders in our captures.

**Mosey is clean here and that matters.** All 3,967 Mosey frames carry `self_metric = 1`,
`self_counter = 0`, no ARPA TLV, no `dnm`, `sid` or `at`. Google reintroduces nothing Apple
removed. But version 3.4 with metric 1 and counter 0 is a perfect Android classifier, so a passive
observer can count and locate Android AirDrop users at class level.

**Falsifier:** force a genuine MAC rotation on a controlled iPad and see whether the counter
resets. P(survives) about 0.55. P(the weaker claim, that `sid` and `at` rotation alone never
resets it) about 0.97, already established from our data.

---

## Three corrections that change what we do

**C1. `Discovery result for %s does not match, stopping` compares nothing.** Two agents
established this independently. The true constant has a leading slash and lives in `Lbtn;->a` at
code offset 0x0177 and `Lbtn;->c` at 0x0141. Both log sites sit on the success path with a single
`if-nez` predecessor and a fallthrough, neither is a catch handler, its only format argument is
the target id, and it is emitted immediately before the OkHttp client is closed at loop exit. The
whole of `Lbtn;` contains zero `equals` or `compare` invocations.

**This was the check we most feared would kill the evil twin. It does not exist.** That is a
result in itself and it belongs in the paper.

**C2. Mosey can never win an election against an Apple device.** All 3,967 Mosey frames advertise
`self_metric = 1` and `self_counter = 0`. Apple metrics sit in 505 to 541. So a Pixel and an iPad
alone have exactly one candidate and cannot diverge. This kills the no-attacker partition line,
and it means any crossed-cell framing must be written carefully.

**C3. The AirDrop TXT record carries only `flags=`.** Across 1,782 records, no exceptions. The
display name lives in `_appsvcprepair._tcp.local`. `HANDOVER.md` line 720 says the AirDrop TXT
carries `dnm`, `sn` and `sid`, and that is wrong for AWDL.

Two smaller ones. The four trailing bytes appear on the Pixel's own frames too, so "every frame we
have ever sent was malformed" is not right. And `mosey_reset` exists in the library but its name
never appears in `mosey_server`, so it is never resolved and is unreachable.

---

## The three that died, and why that is useful

**Remote crash: structurally impossible in this build.** The binary is compiled with
`panic_immediate_abort`. Byte search finds zero occurrences of `panicked at`, `index out of
bounds`, `unwrap`, `with overflow` or `capacity overflow`. Arithmetic overflow checks are off: at
0x1e2bc4 an attacker-supplied window count is incremented with plain `add` and compared with
`uxtb`. Only four conditional branches in the whole receive path reach a trap, three of which are
provably constant or need 2^63 Arc clones. There is no allocation anywhere in the receive path
sized from attacker data. The earlier retraction was right for the wrong reason.

**Partition with no attacker: the consequence is already dead in our data.** An agent wrote the
analysis tool and ran it over all twelve captures. Mosey advertises channel 44 in all sixteen
slots, awake 16 of 16, so its overlap with any Apple peer is set entirely by that peer's own
schedule and is **invariant to which root either side believes**. Measured Pixel to iPad overlap
is 12.5 per cent, exactly the iPad's own channel-44 fraction, identical whether they agree or not.
Every device advertises `aw_common_len = aw_period = 16 TU`, continuous availability, so phase
gates nothing either. Where devices are mutually audible, disagreement is 3.9 to 6.5 per cent of
live time with a median episode under half a second. And in `Pcap Pix to IP.pcapng` the one
natural crossed condition goes the **wrong way** for us: Mosey took the metric winner, two Apple
followers took the counter winner. A reviewer will find that.

Run it as a pre-registered null: the divergence is real in advertised state and has no measurable
effect on co-presence, here is the mechanism. That is defensible. Claiming a partition is not.

**Channel-sequence denial of service: our falsifier is already realised in the reference
implementation.** OWL's `awdl_handle_chanseq_tlv` writes to `src->sequence`, the per-peer record,
and its `state` parameter is annotated `__attribute__((unused))`. Its own schedule comes from a
command-line flag and no frame ever changes it. `awdl_election_run` adopts address, metric,
counter and height and never touches the channel sequence. Mosey adds an independent reason: its
channel comes from a server-pushed country map. So adopting a master almost certainly does not
adopt that master's schedule. **The AW phase shift at TLV 4 offset 29 is the better lever**, one
byte, and because the real sequence is sparse a one-slot shift drives overlap to exactly zero.
Both arms need a shielded enclosure and must not be run without one.

---

## Frida: no

Not because it is hard, but because it instruments a code path that cannot currently execute. With
no listener there is no handshake, so `checkServerTrusted` is never entered, no consent prompt is
drawn for a fabricated peer, and no discovery comparison runs on attacker data. Hooking those
three things today logs nothing.

And once the listener exists Frida is largely redundant. If a rogue peer presents a self-signed
certificate and the transfer completes, the trust manager was necessarily entered, and the attack
succeeding is stronger evidence than a log line. The consent-prompt question is settled in ten
minutes by advertising one name and sending another and photographing the screen, which is a paper
figure rather than an appendix.

Two corrections for the record. The dumpsys target in `WHERE_WE_STAND_9AUG.md` is wrong: the
service is `com.google.android.moseyservice.IMoseyService/default`, not the process name. And
`mosey_maps.txt` and `mosey_selinux.txt` in `Task A.zip` are both zero bytes, so that capture has
never actually succeeded.

A shape-based Frida script that survives R8 renaming is nonetheless written and filed, for use as
a debugger if the evil twin stalls at a specific step on Thursday.

---

[Editor's note, August 2026: of the ten attack lines scored here, one survived into the paper. The
evil twin, line 3 and line 4, became the peer-substitution attack of Section 7 and was demonstrated
over ordinary Wi-Fi rather than over the radio. The pre-consent service denial, the AW phase shift
and the channel-sequence rewrite were all measured and none produced a denial of service, so none is
claimed. The tracking result was weakened on re-analysis and cut. The relay, the privileged-AIDL
abuse and the remote daemon crash were never run.]

## The revised week

Monday keeps the divergence matrix, but two things now come first because they are cheap and the
second is the highest-probability result on the board.

1. **Sixty seconds:** `adb shell su -c 'ss -ltnp' | grep mosey`. Does a socket listen while merely
   discoverable, and is it bound to the wildcard address? This single command decides whether
   attack 1 exists.
2. **Two hours:** drive TCP connections at 1, 2, 4, 8, 16, 32, 64 per second, send no bytes, and
   sample per-thread CPU from `/proc/<pid>/task/*/stat`. One thread at 100 per cent with the rest
   idle is the result. Add the legitimate-transfer success rate from the iPad as the impact axis.
3. **All week, free:** leave a passive capture running whenever the devices are on. The tracking
   result needs nothing else, and the corpus it produces costs nothing to collect.
4. Then the matrix, then Tuesday to Thursday on the evil twin, whose main feared blocker turned
   out not to exist.

**Code filed and tested**, under `week/`:

- `evil_twin/01_bringup.sh`, `inject_service.py`, `evil_twin.py`, `inbound_ask.py`,
  `awdl_bridge.py`, `opendrop_mosey.patch`
- `tools/awdl_sr_rewrite.py`, self-tests pass, rewrites service records of any length and rejects
  its own corrupted output
- `tools/awdl_partition.py`, run over all twelve captures already
- `tools/airdrop_relay.py`, tested end to end through real TLS with a 524,292-byte upload
