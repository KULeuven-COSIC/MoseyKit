# The divergence is real. Settled 12 August 2026, from the raw bytes of both sessions.

Two of the project's own documents contradicted each other about the headline finding, and both
could not be true. That was worth stopping everything over. An independent re-derivation from both
captures, with a decoder written from scratch, has settled it.

**The V3 divergence is REAL.** One of our documents misread one of the captures. The two captures agree
with each other.

---

## What was in dispute

`RESULT_10AUG_MATRIX.md` said both platforms obeyed the forged claim with the capability block deleted,
and that this contradicted the binary analysis. `RESULT_10AUG_1529_DIVERGENCE.md` said the Pixel never
obeyed directly. If the first were right, the paper has no headline.

## The answer, in one table

Every AWDL frame carries a hop count to the leader: **one** means "I heard the leader myself",
**two** means "I heard about it from a neighbour". The disputed document did not separate the two.

| session | variant | device | frames naming our forged leader | at hop 1, direct | at hop 2, second-hand |
|---|---|---|---|---|---|
| 14:38 | V0, control | Pixel | 264 | **264** | 0 |
| 14:38 | **V3** | **Pixel** | **162** | **0** | **162** |
| 14:38 | V0, control | iPad | 299 | 129 | 170 |
| 14:38 | **V3** | **iPad** | **200** | **200** | **0** |
| 15:29 | V0, control | Pixel | 246 | **246** | 0 |
| 15:29 | **V3** | **Pixel** | **252** | **0** | **252** |
| 15:29 | **V3** | **iPad** | **315** | **315** | **0** |

**Not one exception in either session.** 515 iPad frames at hop 1 under V3 and zero at hop 2; 414
Pixel frames at hop 2 and zero at hop 1.

## Why the hop count means what we say it means, established three ways

**It never occurs otherwise.** Across both quiet baselines the Pixel emits hop 2 exactly **zero** times.
It is not a normal state for a two-device room.

**The frame names the intermediary.** When the iPad sits at hop 2 it writes the Pixel's current address
into the neighbour field: 170 frames in one session, 135 in the other. At hop 1 it writes ours.

**A count-to-infinity spiral.** 1.7 seconds after we stopped transmitting, both devices still hold our
dead forged leader and relay it to each other with the hop count incrementing at each relay: iPad 2, 4,
6, 8, 10, 12 and Pixel 3, 5, 7, 9, 11, 13, strictly alternating, 127 frames over seven seconds. That is
the textbook distance-vector pathology and only a hop count can produce it. **It is a free finding
sitting unused in a capture we already have.**

## The evidence that settles it beyond the radio

The Pixel's own daemon logged, once per frame we transmitted, **92 of 93 times in one session and 93 of
93 in the other**:

> `02:02:02:02:02:02 - AF didn't have required TLVs: Ok(Known(SyncParams)), Ok(Known(ElectionParams)),
> Ok(Known(ChannelSeq)), Ok(Known(ElectionParamsV2)), Ok(Known(DataPathState)), Ok(Known(VhtCaps)),
> Ok(Known(Version))`

It received the frames. It parsed every block successfully. It listed them. It discarded the frame for
a missing required one. It created no peer entry and held no election. **That message appears only ever
for our address**, 185 and 186 times, never for a real device.

**So the binary analysis was right, and one of our own documents withdrew a correct finding.**

## The length confound is already dead, without V6

Google accepted 279 bytes and 1,033 bytes. Google refused 267 bytes and 1,021 bytes. Since 1,021
exceeds 279, no minimum-length rule fits. Since 267 is below 1,033, no maximum-length rule fits. The
same argument kills a block-count rule. What remains is a check on which blocks are present, which is
exactly what the log message describes, because it enumerates block identities rather than measuring
anything.

V6 remains worth running as confirmation. It is no longer the load-bearing experiment, and the handover
was wrong to call it that.

## A finding we had backwards

**Google's stricter parsing protects it from nothing.** Because Apple accepts the forged leader and the
Pixel then follows the Apple device, our forged leadership reaches the Android device anyway, in 162
and 252 of its own broadcasts. Being the careful implementation in a two-implementation protocol buys
you nothing when the other one is not. That is a better sentence than the one we had.

## Finding 2, the stale address, checks out in every part

The address was audible for eleven seconds and then never again; the first frame aimed at it left
**488.8 seconds later**; twenty-one further Pixel addresses appeared in between, all named and all
non-overlapping; the Pixel adopted it in 225 of 225 frames at hop 1, first at 37 milliseconds. Its log
records the election with counter 6277, which is **exactly the counter carried by our first frame**,
tying the log line to a specific frame on the air.

## What we can write, and what we must stop writing

**Defensible:**

> Injecting a forged leadership claim from which a single radio-capability block has been deleted, and
> which is otherwise byte-identical to a claim both platforms accept, produces opposite behaviour in
> the two implementations. Apple's stack accepts it and installs the forged leader, in 315 of 330 and
> 200 of 322 of its own broadcasts across two independent sessions. Google's stack discards every such
> frame, 93 of 93 and 92 of 93, records in its own log that the frame "didn't have required TLVs",
> never creates a peer entry and never holds an election. Google's implementation therefore conditions
> acceptance of a leadership claim on the presence of a block that carries no leadership information,
> and Apple's does not. The protection this gives the Android device is nil: because the Apple device
> accepts the claim and the Android device follows the Apple device, the forged leader still reaches
> the Android device second-hand, in 162 and 252 of its own broadcasts.

**Withdrawn:** every sentence in `RESULT_10AUG_MATRIX.md` about the platforms agreeing; its retraction
of the binary analysis; its frame counts; and the handover's claim that length is the one open
alternative.

**Downgrade:** "replicated across two sessions" becomes "replicated across two source frames, not
across run order", because V3 was run 4 of 6 in both.

## Two defects in our own frames, disclosed before a reviewer finds them

**The distance field was written to the wrong byte.** `T5_DISTANCE` was 4 and it is 3. Measured on
11,085 real frames: offset 3 matches the other record's distance **100.0 per cent** of the time, offset
4 matches 52.4 per cent, which is chance. So every frame we have ever injected declared hop 0 in one
election record and hop 1 in the other. **The two records in our own forged frames disagreed with each
other and we did not know.** V0 and V3 share the defect, so it cannot explain the divergence, but it
must be disclosed. Fixed, and covered by a test.

**Transmit-side echoes.** Every frame we sent appears twice in the 14:38 capture, 466 pairs about 0.9
milliseconds apart. Raw counts of our own frames in that file must be halved.
