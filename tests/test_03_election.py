"""Unit tests for the AWDL election frame builders and parsers.

Two shipped modules are exercised: ``03_election/matrix.py``, which builds the
injected master claim and applies one variant at a time to it, and
``03_election/awdl_partition.py``, which decodes captured frames back into the
belief state they advertise. Both are given synthetic frames this file builds,
so nothing here needs a radio, a capture, an injector or an Apple device.

``matrix.py`` imports scapy at module scope. ``_support.load`` puts the
package's own stub at ``10_offline_harness/stubs`` on ``sys.path`` first, so
the import succeeds with no third-party package installed and the stubbed
``sendp`` cannot transmit even if a test called it, which none does.

Every assertion below is on structure, offsets and numeric fields. No device
name and no address is compared with a literal, except the synthetic addresses
this file writes into its own frames and then reads back out of them.

REQUIREMENTS
    Python 3.9 or later. Standard library only.
"""

import struct
import unittest

from _support import load

matrix = load("03_election", "matrix")
partition = load("03_election", "awdl_partition")


def claim_frame(master="02:02:02:02:02:02", counter=100, distance=0,
                metric=600, self_metric=512, extra=()):
    """Build a synthetic AWDL master indication frame carrying both records.

    Args:
        master: the leader address written into both election records.
        counter: the election counter.
        distance: the hop distance.
        metric: the leader metric.
        self_metric: the sender's own metric.
        extra: further (type, value) elements appended after 24 and 5.

    Returns:
        The frame as bytes, with no radiotap header and no FCS, which is what
        every parser in the two modules expects to be handed.
    """
    tlvs = [(24, matrix._t24(master=master, counter=counter,
                             distance=distance, metric=metric,
                             self_metric=self_metric)),
            (5, matrix._t5())]
    tlvs.extend(extra)
    return matrix._mkframe(tlvs)


class FrameRecognition(unittest.TestCase):
    """is_awdl_action must accept genuine frames and reject near misses."""

    def test_accepts_a_well_formed_frame(self):
        """A frame with all four markers is recognised."""
        self.assertTrue(matrix.is_awdl_action(claim_frame()))

    def test_rejects_a_wrong_frame_control(self):
        """A frame that is not management/action is rejected."""
        f = bytearray(claim_frame())
        f[0] = 0x80                            # beacon, not action
        self.assertFalse(matrix.is_awdl_action(bytes(f)))

    def test_rejects_a_wrong_bssid(self):
        """A frame whose addr3 is not the AWDL BSSID is rejected."""
        f = bytearray(claim_frame())
        f[16:22] = b"\x00" * 6
        self.assertFalse(matrix.is_awdl_action(bytes(f)))

    def test_rejects_a_wrong_vendor_oui(self):
        """A vendor-specific action frame from another vendor is rejected."""
        f = bytearray(claim_frame())
        f[matrix.DOT11_HDR + 1:matrix.DOT11_HDR + 4] = b"\x00\x00\x00"
        self.assertFalse(matrix.is_awdl_action(bytes(f)))

    def test_rejects_the_v2_type_byte(self):
        """The strict validator rejects V2, which is why V2 needed a recount.

        The paper's parser calibration exists because the initial validator
        required the vendor type byte to be 0x08 while V2 changes it. This
        asserts the behaviour that made the recount necessary, rather than
        assuming it.
        """
        f = matrix.apply_variant(claim_frame(), "V2", victim_mac=None)
        self.assertFalse(matrix.is_awdl_action(f))

    def test_rejects_a_runt(self):
        """A frame shorter than the element start is rejected, not indexed."""
        self.assertFalse(matrix.is_awdl_action(b"\xd0\x00"))
        self.assertFalse(matrix.is_awdl_action(b""))


class TlvWalking(unittest.TestCase):
    """The element chain walk must be exact about ends, pads and overruns."""

    def test_walks_a_clean_chain(self):
        """Every element is reported once, with its absolute offset."""
        f = claim_frame(extra=[(7, b"\x01\x02\x03\x04")])
        entries, end, note = matrix.tlv_walk(f)
        self.assertEqual(note, "")
        self.assertEqual(end, len(f))
        self.assertEqual([(t, ln) for t, ln, _ in entries],
                         [(24, 40), (5, 21), (7, 4)])
        for t, ln, off in entries:
            self.assertEqual(f[off], t)
            self.assertEqual(struct.unpack_from("<H", f, off + 1)[0], ln)

    def test_trailing_zero_padding_is_not_an_element(self):
        """Eight zero pad bytes stop the walk instead of becoming entries.

        Reading the pad as elements is exactly the defect that would turn a
        genuine Apple frame into two bogus type-0 entries plus a third with a
        nonsense length, which is what would block a whole campaign.
        """
        f = claim_frame() + b"\x00" * 8
        entries, end, note = matrix.tlv_walk(f)
        self.assertEqual(note, "")
        self.assertEqual([t for t, _, _ in entries], [24, 5])
        self.assertEqual(matrix.tlv_trailer(f), b"\x00" * 8)

    def test_an_overrun_is_reported_and_never_handed_back(self):
        """A declared length past the end is flagged and withheld from find_tlv."""
        f = bytearray(claim_frame())
        f += bytes([9]) + struct.pack("<H", 4000) + b"\x01\x02"
        entries, _end, note = matrix.tlv_walk(bytes(f))
        self.assertEqual(note, "OVERRUNS")
        self.assertEqual(entries[-1][0], 9)
        self.assertEqual(matrix.find_tlv(bytes(f), 9), (None, None))
        self.assertEqual(matrix.list_tlvs(bytes(f))[-1][2], "OVERRUNS")

    def test_find_tlv_returns_value_offset_and_length(self):
        """find_tlv skips the three-byte header, so the slice is the value."""
        payload = b"\xaa\xbb\xcc"
        f = claim_frame(extra=[(33, payload)])
        off, ln = matrix.find_tlv(f, 33)
        self.assertEqual(ln, len(payload))
        self.assertEqual(f[off:off + ln], payload)

    def test_find_tlv_misses_cleanly(self):
        """An absent element yields (None, None) rather than raising."""
        self.assertEqual(matrix.find_tlv(claim_frame(), 99), (None, None))

    def test_empty_input_yields_no_entries(self):
        """A runt frame yields an empty entry list and no exception."""
        entries, _end, note = matrix.tlv_walk(b"")
        self.assertEqual(entries, [])
        self.assertEqual(note, "")


class Decoding(unittest.TestCase):
    """decode must read every election field from its documented offset."""

    def test_reads_the_fields_it_was_given(self):
        """Values written by the builder come back out of the parser."""
        f = claim_frame(master="0a:0b:0c:0d:0e:0f", counter=4242,
                        distance=0, metric=777, self_metric=333)
        d = matrix.decode(f)
        self.assertEqual(d["master"], "0a:0b:0c:0d:0e:0f")
        self.assertEqual(d["counter"], 4242)
        self.assertEqual(d["distance"], 0)
        self.assertEqual(d["metric"], 777)
        self.assertEqual(d["self_metric"], 333)
        self.assertEqual(d["t24_len"], 40)
        self.assertEqual(d["t5_len"], 21)

    def test_reads_the_transmitter_from_addr2(self):
        """The sender is read from the 802.11 header, not from an element."""
        d = matrix.decode(matrix._mkframe([(24, matrix._t24())],
                                          src="11:22:33:44:55:66"))
        self.assertEqual(d["sender"], "11:22:33:44:55:66")

    def test_old_master_addr_reads_the_record_not_an_assumption(self):
        """The leader address is read out of element 5 at its own offset."""
        f = claim_frame(master="aa:00:bb:11:cc:22")
        got = matrix.old_master_addr(f)
        o5, _ = matrix.find_tlv(f, 5)
        self.assertEqual(got, f[o5 + matrix.T5_MASTER_MAC:
                                o5 + matrix.T5_MASTER_MAC + 6])

    def test_old_master_addr_is_none_without_element_five(self):
        """A frame with no element 5 yields None rather than raising."""
        self.assertIsNone(
            matrix.old_master_addr(matrix._mkframe([(24, matrix._t24())])))


class ChainIntegrity(unittest.TestCase):
    """chain_ok is the guard that stops a trampled frame being transmitted."""

    def test_a_clean_frame_passes(self):
        """A frame with both records and no trailer is accepted."""
        ok, why = matrix.chain_ok(claim_frame())
        self.assertTrue(ok, why)
        self.assertEqual(why, "")

    def test_normal_padding_passes(self):
        """Eight zero bytes of padding are normal and must not be an error."""
        ok, why = matrix.chain_ok(claim_frame() + b"\x00" * 8)
        self.assertTrue(ok, why)

    def test_a_stale_fcs_is_refused(self):
        """A frame check sequence left on the template is refused.

        The guard that catches it depends on how the stale bytes happen to
        parse, so the assertion is on the refusal and its stated reason, not
        on which of chain_ok's branches produced it. Refusing is the point:
        a trampled frame must never reach the air.
        """
        ok, why = matrix.chain_ok(claim_frame() + b"\xde\xad\xbe\xef")
        self.assertFalse(ok)
        self.assertTrue(why.strip(), "a refusal must name its cause")

    def test_excess_padding_is_refused(self):
        """More trailing zeros than any real sender uses is refused."""
        ok, why = matrix.chain_ok(claim_frame() + b"\x00" * (matrix.MAX_PAD + 1))
        self.assertFalse(ok)
        self.assertIn("padding", why)

    def test_an_overrun_fails(self):
        """A declared length past the end of the frame is refused."""
        f = claim_frame() + bytes([9]) + struct.pack("<H", 4000) + b"\x01"
        ok, why = matrix.chain_ok(f)
        self.assertFalse(ok)
        self.assertIn("overruns", why)

    def test_a_missing_election_record_fails(self):
        """A frame that lost element 5 is refused, since the rewrite needs it."""
        ok, why = matrix.chain_ok(matrix._mkframe([(24, matrix._t24())]))
        self.assertFalse(ok)
        self.assertIn("TLV 5", why)


class BuildClaim(unittest.TestCase):
    """build_claim rewrites only the election fields, and nothing else."""

    def setUp(self):
        """Build a template naming one leader, and our own claiming address."""
        self.template = claim_frame(master="02:02:02:02:02:02", counter=7,
                                    distance=3, metric=999)
        self.ours = bytes.fromhex("0a1b2c3d4e5f")

    def test_length_is_preserved_exactly(self):
        """The rewritten frame is the same length as the template.

        Length preservation is what lets the receiver treat the forged frame
        as one it has already accepted, so it is asserted on its own.
        """
        out = matrix.build_claim(self.template, self.ours, 4242, 60)
        self.assertEqual(len(out), len(self.template))

    def test_our_address_becomes_the_leader_in_both_records(self):
        """Element 24 offsets 0 and 6 and element 5 offset 5 name us."""
        out = matrix.build_claim(self.template, self.ours, 4242, 60)
        o24, _ = matrix.find_tlv(out, 24)
        o5, _ = matrix.find_tlv(out, 5)
        self.assertEqual(out[o24:o24 + 6], self.ours)
        self.assertEqual(out[o24 + 6:o24 + 12], self.ours)
        self.assertEqual(out[o5 + matrix.T5_MASTER_MAC:
                             o5 + matrix.T5_MASTER_MAC + 6], self.ours)
        self.assertEqual(out[10:16], self.ours, "addr2 must be us as well")

    def test_counter_metric_and_distance_are_written(self):
        """The counter, both metrics and the claimed hop distance are set."""
        out = matrix.build_claim(self.template, self.ours, 4242, 60)
        d = matrix.decode(out)
        self.assertEqual(d["counter"], 4242)
        self.assertEqual(d["metric"], 60)
        self.assertEqual(d["self_metric"], 60)
        self.assertEqual(d["distance"], 0,
                         "claiming leadership means zero hops to the leader")

    def test_the_result_still_walks_cleanly(self):
        """A rewritten frame passes the same integrity guard as the template."""
        out = matrix.build_claim(self.template, self.ours, 4242, 60)
        ok, why = matrix.chain_ok(out)
        self.assertTrue(ok, why)

    def test_bytes_outside_the_records_are_untouched(self):
        """Every byte outside the two records and addr2 is byte-identical."""
        extra = b"\x10\x20\x30\x40"
        template = claim_frame(master="02:02:02:02:02:02", extra=[(7, extra)])
        out = matrix.build_claim(template, self.ours, 4242, 60)
        o7t, l7t = matrix.find_tlv(template, 7)
        o7o, l7o = matrix.find_tlv(out, 7)
        self.assertEqual((o7t, l7t), (o7o, l7o))
        self.assertEqual(out[o7o:o7o + l7o], extra)


class Variants(unittest.TestCase):
    """Each variant must change exactly what it says it changes."""

    def setUp(self):
        """Build a claim carrying elements 7 and 33 so every variant applies."""
        template = claim_frame(extra=[(7, b"\x01\x02\x03\x04"),
                                      (33, b"\x09\x08\x07")])
        self.claim = matrix.build_claim(template,
                                        bytes.fromhex("0a1b2c3d4e5f"), 1, 60)

    def test_v0_is_the_control(self):
        """V0 changes nothing at all."""
        self.assertEqual(matrix.apply_variant(self.claim, "V0", None),
                         self.claim)

    def test_v1_changes_only_the_version_byte(self):
        """V1 touches one byte, at the AWDL version offset."""
        out = matrix.apply_variant(self.claim, "V1", None)
        self.assertEqual(len(out), len(self.claim))
        diff = [i for i in range(len(out)) if out[i] != self.claim[i]]
        self.assertEqual(diff, [matrix.OFF_VERSION])

    def test_v2_changes_only_the_type_byte(self):
        """V2 touches one byte, at the AWDL type offset."""
        out = matrix.apply_variant(self.claim, "V2", None)
        diff = [i for i in range(len(out)) if out[i] != self.claim[i]]
        self.assertEqual(diff, [matrix.OFF_TYPE])

    def test_v3_removes_the_capability_element_entirely(self):
        """V3 shortens the frame by the element's header plus its value."""
        out = matrix.apply_variant(self.claim, "V3", None)
        _, l7 = matrix.find_tlv(self.claim, 7)
        self.assertEqual(len(out), len(self.claim) - (3 + l7))
        self.assertEqual(matrix.find_tlv(out, 7), (None, None))
        ok, why = matrix.chain_ok(out)
        self.assertTrue(ok, why)

    def test_v6_relabels_without_changing_the_length(self):
        """V6 is V3's length-preserving twin: one byte, same frame size."""
        out = matrix.apply_variant(self.claim, "V6", None)
        self.assertEqual(len(out), len(self.claim))
        self.assertEqual(matrix.find_tlv(out, 7), (None, None))
        self.assertIsNotNone(matrix.find_tlv(out, 0xE0)[0])

    def test_v4_breaks_the_chain_at_the_first_element(self):
        """V4 inserts an element that cannot fit, so the walk overruns at once."""
        out = matrix.apply_variant(self.claim, "V4", None)
        entries, _end, note = matrix.tlv_walk(out)
        self.assertEqual(note, "OVERRUNS")
        self.assertEqual(entries[0][0], 0xFE)
        self.assertEqual(len(entries), 1,
                         "the break must be at the first element, not later")

    def test_v5_rewrites_only_the_destination_address(self):
        """V5 changes addr1 and nothing else."""
        victim = "de:ad:be:ef:00:11"
        out = matrix.apply_variant(self.claim, "V5", victim)
        self.assertEqual(out[4:10], bytes.fromhex(victim.replace(":", "")))
        self.assertEqual(out[10:], self.claim[10:])

    def test_v5_without_an_address_is_not_applicable(self):
        """A variant that cannot be built raises NotApplicable, not an error."""
        with self.assertRaises(matrix.NotApplicable):
            matrix.apply_variant(self.claim, "V5", None)

    def test_v7_removes_the_apple_only_element(self):
        """V7 deletes element 33 in full."""
        out = matrix.apply_variant(self.claim, "V7", None)
        self.assertEqual(matrix.find_tlv(out, 33), (None, None))
        self.assertLess(len(out), len(self.claim))

    def test_v7_on_a_template_without_it_is_not_applicable(self):
        """Deleting an absent element is refused rather than silently skipped."""
        plain = matrix.build_claim(claim_frame(),
                                   bytes.fromhex("0a1b2c3d4e5f"), 1, 60)
        with self.assertRaises(matrix.NotApplicable):
            matrix.apply_variant(plain, "V7", None)

    def test_v10_and_v11_disagree_in_opposite_directions(self):
        """V10 loses on the version-1 record; V11 is its exact mirror.

        The pair is what establishes that either record can decide the
        handset's state, so the mirror relationship is asserted directly.
        """
        def v1_metrics(frame):
            """Read the leader and sender metrics out of the version-1 record."""
            o5, _ = matrix.find_tlv(frame, 5)
            return (struct.unpack_from("<I", frame,
                                       o5 + matrix.T5_MASTER_METRIC)[0],
                    struct.unpack_from("<I", frame,
                                       o5 + matrix.T5_SELF_METRIC)[0])

        v10 = matrix.apply_variant(self.claim, "V10", None)
        v11 = matrix.apply_variant(self.claim, "V11", None)
        self.assertEqual(v1_metrics(v10), (60, 60))
        self.assertEqual(matrix.decode(v10)["metric"],
                         matrix.decode(self.claim)["metric"])
        self.assertEqual(v1_metrics(v11), (900, 900))
        self.assertEqual(matrix.decode(v11)["metric"], 60)

    def test_an_unknown_variant_exits_rather_than_transmitting(self):
        """A typo in a variant name must never fall through to a transmission."""
        with self.assertRaises(SystemExit):
            matrix.apply_variant(self.claim, "V99", None)

    def test_every_applicable_variant_keeps_the_frame_parseable(self):
        """After each variant except the deliberate break, the chain still walks."""
        for name in ("V0", "V1", "V2", "V3", "V6", "V7", "V8", "V10", "V11"):
            with self.subTest(variant=name):
                out = matrix.apply_variant(self.claim, name, None)
                entries, _end, note = matrix.tlv_walk(out)
                self.assertEqual(note, "", "%s broke the chain" % name)
                self.assertTrue(entries)


class PartitionDecoding(unittest.TestCase):
    """awdl_partition reads the same frames back into a belief state."""

    def test_recognises_the_same_frames(self):
        """Both modules agree on what an AWDL action frame is."""
        f = claim_frame()
        self.assertTrue(partition.is_awdl(f))
        self.assertEqual(partition.is_awdl(f), matrix.is_awdl_action(f))

    def test_walk_tlvs_maps_type_to_value(self):
        """The chain becomes a dict, with the first occurrence winning."""
        f = claim_frame(extra=[(7, b"\xaa"), (7, b"\xbb")])
        tlvs = partition.walk_tlvs(f)
        self.assertEqual(set(tlvs), {24, 5, 7})
        self.assertEqual(len(tlvs[24]), 40)
        self.assertEqual(tlvs[7], b"\xaa", "first occurrence must win")

    def test_walk_tlvs_stops_at_an_overrun(self):
        """A declared length past the end stops the walk without raising."""
        f = claim_frame() + bytes([9]) + struct.pack("<H", 4000) + b"\x01"
        self.assertEqual(set(partition.walk_tlvs(f)), {24, 5})

    def test_decode_reads_both_records(self):
        """Version-2 and version-1 fields are read from their own offsets."""
        f = claim_frame(master="0a:0b:0c:0d:0e:0f", counter=1234,
                        distance=2, metric=515, self_metric=520)
        d = partition.decode(f, 1.0, None, -40)
        self.assertIsNotNone(d)
        self.assertEqual(d["root"], "0a:0b:0c:0d:0e:0f")
        self.assertEqual(d["counter"], 1234)
        self.assertEqual(d["distance"], 2)
        self.assertEqual(d["metric"], 515)
        self.assertEqual(d["self_metric"], 520)

    def test_decode_returns_none_without_an_election_record(self):
        """A frame carrying no belief yields None, not an empty dict."""
        self.assertIsNone(
            partition.decode(matrix._mkframe([(7, b"\x01")]), 1.0, None, None))

    def test_u16_and_u32_refuse_to_overrun(self):
        """A field that would run past the end returns None rather than raising."""
        self.assertEqual(partition.u16(b"\x01\x02", 0), 0x0201)
        self.assertIsNone(partition.u16(b"\x01", 0))
        self.assertEqual(partition.u32(b"\x01\x00\x00\x00", 0), 1)
        self.assertIsNone(partition.u32(b"\x01\x00\x00", 0))

    def test_mac_formats_six_bytes(self):
        """Both modules render an address the same way."""
        raw = bytes.fromhex("aabbccddeeff")
        self.assertEqual(partition.mac(raw), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(matrix.mac(raw), partition.mac(raw))


class ChannelSchedule(unittest.TestCase):
    """parse_chanseq implements Stute et al. Eq. 2, and the divisor matters."""

    @staticmethod
    def schedule(chans, step=0, base=0):
        """Build a channel-schedule element value.

        Args:
            chans: the list of channel numbers, one per entry.
            step: the step field, so each entry is held for step+1 windows.
            base: leading padding before the six-byte sub-header.

        Returns:
            The element value as bytes.
        """
        v = bytearray(b"\x00" * base)
        v += bytes([len(chans) - 1, 0, 0, step, 0, 0])
        for c in chans:
            v += bytes([c, 0])
        return bytes(v)

    def test_decodes_channels_and_period(self):
        """The entry count, the channels and the period all come back."""
        period, chans, step = partition.parse_chanseq(
            self.schedule([44, 44, 6, 6]))
        self.assertEqual(chans, [44, 44, 6, 6])
        self.assertEqual(step, 0)
        self.assertEqual(period, 4)

    def test_the_step_multiplies_the_period(self):
        """Each entry is held for step+1 windows, so the period scales.

        Getting this divisor wrong silently misaligns every comparison, which
        is precisely why it is asserted rather than assumed.
        """
        period, chans, step = partition.parse_chanseq(
            self.schedule([44, 6], step=3))
        self.assertEqual(chans, [44, 6])
        self.assertEqual(step, 3)
        self.assertEqual(period, 2 * 4)

    def test_element_four_carries_the_schedule_at_an_offset(self):
        """The same decoder reads element 4's copy from base 33."""
        period, chans, _step = partition.parse_chanseq(
            self.schedule([149], base=33), base=33)
        self.assertEqual(chans, [149])
        self.assertEqual(period, 1)

    def test_a_truncated_schedule_is_refused(self):
        """An entry list that would overrun yields three Nones, not a crash."""
        short = bytes([7, 0, 0, 0, 0, 0]) + b"\x2c\x00"
        self.assertEqual(partition.parse_chanseq(short), (None, None, None))
        self.assertEqual(partition.parse_chanseq(None), (None, None, None))
        self.assertEqual(partition.parse_chanseq(b"\x00"), (None, None, None))


class Radiotap(unittest.TestCase):
    """strip_radiotap must read the header length rather than assume it."""

    @staticmethod
    def wrap(payload, present=0x00000021, tsft=None, rssi=None):
        """Wrap a frame in a radiotap header carrying TSFT and signal.

        Args:
            payload: the 802.11 frame to wrap.
            present: the present-flags word; bit 0 is TSFT, bit 5 is signal.
            tsft: the 64-bit TSF timestamp, written when bit 0 is set.
            rssi: the signed signal in dBm, written when bit 5 is set.

        Returns:
            The radiotap header followed by the payload.
        """
        fields = bytearray()
        if present & 1:
            fields += struct.pack("<Q", tsft or 0)
        if present & (1 << 1):
            fields += b"\x00"
        if present & (1 << 5):
            fields += struct.pack("<b", rssi if rssi is not None else 0)
        ln = 8 + len(fields)
        return struct.pack("<BBHI", 0, 0, ln, present) + bytes(fields) + payload

    def test_recovers_the_frame_tsft_and_signal(self):
        """All three outputs come back from a header the test wrote."""
        f = claim_frame()
        raw = self.wrap(f, present=0x00000021, tsft=1234567890, rssi=-57)
        got, tsft, rssi = partition.strip_radiotap(raw)
        self.assertEqual(got, f)
        self.assertEqual(tsft, 1234567890)
        self.assertEqual(rssi, -57)

    def test_a_variable_length_header_is_read_not_assumed(self):
        """A header with extra present words still yields the right payload."""
        f = claim_frame()
        raw = struct.pack("<BBHII", 0, 0, 12 + 8, 0x80000000, 0x00000000) \
            + b"\x00" * 8 + f
        got, tsft, rssi = partition.strip_radiotap(raw)
        self.assertEqual(got, f)
        self.assertIsNone(tsft)
        self.assertIsNone(rssi)

    def test_a_nonsense_header_is_refused(self):
        """A declared length that cannot be right yields three Nones."""
        self.assertEqual(partition.strip_radiotap(b"\x00\x00"),
                         (None, None, None))
        bad = struct.pack("<BBHI", 0, 0, 9999, 0) + b"\x00" * 4
        self.assertEqual(partition.strip_radiotap(bad), (None, None, None))


class CaptureReaders(unittest.TestCase):
    """The pcap and pcapng readers must recover the packets written to them.

    Both readers return (seconds, packet bytes, link type) triples. The files
    below are assembled field by field so that the readers are tested against
    the formats rather than against another library's idea of them.
    """

    @staticmethod
    def pcap(packets, magic=b"\xd4\xc3\xb2\xa1", linktype=127):
        """Build a classic pcap file.

        Args:
            packets: list of packet byte strings.
            magic: the four magic bytes, selecting endianness and resolution.
            linktype: the link type written into the file header.

        Returns:
            The file as bytes.
        """
        blob = magic + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, linktype)
        for i, p in enumerate(packets):
            blob += struct.pack("<IIII", 1000 + i, 500, len(p), len(p)) + p
        return blob

    @staticmethod
    def pcapng(packets, linktype=127):
        """Build a little-endian pcapng section with one interface.

        Args:
            packets: list of packet byte strings.
            linktype: the link type written into the interface block.

        Returns:
            The file as bytes.
        """
        shb = struct.pack("<IIIHHq", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) \
            + struct.pack("<I", 28)
        idb = struct.pack("<IIHHI", 1, 20, linktype, 0, 65535) \
            + struct.pack("<I", 20)
        out = shb + idb
        for i, p in enumerate(packets):
            pad = (-len(p)) % 4
            body = struct.pack("<IIIII", 0, 0, 1000 + i, len(p), len(p)) \
                + p + b"\x00" * pad
            total = 8 + len(body) + 4
            out += struct.pack("<II", 6, total) + body \
                + struct.pack("<I", total)
        return out

    def test_reads_a_classic_pcap(self):
        """A hand-built little-endian pcap yields its packets in order."""
        packets = [b"\x01\x02\x03", b"\x04" * 40]
        got = partition.read_pcap(self.pcap(packets))
        self.assertEqual([p for _t, p, _lt in got], packets)
        self.assertEqual([lt for _t, _p, lt in got], [127, 127])
        self.assertAlmostEqual(got[0][0], 1000.0005, places=6)

    def test_pcap_nanosecond_magic_scales_the_timestamp(self):
        """The nanosecond magic scales the sub-second field by 1e9, not 1e6."""
        micro = partition.read_pcap(self.pcap([b"\x01"]))
        nano = partition.read_pcap(
            self.pcap([b"\x01"], magic=b"\x4d\x3c\xb2\xa1"))
        self.assertAlmostEqual(micro[0][0], 1000 + 500 / 1e6, places=9)
        self.assertAlmostEqual(nano[0][0], 1000 + 500 / 1e9, places=12)

    def test_pcap_stops_at_a_truncated_record(self):
        """A record claiming more bytes than remain ends the read cleanly."""
        blob = self.pcap([b"\x01\x02"])
        blob += struct.pack("<IIII", 2000, 0, 500, 500) + b"\x03"
        got = partition.read_pcap(blob)
        self.assertEqual([p for _t, p, _lt in got], [b"\x01\x02"])

    def test_reads_a_pcapng(self):
        """A hand-built pcapng section yields its enhanced packet blocks."""
        packets = [b"\xaa" * 16, b"\xbb" * 13]
        got = partition.read_pcapng(self.pcapng(packets))
        self.assertEqual([p for _t, p, _lt in got], packets)
        self.assertEqual([lt for _t, _p, lt in got], [127, 127])

    def test_a_bad_magic_is_refused(self):
        """Neither reader invents packets from a file it does not understand."""
        self.assertIsNone(partition.read_pcap(b"not a pcap at all"))
        self.assertEqual(partition.read_pcapng(b"not a pcapng at all"), [])


if __name__ == "__main__":
    unittest.main()
