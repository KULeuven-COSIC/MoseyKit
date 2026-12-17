"""Unit tests for the mDNS record parser in 07_apple_comparison/apple_watch.py.

The paper's Apple control rests on one classification: of the AirDrop-related
mDNS traffic the Apple device produced on the ordinary network, every packet
was a query and none was an announcement. That classification is made by
``parse_dns`` from the QR bit of the DNS header, and by the record types it
decodes, not by looking for printable text in the datagram. If either were
wrong the control would be worthless, so both are tested here against
datagrams this file assembles byte by byte.

``read_name`` is tested alongside it, because a compression pointer that was
followed incorrectly, or a pointer loop that was followed forever, would
change what the listener recorded during a five-minute capture.

No socket is opened and no multicast group is joined by anything in this file.

REQUIREMENTS
    Python 3.9 or later. Standard library only.
"""

import socket
import struct
import unittest

from _support import load

watch = load("07_apple_comparison", "apple_watch")


def labels(*parts):
    """Encode a sequence of DNS labels, terminated by the root label.

    Args:
        *parts: the labels, as strings.

    Returns:
        The wire encoding: each label length-prefixed, then a zero byte.
    """
    out = b""
    for p in parts:
        raw = p.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def message(is_response, questions=(), answers=(), authority=(),
            additional=()):
    """Assemble one DNS message.

    Args:
        is_response: True to set the QR bit, which marks an announcement.
        questions: list of (encoded name, type) pairs.
        answers: list of (encoded name, type, rdata) triples.
        authority: further records, placed in the authority section.
        additional: further records, placed in the additional section.

    Returns:
        The complete datagram as bytes.
    """
    flags = 0x8400 if is_response else 0x0000
    body = b""
    for name, qtype in questions:
        body += name + struct.pack(">HH", qtype, 1)
    for section in (answers, authority, additional):
        for name, rtype, rdata in section:
            body += name + struct.pack(">HHIH", rtype, 1, 120, len(rdata))
            body += rdata
    head = struct.pack(">HHHHHH", 0x1234, flags, len(questions), len(answers),
                       len(authority), len(additional))
    return head + body


class NameDecoding(unittest.TestCase):
    """read_name must follow pointers correctly and bound the following."""

    def test_reads_a_plain_name(self):
        """A name with no pointer decodes and reports where it ended."""
        buf = labels("_airdrop", "_tcp", "local") + b"\xff\xff"
        name, end = watch.read_name(buf, 0)
        self.assertEqual(name, "_airdrop._tcp.local")
        self.assertEqual(end, len(buf) - 2)

    def test_follows_a_compression_pointer(self):
        """A pointer expands to the earlier name it refers to."""
        base = labels("_airdrop", "_tcp", "local")
        buf = base + b"\x04host" + struct.pack(">H", 0xC000)
        name, end = watch.read_name(buf, len(base))
        self.assertEqual(name, "host._airdrop._tcp.local")
        self.assertEqual(end, len(buf),
                         "parsing must resume after the pointer, not after "
                         "the name it expands to")

    def test_resumes_after_the_pointer_not_after_the_target(self):
        """The returned offset points at the field following the pointer."""
        base = labels("local")
        buf = base + b"\x01a" + struct.pack(">H", 0xC000) + b"\xde\xad"
        _name, end = watch.read_name(buf, len(base))
        self.assertEqual(buf[end:], b"\xde\xad")

    def test_a_pointer_loop_terminates(self):
        """A self-referential pointer is bounded rather than followed forever.

        A malformed or hostile packet containing a loop must not end a
        five-minute measurement, so the depth bound is asserted directly.
        """
        buf = struct.pack(">H", 0xC000)
        name, end = watch.read_name(buf, 0)
        self.assertIsInstance(name, str)
        self.assertEqual(end, 2)

    def test_a_mutual_pointer_loop_terminates(self):
        """Two pointers referring to each other also terminate."""
        buf = struct.pack(">H", 0xC002) + struct.pack(">H", 0xC000)
        name, _end = watch.read_name(buf, 0)
        self.assertIsInstance(name, str)

    def test_a_truncated_name_yields_what_was_decoded(self):
        """A name that runs off the end returns the part that parsed."""
        buf = b"\x08_airdrop\x04_tc"
        name, _end = watch.read_name(buf, 0)
        self.assertTrue(name.startswith("_airdrop"))

    def test_undecodable_bytes_are_replaced_not_raised(self):
        """A label that is not valid UTF-8 decodes with replacement."""
        buf = b"\x03\xff\xfe\xfd\x00"
        name, _end = watch.read_name(buf, 0)
        self.assertIsInstance(name, str)


class HeaderClassification(unittest.TestCase):
    """The QR bit is what separates an announcement from a query."""

    def test_a_query_is_not_a_response(self):
        """A packet asking who offers the service reports is_response False."""
        msg = message(False, questions=[(labels("_airdrop", "_tcp", "local"),
                                         12)])
        is_resp, questions, answers = watch.parse_dns(msg)
        self.assertFalse(is_resp)
        self.assertEqual(len(questions), 1)
        self.assertEqual(answers, [])
        self.assertEqual(questions[0]["name"], "_airdrop._tcp.local")

    def test_an_announcement_is_a_response(self):
        """A packet publishing the service reports is_response True."""
        rec = (labels("host", "_airdrop", "_tcp", "local"), 12,
               labels("instance", "_airdrop", "_tcp", "local"))
        is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertTrue(is_resp)
        self.assertEqual(len(answers), 1)

    def test_a_short_buffer_returns_none(self):
        """Anything shorter than a DNS header is refused rather than parsed."""
        self.assertIsNone(watch.parse_dns(b""))
        self.assertIsNone(watch.parse_dns(b"\x00" * 11))

    def test_the_three_record_sections_are_decoded_together(self):
        """Answer, authority and additional records are all counted.

        A record announcing the service counts wherever it appears, so a
        parser that read only the answer section would undercount.
        """
        rec = (labels("x", "local"), 16, b"\x03k=v")
        msg = message(True, answers=[rec], authority=[rec], additional=[rec])
        _is_resp, _q, answers = watch.parse_dns(msg)
        self.assertEqual(len(answers), 3)


class RecordDecoding(unittest.TestCase):
    """Each record type must yield the fields the measurement depends on."""

    def test_srv_yields_the_port_and_target(self):
        """SRV is the decisive record: it publishes a reachable port."""
        target = labels("host", "local")
        rdata = struct.pack(">HHH", 0, 0, 34567) + target
        rec = (labels("instance", "_airdrop", "_tcp", "local"), 33, rdata)
        _is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertEqual(answers[0]["type"], watch.TYPE.get(33, "33"))
        self.assertEqual(answers[0]["port"], 34567)
        self.assertEqual(answers[0]["target"], "host.local")

    def test_a_record_yields_an_ipv4_address(self):
        """An A record's four bytes become a dotted quad."""
        rdata = socket.inet_aton("192.0.2.10")
        rec = (labels("host", "local"), 1, rdata)
        _is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertEqual(answers[0]["addr"], "192.0.2.10")

    def test_aaaa_yields_an_ipv6_address(self):
        """An AAAA record's sixteen bytes become an IPv6 address."""
        raw = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
        rec = (labels("host", "local"), 28, raw)
        _is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertEqual(answers[0]["addr"], "2001:db8::1")

    def test_ptr_yields_the_instance_name(self):
        """A PTR record names the service instance it points at."""
        rdata = labels("MyInstance", "_airdrop", "_tcp", "local")
        rec = (labels("_airdrop", "_tcp", "local"), 12, rdata)
        _is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertEqual(answers[0]["target"],
                         "MyInstance._airdrop._tcp.local")

    def test_txt_yields_its_strings(self):
        """A TXT record's length-prefixed strings are split out."""
        rdata = b"\x05key=1" + b"\x07other=2"
        rec = (labels("x", "local"), 16, rdata)
        _is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertEqual(answers[0]["txt"], ["key=1", "other=2"])

    def test_txt_is_capped_to_bound_the_record(self):
        """A TXT record with many strings is truncated to the first twelve."""
        rdata = b"".join(b"\x03k=%d" % (i % 10) for i in range(40))
        rec = (labels("x", "local"), 16, rdata)
        _is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertEqual(len(answers[0]["txt"]), 12)

    def test_an_unhandled_type_still_records_name_and_type(self):
        """NSEC and friends are recorded without payload fields, not dropped."""
        rec = (labels("x", "local"), 47, b"\x00\x05\x00\x01\x02\x03\x04")
        _is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertEqual(len(answers), 1)
        self.assertIn("name", answers[0])
        self.assertIn("type", answers[0])
        self.assertNotIn("port", answers[0])
        self.assertNotIn("addr", answers[0])

    def test_a_short_srv_is_not_decoded_as_one(self):
        """An SRV record too short to hold a port yields no port field."""
        rec = (labels("x", "local"), 33, b"\x00\x00")
        _is_resp, _q, answers = watch.parse_dns(message(True, answers=[rec]))
        self.assertNotIn("port", answers[0])

    def test_a_malformed_record_ends_the_parse_without_raising(self):
        """A truncated record returns what was decoded, not an exception.

        One malformed packet on a busy network must not end a five-minute
        run, so this is asserted rather than assumed.
        """
        good = (labels("x", "local"), 16, b"\x03k=v")
        msg = message(True, answers=[good])
        truncated = msg[:-2]
        out = watch.parse_dns(truncated)
        self.assertIsNotNone(out)
        _is_resp, _q, answers = out
        self.assertIsInstance(answers, list)

    def test_a_declared_count_larger_than_the_body_is_survived(self):
        """A header claiming more records than the body holds does not raise."""
        msg = bytearray(message(True, answers=[(labels("x", "local"), 16,
                                                b"\x03k=v")]))
        struct.pack_into(">H", msg, 6, 9)
        out = watch.parse_dns(bytes(msg))
        self.assertIsNotNone(out)


class ClassificationEndToEnd(unittest.TestCase):
    """The control's headline classification, over a synthetic capture."""

    def test_queries_and_announcements_are_counted_apart(self):
        """A mixed capture is split into asks and announcements by the QR bit.

        This is the shape of the count the paper reports for the Apple
        control: every AirDrop packet an ask, none an announcement.
        """
        service = labels("_airdrop", "_tcp", "local")
        srv = struct.pack(">HHH", 0, 0, 8770) + labels("host", "local")
        packets = [message(False, questions=[(service, 12)]) for _ in range(7)]
        packets.append(message(True, answers=[(service, 33, srv)]))
        asks = announcements = srv_records = 0
        for p in packets:
            is_resp, questions, answers = watch.parse_dns(p)
            if is_resp:
                announcements += 1
                srv_records += sum(1 for a in answers if "port" in a)
            else:
                asks += len(questions)
        self.assertEqual(asks, 7)
        self.assertEqual(announcements, 1)
        self.assertEqual(srv_records, 1)

    def test_an_all_query_capture_yields_no_announcement(self):
        """A capture of queries only classifies as zero announcements."""
        service = labels("_airdrop", "_tcp", "local")
        packets = [message(False, questions=[(service, 12)]) for _ in range(110)]
        results = [watch.parse_dns(p) for p in packets]
        self.assertEqual(sum(1 for is_resp, _q, _a in results if is_resp), 0)
        self.assertEqual(sum(len(q) for _r, q, _a in results), 110)


if __name__ == "__main__":
    unittest.main()
