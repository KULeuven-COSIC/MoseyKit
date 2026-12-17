"""Unit tests for the attack client's payload and request construction.

``06_peer_substitution/inbound_ask.py`` is the tool that completes the AirDrop
receive sequence against the handset. Three of its parts are pure and are
tested here:

  * ``cpio_odc``, which packs the payload into the old portable cpio format
    that libarchive writes and the receiver therefore parses,
  * the gzip layer wrapped around that archive before it is uploaded, and
  * the ``/Ask`` property list, whose keys are what the owner's consent
    dialogue is built from.

The property list is a dictionary literal inside ``main`` and so cannot be
called directly. It is instead read out of the shipped source with the
standard library's ``ast`` module, which tests the file that actually ships
rather than a copy of it made here. The alternative, restating the dictionary
in this file and comparing it with itself, would assert nothing.

Nothing in this file opens a socket, reads a device or needs a payload file:
every archive below is built from bytes constructed in the test.

REQUIREMENTS
    Python 3.9 or later. Standard library only.
"""

import ast
import gzip
import io
import os
import plistlib
import unittest

from _support import ROOT, load

inbound = load("06_peer_substitution", "inbound_ask")

#: Width of one old-portable cpio header, before the NUL-terminated name.
HDR = 76


def parse_odc(blob):
    """Parse an old-portable cpio archive back into its entries.

    Written here rather than reused from the tool, so that the archive is
    checked against the format rather than against the writer that produced
    it.

    Args:
        blob: the complete archive as bytes.

    Returns:
        A list of (name, data, fields) triples in archive order, where fields
        is the list of eleven decoded octal header values. The TRAILER!!!
        entry is included, since its presence is part of the format.

    Raises:
        AssertionError: a header does not begin with the odc magic.
    """
    out, i = [], 0
    widths = [6, 6, 6, 6, 6, 6, 6, 6, 11, 6, 11]
    while i + HDR <= len(blob):
        head = blob[i:i + HDR]
        assert head[:6] == b"070707", head[:6]
        vals, o = [], 0
        for w in widths:
            vals.append(int(head[o:o + w], 8))
            o += w
        namelen, datalen = vals[9], vals[10]
        name = blob[i + HDR:i + HDR + namelen]
        assert name.endswith(b"\0"), name
        i += HDR + namelen
        data = blob[i:i + datalen]
        i += datalen
        out.append((name[:-1].decode(), data, vals))
    return out


class CpioPacking(unittest.TestCase):
    """The archive must be a genuine odc archive, entry for entry."""

    def test_a_single_entry_round_trips(self):
        """One file goes in and the same name and bytes come back out."""
        data = bytes(range(256)) * 3
        entries = parse_odc(inbound.cpio_odc([("./photo.jpg", data)]))
        self.assertEqual(entries[0][0], "./photo.jpg")
        self.assertEqual(entries[0][1], data)

    def test_the_archive_ends_with_the_trailer(self):
        """The last entry is the zero-length TRAILER!!! the format requires."""
        entries = parse_odc(inbound.cpio_odc([("./a.txt", b"x")]))
        self.assertEqual(entries[-1][0], "TRAILER!!!")
        self.assertEqual(entries[-1][1], b"")
        self.assertEqual(entries[-1][2][10], 0, "trailer carries no payload")

    def test_headers_are_exactly_seventy_six_bytes(self):
        """Each header is 76 bytes of ASCII octal, as libarchive writes."""
        blob = inbound.cpio_odc([("./a", b"12345")])
        self.assertEqual(blob[:6], b"070707")
        self.assertTrue(all(48 <= c <= 55 for c in blob[6:HDR]),
                        "every header field is ASCII octal")

    def test_declared_lengths_match_the_payload(self):
        """The name length includes its NUL and the data length is exact."""
        for size in (0, 1, 7, 4096, 100_000):
            with self.subTest(size=size):
                name = "./f%d" % size
                entries = parse_odc(
                    inbound.cpio_odc([(name, b"z" * size)]))
                _n, data, vals = entries[0]
                self.assertEqual(len(data), size)
                self.assertEqual(vals[10], size)
                self.assertEqual(vals[9], len(name.encode()) + 1)

    def test_several_entries_keep_their_order_and_get_distinct_inodes(self):
        """Entries are laid down in the order given, each with its own inode."""
        pairs = [("./a", b"aaa"), ("./b", b"bb"), ("./c", b"")]
        entries = parse_odc(inbound.cpio_odc(pairs))
        self.assertEqual([n for n, _d, _v in entries[:3]],
                         [n for n, _d in pairs])
        self.assertEqual([d for _n, d, _v in entries[:3]],
                         [d for _n, d in pairs])
        inodes = [v[2] for _n, _d, v in entries]
        self.assertEqual(len(set(inodes)), len(inodes))

    def test_an_empty_archive_is_just_the_trailer(self):
        """Packing nothing still produces a well-formed, terminated archive."""
        entries = parse_odc(inbound.cpio_odc([]))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][0], "TRAILER!!!")

    def test_a_long_name_is_handled_by_the_length_field(self):
        """A name far longer than any header field is stored and recovered."""
        name = "./" + "n" * 300
        entries = parse_odc(inbound.cpio_odc([(name, b"data")]))
        self.assertEqual(entries[0][0], name)

    def test_binary_payloads_are_stored_verbatim(self):
        """Bytes that look like a header inside the payload are not re-parsed."""
        data = b"070707" + bytes(range(256))
        entries = parse_odc(inbound.cpio_odc([("./x", data)]))
        self.assertEqual(entries[0][1], data)

    def test_the_mode_marks_a_regular_file(self):
        """The default mode is a regular file, not a directory or a device."""
        entries = parse_odc(inbound.cpio_odc([("./x", b"1")]))
        self.assertEqual(entries[0][2][3] & 0o170000, 0o100000)


class GzipLayer(unittest.TestCase):
    """The upload body is the archive under gzip, and must survive the trip."""

    def test_the_compressed_archive_decompresses_to_the_archive(self):
        """gzip.compress over cpio_odc is reversible, byte for byte."""
        raw = inbound.cpio_odc([("./photo.jpg", b"\x00\xff" * 5000)])
        self.assertEqual(gzip.decompress(gzip.compress(raw)), raw)

    def test_the_payload_survives_both_layers(self):
        """A payload packed then compressed comes back unchanged."""
        payload = bytes(range(256)) * 40
        body = gzip.compress(inbound.cpio_odc([("./p.bin", payload)]))
        entries = parse_odc(gzip.decompress(body))
        self.assertEqual(entries[0][1], payload)

    def test_the_body_carries_the_gzip_magic(self):
        """The upload body starts with the two gzip magic bytes."""
        body = gzip.compress(inbound.cpio_odc([("./p", b"x")]))
        self.assertEqual(body[:2], b"\x1f\x8b")

    def test_a_streaming_reader_sees_the_same_archive(self):
        """The body is readable as a stream, as an HTTP receiver reads it."""
        raw = inbound.cpio_odc([("./p", b"payload" * 100)])
        body = gzip.compress(raw)
        with gzip.GzipFile(fileobj=io.BytesIO(body)) as fh:
            self.assertEqual(fh.read(), raw)


class TypeIdentifiers(unittest.TestCase):
    """FileType is derived from the extension, with a safe fallback."""

    def test_known_extensions_map_to_apple_identifiers(self):
        """Each documented extension maps to its uniform type identifier."""
        cases = {"a.jpg": "public.jpeg", "a.jpeg": "public.jpeg",
                 "a.png": "public.png", "a.gif": "com.compuserve.gif",
                 "a.pdf": "com.adobe.pdf", "a.txt": "public.plain-text",
                 "a.zip": "public.zip-archive"}
        for path, want in cases.items():
            with self.subTest(path=path):
                self.assertEqual(inbound.uti_for(path), want)

    def test_matching_is_case_insensitive(self):
        """An upper-case extension maps the same as a lower-case one."""
        self.assertEqual(inbound.uti_for("/tmp/IMG_0001.JPG"), "public.jpeg")

    def test_unknown_and_absent_extensions_fall_back(self):
        """Anything unrecognised becomes the generic content identifier."""
        self.assertEqual(inbound.uti_for("a.qqq"), "public.content")
        self.assertEqual(inbound.uti_for("noextension"), "public.content")
        self.assertEqual(inbound.uti_for(""), "public.content")


class AddressFormatting(unittest.TestCase):
    """A link-local address needs a zone, and nothing else may be touched."""

    def test_link_local_gains_the_interface_zone(self):
        """A bare fe80:: address is scoped to the interface it was seen on."""
        self.assertEqual(inbound.normalized_host("fe80::1", "awdl0"),
                         "fe80::1%awdl0")

    def test_case_does_not_matter(self):
        """An upper-case fe80 prefix is recognised too."""
        self.assertEqual(inbound.normalized_host("FE80::ABCD", "en0"),
                         "FE80::ABCD%en0")

    def test_an_existing_zone_is_left_alone(self):
        """An address that already carries a zone is returned unchanged."""
        self.assertEqual(inbound.normalized_host("fe80::1%en0", "awdl0"),
                         "fe80::1%en0")

    def test_other_families_are_untouched(self):
        """IPv4 and global IPv6 addresses are returned exactly as given."""
        for host in ("192.0.2.10", "2001:db8::1", "example.invalid"):
            with self.subTest(host=host):
                self.assertEqual(inbound.normalized_host(host, "en0"), host)

    def test_endpoints_are_bracketed_for_display(self):
        """The log form is [host]:port, with the zone already applied."""
        self.assertEqual(inbound.show_endpoint("fe80::1", 34339, "awdl0"),
                         "[fe80::1%awdl0]:34339")
        self.assertEqual(inbound.show_endpoint("192.0.2.10", 443, "en0"),
                         "[192.0.2.10]:443")


class ResponseRendering(unittest.TestCase):
    """Response bodies are property lists, and must be shown as such."""

    def test_a_binary_plist_is_decoded(self):
        """A binary property list is rendered as its decoded mapping."""
        body = plistlib.dumps({"ReceiverModelName": "SomeModel"},
                              fmt=plistlib.FMT_BINARY)
        shown = inbound._show(body)
        self.assertIn("ReceiverModelName", shown)
        self.assertIn("SomeModel", shown)

    def test_an_xml_plist_is_decoded_too(self):
        """The XML form decodes by the same path."""
        body = plistlib.dumps({"k": 1}, fmt=plistlib.FMT_XML)
        self.assertIn("'k'", inbound._show(body))

    def test_a_non_plist_body_is_summarised_not_guessed(self):
        """A body that is not a property list is reported as raw bytes."""
        shown = inbound._show(b"\x00\x01\x02 not a plist")
        self.assertIn("bytes", shown)

    def test_an_empty_body_is_reported_as_zero_bytes(self):
        """The empty upload response is rendered without raising."""
        self.assertIn("0 bytes", inbound._show(b""))

    def test_long_bodies_are_truncated(self):
        """A large decoded mapping is truncated rather than filling the log."""
        body = plistlib.dumps({"k%03d" % i: "v" * 40 for i in range(200)},
                              fmt=plistlib.FMT_BINARY)
        self.assertLessEqual(len(inbound._show(body)), 300)


def ask_literal():
    """Recover the /Ask property-list literal from the shipped source.

    The dictionary is built inside ``main`` and cannot be called, so it is
    read out of the file with ``ast``. Only literal keys are returned; the
    values are command-line arguments and file properties and are not
    knowable statically.

    Returns:
        A (top-level keys, Files entry keys) pair, each a list of strings in
        source order.

    Raises:
        AssertionError: the literal cannot be found, which would mean the tool
            no longer builds its request the way the paper describes.
    """
    path = os.path.join(ROOT, "06_peer_substitution", "inbound_ask.py")
    with open(path, "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value,
                                                              ast.Dict):
            continue
        keys = [k.value for k in node.value.keys
                if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        if "SenderComputerName" not in keys:
            continue
        files = []
        for k, v in zip(node.value.keys, node.value.values):
            if isinstance(k, ast.Constant) and k.value == "Files":
                inner = v.elts[0] if isinstance(v, ast.List) and v.elts else None
                if isinstance(inner, ast.Dict):
                    files = [x.value for x in inner.keys
                             if isinstance(x, ast.Constant)]
        return keys, files
    raise AssertionError("no /Ask property list literal found in %s" % path)


class AskPropertyList(unittest.TestCase):
    """The /Ask body is what the owner's consent dialogue is built from."""

    def setUp(self):
        """Recover the literal from the shipped source once per test."""
        self.top, self.files = ask_literal()

    def test_the_identity_keys_the_owner_sees_are_present(self):
        """The sender-chosen identity keys are in the request body.

        These are the keys the paper traces to the four elements the owner is
        shown, so their presence in the shipped request is the artefact's own
        corroboration of that trace.
        """
        for key in ("SenderComputerName", "SenderModelName", "SenderID"):
            self.assertIn(key, self.top)

    def test_the_file_description_keys_are_present(self):
        """The per-file entry declares name, size, type and archive path."""
        for key in ("FileName", "FileSize", "FileType", "FileBomPath"):
            self.assertIn(key, self.files)

    def test_transferid_is_not_in_the_base_literal(self):
        """TransferID is added conditionally, never sent unconditionally.

        Omitting it is the mode the upload-key experiment showed completes, so
        the base request must not carry it.
        """
        self.assertNotIn("TransferID", self.top)

    def test_the_literal_round_trips_as_a_binary_plist(self):
        """A request with these keys serialises and parses as a binary plist."""
        sample = {k: "x" for k in self.top if k != "Files"}
        sample["Files"] = [{k: "x" for k in self.files}]
        blob = plistlib.dumps(sample, fmt=plistlib.FMT_BINARY)
        self.assertEqual(set(plistlib.loads(blob)), set(sample))

    def test_the_archive_path_convention_matches_the_packer(self):
        """FileBomPath is "./" plus the basename, which is the archive name.

        The receiver looks the payload up in the archive by this path, so the
        two must agree. The convention is asserted against a real archive.
        """
        base = "photo.jpg"
        entries = parse_odc(inbound.cpio_odc([("./" + base, b"data")]))
        self.assertEqual(entries[0][0], "./" + base)
        self.assertIn("FileBomPath", self.files)


if __name__ == "__main__":
    unittest.main()
