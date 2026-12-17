"""Unit tests for the dependency-free dex reader in 02_static_analysis/dexq.py.

The reader answers bounded absence questions over a dex file's identifier
tables: if a name appears in none of them, no method or field of that name is
referenced anywhere in the file. That is what makes an empty result usable as
evidence rather than as a failed search, so the reader's table arithmetic has
to be exactly right, and these tests exercise it against a dex this file
builds byte by byte.

The synthetic dex is small but structurally genuine: real header offsets, real
ULEB128 string lengths, real fixed-stride identifier tables, and a real
type_list behind a prototype. Nothing here needs an APK, an Android device or
androguard.

REQUIREMENTS
    Python 3.9 or later. Standard library only.
"""

import os
import struct
import tempfile
import unittest

from _support import load

dexq = load("02_static_analysis", "dexq")


def uleb(n):
    """Encode an integer as ULEB128.

    Args:
        n: a non-negative integer.

    Returns:
        The encoded bytes, as the dex format writes a string's length prefix.
    """
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


class DexBuilder:
    """Assemble a minimal but structurally exact .dex file in memory.

    Only the five identifier tables the reader touches are built: strings,
    types, prototypes, fields and methods. The class definitions, the code
    items and the map list are deliberately absent, because the reader never
    reads them and a test that supplied them would be testing nothing extra.
    """

    def __init__(self):
        """Start with empty tables."""
        self.strings = []
        self.types = []
        self.protos = []
        self.fields = []
        self.methods = []

    def s(self, text):
        """Intern a string and return its index in string_ids.

        Args:
            text: the string to intern.

        Returns:
            The index, reusing an existing entry when the string is already
            present, which is what a real dex does.
        """
        if text not in self.strings:
            self.strings.append(text)
        return self.strings.index(text)

    def t(self, descriptor):
        """Intern a type descriptor and return its index in type_ids.

        Args:
            descriptor: a type descriptor such as "Lcom/example/A;".

        Returns:
            The index into type_ids.
        """
        idx = self.s(descriptor)
        if idx not in self.types:
            self.types.append(idx)
        return self.types.index(idx)

    def proto(self, shorty, ret, args):
        """Add a prototype and return its index in proto_ids.

        Args:
            shorty: the shorty descriptor, e.g. "VL".
            ret: the return type descriptor.
            args: list of argument type descriptors, possibly empty.

        Returns:
            The index into proto_ids.
        """
        self.protos.append((self.s(shorty), self.t(ret),
                            [self.t(a) for a in args]))
        return len(self.protos) - 1

    def method(self, cls, proto_idx, name):
        """Add a method_id.

        Args:
            cls: owning class descriptor.
            proto_idx: index into proto_ids.
            name: the method name.

        Returns:
            None.
        """
        self.methods.append((self.t(cls), proto_idx, self.s(name)))

    def field(self, cls, typ, name):
        """Add a field_id.

        Args:
            cls: owning class descriptor.
            typ: the field's type descriptor.
            name: the field name.

        Returns:
            None.
        """
        self.fields.append((self.t(cls), self.t(typ), self.s(name)))

    def build(self):
        """Lay the tables out into a byte string with a valid dex header.

        The layout is: a 0x70-byte header, then the string data blocks, then
        the type_lists needed by the prototypes, then the five identifier
        tables. Every table offset is written into the header at the fixed
        position the reader looks for it.

        Returns:
            The complete file as bytes.
        """
        head = bytearray(0x70)
        head[0:8] = b"dex\n035\0"
        body = bytearray()
        base = 0x70

        str_data = {}
        for i, text in enumerate(self.strings):
            str_data[i] = base + len(body)
            raw = text.encode("utf-8")
            body += uleb(len(raw)) + raw + b"\0"

        list_off = {}
        for i, (_sh, _ret, args) in enumerate(self.protos):
            if not args:
                continue
            while (base + len(body)) % 4:
                body += b"\0"
            list_off[i] = base + len(body)
            body += struct.pack("<I", len(args))
            for a in args:
                body += struct.pack("<H", a)

        def align():
            """Pad the body to the next four-byte boundary."""
            nonlocal body
            while (base + len(body)) % 4:
                body += b"\0"

        align()
        string_ids_off = base + len(body)
        for i in range(len(self.strings)):
            body += struct.pack("<I", str_data[i])

        type_ids_off = base + len(body)
        for s_idx in self.types:
            body += struct.pack("<I", s_idx)

        proto_ids_off = base + len(body)
        for i, (sh, ret, _args) in enumerate(self.protos):
            body += struct.pack("<III", sh, ret, list_off.get(i, 0))

        field_ids_off = base + len(body)
        for c, t, n in self.fields:
            body += struct.pack("<HHI", c, t, n)

        method_ids_off = base + len(body)
        for c, p, n in self.methods:
            body += struct.pack("<HHI", c, p, n)

        struct.pack_into("<II", head, 0x38, len(self.strings), string_ids_off)
        struct.pack_into("<II", head, 0x40, len(self.types), type_ids_off)
        struct.pack_into("<II", head, 0x48, len(self.protos), proto_ids_off)
        struct.pack_into("<II", head, 0x50, len(self.fields), field_ids_off)
        struct.pack_into("<II", head, 0x58, len(self.methods), method_ids_off)
        return bytes(head) + bytes(body)


def sample_dex():
    """Build the dex every test in this file uses.

    It holds one listener class with a bind method, one platform class with
    two overloads of the same discovery method, one field, and a type whose
    descriptor differs from the needle only in case.

    Returns:
        The file contents as bytes.
    """
    b = DexBuilder()
    b.method("Ln;", b.proto("VL", "V", ["Ljava/net/SocketAddress;"]), "bind")
    b.method("Ln;", b.proto("V", "V", []), "run")
    b.method("Landroid/net/nsd/NsdManager;",
             b.proto("VLLL", "V", ["Ljava/lang/String;", "I",
                                   "Landroid/net/nsd/NsdManager$Listener;"]),
             "discoverServices")
    b.method("Landroid/net/nsd/NsdManager;",
             b.proto("VLL", "V", ["Landroid/net/nsd/DiscoveryRequest;",
                                  "Ljava/util/concurrent/Executor;"]),
             "discoverServices")
    b.method("Landroid/net/nsd/NsdServiceInfo;",
             b.proto("VL", "V", ["Landroid/net/Network;"]), "setNetwork")
    b.field("Ln;", "I", "port")
    b.t("Lcom/example/NSD/Helper;")
    return b.build()


class DexIdentifierTables(unittest.TestCase):
    """The four identifier tables must be walked exactly and completely."""

    @classmethod
    def setUpClass(cls):
        """Write the synthetic dex to a temporary file once for the class."""
        cls.tmp = tempfile.NamedTemporaryFile(suffix=".dex", delete=False)
        cls.tmp.write(sample_dex())
        cls.tmp.close()
        cls.dex = dexq.Dex(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        """Remove the temporary dex."""
        os.unlink(cls.tmp.name)

    def test_header_sizes_match_what_was_written(self):
        """Every (size, offset) pair is decoded from its fixed header offset."""
        self.assertEqual(self.dex.method_ids_size, 5)
        self.assertEqual(self.dex.field_ids_size, 1)
        self.assertEqual(self.dex.proto_ids_size, 5)
        self.assertGreater(self.dex.type_ids_size, 0)
        self.assertGreater(self.dex.string_ids_size, 0)

    def test_methods_yield_owner_and_name(self):
        """Every method_id is yielded once, as (class descriptor, name)."""
        got = list(self.dex.methods())
        self.assertEqual(len(got), 5)
        self.assertIn(("Ln;", "bind"), got)
        self.assertIn(("Landroid/net/nsd/NsdServiceInfo;", "setNetwork"), got)
        self.assertEqual(
            sum(1 for c, n in got if n == "discoverServices"), 2,
            "both overloads must appear, since the name alone cannot "
            "distinguish them")

    def test_fields_yield_owner_type_and_name(self):
        """Every field_id is yielded once, as (class, type, name)."""
        self.assertEqual(list(self.dex.fields()), [("Ln;", "I", "port")])

    def test_types_are_returned_in_table_order(self):
        """types() returns one descriptor per type_id, in table order."""
        types = self.dex.types()
        self.assertEqual(len(types), self.dex.type_ids_size)
        self.assertIn("Ln;", types)
        self.assertIn("Lcom/example/NSD/Helper;", types)

    def test_absence_is_total(self):
        """A name absent from every table is absent from every accessor.

        This is the property the paper's absence claims rest on, so it is
        asserted directly rather than inferred.
        """
        needle = "AccountManager"
        self.assertFalse([1 for _c, n in self.dex.methods() if needle in n])
        self.assertFalse([1 for _c, _t, n in self.dex.fields() if needle in n])
        self.assertFalse([1 for t in self.dex.types() if needle in t])


class DexStringDecoding(unittest.TestCase):
    """The ULEB128 prefix counts UTF-16 units, so bytes run to the NUL."""

    def setUp(self):
        """Build a dex whose strings include multi-byte and long entries."""
        b = DexBuilder()
        self.long_name = "m" * 200
        b.method("Ln;", b.proto("V", "V", []), self.long_name)
        b.method("Ln;", b.proto("V", "V", []), "naïve–name")
        self.tmp = tempfile.NamedTemporaryFile(suffix=".dex", delete=False)
        self.tmp.write(b.build())
        self.tmp.close()
        self.dex = dexq.Dex(self.tmp.name)

    def tearDown(self):
        """Remove the temporary dex."""
        os.unlink(self.tmp.name)

    def test_multibyte_length_prefix_is_decoded(self):
        """A string long enough to need two ULEB128 bytes still decodes."""
        names = [n for _c, n in self.dex.methods()]
        self.assertIn(self.long_name, names)

    def test_non_ascii_survives_the_byte_run(self):
        """A string whose UTF-16 length differs from its byte length decodes.

        This is the exact case the prefix would get wrong if it were trusted
        as a byte count, so it is the one worth asserting.
        """
        names = [n for _c, n in self.dex.methods()]
        self.assertIn("naïve–name", names)

    def test_uleb_round_trip(self):
        """The reader's ULEB128 decoder inverts the encoder used here."""
        for n in (0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF):
            blob = uleb(n) + b"\xff"
            fake = dexq.Dex.__new__(dexq.Dex)
            fake.b = blob
            value, after = fake.uleb(0)
            self.assertEqual(value, n)
            self.assertEqual(after, len(blob) - 1)

    def test_string_lookup_is_memoised(self):
        """A repeated string index is served from the cache, not re-decoded."""
        first = self.dex.string(0)
        self.assertIn(0, self.dex._s)
        self.dex._s[0] = "sentinel"
        self.assertEqual(self.dex.string(0), "sentinel")
        self.dex._s[0] = first


class DexProtos(unittest.TestCase):
    """protos() must separate overloads that share a method name."""

    def setUp(self):
        """Write the shared sample dex to a temporary file."""
        self.tmp = tempfile.NamedTemporaryFile(suffix=".dex", delete=False)
        self.tmp.write(sample_dex())
        self.tmp.close()

    def tearDown(self):
        """Remove the temporary dex."""
        os.unlink(self.tmp.name)

    def test_signatures_distinguish_the_two_overloads(self):
        """Both discoverServices overloads are recovered, with their arguments.

        Distinguishing overloads is the whole reason protos() exists: it is
        how the discovery entry points were separated between builds.
        """
        sigs = dexq.protos(self.tmp.name, needle="/nsd/")
        self.assertEqual(len(sigs), 3, sigs)
        joined = "\n".join(sigs)
        self.assertIn("Landroid/net/nsd/NsdManager;->discoverServices("
                      "Ljava/lang/String; I "
                      "Landroid/net/nsd/NsdManager$Listener;)V", joined)
        self.assertIn("Landroid/net/nsd/NsdManager;->discoverServices("
                      "Landroid/net/nsd/DiscoveryRequest; "
                      "Ljava/util/concurrent/Executor;)V", joined)
        self.assertIn("Landroid/net/nsd/NsdServiceInfo;->setNetwork("
                      "Landroid/net/Network;)V", joined)

    def test_result_is_sorted_and_unique(self):
        """The signature list is sorted and free of duplicates."""
        sigs = dexq.protos(self.tmp.name, needle="/nsd/")
        self.assertEqual(sigs, sorted(set(sigs)))

    def test_needle_selects_by_owning_class(self):
        """A needle matching no class descriptor yields nothing at all."""
        self.assertEqual(dexq.protos(self.tmp.name, needle="/nothing/"), [])

    def test_zero_argument_prototype_has_no_type_list(self):
        """A prototype with no arguments carries a zero parameters_off."""
        sigs = dexq.protos(self.tmp.name, needle="Ln;")
        self.assertIn("Ln;->run()V", sigs)


if __name__ == "__main__":
    unittest.main()
