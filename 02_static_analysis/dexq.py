"""
Dependency-free dex reader: resolve a name fragment to the classes that own a
matching method or field, and list the type names that match it.

Part of the artefact for the static analysis of com.google.android.mosey
("Mosey"), the Quick Share AirDrop interoperability component.

METHOD
  The file is mapped as bytes and the dex header is read at its fixed offsets:
  string_ids at 0x38/0x3C, type_ids at 0x40/0x44, proto_ids at 0x48/0x4C,
  field_ids at 0x50/0x54 and method_ids at 0x58/0x5C, each a (size, offset)
  pair of little-endian u4. Only the four identifier tables are walked; the
  class definitions, the code items and the map list are never touched.

  Each identifier table is a fixed-stride array of indices into the string and
  type tables, so a lookup is arithmetic rather than parsing:
    method_id_item  8 bytes: class_idx u2, proto_idx u2, name_idx u4
    field_id_item   8 bytes: class_idx u2, type_idx  u2, name_idx u4
    proto_id_item  12 bytes: shorty_idx u4, return_type_idx u4, parameters_off u4
    type_id_item    4 bytes: descriptor_idx u4
  A string_id is an offset to a ULEB128 length followed by MUTF-8 bytes
  terminated by NUL; the length prefix is decoded and then discarded, and the
  bytes up to the NUL are taken, because the ULEB128 value counts UTF-16 code
  units rather than bytes.

  This tool exists alongside verify_static.py because it answers bounded
  absence questions without a decompiler and without androguard in the path.
  If a name is in none of these tables then no method or field of that name is
  referenced anywhere in the file, which is what makes an empty result usable
  as evidence rather than merely as a failed search. It is what establishes
  that READ_CONTACTS, GET_ACCOUNTS and AccountManager appear in no identifier
  table of either analysed build.

REQUIREMENTS
  Python 3.8 or later. Standard library only (struct, sys). No androguard, no
  device, no network. Input is loose .dex files, so extract them from a package
  first:

      unzip -o ../01_corpus/base.apk 'classes*.dex' -d base/

USAGE
      python3 dexq.py <needle> <file1.dex> [file2.dex ...]

  <needle> is matched case-sensitively as a substring of method and field
  names, and case-insensitively as a substring of type descriptors. Example:

      python3 dexq.py AccountManager base/classes*.dex
      python3 dexq.py setNetwork base/classes*.dex

  The protos() helper is not reachable from the command line, because the
  __main__ block sits above its definition in the file. Reach it by import:

      python3 -c "import dexq; [print(s) for s in dexq.protos('base/classes2.dex')]"

  --strings   search the string table alone, and print nothing else. Use this
              for a claim about a string constant: a property-list key such as
              SenderComputerName, a cipher suite name, a refusal message.
  --all       search the identifier tables and the string table together.
              Use this when you do not know which table a name lives in.

  Either flag may appear anywhere on the command line. Without them the scan
  covers the method, field and type tables only, which is the original
  behaviour and the right scope for a claim about code structure.

OUTPUT
  One line per hit on stdout, prefixed METHOD, FIELD, TYPE or STRING, each
  naming the dex file it came from and, for the identifier tables, the owning
  class descriptor. A STRING line also carries the string's index in the
  table, so two hits with the same text can be told apart.

  No output at all means the needle is absent from every table searched in
  every file given, which is the result an absence claim rests on. Give
  --all before concluding that a name is absent from the package, because a
  string constant does not appear in the identifier tables at all.
"""
import struct, sys

class Dex:
    """A read-only view over one .dex file's identifier tables.

    The whole file is held in memory as bytes and the five (size, offset)
    header pairs this tool needs are decoded once in __init__. Resolved
    strings are memoised, since the same string index is reached repeatedly
    through the method, field and type tables.
    """

    def __init__(self, path):
        """Read `path` into memory and decode the identifier table header.

        Arguments:
            path: filesystem path to a .dex file (not an APK; extract the
                classes*.dex entries first).

        Raises:
            OSError: the file cannot be opened or read.
            struct.error: the file is shorter than a dex header, so it is not
                a dex file at all.
        """
        self.b = open(path, "rb").read()
        u = lambda o: struct.unpack_from("<I", self.b, o)[0]
        self.string_ids_size, self.string_ids_off = u(0x38), u(0x3C)
        self.type_ids_size,   self.type_ids_off   = u(0x40), u(0x44)
        self.proto_ids_size,  self.proto_ids_off  = u(0x48), u(0x4C)
        self.field_ids_size,  self.field_ids_off  = u(0x50), u(0x54)
        self.method_ids_size, self.method_ids_off = u(0x58), u(0x5C)
        self._s = {}

    def uleb(self, o):
        """Decode one ULEB128 value starting at byte offset `o`.

        Arguments:
            o: byte offset into the file at which the value starts.

        Returns:
            (value, offset_after) so that the caller can continue reading.

        Raises:
            IndexError: the value runs past the end of the file.
        """
        r = s = 0
        while True:
            byte = self.b[o]; o += 1
            r |= (byte & 0x7f) << s
            if not byte & 0x80: return r, o
            s += 7

    def string(self, i):
        """Return string_ids entry `i` as text, memoising the result.

        The ULEB128 length prefix is decoded and then ignored: it counts UTF-16
        code units, not bytes, so the byte run is taken up to the NUL
        terminator instead. Undecodable bytes are replaced rather than raising,
        because a malformed constant must not abort a whole-table scan.

        Arguments:
            i: index into string_ids.

        Returns:
            The decoded string.

        Raises:
            struct.error: `i` is past the end of the table.
            ValueError: no NUL terminator follows the string data.
        """
        if i in self._s: return self._s[i]
        off = struct.unpack_from("<I", self.b, self.string_ids_off + 4*i)[0]
        n, p = self.uleb(off)
        end = self.b.index(b"\x00", p)
        v = self.b[p:end].decode("utf-8", "replace")
        self._s[i] = v
        return v

    def type_str(self, i):
        """Return type_ids entry `i` as its descriptor, such as "Lbqv;".

        Arguments:
            i: index into type_ids.

        Returns:
            The type descriptor string.

        Raises:
            struct.error: `i` is past the end of the table.
        """
        return self.string(struct.unpack_from("<I", self.b, self.type_ids_off + 4*i)[0])

    def methods(self):
        """Yield (owning class descriptor, method name) for every method_id.

        Every method the file references is here, whether defined in this dex
        or only called from it, which is why an absent name is evidence.

        Yields:
            (class_descriptor, method_name) tuples in table order.
        """
        for i in range(self.method_ids_size):
            c, p, n = struct.unpack_from("<HHI", self.b, self.method_ids_off + 8*i)
            yield self.type_str(c), self.string(n)

    def fields(self):
        """Yield (owning class descriptor, field type, field name) per field_id.

        Yields:
            (class_descriptor, type_descriptor, field_name) tuples in table
            order.
        """
        for i in range(self.field_ids_size):
            c, t, n = struct.unpack_from("<HHI", self.b, self.field_ids_off + 8*i)
            yield self.type_str(c), self.type_str(t), self.string(n)

    def types(self):
        """Return every type descriptor the file references, in table order.

        Returns:
            A list of type descriptor strings.
        """
        return [self.type_str(i) for i in range(self.type_ids_size)]

    def strings(self):
        """Return every entry of the string table, in table order.

        The string table holds far more than the identifier tables do: class,
        method and field names appear here, but so does every string constant
        the code can reference, which is where a property-list key, a cipher
        suite name and a log message all live. An absence claim about a string
        constant has to be made against this table rather than against the
        identifier tables, so it is exposed separately.

        Returns:
            A list of decoded strings, one per string_ids entry.

        Raises:
            Nothing. An entry that cannot be decoded yields replacement
            characters rather than aborting the scan, because a single
            malformed constant must not hide the rest of the table.
        """
        return [self.string(i) for i in range(self.string_ids_size)]

if __name__ == "__main__":
    argv = sys.argv[1:]
    # --strings restricts the scan to the string table, and --all adds the
    # string table to the identifier tables. Both are positional-free so that
    # the argument order stays "needle then files" in every form.
    want_strings = "--strings" in argv or "--all" in argv
    only_strings = "--strings" in argv
    argv = [a for a in argv if a not in ("--strings", "--all")]
    if not argv:
        sys.stderr.write(__doc__)
        sys.exit(2)
    needle = argv[0]
    for path in argv[1:]:
        d = Dex(path)
        if want_strings:
            for i, v in enumerate(d.strings()):
                if needle in v:
                    print("STRING  %-8s [%d] %s"
                          % (path.split('/')[-1], i, v))
        if only_strings:
            continue
        for cls, name in d.methods():
            if needle in name:
                print("METHOD  %-8s %-60s %s" % (path.split('/')[-1], cls, name))
        for cls, typ, name in d.fields():
            if needle in name:
                print("FIELD   %-8s %-60s %s : %s" % (path.split('/')[-1], cls, name, typ))
        for t in d.types():
            # Type descriptors are matched case-insensitively, unlike method
            # and field names above, because a package fragment such as "nsd"
            # appears lowercased inside the descriptor.
            if needle.lower() in t.lower():
                print("TYPE    %-8s %s" % (path.split('/')[-1], t))

def protos(path, needle="/nsd/"):
    """Return full signatures for every referenced method of matching classes.

    Used to distinguish which overload of a platform API a build references,
    which the method name alone cannot answer. It is how the discovery entry
    points were separated between builds: build 27391 references only the
    three-argument NsdManager.discoverServices overload, whereas the later
    build references the DiscoveryRequest and five-argument overloads and adds
    NsdServiceInfo.setNetwork.

    The prototype is assembled from proto_ids: a 12-byte record of shorty_idx,
    return_type_idx and parameters_off. A non-zero parameters_off points at a
    type_list, which is a u4 count followed by that many u2 type indices.

    This function is not reachable from the command line, because the
    __main__ block above is executed before this definition is bound. Import
    the module to call it.

    Arguments:
        path: filesystem path to a .dex file.
        needle: substring matched against the owning class descriptor;
            defaults to "/nsd/", which selects the network service discovery
            classes.

    Returns:
        A sorted list of unique "Lclass;->name(arg types)return type" strings.

    Raises:
        OSError: `path` cannot be read.
        struct.error: `path` is not a dex file.
    """
    d = Dex(path)
    import struct
    out = []
    for i in range(d.method_ids_size):
        c, p, n = struct.unpack_from("<HHI", d.b, d.method_ids_off + 8*i)
        cls = d.type_str(c)
        if needle not in cls: continue
        sh, ret, plist = struct.unpack_from("<III", d.b, d.proto_ids_off + 12*p)
        args = []
        if plist:
            k = struct.unpack_from("<I", d.b, plist)[0]
            for j in range(k):
                args.append(d.type_str(struct.unpack_from("<H", d.b, plist+4+2*j)[0]))
        out.append("%s->%s(%s)%s" % (cls, d.string(n), " ".join(args), d.type_str(ret)))
    return sorted(set(out))
