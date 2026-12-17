#!/usr/bin/env python3
"""
Index every instruction in the stripped AArch64 Rust library and recover its
function boundaries from the unwind tables.

Part of the artefact for the static analysis of com.google.android.mosey
("Mosey"). The library is libmosey_daemon_ffi.so, which implements the
peer-to-peer link and creates the mosey0 interface. It is stripped: it carries
no symbol table, so function boundaries cannot be read off .symtab and have to
be recovered some other way.

METHOD
  pyelftools opens the ELF and the section headers give .text its virtual
  address and size. The executable bytes of that one section are then handed
  to Capstone in CS_ARCH_ARM64 / CS_MODE_LITTLE_ENDIAN and decoded linearly
  from the section's load address, so that every instruction record carries
  its virtual address rather than a file offset. Detail mode is off, since
  only the mnemonic and the operand text are indexed; awdl_tools.py turns
  detail on when operands have to be resolved.

  Function boundaries come from the unwind tables. get_dwarf_info()
  .EH_CFI_entries() walks .eh_frame, and each FDE (frame description entry)
  carries an initial_location and an address_range, which is one function's
  start address and length. FDEs whose initial_location falls outside .text
  are discarded, so that entries describing other sections are not counted.
  One FDE is one function the compiler emitted unwind data for, which on a
  Rust build is close to every function that can be unwound through but is not
  a guarantee of completeness: the coverage figure printed below is what says
  how much of .text the recovered boundaries actually account for.

  AArch64 is fixed-width, so .text holds exactly size/4 instruction slots. The
  difference between that slot count and the number of instructions Capstone
  returned is the count of encodings Capstone refused, which is printed
  explicitly rather than silently ignored: linear sweep over a section that
  also holds literal pools and jump tables will always refuse some slots, and
  a large refusal count is a signal that the section boundaries were read
  wrongly.

REQUIREMENTS
  Python 3.8 or later, capstone and pyelftools:

      python3 -m pip install capstone pyelftools

  No device, no root and no network. The library must have been captured
  beforehand by ../01_corpus/pull_build.sh.

USAGE
      python3 index_native.py [path/to/libmosey_daemon_ffi.so]

  The argument defaults to ../01_corpus/libmosey_daemon_ffi.so, which is where
  pull_build.sh leaves the library, so from this directory the usual
  invocation takes no argument at all:

      python3 index_native.py
      python3 index_native.py ../01_corpus/build_27391_20260819-101500/libmosey_daemon_ffi.so

  Change the argument only to point at a differently named or separately
  archived copy of the library.

OUTPUT
  A short summary on stdout: the file name, its size in bytes and its SHA-256,
  the .text address and size, the FDE-derived function count and the fraction
  of .text those functions cover, the decoded instruction count, the slot
  count and the number of refused slots, the number of distinct mnemonics and
  the ten most frequent. The library analysed in the paper is 2,612,056 bytes
  with SHA-256 7de30b96a0a413eb6348860e76fb2032edf7f350658857bea3c2862b666dd9e7,
  so a differing hash means a different capture is being indexed.

  Two files are written into the current working directory:
    index.jsonl    one JSON record per decoded instruction, {"a": address,
                   "m": mnemonic, "o": operand text}, in address order. This is
                   the file crosscheck.py compares against llvm-objdump.
    functions.tsv  one row per FDE inside .text, columns addr and bytes.
"""
import json, sys, hashlib
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE, CIE

path = sys.argv[1] if len(sys.argv) > 1 else "../01_corpus/libmosey_daemon_ffi.so"
raw = open(path, "rb").read()
print("file      %s" % path)
print("bytes     %d" % len(raw))
print("sha256    %s" % hashlib.sha256(raw).hexdigest())

with open(path, "rb") as fh:
    elf = ELFFile(fh)
    text = elf.get_section_by_name(".text")
    data, base, size = text.data(), text["sh_addr"], text["sh_size"]
    print("text      addr 0x%x  size %d bytes" % (base, size))

    # ---- unwind tables give one FDE per function with unwind data ----
    # A stripped binary has no symbol table, so .eh_frame is the only source of
    # function boundaries left. Entries outside .text are dropped, and a
    # missing or unreadable .eh_frame is reported rather than fatal, because
    # the instruction index below does not depend on it.
    fns = []
    try:
        eh = elf.get_dwarf_info().EH_CFI_entries()
        for e in eh:
            if isinstance(e, FDE):
                a = e.header["initial_location"]
                n = e.header["address_range"]
                if base <= a < base + size:
                    fns.append((a, n))
    except Exception as ex:
        print("unwind    unavailable: %s" % ex)
    fns.sort()
    print("functions %d from .eh_frame FDEs inside .text" % len(fns))
    if fns:
        cov = sum(n for _, n in fns)
        print("coverage  %d of %d text bytes, %.1f%%" % (cov, size, 100.0*cov/size))

# ---- disassemble the whole section ----
md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
md.detail = False
n_ins = 0
mnem = {}
with open("index.jsonl", "w") as out:
    for ins in md.disasm(data, base):
        n_ins += 1
        mnem[ins.mnemonic] = mnem.get(ins.mnemonic, 0) + 1
        out.write('{"a":%d,"m":"%s","o":"%s"}\n' % (ins.address, ins.mnemonic, ins.op_str))
# AArch64 is fixed-width, so the slot count is exact and the shortfall against
# it is the number of encodings Capstone would not decode.
slots = size // 4
print("decoded   %d instructions" % n_ins)
print("slots     %d fixed-width 4-byte slots in .text" % slots)
print("undecoded %d slots capstone refused" % (slots - n_ins))
print("distinct mnemonics %d" % len(mnem))
print("top 10   %s" % ", ".join("%s %d" % kv for kv in sorted(mnem.items(), key=lambda x:-x[1])[:10]))

with open("functions.tsv", "w") as out:
    out.write("addr\tbytes\n")
    for a, n in fns:
        out.write("0x%x\t%d\n" % (a, n))
