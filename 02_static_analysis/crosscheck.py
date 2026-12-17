#!/usr/bin/env python3
"""
Cross-check the Capstone instruction index against an independent decoder.

Part of the artefact for the static analysis of com.google.android.mosey
("Mosey"). Every native finding in the paper rests on a linear disassembly of
one stripped AArch64 library, so the disassembler itself is a dependency of
the result. This script audits it by decoding the same bytes with a second,
unrelated implementation and comparing the two, instruction by instruction.

METHOD
  Two address-to-mnemonic maps are built and intersected. The first is read
  from index.jsonl, written by index_native.py, one JSON object per decoded
  instruction with keys "a" (address) and "m" (mnemonic). The second is parsed
  out of an llvm-objdump listing with the regular expression

      ^\\s*([0-9a-f]+):\\s+([a-z][a-z0-9.]*)

  which takes the hexadecimal address before the colon and the first token
  after it. That token is only the mnemonic if the listing carries no raw
  instruction bytes, so llvm-objdump MUST be run with --no-show-raw-insn.
  Without it the four raw bytes sit where the mnemonic is expected, and any
  byte word beginning with a to f is captured as a mnemonic instead, which
  silently drives the agreement figure down rather than raising an error.

  Only addresses present in both maps are compared, so a difference in section
  coverage between the two runs lowers the "addresses in both" count rather
  than being counted as disagreement. Comparison is on the mnemonic alone and
  not on operand text, because the two projects spell operands differently
  (register aliases, immediate radix, shift syntax) while meaning the same
  thing; the mnemonic is the part where a genuine decode difference shows.

  The residual disagreements in this binary are names for ARM hint-space
  encodings, which the two projects render under different mnemonics for the
  same encoding. Any disagreement outside that class is a signal to read the
  instruction at that address by hand.

REQUIREMENTS
  Python 3.8 or later, standard library only (json, re, sys, collections).
  llvm-objdump must be on PATH to produce the listing. The system objdump is
  frequently built without an AArch64 target, which is why llvm-objdump is
  named specifically.

USAGE
  Produce the two inputs, then compare them:

      python3 index_native.py ../01_corpus/libmosey_daemon_ffi.so
      llvm-objdump -d --section=.text --no-show-raw-insn \\
          ../01_corpus/libmosey_daemon_ffi.so > objdump.txt
      python3 crosscheck.py objdump.txt index.jsonl

  Both arguments are required positionally, in that order: the objdump listing
  first, the Capstone index second. Neither has a default, and neither is a
  corpus file: both are produced in the working directory by the two commands
  above, so the invocation shown works unchanged from this directory. Give
  explicit paths only when those outputs were written elsewhere. Running with
  fewer than two arguments raises IndexError rather than printing usage.

OUTPUT
  Five lines on stdout: the instruction count each decoder produced, how many
  addresses both cover, the number and percentage of those on which the two
  mnemonics are equal, and then up to twelve of the most frequent
  (capstone mnemonic, objdump mnemonic) disagreement pairs with their counts.
  The paper's claim is the shape of this output: agreement on ordinary
  instructions, with the remaining differences being names for ARM hint
  encodings.
"""
import json, re, sys, collections
obj, idx = sys.argv[1], sys.argv[2]
cs = {}
for l in open(idx):
    d = json.loads(l); cs[d["a"]] = d["m"]
od = {}
# Requires --no-show-raw-insn: with raw bytes present the first token after
# the colon is the encoding, not the mnemonic. See the module docstring.
pat = re.compile(r"^\s*([0-9a-f]+):\s+([a-z][a-z0-9.]*)")
for l in open(obj):
    m = pat.match(l)
    if m: od[int(m.group(1), 16)] = m.group(2)
# Only shared addresses are compared, so unequal section coverage shows up as
# a smaller intersection rather than as spurious disagreement.
both = set(cs) & set(od)
agree = sum(1 for a in both if cs[a] == od[a])
print("capstone   %d instructions" % len(cs))
print("objdump    %d instructions" % len(od))
print("addresses in both %d" % len(both))
print("mnemonic agreement %d of %d, %.4f%%" % (agree, len(both), 100.0*agree/max(1,len(both))))
dis = collections.Counter((cs[a], od[a]) for a in both if cs[a] != od[a])
for (a, b), n in dis.most_common(12):
    print("   capstone %-10s objdump %-10s  x%d" % (a, b, n))
