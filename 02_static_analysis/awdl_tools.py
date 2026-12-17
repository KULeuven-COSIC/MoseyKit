#!/usr/bin/env python3
"""
Analysis helpers for libmosey_daemon_ffi.so, the stripped AArch64 Rust library
that implements the peer-to-peer link of com.google.android.mosey ("Mosey").

Subcommands
-----------
  build   <binary>                       build or refresh the instruction cache
  xstr    <binary> <fragment> [win]      disassemble around references to a string
  func    <binary> <addr> [max]          disassemble the function containing addr
  callers <binary> <addr>                find branch sites targeting addr
  imm     <binary> <value>               find instructions carrying an immediate

This is rust_xref.py extended with what repeated analysis of one binary needs:
a cached instruction index, function-boundary recovery, reverse cross-
references from an address, and immediate-constant search. Running it with
fewer than two arguments prints this text.

METHOD
  pyelftools loads every non-empty section with its virtual address, and
  Capstone decodes .text in full in CS_ARCH_ARM64 / CS_MODE_LITTLE_ENDIAN with
  detail mode on. Each instruction becomes a tuple
  (address, mnemonic, operand text, branch target, immediate, register tuple),
  and an address-to-row-number map is built alongside it, so that an address
  can be turned into a position in the listing in constant time.

  The decode is pickled to disk because .text of this library holds roughly
  357k instructions and decoding it takes long enough that re-doing it for
  every query dominates the work. NOTE: the cache file name is a constant and
  is not keyed by the binary, so a second binary analysed in the same
  environment will silently reuse the first one's cache. Run the `build`
  subcommand whenever the binary changes.

  Branch targets and immediates are pulled from Capstone's decoded operands
  rather than parsed out of the printed text. NOTE on branch targets: decode()
  records a target for cbz, cbnz, tbz and tbnz, but its test for b, bl and
  b.<cond> requires operand type 4, whereas Capstone reports a branch target
  as operand type 2 (ARM64_OP_IMM); type 4 is ARM64_OP_FP. Direct call targets
  are therefore not recorded, and `callers` reports only compare-and-branch and
  test-and-branch sites. Use `imm` or a text search over the listing to find
  bl sites until that test is corrected.

  Function boundaries are recovered by scanning backwards from the address of
  interest for a stack-frame prologue, since the binary is stripped and carries
  no symbol table. See find_prologue() for the exact shapes accepted. This is a
  heuristic: index_native.py recovers the same boundaries authoritatively from
  the .eh_frame unwind tables, and is the better source when a whole-binary
  answer is wanted rather than one function.

  Carried over from rust_xref.py: Rust stores log and panic strings length-
  prefixed in a static table, so the adrp/add pair that materialises one
  resolves to (string address - 1). The `xstr` scan therefore accepts any
  resolved address within a -4 to +4 window of the byte match.

REQUIREMENTS
  Python 3.8 or later, capstone and pyelftools:

      python3 -m pip install capstone pyelftools

  Add --break-system-packages on a distribution that refuses otherwise. No
  device, no root and no network. Writes its cache to /tmp/awdl_insn_cache.pkl.
  The library must have been captured beforehand by ../01_corpus/pull_build.sh.

USAGE
  Build the cache once, then query it. From this directory:

      SO=../01_corpus/libmosey_daemon_ffi.so
      python3 awdl_tools.py build   $SO
      python3 awdl_tools.py xstr    $SO "didn't have required TLVs" 60
      python3 awdl_tools.py func    $SO 0x1e8938 400
      python3 awdl_tools.py callers $SO 0x1e8938
      python3 awdl_tools.py imm     $SO 0x2000

  The optional trailing argument is a window size for `xstr`, defaulting to 60
  instructions either side, and a maximum listing length for `func`,
  defaulting to 400 instructions. Widen either when the region of interest runs
  off the end of the listing. `func` accepts an address that is not itself an
  instruction boundary and rounds down to the nearest indexed address.

  Addresses of interest recorded during this analysis: the three log-and-
  continue sites at 0x1dfb18, 0x1e291c and 0x1e2bb0, and the election
  comparator at 0x1e8938, which is 29 instructions long.

OUTPUT
  Everything goes to stdout.
    build    the number of instructions cached and the cache path.
    xstr     the address of each byte match, then per reference site a banner
             with the site and resolved addresses, the bytes at the target,
             and a disassembly window with the site marked ">>".
    func     the guessed function start, then the listing from there.
    callers  one line per matching branch site.
    imm      one line per instruction carrying that immediate.
  Disassembly lines are annotated in the right margin: RETURN for ret,
  TRAP/PANIC for brk, call for bl, branch for the branch forms, and
  CONDITIONAL SELECT for csel, cset and csinc, which is where a comparison
  turns into a value. "string not found", "no adrp/add reference found" and
  "unknown subcommand" are the three failure lines.
"""
import sys, os, pickle
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

# Single fixed cache path, not keyed by the binary being analysed. See the
# note in the module docstring: rebuild with `build` when the binary changes.
CACHE = "/tmp/awdl_insn_cache.pkl"


def load_sections(path):
    """Map every non-empty ELF section to its (virtual address, bytes).

    Sections whose contents cannot be materialised, such as .bss, are skipped
    rather than raising.

    Arguments:
        path: filesystem path to the shared object.

    Returns:
        A dict of section name to (sh_addr, data).

    Raises:
        OSError: `path` cannot be opened.
        ELFError: `path` is not an ELF file.
    """
    elf = ELFFile(open(path, "rb"))
    secs = {}
    for s in elf.iter_sections():
        try:
            d = s.data()
        except Exception:
            continue
        if s["sh_size"]:
            secs[s.name] = (s["sh_addr"], d)
    return secs


def decode(path, rebuild=False):
    """Decode .text into an instruction table, using the on-disk cache.

    Each row is (addr, mnemonic, op_str, target, imm, regs), where `target` is
    the resolved destination of a compare-and-branch or test-and-branch
    instruction, `imm` is the immediate carried by an adrp or by one of the
    arithmetic and compare forms, and `regs` is the tuple of register operands.
    Operand extraction is wrapped so that an unexpected operand shape leaves
    those fields None rather than aborting the decode of the whole section.

    See the module docstring for two properties of this function that a caller
    must know: the cache is not keyed by `path`, and the branch-target test
    uses the wrong Capstone operand type constant so b, bl and b.<cond>
    targets are not recorded.

    Arguments:
        path: filesystem path to the shared object.
        rebuild: when True, ignore any existing cache and decode afresh.
            Pass True whenever the binary has changed.

    Returns:
        (rows, idx) where `rows` is the list of instruction tuples in address
        order and `idx` maps an instruction address to its index in `rows`.

    Raises:
        KeyError: the binary has no .text section.
        OSError: `path` cannot be read, or the cache cannot be written.
    """
    if not rebuild and os.path.exists(CACHE):
        with open(CACHE, "rb") as f:
            return pickle.load(f)
    secs = load_sections(path)
    ta, td = secs[".text"]
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    rows, idx = [], {}
    for ins in md.disasm(td, ta):
        target, imm, regs = None, None, None
        try:
            if ins.mnemonic in ("b", "bl") or ins.mnemonic.startswith("b."):
                if ins.operands and ins.operands[0].type == 2:  # ARM64_OP_IMM
                    # Capstone reports a branch target as ARM64_OP_IMM,
                    # which is 2. The value 4 used here originally is
                    # ARM64_OP_FP, so no direct call target was ever
                    # recorded and callers() saw only the compare-and-
                    # branch sites handled below.
                    target = ins.operands[0].imm
            elif ins.mnemonic in ("cbz", "cbnz") and len(ins.operands) >= 2:
                target = ins.operands[1].imm
            elif ins.mnemonic in ("tbz", "tbnz") and len(ins.operands) >= 3:
                target = ins.operands[2].imm
            if ins.mnemonic == "adrp" and len(ins.operands) >= 2:
                imm = ins.operands[1].imm
            elif ins.mnemonic in ("mov", "movz", "movk", "cmp", "add", "sub", "orr"):
                for o in ins.operands:
                    if o.type == 2:  # CS_OP_IMM for arm64
                        imm = o.imm
            regs = tuple(
                o.reg for o in ins.operands if o.type == 1
            )
        except Exception:
            pass
        idx[ins.address] = len(rows)
        rows.append((ins.address, ins.mnemonic, ins.op_str, target, imm, regs))
    with open(CACHE, "wb") as f:
        pickle.dump((rows, idx), f)
    return rows, idx


def find_string(secs, needle: bytes):
    """Find every occurrence of `needle` across all loaded sections.

    The search is over raw bytes, because Rust's static strings are not
    NUL-terminated and are not indexed by any table the ELF exposes.

    Arguments:
        secs: the dict returned by load_sections().
        needle: the byte fragment to locate.

    Returns:
        A list of (section name, virtual address) for each occurrence.
    """
    hits = []
    for name, (addr, data) in secs.items():
        i = data.find(needle)
        while i >= 0:
            hits.append((name, addr + i))
            i = data.find(needle, i + 1)
    return hits


def rodata_at(secs, va, n=80):
    """Return up to `n` bytes of read-only data at virtual address `va`.

    Three sections are tried in order, .rodata then .data.rel.ro then .data,
    because a resolved address may point into any of them: string literals
    live in .rodata, while relocated pointers and their targets can sit in
    .data.rel.ro.

    Arguments:
        secs: the dict returned by load_sections().
        va: virtual address to read from.
        n: how many bytes to return; defaults to 80.

    Returns:
        The bytes at that address, or b"" if `va` falls in none of the three
        sections or none of them is present.
    """
    for name in (".rodata", ".data.rel.ro", ".data"):
        if name not in secs:
            continue
        ra, rd = secs[name]
        if ra <= va < ra + len(rd):
            return rd[va - ra: va - ra + n]
    return b""


def note_for(mn):
    """Return the right-margin annotation for a mnemonic, or "" for none.

    The annotated forms are the ones that decide the shape of a region:
    returns and traps end it, calls leave it, branches divide it, and the
    conditional-select family is where a comparison becomes a value, which is
    what a decision rule compiles to.

    Arguments:
        mn: the instruction mnemonic.

    Returns:
        A string beginning with spaces and a semicolon, or "".
    """
    if mn == "ret":
        return "   ; <== RETURN"
    if mn == "brk":
        return "   ; <== TRAP/PANIC"
    if mn == "bl":
        return "   ; call"
    if mn.startswith("b.") or mn in ("b", "cbz", "cbnz", "tbz", "tbnz"):
        return "   ; branch"
    if mn.startswith("csel") or mn.startswith("cset") or mn.startswith("csinc"):
        return "   ; <== CONDITIONAL SELECT"
    return ""


def show(rows, lo, hi, mark_at=None):
    """Print rows `lo` to `hi` of the listing, annotated, clamping the range.

    Arguments:
        rows: the instruction table from decode().
        lo: first row index to print; values below zero are clamped.
        hi: one past the last row index; values past the end are clamped.
        mark_at: row index to mark with ">>" in the left margin, or None.

    Returns:
        None. Prints to stdout.
    """
    for k in range(max(0, lo), min(len(rows), hi)):
        a, mn, ops, tgt, imm, _ = rows[k]
        m = ">>" if mark_at is not None and k == mark_at else "  "
        print(f"{m} 0x{a:08x}  {mn:<9}{ops}{note_for(mn)}")


def find_prologue(rows, idx_at, limit=900):
    """Scan backwards from row `idx_at` for the start of its function.

    The binary is stripped, so there is no symbol table to consult. Rust and
    LLVM AArch64 frames begin either by saving a register pair to the stack
    (stp with an sp operand and either a pre-index displacement or an [sp,
    offset] form) or by subtracting from sp directly. Either shape is accepted
    only when the instruction before it ends the previous function or is
    padding, that is ret, b, brk, udf or nop, which is what distinguishes a
    prologue from an ordinary spill in the middle of a body.

    Two fallbacks keep the function total: the row after the nearest preceding
    ret, and failing that a fixed 60 rows back. Both are guesses, and the
    printed start address should be checked against functions.tsv from
    index_native.py, which recovers boundaries from the unwind tables.

    Arguments:
        rows: the instruction table from decode().
        idx_at: row index of the instruction of interest.
        limit: how many rows to scan back before giving up; defaults to 900.

    Returns:
        The row index of the best guess at the function start.
    """
    for k in range(idx_at, max(0, idx_at - limit), -1):
        a, mn, ops, tgt, imm, _ = rows[k]
        if mn in ("stp",) and "sp," in ops.replace(" ", "") and ("#-" in ops or "[sp," in ops):
            # Accept only if the previous instruction ends a function or is
            # padding; otherwise this is a spill inside a body, not a prologue.
            if k > 0 and rows[k - 1][1] in ("ret", "b", "brk", "udf", "nop"):
                return k
        if mn in ("sub",) and ops.startswith("sp, sp"):
            if k > 0 and rows[k - 1][1] in ("ret", "b", "brk", "udf", "nop"):
                return k
    # Fall back to the row after the nearest preceding ret.
    for k in range(idx_at, max(0, idx_at - limit), -1):
        if rows[k][1] == "ret":
            return k + 1
    return max(0, idx_at - 60)


def main():
    """Dispatch one subcommand over the cached instruction index.

    Reads the subcommand and the binary path from the command line, loads or
    builds the cache, and runs the requested query. See the module docstring
    for the subcommand table and the arguments each takes.

    Returns:
        None. Prints the module docstring and returns when fewer than two
        arguments are given, and prints "unknown subcommand" for an
        unrecognised one.

    Raises:
        IndexError: a subcommand was given without its own arguments, such as
            `xstr` with no fragment.
        ValueError: an address or value argument does not parse as an integer.
    """
    if len(sys.argv) < 3:
        print(__doc__)
        return
    cmd, path = sys.argv[1], sys.argv[2]

    if cmd == "build":
        rows, idx = decode(path, rebuild=True)
        print(f"cached {len(rows)} instructions -> {CACHE}")
        return

    rows, idx = decode(path)

    if cmd == "xstr":
        frag = sys.argv[3].encode()
        win = int(sys.argv[4]) if len(sys.argv) > 4 else 60
        secs = load_sections(path)
        targets = find_string(secs, frag)
        if not targets:
            print("string not found")
            return
        # Rust's static string table is length-prefixed, so the adrp/add pair
        # resolves one byte low; accept a small window around each match.
        want = set()
        for sec, va in targets:
            print(f"[*] string at 0x{va:x} in {sec}")
            for d in range(-4, 5):
                want.add(va + d)
        sites = []
        for i, (a, mn, ops, tgt, imm, regs) in enumerate(rows):
            if mn != "adrp" or imm is None:
                continue
            base_reg = regs[0] if regs else None
            # The completing add is not necessarily adjacent; look ahead a
            # bounded distance for one whose source register is the register
            # the adrp wrote.
            for j in range(i + 1, min(i + 18, len(rows))):
                aj, mnj, opsj, tj, immj, regsj = rows[j]
                if mnj == "add" and immj is not None and regsj and len(regsj) >= 2 \
                        and regsj[1] == base_reg:
                    if imm + immj in want:
                        sites.append((i, imm + immj))
                    break
        if not sites:
            print("no adrp/add reference found")
            return
        for i, resolved in sites:
            print("\n" + "=" * 90)
            print(f"  site 0x{rows[i][0]:x} -> 0x{resolved:x}")
            print(f"  {rodata_at(secs, resolved, 70)!r}")
            print("=" * 90)
            show(rows, i - win, i + win, mark_at=i)
        return

    if cmd == "func":
        addr = int(sys.argv[3], 0)
        maxlen = int(sys.argv[4]) if len(sys.argv) > 4 else 400
        # An address that is not an instruction boundary, such as one read out
        # of a listing mid-region, rounds down to the nearest indexed address.
        if addr not in idx:
            cand = [a for a in idx if a <= addr]
            addr = max(cand)
        i = idx[addr]
        start = find_prologue(rows, i)
        print(f"[*] function start guess 0x{rows[start][0]:x}, target 0x{addr:x}")
        show(rows, start, start + maxlen, mark_at=i)
        return

    if cmd == "callers":
        addr = int(sys.argv[3], 0)
        for a, mn, ops, tgt, imm, regs in rows:
            if tgt == addr:
                print(f"0x{a:08x}  {mn:<6}{ops}")
        return

    if cmd == "imm":
        val = int(sys.argv[3], 0)
        for a, mn, ops, tgt, imm, regs in rows:
            if imm == val:
                print(f"0x{a:08x}  {mn:<9}{ops}")
        return

    print("unknown subcommand")


if __name__ == "__main__":
    main()
