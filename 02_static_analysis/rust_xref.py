#!/usr/bin/env python3
"""
Resolve references to log and panic strings in a stripped AArch64 Rust binary
and disassemble the control flow around each reference.

Part of the artefact for the static analysis of com.google.android.mosey
("Mosey"). It is written for libmosey_daemon_ffi.so, the stripped Rust library
that implements the peer-to-peer link. It is the tool behind the master
election result: that the daemon logs a contradictory election claim and then
commits it anyway. It is also what refuted an earlier reading of the same code
as a reachable assertion, since the disassembly shows the logging path and the
silent path converging rather than one of them trapping.

METHOD
  The binary is stripped, so there are no symbols to search. What survives are
  the diagnostic strings the Rust log and panic macros embed in .rodata, and
  those are addressable: an entry point is a string fragment, and the tool
  works backwards from the bytes of that string to the instruction that
  materialises its address.

  pyelftools loads every section that has content, keyed by name, each with its
  virtual address. The fragment is searched for as raw bytes across all of
  them. .text is then decoded in full with Capstone in CS_ARCH_ARM64 /
  CS_MODE_LITTLE_ENDIAN, with detail mode on because the scan needs decoded
  operands and not just the printed text.

  On AArch64 a static address is materialised by an adrp that loads a 4 KiB
  page base into a register, followed by an add of the offset within the page
  into the same register. The scan walks the decoded instructions, and for
  every adrp looks ahead up to 16 instructions for an add whose source
  register is the one the adrp wrote; the sum of the two immediates is the
  resolved address. The lookahead window exists because the compiler
  interleaves other work between the pair.

TWO PROPERTIES OF THIS BINARY THAT THE SCAN MUST ALLOW FOR
  1. Rust stores these strings length-prefixed in a static table, so the
     adrp/add pair resolves to (string address - 1), not to the address that
     a byte search for the string itself reports. The scan therefore accepts
     any resolved address within a small window, currently -4 to +4, around
     each match rather than requiring exact equality.
  2. Some references go through a pointer held in .data.rel.ro. In this binary
     those pointers do not appear as relocations, so following relocation
     entries recovers nothing and is a dead end. The direct adrp/add scan with
     the off-by-one window above is what locates the reference sites.

  No decompiler is needed or used. The system objdump is frequently built
  without an AArch64 target, which is why Capstone rather than objdump is the
  decoder here; llvm-objdump is used separately, by crosscheck.py, purely as
  an independent audit of Capstone's output.

READING THE OUTPUT
  A Rust log macro compiles to a recognisable shape:

      <consistency check>
      b.<cond>  <skip_label>        ; condition not met, skip logging
      ldr/cmp/b.lo <skip_label>     ; log::max_level() gate
      ... build fmt::Arguments, bl <logger> ...
    <skip_label>:                   ; BOTH paths converge here
      ... continues ...

  The question to ask of each site is what lies at the converge label. If it
  leads into code that commits a state change, then the anomaly was logged and
  then accepted, which is the pattern the election finding rests on. A trap
  would instead show brk at that point, which is why the disassembly annotates
  ret, bl, brk and branches in the margin.

REQUIREMENTS
  Python 3.8 or later, capstone and pyelftools:

      python3 -m pip install capstone pyelftools

  Add --break-system-packages on a distribution that refuses otherwise. No
  device, no root and no network. The library must have been captured
  beforehand by ../01_corpus/pull_build.sh.

USAGE
      python3 rust_xref.py <binary> "<string fragment>"

  Both arguments are required; with fewer, the module docstring is printed and
  the exit status is 1. The fragment is matched as raw bytes, so a distinctive
  substring works better than a whole message. The two entry points used for
  the election analysis are:

      python3 rust_xref.py ../01_corpus/libmosey_daemon_ffi.so \\
          "didn't have required TLVs"
      python3 rust_xref.py ../01_corpus/libmosey_daemon_ffi.so \\
          "Selected new master that doesn't think it's a master"

  For repeated work on the same binary, use awdl_tools.py instead: it caches
  the decode, recovers function boundaries and searches immediates.

OUTPUT
  A progress line giving the size of .text and the number of instructions
  decoded, then one line per section in which the fragment was found with its
  virtual address, then for each reference site a banner with the site address
  and the resolved target, the first 60 bytes at that target so the string can
  be confirmed by eye, and a disassembly window of 45 instructions before and
  90 after with the site marked ">>". Instructions are annotated in the right
  margin: RETURN for ret, call for bl, TRAP / PANIC for brk, and branch for
  the conditional and compare-and-branch forms. "string not found" means the
  fragment is absent from every section; "no adrp/add reference found" means
  the string exists but no direct pair resolves to it, which is the case where
  the reference goes through .data.rel.ro.
"""
import sys, struct
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN

def load(path):
    """Map every non-empty ELF section to its (virtual address, bytes).

    Sections whose contents cannot be materialised, such as .bss, are skipped
    rather than raising, so that one unreadable section does not stop the scan.

    Arguments:
        path: filesystem path to the shared object.

    Returns:
        A dict of section name to (sh_addr, data) for every section with a
        non-zero size.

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

def find_string(secs, needle: bytes):
    """Find every occurrence of `needle` across all loaded sections.

    The search is over raw bytes rather than over a parsed string table,
    because Rust's static strings are not NUL-terminated and are not indexed
    by any table the ELF exposes.

    Arguments:
        secs: the dict returned by load().
        needle: the byte fragment to locate.

    Returns:
        A list of (section name, virtual address) for each occurrence, in
        section iteration order.
    """
    hits = []
    for name, (addr, data) in secs.items():
        i = data.find(needle)
        while i >= 0:
            hits.append((name, addr + i))
            i = data.find(needle, i + 1)
    return hits

def rodata_str(secs, va, n=70):
    """Return up to `n` bytes of .rodata at virtual address `va`.

    Used to print what a resolved adrp/add pair actually points at, so that a
    reported site can be confirmed against the string it was searched for.

    Arguments:
        secs: the dict returned by load().
        va: virtual address to read from.
        n: how many bytes to return; defaults to 70.

    Returns:
        The bytes at that address, or b"" if `va` lies outside .rodata.

    Raises:
        KeyError: the binary has no .rodata section.
    """
    ra, rd = secs[".rodata"]
    return rd[va - ra: va - ra + n] if ra <= va < ra + len(rd) else b""

def main():
    """Decode .text, locate references to the given string, and print them.

    Reads the binary path and the string fragment from the command line,
    performs the adrp/add scan described in the module docstring, and prints an
    annotated disassembly window around each reference site.

    Returns:
        None. Exits with status 1 when called with fewer than two arguments.
    """
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    path, frag = sys.argv[1], sys.argv[2].encode()

    secs = load(path)
    ta, td = secs[".text"]
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    # Detail mode is required: the scan below reads decoded operands, their
    # types and their registers, none of which are populated without it.
    md.detail = True
    print(f"[*] decoding .text ({len(td)} bytes) ...", flush=True)
    insns = list(md.disasm(td, ta))
    print(f"[*] {len(insns)} instructions", flush=True)

    targets = find_string(secs, frag)
    if not targets:
        print("string not found")
        return
    for sec, va in targets:
        print(f"[*] string at 0x{va:x} in {sec}")

    # Rust's static string table is length-prefixed, so the adrp/add pair
    # resolves one byte low. Accept any resolved address in a small window
    # around the match rather than requiring exact equality.
    want = set()
    for _, va in targets:
        for delta in range(-4, 5):
            want.add(va + delta)

    sites = []
    for idx, ins in enumerate(insns):
        if ins.mnemonic != "adrp":
            continue
        try:
            reg = ins.operands[0].reg
            page = ins.operands[1].imm
        except Exception:
            continue
        # The add that completes the pair is not necessarily the next
        # instruction; the compiler interleaves other work, so look ahead a
        # bounded distance for an add reading the register the adrp wrote.
        # Operand type 2 is an immediate in Capstone's arm64 model.
        for j in range(idx + 1, min(idx + 16, len(insns))):
            nx = insns[j]
            try:
                if (nx.mnemonic == "add" and len(nx.operands) >= 3
                        and nx.operands[1].reg == reg and nx.operands[2].type == 2):
                    resolved = page + nx.operands[2].imm
                    if resolved in want:
                        sites.append((idx, resolved))
                        break
            except Exception:
                pass

    if not sites:
        print("no adrp/add reference found -- try widening the window")
        return

    for idx, resolved in sites:
        lo, hi = max(0, idx - 45), min(len(insns), idx + 90)
        print("\n" + "=" * 88)
        print(f"  site 0x{insns[idx].address:x}  ->  0x{resolved:x}")
        print(f"  {rodata_str(secs, resolved, 60)!r}")
        print("=" * 88)
        for k in range(lo, hi):
            i = insns[k]
            mark = ">>" if k == idx else "  "
            note = ""
            if i.mnemonic == "ret":
                note = "        ; <=== RETURN"
            elif i.mnemonic == "bl":
                note = "        ; call"
            elif i.mnemonic == "brk":
                note = "        ; <=== TRAP / PANIC"
            elif i.mnemonic.startswith("b.") or i.mnemonic in ("b", "cbz", "cbnz", "tbz", "tbnz"):
                note = "        ; branch"
            print(f"{mark} 0x{i.address:08x}  {i.mnemonic:<9}{i.op_str}{note}")

if __name__ == "__main__":
    main()
