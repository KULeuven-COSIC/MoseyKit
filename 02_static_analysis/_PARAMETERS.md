# 02_static_analysis: parameters

Everything past `quick_static_check.sh` needs `pip install 'androguard==4.1.*' loguru capstone pyelftools` and `llvm-objdump` on the `PATH`.

## quick_static_check.sh

`bash quick_static_check.sh [path/to/base.apk]`

| flag | default | what it does | change it when |
|---|---|---|---|
| positional 1 | `../01_corpus/build_39073/mosey_base.apk`, resolved against the script's own directory | the package whose `classes*.dex` are searched, by `dexq.py --all`, once per claim. Expected present: `SenderComputerName`, `SenderModelName`, `SenderID`, `TLS_AES_256_GCM_SHA384`, `selfsigned`, `TLSv1.3`, `TransferID`. Expected absent: `setNeedClientAuth`, `setWantClientAuth`, `READ_CONTACTS`, `GET_ACCOUNTS` | to check a build other than the shipped corpus |

## dexq.py

`unzip -o ../01_corpus/build_39073/mosey_base.apk 'classes*.dex' -d base/` then `python3 dexq.py [--strings|--all] <needle> base/classes*.dex`

| flag | default | what it does | change it when |
|---|---|---|---|
| positional 1, then the dex files | required | the needle: matched case-sensitively in method and field names and in string constants, case-insensitively in type descriptors. A shell glob is the normal way to pass the files | every run; it is the question being asked |
| `--strings` | off | the string table alone. Lines are prefixed `STRING` and carry the table index, so two hits with the same text can be told apart | for a claim about a string constant: a property-list key, a cipher suite name, a refusal message. None is in any identifier table |
| `--all` | off | identifier tables and string table together. With neither flag the scan covers the method, field and type tables only, the right scope for a claim about code structure | when you do not know which table a name lives in, and before concluding a name is absent. The mode `quick_static_check.sh` drives |
| `protos(path, needle)`, import only | `"/nsd/"` | referenced signatures for matching class descriptors; the `__main__` block sits above the definition, so this is unreachable from the command line | `python3 -c "import dexq; [print(s) for s in dexq.protos('base/classes2.dex')]"` for the `NsdManager.discoverServices` overloads |

## verify_static.py, verify_static_methods.py

`python3 verify_static.py > static_strings.txt` and `python3 verify_static_methods.py > static_methods.txt`

| flag | default | what it does | change it when |
|---|---|---|---|
| `new` / `new_apk` | `"base.apk"` | the shipped build under report. No argument parser: the two paths are the first two statements of `main()`. **Read `methods: N, with bytecode: M` first**: a zero or implausibly small `M` means androguard returned no instructions and raised nothing, so every count below it is a confident zero that means nothing | always, to `"../01_corpus/build_39073/mosey_base.apk"`. Putting 39073 here is how the `/Upload` and mDNS rows of Table 3 are recovered |
| `old` / `old_apk` | `"MoseyApp-20065.apk"` | the earlier factory build, a comparison point only. Both builds go through identical queries in one run, because R8 renames every identifier and a finding against one cannot be looked up by name in the other | always, to point at the corpus |
| `MARKERS` (constant, `verify_static.py`) | seven named groups | which string markers are reported present, absent or near miss | to add a string the paper quotes that is in no group |
| build label (constant in the loop) | `"NEW 27391"`, `"OLD 20065"` | the report heading; its second word names the JSON method index under `/tmp/` | alongside a change of build, to keep that filename honest |

## index_native.py, crosscheck.py, rust_xref.py, awdl_tools.py

```bash
python3 index_native.py <so>                                 # writes index.jsonl, functions.tsv
llvm-objdump -d --section=.text --no-show-raw-insn <so> > objdump.txt
python3 crosscheck.py objdump.txt index.jsonl
python3 rust_xref.py <so> "didn't have required TLVs"
python3 awdl_tools.py {build,xstr,func,callers,imm} <so> [arg] [win]
```

| flag | default | what it does | change it when |
|---|---|---|---|
| `index_native.py` positional 1 | `../01_corpus/libmosey_daemon_ffi.so` | the ELF to index. Prints `text addr`, `functions N from .eh_frame FDEs inside .text`, `coverage`, `decoded N instructions`, `sha256`, `bytes`, and writes `index.jsonl`, one record per decoded instruction, and `functions.tsv`, one row per FDE inside `.text`, under fixed names in the working directory | every run: the corpus keeps the library one level deeper, in `build_39073/`. Run the tool where the output should land |
| `crosscheck.py` positionals 1, 2, and `--no-show-raw-insn` | required; the flag **required** | the objdump listing and that `index.jsonl`. Prints `mnemonic agreement N of M, P%` and the disagreement rows, where the ARM hint-encoding names appear. Without the flag the parser takes the encoding as the mnemonic: with it 5,446 of 5,446 lines parse at 100.0000 per cent agreement, without it 1,117 parse at 0.0000 per cent, silently | every run, and never omit the flag |
| `rust_xref.py` positionals 1, 2 | required | the stripped object, and a string fragment matched as raw bytes across every section. Fewer than two arguments prints the docstring and exits 1 | every run. Prefer a distinctive substring to a whole message |
| window `-45`/`+90`, and off-by-one `range(-4, 5)` (constants in `main()`) | 45 before, 90 after; -4 to +4 | disassembly printed around each site, and the tolerance for the length prefix on Rust's static strings, which puts the `adrp`/`add` pair at `string_address - 1` | widen the first when the region runs off the listing. **Do not narrow the second**; widen it only if a string is found and no pair resolves |
| `awdl_tools.py` positionals 3, 4 | third required except for `build` | a string for `xstr`, an address for `func` and `callers`, a value for `imm`, `0x` accepted; the fourth is the window, 60 for `xstr` and 400 for `func`. `callers` tests Capstone operand type 2, `ARM64_OP_IMM`; a copy testing type 4 records no direct `bl` target and answers short rather than erroring | every run. Widen the fourth for a long function, and re-derive anything found by asking who calls a function |
| `CACHE`, `find_prologue(limit=...)` (module constants) | `/tmp/awdl_insn_cache.pkl`; `900` | the pickled decode, **not keyed by the binary**, so a second binary on the same host silently reuses the first one's cache; and how far back the prologue scan looks. Addresses recorded here: log-and-continue sites `0x1dfb18`, `0x1e291c` and `0x1e2bb0`, and the election comparator `0x1e8938`, 29 instructions long | run `build` whenever the binary changes. Leave the limit: `index_native.py` recovers boundaries authoritatively |
