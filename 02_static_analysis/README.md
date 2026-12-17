# 02. Static analysis

Analyses the stored Mosey build: which identity fields the receive path reads, how its TLS is set up, and which names are absent.

Paper Sects. 4.2 to 4.4, Sect. 5 and App. B. Tier 1, with the build in `../01_corpus/build_39073/`.

## Run

```bash
bash quick_static_check.sh
```

**Expect.** Eleven `PASS` rows, among them `setNeedClientAuth  absent  absent(0) PASS`, then `ALL CHECKS PASSED against the shipped package.` Exit 0 when every check holds, 1 when one fails, 2 when the package is missing.

## Files

| file | purpose |
|---|---|
| `quick_static_check.sh` | the eleven checks above. Standard library only |
| `dexq.py` | reads the DEX identifier and string tables |
| `verify_static.py`, `verify_static_methods.py` | string-level and instruction-level passes over two builds. Set the package paths in `main()`. Needs `androguard` |
| `index_native.py`, `crosscheck.py` | decodes the native library with Capstone and checks the result against `llvm-objdump` |
| `rust_xref.py`, `awdl_tools.py` | finds the code in the native library that uses a given string |
| `analysis_notes/` | write-ups from the study |

There are no stored runs. The tools print to standard output. Flags and details are in `_PARAMETERS.md`.
