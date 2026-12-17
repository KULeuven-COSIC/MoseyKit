# 10_offline_harness: parameters

## harness.py

`python3 harness.py`, `python3 harness.py --list`, `python3 harness.py --only pure --only dos`

| flag | default | what it does | change it when |
|---|---|---|---|
| `--only GROUP` | unset, meaning every group | run only this group; repeat the option to select several. Choices: `pure`, `session`, `matrix`, `historical`, `dos` | use `--only dos` on a machine with no capture corpus: that group needs none, so nothing in it is skipped |
| `--list` | off | print every group and the tests in it, then exit without running anything | to find the group name for `--only` |

| variable | default | what it does | set it when |
|---|---|---|---|
| `AWDL_ROOT` | the artefact root, one level above this directory | the root under which `03_election/` and `09_supporting/` are found | only if the code under test lives somewhere other than beside this directory |
| `AWDL_CORPUS` | `<root>/01_corpus/_unpacked` if present, else the first candidate that exists | the capture corpus to replay from | when a corpus is supplied separately. See the layout below |
| `HARNESS_SLEEP_CAP` | `0.30` | the cap in seconds applied to `time.sleep` in every child | only if a child races its own helper process on a very slow machine |

| group | what it covers | needs the corpus? |
|---|---|---|
| `pure` | A: pure functions, exercised directly | A1 to A6, A9 and A10 do; **A7, A8 and A11 do not** |
| `session` | B: `session.py` radio check and roll call, replayed | yes, all four |
| `matrix` | C: `matrix.py` template selection and self-checks | C1, C2, C4 and C5 do; **C3 does not** |
| `historical` | D: the historical failures as regression tests | yes, all thirteen |
| `dos` | E: `dos_test.py` and `door.py` | **no, none of the five** |

Exit 0 only if every test that ran passed, 1 if any check failed, 2 if `fakebin/_fake.py` is missing. A **skipped** test does not affect the exit status. Working directories are created at `work/` and `state/` and generated fixtures at `fixtures/`; all three are safe to delete. Where the filesystem refuses to delete a previous run's working directory, `empty_dir()` uses a numbered sibling instead, so a `work/` entry ending `.1` or higher is expected on a bind mount or a network mount and is not a failure.

## preload_session.py

`python3 preload_session.py ../03_election/session.py <session.py's own arguments>`

| flag | default | what it does | change it when |
|---|---|---|---|
| *(none)* | n/a | launches `session.py` with `os.geteuid` returning 0, because that script refuses to start otherwise. Nothing else about the child is altered | never. The harness invokes it; a reviewer does not run it directly |

## The capture corpus, which is not in this package

Groups A (most of it), B, C (most of it) and D replay real captures and templates from the measurement sessions. That corpus is large and holds raw captures of a residential environment including devices whose owners took no part in the study, so it is not shipped. Without it the harness **skips** the 29 tests that need it, naming each and printing the directory it looked in, and runs the rest. The 18 fixtures under `fixtures/` are **not** that corpus and do not reduce the skip count: they are composed rooms the harness writes and reads back, and the skip is decided by whether real captures or frame templates are found under the corpus root. The count stays at 29 until `AWDL_CORPUS` points at a corpus laid out like this:

```
<corpus>/sess152957/session_20260810_152957/{capture.pcap,logcat.log}
<corpus>/s170852/session_20260810_170852/{capture.pcap,logcat.log}
<corpus>/rw2/matrix2fix/session_20260811_115344/{capture.pcap,logcat.log}
<corpus>/rw2/matrix2fix/session_20260811_115636/...
<corpus>/rw2/matrix2fix/session_20260811_115940/{capture.pcap,logcat.log,out/template.bin}
```

Captures are found by globbing `**/capture.pcap` and `**/radio_check.pcap` under the corpus root, and templates by `**/template.bin` and `**/V*_frame.bin`, so a corpus holding additional sessions is fine.
