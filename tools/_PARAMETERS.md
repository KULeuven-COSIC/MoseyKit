# tools: parameters

## scrub_personal_data.py

`python3 scrub_personal_data.py --dry-run --root ..`, then the same without `--dry-run` to write

| flag | default | what it does | change it when |
|---|---|---|---|
| `--dry-run` | off, meaning files **are** rewritten and `RESTRICTED_*` files **are** deleted | report what would change and write nothing | **always use it first.** Use it alone when auditing a package that should already be clean: there is then no reason to run the destructive form at all. The hashing is irreversible by design, because the salt is never written to disk, so there is no undo |
| `--root` | `.` | the directory searched recursively for `frames.csv` and `RESTRICTED_*` files | point it at the root of the artefact package, `..` from here, to audit everything that ships in one pass. Nothing under a path containing `_harness` is touched either way: those are the offline harness's synthetic fixtures and hold no captured data |

Prints one line per `frames.csv` found, then a count of identifiers hashed, then two things it deliberately does **not** do and which have to be done by hand: the raw 169 MB residential capture the analysis came from is not in the package and must be deleted or moved to encrypted storage, and an institutional ethics contact must be told. On a clean package the two lines to look for are `already hashed or no identifier columns` and `0 identifier(s) hashed`.

## strip_image_metadata.py

`python3 strip_image_metadata.py --self-test`, then `find .. -name '*.jpg' -o -name '*.jpeg' -o -name '*.png' | xargs -r python3 strip_image_metadata.py --check`

| flag | default | what it does | change it when |
|---|---|---|---|
| `images` (positional) | none | the files to process. Anything that is not a JPEG or a PNG is reported and skipped rather than refused, so a whole directory can be passed with a glob | always, except with `--self-test`, which builds its own inputs |
| `--check` | off, meaning stripped copies **are** written | report what each file carries and write nothing. **Exits 1 if any file still carries metadata**, which is what makes this form usable as a gate in a packaging script | always use it first, and again last as the gate. Exit 0 means every file given is clean |
| `--out DIR` | unset, meaning each copy is written beside its input with a `.stripped` infix | the directory the stripped copies go into; it is created if absent | give a clean directory when preparing files for publication, so that only stripped copies are in the directory you then publish |
| `--self-test` | off | run the built-in checks against inputs the tool builds itself, then exit | anywhere, at any time. It touches no file, needs no image and no third-party package, and reports `12 checks, 0 failed` |
