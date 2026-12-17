# Tools

`scrub_personal_data.py` replaces identifiers in captured data with salted hashes. `strip_image_metadata.py` removes metadata from images before release.

Paper, the Ethics Considerations section. Tier 1, standard library only.

## Run

```bash
python3 scrub_personal_data.py --dry-run --root ..     # audit, writes nothing
python3 strip_image_metadata.py --self-test
```

**Expect.** `already hashed or no identifier columns` for the stored `frames.csv`, `0 identifier(s) hashed`, and `12 checks, 0 failed`. Without `--dry-run` or `--check`, both tools change files in place.

## Files

| file | purpose |
|---|---|
| `scrub_personal_data.py` | hashes the identifier columns of `frames.csv` files |
| `strip_image_metadata.py` | removes image metadata. `--check` reports what is left |

Flags and details are in `_PARAMETERS.md`.
