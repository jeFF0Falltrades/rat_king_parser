# AGENTS.md

Guidelines for AI coding agents working on `rat_king_parser`.

## Workflow Skill

When adding support for a new .NET RAT family/variant, CIL config pattern, decryptor, YARA-X rule, normalization alias, or MACO mapping, read [`skills/rat-king-parser-dev/SKILL.md`](skills/rat-king-parser-dev/SKILL.md) first.

## Repository Layout

- `src/rat_king_parser/rkp.py` — CLI entry point, multiprocessing worker pool, `load_yara()`
- `src/rat_king_parser/config_parser/rat_config_parser.py` — `RATConfigParser` (`VerifyHash` fast path, `.cctor` brute-force, decryptor caching, remapping, obfuscation check)
- `src/rat_king_parser/config_parser/utils/dotnetpe_payload.py` — `DotNetPEPayload` (`dnfile`/`pefile` CLR-only fast load, method/field/user-string/custom-attribute lookups)
- `src/rat_king_parser/config_parser/utils/config_item.py` — ECMA-335 CIL instruction walker + regex fallback
- `src/rat_king_parser/config_parser/utils/decryptors/` — `ConfigDecryptor` implementations and `SUPPORTED_DECRYPTORS`
- `src/rat_king_parser/config_parser/utils/config_normalization.py` — `-n`/`--normalize` key and value normalization
- `src/rat_king_parser/config_parser/utils/data_utils.py` — `bytes_to_int`, `int_to_bytes`, `decode_bytes`
- `src/rat_king_parser/yara_utils/` — `rules.yar`, compiled `rules.yarc`, and `recompile.py` (`yara-x`)
- `src/rat_king_parser/extern/maco/rkp_maco.py` — optional MACO extractor wrapper (`maco>=1.2.22`)
- `tests/test_framework.py` — synthetic unit tests (always run in CI, including fork PRs)
- `tests/test_known_samples.py` — end-to-end sample regression tests (`tests/expected/*.json`)

## Non-Negotiable Invariants

- **No stdout noise**: Never call `print()` outside `rkp.main()`; the CLI emits JSON to stdout. Use `logger` with lazy `%s`/`%d`/`%r` formatting.
- **Static analysis only**: Never execute malware samples on the host.
- **Binary regexes**: Always pass `re.DOTALL` on IL/binary regex patterns (`0x0A` appears in tokens, RVAs, and lengths).
- **CIL + regex parity**: Updating config extraction in `config_item.py` requires updating both `parse_config_items()` and the regex `ConfigItem` fallback while preserving `SUPPORTED_CONFIG_ITEMS` bucket order.
- **Decryptor contract**: Parse binary metadata once in `__init__` (raising `IncompatibleDecryptorException` if absent), clear per-`.cctor` state in `reset_per_config_state()`, enforce a zero-decryption guard (`ConfigParserException`), use `strict_b64decode()` and `decode_bytes()`, and keep `ConfigDecryptorPlaintext` last in `SUPPORTED_DECRYPTORS`.
- **YARA-X rules**: After editing `rules.yar`, recompile `rules.yarc` using `python src/rat_king_parser/yara_utils/recompile.py` and keep mutual-exclusion guards so `_match_yara()` returns the specific family.
- **Direct dependencies**: Declare any directly imported third-party packages in `pyproject.toml`.

## Verification Commands

```bash
ruff check src/ tests/
uv run --python 3.14 --with-editable . --with pytest python -W default -m pytest tests/ -v
```
