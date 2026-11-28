---
name: rat-king-parser-dev
description: Extend and maintain RAT King Parser (RKP) for new .NET RAT families, variants, CIL config-loading patterns, decryptors, YARA-X rules, normalization aliases, and MACO mappings. Use when adding family or version support, debugging failed config extraction, writing a ConfigDecryptor or ConfigItem, updating rules.yar/rules.yarc, or adding unit tests in rat_king_parser.
license: MIT
---

# RAT King Parser (RKP) Development Skill

Runbook for extending `rat_king_parser` with new .NET RAT families, config variants, CIL extraction patterns, decryptors, YARA-X rules, and regression tests.

## 1. Execution Pipeline

Trace failures through this exact sequence in `src/rat_king_parser/config_parser/rat_config_parser.py`:

1. **Payload load (`DotNetPEPayload`)**: Loads the PE with `dnfile.dnPE(..., fast_load=True, clr_lazy_load=True)` and parses only `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`. Indexes `MethodDef` (skipping `Rva == 0`, computing Tiny `1 + (flags >> 2)` and Fat `header_size + code_size` with `header_size >= 12`), `Field`, and `FieldRva`.
2. **YARA-X family scan**: `DotNetPEPayload._match_yara()` returns `matches[0].identifier` (or `"No match"`).
3. **Config method discovery**:
   - Fast path (`_get_config_verify_hash_method`): Searches `_PATTERN_VERIFY_HASH`, maps hit offset to the parent method via `method_from_instruction_offset(hit.start(), step=1)` (next method by file offset, usually `.cctor`), and requires `>= _MIN_CONFIG_LEN_FLOOR` (`5`) items (or `"UrlHost"`).
   - Fallback (`_get_config_cctor_brute_force`): Enumerates all `.cctor` methods, pre-extracts raw items once per method, sorts descending by raw item count (`has_url_host` or `>= _MIN_CONFIG_LEN_CEILING` (`9`) first, down to `5`), and returns the first candidate that decrypts/decodes.
4. **CIL item extraction (`config_item.parse_config_items`)**:
   - Primary path walks ECMA-335 CIL instruction boundaries (`_extract_cil_il_bytes` + `_decode_cil_instructions`) and matches `stsfld` (`0x80`) assignments.
   - Falls back to regex `ConfigItem.parse_from()` only when a method body has no valid Tiny/Fat header or contains undecodable IL.
   - Resolves `#US` tokens (`0x70xxxxxx`) via `user_string_from_rva()`, `FieldDef` tokens (`0x04xxxxxx`) via `field_name_from_rva()`, and byte arrays via `byte_array_from_size_and_rva()`.
5. **Decryption (`_attempt_decryption`)**:
   - Runs `SUPPORTED_DECRYPTORS` in order (`src/rat_king_parser/config_parser/utils/decryptors/__init__.py`):
     1. `ConfigDecryptorAESWithIV` (PBKDF2-SHA1 + 32B HMAC + 16B IV + AES-CBC/ECB/CFB)
     2. `ConfigDecryptorAESWithIV_pbkdf` (PBKDF2-SHA1 deriving 32B key + 16B IV from hardcoded password + byte-array salt)
     3. `ConfigDecryptorRijndael` (MD5 key + AES-CBC/CFB/ECB)
     4. `ConfigDecryptorECB` (MD5-derived AES-ECB or 3DES-ECB from field or hardcoded `#US` string)
     5. `ConfigDecryptorDecryptXOR` (plaintext config + `hex_arr:hex_arr2` XOR-decoded string list)
     6. `ConfigDecryptorRandomHardcoded` (plaintext config + `hardcoded_hosts` extracted from random-domain helper)
     7. `ConfigDecryptorPlaintext` (always last; requires `>= MIN_THRESHOLD_MATCH` (`3`) fields in `KNOWN_CONFIG_FIELD_NAMES`)
6. **Normalization & obfuscation check**:
   - `-n` / `remap_config=True` runs `_remap_config()` + `check_key_n_value()` (`config_normalization.py`).
   - `_is_likely_obfuscated_config()` flags non-ASCII keys or configs with no underscore-stripped key in `KNOWN_CONFIG_FIELD_NAMES_NORMALIZED`, renaming keys to `obfuscated_key_1..N` unless `-p` / `preserve_obfuscated_keys=True`.
7. **MACO wrapper (`src/rat_king_parser/extern/maco/rkp_maco.py`)**: Calls `RATConfigParser(..., remap_config=True)` and maps `Mutex`, `Ports`, `Version`, `Group`, `key`/`salt` (`Encryption`, requires `maco>=1.2.22`), IPs/domains/URLs, and `other`.

## 2. Inspecting a New Sample

Before editing code, inspect the target binary statically (never execute malware on the host):

1. Open the sample in dnSpy (`IL with C#` view) or inspect metadata with `dnfile` / `DotNetPEPayload`:
   ```bash
   uv run --python 3.14 --with-editable . python -c '
   from rat_king_parser.config_parser.utils.dotnetpe_payload import DotNetPEPayload
   p = DotNetPEPayload("sample.bin")
   for m in p.methods_from_name(".cctor"):
       print(m.name, hex(m.token), hex(m.rva), hex(m.offset), m.size)
   '
   ```
2. Run the parser with debug logging to see where extraction stops:
   ```bash
   uv run --python 3.14 --with-editable . rat-king-parser -d sample.bin
   ```
3. Identify the exact gap using CIL opcodes and metadata token prefixes:

| Opcode / Token | Hex | Meaning |
|---|---|---|
| `ldnull` | `0x14` | Push `null` |
| `ldc.i4.m1` .. `ldc.i4.8` | `0x15` .. `0x1E` | Push `-1` .. `8` (`0x16`/`0x17` also bool `False`/`True`) |
| `ldc.i4.s <int8>` | `0x1F` | Push signed 8-bit int or `SpecialFolder` enum |
| `ldc.i4 <int32>` | `0x20` | Push signed 32-bit int |
| `dup` | `0x25` | Duplicate stack top (used in `InitializeArray` byte-array init) |
| `call <methodTok>` | `0x28` | Direct method call |
| `callvirt <methodTok>` | `0x6F` | Virtual method call |
| `ldstr <usTok>` | `0x72` | Load `#US` string (`0x70xxxxxx`, little-endian in IL) |
| `newobj <ctorTok>` | `0x73` | Construct object (`0x06xxxxxx` or `0x0Axxxxxx`) |
| `ldsfld <fieldTok>` | `0x7E` | Load static field (`0x04xxxxxx`) |
| `stsfld <fieldTok>` | `0x80` | Store static field (`0x04xxxxxx`) |
| `newarr <typeTok>` | `0x8D` | Allocate array |
| `ldtoken <fieldTok>` | `0xD0` | Load `FieldRva` backing field token |

Token masks in `src/rat_king_parser/config_parser/utils/dotnet_constants.py`:
- `MDT_FIELD_DEF = 0x04000000` (1-based RID into `mdtables.Field`)
- `MDT_METHOD_DEF = 0x06000000` (1-based RID into `mdtables.MethodDef`)
- `MDT_STRING = 0x70000000` (byte offset into `#US` heap: `rva & 0x00FFFFFF`)

## 3. Extension Playbook (Choose What Differs)

### Case A: New Plaintext Field Names or Aliases Only
1. Add field names to `KNOWN_CONFIG_FIELD_NAMES` in `src/rat_king_parser/config_parser/utils/decryptors/config_decryptor_plaintext.py` (needed when plaintext matching hits `MIN_THRESHOLD_MATCH = 3` or to avoid false obfuscation detection).
2. Add canonical mappings to `normalized_keys` in `src/rat_king_parser/config_parser/utils/config_normalization.py` (underscores are stripped automatically at lookup time).
3. If introducing a new normalized top-level key consumed by MACO, update `MAP_KNOWN_PLAINTEXT_CONFIG_KEYS` or field handling in `src/rat_king_parser/extern/maco/rkp_maco.py`.

### Case B: New CIL Config-Loading Pattern
1. Check whether `config_item.py` already covers the pattern (for example, `ldstr ; call ; stsfld` is already handled by both `parse_config_items()` and `EncryptedStringConfigItem`).
2. If a new pattern is required in `src/rat_king_parser/config_parser/utils/config_item.py`:
   - Update **both** the CIL walker in `parse_config_items()` **and** the regex fallback `ConfigItem` subclass.
   - Keep `SUPPORTED_CONFIG_ITEMS` bucket ordering intact (`Bool`, `ByteArray`, `Int`, `Null`, `SpecialFolder`, `EncryptedString`) so `obfuscated_key_1..N` ordering stays deterministic across existing samples.
   - Use `field_sig_lookup` (`_is_primitive_int_field`) when distinguishing `ldc.i4.s` primitive integers from `SpecialFolder` enums.
   - If config values live in `[DefaultSettingValue(...)]` custom attributes instead of `.cctor`, use `DotNetPEPayload.custom_attribute_from_type(namespace, typename)`.

### Case C: New Decryptor or Deobfuscator
Create `src/rat_king_parser/config_parser/utils/decryptors/config_decryptor_<name>.py`, subclass `ConfigDecryptor`, export it in `decryptors/__init__.py` (`__all__`), and insert it into `SUPPORTED_DECRYPTORS` **before** `ConfigDecryptorPlaintext`.

Enforce every invariant below:
- **Binary-level caching**: Scan `self._payload` for crypto markers in `__init__` and raise `IncompatibleDecryptorException` if absent. `RATConfigParser` caches decryptor instances and incompatible classes per binary.
- **Per-config state reset**: Implement `reset_per_config_state()` to clear mutable per-`.cctor` state (`self.key`, `self.salt`, etc.) without discarding binary-level metadata.
- **Zero-decryption guard**: Raise `ConfigParserException` if `successfully_decrypted_count == 0` (exception: builder/template configs with 0 decryption attempts like `AESWithIV`). Otherwise, the decryptor will swallow plaintext configs and report false-positive keys.
- **Binary regex flags**: Always compile IL byte regexes with `re.DOTALL` (byte `0x0A` commonly appears in RVAs, tokens, and lengths).
- **Safe decoding & validation**:
  - Use `strict_b64decode()` from `config_decryptor.py` so plaintext strings or `%Placeholder%` markers are skipped.
  - Use `decode_bytes()` from `data_utils.py`. Never bypass its control-character or UTF-16LE guards: ECB fallback (`rstrip(b"\x00")` on unpad failure) relies on `decode_bytes()` rejecting random wrong-key blocks.
  - Wrap per-entry `decode_bytes()` in `try/except ConfigParserException` when a list mixes encoded and plaintext entries (see `ConfigDecryptorDecryptXOR._decode_encoded_strings()`).
- **Crypto & DoS hygiene**: Use `pycryptodomex` (`Cryptodome.*`) and `hashlib.pbkdf2_hmac` with lazy derivation and an upper bound on PBKDF2 iterations (e.g., `_MAX_PBKDF2_ITERATIONS`).
- **Logging & stdout**: Never `print()` to stdout (CLI outputs JSON on stdout). Use lazy `%s`/`%d`/`%r` logging formatting.
- **Dependencies**: If importing any new third-party package directly, declare it in `pyproject.toml` (`dependencies` or `optional-dependencies.maco`).

### Case D: New Family YARA-X Rule
1. Add the rule to `src/rat_king_parser/yara_utils/rules.yar`.
2. Add mutual-exclusion clauses when a new family shares strings/IL with an existing family (for example, `asyncrat` excludes `$dcrat*`, and `dcrat` excludes `$venom*`) because `_match_yara()` returns the first matching rule identifier.
3. Recompile `src/rat_king_parser/yara_utils/rules.yarc` with `yara-x`:
   ```bash
   uv run --python 3.14 --with-editable . python src/rat_king_parser/yara_utils/recompile.py
   ```
4. Add a synthetic matching blob for the new family to `test_yara_x_compiled_rules_match_all_bundled_families()` in `tests/test_framework.py`.

## 4. Testing & Verification

Fork PRs cannot decrypt `tests/samples.enc.zip`, so every new CIL pattern, decryptor, normalization rule, MACO change, or YARA rule **must** have synthetic unit tests in `tests/test_framework.py` using `_StubPayload`, `_tiny_method`, `_fat_method`, and `_token`.

Run linting, unit tests, and skill validation before committing:

```bash
ruff check src/ tests/
uv run --python 3.14 --with-editable . --with pytest python -W default -m pytest tests/ -v
```

If golden samples are present in `tests/samples/`, verify `tests/test_known_samples.py` passes with zero unexpected diffs in `tests/expected/*.json`.

If adding a new golden sample (maintainers with sample zip access):
1. Add the sample to `tests/samples.enc.zip`.
2. Add the expected JSON output to `tests/expected/<sha256>.json` containing `sha256`, `yara_possible_family`, `key`, `salt`, and `config`.
