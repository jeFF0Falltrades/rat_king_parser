# Contributing to RAT King Parser

Thanks for contributing to RAT King Parser (RKP). This guide explains how RKP extracts .NET RAT configurations and how to extend it for new families, variants, CIL patterns, decryptors, and YARA-X rules.

> **Using an AI coding agent?** This repository ships a cross-agent skill at [`skills/rat-king-parser-dev/SKILL.md`](skills/rat-king-parser-dev/SKILL.md) (discoverable via `gh skill install jeFF0Falltrades/rat_king_parser rat-king-parser-dev`) and repo guidelines in [`AGENTS.md`](AGENTS.md).

## Development Setup

```bash
pip install -e ".[dev]"
pre-commit install
```

Or run checks directly with `uv` (Python 3.10–3.14 supported):

```bash
ruff check src/ tests/
uv run --python 3.14 --with-editable . --with pytest python -W default -m pytest tests/ -v
```

> Never execute malware samples on your host OS. Perform binary inspection statically (for example with dnSpy/ILSpy or `dnfile` in an isolated environment).

## How RKP Works

RKP uses `dnfile` (backed by `pefile`) through [`DotNetPEPayload`](src/rat_king_parser/config_parser/utils/dotnetpe_payload.py) to load only the .NET CLR directory (`fast_load=True`, `clr_lazy_load=True`) and map metadata tables (`MethodDef`, `Field`, `FieldRva`, `UserStrings`, `CustomAttribute`).

### 1. Locating the Configuration Method

[`RATConfigParser`](src/rat_king_parser/config_parser/rat_config_parser.py) locates the config-initializing method in two stages:

1. **`VerifyHash()` fast path (`_get_config_verify_hash_method`)**: Searches for `_PATTERN_VERIFY_HASH`, resolves the matching instruction offset to its enclosing method, and selects the adjacent method (`step=1`, typically the static constructor `.cctor` of `Settings`):

   ```csharp
   namespace Quasar.Client.Config
   {
       // Token: 0x02000087 RID: 135
       public static class Settings
       {
           // Token: 0x0600028B RID: 651 RVA: 0x0000E2F8 File Offset: 0x0000C4F8
           public static bool Initialize()
           {
               ...
               return Settings.VerifyHash();
           }

           // Token: 0x0600028D RID: 653 RVA: 0x0000E430 File Offset: 0x0000C630
           private static bool VerifyHash() { ... }

           // Token: 0x0600028E RID: 654 RVA: 0x0000E498 File Offset: 0x0000C698
           static Settings() // .cctor
           {
               Settings.VERSION = "gXqfa1E9yGniW4VWnl5FkeenOtkCPXVE52Tt9fhCNeAuqr6bEymGEbHpfYcw7FO6QFvadQBuujgGhJdIBeXZ/g==";
               Settings.HOSTS = "QXCMSAn9RQ/VBoWMf6G0O+GrLCzdhbfe4UgztC/EFgRmGjJe0GzV2Ut/Rix1phYfNFmGl4hxwOg9lUaAlgsH2CL8fiALtHoXO+qs4CAe5hA=";
               Settings.RECONNECTDELAY = 5000;
               ...
           }
       }
   }
   ```

2. **`.cctor` brute-force fallback (`_get_config_cctor_brute_force`)**: If `VerifyHash()` is missing or fails, RKP retrieves every `.cctor` via `methods_from_name(".cctor")`, pre-extracts raw config items once per method, prioritizes candidates with the highest item count (`>= 9` or containing `UrlHost` down to the floor of `5`), and returns the first candidate that successfully decrypts/decodes.

### 2. Reading CIL Assignments in dnSpy

In dnSpy, switch to **`IL with C#`** view on the `.cctor` method to see the raw opcodes and little-endian metadata tokens:

```csharp
// Settings.VERSION = "gXqfa1E9...";
/* 0x0000C6A4 72D4310070 */ IL_0000: ldstr   "gXqfa1E9..."
/* 0x0000C6A9 807D010004 */ IL_0005: stsfld  string Quasar.Client.Config.Settings::VERSION

// Settings.RECONNECTDELAY = 5000;
/* 0x0000C6B8 2088130000 */ IL_0014: ldc.i4  5000
/* 0x0000C6BD 807F010004 */ IL_0019: stsfld  int32 Quasar.Client.Config.Settings::RECONNECTDELAY
```

- `72 D4 31 00 70`: `ldstr` (`0x72`) followed by little-endian `#US` token `0x700031D4` (`0x70000000 | 0x31D4`), resolved via `DotNetPEPayload.user_string_from_rva()`.
- `80 7D 01 00 04`: `stsfld` (`0x80`) followed by little-endian `FieldDef` token `0x0400017D` (`0x04000000 | 0x17D`), resolved via `DotNetPEPayload.field_name_from_rva()`.
- `MethodDef` tokens use `0x06000000 | rid` (1-based index into `mdtables.MethodDef.rows`).

[`config_item.py`](src/rat_king_parser/config_parser/utils/config_item.py) walks real ECMA-335 CIL instruction boundaries (`parse_config_items()`) to extract booleans, byte arrays, integers, `null`, `SpecialFolder` enums (disambiguated from primitive integers via `field_signature_from_rva()`), and strings (`ldstr ; stsfld` and `ldstr ; call ; stsfld`), falling back to regex `ConfigItem` patterns only on non-standard/headerless IL.

### 3. Decrypting Config Strings

When string items are extracted, `RATConfigParser._attempt_decryption()` runs each decryptor in [`SUPPORTED_DECRYPTORS`](src/rat_king_parser/config_parser/utils/decryptors/__init__.py):

1. `ConfigDecryptorAESWithIV` — PBKDF2-SHA1 + HMAC + IV + AES-CBC/ECB/CFB (AsyncRAT, DcRAT, VenomRAT, QuasarRAT)
2. `ConfigDecryptorAESWithIV_pbkdf` — PBKDF2-SHA1 deriving 32-byte key + 16-byte IV from hardcoded password + byte-array salt
3. `ConfigDecryptorRijndael` — MD5-derived key + AES-CBC/CFB/ECB
4. `ConfigDecryptorECB` — MD5-derived AES-ECB or 3DES-ECB (field key or hardcoded `#US` key; XWorm, XenoRAT variants)
5. `ConfigDecryptorDecryptXOR` — Plaintext config + `hex_arr:hex_arr2` XOR-decoded string list
6. `ConfigDecryptorRandomHardcoded` — Plaintext config + `hardcoded_hosts` list from random-domain selector method
7. `ConfigDecryptorPlaintext` — Fallthrough matching `>= MIN_THRESHOLD_MATCH` (`3`) known field names

## Extending RKP

### Adding New Plaintext Field Names or Aliases

1. Add new field names to `KNOWN_CONFIG_FIELD_NAMES` in [`config_decryptor_plaintext.py`](src/rat_king_parser/config_parser/utils/decryptors/config_decryptor_plaintext.py).
2. Add canonical normalization mappings to `normalized_keys` in [`config_normalization.py`](src/rat_king_parser/config_parser/utils/config_normalization.py) (underscores are stripped automatically).
3. If adding a new semantic field for MACO output, update [`rkp_maco.py`](src/rat_king_parser/extern/maco/rkp_maco.py).

### Supporting a New CIL Config Pattern

1. Edit [`config_item.py`](src/rat_king_parser/config_parser/utils/config_item.py): update **both** `parse_config_items()` (CIL walker) and the corresponding regex fallback `ConfigItem` subclass.
2. Preserve the `SUPPORTED_CONFIG_ITEMS` bucket order (`Bool`, `ByteArray`, `Int`, `Null`, `SpecialFolder`, `EncryptedString`) so `obfuscated_key_1..N` numbering remains stable.
3. For configs stored in `[DefaultSettingValue(...)]` custom attributes rather than `.cctor`, use `DotNetPEPayload.custom_attribute_from_type(namespace, typename)`.

### Adding a New `ConfigDecryptor`

1. Create `src/rat_king_parser/config_parser/utils/decryptors/config_decryptor_<name>.py` subclassing `ConfigDecryptor`.
2. Export it in [`decryptors/__init__.py`](src/rat_king_parser/config_parser/utils/decryptors/__init__.py) and add it to `SUPPORTED_DECRYPTORS` **before** `ConfigDecryptorPlaintext`.
3. Follow the decryptor contract:
   - Scan binary-level markers in `__init__` and raise `IncompatibleDecryptorException` if absent (instances and incompatibility are cached per binary).
   - Reset per-`.cctor` state (`self.key`, `self.salt`, etc.) in `reset_per_config_state()`.
   - Raise `ConfigParserException` if 0 strings decrypt so plaintext samples are not falsely claimed.
   - Pass `re.DOTALL` on binary regexes (`0x0A` appears in tokens, RVAs, and lengths).
   - Use `strict_b64decode()`, `decode_bytes()`, `Cryptodome.*`, `hashlib.pbkdf2_hmac` (with an upper iteration cap), and lazy `%s` logging (never `print()` to stdout).
   - Declare any new direct third-party dependencies in [`pyproject.toml`](pyproject.toml).

### Adding or Updating YARA-X Family Rules

1. Edit [`src/rat_king_parser/yara_utils/rules.yar`](src/rat_king_parser/yara_utils/rules.yar). When adding a derivative family, add mutual-exclusion guards on parent rules if needed (e.g., `not any of ($dcrat*)` on `asyncrat`) because `_match_yara()` returns the first matching rule identifier.
2. Recompile the bundled `rules.yarc` with `yara-x`:

   ```bash
   python src/rat_king_parser/yara_utils/recompile.py
   ```

3. Add a synthetic test blob for the new family in `test_yara_x_compiled_rules_match_all_bundled_families()` inside [`tests/test_framework.py`](tests/test_framework.py).

## Pull Request Checklist

- Add synthetic unit tests in [`tests/test_framework.py`](tests/test_framework.py) covering new IL patterns, decryptors, edge cases, and YARA rules (fork PRs cannot decrypt `tests/samples.enc.zip`, so unit tests are the primary CI gate).
- Run `ruff check src/ tests/` (0 errors) and `pytest tests/ -v -W default` (0 failures/warnings).
- If adding new direct imports, declare them in [`pyproject.toml`](pyproject.toml).
- Keep PR descriptions concise and reference relevant issues.
