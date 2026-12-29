# Vault Key Management

The [Spec Matrix](../suite/keys.py) has ten variants across OS, encryption
method, credential and initial key state. A tick means the operation matters
for that variant. **All eleven cases are disabled by default.** The vault
smoke campaign leaves these cases out.

The starting state changes the expected outcome. On Linux LUKS2, removing
the last usable credential must fail and preserve access. Removing one of
two usable credentials must succeed when authorized with the survivor.
The two cases use independent fixtures.

## Worker commands

Each operator-owned command runs [key_management.py](../runner/key_management.py)
as a login user with the single fixed argument below. Use an absolute Python
interpreter and script path, with Python options `-I -S -B`. The runner
accepts no user paths, device names, passphrases or existing vaults.

| Command | Argument | Evidence required before PASS |
| --- | --- | --- |
| `key-generate` | `generate` | A private 32-byte file, explicit refusal to overwrite it, unchanged identity and bytes, correct default and custom passphrase formats |
| `key-add` | `add` | Both original and additional credentials authenticate independently after `addKey` |
| `key-test` | `test` | `testKey` reports verification without a mapping and the image is unchanged |
| `key-replace` | `replace` | `changeKey` enrolls a replacement and retires the original credential |
| `key-remove` | `remove` | The surviving credential still works and the removed credential loses access |
| `key-last` | `last` | `removeKey` refuses for the last-slot reason, leaves every byte unchanged and preserves access |

The six OS-specific generation cases use the same portable command. Each
of the five Linux keyslot cases creates its own 40 MiB regular file and
private keyfiles. The system `cryptsetup` supplies the LUKS2 header and
independently verifies the fixture credentials without mounting or opening
a mapping. The runner checks the image identity around each operation and
compares the raw payload region with its initial contents. The separate
[lifecycle case](smoke.md) tests persistence through the mounted filesystem.

Each runner invocation captures CLI output privately and emits a fixed
PASS marker only after cleanup. An unexpected exit or unrelated diagnostic
cannot satisfy a refusal. The [unit tests](../tests/test_keys.py) use a fake
CLI and cover damaged data, stale access, wrong diagnostics and output privacy.

## Coverage boundaries

The initial selection has 28 ticked cells. Thirteen have case mappings,
including the generation check reused across eight rows. Fifteen still
need implementations. These include passphrase-only and non-Linux
maintenance paths and the two full-slot refusal checks. An occupied single
slot would provide insufficient evidence for exhaustion of all slots.
Inapplicable operations and deliberately unticked cells remain distinct.

The references below are paths in the Lurker repository.

- `tools/lurker-test-suites/src/lurker_lab/suites/interfaces/credential_smoke.py`
  and `generated_passphrase.py` supply the S08 generation requirements.
- `tools/lurker-test-suites/src/lurker_lab/suites/linux/linux_keyslot_control.py`
  supplies the L01 isolated regular-file and independent verification model.
- `lurker/crates/lurker-core/src/actions/catalog.rs` and
  `lurker/crates/lurker-desktop/src/navigation.rs` describe the available operations.
- `lurker/crates/lurker-core/src/actions/luks.rs` and
  `lurker/crates/lurker-core/src/keyslots.rs` define replacement and removal.
