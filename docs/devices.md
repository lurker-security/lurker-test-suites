# Physical drives

**Inactive in this release.** There is no assigned drive. The text
`/dev/sdx` in the matrix description is only an illustration. That name
could identify real storage on a particular machine.

The [matrix source](../suite/devices.py) contributes twelve candidate
profiles and four parameterized cases. Every cell is off, every case is
disabled and no campaign selects one. All steps reference the intentionally
unbound command `device-unavailable-no-worker`. Keep that name unbound.
Even changing a tick and enabling a case supplies no implementation,
hardware identity or access grant. The [static tests](../tests/test_devices.py)
verify these properties without opening any device.

## Candidate profiles

The table records one candidate filesystem per native adapter. A drive
class describes the expected fixture. No row authorizes an operation or
claims hardware qualification.

| OS | Method and filesystem | Intended fixture and evidence |
| --- | --- | --- |
| Linux | LUKS2 with Btrfs, LUKS1 or VeraCrypt with ext4 | Dedicated data partition. Confirm the partition and mapper identities and check for existing holders |
| FreeBSD | GELI or VeraCrypt with UFS2 | Isolated GEOM data partition. Check the provider graph, parent serial and partition identity |
| NetBSD | CGD with FFSv2 | GPT data wedge. Verify that recovery parameters stay bound to the partition UUID across sessions |
| OpenBSD | softraid CRYPTO or VeraCrypt with FFSv2 | Whole scratch disk for CRYPTO, dedicated disklabel partition for VeraCrypt. Check geometry and disk identity |
| DragonFly BSD | LUKS1 with UFS1 or VeraCrypt with HAMMER2 | GPT data partition. Check storage UUID, offset, length and native backing identity |
| macOS | Apple with APFS or VeraCrypt with exFAT | Non-startup data partition for Apple, external GPT data partition for VeraCrypt. Check the parent and partition identity |

## What a future fixture would need to prove

A future hardware suite would need a separate, reviewed implementation.
It would require explicit approval for a disposable fixture, independent
identity verification, exclusive ownership and a native resource baseline.
An absent fixture, uncertain identity or conflicting owner must block the
case. These conditions supply no evidence about the product.

| Case | Starting condition | Expected evidence |
| --- | --- | --- |
| `device-confirmation` | Creation lacks destructive confirmation | Refusal for that reason, original signature preserved |
| `device-size` | A physical target receives a file size | Refusal for the size option, unchanged partition table and data |
| `device-busy` | The isolated fixture is already mounted | Refusal for the existing use, identical mount and original bytes |
| `device-lifecycle` | Authorized, idle fixture | Create and open the expected format. Sync a known payload, close, reopen, verify bytes and release only the resources acquired for this case |

Assess each refusal independently. A setup failure or an arbitrary nonzero
exit cannot satisfy a refusal check. Cleanup must account for the fixture
even if a later observation fails.

## References in Lurker

- `tools/lurker-test-suites/src/lurker_lab/suites/qa_planner.py` clears
  device assignments and physical test permissions during package QA.
- `tools/lurker-test-suites/src/lurker_lab/suites/planning/inventory.json`
  defines the S03 and V01 file-vault lifecycle and release evidence.
  The physical profiles adapt these expectations for separate future work.
- `lurker/crates/lurker-core/src/actions/route.rs` checks creation options.
  `lurker/crates/lurker-core/src/api.rs` limits filesystem choices by target.
- `DIRECTIVES/SPECS/CATALOGS/VAULTS.md` and the native adapters under
  `lurker/crates/lurker-core/src/` describe each platform's admission rules.
