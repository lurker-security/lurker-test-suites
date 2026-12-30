# Lurker test suites for AirStrike

**Can the installed CLI create a file vault, write data, close it and
recover the same bytes in a new session?** One deterministic case asks
that question on eleven dedicated Hosts. AirStrike schedules the work
and reports each stage separately.

| Spec Matrix | Scope | Initial state |
| --- | --- | --- |
| [Vault Lifecycle](docs/smoke.md) | 132 supported file-vault variants on six Linux distributions, four BSDs and macOS | **11 defaults ticked**, 121 alternatives unticked |
| [Vault Key Management](docs/keys.md) | Generate, add, verify, replace and remove credentials. Check refusal to remove the last usable key | Disabled |
| [Filesystems](docs/filesystems.md) | Writable formats, experimental writes, creation refusals and read-only imports | Disabled |
| [Command line](docs/frontends.md) | Command catalog, argument checks and a file round trip | Disabled |
| [Native desktop](docs/frontends.md) | Launcher resources, Slint forms, credentials, themes and file operations | Disabled |
| [Physical drives](docs/devices.md) | Inactive fixture requirements and refusal scenarios | Disabled, unticked and unbound |

These declarations draw on the Lurker CLI, native desktop and the original
`tools/lurker-test-suites` recipes at revision `0b3c406927ca`. The
`vault-smoke` Campaign adapts S03 for a short round trip and V01 for
explicit formats. A pass confirms the recorded observations
for that Host and build. Full platform qualification has a wider scope.

## Pick another filesystem

Open **Spec matrices → Vault Lifecycle → Specification**. Each Linux Host
has seven filesystem rows for LUKS2 and seven for VeraCrypt. The matrix
uses all FS values by default. AirStrike limits each Host to combinations
supported by the [stable file profiles](docs/filesystems.md#select-a-route).

For example, find **Ubuntu · Linux · LUKS2 · ext4 · Keyfile**, tick the
checks you want and save. Preview **Vault lifecycle smoke** and narrow
the launch to Ubuntu, LUKS2 and ext4 for that row alone. The preview
should contain one assignment. A missing Host grant blocks the row.
The [command mapping](docs/smoke.md#select-a-format) keeps each
combination tied to its own reviewed worker command.

## Inspect the catalog offline

Use Python 3.12 or newer with the standard library. The commands below
use `uv` and `jq`. Exporting the definition and running the local tests
require no Host connections or installed Lurker package.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
uv run --no-project --python 3.12 python -B -m suite > "$work/definition.json"
jq '.matrices[] | {name, dimensions, rows: (.variants | length)}' "$work/definition.json"
uv run --no-project --python 3.12 python -B -m unittest discover -s tests
```

Add `--smoke-only` after `-m suite` for an export limited to the eleven
default file vaults. The generator keeps one ordered list of columns per
matrix. A tick declares a requirement. A case supplies the checks. Some
ticked cells still need an implementation or a worker grant.

## Connect a dedicated Target

Use an AirStrike release with matrix profiles and command maps. Set `AIRSTRIKE_URL`
and `AIRSTRIKE_TOKEN_FILE` for the CLI. Set `LURKER_TARGET` to the ID of a
dedicated Target and record the installed build as its source revision.

1. Configure each SSH worker for that Target. The binding key equals the
   Host key printed below. Keep addresses, credentials and operator profiles
   outside Git.
2. Install the matching CLI and review the [smoke worker setup](docs/smoke.md).
   Register `vault-smoke` as a fixed command using a reviewed copy of
   [the runner](runner/vault_smoke.py). Each Host needs an isolated
   scratch directory and a worker timeout of at least 900 seconds. Register
   the [additional commands](docs/smoke.md#select-a-format) you intend to use.
3. Check the active Target and the permitted binding names before import.

```bash
target=${LURKER_TARGET:?Set the dedicated Lurker Target ID}
airstrike target "$target" > "$work/base.json"
jq '.target | {id, name, revision, source_revision}' "$work/base.json"
jq -r '.hosts[] | [.binding, .platform, .architecture] | @tsv' "$work/definition.json"
airstrike bindings "$target"
```

**Import replaces the complete working definition.** The command below
preserves Agent settings. Use a fresh Target or first reconcile local
inventory, cases, programs and user edits against `$work/base.json`.
Subsequent changes made in the clients remain in AirStrike until you
choose to incorporate them into these sources. The reviewed revision
prevents overwriting concurrent changes.

```bash
airstrike import "$target" "$work/definition.json" \
  --revision "$(jq -er .target.revision "$work/base.json")" \
  --keep-agents --reason "Load Lurker matrices and file-vault smoke" > "$work/import.json"
airstrike matrix "$target"
airstrike preview "$target" --campaign vault-smoke > "$work/plan.json"
jq '.assignments[] | {case, hosts, config, blocked, checks: (.checks | length)}' "$work/plan.json"
```

## Run just the file-vault smoke

The starter selection contains **11 assignments, 10 checks each**. The
following guard compares their configurations with the default export,
so a later change from Btrfs to ext4 also requires review. Start only after
checking that each Host is available and its scratch space is safe.
No Agent or model call is needed.

```bash
uv run --no-project --python 3.12 python -B -m suite --smoke-only > "$work/defaults.json"
jq -e --slurpfile defaults "$work/defaults.json" '
  (.truncated == false) and
  (.assignments | length == 11) and
  ([.assignments[].config] | sort) ==
    ([$defaults[0].matrices[0].variants[].config] | sort) and
  all(.assignments[];
    .case == "vault-smoke" and .hosts == [.config.host] and
    .blocked == "" and (.checks | length == 10))
' "$work/plan.json" >/dev/null || exit 1
run=$(airstrike start "$target" --plan "$work/plan.json" | jq -er .id)
airstrike run "$target" "$run" --wait > "$work/run.json"
jq '.assessment | {verdict, counts}' "$work/run.json"
airstrike matrix "$target" show vault-lifecycle --run "$run"
```

In **Spec Matrices → Vault Lifecycle**, open the run and select a light
to inspect the observation and job log. Check both cleanup and exit status.
If a worker reports retained resources, resolve their ownership before
retrying. To isolate one Host, add `--host` and its key to the preview
command. Add `--when method=LUKS2 --when fs=ext4` to select only that format
on a Linux Host with that row ticked.

AirStrike source and operator documentation are available at
https://github.com/tf-wingman/airstrike
