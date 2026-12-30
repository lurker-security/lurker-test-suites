# Vault lifecycle smoke

The [Vault Lifecycle matrix](../suite/lifecycle.py) maps one reusable
`vault-smoke` case to 132 stable file-vault variants. The **Vault lifecycle
smoke** campaign includes each row with at least one ticked check. It
starts with the eleven Host defaults below. Each default assignment asks
the installed Lurker CLI to create one **new 512 MiB regular file**.

| Host family | First open | Expected default FS | Credential |
| --- | --- | --- | --- |
| Linux | LUKS2 | Btrfs | Binary keyfile |
| FreeBSD | GELI | UFS2 | Passphrase |
| NetBSD | CGD | FFSv2 | Passphrase |
| OpenBSD | softraid CRYPTO | FFSv2 | Passphrase |
| DragonFly BSD | LUKS1 | UFS1 | Passphrase |
| macOS | Apple disk image | APFS | Passphrase |

For these defaults the [runner](../runner/vault_smoke.py) omits method,
cipher and filesystem on creation. It specifies the expected method on
first open, then uses
automatic detection on reopen except for CGD, which needs its original
parameters. The FS column records the expected platform default. This
small test measures the round trip. Full native filesystem identification,
key management, device testing and experimental profiles have separate scopes.

## Select a format

Choose FS and encryption values in the matrix editor. The matrix's eleven
profiles map each OS and method to its supported Hosts, credentials and
[writable filesystems](filesystems.md#select-a-route). **Use all values**
includes all supported combinations. The 121 non-default rows start
unticked. Tick the checks on the rows you want, save and preview the
campaign. Each selected row starts its own file-vault round trip.

For example, after ticking Ubuntu, LUKS2 and ext4 in the full matrix,
preview that single row with the CLI.

```bash
airstrike preview "$LURKER_TARGET" --campaign vault-smoke --host ubuntu \
  --when method=LUKS2 --when fs=ext4 |
  jq '.assignments[] | {config, hosts, blocked, checks: (.checks | length)}'
```

The case has a command map with 62 routes. Each route specifies all five
dimensions and matches one or more Hosts. The six default formats use
the existing `vault-smoke` binding. The other 56 routes select a fixed
[filesystem command](filesystems.md#bind-one-reviewed-command) with
explicit method and filesystem. For the example above, grant the command
`fs-linux-luks2-ext4-privileged` on Ubuntu using this invocation.

```sh
python3 -I -S /opt/airstrike/runner/filesystems.py fs-linux-luks2-ext4-privileged
```

Linux uses the privileged route and a keyfile. The BSDs and macOS use
their native route and a passphrase. A missing grant blocks that variant.
There is no fallback command. The separate V01 cases stay disabled.
The lifecycle case reuses their reviewed worker commands.
The smaller `--smoke-only` export contains just the default rows and
one fixed command with no command map.

## Operator binding

Bind the fixed AirStrike command `vault-smoke` on each approved Host to
a reviewed copy of the runner. Use a normal login account, its installed
Python 3 and an isolated scratch directory. A typical installed invocation
is `python3 -I -S runner/vault_smoke.py`. A worker can instead supply the
same file on standard input to `python3 -I -S -`. Neither invocation needs a
network connection from the case. Verify the package and Host assignment
before dispatch. The case never installs packages or changes Host settings.

- `--lurker` overrides the installed CLI path. Use an absolute path to a
  protected administrator-owned executable named `lurker`. The default
  paths follow the upstream installed package layout. A verified,
  administrator-owned package extract works too. Point `--lurker` at its
  actual binary, keep the matching `lurker-helper` beside it and preserve
  the package layout. Use protected parent directories without symlinks.
  Keep this package separate from the login user's writable scratch space.
- `--scratch` selects an existing, canonical parent directory. It needs
  at least 640 MiB free for the default case. Defaults are `/var/tmp` and,
  on macOS, `/private/tmp`. Keep paths short on OpenBSD and DragonFly BSD.
  The runner makes a private `as-vault-*` directory. It accepts no source,
  mountpoint, drive, passphrase or arbitrary command arguments.
- The four BSDs use the installed passwordless `sudo -n` for Lurker only.
  Linux lets Lurker use its existing privilege broker. The payload runs as
  the login user. The runner rejects unexpected credential prompts.
- Linux uses a fresh 32-byte private keyfile to avoid interactive
  cryptsetup prompts. Other platforms receive a disposable passphrase
  over a private terminal. The runner withholds terminal output.
- Allow 900 seconds for the command. A stop requests cleanup at the next
  operation boundary. A supervisor should allow up to 300 seconds for an
  in-flight open and ordinary close before escalating an interruption.

### DragonFly BSD prerequisite

The current boot needs the stock `dm`, `dm_target_crypt` and
`dm_target_linear` modules. Lurker's setup checks the mapper control
interface and the `crypt` and `linear` targets. Recheck after a reboot.
The runner reports `device-mapper-unavailable` if the CLI cannot
initialize the device mapper. Have the Host administrator verify the
prerequisites before retrying. The runner makes no kernel changes.

The upstream references are `DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md` and
`tools/lurker-test-suites/src/lurker_lab/common/dragonfly_mapper.py`.

## Evidence and recovery

The runner emits `PASS <stage>` only after each observation succeeds.
The case checks each complete line and checks the final exit code.

The ten checks on a row share one worker command. Unticking **Write** removes
that comparison from the plan. The runner still writes the payload when
another check, such as **Verify data**, needs the round trip. Keep all
ten checks selected for a full round trip. To skip a variant, filter the
launch or untick its entire row. Review the assignments before starting.

| Stage | Observation |
| --- | --- |
| `create` | The CLI published a fresh, private file. CGD also published its parameter file |
| `open` | The test user's directory became a mount owned by that user |
| `write` | A fresh 8 KiB sample was written and synchronized on that mount |
| `read` | The first read matched the sample byte for byte |
| `close` | Ordinary close succeeded and the mountpoint is empty and unmounted |
| `reopen` | The same source opened again with the original credential |
| `persistence` | The second session returned the same bytes and length |
| `release` | Ordinary close released the second mount |
| `cleanup` | The runner removed its known files and the private directory |

A failure emits `FAIL <stage> <reason>` and returns a nonzero exit code.
A payload mismatch can still be followed by a successful cleanup. If the
runner cannot verify safe release, it reports `RETAINED <directory-name>`.
Keep that Host out of subsequent runs until the operator verifies the
original process, session, source and mount state. Treat a killed worker
or lost connection without cleanup evidence the same way. Cleanup avoids
forced detach and recursive deletion.

## Reference and local checks

This procedure adapts S03 from Lurker's
`tools/lurker-test-suites/src/lurker_lab/suites/storage/storage_commands.py`
and `storage_cli_frontend.py`. It reduces the workload to a write/read
session and a second verification session. The upstream suite contains
the extended append, namespace, native device-chain and package checks.

For the method and filesystem defaults, see `VolumeType::default_create_for`
in `lurker/crates/lurker-core/src/model.rs` and `CreateFilesystem::for_vault`
in `lurker/crates/lurker-core/src/api.rs`. On Linux, `linux_workflow.rs`
selects Btrfs by default and `linux_loop.rs` checks for the matching helper
beside the executable first.

Run `python -B -m unittest discover -s tests/smoke` to check the runner
with synthetic mounts, files and terminal prompts. Those tests need no
installed Lurker, storage privileges or remote Hosts.
