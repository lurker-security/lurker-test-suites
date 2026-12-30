# File vaults by filesystem

Start with the [vault lifecycle smoke](smoke.md) for one default round trip per Host.
The four optional matrices below let a reviewer ask narrower questions, such as
whether OpenBSD can read an existing ext4 vault and refuse creating one.
**All 120 standalone filesystem cases are disabled.** A tick specifies
required evidence. It cannot enable a case or certify a Host. For a
stable file round trip, tick the format directly in [Vault Lifecycle](smoke.md#select-a-format).
That case reuses fixed worker commands independently of these four matrices.

| Matrix | Commands | Host variants | Evidence |
| --- | ---: | ---: | --- |
| Writable filesystems | 74 | 204 | Reopen a file vault created with an explicit method and filesystem and recover the same bytes |
| Experimental filesystem writes | 18 | 48 | Repeat the round trip on an opted-in development build |
| Filesystem creation refusals | 24 | 64 | Stable CLI rejects the format for the expected reason and leaves the destination absent |
| Read-only filesystem imports | 4 | 4 | Mount a private copy read-only, verify both payloads, refuse a write and preserve the image |

## Select a route

Each [row](../suite/filesystems.py) fixes OS, encryption method, inner
filesystem, route and Host. Six Linux Hosts share the same command names.
A case is exclusive on its assigned Host. Availability of a driver, appropriate
permissions and a suitable installed package must be checked separately.

| Host | Methods | Writable | Experimental writes |
| --- | --- | --- | --- |
| Linux | LUKS2, VeraCrypt | Btrfs, ext4, XFS, NTFS, exFAT, FAT32, ZFS | HAMMER2, UFS1, UFS2 |
| FreeBSD | GELI, VeraCrypt | UFS2, UFS1, ext4, Btrfs, XFS, NTFS, exFAT, ZFS | HAMMER2 |
| NetBSD | CGD | FFSv2, FFSv1, FAT32, NTFS, exFAT, HAMMER2, ZFS | ext4 |
| OpenBSD | softraid CRYPTO, VeraCrypt | FFSv2, FFSv1, NTFS, exFAT | — |
| DragonFly BSD | LUKS1, VeraCrypt | UFS1, HAMMER2, FAT32¹ | ext4, NTFS, exFAT |
| macOS | Apple, VeraCrypt | APFS, exFAT, FAT32, NTFS, ZFS, Btrfs¹, XFS¹ | ext4, UFS2¹ |

¹ VeraCrypt only. Linux has separate privileged and unprivileged routes.
ZFS and experimental Linux writes use the privileged route only. The
installed V01 planner lists two Linux methods in `LINUX_VAULTS`, even
though the accompanying filesystem notes mention three. The table follows
the planner and uses the CLI name `luks2` for its `luks` entry.

## Bind one reviewed command

Stage [filesystems.py](../runner/filesystems.py) and
[vault_smoke.py](../runner/vault_smoke.py) in the same protected directory.
Bind a fixed command named exactly like the case key on the selected Host.
For example, the command for `fs-linux-luks2-ext4-unprivileged` can invoke

```sh
python3 -I -S /opt/airstrike/runner/filesystems.py fs-linux-luks2-ext4-unprivileged
```

Use `--help` to inspect the fixed names. The [smoke prerequisites](smoke.md)
for the login account, trusted CLI, scratch directory and ordinary close
apply. Optional `--scratch` and `--lurker` belong in the Host binding.
No profile accepts a device path or an existing vault as its destination.
There is no installation, driver activation or host reconfiguration step.

- **Writes** use the selected method on both opens. Linux uses a fresh keyfile
  and explicit privilege mode. Other platforms use a disposable passphrase.
  The runner checks a synchronized 8 KiB sample before and after reopening.
  Allow 512 MiB for most images plus at least 128 MiB free. NetBSD HAMMER2
  needs 1,032 MiB and FreeBSD Btrfs needs 4,096 MiB. On macOS, VeraCrypt
  Btrfs and XFS need 2,176 MiB and 640 MiB respectively.
- **Explicit stable Linux writes** require a tracked Lurker session. At both
  opens the runner verifies the private file, mountpoint, method, effective
  mode and writable filesystem from `lurker session status --json`. It
  reports a line such as `PROFILE luks2 ext4 privileged`. The first
  verification gates the Create result, even if that is the only tick.
  An unavailable or ambiguous session fails the check. Other platforms
  verify the round trip with the requested CLI options. Independent native
  format identification and full qualification remain separate.
- **Experimental writes** require `--allow-experimental` in the binding
  and a disposable Host prepared with the corresponding development build.
  The flag changes only the runner's selection policy. A stable-build
  refusal fails a write case.
- **Refusals** run as the login user with no input. Success requires exit
  code 1, empty standard output, the exact stable-build diagnostic naming
  the OS and format, and an empty scratch directory. A prompt, missing
  driver, permission error or unexpected new file fails the case.
  `fs-openbsd-veracrypt-ext4-refuse` tests this independently of reading.

## Read-only imports

OpenBSD ext4 is the stable VeraCrypt reader. APFS on FreeBSD and OpenBSD
and XFS on OpenBSD require a development reader and `--allow-experimental`.
The binding must provide `--scratch` and `--reader-sha256` with the approved
64-character lowercase SHA-256 digest of the **encrypted image**. The raw
filesystem seed has a different digest.

For `fs-openbsd-veracrypt-ext4-reader`, stage a private directory named
`fs-openbsd-veracrypt-ext4-reader.seed` beneath the explicit scratch parent.
Use mode 0700 for the directory and 0600 for its two regular files, all
owned by the login user. Keep them outside Git and AirStrike logs.

- `vault.img` holds a sealed synthetic VeraCrypt image of at most 512 MiB.
- `passphrase` holds the test-only credential, 1–64 printable ASCII bytes
  from `!` through `~`, without a trailing newline.

The runner verifies a fresh copy before passing it to the CLI. It requires
the native read-only flag via Python's `os.fstatvfs`, matching lengths and
hashes for `page.txt` and `bitcoin.pdf`, a refused create and no new entry.
It checks the encrypted copy again after ordinary close. Missing evidence
fails the case. A `RETAINED` marker or interrupted worker without cleanup
evidence calls for the [Host recovery check](smoke.md#evidence-and-recovery)
before reuse.

## Source and checks

The profiles follow Lurker revision `0b3c406927ca`. See
`DIRECTIVES/TEST_SUITES/FILESYSTEMS.md`, `DIRECTIVES/TEST_SUITES/FIXTURES.md`,
`lurker/crates/lurker-core/src/api.rs` and the payload lock at
`tools/lurker-test-suites/fixtures/reader-seeds.json`.
The installed recipes under `tools/lurker-test-suites/src/lurker_lab/suites/`
provide the specific selections.

| Reference | Use |
| --- | --- |
| `planning/catalog.py`, `planning/experimental_filesystems.py`, `planning/qualification_scope.py` | V01 stable and experimental routes, V03 reader scope |
| `linux/linux_create_policy_recipe.py` | L08 refusal evidence, extended here to other unstable formats |
| `bsd/bsd_reader_recipe.py` | V03 imports and O05 separate create refusal |

Run `python -B -m unittest tests.test_filesystems` to check the mappings,
gates, mock CLI outcomes and private reader fixtures without mounting a vault.
