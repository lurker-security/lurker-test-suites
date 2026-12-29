# CLI and native desktop

The [interface matrices](../suite/frontends.py) describe four opt-in
cases. Each has eleven possible Host variants. The **Vault lifecycle
smoke** campaign leaves all four disabled. A tick records desired
coverage. It supplies no evidence of execution.

| Worker command | Artifact argument | What a successful run establishes | Step timeout |
| --- | --- | --- | ---: |
| `cli-contract` | Installed `lurker` executable | All 25 public actions appear once, version syntax is valid, mount and unmount help match their canonical actions, and the two deliberate errors return the expected diagnostics and exit 1 | 180 s |
| `cli-age` | Installed `lurker` executable | The embedded age benchmark reports one verified 4 MiB file round trip on this OS, with positive elapsed time and consistent throughput | 210 s |
| `desktop-package` | Installation prefix or `Lurker.app` directory | The desktop entry or app bundle points to the native executable. Its helper and expected icon resources are present | 30 s |
| `desktop-components` | Native `lurker-desktop` test executable | Six named Slint tests execute and pass individually using the software renderer | 1,140 s |

## Bind a case

Give an approved login user a reviewed copy of the [runner](../runner/frontends.py).
Pin each worker command to the host's Python 3 executable and the argument
list `["-I", "-S", "/absolute/path/frontends.py", "COMMAND", "ARTIFACT"]`.
Use the exact command name from the table and the absolute path to the
corresponding artifact. Match the worker timeout to the selected case.
Keep the artifact and test sources at the same Lurker revision. Enable only
the desired case in AirStrike and preview its Host selection before launch.

For Linux the desktop prefix is typically `/usr`, for NetBSD `/usr/pkg`,
and for the other BSDs `/usr/local`. The macOS argument is the app bundle
itself. A staged tree with the same layout is also valid. The package case
reads the launcher metadata and checks native executable permissions. It
checks the SVG tag and PNG dimensions on Unix or the ICNS header on macOS.
Package signature, artwork identity and installed GUI startup remain
separate checks.

## Build the native component fixture

In a prepared source workspace on the chosen Host, use Lurker's pinned
toolchain and normal desktop build dependencies. From the Rust workspace
containing `crates/lurker-desktop`, build the test executable once.

```sh
cargo test --locked --no-run -p lurker-desktop --bin lurker-desktop --message-format=json |
  jq -r 'select(.reason == "compiler-artifact" and .target.name == "lurker-desktop" and .profile.test and .executable != null) | .executable'
```

Keep the build checkout available. The render test drops a file from the
compiled crate's manifest directory. Each test runs in its own process
with a fresh home, working directory and temporary directory. Slint supplies
the test window. No graphical login or screenshot comparison is needed.

| Matrix column | Observable behavior |
| --- | --- |
| Render tabs | Vault, Directory, File and Utilities render and expose valid controls |
| Choose method | Unavailable choices leave the current method selected |
| Key slots | The stepper filters invalid input and respects the GELI and LUKS limits |
| Credentials | Changing the active credential editor keeps its drafts separate and submits only the visible choice |
| Switch theme | Appearance changes preserve the current action, method and draft |
| File round trip | The file form encrypts and recovers a private sample, preserves the original bytes and clears credential drafts |

The runner verifies the named Rust test and its one-pass summary. An empty
filter result, ignored test or nonzero exit fails that check. AirStrike
receives fixed markers and failure codes. Raw child output stays private.

## Relationship to Lurker's tests

The CLI cases adapt the command checks from S01, the version, alias and
argument probes from A01 and the age JSON receipt from A02. Help and
refusal probes also check for leftover files in the isolated directories.
Full native storage inventories and the complete CLI argument catalog are
outside this subset. The desktop package checks follow the installed layout
and icon sizes. The component case uses the product's own Rust tests.

Reference paths in the Lurker repository include
`tools/lurker-test-suites/src/lurker_lab/suites/interfaces/cli_smoke.py`,
its siblings `cli_contract.py` and `cli_actions.py`,
`tools/lurker-test-suites/src/lurker_lab/common/recipes/desktop_assets.py`
and `lurker/crates/lurker-desktop/src/main.rs`.
