# Lurker test suites

AirStrike manages this test repository. Keep the Lurker source in a separate
checkout. Each assessment records the product revision it used.

## Review the tests

| Question | Start here |
| --- | --- |
| Which parts of the product did AirStrike inspect? | [Software inventory](inventories/software.json) and [product assessment](analysis/assessment.json) |
| Which tests did it select or omit? | [Scope decisions](scope/plan.json) |
| Which actions, inputs and outcomes define a test? | [Suites](suites/) and [case families](cases/) |
| Which steps use shared state across a user task? | [End-to-end procedures](procedures/) |
| Which checks have an implementation? | [Design index](inventories/design.json), [bindings](bindings/) and [native tests](tests/) |
| How does a run collect and report evidence? | [Run profiles](profiles/) and [report template](templates/report.json) |

In AirStrike, open **Plan** for the assessment and gaps. Open **Suites** for
each procedure, its supported variants, the checks and their evidence.
Drafts can run. A release review requires acceptance of the exact design
revision. An unavailable observer, target or test hook leaves a gap.

## Run a selection

1. Configure the source and this checkout for the same product. Use the
   matching source revision and a matching build. Select only approved targets.
2. Provide the Linux command binaries under `/product` and the Rust workspace
   under `/source/lurker` in the isolated worker. The controller supplies
   read-only snapshots. Keep machine paths and credentials out of this repository.
3. In **Runs**, select the cases, variants, procedures and targets. Check the
   required capabilities. Start the campaign.
4. Review failures, blocked checks, unfinished work and cleanup separately.
   For a manual check, record the actual observation on the specified system.
   A Linux result gives no evidence for a native BSD or macOS requirement.

Use disposable synthetic inputs. Keep physical devices, real credentials,
personal files and privileged operations out of automated runs. A manual
procedure describes the required environment. It grants no permission to
change that environment.

## Keep run output local

Commit the reusable test assets. Keep logs, raw results, traces, screenshots,
filled summaries and reports in the ignored `runs/<run-id>/` directory. Open
`summary.html` or `report.html` there. The matching Markdown files are
`summary.md` and `report.md`. A fresh checkout has no run evidence or approvals.
