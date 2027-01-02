# Code Assurance Engine

**Change assurance with receipts, not confidence scores.**

Code Assurance Engine evaluates an immutable repository candidate against an explicit, reviewer-approved check contract. It returns machine-readable evidence, concrete findings and the gaps that remain unverified — so a green result has a defined scope.

**Status:** v0.1 evidence foundation. The read-only assessment, contract, evidence and reporting workflow is implemented and tested. Execution is a separate deployment track, enabled only after the trusted-host and native-containment prerequisites are approved.

## At a glance

| Area | What it gives you |
|---|---|
| Candidate evaluation | One immutable candidate, identified by content |
| Check contract | Reviewer-approved checks, expected evidence and failure conditions |
| Evidence | Machine-readable observations, findings and unverified gaps |
| Verdicts | A bounded result that never collapses into an unconditional “safe” |
| Privacy | Read-only defaults, redaction and private local reports |
| Authority | Owner-controlled approvals, separate from model output |

## Why it exists

A passing test suite answers a narrow question. It does not say what was checked, what was skipped, what the candidate actually did, or which claims remain unsupported.

Code Assurance makes those boundaries explicit:

- the candidate is frozen and identifiable;
- the checks are agreed before evaluation;
- the evidence is recorded and re-verifiable;
- missing proof is reported as missing, not rounded up to success.

## How it works

1. **Freeze** an immutable repository candidate and record its identity.
2. **Agree** a reviewer-approved check contract covering commands, expected evidence and failure conditions.
3. **Assess** the candidate through the public service and produce findings, observations and gaps.
4. **Reverify** the recorded evidence and produce a private report.
5. **Extend to execution only when approved** through the isolated, owner-controlled lane.

## Verdicts

| Verdict | Meaning |
|---|---|
| `ASSESSED_WITHIN_DECLARED_SCOPE` | The declared checks completed and the evidence supports the stated scope |
| `FINDINGS_PRESENT` | The assessment found issues that need attention |
| `INCOMPLETE` | Required evidence or scope is missing |
| `INVALID_EVIDENCE` | The evidence failed integrity or consistency checks |

The engine never returns an unconditional `SAFE`, `SECURE` or `READY_TO_MERGE`. An empty findings list is not a safety claim.

## Safety model

- Read-only analysis is the default.
- Candidate code execution is a separate, explicitly approved operation.
- Public verification does not promote unauthenticated observations into proof.
- Owner authority is external to the model and the candidate.
- Model-supplied git revisions (`base`/`head`) are refused when they look like options (a leading `-`), resolved to a commit SHA behind `--end-of-options`, and only the SHA is forwarded to git. A revision can never be reinterpreted as a git flag such as `--output=<path>`.
- git runs with a short environment allowlist (`PATH`, `HOME`, `LANG`, `TMPDIR`; `SYSTEMROOT`, `TEMP`, `TMP` on Windows) plus fixed overrides that switch off host and global git config. Provider API keys and anything else in the Hermes process never reach a git child.
- A repository whose own git config (including any `include.path` file) defines a `filter.*` driver is refused before `git status` runs, because status would execute that driver. `git status` and the work-tree `git diff` never run inside submodule work trees, so changes inside a submodule are not listed (a moved submodule commit still is).
- From `/assure` and `hermes assure`, `--state-dir` must sit inside the plugin's own data directory, the same rule the tools apply to `state_dir`. Anything else is refused before a file is written.
- Reports are private by default and can be rendered without external assets.
- Missing evidence stays visible in the output.

### Owner trust root in gateway use

Owner approval (`--owner-keys`) is verified against a path **the caller supplies**, so owner authority is only as strong as control of that path and of access to `/assure`. In a gateway or multi-user deployment, treat the owner-keys path as a privilege boundary: pin it in trusted configuration, keep it outside any directory a model or chat participant can write, and do not let a request choose its own trust root.

## What you can do today

Needs Hermes Agent 1.1.0 or newer.

- Inspect a repository candidate and produce a proposed check contract.
- Run the read-only assessment and status workflow.
- Reverify evidence and generate a private report.
- Integrate through the public service, CLI and native plugin surfaces.
- Use the recorded verification harness to validate the evidence chain.

## Disclosure

- Adds 6 `assure_*` tools, `hermes assure` and `/assure`.
- **Reads** the candidate repository read-only with git (a minimal git environment; option-like refs and
  repositories that define filter drivers are refused).
- **Runs** repository code only in `assure_run`, which refuses unless the assessment is APPROVED and its venue
  gates pass.
- **Stores** everything in the plugin's data folder, including an explicit `--state-dir`. Reports are local files.
- **Owner approval** uses the `--owner-keys` file you name, so it is only as strong as your control of that file
  and of `/assure`.
- **Sends** nothing to third parties: no stored credentials, telemetry or self-update.

## Roadmap

- Complete the trusted-host and native-containment execution path.
- Add the approved end-to-end owner-signed journey as a production lane.
- Broaden check recipes and evidence adapters.
- Publish stable compatibility and deployment guidance.

## Documentation

- [Documentation index](docs/README.md)
- [Threat model](docs/threat-model.md)
- [Provenance](docs/provenance.md)
- [Compatibility](docs/compatibility.md)
- [Check recipes](docs/check-recipes.md)
- [Research decisions](docs/research-decisions.md)
- [Current pickup state](TODO.md)

Licensed under Apache-2.0. See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Repository: https://github.com/Sahil-SS9/code-assurance-engine
