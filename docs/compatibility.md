# Compatibility

Validated environment (this build, observed):
- Python 3.14.7 (within Hermes's declared `>=3.11,<3.15` window — the release floor was NOT
  established by installable-host testing this build; constructor recorded as unknown).
- Linux (the only host actually exercised). Windows/macOS surfaces: untested (recorded).
- Hermes host pin consulted: NousResearch/hermes-agent @ 0e427d78 (vanilla objects verified
  locally; API facts: register_tool / register_command / register_cli_command / dispatch /
  plugin storage / LLM facade / plugins-validate). Docs drift risk: consult the pin, not docs.

Not yet established (honest unknowns, not zero):
- Python 3.11/3.12/3.13 installability (no installable-host matrix run in this build).
- Hermes Desktop compatibility (pkg pyproject version is deliberately not treated as proof).

Needs:
- Hermes Agent 1.1.0 or newer: the plugin declares itself with the Hermes Python plugin SDK.
- For the adapter tests, `HERMES_SRC` set to a hermes-agent checkout (`scripts/checks.sh` requires it).

Data folder: each call uses the serving profile's plugin data folder. Outside a Hermes profile there
is no data root, and the tools refuse rather than fall back to `~/.hermes`.

