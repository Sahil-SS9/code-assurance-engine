"""Guard: every place the project version is written must agree.

Found by a release: 0.1.2 bumped `pyproject.toml`, `plugin.yaml` and `__version__` but left
`uv.lock` at the old project version, so `uv lock --check` and `uv sync --locked` both failed for
anyone installing with a locked resolver — a broken release, published.

The four sources of truth are cheap to compare, so they are compared here before every release.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "hermes-code-assurance-engine"


def _pyproject_version() -> str:
    return tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]


def _module_version() -> str:
    text = (ROOT / "src/hermes_code_assurance/__init__.py").read_text()
    found = re.search(r'^__version__ = "([^"]+)"', text, re.MULTILINE)
    assert found is not None, "__version__ is not declared in the package"
    return found.group(1)


def _manifest_version() -> str:
    text = (ROOT / "plugin.yaml").read_text()
    found = re.search(r"^version: (\S+)$", text, re.MULTILINE)
    assert found is not None, "plugin.yaml declares no version"
    return found.group(1).strip("\"'")


def _lock_version() -> str:
    text = (ROOT / "uv.lock").read_text()
    block = re.search(rf'^\[\[package\]\]\nname = "{re.escape(PROJECT)}"\nversion = "([^"]+)"',
                      text, re.MULTILINE)
    assert block is not None, f"{PROJECT} is not locked in uv.lock"
    return block.group(1)


def test_every_declared_version_agrees():
    declared = {
        "pyproject.toml": _pyproject_version(),
        "__init__.py": _module_version(),
        "plugin.yaml": _manifest_version(),
        "uv.lock": _lock_version(),
    }
    assert len(set(declared.values())) == 1, (
        f"version drift across release files: {declared} — run `uv lock` after a version bump"
    )
