"""Code Assurance Engine — native Hermes plugin entrypoint.

Declarations only: no scanning, no model calls, no tool dispatch at load time.
The domain package lives in ``src/hermes_code_assurance``. The plugin's own copy is imported first:
Hermes installs the project from a copy of it, and an older installed copy must not shadow the
plugin after an update.
"""

from __future__ import annotations

import sys
from pathlib import Path

from hermes_sdk import Plugin


def _prefer_own_package() -> None:
    src = (Path(__file__).resolve().parent / "src").resolve()
    if (src / "hermes_code_assurance").is_dir():
        if str(src) in sys.path:
            sys.path.remove(str(src))
        sys.path.insert(0, str(src))


_prefer_own_package()

from hermes_code_assurance.adapters import hermes as _adapter

plugin = Plugin()
plugin.include(_adapter.plugin)
