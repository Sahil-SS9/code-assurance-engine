"""Regression: hand-built sandbox inputs must be readable by the unprivileged sandbox user.

Found on a real host: the platform test that proves the output cap could not fail honestly. It
builds a flooding entry with `shutil.copytree`, which inherits the caller's file modes; under a
restrictive umask or a default ACL those files landed `0600`, the container (uid 65534) could not
read its own entry, and the run returned a 74-byte "Permission denied" observation instead of the
flood it was supposed to cap. The assertion then failed as if the cap were broken, while the cap
itself was never exercised.

The engine's own freeze path (`freeze._write_new`) writes every copied file `0644` and every
directory `0755` regardless of source modes; the test helper now reproduces that contract. This test
pins it, so the property cannot silently stop being tested.

Witnessed RED before the helper normalised modes: the copied entry kept `0600`.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from tests.platform.conftest import build_inputs

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "first_check"


def _restrictive_entry(tmp_path):
    """An entry tree as a restrictive umask / default ACL would leave it."""
    entry = tmp_path / "entry-source"
    (entry / "nested").mkdir(parents=True)
    (entry / "collect.py").write_text("print('flood')\n")
    (entry / "nested" / "probe.py").write_text("")
    (entry / "run-me.sh").write_text("#!/bin/sh\necho hi\n")
    os.chmod(entry, 0o700)
    os.chmod(entry / "nested", 0o700)
    for name in ("collect.py", "nested/probe.py"):
        os.chmod(entry / name, 0o600)
    os.chmod(entry / "run-me.sh", 0o700)
    return entry


def test_hand_built_entry_is_readable_by_the_sandbox_user(tmp_path):
    inputs = build_inputs(tmp_path, FIXTURES / "candidate_pass",
                          entry=_restrictive_entry(tmp_path))

    entry = inputs.entry
    for current, dirs, files in os.walk(entry):
        for name in dirs:
            mode = (os.stat(os.path.join(current, name)).st_mode)
            assert mode & stat.S_IXOTH and mode & stat.S_IROTH, (
                f"directory {name} is not traversable by the sandbox user: {oct(mode)}"
            )
        for name in files:
            mode = os.stat(os.path.join(current, name)).st_mode
            assert mode & stat.S_IROTH, (
                f"{name} is not readable by the sandbox user: {oct(mode)} — the container would "
                f"fail with Permission denied instead of running the entry"
            )


def test_executable_bit_survives_normalisation(tmp_path):
    inputs = build_inputs(tmp_path, FIXTURES / "candidate_pass",
                          entry=_restrictive_entry(tmp_path))

    script = inputs.entry / "run-me.sh"
    assert os.stat(script).st_mode & stat.S_IXOTH, "an executable entry file must stay executable"

    plain = inputs.entry / "collect.py"
    assert not os.stat(plain).st_mode & stat.S_IXOTH, (
        "a non-executable entry file must not be made executable"
    )
