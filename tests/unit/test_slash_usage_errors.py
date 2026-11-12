"""`/assure` must never let argparse's SystemExit escape into the host turn.

Review (NousResearch/hermes-agent#151026, at 0a502a38): a missing or bad flag, or `--help`,
raised SystemExit past the slash handler's `except Exception`, so `/assure status` without
`--assessment` broke the host turn instead of returning an error string.

Witnessed RED at 0a502a38: every case below raised SystemExit out of the handler.
"""

from __future__ import annotations

import pytest

from hermes_code_assurance import cli
from hermes_code_assurance.adapters.hermes import register_plugin

from .test_adapters import FakeCtx


@pytest.fixture
def slash(tmp_path):
    ctx = FakeCtx()
    register_plugin(ctx, state_dir=tmp_path)
    return ctx.commands["assure"]["handler"]


@pytest.mark.parametrize(
    "raw",
    [
        "status",  # required --assessment missing
        "bogus",  # unknown subcommand
        "report --assessment a1 --fmt pdf",  # invalid choice
        "status --assessment a1 --no-such-flag",  # unrecognised argument
    ],
)
def test_bad_usage_returns_error_string(slash, raw, capsys):
    out = slash(raw)  # must return, not raise SystemExit
    assert isinstance(out, str)
    assert out.startswith("assure command error:"), out
    assert "usage:" in out
    # argparse must not have written to the host's terminal behind the handler's back
    captured = capsys.readouterr()
    assert captured.err == "" and captured.out == ""


def test_missing_required_flag_names_the_flag(slash):
    assert "--assessment" in slash("status")


def test_unknown_subcommand_is_named(slash):
    assert "bogus" in slash("bogus")


@pytest.mark.parametrize("raw", ["--help", "-h", "status --help"])
def test_help_returns_help_text(slash, raw, capsys):
    out = slash(raw)
    assert isinstance(out, str)
    assert "usage:" in out
    assert not out.startswith("assure command error:")
    captured = capsys.readouterr()
    assert captured.err == "" and captured.out == ""


def test_cli_run_raises_value_error_not_system_exit():
    with pytest.raises(cli.UsageError) as info:
        cli.run(["status"])
    assert isinstance(info.value, ValueError)


def test_cli_run_help_returns_string():
    assert "usage:" in cli.run(["--help"])
