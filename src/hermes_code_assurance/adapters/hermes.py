"""Hermes host adapter: the tools, the `/assure` slash command, `hermes assure` and the shipped skill, declared with
the Hermes Python plugin SDK.

Rules: nothing but declarations at load time; no load-time scans, no unsolicited model calls, no
parallel approval service; no load-time writes. All surfaces call the shared service
facade; the state directory is RESOLVED PER CALL through the trusted ladder below and refuses
loudly (never a bare-home fallback, never a model-chosen path outside the permitted roots).
"""

from __future__ import annotations

import argparse
import contextlib
import json
from collections.abc import Iterator, Mapping
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from hermes_sdk import (
    CliArgument,
    CliContext,
    CliResult,
    CommandContext,
    Plugin,
    Services,
    ToolCall,
    ToolParams,
)
from pydantic import ConfigDict, Field, create_model

from hermes_code_assurance import cli as cli_mod
from hermes_code_assurance import service
from hermes_code_assurance.adapters_scope import SecurityRefusal, StateRootUnavailable
from hermes_code_assurance.candidate import RefRefused, UnsafeRepoConfig

_TOOLSET = "code-assurance"
_REGISTERED_OVERRIDE: Path | None = None  # trusted integration hook
#: The plugin data folder of the profile whose call is being served (None outside a Hermes call).
_SERVED_ROOT: ContextVar[Path | None] = ContextVar("code_assurance_served_root", default=None)

plugin = Plugin()


def set_state_override(path: Path | str | None) -> None:
    """Trusted integration override — ONLY the code that loads the plugin may set this.
    It is never reachable from model-supplied arguments."""
    global _REGISTERED_OVERRIDE
    _REGISTERED_OVERRIDE = Path(path).resolve() if path is not None else None


@contextlib.contextmanager
def _serving(services: Services) -> Iterator[None]:
    """The served profile's plugin data folder is the host root for the calls inside."""
    token = _SERVED_ROOT.set(Path(services.data_dir))
    try:
        yield
    finally:
        _SERVED_ROOT.reset(token)


def _host_plugin_data_root() -> Path | None:
    root = _SERVED_ROOT.get()
    if root is not None:
        root.mkdir(parents=True, exist_ok=True)
    return root


def _resolve_state_dir(args_state_dir=None) -> Path:
    """Per-call resolution ladder (C4): trusted registered override > explicit args (if inside a
    permitted root) > host-active plugin-data. No bare-home fallback: unresolvable or foreign
    paths REFUSE without a write."""
    permitted: list[Path] = []
    if _REGISTERED_OVERRIDE is not None:
        permitted.append(_REGISTERED_OVERRIDE)
    host_root = _host_plugin_data_root()
    if host_root is not None:
        permitted.append(host_root.resolve())
    if args_state_dir is not None:
        supplied = Path(args_state_dir).resolve()
        for root in permitted:
            try:
                supplied.relative_to(root)
            except ValueError:
                continue
            return supplied
        raise SecurityRefusal(
            f"state_dir {args_state_dir!r} is outside every permitted root "
            f"({[str(p) for p in permitted] or ['<unresolvable>']}); refusing without write"
        )
    if _REGISTERED_OVERRIDE is not None:
        return _REGISTERED_OVERRIDE
    if host_root is not None:
        return host_root
    raise StateRootUnavailable(
        "no trusted plugin data root available (no Hermes profile and no registered override): "
        "refusing to select a store — no write performed"
    )


def _confined_state_dir(explicit) -> str:
    """State root for `/assure` and `hermes assure`: an explicit `--state-dir` goes through the
    same `_resolve_state_dir()` confinement as the tools' `state_dir` argument, so a chat user
    cannot point the assessment database outside the permitted roots. Refuses before any write.
    """
    return str(_resolve_state_dir(explicit))


def _tool_schemas():
    """Every handler resolves its state dir PER CALL through the C4 ladder (trusted override,
    args override guarded to permitted roots, or the host-active plugin-data root). Refusals
    propagate as SecurityRefusal/StateRootUnavailable/RefRefused — never a silent fallback,
    never a write.

    Each entry is a complete Hermes tool object: ``{"name", "description", "parameters"}``.
    """

    def state_root(args):
        return str(_resolve_state_dir(args.get("state_dir")))

    def handler_for(fn):
        def call(args):
            root = state_root(args)
            try:
                return _json(fn(root, args))
            except (SecurityRefusal, StateRootUnavailable, RefRefused, UnsafeRepoConfig) as exc:
                return _json({"refused": True, "error": f"{type(exc).__name__}: {exc}"})
        return call

    def tool(name, description, parameters, handler):
        return {
            "schema": {"name": name, "description": description, "parameters": parameters},
            "handler": handler,
        }

    return {
        "assure_inspect": tool(
            "assure_inspect",
            "Read-only candidate inventory + non-executable contract proposal.",
            {
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "description": "Repository or directory to inventory"},
                    "state_dir": {"type": "string", "description": "State root inside a permitted root"},
                    "base": {"type": "string", "description": "Base git revision (a commit-ish, never an option)"},
                    "head": {"type": "string", "description": "Head git revision (a commit-ish, never an option)"},
                },
                "required": ["repo"],
            },
            handler_for(
                lambda root, args: service.inspect_candidate(
                    root, args["repo"], base=args.get("base"), head=args.get("head")
                )
            ),
        ),
        "assure_plan_checks": tool(
            "assure_plan_checks",
            "Freeze a reviewed CheckContract v1 onto an assessment.",
            {
                "type": "object",
                "properties": {
                    "state_dir": {"type": "string"},
                    "contract": {"type": "object", "description": "Reviewed CheckContract v1"},
                    "assessment_id": {"type": "string"},
                },
                "required": ["contract"],
            },
            handler_for(
                lambda root, args: service.plan_checks(
                    root, args["contract"], args.get("assessment_id")
                )
            ),
        ),
        "assure_status": tool(
            "assure_status",
            "Assessment state + per-check statuses.",
            {
                "type": "object",
                "properties": {
                    "assessment_id": {"type": "string"},
                    "state_dir": {"type": "string"},
                },
                "required": ["assessment_id"],
            },
            handler_for(
                lambda root, args: service.status(root, args["assessment_id"])
            ),
        ),
        "assure_verify": tool(
            "assure_verify",
            "Reverify persisted receipts (identity layers) and compute overall.",
            {
                "type": "object",
                "properties": {
                    "assessment_id": {"type": "string"},
                    "state_dir": {"type": "string"},
                },
                "required": ["assessment_id"],
            },
            handler_for(
                lambda root, args: service.verify(root, args["assessment_id"])
            ),
        ),
        "assure_report": tool(
            "assure_report",
            "Render the scoped private assessment report (markdown/json).",
            {
                "type": "object",
                "properties": {
                    "assessment_id": {"type": "string"},
                    "state_dir": {"type": "string"},
                    "fmt": {"enum": ["markdown", "json"]},
                },
                "required": ["assessment_id"],
            },
            handler_for(
                lambda root, args: service.report(root, args["assessment_id"],
                                                  fmt=args.get("fmt", "markdown"))
            ),
        ),
        "assure_run": tool(
            "assure_run",
            "SOLE repository-code-executing tool; refuses unless state is APPROVED and the venue "
            "gates pass; records NOT_APPROVED otherwise.",
            {
                "type": "object",
                "properties": {
                    "assessment_id": {"type": "string"},
                    "repo": {"type": "string"},
                    "state_dir": {"type": "string"},
                },
                "required": ["assessment_id"],
            },
            handler_for(
                lambda root, args: service.run_checks(root, args["assessment_id"],
                                                      caller="plugin-tool")
            ),
        ),
    }


class _Inputs(ToolParams, extra="ignore"):
    """The model's arguments as sent: the handlers read them, so any value is accepted."""


def _declare(name: str, item: Mapping[str, Any]) -> None:
    schema = item["schema"]
    required = ConfigDict(json_schema_extra={"required": schema["parameters"]["required"]})
    base = type(f"_{name}_base", (_Inputs,), {"model_config": required, "__module__": __name__})
    inputs = create_model(f"_{name}_inputs", __base__=base, **{
        key: (Any, Field(default_factory=lambda: None, json_schema_extra=dict(spec)))
        for key, spec in schema["parameters"]["properties"].items()
    })

    def call(ctx: ToolCall, params: ToolParams) -> str:
        with _serving(ctx.services):
            return item["handler"](params.model_dump(exclude_unset=True))

    call.__name__ = name
    call.__doc__ = schema["description"]
    call.__annotations__ = {"ctx": ToolCall, "params": inputs, "return": str}
    plugin.tool(call, toolset=_TOOLSET)


for _name, _item in _tool_schemas().items():
    _declare(_name, _item)


def _slash_handler():
    """Slash handler re-resolves the data dir per invocation, same as tools."""
    def handle(raw_args: str) -> str:
        try:
            subcommand = (raw_args or "").split()
            if not subcommand:
                return "hermes assure — read-only by default; execution stays gated by design."
            return cli_mod.run(subcommand, state_resolver=_confined_state_dir)
        except Exception as exc:  # noqa: BLE001 — surfaces never raise into the host turn
            return f"assure command error: {exc}"
        except SystemExit as exc:  # belt and braces: cli.run's parser never exits, but a
            # SystemExit from anywhere below must still not end the host turn
            return f"assure command error: exited with status {exc.code}"
    return handle


@plugin.command(
    "assure",
    "Code Assurance Engine (read-only default; gated execution).",
    args_hint="inspect|plan|run|status|verify|report [args]",
    argument_mode="mixed",
)
def _slash(ctx: CommandContext, raw_args: str) -> str:
    with _serving(ctx.services):
        return _slash_handler()(raw_args)


# `hermes assure <subcommand>`, declared from cli.register_subparsers so both surfaces share one tree.

_CLI_HELP = "Code Assurance Engine (read-only default; gated execution)"


def _cli_subcommands() -> Iterator[tuple[str, str, list[argparse.Action]]]:
    """(name, help, arguments) for each subcommand of the shared tree."""
    tree = cli_mod.register_subparsers(argparse.ArgumentParser(prog="assure"))
    (subparsers,) = [a for a in tree._actions if isinstance(a, argparse._SubParsersAction)]
    helps = {choice.dest: choice.help or "" for choice in subparsers._choices_actions}
    for name, parser in subparsers.choices.items():
        yield name, helps.get(name, ""), [a for a in parser._actions if not isinstance(a, argparse._HelpAction)]


def _declare_cli(name: str, help_text: str, actions: list[argparse.Action]) -> None:
    arguments = tuple(
        CliArgument(a.option_strings[0], help=a.help or "", choices=tuple(a.choices or ()), default=a.default)
        for a in actions
    )

    def handle(ctx: CliContext, args: Mapping[str, Any]) -> CliResult:
        missing = [a.option_strings[0] for a in actions if a.required and args.get(a.dest) is None]
        if missing:
            return CliResult(
                f"hermes assure {name}: error: the following arguments are required: {', '.join(missing)}", 2
            )
        namespace = argparse.Namespace(subcommand=name, **{a.dest: args.get(a.dest) for a in actions})
        with _serving(ctx.services):
            try:
                return CliResult(cli_mod.dispatch(namespace, state_resolver=_confined_state_dir))
            except Exception as exc:  # noqa: BLE001 — CLI surfaces report, never traceback
                return CliResult(f"assure error: {type(exc).__name__}: {exc}", 1)

    plugin.cli_command(f"assure {name}", help_text, arguments=arguments)(handle)


@plugin.cli_command("assure", _CLI_HELP)
def _cli_usage(ctx: CliContext, args: Mapping[str, Any]) -> CliResult:
    names = ", ".join(name for name, _, _ in _cli_subcommands())
    return CliResult(f"hermes assure: error: the following arguments are required: subcommand ({names})", 2)


for _name, _help, _actions in _cli_subcommands():
    _declare_cli(_name, _help, _actions)

plugin.skill("assure", "skills/assure/SKILL.md", "Code Assurance Engine usage skill")


def _json(value) -> str:
    return json.dumps(value, sort_keys=True)
