"""Domain CLI: `assure` subcommand surface (argparse). Shared function by Hermes CLI adapter."""

from __future__ import annotations

import argparse
import contextlib
import io
import json


class UsageError(ValueError):
    """Bad `assure` usage: missing/unknown flag, invalid choice or unknown subcommand.

    Raised instead of argparse's SystemExit so an in-process surface (the `/assure` slash
    command) can turn it into an error string rather than ending the host turn.
    """


class _HelpRequested(Exception):
    def __init__(self, text: str):
        super().__init__(text)
        self.text = text


class _ReturningParser(argparse.ArgumentParser):
    """ArgumentParser that never exits the process.

    `error()` raises UsageError carrying the usage line; `exit()` (reached by `--help`, which
    prints first) raises _HelpRequested. Subparsers inherit this class through argparse's
    default `parser_class`, so the whole tree behaves the same way.
    """

    def error(self, message):
        raise UsageError(f"{self.format_usage().rstrip()}\n{self.prog}: error: {message}")

    def exit(self, status=0, message=None):
        if status:
            raise UsageError((message or "").strip() or f"{self.prog}: exit {status}")
        raise _HelpRequested(message or "")


def register_subparsers(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Add the `assure` subcommand tree to *parser* and return it.

    Both entry points use this: `build_parser()` for the standalone/`/assure` surface, and the
    Hermes host adapter's `_cli_setup(subparser)` for `hermes assure ...`. Sharing the tree is
    what keeps the two surfaces from drifting; the adapter must configure the parser it is
    given rather than build a private one.
    """
    subs = parser.add_subparsers(dest="subcommand", required=True)

    sub = subs.add_parser("inspect", help="read-only candidate inventory + proposed contract draft")
    sub.add_argument("--repo", required=True)
    sub.add_argument("--state-dir", default=None)
    sub.add_argument("--base", default=None)
    sub.add_argument("--head", default=None)

    sub = subs.add_parser("plan", help="freeze a reviewed check contract onto an assessment")
    sub.add_argument("--state-dir", default=None)
    sub.add_argument("--assessment", default=None)
    sub.add_argument(
        "--contract-json", required=True, help="path to a CheckContract JSON file, or '-'"
    )

    sub = subs.add_parser("approve", help="owner gate: a signed bundle completes contract review")
    sub.add_argument("--assessment", required=True)
    sub.add_argument("--owner-keys", required=True)
    sub.add_argument("--owner-request", required=True)
    sub.add_argument("--owner-signature", required=True)
    sub.add_argument("--state-dir", default=None)

    sub = subs.add_parser("run", help="attempt gated check execution (denied by default)")
    sub.add_argument("--assessment", required=True)
    sub.add_argument("--state-dir", default=None)
    sub.add_argument("--owner-keys", default=None, help="owner trust root (owner-signed run)")
    sub.add_argument("--owner-request", default=None)
    sub.add_argument("--owner-signature", default=None)

    sub = subs.add_parser("status", help="assessment state + check statuses")
    sub.add_argument("--assessment", required=True)
    sub.add_argument("--state-dir", default=None)

    sub = subs.add_parser("verify", help="reverify persisted receipts (identity layers)")
    sub.add_argument("--assessment", required=True)
    sub.add_argument("--state-dir", default=None)

    sub = subs.add_parser("report", help="render private markdown/json assessment report")
    sub.add_argument("--assessment", required=True)
    sub.add_argument("--state-dir", default=None)
    sub.add_argument("--fmt", choices=["markdown", "json"], default="markdown")
    return parser


def build_parser() -> argparse.ArgumentParser:
    """Standalone `assure` tree. Usage errors raise UsageError; `--help` never exits."""
    parser = _ReturningParser(
        prog="assure", description="Code Assurance Engine (read-only default; execution gated)"
    )
    return register_subparsers(parser)


def dispatch(args: argparse.Namespace, *, state_dir=None, state_resolver=None) -> str:
    """Shared service call path for an already-parsed namespace.

    Host surfaces pass `state_resolver`: it receives the explicit `--state-dir` (or None) and
    returns the confined state root, refusing (raising) before anything is written. Without a
    resolver (the standalone CLI, run by the local user in their own shell) `state_dir` is the
    default and an explicit `--state-dir` wins. Both the `assure` CLI and `hermes assure` go
    through here, so there is exactly one execution path behind every host surface.
    """
    from hermes_code_assurance import service

    explicit = getattr(args, "state_dir", None)
    if state_resolver is not None:
        resolved = state_resolver(explicit)
    else:
        resolved = state_dir if explicit is None else explicit
    subcommand = args.subcommand
    if subcommand == "inspect":
        return json.dumps(
            service.inspect_candidate(resolved, args.repo, base=args.base, head=args.head),
            sort_keys=True,
        )
    if subcommand == "plan":
        if args.contract_json != "-":
            with open(args.contract_json) as fh:
                contract = json.load(fh)
        else:
            contract = None
        return json.dumps(
            service.plan_checks(resolved, contract, args.assessment), sort_keys=True
        )
    if subcommand == "run":
        bundle = (args.owner_keys, args.owner_request, args.owner_signature)
        if all(bundle):
            from .owner_authority import AuthorityDenied

            try:
                return json.dumps(service.run_owner_journey(
                    resolved, args.assessment,
                    owner_keys=args.owner_keys, owner_request=args.owner_request,
                    owner_signature=args.owner_signature, caller="cli",
                ), sort_keys=True)
            except AuthorityDenied as exc:
                return json.dumps({
                    "assessment_id": args.assessment, "status": "AUTHORITY_REFUSED",
                    "reason": "; ".join(exc.reasons), "receipts_unchanged": True,
                }, sort_keys=True)
        return json.dumps(service.run_checks(resolved, args.assessment, caller="cli"), sort_keys=True)
    if subcommand == "approve":
        from hermes_code_assurance.owner_authority import AuthorityDenied

        try:
            return json.dumps(service.approve_contract(
                resolved, args.assessment, owner_keys=args.owner_keys,
                owner_request=args.owner_request, owner_signature=args.owner_signature,
            ), sort_keys=True)
        except AuthorityDenied as exc:
            return json.dumps({
                "assessment_id": args.assessment, "status": "AUTHORITY_REFUSED",
                "reason": "; ".join(exc.reasons), "receipts_unchanged": True,
            }, sort_keys=True)
    if subcommand == "status":
        return json.dumps(service.status(resolved, args.assessment), sort_keys=True)
    if subcommand == "verify":
        return json.dumps(service.verify(resolved, args.assessment, caller="cli"), sort_keys=True)
    if subcommand == "report":
        return json.dumps(service.report(resolved, args.assessment, fmt=args.fmt), sort_keys=True)
    raise ValueError(f"unknown subcommand {subcommand}")


def run(argv: list[str] | None, *, state_dir=None, state_resolver=None) -> str:
    """Parse *argv* against the standalone tree, then hand off to `dispatch`.

    Usage errors raise UsageError (a ValueError); `--help` returns the help text.

    argparse's own output (help, usage) is captured rather than written to the host's
    terminal, and nothing here raises SystemExit.
    """
    parser = build_parser()
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            args = parser.parse_args(argv)
    except _HelpRequested:
        return buf.getvalue().rstrip()
    return dispatch(args, state_dir=state_dir, state_resolver=state_resolver)
