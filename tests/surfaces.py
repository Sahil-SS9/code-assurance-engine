"""The plugin's surfaces as Hermes serves them, through the SDK's test host."""

from __future__ import annotations

from functools import partial
from types import SimpleNamespace

from hermes_sdk.testing import FakeServices, TestHost

from hermes_code_assurance.adapters import hermes as adapter


class Surfaces:
    """The tools, `/assure` and `hermes assure` for one profile; `state_dir` is the trusted override."""

    def __init__(self, state_dir=None):
        adapter.set_state_override(state_dir)
        self.host = TestHost(adapter.plugin, services=FakeServices())
        self.host.__enter__()
        self.tools = {
            tool.name: {"schema": {"name": tool.name, **tool.schema}, "toolset": tool.toolset,
                        "handler": partial(self.host.call_tool, tool.name)}
            for tool in adapter.plugin.tools
        }
        # TestHost finds a CLI command before a slash command of the same name, so call `/assure` itself.
        slash = partial(adapter._slash, SimpleNamespace(services=self.host.services))
        self.commands = {"assure": {"handler": slash}}

    @property
    def data_dir(self):
        return self.host.services.data_dir

    def cli(self, *argv):
        """`hermes assure ARGV`, returning the command's result."""
        return self.host.run_command(f"assure {argv[0]}" if argv else "assure", list(argv[1:]))
