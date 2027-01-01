"""An interrupted or timed-out `docker create` must not leave a container behind (no Docker needed)."""

import subprocess

import pytest

from hermes_code_assurance import sandbox
from hermes_code_assurance.sandbox import RootlessDockerBackend, SandboxPolicy, SandboxUnavailable

NAME_PREFIX = "create"


class Daemon(RootlessDockerBackend):
    """The docker calls `_run_container` makes, against a container set in memory."""

    def __init__(self, failure=None, appears_after=0, refuses=False):
        super().__init__(socket_path="/nonexistent/docker.sock")
        self.failure, self.appears_after, self.refuses = failure, appears_after, refuses
        self.containers, self.calls, self.pending, self.created = set(), [], None, False

    def _build_create(self, policy, inputs, name, command, attempt_id):
        return [NAME_PREFIX, "--name", name]

    def _appear(self):
        self.containers.add(self.pending)
        self.pending, self.created = None, True

    def _docker(self, *args, timeout=30.0):
        self.calls.append(args)
        if self.pending is not None and args[0] != NAME_PREFIX:
            self.appears_after -= 1
            if self.appears_after <= 0:
                self._appear()
        if args[0] == NAME_PREFIX:
            if self.refuses:
                return subprocess.CompletedProcess(args, 1, b"", b"Conflict. The container name is already in use")
            self.pending = args[-1]
            if self.appears_after <= 0:
                self._appear()
            raise self.failure
        if args[:2] == ("container", "inspect"):
            if args[2] in self.containers:
                return subprocess.CompletedProcess(args, 0, b"[{}]", b"")
            return subprocess.CompletedProcess(args, 1, b"", b"Error: No such container: " + args[2].encode())
        self.containers.discard(args[-1])
        return subprocess.CompletedProcess(args, 0, b"", b"")


def run(daemon):
    daemon._run_container(SandboxPolicy(image="img@sha256:" + "0" * 64), None, ["true"], "a" * 32)


@pytest.fixture(autouse=True)
def short_wait(monkeypatch):
    monkeypatch.setattr(sandbox, "LATE_CREATE_SECONDS", 1.0, raising=False)


@pytest.mark.parametrize("failure", [KeyboardInterrupt(), SandboxUnavailable("docker did not answer within 30s")])
@pytest.mark.parametrize("appears_after", [0, 3], ids=["already-there", "daemon-finishes-late"])
def test_a_create_that_never_answers_leaves_nothing(failure, appears_after):
    daemon = Daemon(failure=failure, appears_after=appears_after)
    with pytest.raises(type(failure)):
        run(daemon)
    assert daemon.created and not daemon.containers, daemon.calls


def test_a_refused_create_removes_nothing():
    """The daemon said no, so any container with that name belongs to someone else."""
    daemon = Daemon(refuses=True)
    with pytest.raises(SandboxUnavailable, match="container create failed"):
        run(daemon)
    assert not [call for call in daemon.calls if call[0] == "rm"]
