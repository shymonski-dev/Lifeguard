from __future__ import annotations

import pytest

from lifeguard.docker_sandbox import (
    DockerSandboxExecutor,
    DockerSandboxPolicyError,
    DockerSandboxRequest,
)


class _Result:
    def __init__(self, *, exit_code: int, stdout: str = "", stderr: str = "") -> None:
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class _CapturingRunner:
    def __init__(self, *, tool_exit_code: int = 0) -> None:
        self.calls: list[tuple[list[str], int]] = []
        self._tool_exit_code = tool_exit_code

    def __call__(self, command: list[str], timeout_seconds: int) -> _Result:
        self.calls.append((list(command), timeout_seconds))
        if command[:3] == ["docker", "inspect", "-f"]:
            return _Result(exit_code=0, stdout="true\n", stderr="")
        if command[:2] == ["docker", "run"] and "-d" not in command:
            return _Result(
                exit_code=self._tool_exit_code,
                stdout="ok" if self._tool_exit_code == 0 else "",
                stderr="" if self._tool_exit_code == 0 else "tool failed",
            )
        return _Result(exit_code=0, stdout="", stderr="")


def test_hardened_sandbox_builds_strict_docker_command(tmp_path, monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_runner(command: list[str], timeout_seconds: int):
        if command[:2] == ["docker", "run"]:
            captured["command"] = command
            captured["timeout_seconds"] = timeout_seconds
        return _Result(exit_code=0, stdout="ok", stderr="")

    monkeypatch.setattr(
        "lifeguard.docker_sandbox.shutil.which", lambda name: "/usr/bin/docker"
    )
    executor = DockerSandboxExecutor(runner=fake_runner)
    request = DockerSandboxRequest(
        command="python review.py",
        workspace_path=tmp_path,
        runtime_environment="container",
        image="cgr.dev/chainguard/python:latest-dev",
        read_paths=("/workspace",),
        write_paths=("/workspace/reports",),
        network_enabled=False,
        allowed_hosts=(),
    )
    result = executor.run(request)

    assert result.passed is True
    command = captured["command"]
    assert isinstance(command, list)
    assert "--read-only" in command
    assert "--cap-drop=ALL" in command
    assert "no-new-privileges:true" in command
    assert "--network" in command
    assert "none" in command
    assert any(
        item.endswith(":/workspace:ro") for item in command if isinstance(item, str)
    )


def test_hardened_sandbox_uses_isolated_network_gateway_for_network_enabled_tools(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(
        "lifeguard.docker_sandbox.shutil.which", lambda name: "/usr/bin/docker"
    )
    runner = _CapturingRunner(tool_exit_code=0)
    executor = DockerSandboxExecutor(runner=runner)
    request = DockerSandboxRequest(
        command="python review.py",
        workspace_path=tmp_path,
        runtime_environment="container",
        image="cgr.dev/chainguard/python:latest-dev",
        network_enabled=True,
        allowed_hosts=("example.com",),
    )
    result = executor.run(request)

    assert result.passed is True
    commands = [item[0] for item in runner.calls]

    create_internal = next(
        command
        for command in commands
        if command[:4] == ["docker", "network", "create", "--internal"]
    )
    internal_network_name = create_internal[-1]

    create_egress = next(
        command
        for command in commands
        if command[:4] == ["docker", "network", "create", "--driver"]
    )
    egress_network_name = create_egress[-1]

    run_gateway = next(
        command
        for command in commands
        if command[:2] == ["docker", "run"] and "-d" in command
    )
    gateway_name = run_gateway[run_gateway.index("--name") + 1]

    run_tool = next(
        command
        for command in commands
        if command[:2] == ["docker", "run"] and "-d" not in command
    )
    assert "--network" in run_tool
    assert internal_network_name in run_tool
    assert "HTTP_PROXY=http://lifeguard-egress-gateway:3128" in run_tool
    assert "HTTPS_PROXY=http://lifeguard-egress-gateway:3128" in run_tool

    assert [
        "docker",
        "network",
        "connect",
        "--alias",
        "lifeguard-egress-gateway",
        internal_network_name,
        gateway_name,
    ] in commands
    assert ["docker", "rm", "-f", gateway_name] in commands
    assert ["docker", "network", "rm", internal_network_name] in commands
    assert ["docker", "network", "rm", egress_network_name] in commands


def test_hardened_sandbox_cleans_up_gateway_resources_when_tool_fails(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(
        "lifeguard.docker_sandbox.shutil.which", lambda name: "/usr/bin/docker"
    )
    runner = _CapturingRunner(tool_exit_code=1)
    executor = DockerSandboxExecutor(runner=runner)
    request = DockerSandboxRequest(
        command="python review.py",
        workspace_path=tmp_path,
        runtime_environment="container",
        image="cgr.dev/chainguard/python:latest-dev",
        network_enabled=True,
        allowed_hosts=("example.com",),
    )
    result = executor.run(request)

    assert result.passed is False
    commands = [item[0] for item in runner.calls]
    create_internal = next(
        command
        for command in commands
        if command[:4] == ["docker", "network", "create", "--internal"]
    )
    internal_network_name = create_internal[-1]
    create_egress = next(
        command
        for command in commands
        if command[:4] == ["docker", "network", "create", "--driver"]
    )
    egress_network_name = create_egress[-1]
    run_gateway = next(
        command
        for command in commands
        if command[:2] == ["docker", "run"] and "-d" in command
    )
    gateway_name = run_gateway[run_gateway.index("--name") + 1]

    assert ["docker", "rm", "-f", gateway_name] in commands
    assert ["docker", "network", "rm", internal_network_name] in commands
    assert ["docker", "network", "rm", egress_network_name] in commands


def test_hardened_sandbox_rejects_unapproved_image_prefix(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(
        "lifeguard.docker_sandbox.shutil.which", lambda name: "/usr/bin/docker"
    )
    executor = DockerSandboxExecutor(
        runner=lambda command, timeout_seconds: _Result(
            exit_code=0, stdout="", stderr=""
        )
    )
    request = DockerSandboxRequest(
        command="python review.py",
        workspace_path=tmp_path,
        runtime_environment="container",
        image="python:3.11",
    )
    with pytest.raises(DockerSandboxPolicyError):
        executor.run(request)


def test_hardened_sandbox_requires_allowed_hosts_for_network_requests(tmp_path) -> None:
    with pytest.raises(DockerSandboxPolicyError):
        DockerSandboxRequest(
            command="python query.py",
            workspace_path=tmp_path,
            runtime_environment="container",
            network_enabled=True,
            allowed_hosts=(),
        )


def test_hardened_sandbox_blocks_host_network_mode(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("LIFEGUARD_SANDBOX_NETWORK", "host")
    monkeypatch.setattr(
        "lifeguard.docker_sandbox.shutil.which", lambda name: "/usr/bin/docker"
    )
    executor = DockerSandboxExecutor(
        runner=lambda command, timeout_seconds: _Result(
            exit_code=0, stdout="", stderr=""
        )
    )
    request = DockerSandboxRequest(
        command="python review.py",
        workspace_path=tmp_path,
        runtime_environment="container",
        image="cgr.dev/chainguard/python:latest-dev",
        network_enabled=True,
        allowed_hosts=("example.com",),
    )
    with pytest.raises(DockerSandboxPolicyError):
        executor.run(request)


def test_hardened_sandbox_records_unapproved_image_override_violation(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(
        "lifeguard.docker_sandbox.shutil.which", lambda name: "/usr/bin/docker"
    )
    monkeypatch.setenv("LIFEGUARD_ALLOW_UNHARDENED_IMAGE", "1")
    monkeypatch.setenv(
        "LIFEGUARD_ALLOW_UNHARDENED_IMAGE_ACK",
        "I_UNDERSTAND_UNHARDENED_IMAGE_RISK",
    )
    executor = DockerSandboxExecutor(
        runner=lambda command, timeout_seconds: _Result(
            exit_code=0, stdout="ok", stderr=""
        )
    )
    request = DockerSandboxRequest(
        command="python review.py",
        workspace_path=tmp_path,
        runtime_environment="container",
        image="python:3.12-alpine",
    )
    result = executor.run(request)
    assert result.passed is True
    assert result.policy_violations == (
        "image_policy_override_enabled_for_unapproved_image",
    )


def test_hardened_sandbox_requires_override_ack_for_unapproved_image(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(
        "lifeguard.docker_sandbox.shutil.which", lambda name: "/usr/bin/docker"
    )
    monkeypatch.setenv("LIFEGUARD_ALLOW_UNHARDENED_IMAGE", "1")
    monkeypatch.delenv("LIFEGUARD_ALLOW_UNHARDENED_IMAGE_ACK", raising=False)
    executor = DockerSandboxExecutor(
        runner=lambda command, timeout_seconds: _Result(
            exit_code=0, stdout="ok", stderr=""
        )
    )
    request = DockerSandboxRequest(
        command="python review.py",
        workspace_path=tmp_path,
        runtime_environment="container",
        image="python:3.12-alpine",
    )
    with pytest.raises(DockerSandboxPolicyError):
        executor.run(request)


@pytest.mark.parametrize(
    "path",
    (
        "/workspace/../outside",
        "/workspace-other",
        "/workspace/a/../../b",
        "/workspace/a:rw",
    ),
)
def test_sandbox_rejects_paths_outside_the_declared_workspace(tmp_path, path) -> None:
    with pytest.raises(DockerSandboxPolicyError):
        DockerSandboxRequest(
            command="true",
            workspace_path=tmp_path,
            runtime_environment="container",
            write_paths=(path,),
        )


def test_narrow_read_scope_does_not_expose_the_whole_workspace(tmp_path) -> None:
    from lifeguard.docker_sandbox import _build_mounts

    (tmp_path / "public").mkdir()
    mounts = _build_mounts(
        workspace_root=tmp_path, read_paths=("/workspace/public",), write_paths=()
    )
    assert f"{tmp_path}:/workspace:ro" not in mounts
    assert f"{tmp_path / 'public'}:/workspace/public:ro" in mounts
    assert "/workspace:rw,noexec,nosuid,nodev,size=16m" in mounts


def test_sandbox_rejects_symlinks_to_host_paths_outside_workspace(tmp_path) -> None:
    from lifeguard.docker_sandbox import _build_mounts

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "escape").symlink_to(tmp_path / "outside", target_is_directory=True)
    with pytest.raises(DockerSandboxPolicyError):
        _build_mounts(
            workspace_root=workspace, read_paths=(), write_paths=("/workspace/escape",)
        )
    assert not (tmp_path / "outside").exists()


def test_timed_out_tool_container_is_removed(tmp_path, monkeypatch) -> None:
    from lifeguard.docker_sandbox import DockerSandboxError

    monkeypatch.setattr(
        "lifeguard.docker_sandbox.shutil.which", lambda name: "/usr/bin/docker"
    )
    calls = []

    def runner(command, timeout_seconds):
        calls.append(command)
        if command[:2] == ["docker", "run"]:
            raise DockerSandboxError("timed out")
        return _Result(exit_code=0)

    executor = DockerSandboxExecutor(runner=runner)
    with pytest.raises(DockerSandboxError, match="timed out"):
        executor.run(
            DockerSandboxRequest(
                command="sleep 30",
                workspace_path=tmp_path,
                runtime_environment="container",
            )
        )
    run = calls[0]
    name = run[run.index("--name") + 1]
    assert ["docker", "rm", "-f", name] in calls


def test_subprocess_capture_is_bounded_for_both_streams() -> None:
    import sys
    from lifeguard.docker_sandbox import _run_subprocess

    source = "import os; os.write(1,b'x'*6000000); os.write(2,b'y'*6000000)"
    result = _run_subprocess([sys.executable, "-c", source], 10)
    assert result.exit_code == 0
    assert result.stdout == "x" * 5_000_000 + "\n[truncated]"
    assert result.stderr == "y" * 5_000_000 + "\n[truncated]"


def test_subprocess_capture_handles_small_output_and_nonzero_exit() -> None:
    import sys
    from lifeguard.docker_sandbox import _run_subprocess

    result = _run_subprocess(
        [
            sys.executable,
            "-c",
            "import sys; print('out'); print('err',file=sys.stderr); sys.exit(3)",
        ],
        5,
    )
    assert result.exit_code == 3
    assert result.stdout == "out\n"
    assert result.stderr == "err\n"


def test_subprocess_timeout_applies_when_pipes_close_before_exit() -> None:
    import sys
    from lifeguard.docker_sandbox import DockerSandboxError, _run_subprocess

    with pytest.raises(DockerSandboxError, match="timed out"):
        _run_subprocess(
            [
                sys.executable,
                "-c",
                "import os,time; os.close(1); os.close(2); time.sleep(30)",
            ],
            1,
        )
