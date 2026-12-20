from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml


PROJECT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("action_runner", PROJECT / "scripts/action_runner.py")
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


@pytest.fixture
def action_inputs(tmp_path, monkeypatch):
    spec = tmp_path / "spec with spaces.json"
    spec.write_text("{}")
    values = {
        "spec_path": spec.name, "evidence_path": "evidence with spaces.jsonl",
        "runtime": "standard", "working_directory": str(tmp_path), "python_version": "3.14",
        "install_graph_runtime": "false", "approved_by": "reviewer", "approval_id": "approval-001",
        "approval_notes": 'quoted "text" $(touch injected) `touch injected`',
    }
    for name in runner.OPTIONAL_FLAGS:
        values.setdefault(name, "")
    for name, value in values.items():
        monkeypatch.setenv("LIFEGUARD_ACTION_" + name.upper(), value)
    monkeypatch.setenv("LIFEGUARD_ACTION_PYTHON", "/safe/interpreter")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "outputs"))
    return values


@pytest.mark.parametrize("exit_code", (0, 1))
def test_inputs_are_literal_arguments_and_failure_output_is_recorded(
    tmp_path, monkeypatch, action_inputs, exit_code
) -> None:
    calls = []
    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=exit_code)
    monkeypatch.setattr(runner.subprocess, "run", run)

    assert runner.verify(runner.inputs()) == exit_code
    command, options = calls[0]
    assert "--approval-notes=" + action_inputs["approval_notes"] in command
    assert "--spec=spec with spaces.json" in command
    assert options == {"cwd": str(tmp_path), "check": False}
    assert not (tmp_path / "injected").exists()
    assert f"verification_passed={'true' if exit_code == 0 else 'false'}" in (tmp_path / "outputs").read_text()


@pytest.mark.parametrize("name,value", (
    ("runtime", "unknown"), ("install_graph_runtime", "yes"),
    ("python_version", "3.14; touch injected"), ("python_version", "3.10"),
    ("evidence_path", "safe\nverification_passed=true"), ("approval_notes", "line\rbreak"),
    ("approval_id", ""), ("runtime", "langgraph"),
))
def test_invalid_action_inputs_are_rejected(monkeypatch, action_inputs, name, value) -> None:
    monkeypatch.setenv("LIFEGUARD_ACTION_" + name.upper(), value)
    with pytest.raises(ValueError):
        runner.inputs()


def test_action_inline_scripts_do_not_interpolate_input_expressions() -> None:
    action = yaml.safe_load((PROJECT / "action.yml").read_text())
    for step in action["runs"]["steps"]:
        if "run" in step:
            assert "${{ inputs." not in step["run"]
            assert "${{ github.event" not in step["run"]
            assert "LIFEGUARD_ACTION_SPEC_PATH" in step["env"]


def test_action_installs_only_the_locked_project_environment(tmp_path, monkeypatch, action_inputs) -> None:
    calls = []
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "env"))
    monkeypatch.setattr(runner.subprocess, "run", lambda command, **kwargs: calls.append((command, kwargs)))
    runner.install(runner.inputs())
    assert len(calls) == 2
    assert all("--locked" in command and "--group" in command for command, _ in calls)
    assert "--no-install-project" in calls[0][0]
    assert "--no-build-isolation" in calls[1][0]
    assert all(options["env"]["UV_PROJECT_ENVIRONMENT"].startswith(str(tmp_path)) for _, options in calls)
