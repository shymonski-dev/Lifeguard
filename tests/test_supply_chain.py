from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import tomllib

import yaml

from lifeguard.container_images import DEFAULT_SANDBOX_IMAGE
from lifeguard.docker_sandbox import DockerSandboxRequest


PROJECT = Path(__file__).resolve().parents[1]


def test_sandbox_default_uses_packaged_multiarch_digest(tmp_path) -> None:
    assert re.fullmatch(r"cgr\.dev/chainguard/python:latest-dev@sha256:[a-f0-9]{64}", DEFAULT_SANDBOX_IMAGE)
    assert DockerSandboxRequest(command="true", workspace_path=tmp_path, runtime_environment="container").image == DEFAULT_SANDBOX_IMAGE


def test_workflow_actions_are_immutable_and_oidc_is_scoped_to_trusted_main() -> None:
    for path in [PROJECT / "action.yml", *PROJECT.glob(".github/**/*.yml")]:
        payload = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        def inspect(value):
            if isinstance(value, dict):
                if "uses" in value and not value["uses"].startswith("./"):
                    assert re.fullmatch(r"[\w.-]+/[\w./-]+@[a-f0-9]{40}", value["uses"]), path
                if "run" in value:
                    assert "${{ inputs." not in value["run"], path
                for child in value.values():
                    inspect(child)
            elif isinstance(value, list):
                for child in value:
                    inspect(child)
        inspect(payload)
    workflow = yaml.load((PROJECT / ".github/workflows/lifeguard.yml").read_text(), Loader=yaml.BaseLoader)
    assert workflow["permissions"] == {"contents": "read"}
    assert "pull_request_target" not in workflow["on"]
    for job in workflow["jobs"].values():
        if job.get("permissions", {}).get("id-token") == "write":
            assert "refs/heads/main" in job["if"]
            assert "github.event_name == 'push'" in job["if"]


def test_lockfile_has_hashes_for_every_external_package() -> None:
    lock = tomllib.loads((PROJECT / "uv.lock").read_text())
    for package in lock["package"]:
        if "registry" in package["source"]:
            artifacts = package.get("wheels", []) + ([package["sdist"]] if "sdist" in package else [])
            assert artifacts, package["name"]
            assert all(re.fullmatch(r"sha256:[a-f0-9]{64}", item["hash"]) for item in artifacts)


def test_owasp_matrix_test_references_exist() -> None:
    from lifeguard.owasp_controls import default_control_matrix_path
    matrix = json.loads(default_control_matrix_path().read_text())
    for category in matrix["controls"]:
        assert category["limitations"]
        assert all((PROJECT / test).is_file() for test in category["tests"])


def test_workflow_shell_blocks_parse_without_input_substitution(tmp_path) -> None:
    workflow = yaml.safe_load((PROJECT / ".github/workflows/lifeguard.yml").read_text())
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            if "run" in step:
                result = subprocess.run(["bash", "-n"], input=step["run"], text=True, capture_output=True)
                assert result.returncode == 0, result.stderr
