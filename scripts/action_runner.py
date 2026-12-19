"""GitHub Action entry point. Inputs are data passed through environment variables."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


OPTIONAL_FLAGS = (
    "repo_path", "checkpoint_dir", "resume_checkpoint", "approved_by", "approval_id", "approval_notes"
)


def inputs() -> dict[str, str]:
    if os.environ.get("RUNNER_OS", "") == "Windows":
        raise ValueError("The composite Action supports Linux and macOS runners.")
    names = ("spec_path", "evidence_path", "runtime", "working_directory", "python_version",
             "install_graph_runtime", *OPTIONAL_FLAGS)
    values = {name: os.environ.get("LIFEGUARD_ACTION_" + name.upper(), "") for name in names}
    for name, value in values.items():
        if any(c in value for c in ("\r", "\n", "\0")) or len(value) > 4096:
            raise ValueError(f"{name} must be a single line of at most 4096 characters.")
    if not values["spec_path"] or not values["evidence_path"]:
        raise ValueError("spec_path and evidence_path must not be empty.")
    if values["runtime"] not in {"standard", "langgraph"}:
        raise ValueError("runtime must be standard or langgraph.")
    if values["install_graph_runtime"] not in {"true", "false"}:
        raise ValueError("install_graph_runtime must be true or false.")
    if values["runtime"] == "langgraph" and values["install_graph_runtime"] != "true":
        raise ValueError("runtime=langgraph requires install_graph_runtime=true.")
    if values["resume_checkpoint"] and values["runtime"] != "langgraph":
        raise ValueError("resume_checkpoint requires runtime=langgraph.")
    if not re.fullmatch(r"3\.(?:11|12|13|14|15)(?:\.\d+)?", values["python_version"]):
        raise ValueError("python_version must select Python 3.11 through 3.15.")
    if bool(values["approved_by"]) != bool(values["approval_id"]):
        raise ValueError("approved_by and approval_id must be provided together.")
    working_directory = Path(values["working_directory"]).resolve()
    if not working_directory.is_dir():
        raise ValueError("working_directory must be an existing directory.")
    if not (working_directory / values["spec_path"]).is_file():
        raise ValueError("spec_path must identify an existing specification file.")
    return values


def install(values: dict[str, str]) -> None:
    project = Path(__file__).resolve().parents[1]
    environment = Path(tempfile.mkdtemp(prefix="lifeguard-action-", dir=os.environ["RUNNER_TEMP"]))
    env = dict(os.environ, UV_PROJECT_ENVIRONMENT=str(environment))
    command = ["uv", "sync", "--locked", "--no-dev", "--group", "build", "--no-editable",
               "--project", str(project), "--python", sys.executable]
    if values["install_graph_runtime"] == "true":
        command.extend(["--extra", "graph_runtime"])
    subprocess.run([*command, "--no-install-project", "--no-build"], env=env, check=True)
    subprocess.run([*command, "--no-build-isolation"], env=env, check=True)
    interpreter = environment / "bin" / "python"
    with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as stream:
        stream.write(f"LIFEGUARD_ACTION_PYTHON={interpreter}\n")


def verify(values: dict[str, str]) -> int:
    command = [os.environ["LIFEGUARD_ACTION_PYTHON"], "-m", "lifeguard", "verify",
               "--spec=" + values["spec_path"], "--evidence=" + values["evidence_path"],
               "--runtime=" + values["runtime"]]
    for name in OPTIONAL_FLAGS:
        if values[name]:
            command.append("--" + name.removesuffix("_path").replace("_", "-") + "=" + values[name])
    # repo_path is the CLI's --repo; other input names match their CLI flags.
    result = subprocess.run(command, cwd=values["working_directory"], check=False)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(f"evidence_path={values['evidence_path']}\n")
        stream.write(f"verification_passed={'true' if result.returncode == 0 else 'false'}\n")
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("validate", "install", "verify"))
    args = parser.parse_args()
    try:
        values = inputs()
        if args.operation == "install":
            install(values)
        if args.operation == "verify":
            return verify(values)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"Lifeguard Action: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
