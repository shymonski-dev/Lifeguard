from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


PROJECT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("run_demo", PROJECT / "scripts/run_demo.py")
demo = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo)


def test_demo_produces_expected_denial_and_inspectable_evidence(tmp_path) -> None:
    output = tmp_path / "demo"
    summary = demo.run_demo(output)
    assert summary["tools_executed"] is False
    assert [case["passed"] for case in summary["cases"]] == [True, False]
    denied = summary["cases"][1]
    assert any(check["name"] == "policy_execution_gate" and not check["passed"] for check in denied["checks"])
    for case in ("allowed", "denied"):
        assert (output / case / "evidence.jsonl").is_file()
    manifest = json.loads((output / "SHA256SUMS.json").read_text())
    assert all(hashlib.sha256((output / name).read_bytes()).hexdigest() == digest for name, digest in manifest.items())


def test_demo_never_overwrites_existing_output(tmp_path) -> None:
    output = tmp_path / "existing"
    output.mkdir()
    sentinel = output / "user-evidence.txt"
    sentinel.write_text("keep this")
    with pytest.raises(FileExistsError):
        demo.run_demo(output)
    assert sentinel.read_text() == "keep this"
