"""Create a local, inspectable pass/deny demonstration without executing any tools."""

from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import shutil

from lifeguard.owasp_controls import default_control_matrix_path
from lifeguard.spec_schema import load_spec, write_spec
from lifeguard.verification_pipeline import default_pipeline


def run_demo(output: Path) -> dict[str, object]:
    # Never overwrite an existing evidence directory, even when it appears empty.
    output.mkdir(parents=True, exist_ok=False)
    source = Path(__file__).resolve().parents[1] / "examples" / "spec_local.json"
    allowed = load_spec(source)
    denied = replace(
        allowed,
        name="blocked-network-demo",
        tools=(replace(allowed.tools[0], command="curl https://unapproved.invalid"), *allowed.tools[1:]),
    )
    summary: dict[str, object] = {"tools_executed": False, "cases": []}
    for name, spec, expected in (("allowed", allowed, True), ("denied", denied, False)):
        case = output / name
        case.mkdir()
        write_spec(case / "spec.json", spec)
        report = default_pipeline(case / "evidence.jsonl").run(spec)
        result = {
            "name": name, "passed": report.passed, "expected_pass": expected,
            "checks": [vars(check) for check in report.results],
        }
        (case / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        summary["cases"].append(result)
        if report.passed is not expected:
            raise RuntimeError(f"Unexpected demonstration result: {name}")
    shutil.copyfile(default_control_matrix_path(), output / "owasp_control_matrix.json")
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (output / "README.md").write_text(
        "# Lifeguard verification demonstration\n\n"
        "The allowed specification passes; the denied specification declares a network target "
        "without network permission. Read each result.json and evidence.jsonl.\n\n"
        "No tool commands or provider requests were executed. The OWASP matrix describes "
        "partial mappings and exclusions, not certification. SHA256SUMS.json detects accidental "
        "file changes; it is not a signed attestation. A signed compliance pack is a separate "
        "release artifact.\n", encoding="utf-8",
    )
    hashes = {
        path.relative_to(output).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(output.rglob("*")) if path.is_file()
    }
    (output / "SHA256SUMS.json").write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="A new output directory.")
    args = parser.parse_args()
    result = run_demo(args.output)
    print(json.dumps({"output": str(args.output), "tools_executed": False,
                      "cases": [{"name": c["name"], "passed": c["passed"]} for c in result["cases"]]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
