"""Build distributions and verify a wheel in an isolated environment outside the checkout."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile


def check_distribution(dist: Path) -> None:
    project = Path(__file__).resolve().parents[1]
    if dist.exists() and any(dist.iterdir()):
        raise ValueError("Distribution output must be a new or empty directory.")
    dist.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--outdir", str(dist), str(project)], check=True)
    wheel = next(dist.glob("*.whl"))
    resources = ("lifeguard/data/owasp_control_matrix.json", "lifeguard/Dockerfile",
                 "lifeguard/trust_profiles/managed_trust_profiles.json")
    with zipfile.ZipFile(wheel) as archive:
        if not all(name in archive.namelist() for name in resources):
            raise RuntimeError("Wheel is missing runtime resources.")
    with tarfile.open(next(dist.glob("*.tar.gz"))) as archive:
        if not all(any(name.endswith("/src/" + resource) for name in archive.getnames()) for resource in resources):
            raise RuntimeError("Source distribution is missing runtime resources.")
    with tempfile.TemporaryDirectory(prefix="lifeguard-wheel-smoke-") as tmp:
        root = Path(tmp)
        venv.EnvBuilder(with_pip=False).create(root / "venv")
        python = root / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        subprocess.run(["uv", "pip", "install", "--python", str(python), "--no-index", "--no-deps", str(wheel)], check=True)
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        code = (
            "from lifeguard.trust_source_profiles import load_managed_trust_source_profiles; "
            "ids = {x.profile_id for x in load_managed_trust_source_profiles()}; "
            "assert {'legislation_united_kingdom_primary', 'legislation_european_union_primary', "
            "'secure_code_review_primary', 'dependency_security_primary', 'runtime_incident_response_primary'} <= ids; "
            "from lifeguard.owasp_controls import evaluate_control_matrix_file; "
            "from lifeguard.container_images import DEFAULT_SANDBOX_IMAGE; "
            "assert evaluate_control_matrix_file().passed; "
            "assert '@sha256:' in DEFAULT_SANDBOX_IMAGE"
        )
        subprocess.run([str(python), "-I", "-c", code], cwd=root, env=env, check=True)
        # Exercise the actual installed distribution, outside the source tree.
        subprocess.run([
            str(python), "-I", "-m", "lifeguard.reference_review", "demo",
            "--case", str(project / "examples/legislative/case.json"),
            "--output", str(root / "reference"),
        ], cwd=root, env=env, check=True)
        spec = project / "examples/spec_local.json"
        key = root / "signing.key"
        key.write_bytes(os.urandom(32))
        base = [str(python), "-I", "-m", "lifeguard"]
        subprocess.run([*base, "verify", "--spec", str(spec), "--evidence", str(root / "evidence.jsonl")], cwd=root, env=env, check=True)
        subprocess.run([*base, "release", "--spec", str(spec), "--evidence", str(root / "release-evidence.jsonl"),
                        "--output", str(root / "release"), "--signing-key-file", str(key)], cwd=root, env=env, check=True)
        subprocess.run([*base, "compliance-pack-verify", "--pack", str(root / "release/compliance_pack"),
                        "--signing-key-file", str(key)], cwd=root, env=env, check=True)
    print("Wheel and source distribution resources, isolated verification, release and pack verification passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist-dir", type=Path, required=True)
    args = parser.parse_args()
    check_distribution(args.dist_dir.resolve())
