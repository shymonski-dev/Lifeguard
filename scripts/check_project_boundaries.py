"""Reject accidental parent-project files while allowing Lifeguard's own governance/build files."""

from pathlib import Path
import subprocess


ALLOWED = {
    ".github", ".gitignore", "src", "tests", "docs", "examples", "scripts", "trust_profiles",
    "validation", "LICENSE", "README.md", "pyproject.toml", "uv.lock", "action.yml",
    "COMMERCIAL-LICENSE.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", "MANIFEST.in",
}


def main() -> int:
    files = subprocess.check_output(["git", "ls-files", "-z"], text=True).split("\0")
    unexpected = sorted({Path(path).parts[0] for path in files if path} - ALLOWED)
    if unexpected:
        print("Unexpected top-level paths: " + ", ".join(unexpected))
        return 1
    print("Stand-alone project boundaries satisfied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
