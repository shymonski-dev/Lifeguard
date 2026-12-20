"""Read the shared, packaged container image pin maintained by Dependabot."""

from pathlib import Path
import re


def _default_image() -> str:
    dockerfile = Path(__file__).with_name("Dockerfile").read_text(encoding="utf-8")
    matches = re.findall(r"^FROM (\S+)$", dockerfile, re.MULTILINE)
    if len(matches) != 1 or not re.fullmatch(
        r"cgr\.dev/chainguard/python:latest-dev@sha256:[0-9a-f]{64}", matches[0]
    ):
        raise RuntimeError("The packaged sandbox image pin is missing or invalid.")
    return matches[0]


DEFAULT_SANDBOX_IMAGE = _default_image()
