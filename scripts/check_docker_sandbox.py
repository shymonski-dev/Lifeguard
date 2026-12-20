"""Exercise Lifeguard's real Docker filesystem, network, and cleanup controls."""

from __future__ import annotations
import argparse
import json
import os
import secrets
import shlex
import subprocess
import tempfile
import textwrap
import time
import traceback
from pathlib import Path
from lifeguard.container_images import DEFAULT_SANDBOX_IMAGE
from lifeguard.docker_sandbox import (
    DockerSandboxExecutor,
    DockerSandboxRequest,
    DockerSandboxError,
    DockerSandboxPolicyError,
)


def docker(*args, check=True, timeout=30):
    result = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout
    )
    if check and result.returncode:
        raise RuntimeError(
            f"Docker {args[:2]} failed: {result.stderr or result.stdout}"
        )
    return result


def python_command(source):
    return "python -c " + shlex.quote(textwrap.dedent(source))


def verify_result(result):
    assert result.passed, f"exit={result.exit_code}: {result.stderr}; {result.stdout}"
    assert not result.policy_violations, result.policy_violations


class FixtureExecutor(DockerSandboxExecutor):
    def __init__(self, fixture):
        super().__init__()
        self.fixture = fixture
        self.target_ip = ""

    def _start_network_control_plane(self, **kwargs):
        plane = super()._start_network_control_plane(**kwargs)
        try:
            self._run_control_command(
                [
                    "docker",
                    "network",
                    "connect",
                    "--alias",
                    "allowed.fixture",
                    "--alias",
                    "denied.fixture",
                    plane.egress_network_name,
                    self.fixture,
                ]
            )
            self.target_ip = docker(
                "inspect",
                "-f",
                '{{(index .NetworkSettings.Networks "'
                + plane.egress_network_name
                + '").IPAddress}}',
                self.fixture,
            ).stdout.strip()
        except Exception:
            self._teardown_network_control_plane(plane, ignore_errors=True)
            raise
        return plane

    def _teardown_network_control_plane(self, plane, *, ignore_errors):
        docker(
            "network",
            "disconnect",
            plane.egress_network_name,
            self.fixture,
            check=False,
        )
        super()._teardown_network_control_plane(plane, ignore_errors=ignore_errors)

    def _build_command(self, **kwargs):
        command = super()._build_command(**kwargs)
        if kwargs["request"].network_enabled:
            # Substitute a fixture IP discovered only after this request's network exists.
            command[-1] = command[-1].replace("FIXTURE_IP", self.target_ip)
        return command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output",
        nargs="?",
        type=Path,
        default=Path("validation/docker-integration.json"),
    )
    args = parser.parse_args()
    if docker("image", "inspect", DEFAULT_SANDBOX_IMAGE, check=False).returncode:
        docker("pull", DEFAULT_SANDBOX_IMAGE, timeout=180)
    records = []

    def run(name, check):
        started = time.monotonic()
        try:
            check()
            records.append(
                {
                    "check": name,
                    "passed": True,
                    "seconds": round(time.monotonic() - started, 3),
                }
            )
            print("PASS:", name, flush=True)
        except Exception as error:
            records.append(
                {
                    "check": name,
                    "passed": False,
                    "error": str(error),
                    "traceback": traceback.format_exc(),
                }
            )
            print("FAIL:", name, str(error)[:1000], flush=True)

    with tempfile.TemporaryDirectory(prefix="lifeguard-docker-fixture-") as directory:
        workspace = Path(directory) / "workspace"
        (workspace / "public").mkdir(parents=True)
        (workspace / "private").mkdir()
        (workspace / "public/input.txt").write_text("permitted-input")
        (workspace / "private/secret.txt").write_text("must-not-be-mounted")
        output = workspace / "output"
        output.mkdir()
        # Private temporary parent is mode 0700; only the disposable bind mount
        # grants the configured container UID access, without exposing host data.
        output.chmod(0o777)
        executor = DockerSandboxExecutor()

        def filesystem():
            source = """from pathlib import Path
import os
assert os.getuid() == 65532
assert Path('/workspace/public/input.txt').read_text() == 'permitted-input'
assert not Path('/workspace/private/secret.txt').exists()
try:
 Path('/workspace/public/input.txt').write_text('forbidden')
except OSError:
 pass
else:
 raise AssertionError('Read-only mount was writable')
Path('/workspace/output/result.txt').write_text('permitted-output')
"""
            result = executor.run(
                DockerSandboxRequest(
                    command=python_command(source),
                    workspace_path=workspace,
                    runtime_environment="container",
                    read_paths=("/workspace/public",),
                    write_paths=("/workspace/output",),
                    timeout_seconds=20,
                )
            )
            verify_result(result)
            assert (output / "result.txt").read_text() == "permitted-output"
            assert (workspace / "public/input.txt").read_text() == "permitted-input"

        run(
            "narrow read scope, read-only input, permitted output, non-root UID",
            filesystem,
        )

        def empty_scope():
            verify_result(
                executor.run(
                    DockerSandboxRequest(
                        command=python_command(
                            "from pathlib import Path; assert list(Path('/workspace').iterdir()) == []"
                        ),
                        workspace_path=workspace,
                        runtime_environment="container",
                        timeout_seconds=20,
                    )
                )
            )

        run("empty scopes expose no host workspace", empty_scope)

        def traversal():
            for path in (
                "/workspace/../outside",
                "/workspace-other",
                "/workspace/a:rw",
            ):
                try:
                    DockerSandboxRequest(
                        command="true",
                        workspace_path=workspace,
                        runtime_environment="container",
                        write_paths=(path,),
                    )
                except DockerSandboxPolicyError:
                    pass
                else:
                    raise AssertionError(path)
            assert not (Path(directory) / "outside").exists()

        run("invalid paths rejected without creating host directories", traversal)

        def timeout_cleanup():
            class TrackingExecutor(DockerSandboxExecutor):
                name = None

                def _build_command(self, **kwargs):
                    self.name = kwargs["container_name"]
                    return super()._build_command(**kwargs)

            timed = TrackingExecutor()
            try:
                timed.run(
                    DockerSandboxRequest(
                        command=python_command("import time; time.sleep(30)"),
                        workspace_path=workspace,
                        runtime_environment="container",
                        timeout_seconds=1,
                    )
                )
            except DockerSandboxError as error:
                assert "timed out" in str(error), str(error)
            else:
                raise AssertionError("Timeout was not enforced")
            assert timed.name
            assert docker("inspect", timed.name, check=False).returncode != 0

        run("timeout removes the tool container", timeout_cleanup)

        fixture = "lifeguard_review_fixture_" + secrets.token_hex(6)
        fixture_network = fixture + "_home"
        fixture_code = """from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200); self.end_headers(); self.wfile.write(b'lifeguard-controlled-fixture')
 def log_message(self, *args): pass
ThreadingHTTPServer(('0.0.0.0', 80), Handler).serve_forever()
"""

        def check_network():
            try:
                docker("network", "create", "--internal", fixture_network)
                docker(
                    "run",
                    "-d",
                    "--name",
                    fixture,
                    "--network",
                    fixture_network,
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--user",
                    "65532:65532",
                    "--memory",
                    "128m",
                    "--pids-limit",
                    "32",
                    "--entrypoint",
                    "python",
                    DEFAULT_SANDBOX_IMAGE,
                    "-u",
                    "-c",
                    fixture_code,
                )
                probe = "import socket,time\nfor i in range(30):\n try:\n  socket.create_connection(('127.0.0.1',80),.2).close();break\n except OSError: time.sleep(.1)\nelse: raise RuntimeError('Fixture not ready')"
                docker("exec", fixture, "python", "-c", probe)

                def network():
                    source = """    import urllib.request, urllib.error
    with urllib.request.urlopen('http://allowed.fixture/', timeout=4) as response:
     assert response.read() == b'lifeguard-controlled-fixture'
    try:
     urllib.request.urlopen('http://denied.fixture/', timeout=4)
    except urllib.error.HTTPError as error:
     assert error.code == 403, error.code
    else:
     raise AssertionError('Disallowed host was reachable')
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
     direct.open('http://FIXTURE_IP/', timeout=2)
    except OSError:
     pass
    else:
     raise AssertionError('Direct egress bypassed the gateway')
    """
                    result = FixtureExecutor(fixture).run(
                        DockerSandboxRequest(
                            command=python_command(source),
                            workspace_path=workspace,
                            runtime_environment="container",
                            network_enabled=True,
                            allowed_hosts=("allowed.fixture",),
                            timeout_seconds=20,
                        )
                    )
                    verify_result(result)

                network()
            finally:
                docker("rm", "-f", fixture, check=False)
                docker("network", "rm", fixture_network, check=False)

        run(
            "allowed host succeeds, denied host gets 403, direct egress blocked",
            check_network,
        )
    target = args.output
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(
            {
                "image": DEFAULT_SANDBOX_IMAGE,
                "docker_version": docker(
                    "version", "--format", "{{.Server.Version}}"
                ).stdout.strip(),
                "checks": records,
                "passed": all(item["passed"] for item in records),
            },
            indent=2,
        )
        + "\n"
    )
    return 0 if all(item["passed"] for item in records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
