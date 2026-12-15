"""Run inside the installed source directory with the four rehearsal scripts adjacent."""

import os
import select
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
release = Path.cwd()
assert (release / "ROLE").read_text().strip() == "source" and os.geteuid() != 0
subprocess.run(["sha256sum", "--quiet", "-c", "MANIFEST"], check=True)
image = "sha256:85d599f08d11c883d5042fa2fa8a2c4442d9baa312447f0960ec28bca1bde943"
assert not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT")
assert subprocess.check_output(
    ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]
).startswith(b"unix://")
with TemporaryDirectory() as folder, (here / "feed_fixture.mjs").open("rb") as fixture:
    cmd = [
        "docker",
        "run",
        "--rm",
        "--pull=never",
        "-i",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--pids-limit=64",
        "--memory=160m",
        "--security-opt=no-new-privileges",
        f"--user={os.getuid()}:{os.getgid()}",
        "--mount",
        f"type=bind,src={release},dst=/release,readonly",
        "--mount",
        f"type=bind,src={folder},dst=/fixture",
        "-w",
        "/release",
        "--entrypoint=node",
        image,
        "--input-type=module",
    ]
    with subprocess.Popen(cmd, stdin=fixture, stdout=subprocess.PIPE) as container:
        assert select.select([container.stdout], [], [], 12)[0]
        assert container.stdout.readline() == b"ready\n"
        vector = subprocess.check_output(
            [
                sys.executable,
                "-IB",
                str(here / "release_check.py"),
                str(Path(folder) / "source.sock"),
            ],
            timeout=18,
        )
        assert container.wait(timeout=8) == 0
        sys.stdout.buffer.write(vector)
