"""The receiver's renewal also restarts the card authorizer, whose absence must not stop it."""

import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "ops"))
import renew


def install(missing):
    calls = []

    def run(command, check=False, timeout=None):
        calls.append(command[1:])
        if missing == "hang" and command[1] == "try-restart":
            raise subprocess.TimeoutExpired(command, timeout)
        code = 5 if missing and command[1] == "try-restart" else 0
        if check and code:
            raise subprocess.CalledProcessError(code, command)
        return subprocess.CompletedProcess(command, code)

    with TemporaryDirectory() as temp:
        renew.PENDING = Path(temp)
        for name in ("v.crt", "v.key"):
            (renew.PENDING / name).write_text("pair\n")
        renew.atomic = lambda path, data: None
        renew.leaf = lambda path: "leaf"
        renew.probe = lambda cfg, expected: None
        renew.subprocess.run = run
        renew.install({}, Path(temp) / "x.crt", Path(temp) / "x.key", "v")
    return calls


def main():
    expected = [
        ["restart", "ztatement-space.service"],
        ["try-restart", "--no-block", "ztatement-card-authorizer.service"],
        ["start", "ztatement-ingress.service"],
        ["is-active", "--quiet", "ztatement-ingress.service"],
    ]
    assert install(missing=False) == expected
    print("PASS a renewal restarts the receiver, then the card authorizer if it runs")
    assert install(missing=True) == expected
    print("PASS a missing card authorizer does not stop the renewal")
    assert install(missing="hang") == expected
    print("PASS a slow or hanging card authorizer restart does not stop the renewal")


if __name__ == "__main__":
    main()
