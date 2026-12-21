"""Exercise role boundaries without starting Docker or editing the user's Codex home."""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
url = "https://receiver.example.invalid:8443/mcp"

with TemporaryDirectory() as tmp:
    home = Path(tmp)
    env = {
        "PATH": tmp + os.pathsep + os.defpath,
        "CODEX_HOME": tmp,
        "ZTATEMENT_CONFIG_DIR": tmp,
        "ZTATEMENT_SOURCE_DIR": tmp,
    }
    for name in ("docker", "codex"):
        tool = home / name
        tool.write_text('#!/bin/sh\necho "$@" >> "$CODEX_HOME/calls"\n')
        tool.chmod(0o700)

    def run(*args, ok=True):
        result = subprocess.run(args, env=env, cwd=home, capture_output=True)
        assert (result.returncode == 0) == ok, (args, result.stderr)
        calls = home / "calls"
        if not calls.exists():
            return []
        lines = calls.read_text().splitlines()
        calls.unlink()
        return lines

    image = home / "app"
    rules = [
        rule for rule in (root / ".dockerignore").read_text().splitlines()
        if rule and not rule.startswith("#")
    ]
    assert rules[0] == "**" and all(rule.startswith("!") for rule in rules[1:])
    for rule in rules[1:]:
        if rule.startswith("!ztatement/"):
            for path in root.glob(rule[1:]):
                dest = image / path.relative_to(root)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, dest)
    subprocess.run(
        [
            sys.executable,
            "-IB",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "from ztatement.runtime import watcher_runtime; "
            "from ztatement.mcp import central; watcher_runtime.observations()",
            str(image),
        ],
        cwd=home,
        check=True,
    )

    setup = root / "setup.sh"
    deploy = root / "deploy.sh"
    for role in ("demo", "receiver", "source"):
        assert run(setup, role) == [f"compose build {role}"]
        assert not run(deploy, role, ok=False)
    (home / "binding.json").write_text("{}")
    assert not run(deploy, "demo", ok=False)
    for role in ("source", "receiver"):
        (command,) = run(deploy, role)
        assert command.startswith("compose up ") and command.endswith(" " + role)
        assert "--no-build" in command and "--no-deps" in command

    register = [sys.executable, "-IB", root / "ops/clients/register_codex.py"]
    for bad in ("http://example.invalid/mcp", url + "?key=bad", url.replace("8443", "65536")):
        assert not run(*register, bad, ok=False)
    assert run(*register, url) == [
        f"mcp add ztatement --url {url} --bearer-token-env-var ZTATEMENT_TOKEN"
    ]
    skill = home / "skills/ztatement/SKILL.md"
    assert skill.read_bytes() == (root / "plugin/skills/ztatement/SKILL.md").read_bytes()
    config = home / "config.toml"
    config.write_text(
        f'[mcp_servers.ztatement]\nurl = "{url}"\nbearer_token_env_var = "ZTATEMENT_TOKEN"\n'
    )
    assert not run(*register, url)
    assert not run(*register, "https://other.invalid/mcp", ok=False)
    skill.write_text("local edits")
    assert not run(*register, url, ok=False)
    assert skill.read_text() == "local edits"

print("PASS image builds, independent deployment and client registration boundaries")
