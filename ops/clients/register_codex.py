"""Register the remote MCP server and bundled skill in the current Codex home."""

import argparse
import os
import re
import subprocess
import tomllib
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="https://receiver.example.invalid:8443/mcp")
    url = parser.parse_args().url
    label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    match = re.fullmatch(rf"https://{label}(?:\.{label})*(?::([0-9]{{1,5}}))?/mcp", url)
    if not match or not 1 <= int(match[1] or 443) <= 65535:
        parser.error("Expected an HTTPS hostname, optional port and /mcp")

    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser()
    config = home / "config.toml"
    settings = tomllib.loads(config.read_text()) if config.exists() else {}
    servers = settings.get("mcp_servers", {})
    expected = {"url": url, "bearer_token_env_var": "ZTATEMENT_TOKEN"}
    if "ztatement" in servers and servers["ztatement"] != expected:
        parser.error("Existing ztatement MCP registration differs. Review it first.")

    source = Path(__file__).resolve().parents[2] / "plugin/skills/ztatement/SKILL.md"
    skill = home / "skills/ztatement/SKILL.md"
    content = source.read_bytes()
    if skill.exists() and skill.read_bytes() != content:
        parser.error("Existing ztatement skill differs. Review it first.")

    if "ztatement" not in servers:
        home.mkdir(parents=True, exist_ok=True, mode=0o700)
        subprocess.run(
            [
                "codex", "mcp", "add", "ztatement", "--url", url,
                "--bearer-token-env-var", "ZTATEMENT_TOKEN",
            ],
            check=True,
        )
    if not skill.exists():
        skill.parent.mkdir(parents=True, exist_ok=True)
        with skill.open("xb") as output:
            output.write(content)
    print("Registered ztatement MCP and skill. Start a new session with ZTATEMENT_TOKEN set.")


if __name__ == "__main__":
    main()
