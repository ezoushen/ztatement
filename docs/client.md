# Register a client

A client needs the HTTPS MCP connection and the ztatement skill. The connection supplies tools. The skill explains how to check messages. Neither component starts a server or needs Docker, the signing key or direct access to the source.

## Obtain a client binding

Ask the receiver operator for the approved hostname, client token and permitted source IDs. Each client needs a separate identity. The operator sets the peer address, token digest, allowed sources and `verify_observation` access in the [receiver binding](receiver.md#example-binding). Use the HTTPS `/mcp` path even when source delivery shares the port.

## Codex

With Python 3.11+ and the Codex CLI, run this from the repository root, substituting the actual URL.

```sh
python3 ops/clients/register_codex.py https://receiver.example.invalid:8443/mcp
codex mcp get ztatement
```

The helper registers a Streamable HTTP server named `ztatement` with the bearer variable `ZTATEMENT_TOKEN`. It copies the [skill](../plugin/skills/ztatement/SKILL.md) under `$CODEX_HOME/skills/ztatement/` (default `~/.codex/skills/ztatement/`). It leaves matching entries alone and stops on conflicting settings or skill contents. It stores no token.

Provide `ZTATEMENT_TOKEN` through the client's secret environment and start a fresh session. To unregister, run `codex mcp remove ztatement`, remove the installed skill copy and unset the variable. Revoke the client at the receiver separately.

## Other hosts

1. Register `ztatement` in the host's MCP settings using Streamable HTTP and the approved `https://<hostname>:<port>/mcp` URL. Configure an `Authorization: Bearer <token>` header via its secret store.
2. Install [plugin/](../plugin/) in a compatible Grok plugin host, or copy [skills/ztatement/](../plugin/skills/ztatement/) to the host's skill directory. The plugin deliberately contains no server credentials or automatic connection.
3. Reload the client and check that both the skill and `verify_observation` are available. An MCP-only client can [check messages manually](verification.md).

## Verify registration

Check a known fresh root and reply. Require an exact source match when the schema includes `source`. Change the reply parent or digest and confirm denial. A registered connection alone does not establish message origin or grant permission to act.
