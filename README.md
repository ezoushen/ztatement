<img src="assets/ztatement.svg" width="96" height="96" alt="">

# ztatement

## What is ztatement?

ztatement lets an AI assistant or another Model Context Protocol (MCP) client verify that a trusted source observed a specific message from an approved account. The client can check the exact text and the ID of the message it replies to without sending the text to the receiver.

## What problem does it solve?

Suppose someone forwards “Go ahead” to an assistant. The quote alone leaves two questions open. Did the approved account send those words? Which proposal did it reply to?

ztatement checks both against a signed receipt. A match establishes account origin only. An authorized API can also send messages for the account. A match cannot prove who was at the keyboard or grant permission to act.

## Architecture

```mermaid
flowchart LR
    A[Messaging system] -->|Account event| S[Source]
    S -->|Signed snapshots over mutual TLS| R[Receiver]
    C[MCP client] -->|Message ID, parent ID and text digest| R
    R -->|Verification result over HTTPS| C
```

The source checks the account and signs a receipt that binds the message ID, parent ID and text digest to a source and audience. The receiver validates snapshots from one or more sources and limits each client to its permitted sources. Receipts expire after 14 days. The receiver requires a snapshot issued within the last 120 seconds.

## Install and use

Clone the repository and run the isolated demo with Docker and the Compose plugin.

```sh
git clone https://github.com/ezoushen/ztatement.git
cd ztatement
./setup.sh
```

The demo uses two synthetic sources and an HTTPS receiver. It prints `PASS` and exits without publishing ports or creating credentials for a live system.

For a native setup with Python 3.13 and [uv](https://docs.astral.sh/uv/), run these commands from the repository root.

```sh
uv sync --locked --group attestor
.venv/bin/python -IB tests/runtime/multi_source_test.py
```

To check a real message, connect to a configured receiver and call `verify_observation`. This example checks a root message containing exactly `hello` with no trailing newline.

```json
{
  "source": "alpha",
  "messageId": "example-message-01",
  "replyTo": "",
  "textSha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
}
```

Use the SHA-256 digest of the original UTF-8 bytes. For a reply, set `replyTo` to the direct parent’s ID. Omit `source` if the tool advertises only three fields. Require a fresh `observed: true` result with matching IDs and source. Treat errors and `DENIED` as unverified.

## Configuration

The demo needs no configuration. For a persistent Linux receiver, prepare the [Docker configuration directory](docs/docker.md#run-a-receiver) and run `./setup.sh receiver`.

1. **Source** — Select the account and conversations to observe. Keep the signing key on the source. The included adapter reads Rakazo events.
2. **Receiver** — Set the audience and register each collector’s ID, account, public key, address and TLS fingerprint in `store.sources`. Configure the HTTPS hostname and certificates. Use `mcp.sourceAccess` and `mcp.toolAccess` to limit each client. See the [example binding](docs/receiver.md#example-binding).
3. **Client** — Set the MCP URL to your receiver’s `https://<hostname>:<port>/mcp` endpoint. Store a unique bearer token in the client’s secret store and its SHA-256 digest in `mcp.auth` on the receiver.

## Detailed documentation

| Topic | Guide |
| --- | --- |
| Message flow and trust assumptions | [Architecture](docs/architecture.md) · [Interactive map](visuals/architecture.html) |
| Requests, replies and results | [Verification](docs/verification.md) |
| Containers and persistent state | [Docker setup](docs/docker.md) |
| TLS, credentials and source permissions | [Receiver configuration](docs/receiver.md) |
| Rakazo and T3 deployment example | [Source setup](docs/space-origin.md) · [Identity checks](docs/owner-check.md) · [Deployment and rollback](docs/space-deployment.md) |
| Modules and tests | [Development](docs/development.md) · [Verification evidence](docs/verification-record.md) |
| Earlier one-time approval experiment | [Statement protocol](docs/statement.md) · [Source bridge](docs/bridge.md) |
