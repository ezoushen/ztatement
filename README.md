<img src="assets/ztatement.svg" width="96" height="96" alt="">

# ztatement

## What is ztatement?

ztatement is a standalone Model Context Protocol (MCP) service for verifying message origin and reply context. A trusted source signs a record of what an approved account sent. Any authorized MCP client can check the message ID, the exact text and the parent message ID against that record. The client sends a SHA-256 hash of the text, keeping the message itself off the verification server.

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

<details>
<summary>Set up ztatement with an agent</summary>

Copy this prompt into your agent chat.

> Help me set up ztatement using the guide at <https://github.com/ezoushen/ztatement/blob/main/docs/agent-setup.md>. Ask whether I want to try the demo, connect to an existing server, or deploy the full system. Walk me through the steps for my choice and verify that the setup works.

</details>

### Local installation

Install only the image you need with Docker and the Compose plugin. This example builds the isolated demo. Setup starts no services and registers no clients.

```sh
git clone https://github.com/ezoushen/ztatement.git
cd ztatement
./setup.sh demo
```

Run the demo separately. It checks two synthetic sources and an HTTPS MCP receiver, prints `PASS` and exits without publishing ports. For native testing, see [development](docs/development.md).

```sh
docker compose run --rm --no-deps demo
```

### Deploy and connect

Run only the steps for each host. The demo is optional. Configure each role before deploying it.

| Role | Install | Deploy or register |
| --- | --- | --- |
| [MCP server](docs/docker.md#run-a-receiver) | `./setup.sh receiver` | `./deploy.sh receiver` |
| [Source](docs/source.md) | `./setup.sh source` | `./deploy.sh source` with a local feed |
| [Skills/MCP](docs/client.md) | Install the [ztatement skill](plugin/skills/ztatement/) | Register the receiver’s HTTPS MCP endpoint |

### Skills/MCP

Every client needs both components. The skill tells your assistant how to verify messages. The MCP connection provides the verification tools. Follow the [client setup guide](docs/client.md), then reload your client and confirm that the `ztatement` skill and `verify_observation` tool are available.

### Verify a message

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

The demo needs no configuration. Keep live bindings and credentials outside the repository.

1. **Source** — Select the account and conversations to observe. Keep the signing key on the source. The [source guide](docs/source.md) covers the bundled Rakazo feed and role settings.
2. **Receiver** — Set the audience and register each collector’s ID, account, public key, address and TLS fingerprint in `store.sources`. Configure the HTTPS hostname and certificates. Use `mcp.sourceAccess` and `mcp.toolAccess` to limit each client. See the [example binding](docs/receiver.md#example-binding).
3. **Client** — Set the MCP URL to your receiver’s `https://<hostname>:<port>/mcp` endpoint. Store a unique bearer token in the client’s secret store and its SHA-256 digest in `mcp.auth` on the receiver.

## Detailed documentation

| Topic | Guide |
| --- | --- |
| Message flow and trust assumptions | [Architecture](docs/architecture.md) · [Interactive map](visuals/architecture.html) |
| Requests, replies and results | [Verification](docs/verification.md) |
| Deployment and registration | [MCP server](docs/docker.md) · [Source](docs/source.md) · [Skills/MCP](docs/client.md) |
| TLS, credentials and source permissions | [Receiver configuration](docs/receiver.md) |
| Rakazo and T3 deployment example | [Source setup](docs/space-origin.md) · [Identity checks](docs/owner-check.md) · [Deployment and rollback](docs/space-deployment.md) · [Rakazo host under Compose](docs/supervisor.md) |
| Modules and tests | [Development](docs/development.md) · [Verification evidence](docs/verification-record.md) |
| Earlier one-time approval experiment | [Statement protocol](docs/statement.md) · [Source bridge](docs/bridge.md) |
| Approval by Rakazo card reply (requires separate setup) | [Card authorization](docs/card-authorization.md) · [Interface for zloop](docs/authorizer-interface.md) · [Picked options (design)](docs/card-choice-answer.md) |
