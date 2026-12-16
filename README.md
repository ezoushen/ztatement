# ztatement

Verify that a trusted source observed a specific message from an approved account. A source signs the text digest and reply context. A receiver checks the signature and serves a read-only MCP tool. A client can verify a known message without sending its text to the receiver.

**A match establishes account origin.** It cannot prove human presence, current intent or permission to act.

## Try it locally

From the repository root with Python 3.13 and uv, run the isolated example.

```sh
uv sync --locked --group attestor
.venv/bin/python -IB tests/runtime/multi_source_test.py
```

The example starts two synthetic sources and a receiver on loopback. It verifies the same message ID through two client roles, checks access restrictions and discards the temporary keys and databases. No external account, container or private network is needed.

## Connect a client

A native HTTPS MCP client needs a [receiver URL and its own credential](docs/receiver.md). Run `.venv/bin/python -IB tests/runtime/direct_https_test.py` to try the shared endpoint with synthetic clients on loopback.

## Check a known message

Use the configured MCP connection's `verify_observation` tool. Obtain the exact text and IDs from a trusted source. Hash the original UTF-8 bytes without changing whitespace. For example, `printf %s hello | shasum -a 256` gives the digest below.

```json
{
  "source": "alpha",
  "messageId": "example-message-01",
  "replyTo": "",
  "textSha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
}
```

Use the configured source ID in multi-source mode. Omit `source` when the tool advertises only three fields. Keep `replyTo` empty for a root. Require a current match for the requested source and IDs. Treat errors and `DENIED` as unverified.

## Read more

| Task | Guide |
| --- | --- |
| Check a reply or interpret a result | [Verification](docs/verification.md) |
| Understand the components | [Interactive map](visuals/architecture.html) · [Architecture](docs/architecture.md) |
| Configure sources and client permissions | [Receiver configuration](docs/receiver.md) |
| Find a module or run tests | [Code map](docs/development.md#find-the-code) · [Local checks](docs/development.md#choose-a-deeper-check) |
| Plan a deployment | [Rakazo and T3 example](candidate/SPACE-DEPLOYMENT.md) · [Verification evidence](docs/verification-record.md) |
| Explore earlier designs | [Design history](candidate/README.md) |
