# Architecture

[Interactive map](../visuals/architecture.html) · [Receiver configuration](receiver.md) · [Verification](verification.md)

## Roles are independent

| Role | Responsibility | Trust boundary |
| --- | --- | --- |
| Source | Establish account identity and exact message context, then sign observations. | Controls the meaning and eligibility of an account event. |
| Receiver | Authenticate each sender, validate signed snapshots and answer checks. | Holds public verification material and replica state. It has no observation signing key. |
| Client | Present a source ID, message ID, parent ID and digest. | Has access only to sources granted to its role. |

One application can perform both source and client roles with independent credentials. Several applications can share a host. A client connection alone provides no evidence that a message originated in that application.

The receiver accepts multiple collectors speaking the existing v1 protocol. The [four source ports](adr-source-ports.md) separate the collector, card delivery, role catalog and signed protocol from the [Rakazo implementation](../ztatement/adapters/rakazo/). T3 is a verification client. An independent T3 event reader and signer would be required for T3-originated messages.

## Follow one message

1. **Establish provenance.** The source reads an authoritative event and checks the account, original text and direct parent. It computes SHA-256 over exact UTF-8 bytes. The [example adapter](space-origin.md) describes one way to do this.
2. **Sign locally.** The [collector](../ztatement/runtime/space_watcher.py) stores per-thread state. An [Ed25519 receipt](../ztatement/runtime/observations.py) binds the ID, parent, digest, sequence and creation time to a scope derived from collector, subject, Space, route, thread and audience. A reply binds its parent's ID only.
3. **Push a snapshot.** [Delivery](../ztatement/runtime/delivery.py) authenticates the sending certificate and address before trusting any payload. The pinned key must verify the snapshot and every receipt. The destination and signed scope must match the configured collector. The payload contains metadata and digests. Short messages may be guessable from their hashes.
4. **Commit and index.** Each signed scope has its own SQLite replica. A lower cursor or older issue time fails. Equal cursors can refresh unchanged contents. Only a successful commit updates that source's in-memory index. A later snapshot can remove a receipt.
5. **Verify.** The [MCP endpoint](../ztatement/mcp/central.py) authenticates the client and exposes only its allowed sources to the verifier. A query selects one source. Exactly one fresh route within that source must match. The verifier checks the stored signature, scope, fields and expiry again.

## What stays isolated

The registry key is the signed collector ID. Distinct collectors can reuse the same subject, Space, thread, message ID and text without sharing a database or lookup index. A wrong sender certificate cannot deliver another collector's signed snapshot. A lookup never falls back to another source. Duplicate IDs inside one source fail when multiple fresh routes match.

The receiver has one configured audience. The [v1 protocol](../ztatement/runtime/delivery.py) retains its original wire labels and group/thread fields for compatibility. A future adapter must implement those semantics or define a new protocol version. The receiver cannot independently guarantee an adapter's account attribution.

## Time and authority

- **14 days after creation** is the maximum receipt lifetime. Copying or restarting does not extend it.
- **120 seconds after snapshot issue** is the maximum snapshot age. If delivery stops, an earlier snapshot can still answer during that interval. After restart, each source must deliver again.
- **No execution authority.** Observation results do not approve actions or provide user verification. The [one-statement lab](examples.md) remains separate.

For an implementation example, see the [deployment record](verification-record.md). Its hosts, transport tooling and account policy describe that installation only.
