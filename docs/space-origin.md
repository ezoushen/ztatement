# Example source adapter · Rakazo

[Architecture](architecture.md) · [Public fingerprints](owner-check.md) · [Operations and rollback](space-deployment.md) · [Rakazo read path](rakazo-read-path.md)

The recorded adapter uses a read-only database role and a site issuer. These choices belong to the Rakazo integration. Other producers must independently establish provenance and implement the [receiver contract](receiver.md).

Run the [host provider](../adapters/rakazo/) inside the Rakazo api image. It reads and decrypts records locally. Configure the [source](source.md) to read the provider’s Unix socket. Keep database credentials and decryption keys on the provider host.

## Eligible messages

The standing grant covers the approved account in active groups of one Space. Authorized API posts count. Bot authors, other accounts, archived groups, external threads and background helpers are excluded. A supplemental grant adds new direct messages to active shared bots and the member’s own private bots. The pinned version exposes no separate human-to-human DM route.

The reader compares committed events and message rows, including author, role, thread, sequence, text and direct parent. It accepts one plain-text block and ordinary replies with matching automatic previews. Partial or multiple quotations and missing parents fail. Direct routes use the reserved `dm_` prefix and a digest of Space, account, thread, mode and bot ID. Only metadata and digests pass through the UID-checked local socket. The Watcher handles edits, deletes and clears as invalidations.

## Before granting access

1. Check source and receiver identities on independent consoles. Distinguish the service TLS identities, observation public key and the hostname certificate used by the Rakazo application.
2. Verify the [account lookup](../ops/account_match.sql) resolves exactly one active member from fresh Rakazo consent. A display name, existing bot assignment or pasted message ID cannot satisfy this check.
3. Confirm the site issuer, Space, account, reader, project audience, purpose and key version. Use the owner-controlled local review. Match the 12 digits in the system prompt and local page. Cancel on any discrepancy. The owner performs any required user verification.
4. Choose standing access explicitly. A timed grant cannot be exchanged for standing access. Do not transfer a login link, key or grant through chat.

## What the site holds

The trusted issuer runs locally on the source host. Rakazo's bot Vault stores client access material. It does not give the bot a site decryption grant.

The root-only standing approval contains sensitive wrapping and unwrapping material for the approved Space key version. Exclude it from ordinary backups. The stored expiry sentinel `253402300799` means until revoked. This lifetime is independent of receipt expiry. A key-version or account change requires revalidation.

The dedicated reader uses a fresh, restricted database login with a 24-hour lifetime. The [origin unit](../ops/standing_units.py) restarts every 23 hours. Check transaction isolation, read-only state, row security, grants, active membership and Space state. Fail closed on changes. Do not grant a general database role.

## Add or remove bot DMs

The owner review in `--direct` mode reconfirms membership and binds the supplemental approval to the standing grant, subject, Space, audience, purpose, key version and fresh review. It leaves the original approval intact. The source enforces a separate start time and excludes prior private messages. During gaps, invalidations for existing receipts still matter.

For DM-only removal, follow the [revocation steps](space-deployment.md). Do not remove the group approval to disable one scope.
