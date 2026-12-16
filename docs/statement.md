# One-statement acceptance candidate

> Historical experiment only. See [design history](examples.md) for scope and [operations](space-deployment.md) for the active service.

This directory contains an inactive installation proposal. No real pins, host credentials, approved message or owner receipt are included.

## Release scope

- The receiver runs `ztatement/approval/ct_signer.py` under its own account using the proposed on-demand systemd [socket](../tests/fixtures/ztatement.socket) and [service](../tests/fixtures/ztatement@.service). Only the local gateway group can initiate an MCP stdio connection through the Unix socket. This requires no new TCP listener, bot registry or permission from an external workflow system. The gateway must already provide an authorized local bridge before activation.
- The client runs `ztatement/mcp/project_verify.py` from a separate, administrator-controlled install. The disabled T3 project entry in [t3.json](../tests/fixtures/t3.json) is a proposal for the T3 MCP management tool. Never apply it globally or replace the synthetic entry. Its only tools are verify_statement and verify_status. Neither grants execution, consumes a platform authorization or asserts human presence.
- Existing Instruction v2 and delegation files, databases, keys, CA, network policy and Rakazo/T3 source stay untouched. Do not migrate prior grants.

## Preconditions and host contract

Verify the deployed revision, systemd sandbox support, service account permissions, Python 3.13 and locked dependencies on each target before installing. Use separate, administrator-controlled installation and trust directories outside the checkout. Stop on any existing path collision. Review the two unit files on the actual host before enabling. This client rehearsal does not validate systemd or container restrictions.

The verifier's external JSON contains only profile (acceptance), issuer (the agreed Space-scoped source identifier), subject (the owner account), conversation (exact thread), audience (`urn:t3:project:mcp:00000000-0000-4000-8000-000000000001`), signer and source (distinct lowercase hex Ed25519 public keys). The signer uses those same fields plus owner (a separate public key for owner approvals and revocations), key (absolute path to the signer's dedicated raw Ed25519 seed, readable only by the service account), ledger (absolute SQLite path under /var/lib/ztatement) and current (absolute path to the local source socket). The host owns these inputs. No MCP call provisions keys or changes trust. Do not use lab pins.

The owner must independently confirm the target, public fingerprints and trust relationship. Pinning requires separate approval. The service assumes an external owner attestor that verifies actual UV for the exact operation before issuing an Ed25519 receipt. It cannot use a raw WebAuthn response, a bot reply or a previous delegation as that receipt. No live attestor or live Rakazo transport is installed by this package.

1. For a newly authorized run only, initialize a **new empty** dedicated ledger with [ledger.sql](../tests/fixtures/ledger.sql) once. Never delete, truncate, replace or reinitialize an existing ledger. One unique index admits one SID for the life of this database, including after revocation. Repeated sign requests for the same active SID are idempotent.
2. The trusted adapter must check the authenticated Space, committed message, edit and deletion history and parent before issuing the existing source proof. Only revision 1, account-only statements with an optional complete parent reference are eligible. Compare the exact original and parent digest during human review. The 300-second maximum validity includes review time.
3. The sign tool takes proof containing source (source proof) and approval (owner attestation in the approve domain over exactly sid and signer public hex). The SID is the RFC 8785 SHA-256 of the statement body. All proof domains use the existing personal-statement/1 prefix in ztatement/statements.py.
4. The live source socket receives one newline-delimited JSON object containing ref, sid and a fresh 32-byte hex challenge. It must independently recheck the original and parent, then return the same fields plus a Boolean active, signed in the current domain by the source. The reply must fit in 2048 bytes with its newline. A missing endpoint, stale reply or invalid signature denies the operation. The source must remain independent of the requesting bot.
5. The recipient compares SID and context, relays a fresh challenge to status, and verifies the answer in the same verifier process within 30 seconds. Revocation takes an owner-signed revoke proof over sid. Check a fresh challenge after revocation and again after restart. A previously issued active response may still satisfy its outstanding challenge until expiry. Never treat it as an execution grant.

## Bounded staging and rollback

First obtain single-use authorization for inactive staging only. Record existing state and file hashes. Stage the reviewed receiver and client files and disabled configuration separately. Do not start a unit, establish trust, read live messages, register a key or perform UV at this stage. Stop if a prerequisite requires additional host access, quotas, new connections or trust.

For rollback, disable only the new project entry if registered. Stop the new socket and any active instances if started. Confirm the dedicated socket is gone. Restore only files changed by this installation from the preflight inventory, or remove newly installed code and units. Preserve keys under their original custody, receipts, revocations and the entire ledger including SQLite side files. Never restore a stale database. Verify original T3 entries and existing services against the preflight inventory. Report any mismatch before continuing.

## Reproduction

Run `.venv/bin/python -IB tests/approval/candidate_test.py` from the checkout. All keys and approvals in this test are generated fixtures. A Unix socketpair exercises MCP initialization with the proposed stdin/stdout arrangement. Two real Python processes exercise signer and project verifier. A temporary Unix server supplies signed source responses. The test does not change T3 settings, start systemd, use a remote receiver, exercise a passkey or test the live gateway.
