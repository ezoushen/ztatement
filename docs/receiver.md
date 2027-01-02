# Configure a receiver

[Architecture](architecture.md) · [Client contract](verification.md) · [Executable example](../tests/runtime/multi_source_test.py)

## Pick one mode

| Mode | Store configuration | Client input |
| --- | --- | --- |
| Single source | Existing flat store with one collector | Three fields, without `source` |
| Multiple sources | `store.sources` keyed by signed collector ID | Four fields, including `source` |

Multiple sources are opt-in. Adding a source changes the client contract. Check each client's tool schema and response handling before switching. By default even a role with one allowed source must name it. To keep a three-field client during migration, use `singleSourceRoles` as shown below. Each listed role must have exactly one entry in `sourceAccess`. It retains the original response, rejects a supplied source and cannot fall back to another collector. Remove the role from this list when upgrading the client, before granting it a second source.

## One HTTPS address for all clients

For a direct connection, use the registry below even with one source. Set the MCP client URL to `https://receiver.example.invalid:8443/mcp` and supply its individual `Authorization: Bearer <token>` header through the client’s protected secret store. Use a fresh, independent 32-byte random value encoded as 64 lowercase hexadecimal characters per client. Store only its ASCII SHA-256 digest on the receiver.

The receiver requires TLS 1.3 by default, the configured DNS name in SNI and the matching HTTP authority. If a native HTTPS client needs TLS 1.2, set `"allowTls12": true` in `mcp` to also permit TLS 1.2 with ECDHE and AES-GCM on the shared MCP port. This setting applies to all clients of that hostname. Omit it or set it to `false` to restore TLS 1.3 only. It serves no IP-based MCP route in this mode. The signed delivery channel still uses its own mutual TLS credentials.

## Shared HTTPS delivery

Set `tls.delivery` to `"https"` on both hosts and set the receiver’s `tls.port` and `mcp.port` to the same port, typically 443. Keep `tls.direct` enabled. The receiver uses `tls.serverCert` and `tls.serverKey` for both routes and `tls.ca` for source certificates. It must see the original peer address and terminate TLS itself. Allow only the intended peers to reach the listener. A non-root process may need permission to bind a low port.

- `POST /messages` accepts a signed JSON snapshot up to 4 MiB over TLS 1.3. The source must present a trusted certificate matching the registered fingerprint and address. The response contains the digest of the accepted envelope.
- Bearer clients on `/mcp` require their registered address and role. Only these clients can use TLS 1.2 compatibility. A bearer token cannot authorize delivery.
- To move one registered sidecar to `POST /mcp`, set `mcp.claimSources` to an array of collector IDs such as `["alpha"]` and enable [MCP publication](source.md#publish-claims-over-mcp) on each selected source. The default is an empty array. Each selected certificate can use only `sign_claim` and loses access to `/messages`. Other registered sources continue to use `/messages`. Removing a name restores legacy delivery. To revoke publication entirely remove the source registration and certificate as described below.

Configure the [source](source.md#shared-https-delivery) before switching. Test a fresh delivery and a known message through MCP before retiring the old configuration. To roll back, restore both bindings, certificate files and client URLs together.

## Example binding

This illustrates the receiver portion of a binding. Placeholders deliberately fail validation. Use independent keys, verified public certificate fingerprints and client token digests. Choose your own addresses, ports, audience and role names.

```json
{
  "role": "receiver",
  "store": {
    "audience": "urn:example:review",
    "sources": {
      "alpha": {
        "space": "team", "subject": "owner",
        "public": "<alpha Ed25519 public key>", "peer": "<alpha TLS fingerprint>",
        "address": "10.10.0.2"
      },
      "beta": {
        "space": "team", "subject": "owner",
        "public": "<beta Ed25519 public key>", "peer": "<beta TLS fingerprint>",
        "address": "10.10.0.2"
      }
    }
  },
  "tls": {"bind": "10.10.0.1", "port": 8445, "direct": true},
  "mcp": {
    "allGroups": true,
    "hostname": "receiver.example.invalid",
    "port": 8443,
    "auth": {"reviewer": "<token digest>", "assistant": "<different token digest>"},
    "peers": {"reviewer": "10.10.0.3", "assistant": "10.10.0.4"},
    "sourceAccess": {"reviewer": ["alpha", "beta"], "assistant": ["alpha"]},
    "singleSourceRoles": ["assistant"],
    "toolAccess": {"reviewer": ["verify_observation"], "assistant": ["verify_observation"]}
  }
}
```

- **Source identity.** The map key must equal the producer's signed `collector`. Set `space`, `subject` and the common `audience` to the exact values used by the producer. Every source needs a distinct raw Ed25519 public key and TLS certificate fingerprint, each encoded as 64 lowercase hex digits. Never copy a producer's private signing key to the receiver.
- **Transport.** Use direct mutual TLS for ingestion and HTTPS for MCP. Use distinct ports unless [shared HTTPS delivery](#shared-https-delivery) is enabled. The current implementation supports IPv4 loopback for local tests, or private IPv4 and shared address space for direct peers. The older edge proxy supports a single sender only.
- **Client access.** Each role needs an exact peer address, a distinct SHA-256 digest of its bearer token's ASCII bytes and a nonempty list of allowed source IDs. Every role must be listed. Omission does not grant access. A client may check any eligible thread in an allowed source with the correct inputs.
- **Tool permissions.** Give every role an explicit `toolAccess` list. It may be `[]`, `["verify_observation"]`, one card pair (`["open", "decision"]` or `["card", "submit"]`), or `verify_observation` with one card pair. An empty list also blocks direct calls. The receiver itself has no signing, administration or execution tools.
- **Card pairs.** A card pair runs in the card authorizer on the same host, so the receiver stays the one MCP endpoint and the bearer token decides each connection's tools. Set `"cardBackend": "/run/ztatement-card-mcp/authorizer.sock"` under `mcp` exactly when a role holds a pair. The receiver forwards that role's pair there, naming the authorizer role (`zloop` for open and decision, `zozo` for card and submit); `verify_observation` stays in the receiver when the role holds it, and the receiver refuses any other tool name itself (including `verify_observation` when absent from the role's list). If the authorizer is down, its tools are not listed. The receiver needs the card staging's drop-in to open the socket. See [card-authorization.md](card-authorization.md#one-mcp-front).
- **Expiry.** Omit `expiresAt` for standing access. To expire selected roles, add a map such as `"expiresAt": {"assistant": 1893456000}` under `mcp`. Each value is a positive Unix timestamp in seconds. The server checks it on every request. Unlisted roles retain standing access.

## Rotate or revoke one client

To rotate, replace its digest. To revoke, delete that role from `auth`, `peers`, `sourceAccess`, `toolAccess` and any `singleSourceRoles` or `expiresAt` entries. Replace the protected binding atomically and restart the receiver. Manual changes take effect at restart. Stop the endpoint to revoke the final client. Test that old credentials return HTTP 401 and that an unaffected client can still verify a fresh receipt. Preserve revocations during rollback.

An authorized read may be repeated. Bearer credentials are reusable until expiry or revocation. Signed delivery has separate replay checks. In domain mode an identical cursor and issue time cannot repopulate an index, including after restart. A source can renew unchanged rows by signing a newer snapshot. A lower cursor, older issue time, modified receipt or wrong destination fails.

## Legacy clients

The earlier IP mode omits `hostname`, `toolAccess` and `expiresAt`. Its optional bot-only hostname uses `botHost`, `botDigest` and, for a registry, `botRole`. To migrate, replace those keys with the domain configuration above. Assign the bot its own role, digest, peer and permissions. Remove obsolete IP-only grants. Keep the previous binding and client setup for rollback. Switching from a pinned local bridge to a native HTTPS client transfers certificate validation to that client and tool filtering to the receiver. Verify the intended hostname, trust store and advertised tools before cutover.

## Connect the runtime

The [runtime](../ztatement/runtime/watcher_runtime.py) takes an absolute existing private `store.directory`, `tls.cert`, `tls.key` and `tls.ca` with the trusted source certificates. Domain mode also takes `tls.serverCert` and `tls.serverKey` for HTTPS. The legacy bot endpoint uses `tls.botCert` and `tls.botKey` instead. The Linux launcher supplies the appropriate pair from the existing `server.pem` and `server.key` descriptors. Keep the binding and key files under operator control. The source certificate bundle must match the registry. Use distinct certificate subjects and one IP SAN per source. Source addresses may coincide.

The optional [Linux launcher](../ops/launch.py) checks a matching release `revision`, obtains the state directory from systemd and reads the binding and TLS files through read-only descriptors. It checks every leaf in `peer.pem` against the registered fingerprint and address. The sample site-specific firewall and provisioning scripts cover an earlier single-source installation. They do not configure arbitrary networks. Restrict ingress to the declared peers through your own network policy.

## Validate or revert

1. Run the [loopback test](../README.md). Then test the intended binding in isolation with fresh disposable credentials.
2. Check matching and incorrect inputs per source. Verify denial for missing or unauthorized sources. Confirm that removing a receipt affects only its source.
3. After restart, require fresh signed deliveries. Removing a source from both the registry and role lists and restarting removes its lookup path. Remove its certificate from the bundle too. Stored rows still follow expiry cleanup.
4. To revert, restore the previous binding, matching certificate bundle, release and client contract together. Preserve replica state and replay protection. Never reuse an old collector identity for an unrelated source.

## Automatic HTTPS renewal on Linux

This optional systemd deployment uses Tailscale file certificates and the shared HTTPS listener. Set `tls.rotation` to `true` on the receiver and [every source](source.md#automatic-receiver-pins) and restart them first. Keep the current certificate chain and key at `/etc/ztatement-space/<hostname>.crt` and `.key`, referenced by the receiver's systemd `OpenFile` directives. The coordinator expects the standard dynamic-user state directory, the ingress unit, OpenSSL, a system trust store and a Tailscale CLI supporting `cert --min-validity`.

From the installed receiver release directory, as root, install the units and check the current certificate. Run rehearsal while the timer is stopped and no rollover is pending.

```sh
sed "s/@REVISION@/$(cat REVISION)/g" ops/ztatement-renew.service > /etc/systemd/system/ztatement-renew.service
install -m 0644 ops/ztatement-renew.timer /etc/systemd/system/
systemctl daemon-reload
systemctl start ztatement-renew.service
python3 -IB ops/renew.py rehearse
systemctl enable --now ztatement-renew.timer
```

The first start can renew a certificate inside the 30-day window. Rehearsal uses the current leaf to check authenticated delivery and acknowledgements. Refresh the unit path on release upgrades.

The timer checks daily and after boot. Inside the window, the coordinator requests at least 31 days of validity, verifies the chain, hostname and key, and offers the public leaf on accepted uploads. All configured sources must acknowledge each phase within 270 seconds. Expect a short receiver restart. The coordinator checks the served certificate, MCP authentication challenge, ingress and fresh signed delivery before committing. No private key moves between hosts.

Before commit, failure restores the old pair and cancels the staged pin. After commit begins, recovery retries completion because some sources may already have dropped the previous leaf. Preserve `/etc/ztatement-space/renew-pending` during recovery. Check `journalctl -u ztatement-renew.service` and the system error log for failures. Connect failed-unit notifications to your monitoring system. Restore connectivity and start the service again to retry. If the active certificate has expired, re-establish trust manually with a verified leaf.
