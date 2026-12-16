# Configure a receiver

[Architecture](../design.md) · [Client contract](verification.md) · [Executable example](../multi_source_test.py)

## Pick one mode

| Mode | Store configuration | Client input |
| --- | --- | --- |
| Single source | Existing flat store with one collector | Three fields, without `source` |
| Multiple sources | `store.sources` keyed by signed collector ID | Four fields, including `source` |

Multiple sources are opt-in. Adding a source changes the client contract. Check each client's tool schema and response handling before switching. By default even a role with one allowed source must name it. To keep a three-field client during migration, set `"singleSourceRoles": ["assistant"]` in `mcp` alongside the example below. Each listed role must have exactly one entry in `sourceAccess`. It retains the original response, rejects a supplied source and cannot fall back to another collector. Remove the role from this list when upgrading the client, before granting it a second source.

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
    "port": 8443,
    "auth": {"reviewer": "<token digest>", "assistant": "<different token digest>"},
    "peers": {"reviewer": "10.10.0.3", "assistant": "10.10.0.4"},
    "sourceAccess": {"reviewer": ["alpha", "beta"], "assistant": ["alpha"]}
  }
}
```

- **Source identity.** The map key must equal the producer's signed `collector`. Set `space`, `subject` and the common `audience` to the exact values used by the producer. Every source needs a distinct raw Ed25519 public key and TLS certificate fingerprint, each encoded as 64 lowercase hex digits. Never copy a producer's private signing key to the receiver.
- **Transport.** Use direct mutual TLS for ingestion and HTTPS for MCP. The two ports must differ. The current implementation supports IPv4 loopback for local tests, or private IPv4 and shared address space for direct peers. The older edge proxy supports a single sender only.
- **Client access.** Each role needs an exact peer address, a distinct SHA-256 digest of its bearer token's ASCII bytes and a nonempty list of allowed source IDs. Every role must be listed. Omission does not grant access. A client may check any eligible thread in an allowed source with the correct inputs.
- **Optional named endpoint.** Supply `mcp.botHost`, `mcp.botDigest` and, in multi-source mode, `mcp.botRole`. The endpoint inherits that role's peer and source permissions. Use a dedicated role for narrower access. Install its HTTPS chain and key separately. Single-source installations with a bot token must set `botHost` before upgrading.

## Connect the runtime

The [runtime](../watcher_runtime.py) takes an absolute existing private `store.directory`, `tls.cert`, `tls.key` and `tls.ca` with the trusted source certificates. The optional hostname endpoint also takes `tls.botCert` and `tls.botKey`. Keep the binding and key files under operator control. The source certificate bundle must match the registry. Use distinct certificate subjects and one IP SAN per source. Source addresses may coincide.

The optional [Linux launcher](../ops/launch.py) checks a matching release `revision`, obtains the state directory from systemd and reads the binding and TLS files through read-only descriptors. It checks every leaf in `peer.pem` against the registered fingerprint and address. The sample site-specific firewall and provisioning scripts cover an earlier single-source installation. They do not configure arbitrary networks. Restrict ingress to the declared peers through your own network policy.

## Validate or revert

1. Run the [loopback test](../README.md). Then test the intended binding in isolation with fresh disposable credentials.
2. Check matching and incorrect inputs per source. Verify denial for missing or unauthorized sources. Confirm that removing a receipt affects only its source.
3. After restart, require fresh signed deliveries. Removing a source from both the registry and role lists and restarting removes its lookup path. Remove its certificate from the bundle too. Stored rows still follow expiry cleanup.
4. To revert, restore the previous binding, matching certificate bundle, release and client contract together. Preserve replica state and replay protection. Never reuse an old collector identity for an unrelated source.
