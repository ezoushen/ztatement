# Deploy a source

Each source signs observations for one account and audience and sends snapshots to the [MCP receiver](receiver.md). Deploy one instance per collector. Only the source needs the observation signing key. It opens no HTTP listener.

The standard build includes the Rakazo adapter. Configure its socket and signing identity in [binding.json](#configure-the-source-host). No adapter name or database credentials belong in this file. Configure [client roles](#role-labels) on the receiver.

## Supply a local feed

Use a Linux host running an authorized event provider. The source image includes the watcher and publisher. The provider is a separate prerequisite because it controls account identity and access to messages. For Rakazo, review the [account and scope requirements](space-origin.md) and [group feed](../adapters/rakazo/group_port.mjs) and [host entry point](../ops/origin.mjs) before enabling access.

Mount a dedicated directory containing the provider's Unix socket. The watcher checks its peer UID and sends newline-delimited JSON requests for `groups` and `batch`. The [feed adapter](../ztatement/adapters/rakazo/feed.py) validates page order and interprets events. The [group reader](../ztatement/runtime/space_watcher.py) commits each change with its cursor. With `digestFeed` enabled, a creation carries the author, role, message ID, parent ID and exact text digest. A root has `replyToMessageId: null` in the feed and `replyTo: ""` in an MCP query.

## Configure the source host

Build with `./setup.sh source`. Set `ZTATEMENT_SOURCE_DIR` and `ZTATEMENT_FEED_DIR` to absolute directories on the Docker host. They default to `.local/source` and `.local/feed`. Mounts are read-only at `/config` and `/feed`. For the example Rakazo entry point, use the provider directory and set `feed.socket` to `/feed/space-provider.sock`. Permit UID 10001 to read the configuration and connect to the socket.

Create `binding.json` in the source configuration directory. Replace the example identities, timestamps, addresses, UID and key material. Set `activatedAt` to the authorized start time in Unix seconds. Existing threads start at the first observed cursor. Do not backdate a grant.

```json
{
  "role": "source",
  "store": {
    "directory": "/data",
    "collector": "alpha",
    "space": "team",
    "subject": "owner",
    "audience": "urn:example:review",
    "public": "<32-byte Ed25519 public key in lowercase hex>",
    "activatedAt": 0,
    "digestFeed": true
  },
  "signingKey": "/config/observer.key",
  "feed": {"socket": "/feed/events.sock", "uid": 10002},
  "tls": {
    "host": "10.10.0.1",
    "port": 8445,
    "cert": "/config/source.pem",
    "key": "/config/source.key",
    "ca": "/config/receiver.pem",
    "peer": "<SHA-256 of the receiver delivery certificate in DER form, lowercase hex>"
  }
}
```

Use a raw 32-byte Ed25519 private key readable only by the container user (mode 0400 or 0600). Protect the TLS private key separately. Match the collector, space, subject, audience and public key to the receiver registry. The receiver pins this source's TLS certificate and address. The source pins the receiver's delivery certificate, whose subject alternative name must match `tls.host`.

## Role labels

For a shared HTTPS receiver, choose client labels in the [receiver binding](receiver.md#example-binding). Use each label consistently in `mcp.auth`, `mcp.peers`, `mcp.sourceAccess` and `mcp.toolAccess`. When renaming a client, also update any matching `mcp.singleSourceRoles` and `mcp.expiresAt` entries, then restart the receiver.

For example, give a client named `reviewer` access to source `alpha` with `"sourceAccess": {"reviewer": ["alpha"]}` and `"toolAccess": {"reviewer": ["verify_observation"]}`. Keep entries for all other clients. To grant card access, use a [complete tool pair](card-authorization.md#one-mcp-front).

The bundled services use these defaults for the statement endpoint and the internal card connection.

| Setting | Label | Tools |
| --- | --- | --- |
| `publisher` | `rakazo` | Verify observations, statements and status. Request statement review or revocation on the statement endpoint. |
| `client`, `guest` | `t3`, `grok` | Verify observations, statements and status |
| `requester` | `zloop` | `open`, `decision` |
| `responder` | `zozo` | `card`, `submit` |

For a custom build that needs different service labels, replace the `roles` assignment in [source/config.py](../ztatement/source/config.py) before building. For example, to rename the two internal card roles, use

```python
roles: RoleCatalog = adapters.Roles(requester="workflow", responder="cardbot")
```

Use five distinct, nonempty labels. Choose ASCII identifiers such as `workflow` and `cardbot` for the two internal card roles: the receiver sends them in the `Ztatement-Role` HTTP header. Rebuild the receiver and authorizer with the same settings. If you rename the publisher or client, match the peer bindings and edge socket names to the new labels. Keep the defaults with the stock edge and clients. Renaming an HTTPS client alone requires only the receiver binding.

## Shared HTTPS delivery

For [one HTTPS listener](receiver.md#shared-https-delivery), add `"delivery": "https"` to `tls`. Set `tls.host` to the receiver DNS name without a scheme or path, and set `tls.port` to its MCP port. The publisher sends signed snapshots to `/messages`. Keep the existing source certificate and private key. Set `tls.ca` to the verified receiver HTTPS certificate or its issuing CA and `tls.peer` to the SHA-256 fingerprint of the HTTPS leaf certificate. Update the pin whenever that certificate is renewed. The systemd launcher expects the pinned leaf in `peer.pem`.

## Start and verify

```sh
./deploy.sh source
docker compose logs --tail 50 source
```

The watcher polls every 15 seconds. Health requires a successful poll within 90 seconds, including acknowledgement of any snapshots due. An empty group list can pass. Send a new test message after activation and [verify it from a client](verification.md). If you see `SOURCE_UNAVAILABLE`, check the socket UID, feed format, TLS identities and receiver reachability.

Use `docker compose stop source` to stop collection. Preserve the `source-state` volume for cursor continuity. Stopping collection does not immediately revoke still-fresh snapshots.

## Publish claims over MCP

On a shared HTTPS connection set `tls.claimMcp` to `true` and include this collector in the [receiver's claim list](receiver.md#shared-https-delivery). Leave the existing feed, signing key, audience, mTLS identity and renewal settings in place. This is an operator setting. Do not add a bearer token or expose the key to an agent.

The sidecar signs eligible account messages locally. Each receipt binds the source, account, audience, Space and conversation through its scope digest, plus the message ID, parent, exact UTF-8 text digest, sequence and creation time. A signed snapshot carries the current receipts, issue time and cursor. The stateless `sign_claim` call registers that snapshot and checks its returned digest. It never accepts arbitrary text for remote signing. The same 4 MiB snapshot limit, replay checks, invalidations and 14-day lifetime apply. Certificate renewal uses the same offer and acknowledgement over the tool exchange.

`verify_observation` proves only an account observation. A bot cannot originate a user receipt. API activity under the account cannot establish physical presence. [Card authorization](card-authorization.md) independently checks the request, first direct reply, freshness and live status before a single use. A successful observation leaves a pending request pending.

Switch both bindings together and restart only the receiver and publishing source. A mismatched pair stops delivery until corrected. Verify a fresh observation, a changed digest rejection and the absence of signing tools for a query client. Roll back both releases and bindings together, keeping the replay database and current pins.

## Automatic receiver pins

For [coordinated renewal](receiver.md#automatic-https-renewal-on-linux), enable `tls.rotation` on the systemd source with the exact initial receiver leaf in `peer.pem` and its SHA-256 in `tls.peer`. Preserve both as the bootstrap binding. The current pinned HTTPS channel authorizes a successor with the same hostname and a later expiry. The source saves at most two leaves in `receiver-pins.json` in its private state directory and acknowledges the offer on a later signed upload. After commit it accepts only the new fingerprint.

Protect this file as trust state and preserve it across upgrades. Losing it falls back to the bootstrap leaf. To recover after a rotation, stop the source, independently verify the current receiver certificate, update the bootstrap pair together and archive stale rotation state before restarting. The source client certificate and observation signing key are unchanged.
