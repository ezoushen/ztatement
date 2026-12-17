# Docker setup

Use a current Docker Engine with BuildKit and the Docker Compose plugin. Run commands from the repository root. The first build downloads the base images and dependencies pinned in `uv.lock`.

## Install one image

Run `./setup.sh receiver` on the MCP host and `./setup.sh source` on each [source host](source.md). Each command builds only the named image. Use the same Compose project name and Docker context for installation and deployment on each host. Client machines need only [registration](client.md).

## Try the demo

```sh
./setup.sh demo
docker compose run --rm --no-deps demo
```

The demo starts an HTTPS MCP receiver, two synthetic sources and test clients inside a single container with loopback networking. It checks access restrictions, expiry, tampering, replay, restart and revocation. The negative tests can produce warnings about unavailable tools. Look for the final `PASS` lines and exit status zero. Compose removes the container when it exits.

## Run a receiver

Use a Linux Docker host with a private interface reachable by the approved sources and clients. The receiver uses host networking to preserve peer addresses. It listens directly on the address and ports in the binding. Restrict access with the host firewall before starting it. Docker Desktop and virtual machines can change the addresses seen by the receiver.

1. Prepare a dedicated configuration directory outside Git. The default is `.local/receiver/`. For another location, export `ZTATEMENT_CONFIG_DIR` with an absolute path.
2. Create `binding.json` there using the [receiver binding](receiver.md#example-binding). Set `role` to `receiver`, `store.directory` to `/data`, and `tls.bind` to the actual private IPv4 address on the Docker host. Replace all placeholders, including the source identities, allowed peer addresses, token digests and hostname.
3. Put the TLS files in the same directory and reference them by their container paths. The receiver runs as UID and GID 10001. Grant it directory traversal and read access to the required files. Keep private keys inaccessible to other users.

| Binding field | Example container path | Purpose |
| --- | --- | --- |
| `tls.cert` | `/config/receiver.pem` | Receiver certificate for snapshot delivery |
| `tls.key` | `/config/receiver.key` | Delivery private key |
| `tls.ca` | `/config/sources.pem` | Trusted source certificate bundle |
| `tls.serverCert` | `/config/https.pem` | HTTPS chain for the MCP hostname |
| `tls.serverKey` | `/config/https.key` | HTTPS private key |

```sh
./deploy.sh receiver
docker compose ps receiver
docker compose logs --tail 50 receiver
```

For [shared HTTPS delivery](receiver.md#shared-https-delivery), the container needs only `tls.ca`, `tls.serverCert` and `tls.serverKey` from this table. With host networking, check that the container user can bind the selected port.

The deployment command uses the installed image and waits for the configured ports. A healthy container still needs a fresh signed delivery from a separately operated [source](source.md). Check a [known message and reply](verification.md) from an authorized client. Never place source signing keys or raw client tokens in the receiver directory.

## Update or stop

The configuration mounts read-only at `/config`. For a code update, build the new image first. After a build or configuration edit, recreate the receiver to load them. The named `state` volume preserves the replica databases across replacements. A restart requires a fresh snapshot before lookups succeed.

```sh
./deploy.sh receiver
```

To stop and remove the container while keeping its state, run `docker compose rm --stop receiver`. Avoid `--volumes` unless you intend to discard the stored replicas.
