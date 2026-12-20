# Rakazo-host services under Docker Compose

[Read path decision](rakazo-read-path.md) · [Example source adapter](space-origin.md) · [Card authorization](card-authorization.md) · [Operations and rollback](space-deployment.md)

Status: deployed. On 2026-12-20 the owner chose [option C](rakazo-read-path.md#decision) with Go binaries and one Compose command, and approved the image follow that record describes. The Rakazo host has run these services since that day, in [follow mode](#follow-in-operation) since the [second decision](#second-decision-2026-12-20).

One `docker compose up -d` starts the four Rakazo-host services in place of their systemd units. The two Python origin supervisors become one Go binary, [`ops/supervisor`](../ops/supervisor/). The providers, the canary and the two sources are unchanged release code.

| Compose service | Replaces | Image | Runs as |
| --- | --- | --- | --- |
| `space-origin` | `ztatement-origin` ([`standing_origin.py`](../ops/standing_origin.py)) | supervisor: docker CLI and the Go binary | root with `CHOWN`, `DAC_OVERRIDE`, `FOWNER` only, no network |
| `card-origin` | `ztatement-card-origin` ([`card_supervisor.py`](../ops/card_supervisor.py)) | supervisor | the same |
| `space-source` | `ztatement-space` and its `standing.conf` | runner: CPython 3.12 and the launcher | the fixed Space source uid and gid |
| `card-source` | `ztatement-card-source` | runner | the `ztatement-card-source` user |

The providers still run where they ran: in a Rakazo api image, started by the supervisor with the same `docker run` arguments. The [Dockerfile](../ops/supervisor/Dockerfile) pins its base images by digest. [`compose.yaml`](../ops/supervisor/compose.yaml), [`example.env`](../ops/supervisor/example.env) and [`config.example.json`](../ops/supervisor/config.example.json) are the whole configuration. None of them holds a secret.

## Two modes

`/etc/ztatement-supervisor/config.json` (root, not group or other writable) replaces the digests the Python releases carry as edited constants. It names each origin's release and database image. The Space section also names the console digests that a direct approval was reviewed under, and the Space source's group.

**Pinned** (`"follow": false`) is the default and behaves as the Python supervisors do. Each origin needs `api`, the reviewed api digest. A start refuses unless exactly one running `rakazo` api container runs that image, and the provider runs in it. An api rebuild stops the origin at its next restart, as it did under the systemd units.

The Python Space release uses its console image constant both as the reviewed api image and in the direct-approval digest. The configuration keeps the two apart: `review.image` stays the image a direct approval was reviewed under, while the provider runs in `api`, as the card provider already does.

**Follow** (`"follow": true`, with a `canary`) removes the re-pin:

1. The api image is the image of the one running `rakazo` api container whose health is `healthy`. No image is pulled: every `docker run` keeps `--pull=never`, and the image is already on the host. No container, more than one, an unhealthy one or an image that is not a `sha256:` digest refuses the start.
2. Before the Space provider starts, the [canary](#the-canary) runs in that image under the fresh Space login. Only `match` lets the provider start.
3. When the canary answers `mismatch`, the Space origin cleans up and stays stopped. Its status gives the reason `canary did not match` and the image, and its log says `canary did not match <image>`. It does not retry that image. It checks the api image every 30 seconds and starts again once the image changes. Restarting the service retries the same image, for example after a new pin.
4. Any other canary failure also keeps the provider stopped, with the reason `canary unavailable`. Examples: Docker cannot start it, it crashes, it gives another answer, or 60 seconds pass. The origin tries again after 15 seconds, as after any failed start.
5. The card origin in follow mode starts only if the Space canary passed on the same image under the same pin. The Space supervisor keeps a root-only marker, `/run/ztatement-follow/verified`, holding the image and a SHA-256 of the pin:
   - it deletes the marker before anything else at every start and in every stop cleanup, and any error other than its absence fails that start;
   - it writes the marker only after a match.

   A card origin without a matching marker stays stopped with the reason `waiting for the Space canary` and tries again after 15 seconds.
6. While running, each origin checks the api image every 30 seconds. A change stops it, and it starts again on the new image after its canary.

Every other check is kept: approval and grant, direct record, host name and Docker endpoint, MANIFEST, account files, database checks, the fresh 24-hour login, the socket and approval checks before hand-over, and the approval check every 2 seconds. Each failure denies.

The trust change is the one the [read path decision](rakazo-read-path.md#can-the-compose-deployment-absorb-the-re-pin) describes: "Rakazo runs the reviewed image" becomes "the provider runs the image Rakazo runs, and that image passes the canary".

## Inline-profile Space releases

Some installed Space releases were built with the site profile written into their code instead of `ops/site.json`. Such a release has:

- no `ops/site.json`;
- an `ops/account_match.sql` with the origin and Space already filled in;
- the profile, the console digests and the provider ids as constants in `ops/site_console.py` and `ops/standing_origin.py`;
- a `standing_origin.py` that checks the api container against its own api digest but runs the provider in the console image (`site_console.IMAGE`).

The supervisor runs such a release as its own `standing_origin.py` would. `space.inline` in the configuration names the values:

```json
"inline": {
  "sourceHost": "source-example",
  "space": "example-space",
  "audience": "urn:example:audience",
  "accountMatch": "<SHA-256 of the release's ops/account_match.sql>",
  "providerUid": 57000,
  "providerGid": 57001,
  "providerImage": "sha256:<the release's console image>"
}
```

At every start and every stop cleanup, before any Docker call, the supervisor refuses unless all of these hold:

- `ops/site.json` is absent;
- `ops/account_match.sql` hashes to `accountMatch`;
- each constant below appears on exactly one line of its file, in the form that file uses, and equals the configured value.

| Release constant | Must equal |
| --- | --- |
| `site_console.py` `SPACE`, `AUDIENCE` | `inline.space`, `inline.audience` |
| `site_console.py` `MEMBER` | `inline.accountMatch` |
| `site_console.py` `IMAGE` | `inline.providerImage` and `review.image` |
| `site_console.py` `SITE`, `MANIFEST` | `review.site`, `review.manifest` |
| `standing_origin.py` `UID, GID` | `inline.providerUid`, `inline.providerGid` |
| `standing_origin.py` `PG` | `pg` |
| `standing_origin.py` `container("api", ...)` | `api` |
| `standing_origin.py` source host check | `inline.sourceHost` |

The provider then runs with those ids and in that image. The ids also take the place of 59000:59001 in the account-file checks and in the socket hand-over.

Limits:

- `inline` is refused with follow mode. Such a release has no canary, and it pins its api image in its own code.
- `inline` is refused in the card section.
- A missing or malformed field is refused. A `sourceGid` equal to either provider id is refused.
- A re-pin changes the release, its constant and MANIFEST, together with `api`. This is the same in-place edit that re-pinned the releases under the systemd units.
- The console image must stay on the host: every `docker run` keeps `--pull=never`.

Without `inline`, nothing changes: the release must carry `ops/site.json` and the template `account_match.sql`, and the repository's provider ids apply.

### Decision (2026-12-20)

The first deployment stopped before the host switch. The installed Space release on the Rakazo host is an inline-profile build of an older revision, and this supervisor refused it. Its provider ids also differ from the repository's.

The owner chose to support the release as installed. The alternatives were:

- **Rebuild the Space release from the merged revision.** This changes `binding.json` (revision and feed uid) and puts the template `account_match.sql` back. Both change the verification path and would need their own review.
- **Move only the card services.** This leaves a split state.

With `inline`, `binding.json`, `account_match.sql`, the pins and the identities stay as they are, and the verification path keeps its current behavior.

Evidence: a local copy of the installed release, checked file by file against its MANIFEST and never committed, passes the same parity run as the synthetic release (`ZS_INLINE_RELEASE`, [Tests](#tests)), both for a plain start and for one with a direct record.

### Second decision (2026-12-20)

`inline` keeps the manual re-pin, because such a release pins its api image in its code. To remove the re-pin, the owner then chose the first alternative above: replace the inline release with one built from the merged revision, and turn on follow mode.

1. The new release was staged next to the inline one, which stays installed. It carries the site profile in `ops/site.json`, the template `account_match.sql` and the canary.
2. A dry launch check of the source passed before the switch. It used the release's launcher and the existing `binding.json` with the two changes below.
3. With the Space services stopped, `binding.json` changed in two keys only: `revision`, to the new release, and the feed `uid`, to the repository's provider uid. The certificate, delivery and every other key stayed the same.
4. The configuration dropped `space.inline` and named the new release, still pinned. Then it turned on follow mode with the owner's pin.

Evidence from the switch:

- **Wrong pin.** A pin with one digit of `textSha256` changed was tried first:
  - the Space origin stopped with `canary did not match` and the running api image;
  - the card origin stopped with `waiting for the Space canary`;
  - no marker was written, and neither provider ran.
- **Real pin.**
  - Both origins became healthy on the running api image.
  - The marker named that image and the digest of the pin.
  - A positive `verify_observation` was observed afterwards, and a changed digest and a missing `replyTo` were denied.
- **An api rebuild.** Rakazo had rebuilt its api image after the pinned configuration was written, so the digest that configuration named no longer ran. Follow mode started both origins on the new image with no change to any digest.

## The canary

[`ops/canary.mjs`](../ops/canary.mjs) and [`adapters/rakazo/canary.mjs`](../adapters/rakazo/canary.mjs) run the existing reference match ([`reference_check.mjs`](../adapters/rakazo/reference_check.mjs)) in the candidate image. It reads through the image's own database client, row security and content decryption, under the Space grant and the login just created for the provider.

- **The pin.** `canary` in the configuration holds `group`, `bot`, `messageId` and `textSha256`, the SHA-256 of the exact text of one nominated root message of the approved account. It holds no message text. The owner chooses the message.
- **The container.** It runs with the provider's `docker run` restrictions: no capabilities, read-only, no new privileges, no log driver, the provider's user, and the approval directory read-only. It has no feed mount and is named `ztatement-standing-canary`.
- **The result.** It reads `{"reader", "key", "pin"}` on stdin. Within 60 seconds in total it must print `match` and exit 0; at the deadline the supervisor kills it.
  - It prints `mismatch` and exits 1 when the reference match's own checks fail or it returns another verdict: a missing root, another digest, another bot or group. The grant must still hold at that moment.
  - Anything else counts as unavailable, not as a mismatch: a database or decryption error, a changed grant, a timeout.

### Choosing the pin

The reference match accepts a message only if all of these hold:

- It is a root message, not a reply, written by the approved account as a user, without a bot. It carries no reply quote or reply preview.
- It is in a group thread of the approved Space, not a direct, member, helper, bot or external thread.
- The group is not archived. The pinned bot is a member, belongs to the Space and is not archived.
- The approved account is still a member of the Space, and the Space is neither paused nor being deleted.
- The message has exactly one `thread.message.*` event, its creation, so it was never edited or deleted.
- The creation is at or after the grant's `validFrom`. The projection does not show older messages, so an older message cannot be the pin. A direct record's `directFrom` does not apply: it limits direct threads only, and a pin is always in a group thread.
- The message has exactly one block, of kind `text`, with only `kind` and `text`. The text is well-formed Unicode and not only whitespace, and `textSha256` is the SHA-256 of its UTF-8 bytes.

Before installing a pin, `verify_observation` with the message id, an empty `replyTo` and `textSha256` should return `observed: true`. It reads the message through the same projection, by way of the receiver. It has limits as a pre-check:

- It answers only within the receiver's 14-day retention, counted from the message's creation. An older message can still be a pin even though `verify_observation` denies it.
- It does not check the pinned group or bot.

The canary on the Rakazo host is the check that decides.

A pin that worked can stop matching. The next Space start then reports a mismatch if:

- the message is edited or deleted;
- the group is archived, or the bot leaves it or is archived;
- the account leaves the Space, or the Space is paused or being deleted;
- a new grant moves `validFrom` past the message.

The pin has no expiry of its own. An existing message can serve as the pin. A message posted for this purpose, in a group that will not be archived, and never edited, is harder to break by accident.

## Follow in operation

Every Space start repeats the whole sequence:

1. Read the configuration and check the MANIFEST.
2. Delete the marker.
3. Take the running healthy api image.
4. Create a fresh 24-hour login.
5. Run the canary.
6. Write the marker, as soon as the canary matches. From then on a card start can pass.
7. Start the provider. If that fails, the stop cleanup deletes the marker again.

It runs at the 23-hour restart, after an api image change, at a service restart, and 15 seconds after any failed start other than a mismatch. Each case in turn:

- **The 23-hour restart.** Each origin ends its start 23 hours after it began. The two origins therefore restart on their own schedules. The Space origin runs the canary again even when the image has not changed, so a pin that has stopped matching stops it here.
- **An api image change.** Each running origin checks the image every 30 seconds, and a change stops both.
  - The Space origin runs the canary on the new image.
  - The card origin waits with `waiting for the Space canary`, retrying every 15 seconds, until the marker names the new image. Then it starts.
  - Nothing is pulled or built. The new image is the one Rakazo already runs.
- **The card origin reads the marker only when it starts.** A running card origin keeps serving through a Space restart. It reads the marker again at its own next start: after 23 hours, on an image change or after a failure.
- **A mismatch.** The Space origin stays stopped, with the reason `canary did not match` and the image in its status, and checks the image every 30 seconds. It starts again only when the image changes. A card start meanwhile waits for the marker. Restarting `space-origin` retries the same image, for example after a new pin.

### Changing the pin

Edit `canary` in `config.json`, then restart both origins:

```sh
docker compose --project-directory /etc/ztatement-supervisor restart space-origin card-origin
```

The configuration is read at every start, so nothing else changes. After a new grant, the pin must be a message created at or after the new `validFrom`.

### Rollback

The running api image comes first in every rollback:

- While the Space origin runs, the marker names it.
- When the Space origin is stopped, for example after a mismatch, the marker is gone. Use `docker inspect --format '{{.Image}}'` on the running `rakazo` api container. After a mismatch, the `image` in `/run/ztatement-supervisor/space.json` shows it too.

Review that image before pinning it. A digest saved before an api rebuild no longer runs, and a pinned start refuses it.

Order matters whenever `binding.json` changes. The stop cleanup refuses unless `binding.json` names the release the running origin started from. If `binding.json` changes first, the cleanup leaves the provider container, its socket and its login behind. A start with a different provider uid then refuses the leftover socket. So stop everything before editing `binding.json`. The origins read `config.json` only when they start, and `SPACE_REVISION` is used only by the Space source, so `up -d` on its own would recreate the Space source and leave both origins on the old configuration.

- **Follow to pinned.** `binding.json` stays as it is.
  1. Set `"follow": false`, remove `canary`, and set `api` in both origins to the running api image.
  2. Restart both origins with the command under [Changing the pin](#changing-the-pin).
- **Back to an inline-profile Space release.**
  1. Record the running api image.
  2. Run `docker compose --project-directory /etc/ztatement-supervisor down` while `binding.json` still names the running release. Each origin runs its stop cleanup.
  3. Restore `binding.json` (`revision` and the feed `uid`) and `.env` (`SPACE_REVISION`).
  4. In `config.json`, set `"follow": false`, remove `canary`, restore `space.inline` and the inline release, and set `api` in both the Space and the card section to the recorded image.
  5. The inline release pins its api image in its `standing_origin.py`, and the configuration must equal it. If Rakazo has rebuilt its api since that constant was set, re-pin the release in place first: the constant and the MANIFEST.
  6. Run `docker compose --project-directory /etc/ztatement-supervisor up -d`.
- **Back to the systemd units.**
  1. Record the running api image.
  2. Run `docker compose --project-directory /etc/ztatement-supervisor down` first, while `binding.json` still names the running release.
  3. Restore `binding.json` to the revision and feed uid of the release the units run.
  4. The units' releases pin the api image in their code.
     - A Space release built from the repository pins it as `IMAGE` in `ops/site_console.py`, which `ops/standing_origin.py` imports.
     - An inline-profile Space release pins it in `ops/standing_origin.py` itself.
     - The card release pins it as `IMAGE` in `ops/card_supervisor.py`.

     After a Rakazo rebuild, re-pin both releases in place: the constant and the MANIFEST.
  5. Enable and start the units as under [Host switch](#host-switch).

## Equivalence with the systemd units

| Unit setting | Here |
| --- | --- |
| `ExecStartPre=sha256sum --quiet --check MANIFEST` | The supervisor checks the release MANIFEST at every start, and the launcher at every source start. A malformed line also fails. |
| `main()`: root, source host name, no `DOCKER_HOST` or `DOCKER_CONTEXT`, a `unix://` context | `preflight`, before every start and every stop cleanup. The container shares the host's UTS namespace for the name. |
| `ExecStart` / `ExecStopPost` (`start`, `stop`) | One start cycle, which always ends with the stop cleanup; `ztatement-supervisor stop space\|card` runs the cleanup alone. |
| `Type=notify`, `READY=1` | The status file `/run/ztatement-supervisor/<kind>.json` and the Compose healthcheck `ztatement-supervisor health <kind>`, healthy only while `ready`. |
| `Restart=always`, `RestartSec=15s` | The supervisor waits 15 seconds between starts; the container restarts if the binary exits. |
| `RuntimeMaxSec=23h` | Each start ends after 23 hours, before the login's 24 hours. |
| `TimeoutStartSec=120s` | The steps up to `ready` run under a 120-second deadline, and a start that took longer is never reported ready. |
| `TimeoutStopSec=90s` | `stop_grace_period: 90s` for the stop cleanup. |
| `standing.conf` `chown --from=59000:59001 :ztatement-space` and back | The supervisor gives the feed directory and socket to the Space source's group after `ready`, under the same ownership condition, and takes them back in the cleanup. An [inline-profile release](#inline-profile-space-releases) uses its own provider ids. |
| `OpenFile=PATH:NAME:read-only` | `launch --open NAME=PATH`: opened as root before the change of user, passed as fds 3.. with `LISTEN_FDS`, `LISTEN_FDNAMES` and `LISTEN_PID`. |
| `DynamicUser=yes` | A fixed uid and gid (`SPACE_SOURCE_ID`), unused on the host. |
| `User=`, `Group=` (card source) | Compose `user:`. The launcher refuses to start the service with uid 0, gid 0 or group 0 among its groups. |
| `StateDirectory=`, `WorkingDirectory=`, `UMask=0077` | A bind mount and `STATE_DIRECTORY`; the launcher changes to the release and sets umask 077. |
| `NoNewPrivileges=yes`, `CapabilityBoundingSet=` | `no-new-privileges`, `prctl(PR_SET_NO_NEW_PRIVS)`, `cap_drop: [ALL]`. The Space source keeps `SETUID` and `SETGID` only to change user; its permitted and effective sets are empty when Python starts. |
| `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernelTunables`, `ProtectControlGroups` | A read-only container with only the named mounts, a private `/tmp`, and Docker's device, `/proc/sys` and cgroup defaults. Host `/run` is visible read-only, as under `ProtectSystem=strict`. |
| `RestrictAddressFamilies=` | The launcher's seccomp filter returns `EAFNOSUPPORT` for other families on `socket(2)`, as systemd does, and also on `socketpair(2)`, which systemd leaves alone. |
| `LimitCORE=0` | `ulimits: core: 0`. |
| `getent passwd 59000`, `getent group 59001` (and the card's ids) | The host's `/etc/passwd` and `/etc/group`, mounted read-only. |
| `grp.getgrnam("ztatement-card-source")` | The host's `/etc/group`. |

The Python supervisors' `docker run`, `docker exec ... psql`, `docker ps`, `docker inspect` and `docker stop` calls are kept exactly, in the same order.

## Differences on purpose

- `grant.json` and `binding.json` have sorted keys. The values are the same; the providers parse them as JSON. The provider's stdin keeps Python's key order.
- Where Python would accept `true` or `1.0` for an integer (`validFrom`, `activatedAt`, `expiresAt`), the Go checks refuse.
- Only the account files are read. A host with other name services (LDAP, SSSD) must keep the provider ids free there too.
- The launcher's filter refuses system calls of other architectures (`EPERM`) instead of filtering them separately, and filters `socketpair(2)` as well as `socket(2)`.
- The sources' lifetime is not bound to the origins (`BindsTo=`, `Upholds=`). `depends_on` orders the first start only. While an origin restarts, its source keeps running, and every query to the absent or not yet handed-over socket fails, so nothing is signed without a provider. Docker's restart backoff (100 ms doubling to one minute) stands in for the sources' flat 15 seconds.
- The supervisors run without network and without the other root capabilities.

## Why the receiver host keeps systemd

This change moves only the Rakazo-host units. The receiver, card authorizer, signer, certificate renewal, guard and ingress on the receiver host stay on systemd, unchanged, for these reasons:

- **Per-connection activation.** The signer is started once per connection (`ztatement-card-signer.socket` and `ztatement-card-signer@.service` with the connection as stdin and stdout), so each key-holding process serves one request. Compose has no equivalent. Keeping that isolation would mean writing socket activation into the signer.
- **Firewall state.** The guard and ingress units change and check the host's nftables chains, and `BindsTo=` ties the receiver to them. A container doing that needs `NET_ADMIN` in the host network namespace, which is a new capability.
- **Nested containers.** Where the receiver host is itself an unprivileged container, Docker inside it needs nesting enabled from outside. That is a privilege change on the parent host.

New receiver installations can still use the existing [Docker setup](docker.md).

## Deployment

### Steps 1 and 2: merge and build

These steps change no host.

1. Merge after review.
2. From the merged revision:
   - Build both images: `docker build --target supervisor -t ztatement-supervisor:REVISION ops/supervisor` and the same with `--target runner` and `ztatement-runner:REVISION`.
   - Record their image IDs. The Dockerfile pins the base image digests.
   - Build new `space-v1` and `card-v1` bundles with [`ops/package.py`](../ops/package.py). The Space bundle now carries the canary; follow mode needs it.

### Host switch

The host switch is a separate step:

1. Stage both releases. Install `config.json`, `compose.yaml` and `.env` in `/etc/ztatement-supervisor`, owned by root. Start in pinned mode with the digests the units use now. An installed [inline-profile](#inline-profile-space-releases) Space release stays as it is, and `space.inline` names its values.
2. Choose `SPACE_SOURCE_ID`, free on the host and outside 61184-65519, and set it as `space.sourceGid` too.
3. Stop and disable `ztatement-space`, `ztatement-origin`, `ztatement-card-source` and `ztatement-card-origin`. Their stop commands remove the logins, containers and run directories. Only then give the stopped Space source's state to the new id: `chown -R ID:ID /var/lib/private/ztatement-space`.
4. Run `docker compose --project-directory /etc/ztatement-supervisor up -d`.
5. Check both healthchecks, a positive `verify_observation`, the card relay, and that no other `ztatement` container or login remains.
6. Watch one 23-hour restart.
7. For follow mode, set `"follow": true`, remove both `api` fields, add the owner's `canary` pin ([Choosing the pin](#choosing-the-pin)), and restart the two origins. Follow mode refuses an inline-profile Space release. Replace it first with a release built from the merged revision, as in the [second decision](#second-decision-2026-12-20).

Rollback: run `docker compose down`, which runs each origin's stop cleanup, before changing `binding.json`. Then `systemctl enable --now` the four units. DynamicUser takes the state directory back at its next start. After a Space release change or a Rakazo rebuild, follow the steps under [Follow in operation](#rollback).

## Resources

The Go binary is a 3.5 MB static executable. It replaces one Python interpreter per origin. The supervisor image adds the docker CLI and the runner image adds CPython 3.12, both pinned. No resource limits are added: the units had none, and a limit could stop a provider that runs today. The units' current usage has not been measured on the host.

## Open items

- **Follow not yet observed over time.** Two events have not happened yet in follow mode:
  - an api rebuild picked up while the origins run, with no file changed;
  - a 23-hour restart.
- **The Space source ids.** `SPACE_SOURCE_ID` is chosen at the switch.
- **Host-specific releases.** An inline-profile Space release can run as installed, through `space.inline`, but only pinned. Other edited releases (for example, constants edited in place to re-pin) move to bundles built from the merged revision, and the configuration takes over those values.
- **x86-64 filter.** In the tests, only the filter interpreter checks the x86-64 seccomp filter. Emulated x86-64 refuses to install the filter, and the launcher then refuses to start. On a real x86-64 host kernel, the launcher was checked with the installed Space release's MANIFEST:
  - user, no-new-privileges and empty capability sets;
  - `AF_INET` and `AF_UNIX` allowed;
  - `EAFNOSUPPORT` for `AF_INET6`, netlink and an `AF_INET6` socketpair.

  On Linux arm64 the launcher was checked in a container:
  - fds, user, umask, no-new-privileges and empty capability sets;
  - `EAFNOSUPPORT` for `AF_INET6`, netlink and packet sockets and for an `AF_INET6` socketpair;
  - refusal with gid 0 or group 0.

## Tests

`tests/check.sh` runs `go vet` and `go test` in `ops/supervisor`, and `node tests/rakazo/canary_test.mjs`.

- **Parity.** [`parity_test.go`](../ops/supervisor/parity_test.go) runs the unmodified Python supervisors ([`testdata/transcript.py`](../ops/supervisor/testdata/transcript.py)) and the Go supervisor, each for one start and one stop, against the same fake host and fake docker (`testdata/fakedocker`). It compares every docker call with its arguments and stdin, the files handed to the provider and their modes, and every chown. It covers the Space origin, the Space origin with a direct record (so Python accepts the Go digests), and the card origin. It also compares the console digests with `site_console`.
- **Inline-profile releases.** [`inline_test.go`](../ops/supervisor/inline_test.go) covers:
  - **A synthetic release.** It builds one from the repository's `standing_origin.py`, `site_console.py` and `account_match.sql` with the edits such a build makes: constants, flat imports, its own ids and a separate console image.
  - **Synthetic parity.** It runs the same parity comparison on that release's own `standing_origin.py`, plain and with a direct record.
  - **Real-release parity.** With `ZS_INLINE_RELEASE` set to a local copy of a real release, it runs the same comparison on it. Python reads that copy's constants, and the copy stays out of the repository.
  - **Refusals.** Every malformed or missing field, every value that differs from the release, a present `site.json`, a constant missing or repeated, the repository's own files, follow mode and the card section are refused before any Docker call.
- **Follow and the canary.** [`follow_test.go`](../ops/supervisor/follow_test.go) covers:
  - the running healthy image is used and nothing is pulled;
  - no, two, unhealthy or untagged api containers refuse;
  - `mismatch` keeps the provider stopped, deletes the marker, reports the reason, cleans up, waits on the same image and starts on a new one;
  - any other failure, including a Docker error, a crash, a wrong answer, a canary that cannot start and one that hangs past its deadline, keeps the provider stopped and is tried again on the same image;
  - a provider that hangs without its ready line is stopped at its deadline;
  - the card waits for a marker with the same image and pin;
  - the Space origin deletes the marker first, fails closed when it cannot, and deletes it when it stops;
  - a start past its deadline hands nothing over;
  - an api change restarts a following origin but not a pinned one;
  - approval changes before and after `ready` hand nothing over.
- **Units.** [`units_test.go`](../ops/supervisor/units_test.go) covers configuration, approval, direct record, `load()`, MANIFEST, JSON, launcher flag and seccomp filter cases.
