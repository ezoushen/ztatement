"""Source service supervisor for one independently reviewed Space grant."""

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import select
import socket
import stat
import subprocess as sp
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

root = Path(__file__).resolve().parent.parent
if __name__ == "__main__":
    sys.path.insert(0, str(root))

from ops.site_console import (
    AUDIENCE,
    IMAGE,
    PROFILE,
    SPACE,
    UNTIL_REVOKED,
    checked,
    direct_review,
    review_digest,
)

PG = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
APPROVED = Path("/var/lib/ztatement-site/standing/approved")
AUTH = Path("/run/rakazo-ztatement")
FEED = Path("/run/ztatement")
NAME = "ztatement-standing-origin"
TABLES = "bots,chat_group_members,chat_groups,events,messages,space_keys,space_members,spaces,threads"
UID, GID = 59000, 59001


def load(path):
    meta = path.lstat()
    assert path.resolve() == path and meta.st_mode == stat.S_IFREG | 0o600
    assert meta.st_uid == 0 and meta.st_nlink == 1 and 0 < meta.st_size <= 8192
    return json.loads(path.read_bytes())


def authorize(config, data, now):
    grant = data["grant"]
    assert data["request"] == config["approval"]
    assert re.fullmatch("[a-f0-9]{64}", data["readerKey"])
    assert grant["space"] == SPACE == config["store"]["space"]
    assert grant["audience"] == AUDIENCE == config["store"]["audience"]
    assert grant["subject"] == config["store"]["subject"]
    assert grant["reader"] == "ztatement_reader"
    assert grant["purpose"] == "group-observation" and "directFrom" not in grant
    assert 0 < grant["validFrom"] == config["store"]["activatedAt"] <= now
    assert grant["expiresAt"] == UNTIL_REVOKED
    return grant


def direct_start(record, approval, grant, now):
    value = record["review"]
    assert record["purpose"] == "direct-bot-observation-v1"
    assert record["parent"] == approval
    assert value.keys() == (grant.keys() - {"wrappedKey"}) | {"client"}
    for field in grant.keys() - {"wrappedKey", "validFrom"}:
        assert value[field] == grant[field]
    assert type(record["validFrom"]) is int
    assert grant["validFrom"] < value["validFrom"] < record["validFrom"] <= now
    base = {"request": review_digest(value), "expiresAt": value["expiresAt"]}
    assert direct_review(base, approval)["request"] == record["request"]
    return record["validFrom"]


def container(service, image):
    (cid,) = checked(
        "docker",
        "ps",
        "-q",
        "--filter",
        "label=com.docker.compose.project=rakazo",
        "--filter",
        "label=com.docker.compose.service=" + service,
    ).split()
    assert checked("docker", "inspect", "--format", "{{.Image}}", cid) == image
    return cid


def sql(pg, query):
    return sp.run(
        [
            "docker",
            "exec",
            "--user",
            "postgres",
            "-i",
            pg,
            "sh",
            "-eu",
            "-c",
            'exec psql -X --no-password -Atq --set ON_ERROR_STOP=1 --username="${POSTGRES_USER:-postgres}" --dbname="${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"',
        ],
        input=query,
        text=True,
        check=True,
        capture_output=True,
        timeout=15,
    ).stdout.strip()


def cleanup(marker):
    # Only touch the container and reader created for this approval.
    tag = AUTH / "approval"
    if AUTH.exists() or FEED.exists():
        assert tag.is_file() and tag.lstat().st_uid == 0 and tag.read_text() == marker
    grant = AUTH / "grant.json"
    if grant.exists():
        assert grant.lstat().st_uid == 0 and grant.is_file() and not grant.is_symlink()
        grant.unlink()
    cid = checked(
        "docker",
        "ps",
        "-aq",
        "--filter",
        "name=^/" + NAME + "$",
        "--filter",
        "label=org.ztatement.scope=" + marker,
    )
    if cid:
        checked("docker", "stop", "--time=5", cid)
    path = FEED / "space-provider.sock"
    if path.exists():
        assert path.is_socket() and not path.is_symlink() and path.stat().st_uid == UID
        path.unlink()
    if FEED.exists():
        FEED.rmdir()
    if AUTH.exists():
        tag.unlink()
        AUTH.rmdir()
    pg = container("postgres", PG)
    comment = sql(
        pg,
        "SELECT coalesce(shobj_description(oid,'pg_authid'),'-') FROM pg_roles WHERE rolname='ztatement_reader'",
    )
    if comment:
        assert comment == marker
        sql(pg, "ALTER ROLE ztatement_reader NOLOGIN;")
        sql(
            pg,
            f"BEGIN; REVOKE SELECT ON {TABLES} FROM ztatement_reader; DROP ROLE ztatement_reader; COMMIT;",
        )


def reader(pg, marker):
    db = sql(
        pg,
        """SELECT current_database() WHERE
        EXISTS (SELECT FROM pg_hba_file_rules WHERE type='host' AND auth_method='scram-sha-256')
        AND (SELECT count(*)=3 AND bool_and(relrowsecurity) FROM pg_class
            WHERE relnamespace='public'::regnamespace AND relname IN ('threads','messages','events'))""",
    )
    assert re.fullmatch("[0-9a-zA-Z_]+", db)
    ((network, link),) = json.loads(
        checked(
            "docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", pg
        )
    ).items()
    addr = ipaddress.IPv4Address(link["IPAddress"])
    assert addr.is_private and not addr.is_loopback
    assert (
        checked("docker", "network", "inspect", "--format", "{{.Driver}}", network)
        == "bridge"
    )
    password = secrets.token_hex(32)
    salt = secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 4096)
    stored = hashlib.sha256(hmac.digest(salted, b"Client Key", "sha256")).digest()
    server = hmac.digest(salted, b"Server Key", "sha256")

    def b64(value):
        return base64.b64encode(value).decode()

    verifier = f"SCRAM-SHA-256$4096:{b64(salt)}${b64(stored)}:{b64(server)}"
    # systemd cycles the reader before login expiry, including after a power loss.
    expiry = datetime.fromtimestamp(time.time() + 86400, UTC).isoformat()
    sql(
        pg,
        f"""BEGIN;
        SET LOCAL lock_timeout='3s';
        CREATE ROLE ztatement_reader LOGIN PASSWORD '{verifier}' VALID UNTIL '{expiry}'
          CONNECTION LIMIT 3 NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
        COMMENT ON ROLE ztatement_reader IS '{marker}';
        ALTER ROLE ztatement_reader SET default_transaction_read_only=on;
        ALTER ROLE ztatement_reader SET statement_timeout='6s';
        GRANT SELECT ON {TABLES} TO ztatement_reader;
        COMMIT;""",
    )
    return network, f"postgres://ztatement_reader:{password}@{addr}:5432/{db}"


def serve(config, marker):
    data = load(APPROVED)
    grant = authorize(config, data, int(time.time()))
    extra = APPROVED.with_name("direct")
    direct = load(extra) if os.path.lexists(extra) else None
    if direct is not None:
        start = direct_start(direct, data["request"], grant, int(time.time()))
        grant = grant | {"directFrom": start}
    assert all(
        sp.run(
            ["getent", kind, str(number)], check=False, capture_output=True
        ).returncode
        == 2
        for kind, number in (("passwd", UID), ("group", GID))
    )
    container("api", IMAGE)
    cleanup(marker)
    for directory, owner in ((AUTH, 0), (FEED, UID)):
        directory.mkdir()
        if directory == AUTH:
            (AUTH / "approval").write_text(marker)
        os.chown(directory, owner, GID)
        directory.chmod(0o750)
    file = AUTH / "grant.json"
    with file.open("x") as out:
        json.dump(grant, out)
    os.chown(file, 0, GID)
    file.chmod(0o440)
    network, connection = reader(container("postgres", PG), marker)
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--log-driver=none",
        "--pids-limit=100",
        "--memory=512m",
        "--network=" + network,
        f"--user={UID}:{GID}",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777",
        "--mount",
        f"type=bind,src={root},dst=/release,readonly",
        "--mount",
        f"type=bind,src={AUTH},dst={AUTH},readonly",
        "--mount",
        f"type=bind,src={FEED},dst={FEED}",
        "--name",
        NAME,
        "--workdir",
        "/release",
        "--entrypoint=node",
        "--label",
        "org.ztatement.scope=" + marker,
        IMAGE,
        "/release/ops/origin.mjs",
    ]
    child = sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL)
    child.stdin.write(
        json.dumps({"reader": connection, "key": data["readerKey"]}).encode()
    )
    child.stdin.close()
    assert (
        select.select([child.stdout], [], [], 30)[0]
        and child.stdout.readline() == b"ready\n"
    )
    assert (FEED / "space-provider.sock").is_socket() and load(APPROVED) == data
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.connect(os.environ["NOTIFY_SOCKET"].replace("@", "\0", 1))
        notify.send(b"READY=1")
    while child.poll() is None:
        assert load(APPROVED) == data
        if direct is not None:
            assert load(extra) == direct
        time.sleep(2)
    raise RuntimeError("origin stopped")


def main():
    if (
        not __debug__
        or os.geteuid()
        or os.uname().nodename.split(".")[0] != PROFILE["sourceHost"]
    ):
        raise RuntimeError
    os.umask(0o077)
    assert not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT")
    assert checked(
        "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"
    ).startswith("unix://")
    config = load(Path("/etc/ztatement-space/binding.json"))
    assert config["role"] == "source" and re.fullmatch(
        "[a-f0-9]{64}", config["approval"]
    )
    assert config["revision"] == root.name
    marker = "ztatement-standing-" + config["approval"]
    if sys.argv[1:] == ["stop"]:
        cleanup(marker)
    elif sys.argv[1:] == ["start"]:
        serve(config, marker)
    else:
        raise ValueError


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - no database or approval data in journal
        sys.exit("Standing origin unavailable")
