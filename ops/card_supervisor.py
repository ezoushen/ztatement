"""Source host supervisor for the card provider under one reviewed card-authorization grant.

It follows ops/standing_origin.py, with its own login, container, marker, directories and approval, and
touches nothing of the Space origin. It runs from the card-source release, which carries no Space code.
"""

import base64
import grp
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
PROFILE = json.loads(Path(__file__).with_name("site.json").read_bytes())
SPACE, AUDIENCE = PROFILE["space"], PROFILE["audience"]
# Replaced with the reviewed digests of Rakazo's API image and its database, as in standing_origin.py.
IMAGE = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
PG = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
UNTIL_REVOKED = 253402300799
PURPOSE = "card-authorization"
READER = "ztatement_card_reader"
# The card approval: {"request", "readerKey", "grant"}, the format standing_origin.py reads.
APPROVED = Path("/var/lib/ztatement-site/card/approved")
SOURCE = Path("/etc/ztatement-card/source.json")
SOURCE_GROUP = "ztatement-card-source"
AUTH = Path("/run/rakazo-ztatement-card")
FEED = Path("/run/ztatement-card")
SOCKET = FEED / "provider.sock"
NAME = "ztatement-card-origin"
TABLES = "bots,chat_group_members,chat_groups,events,messages,space_keys,space_members,spaces,threads"
# The user of the run that asked is the account that picked an option. No other run data is readable.
RUN_COLUMNS = '"id","spaceId","threadId","botId","userId"'
# The container's own ids, apart from the Space origin's.
UID, GID = 59010, 59011


def checked(*command):
    return sp.check_output(
        command, stdin=sp.DEVNULL, stderr=sp.DEVNULL, text=True, timeout=15
    ).strip()


def load(path):
    meta = path.lstat()
    assert path.resolve() == path and meta.st_mode == stat.S_IFREG | 0o600
    assert meta.st_uid == 0 and meta.st_nlink == 1 and 0 < meta.st_size <= 8192
    return json.loads(path.read_bytes())


def scope():
    """The card source's own bound scope: the origin serves the same bot and subject."""
    meta = SOURCE.lstat()
    assert SOURCE.resolve() == SOURCE and stat.S_ISREG(meta.st_mode)
    assert meta.st_uid == 0 and meta.st_nlink == 1 and not meta.st_mode & 0o037
    bound = json.loads(SOURCE.read_bytes())["reader"]["scope"]
    assert bound["space"] == SPACE
    assert re.fullmatch("[A-Za-z0-9_-]{1,192}", bound["bot"])
    assert re.fullmatch("[A-Za-z0-9_-]{1,192}", bound["subject"])
    return bound


def authorize(bound, data, now):
    grant = data["grant"]
    assert re.fullmatch("[a-f0-9]{64}", data["request"])
    assert re.fullmatch("[a-f0-9]{64}", data["readerKey"])
    assert grant["space"] == SPACE == bound["space"]
    assert grant["audience"] == AUDIENCE
    assert grant["subject"] == bound["subject"]
    assert grant["reader"] == READER
    assert grant["purpose"] == PURPOSE and "directFrom" not in grant
    assert 0 < grant["validFrom"] <= now
    assert grant["expiresAt"] == UNTIL_REVOKED
    return grant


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


def tagged():
    """The approval marker of what an earlier run left behind, or None when it left nothing."""
    tag = AUTH / "approval"
    if not AUTH.exists():
        assert not FEED.exists()
        return None
    assert tag.is_file() and tag.lstat().st_uid == os.geteuid()
    marker = tag.read_text()
    assert re.fullmatch("ztatement-card-[a-f0-9]{64}", marker)
    return marker


def cleanup(marker):
    # Runs as root, so the files checked below are root-owned.
    # Only touch the container and reader created for this approval.
    if marker is None:
        return
    tag = AUTH / "approval"
    assert tagged() == marker
    grant = AUTH / "grant.json"
    if grant.exists():
        assert grant.lstat().st_uid == os.geteuid() and grant.is_file()
        assert not grant.is_symlink()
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
    if SOCKET.exists():
        assert SOCKET.is_socket() and not SOCKET.is_symlink()
        assert SOCKET.lstat().st_uid in (os.geteuid(), UID)
        SOCKET.unlink()
    if FEED.exists():
        FEED.rmdir()
    # The login goes before the tag, so a login always has its tag.
    pg = container("postgres", PG)
    comment = sql(
        pg,
        f"SELECT coalesce(shobj_description(oid,'pg_authid'),'-') FROM pg_roles WHERE rolname='{READER}'",
    )
    if comment:
        assert comment == marker
        sql(pg, f"ALTER ROLE {READER} NOLOGIN;")
        sql(
            pg,
            f"BEGIN; REVOKE SELECT ON {TABLES},runs FROM {READER}; DROP ROLE {READER}; COMMIT;",
        )
    binding = AUTH / "binding.json"
    if binding.exists():
        assert binding.lstat().st_uid == os.geteuid() and binding.is_file()
        binding.unlink()
    tag.unlink()
    AUTH.rmdir()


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
        CREATE ROLE {READER} LOGIN PASSWORD '{verifier}' VALID UNTIL '{expiry}'
          CONNECTION LIMIT 3 NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
        COMMENT ON ROLE {READER} IS '{marker}';
        ALTER ROLE {READER} SET default_transaction_read_only=on;
        ALTER ROLE {READER} SET statement_timeout='6s';
        GRANT SELECT ON {TABLES} TO {READER};
        GRANT SELECT ({RUN_COLUMNS}) ON runs TO {READER};
        COMMIT;""",
    )
    return network, f"postgres://{READER}:{password}@{addr}:5432/{db}"


def publish():
    """Hand the provider's directory and socket to root and the source's group.

    The container's user makes both, private to itself, because the provider requires that. The
    source's reader accepts a socket owned by root or by itself, without access for others.
    """
    gid = grp.getgrnam(SOURCE_GROUP).gr_gid
    os.chown(FEED, 0, gid)
    FEED.chmod(0o750)
    # The directory is now closed to the container's user, so nothing can replace the socket.
    meta = SOCKET.lstat()
    assert stat.S_ISSOCK(meta.st_mode) and meta.st_uid == UID
    os.chown(SOCKET, 0, gid, follow_symlinks=False)
    SOCKET.chmod(0o660)


def notify():
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.connect(os.environ["NOTIFY_SOCKET"].replace("@", "\0", 1))
        sock.send(b"READY=1")


def serve(bound):
    data = load(APPROVED)
    grant = authorize(bound, data, int(time.time()))
    marker = "ztatement-card-" + data["request"]
    assert all(
        sp.run(
            ["getent", kind, str(number)], check=False, capture_output=True
        ).returncode
        == 2
        for kind, number in (("passwd", UID), ("group", GID))
    )
    container("api", IMAGE)
    cleanup(tagged())
    for directory, owner, mode in ((AUTH, 0, 0o750), (FEED, UID, 0o700)):
        directory.mkdir()
        if directory == AUTH:
            (AUTH / "approval").write_text(marker)
        os.chown(directory, owner, GID)
        directory.chmod(mode)
    for name, value in (("grant.json", grant), ("binding.json", {"bot": bound["bot"]})):
        file = AUTH / name
        with file.open("x") as out:
            json.dump(value, out)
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
        "/release/ops/card_origin.mjs",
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
    assert SOCKET.is_socket() and load(APPROVED) == data
    publish()
    notify()
    while child.poll() is None:
        assert load(APPROVED) == data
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
    if sys.argv[1:] == ["stop"]:
        cleanup(tagged())
    elif sys.argv[1:] == ["start"]:
        serve(scope())
    else:
        raise ValueError


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - no database or approval data in journal
        sys.exit("Card origin unavailable")
