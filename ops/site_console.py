"""Run only on the source authority, through its authenticated operator channel."""

import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import subprocess as sp
import tempfile
import time
from pathlib import Path

SITE = "0000000000000000000000000000000000000000"
MANIFEST = "0000000000000000000000000000000000000000000000000000000000000000"
IMAGE = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
PROFILE = json.loads(Path(__file__).with_name("site.json").read_bytes())
SPACE = PROFILE["space"]
AUDIENCE = PROFILE["audience"]
# Only these three fixed SQL statements from the trusted release can use psql.
_template = Path(__file__).with_name("account_match.sql").read_bytes()
assert (
    hashlib.sha256(_template).hexdigest()
    == "2bcb8d1ffa27733d750c8678b19b3864dbfb8ea17cb005a31ddfd736fd1d03c3"
)
assert re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]{1,5})?", PROFILE["origin"])
assert re.fullmatch(r"[A-Za-z0-9_-]{1,192}", SPACE)
MEMBER = hashlib.sha256(
    _template.replace(b"@ORIGIN@", PROFILE["origin"].encode()).replace(
        b"@SPACE@", SPACE.encode()
    )
).hexdigest()
PREVIEW = "093ab24e63c285d963f0a7ce486aa8b07bee1d2683bc596f6f6bf93b9826d6e7"
RECORD = "d926c0403a7661537480aa460ddb99a399eac0ab03f1725dc23edc91b6b71e6b"
# The operator supplies the job program text. Each mode accepts only its own digest.
PROGRAM = "7423754db2ec41b662f8a810fc6624fccdc53236ea4ed94119bd7469edc52390"
CARD_PROGRAM = "87e96fc2ddfd7956e4dafbc1e35f9ea3488c47a096f666bfe16f9202ca449306"


# Explicit operator choice only. Keep the site's numeric deadline format.
UNTIL_REVOKED = 253402300799


def scope(card):
    # Card mode is explicit. It never widens or replaces the Space grant.
    return (
        ("card-authorization", "ztatement_card_reader")
        if card
        else (
            "group-observation",
            "ztatement_reader",
        )
    )


class NoMember(Exception):
    pass


def digest(data):
    return hashlib.sha256(data.encode()).hexdigest()


def validated(receipt):
    assert set(receipt) == {"client", "redirect", "start", "completed"}
    client, redirect = receipt["client"], receipt["redirect"]
    start, completed = receipt["start"], receipt["completed"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{8,192}", client)
    assert re.fullmatch(r"http://127[.]0[.]0[.]1:[0-9]{4,5}/callback", redirect)
    assert type(start) is type(completed) is int
    assert 0 <= completed - start <= 600 and 0 <= time.time() - completed < 300
    return [client, redirect, start, completed]


def query(pg, expected, request, receipt):
    sql = request["sql"]
    assert digest(sql) == expected
    args = validated(receipt) if expected == MEMBER else [SPACE]
    assert request["args"] == args
    # Values here are restricted to the alphabets above. Use prepared SQL.
    values = ",".join("'" + str(v) + "'" for v in args)
    types = "text,text,bigint,bigint" if expected == MEMBER else "text"
    command = f"""BEGIN READ ONLY;
    SET LOCAL statement_timeout='3s';
    PREPARE site_query({types}) AS SELECT row_to_json(q) FROM (
    {sql.strip().removesuffix(";")}
    ) q;
    EXECUTE site_query({values});
    ROLLBACK;
    """
    result = sp.run(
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
        input=command,
        text=True,
        capture_output=True,
        timeout=10,
        check=True,
    )
    return [json.loads(line) for line in result.stdout.splitlines()]


def job(directory, release, code, env_file, decision):
    # Compose resolves the three native provider settings at the site. No app
    # login, service, ports, other volumes or project networks are inherited.
    mounts = [f"{release}:/site:ro", f"{code}:/job.mjs:ro"]
    spec = {
        "image": IMAGE,
        "user": "65534:65534",
        "network_mode": "none",
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges"],
        "pids_limit": 64,
        "mem_limit": "384m",
        "logging": {"driver": "none"},
        "volumes": mounts,
        "tmpfs": ["/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777"],
        "entrypoint": ["node"],
        "command": ["/job.mjs"],
        "healthcheck": {"disable": True},
    }
    if decision is not None:
        mounts.append(f"{decision}:/decision:rw")
        spec["environment"] = {
            "ENCRYPTION_KEY": "${ENCRYPTION_KEY:?required}",
            "ENCRYPTION_MASTER_KEYS": None,
            "MASTER_KEY_PROVIDER": None,
        }
    path = directory / "job.json"
    path.write_text(json.dumps({"services": {"issuer": spec}}))
    return [
        "docker",
        "compose",
        "--env-file",
        str(env_file if decision is not None else "/dev/null"),
        "--project-name",
        "ztatement-site-job",
        "--file",
        str(path),
    ]


def run_job(pg, command, receipt, owner, key=None, *, standing=False, card=False):
    payload = {"receipt": receipt, "ownerHash": owner, "standing": standing}
    if card:
        payload["card"] = True
    order = [MEMBER, PREVIEW]
    if key:
        payload["readerKey"] = key
        order = [MEMBER, RECORD, MEMBER]
    name = "ztatement-issue-" + secrets.token_hex(12)
    with sp.Popen(
        [
            *command,
            "run",
            "--rm",
            "--name",
            name,
            "--no-deps",
            "--pull",
            "never",
            "-T",
            "issuer",
        ],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
        stderr=sp.DEVNULL,
        bufsize=0,
    ) as child:

        def send(body):
            child.stdin.write(json.dumps(body).encode() + b"\n")

        def receive():
            assert select.select([child.stdout], [], [], 20)[0]
            line = child.stdout.readline(8192)
            assert line.endswith(b"\n")
            return json.loads(line)

        try:
            send(payload)
            for expected in order:
                msg = receive()
                rows = query(pg, expected, msg, receipt)
                if expected == MEMBER:
                    if not rows:
                        raise NoMember("no matching member")
                    assert len(rows) == 1 and digest(rows[0]["subject"]) == owner
                send(rows)
            answer = receive()
            child.stdin.close()
            assert child.wait(timeout=12) == 0
            return answer["grant" if key else "review"]
        finally:
            if child.poll() is None:
                child.kill()
                sp.run(
                    ["docker", "rm", "-f", name],
                    capture_output=True,
                    timeout=10,
                    check=False,
                )


def review(value, receipt, owner, *, standing=False, card=False):
    assert type(standing) is bool and type(card) is bool
    assert standing or not card
    purpose, reader = scope(card)
    validated(receipt)
    assert digest(value["subject"]) == owner
    assert re.fullmatch("[a-f0-9]{64}", value["envelope"])
    assert value == {
        "subject": value["subject"],
        "space": SPACE,
        "client": receipt["client"],
        "reader": reader,
        "purpose": purpose,
        "audience": AUDIENCE,
        "validFrom": receipt["completed"],
        "expiresAt": UNTIL_REVOKED if standing else receipt["completed"] + 3600,
        "envelope": value["envelope"],
    }
    return {"request": review_digest(value), "expiresAt": value["expiresAt"]}


def review_digest(value):
    binding = json.dumps(
        [SITE, MANIFEST, IMAGE, value], sort_keys=True, separators=(",", ":")
    )
    return digest(binding)


def publish(directory, value):
    # Called by the operator only, after matching an independently accepted
    # review. Expose the fully written inode atomically without replacing one.
    target = directory / "approved.json"
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
        f.write(json.dumps(value).encode())
        f.flush()
        os.fsync(f.fileno())
        os.fchown(f.fileno(), 65534, 65534)
    try:
        os.link(f.name, target)
    finally:
        os.unlink(f.name)
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def checked(*command):
    return sp.check_output(
        command, stdin=sp.DEVNULL, stderr=sp.DEVNULL, text=True, timeout=15
    ).strip()


def private(path, uid=0):
    assert path.resolve() == path
    path.mkdir(mode=0o700, exist_ok=True)
    st = path.stat()
    assert path.is_dir() and st.st_uid == uid and st.st_mode & 0o777 == 0o700


def site_paths(*, direct=False, card=False):
    assert (
        os.geteuid() == 0 and os.uname().nodename.split(".")[0] == PROFILE["sourceHost"]
    )
    assert not os.getenv("DOCKER_HOST") and not os.getenv("DOCKER_CONTEXT")
    assert checked(
        "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"
    ).startswith("unix://")
    release = Path("/opt/ztatement/site-v1") / SITE
    for path in (release, release / "ops", release.parent, release.parent.parent):
        assert (
            path.resolve() == path
            and path.stat().st_uid == 0
            and not path.stat().st_mode & 0o022
        )
    assert digest((release / "MANIFEST").read_text()) == MANIFEST
    sp.run(
        ["sha256sum", "--check", "--quiet", "MANIFEST"],
        cwd=release,
        check=True,
        capture_output=True,
    )
    if not card:
        # The Space provider's own state. A card grant is independent of it.
        state = checked(
            "systemctl", "show", "ztatement-space", "-p", "ActiveState", "--value"
        )
        assert state == ("active" if direct else "inactive")
        for path in (
            "/etc/ztatement-space/binding.json",
            "/run/ztatement/space-provider.sock",
            "/run/rakazo-ztatement/grant.json",
        ):
            assert os.path.lexists(path) == direct
    project = ["--filter", "label=com.docker.compose.project=rakazo"]
    (api,) = checked(
        "docker",
        "ps",
        "-q",
        *project,
        "--filter",
        "label=com.docker.compose.service=api",
    ).split()
    (pg,) = [
        v.split()[0]
        for v in checked(
            "docker", "ps", *project, "--format", "{{.ID}} {{.Image}}"
        ).splitlines()
        if v.endswith(" postgres:16")
    ]
    assert checked("docker", "inspect", "--format", "{{.Image}}", api) == IMAGE
    assert (
        checked("docker", "inspect", "--format", "{{.State.Health.Status}}", api)
        == "healthy"
    )

    def meta(name):
        return checked(
            "docker",
            "inspect",
            "--format",
            '{{index .Config.Labels "com.docker.compose.project.' + name + '"}}',
            api,
        )

    config = Path(meta("config_files"))
    assert hashlib.sha256(config.read_bytes()).hexdigest() == PROFILE["composeSha256"]
    assert config.parent == Path(meta("working_dir")) and not meta("environment_file")
    assert checked("findmnt", "-n", "-o", "FSTYPE", "-T", "/run") == "tmpfs"
    return pg, release, config.parent / ".env"


def retain(grant, key, request, *, standing=False, card=False):
    assert standing or not card
    if standing:
        assert grant["expiresAt"] == UNTIL_REVOKED
        assert (grant["purpose"], grant["reader"]) == scope(card)
        # A card grant has its own slot, apart from the Space grant's.
        directory = Path("/var/lib/ztatement-site") / ("card" if card else "standing")
        private(directory)
        # The service account has no access to this bootstrap material.
        with tempfile.NamedTemporaryFile(dir=directory) as stream:
            stream.write(
                json.dumps(
                    {"grant": grant, "readerKey": key, "request": request}
                ).encode()
            )
            stream.flush()
            os.fsync(stream.fileno())
            os.link(stream.name, directory / "approved")
        fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return
    # One short-lived handoff. No app credentials and no site key. The reader
    # checks the signed-off window again, independently of the cleanup timer.
    folder = Path("/run/ztatement-site")
    private(folder)
    assert not any(folder.iterdir())
    ttl = grant["expiresAt"] - int(time.time())
    assert 0 < ttl <= 3600
    checked(
        "systemd-run",
        "--quiet",
        "--unit=ztatement-expire-" + request[:24],
        "--on-active=" + str(ttl) + "s",
        "--timer-property=AccuracySec=1s",
        "--collect",
        "/usr/bin/rm",
        "-f",
        str(folder / request),
    )
    with (folder / request).open("x") as out:
        json.dump({"grant": grant, "readerKey": key}, out)


def direct_review(base, parent):
    assert re.fullmatch("[a-f0-9]{64}", parent)
    assert base["expiresAt"] == UNTIL_REVOKED
    # Link a separate scope to this exact standing approval and key version.
    # The scope extension never issues, imports or exports a key.
    binding = ["direct-bot-observation-v1", parent, base["request"]]
    request = digest(json.dumps(binding, separators=(",", ":")))
    return {"request": request, "expiresAt": UNTIL_REVOKED, "direct": True}


def approve_direct(directory, value, parent, preview, receipt):
    validated(receipt)
    slot = directory / digest(receipt["client"])
    slot.mkdir(mode=0o700)
    record = {
        "purpose": "direct-bot-observation-v1",
        "parent": parent,
        "request": preview["request"],
        "review": value,
        "validFrom": int(time.time()) + 1,
    }
    with tempfile.NamedTemporaryFile(dir=slot) as stream:
        stream.write(json.dumps(record).encode())
        stream.flush()
        os.fsync(stream.fileno())
        os.link(stream.name, directory / "standing" / "direct")
    return {**preview, "issued": True}


def operate(body):
    if not __debug__:
        raise RuntimeError("checks required")
    os.umask(0o077)
    for k in ("ENCRYPTION_KEY", "ENCRYPTION_MASTER_KEYS", "MASTER_KEY_PROVIDER"):
        assert k not in os.environ
    direct = body.get("direct", False)
    card = body.get("card", False)
    assert type(direct) is bool and type(card) is bool
    # A card grant is standing only, with no direct-message supplement.
    assert not card or (body.get("standing") is True and not direct)
    pg, release, env_file = site_paths(direct=direct, card=card)
    owner = body["owner"]
    assert re.fullmatch("[a-f0-9]{64}", owner)
    receipt = body["receipt"]
    validated(receipt)
    root = Path("/var/lib/ztatement-site")
    standing = body.get("standing", False)
    assert type(standing) is bool
    if card:
        assert not os.path.lexists(root / "card" / "approved")
    else:
        assert os.path.lexists(root / "standing" / "approved") == direct
    if direct:
        assert standing and not os.path.lexists(root / "standing" / "direct")
        private(root / "standing")
        tag = Path("/run/rakazo-ztatement/approval")
        parent = tag.read_text().removeprefix("ztatement-standing-")
        assert tag.read_text() == "ztatement-standing-" + parent
    slot = root / digest(receipt["client"])
    assert not os.path.lexists(slot)
    assert digest(body["program"]) == (CARD_PROGRAM if card else PROGRAM)
    handoff = Path("/run/ztatement-site")
    assert not handoff.exists() or not any(handoff.iterdir())
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        directory = Path(tmp)
        code = directory / "job.mjs"
        code.write_text(body["program"])
        code.chmod(0o444)
        if body["mode"] == "probe" and not direct:
            # Only validate Compose interpolation. No issuer is started.
            cmd = job(directory, release, code, env_file, directory)
            checked(*cmd, "config", "--quiet")
        command = job(directory, release, code, env_file, None)
        try:
            value = run_job(pg, command, receipt, owner, standing=standing, card=card)
        except NoMember:
            if body["mode"] == "probe":
                return {"probe": "rejected"}
            raise
        preview = review(value, receipt, owner, standing=standing, card=card)
        if direct:
            preview = direct_review(preview, parent)
        if card:
            preview = {**preview, "card": True}
        if body["mode"] == "review":
            return preview
        # This branch is only for a separate authenticated site operator.
        assert body["mode"] == "operator" and body["accepted"] == preview
        if direct:
            assert tag.read_text() == "ztatement-standing-" + parent
            return approve_direct(root, value, parent, preview, receipt)
        validated(receipt)
        private(root)
        lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert not handoff.exists() or not any(handoff.iterdir())
            assert not os.path.lexists(
                root / ("card" if card else "standing") / "approved"
            )
            slot.mkdir(mode=0o700)
            os.chown(slot, 65534, 65534)
            private(slot, 65534)
            publish(slot, value)
            try:
                key = secrets.token_hex(32)
                grant = run_job(
                    pg,
                    job(directory, release, code, env_file, slot),
                    receipt,
                    owner,
                    key,
                    standing=standing,
                    card=card,
                )
                assert (slot / ("used-" + digest(receipt["client"]))).is_file()
                assert re.fullmatch("[A-Za-z0-9_-]{80}", grant["wrappedKey"])
                assert grant == {
                    **{k: v for k, v in value.items() if k != "client"},
                    "wrappedKey": grant["wrappedKey"],
                }
                retain(grant, key, preview["request"], standing=standing, card=card)
                return {**preview, "issued": True}
            finally:
                (slot / "approved.json").unlink(missing_ok=True)
        finally:
            os.close(lock)
