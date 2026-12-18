"""Stage the card bundles into a disposable root with a recording host. Never touches a real host."""

import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tests/ops"))
import card_package_test as packaging  # also puts ops/ on the path
import package
import stage

PINS = {
    "profile": "account-only",
    "issuer": "space",
    "subject": "owner",
    "conversation": "thread",
    "audience": "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001",
    "signer": "1" * 64,
    "source": "2" * 64,
}
RELAY = {"host": "100.64.0.12", "port": 8460, "ca": "/etc/ztatement-card/source.pem"}
RELAY["peer"] = "3" * 64
CURRENT = "/run/ztatement-card-current/current.sock"
AUTHORIZER = {
    "host": "authorizer.invalid:8447",
    "bind": "100.64.0.10",
    "port": 8447,
    "cert": "/run/ztatement-card-authorizer/tls.crt",
    "key": "/run/ztatement-card-authorizer/tls.key",
    "auth": {"zloop": "5" * 64, "zozo": "6" * 64},
    "peers": {"zloop": "100.64.0.11", "zozo": "100.64.0.12"},
    "state": "/var/lib/ztatement-card-authorizer/authorizer.db",
    "verifier": "/etc/ztatement-card/verifier.json",
    "bot": "bot",
    "signer": "/run/ztatement-card-signer/sign.sock",
    "relay": RELAY
    | {"cert": "/etc/ztatement-card/a.pem", "key": "/etc/ztatement-card/a.key"},
    "webhook": {
        "url": "https://rakazo.invalid/api/v1/bots/bot/webhook",
        "secret": "/etc/ztatement-card/rakazo-webhook.key",
    },
}
SIGNER = PINS | {
    "owner": "7" * 64,
    "key": "/etc/ztatement-card/signer.key",
    "ledger": "/var/lib/ztatement-card-signer/ledger.db",
    "current": CURRENT,
}
SOURCE = {
    "bind": "0.0.0.0",
    "port": 8460,
    "ca": "/etc/ztatement-card/authorizer.pem",
    "cert": "/etc/ztatement-card/source.pem",
    "key": "/etc/ztatement-card/source-tls.key",
    "peer": "4" * 64,
    "reader": {
        "cards": True,
        "provider": "/run/ztatement-card/provider.sock",
        "key": "/etc/ztatement-card/source.key",
        "source": "2" * 64,
        "index": "/var/lib/ztatement-card-source/refs.db",
    },
}
GUARD = {
    "table": "inet receiver_guard",
    "interface": "tailscale0",
    "webhook": "100.64.0.13",
}
CONFIGS = {
    "card-source": {"source.json": SOURCE},
    "card-authorizer": {
        "authorizer.json": AUTHORIZER,
        "verifier.json": PINS,
        "signer.json": SIGNER,
        "current.json": RELAY
        | {"cert": "/etc/ztatement-card/r.pem", "key": "/etc/ztatement-card/r.key"}
        | {"current": CURRENT},
        "guard.json": GUARD,
    },
}
TLS = (
    "/etc/ztatement-space/receiver.example.crt",
    "/etc/ztatement-space/receiver.example.key",
)
USERADD = ["useradd", "--system", "--user-group", "--no-create-home"]
USERADD += ["--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin"]


def encode(configs):
    return {name: json.dumps(value).encode() for name, value in configs.items()}


class Host:
    """Records commands, creates users in memory and runs the import check for real."""

    def __init__(self, fail=()):
        self.users, self.calls, self.fail = {"root", "nobody"}, [], set(fail)

    def ids(self, user, group):
        if user not in self.users or group not in self.users:
            raise KeyError(user)
        return os.getuid(), os.getgid()

    def run(self, command, check=False, cwd=None, capture_output=False):
        self.calls.append(command)
        done = subprocess.CompletedProcess(command, 0, b"", b"")
        if command[0] == "useradd":
            assert command[:-1] == USERADD
            self.users.add(command[-1])
        elif command[0] == "runuser":
            assert command[:6] == [
                "runuser",
                "-u",
                "nobody",
                "--",
                "/usr/bin/python3",
                "-IB",
            ]
            if "import" in self.fail:
                return subprocess.CompletedProcess(command, 1, b"", b"ImportError: x")
            python = [sys.executable, *command[5:]]
            return subprocess.run(python, cwd=cwd, check=check, capture_output=True)
        elif command[:2] == ["systemd-analyze", "verify"]:
            assert all(Path(p).is_file() for p in command[2:])
            if "verify" in self.fail:
                done.returncode = 1
        else:
            raise AssertionError(command)
        return done


def tree(base):
    def entry(p):
        if p.is_symlink():
            return None, "-> " + os.readlink(p)
        return p.stat().st_mode & 0o777, p.read_bytes() if p.is_file() else None

    return {
        str(p.relative_to(base)): entry(p)
        for p in base.rglob("*")
        if p.relative_to(base).parts[0] != "opt"
    }


def host_root(temp):
    base = Path(temp).resolve() / "host"
    (base / "etc/systemd/system").mkdir(parents=True)
    (base / "var/lib").mkdir(parents=True)
    (base / "etc/ztatement-space").mkdir(mode=0o700)
    for name in TLS:
        (base / name.lstrip("/")).write_text("receiver pair\n")
    return base


def refused(call, *args, message=None, **kwargs):
    try:
        call(*args, **kwargs)
    except (AssertionError, RuntimeError, subprocess.CalledProcessError) as error:
        assert message is None or message in str(error), error
        return True
    return False


def releases(temp, archives, revision):
    base = Path(temp).resolve()
    finals = {}
    for role, archive in archives.items():
        target = base / role / "ztatement/card-v1"
        final, manifest = stage.release(
            target, role, revision, archive, owner=os.getuid()
        )
        assert final == target / revision
        assert (final / "ROLE").read_text() == role + "\n"
        again = stage.release(target, role, revision, archive, owner=os.getuid())
        assert again == (final, manifest)
        finals[role] = final
    print("PASS release: unpacked once per role; a second call finds the same files")
    with zipfile.ZipFile(io.BytesIO(archives["card-source"])) as z:
        files = {name: z.read(name) for name in z.namelist()}
    files["ops/card_launch.py"] += b"\n# changed\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    fresh = base / "tampered/ztatement/card-v1"
    assert refused(
        lambda: stage.release(
            fresh, "card-source", revision, buf.getvalue(), owner=os.getuid()
        ),
        message="sha256sum",
    )
    assert [p.name for p in fresh.iterdir()] == []
    assert refused(
        lambda: stage.release(
            fresh,
            "card-authorizer",
            revision,
            archives["card-source"],
            owner=os.getuid(),
        )
    )
    assert refused(
        lambda: stage.release(
            fresh,
            "card-source",
            revision,
            archives["card-source"],
            owner=0 if os.getuid() else 1,
        )
    )
    print(
        "PASS release refuses a file that differs from MANIFEST, another role and another owner"
    )
    return finals


def install(temp, finals):
    final = finals["card-authorizer"]
    configs = encode(CONFIGS["card-authorizer"])
    with TemporaryDirectory(dir=temp) as here:
        base = host_root(here)
        host = Host()
        units = stage.install_card(
            "card-authorizer", final, configs, base, host.run, host.ids, tls=TLS
        )
        system = base / "etc/systemd/system"
        assert units == sorted(
            Path(n).name for n in package.card_units["card-authorizer"]
        )
        users = ["ztatement-authorizer", "ztatement-signer", "ztatement-relay"]
        assert host.calls[0][0] == "runuser"
        assert host.calls[1:4] == [USERADD + [u] for u in users]
        assert host.calls[4] == [
            "systemd-analyze",
            "verify",
            *(str(final / u) for u in units),
        ]
        assert len(host.calls) == 5
        expected = {
            "etc/ztatement-card": (0o755, None),
            "var/lib/ztatement-card-signer": (0o700, None),
        }
        expected |= {f"etc/ztatement-card/{n}": (0o640, d) for n, d in configs.items()}
        expected |= {
            f"etc/systemd/system/{u}": (0o644, (final / u).read_bytes()) for u in units
        }
        expected["var/lib/ztatement-card-signer/ledger.db"] = (0o600, b"")
        expected |= {
            "etc": (0o755, None),
            "etc/systemd": (0o755, None),
            "var": (0o755, None),
        }
        expected |= {"etc/systemd/system": (0o755, None), "var/lib": (0o755, None)}
        expected |= {"etc/ztatement-space": (0o700, None)}
        expected |= {n.lstrip("/"): (0o644, b"receiver pair\n") for n in TLS}
        expected |= {"etc/ztatement-card/tls.crt": (None, "-> " + TLS[0])}
        expected |= {"etc/ztatement-card/tls.key": (None, "-> " + TLS[1])}
        assert tree(base) == expected, set(tree(base)) ^ set(expected)
        print(
            "PASS authorizer host: users, configs 0640, empty ledger 0600, units 0644; no key, token or pin placed"
        )
        ledger = base / "var/lib/ztatement-card-signer/ledger.db"
        ledger.write_bytes(b"live")
        host.calls.clear()
        stage.install_card(
            "card-authorizer", final, configs, base, host.run, host.ids, tls=TLS
        )
        assert [c[0] for c in host.calls] == ["runuser", "systemd-analyze"]
        assert ledger.read_bytes() == b"live"
        print("PASS a second run creates no user and keeps the existing ledger")
        before = tree(base)
        changed = dict(configs, **{"current.json": configs["current.json"] + b" "})
        host.calls.clear()
        assert refused(
            lambda: stage.install_card(
                "card-authorizer", final, changed, base, host.run, host.ids, tls=TLS
            ),
            message="differs",
        )
        assert host.calls == [] and tree(base) == before
        for tls, message in (
            (None, "TLS pair"),
            ((TLS[0], "/etc/ztatement-space/absent.key"), "TLS pair"),
            ((TLS[1], TLS[0]), "differs"),
        ):
            assert refused(
                lambda tls=tls: stage.install_card(
                    "card-authorizer", final, configs, base, host.run, host.ids, tls=tls
                ),
                message=message,
            )
        assert host.calls == [] and tree(base) == before
        (system / units[0]).write_bytes(b"[Unit]\n")
        assert refused(
            lambda: stage.install_card(
                "card-authorizer", final, configs, base, host.run, host.ids, tls=TLS
            ),
            message="differs",
        )
        assert host.calls == []
        print(
            "PASS a config, unit or certificate link with other content, or a missing TLS pair, is refused before anything changes"
        )
    for fail in ("import", "verify"):
        with TemporaryDirectory(dir=temp) as here:
            base = host_root(here)
            host = Host(fail=[fail])
            empty = tree(base)
            assert refused(
                stage.install_card,
                *("card-authorizer", final, configs, base, host.run, host.ids),
                tls=TLS,
            )
            assert tree(base) == empty
            assert host.calls[-1][0] == (
                "runuser" if fail == "import" else "systemd-analyze"
            )
    print("PASS a failed import check or systemd-analyze verify places nothing")
    with TemporaryDirectory(dir=temp) as here:
        base = host_root(here)
        host = Host()
        source = finals["card-source"]
        configs = encode(CONFIGS["card-source"])
        assert stage.install_card(
            "card-source", source, configs, base, host.run, host.ids
        ) == ["ztatement-card-origin.service", "ztatement-card-source.service"]
        assert host.calls[1] == USERADD + ["ztatement-card-source"]
        assert set(tree(base)) == {
            "etc",
            "etc/systemd",
            "etc/systemd/system",
            "var",
            "var/lib",
            "etc/ztatement-card",
            "etc/ztatement-card/source.json",
            "etc/systemd/system/ztatement-card-origin.service",
            "etc/systemd/system/ztatement-card-source.service",
            "etc/ztatement-space",
            *(n.lstrip("/") for n in TLS),
        }
        assert tree(base)["etc/ztatement-card/source.json"][0] == 0o640
        assert refused(
            lambda: stage.install_card(
                "card-source", source, configs, base, host.run, host.ids, tls=TLS
            )
        )
    print("PASS Rakazo host: one user, one config, two units, no ledger")


def configs_refused():
    def changed(role, name, path, value):
        configs = json.loads(json.dumps(CONFIGS[role]))
        target = configs[name]
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return role, configs

    cases = {
        "TLS read from a file instead of the unit's runtime copy": changed(
            "card-authorizer",
            "authorizer.json",
            ["cert"],
            "/etc/ztatement-card/tls.pem",
        ),
        "a guard on another interface": changed(
            "card-authorizer", "guard.json", ["interface"], "eth0"
        ),
        "an authorizer client outside the tailnet": changed(
            "card-authorizer", "authorizer.json", ["peers", "zozo"], "192.168.1.2"
        ),
        "a webhook address on the authorizer itself": changed(
            "card-authorizer", "guard.json", ["webhook"], "100.64.0.10"
        ),
        "another signer socket": changed(
            "card-authorizer", "authorizer.json", ["signer"], "/run/x/sign.sock"
        ),
        "pins elsewhere": changed(
            "card-authorizer", "authorizer.json", ["verifier"], "/etc/x.json"
        ),
        "state outside its directory": changed(
            "card-authorizer", "authorizer.json", ["state"], "/var/lib/x/a.db"
        ),
        "state through ..": changed(
            "card-authorizer",
            "authorizer.json",
            ["state"],
            "/var/lib/ztatement-card-authorizer/..",
        ),
        "another ledger": changed(
            "card-authorizer", "signer.json", ["ledger"], "/var/lib/x/ledger.db"
        ),
        "signer and relay disagree on the status socket": changed(
            "card-authorizer",
            "signer.json",
            ["current"],
            "/run/ztatement-card-current/other.sock",
        ),
        "signer pins differ from the verifier's": changed(
            "card-authorizer", "signer.json", ["source"], "8" * 64
        ),
        "acceptance profile": changed(
            "card-authorizer", "verifier.json", ["profile"], "acceptance"
        ),
        "relay to another source": changed(
            "card-authorizer", "current.json", ["peer"], "9" * 64
        ),
        "source index outside its directory": changed(
            "card-source", "source.json", ["reader", "index"], "/tmp/r.db"
        ),
        "provider socket other than the card origin's": changed(
            "card-source", "source.json", ["reader", "provider"], "/run/x/p.sock"
        ),
    }
    for label, (role, configs) in cases.items():
        assert refused(stage.card_configs, role, encode(configs)), label
    # Signer and verifier agree, on the site profile's audience instead of the card source's.
    profile = "urn:t3:project:mcp:00000000-0000-4000-8000-000000000002"
    _, other = changed("card-authorizer", "verifier.json", ["audience"], profile)
    other["signer.json"]["audience"] = profile
    assert refused(
        stage.card_configs,
        "card-authorizer",
        encode(other),
        message="verifier audience",
    )
    missing = dict(CONFIGS["card-authorizer"])
    missing.pop("verifier.json")
    assert refused(
        lambda: stage.card_configs("card-authorizer", encode(missing)),
        message="config files",
    )
    extra = CONFIGS["card-source"] | {"signer.json": SIGNER}
    assert refused(
        lambda: stage.card_configs("card-source", encode(extra)),
        message="config files",
    )
    assert refused(
        lambda: stage.card_configs("card-source", {"source.json": b"[]"}),
        message="config objects",
    )
    for role, configs in CONFIGS.items():
        stage.card_configs(role, encode(configs))
    print(f"PASS configs: {len(cases) + 4} refusals, both roles accepted as written")


def audience_matches_the_card_chain():
    """Staging's audience is the one the card source signs and the authorizer's verifier accepts."""
    sys.path.insert(0, str(root))
    from ztatement.mcp.project_verify import project_pins
    from ztatement.source.source_reader import AUDIENCE

    assert stage.CARD_AUDIENCE == AUDIENCE == PINS["audience"]
    with TemporaryDirectory() as temp:
        path = Path(temp) / "verifier.json"
        path.write_text(json.dumps(PINS))
        assert project_pins(path) == PINS
        path.write_text(json.dumps(PINS | {"audience": AUDIENCE[:-1] + "2"}))
        try:
            project_pins(path)
        except ValueError:
            pass
        else:
            raise AssertionError("verifier accepted another audience")
    print(
        "PASS staging's audience is the card source's and the only one its verifier accepts"
    )


def main():
    os.umask(0o022)
    configs_refused()
    audience_matches_the_card_chain()
    with TemporaryDirectory() as temp:
        base = Path(temp)
        vendor = (
            base / "vendor"
        )  # empty: the import check uses this interpreter's packages
        vendor.mkdir()
        repo, revision = packaging.repository(base)
        here = Path.cwd()
        os.chdir(repo)
        try:
            archives = {
                role: package.bundle(role, revision, vendor) for role in package.card
            }
        finally:
            os.chdir(here)
        finals = releases(temp, archives, revision)
        install(temp, finals)


if __name__ == "__main__":
    main()
