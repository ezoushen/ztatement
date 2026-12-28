"""Mutation check for the card authorization rules: each mutant must make its test fail.

Run from the checkout with `.venv/bin/python -IB tests/approval/card_mutations.py`. It mutates a
temporary copy of the working tree, never the checkout. Not part of tests/check.sh (about 45 seconds).
Mutants run tests/approval/authorizer_test.py unless they name another test.
"""

import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parents[2]
SERVICE = "ztatement/authorizer/service.py"
NODE = ["node", "tests/rakazo/provider_card_test.mjs"]
PACKAGE = [sys.executable, "-IB", "tests/ops/card_package_test.py"]
STAGE = [sys.executable, "-IB", "tests/ops/card_stage_test.py"]
INGRESS = [sys.executable, "-IB", "tests/ops/direct_ingress_test.py"]
RENEW = [sys.executable, "-IB", "tests/ops/renew_restart_test.py"]
ORIGIN = ["node", "tests/rakazo/card_origin_test.mjs"]
CONSOLE = [sys.executable, "-IB", "tests/ops/site_console_test.py"]
DECISION = ["node", "tests/ops/site_decision_test.mjs"]
SUPERVISOR = [sys.executable, "-IB", "tests/ops/card_supervisor_test.py"]
GUARD = [sys.executable, "-IB", "tests/ops/card_guard_test.py"]
GUARD_NAMES = [sys.executable, "-IB", "tests/ops/receiver_guard_test.py"]
STANDING = [sys.executable, "-IB", "tests/ops/standing_test.py"]
PROVISION = [sys.executable, "-IB", "tests/ops/provision_test.py"]
FACTS = [sys.executable, "-IB", "tests/ops/card_facts_test.py"]
PORTS = [sys.executable, "-IB", "tests/runtime/source_ports_test.py"]
DEFAULTS = "ztatement/adapters/rakazo/defaults.py"
CARDS = "ztatement/adapters/rakazo/cards.py"
MUTANTS = [
    ("feed selection", "ztatement/runtime/watcher_runtime.py", "to_thread(source.groups, request)", 'to_thread(request, {"op": "groups"})', PORTS),
    ("index route projection", "ztatement/runtime/observations.py", "route = protocol.snapshot_route(body)", "route = body", PORTS),
    ("receipt domain", DEFAULTS, "rakazo-account-observation-v1", "observation-v2", PORTS),
    ("snapshot domain", DEFAULTS, "rakazo-snapshot-v1", "snapshot-v2", PORTS),
    ("role collision", DEFAULTS, "len(set(labels)) == 5", "True", PORTS),
    ("publisher grants", DEFAULTS, "if label == self.publisher:", "if label == self.client:", PORTS),
    ("notification deadline", CARDS, "asyncio.timeout(5)", "asyncio.timeout(10)", PORTS),
    ("webhook timeout", CARDS, "timeout=5", "timeout=10", PORTS),
    ("idempotency key", CARDS, "zloop-card-", "card-", PORTS),
    ("ignored webhook", CARDS, 'require(response.json().get("ignored") is not True)', "pass", PORTS),
    ("UTF-16 units", CARDS, 'len(value.encode("utf-16-le")) // 2', "len(value)", PORTS),
    ("500-unit inclusive", CARDS, "<= 500", "< 500", PORTS),
    ("240-unit question limit", CARDS, ' and units(text.split("\\n")[0]) <= 240', "", PORTS),
    ("240-unit question inclusive", CARDS, "<= 240", "< 240", PORTS),
    ("500-unit card limit at open", SERVICE, "if not self.cards.fits(card_text(request)):", "if False:"),
    ("Taipei time", SERVICE, "timedelta(hours=8)", "timedelta(hours=0)"),
    ("earlier card kept", SERVICE, 'if "ask" in request:', "if True:"),
    ("question line characters", SERVICE, '("Cc", "Cf", "Cs", "Zl", "Zp")', '("Cc",)'),
    ("cut question is marked", SERVICE, '[:-1] + "…"', "[:-1]"),
    ("question keeps 40 characters", SERVICE, "MIN_ASK = 40", "MIN_ASK = 2"),
    ("merge scope only for known keys", SERVICE, "if merges(target) and keys in (", "if merges(target) or keys in ("),
    ("merge outcome", SERVICE, 'if action == "take-over" and merges(target):', "if False:"),
    ("merge outcome of a named PR", SERVICE, 'MERGE if target.get("pr") is None else MERGE_PR', "MERGE"),
    ("scope characters beside a question", SERVICE, "texts = [ask, *(fields[k] for k in FIELDS if k != \"target\"), *values]", "texts = [ask]"),
    ("question optional", "ztatement/authorizer/server.py", 'OPTIONAL = {"ask"}', "OPTIONAL = set()"),
    (
        "card deletion",
        "adapters/rakazo/rakazo_provider.mjs",
        '"thread.cleared", "thread.message.deleted"',
        '"thread.cleared"',
        NODE,
    ),
    (
        "card clear",
        "adapters/rakazo/rakazo_provider.mjs",
        '"thread.cleared", "thread.message.deleted"',
        '"thread.message.deleted"',
        NODE,
    ),
    (
        "card retention",
        "adapters/rakazo/rakazo_provider.mjs",
        'created > Date.now() - 86_400_000',
        'true',
        NODE,
    ),
    (
        "card binding (replyTo and parentDigest)",
        SERVICE,
        (
            'if context.get("replyTo") != card_id or context.get("parentDigest") != digest(\n'
            "            expected\n        ):"
        ),
        "if False:",
    ),
    (
        "approval phrase",
        SERVICE,
        'final = "approved" if body["text"] == APPROVE else "rejected"',
        'final = "approved"',
    ),
    (
        "decision field match",
        SERVICE,
        "if digest(fields) != digest({k: stored[k] for k in FIELDS}):",
        "if False:",
    ),
    (
        "card text copied back must match the request",
        SERVICE,
        "if card != text:",
        "if False:",
    ),
    (
        "decision re-checks source and signer",
        SERVICE,
        "if not source or not signer:",
        "if False:",
    ),
    (
        "edited or deleted source reads invalidated, not revoked",
        SERVICE,
        'final = "invalidated" if not source else "revoked"',
        'final = "revoked"',
    ),
    (
        "pending request reused for the same scope",
        SERVICE,
        "\"AND state IN ('open', 'approved')\",",
        "\"AND state IN ('none')\",",
    ),
    (
        "expired request never reused",
        SERVICE,
        'if now >= request["expires_at"]:',
        "if False:",
    ),
    (
        "account-only origin in the authorizer",
        SERVICE,
        (
            'if (\n            live["origin"] != "account-only"\n'
            '            or body["context"]["origin"] != "account-only"\n        ):'
        ),
        "if False:",
    ),
    (
        "single consumption",
        SERVICE,
        'self._transition(request, "approved", "consumed")',
        'self._transition(request, "approved", "approved")',
    ),
    (
        "request window",
        SERVICE,
        'if not stored["issued_at"] <= created <= body["issued"] < stored["expires_at"]:',
        "if False:",
    ),
    (
        "300 s statement window in the service (G7)",
        SERVICE,
        'if not body["issued"] <= int(self.clock()) < body["expires"]:',
        "if False:",
    ),
    (
        "request expiry",
        SERVICE,
        'if self.clock() >= request["expires_at"]:',
        "if False:",
    ),
    (
        "live status relay (G6)",
        SERVICE,
        (
            "live = await _stage(\n"
            '                    "verify_status refused", verify("verify_status", status=status)\n'
            "                )"
        ),
        'live = dict(checked, active=True, origin="account-only")',
    ),
    (
        "designated bot for the card (G1)",
        "ztatement/adapters/rakazo/source_adapter.py",
        'row["role"] == "bot"\n        and row["botId"] == bot\n',
        'row["role"] == "bot"\n',
    ),
    (
        "bot replies refused (G1)",
        "ztatement/adapters/rakazo/source_adapter.py",
        (
            '    require(\n        row["role"] == "user"\n        and row["authorUserId"] == subject\n'
            '        and row["threadId"] == conversation\n    )\n    require(row["botId"] is None)\n'
        ),
        '    require(row["threadId"] == conversation)\n',
    ),
    (
        "live re-read by ref (G2)",
        "ztatement/source/source_reader.py",
        "return bridge(*found).status(query)",
        'return seal(key, "current", query | {"active": True})',
    ),
    (
        "unknown ref inactive (G2)",
        "ztatement/source/source_reader.py",
        'return seal(key, "current", query | {"active": False})',
        'return seal(key, "current", query | {"active": True})',
    ),
    (
        "account-only statement policy (G3)",
        "ztatement/approval/acceptance.py",
        (
            "    require(\n"
            '        body["context"]["origin"] == "account-only" and "replyTo" in body["context"]\n'
            "    )\n"
        ),
        "",
    ),
    (
        "account-only signer requires its own ledger (G3)",
        "ztatement/approval/ct_signer.py",
        "else single is None",
        "else True",
    ),
    (
        "automatic preview only, never a picked passage",
        "ztatement/adapters/rakazo/committed_source.py",
        'and row["replyQuote"] == preview.get("text")',
        "",
    ),
    (
        "DM thread bound by conversationMode",
        "adapters/rakazo/rakazo_provider.mjs",
        "where: { ...threadWhere({ space, group, bot, subject }, mode), spaceId: space },",
        "where: { ...threadWhere({ space, group, bot, subject }), spaceId: space },",
        NODE,
    ),
    (
        "a consumed answer names its statement",
        SERVICE,
        '"statement": sid,',
        '"statement": sid if state == "approved" else None,',
    ),
    (
        "a consumed request is re-checked before its statement is named",
        SERVICE,
        'if state == "open":\n            return answer | {"decision": "pending"}\n',
        (
            'if state == "open":\n            return answer | {"decision": "pending"}\n'
            '        if state == "consumed":\n'
            '            return answer | {"decision": "consumed", "statement": sid}\n'
        ),
    ),
    (
        "target integers limited to what RFC 8785 carries exactly",
        SERVICE,
        "or (type(value) is int and abs(value) <= SAFE_INTEGER)",
        "or type(value) is int",
    ),
    (
        "POST only at the MCP endpoint",
        "ztatement/authorizer/server.py",
        'methods=["POST"]',
        'methods=["POST", "GET", "DELETE"]',
    ),
    (
        "first direct reply from any author decides (Node)",
        "adapters/rakazo/rakazo_provider.mjs",
        "where: { threadId: thread, replyToMessageId: parent, thread: threadWhere(scope) },",
        "where: { threadId: thread, replyToMessageId: parent, authorUserId: scope.subject, thread: threadWhere(scope) },",
        NODE,
    ),
    (
        "picked option: the account comes from the run",
        "adapters/rakazo/rakazo_provider.mjs",
        'if (run?.userId !== subject) throw new Error("Not the account\'s run");',
        'if (run) run.userId = subject;',
        NODE,
    ),
    (
        'picked option: no message beside it',
        "adapters/rakazo/rakazo_provider.mjs",
        'if (said !== 0)',
        'if (false)',
        NODE,
    ),
    (
        'picked option: one update only',
        "adapters/rakazo/rakazo_provider.mjs",
        'if (history.length !== 2 || picked.type',
        'if (picked.type',
        NODE,
    ),
    (
        "picked option: update inside the thread's events",
        "adapters/rakazo/rakazo_provider.mjs",
        'picked.seq > created.seq && picked.seq < end',
        'picked.seq > created.seq',
        NODE,
    ),
    (
        'picked option: fixed labels in order',
        "ztatement/adapters/rakazo/committed_source.py",
        'require(asked == question | {"status": "pending", "actions": actions})',
        'options = {a["id"]: a["label"] for a in asked["actions"]}',
        NODE,
    ),
    (
        "picked option: the event names no other message seq",
        "ztatement/adapters/rakazo/committed_source.py",
        'require(created["payload"].get("seq", row["seq"]) == row["seq"])',
        "",
        NODE,
    ),
    (
        "picked option: an event without a message seq",
        "ztatement/adapters/rakazo/committed_source.py",
        'created["payload"].get("seq", row["seq"])',
        'created["payload"]["seq"]',
        NODE,
    ),
    (
        'picked option: nothing else changed',
        "ztatement/adapters/rakazo/committed_source.py",
        'require(answered == asked | {"status": "answered", "answer": option})',
        '',
        NODE,
    ),
    (
        'picked option: stored card equals its event',
        "ztatement/adapters/rakazo/committed_source.py",
        'require(payload["blocks"] == row["blocks"])',
        '',
        NODE,
    ),
    (
        "exactly one card with the text (Node)",
        "adapters/rakazo/rakazo_provider.mjs",
        "if (cards.length !== 1)",
        "if (cards.length < 1)",
        NODE,
    ),
    (
        "lookup refuses more than 200 bot messages (Node)",
        "adapters/rakazo/rakazo_provider.mjs",
        'if (candidates.length > LOOKUP_LIMIT) throw new Error("Too many bot messages");',
        "",
        NODE,
    ),
    (
        "the verifier starts through the release launcher",
        "ztatement/authorizer/server.py",
        'args=["-IB", str(LAUNCH), "verifier", str(self.pins)],',
        (
            'args=["-IB", str(LAUNCH.parents[1] / "ztatement/mcp/project_verify.py"),'
            " str(self.pins)],"
        ),
        PACKAGE,
    ),
    (
        "the authorizer bundle carries every module it imports",
        "ops/package.py",
        '        "ztatement/mcp/signer_mcp.py",\n',
        "",
        PACKAGE,
    ),
    (
        "each card unit starts its own program",
        "ops/ztatement-card-current.service",
        "card_launch.py relay current",
        "card_launch.py signer current",
        PACKAGE,
    ),
    (
        "staging refuses a config or unit with other content",
        "ops/stage.py",
        'assert not path.exists() or path.read_bytes() == data, f"{path} differs"',
        "assert True",
        STAGE,
    ),
    (
        "staging keeps an existing ledger",
        "ops/stage.py",
        "        if not path.exists():\n            temp = ",
        "        if True:\n            temp = ",
        STAGE,
    ),
    (
        "staging creates each user once",
        "ops/stage.py",
        "            ids(user, user)\n",
        "            raise KeyError(user)\n",
        STAGE,
    ),
    (
        "staging checks that the signer and verifier pins agree",
        "ops/stage.py",
        'assert {k: signer.get(k) for k in pins} == pins, "signer and verifier pins"',
        "assert True",
        STAGE,
    ),
    (
        "staging requires the card source's audience in the pins",
        "ops/stage.py",
        'assert pins["audience"] == CARD_AUDIENCE, "verifier audience"',
        'assert True, "verifier audience"',
        STAGE,
    ),
    (
        "staging refuses an authorizer with a listener of its own",
        "ops/stage.py",
        'assert set(auth) == AUTHORIZER_KEYS, "authorizer keys"',
        'assert True, "authorizer keys"',
        STAGE,
    ),
    (
        "the host guard lets only the authorizer and the relay out",
        "ops/card_guard.py",
        "meta skuid {uid(user)} ",
        "",
        GUARD,
    ),
    (
        "the host guard refuses a webhook name that reaches another address",
        "ops/card_guard.py",
        'assert resolve(host) == {guard["webhook"]}, "webhook address"',
        "assert True",
        GUARD,
    ),
    (
        "only root and the receiver's group can open the authorizer's socket",
        "ops/ztatement-card-authorizer.socket",
        "SocketMode=0660",
        "SocketMode=0666",
        GUARD,
    ),
    (
        "the front sends each role to its own authorizer side",
        "ztatement/mcp/central.py",
        "CardBackend(card_backend, sides[role])",
        'CardBackend(card_backend, "zloop")',
    ),
    (
        "the authorizer serves only the role the front names",
        "ztatement/authorizer/server.py",
        'manager = managers.get(roles[0].decode("ascii", "replace"))',
        'manager = managers["zozo"]',
    ),
    (
        "toolAccess grants a card pair whole or not at all",
        "ztatement/mcp/central.py",
        "if card == set(pair)]",
        "if card <= set(pair)]",
    ),
    (
        "the card backend is configured exactly when a role uses it",
        "ztatement/mcp/central.py",
        "require((card_backend is not None) == any(sides.values()))",
        "require(True)",
    ),
    (
        "verify_observation stays with the front's own server",
        "ztatement/mcp/central.py",
        "        if allow_verify and name == VERIFY:\n",
        "        if False:\n",
    ),
    (
        "verify_observation reaches the front's own server only for a role that holds it",
        "ztatement/mcp/central.py",
        "        if allow_verify and name == VERIFY:\n",
        "        if name == VERIFY:\n",
    ),
    (
        "the front refuses a name outside the role's card pair itself",
        "ztatement/mcp/central.py",
        "        if name not in pair:\n",
        "        if False:\n",
    ),
    (
        "zloop's role takes POST only",
        "ztatement/mcp/central.py",
        'if role in posts_only and scope["method"] != "POST":',
        "if False:",
    ),
    (
        "the receiver guard opens the card port only when asked",
        "ops/direct_ingress.py",
        "    if card:\n",
        "    if True:\n",
        INGRESS,
    ),
    (
        "a renewal restarts the card authorizer",
        "ops/renew.py",
        '"try-restart",',
        '"is-active",',
        RENEW,
    ),
    (
        "a grant is read only under its own purpose",
        "adapters/rakazo/group_origin.mjs",
        "assert(grant.purpose === purpose && grant.audience === audience);",
        "assert(grant.audience === audience);",
        ORIGIN,
    ),
    (
        "card reads authorize only the bound bot thread",
        "adapters/rakazo/card_origin.mjs",
        "        target.bot === scope.bot &&\n",
        "",
        ORIGIN,
    ),
    (
        "a card grant is standing only and never direct",
        "ops/site_console.py",
        'assert not card or (body.get("standing") is True and not direct)',
        "assert True",
        CONSOLE,
    ),
    (
        "each issuing mode accepts only its own program digest",
        "ops/site_console.py",
        'assert digest(body["program"]) == (CARD_PROGRAM if card else PROGRAM)',
        'assert digest(body["program"]) == PROGRAM',
        CONSOLE,
    ),
    (
        "the card purpose has its own reader role (Node)",
        "ops/site_issue.mjs",
        '? { purpose: "card-authorization", reader: "ztatement_card_reader" }',
        '? { purpose: "card-authorization", reader: "ztatement_reader" }',
        DECISION,
    ),
    (
        "the card supervisor refuses a grant with a direct start",
        "ops/card_supervisor.py",
        'assert grant["purpose"] == PURPOSE and "directFrom" not in grant',
        'assert grant["purpose"] == PURPOSE',
        SUPERVISOR,
    ),
    (
        "the card supervisor drops only a login that carries its marker",
        "ops/card_supervisor.py",
        "        assert comment == marker\n",
        "        assert True\n",
        SUPERVISOR,
    ),
    (
        "the card login reaches the provider only on stdin",
        "ops/card_supervisor.py",
        '        "--entrypoint=node",\n',
        '        "--entrypoint=node",\n        "--env=READER_URL=" + connection,\n',
        SUPERVISOR,
    ),
    (
        "the ingress uses the host's guard table, not a fixed one",
        "ops/direct_ingress.py",
        '    table = guard["table"]\n',
        '    table = "inet receiver_guard"\n',
        INGRESS,
    ),
    (
        "the ingress requires the host's guard unit to be active",
        "ops/direct_ingress.py",
        'assert command("systemctl", "is-active", guard["unit"]) == "active"',
        "assert True",
        INGRESS,
    ),
    (
        "a host's guard names file overrides the defaults",
        "ops/receiver_guard.py",
        "if not path.exists() and not path.is_symlink():",
        "if True:",
        GUARD_NAMES,
    ),
    (
        "the guard table must be one inet table name",
        "ops/receiver_guard.py",
        'r"inet [a-z][a-z_]{0,31}", table',
        'r".+", table',
        GUARD_NAMES,
    ),
    (
        "the receiver guard's table rule matches the card guard's: no digits",
        "ops/receiver_guard.py",
        'r"inet [a-z][a-z_]{0,31}", table',
        'r"inet [a-z][a-z0-9_]{0,31}", table',
        GUARD,
    ),
    (
        "card_facts.sh lists the host's guard table, not a fixed one",
        "ops/checks/card_facts.sh",
        "nft list chain $table incoming",
        "nft list chain inet receiver_guard incoming",
        FACTS,
    ),
    (
        "card_facts.sh refuses a guard table the receiver guard refuses",
        "ops/checks/card_facts.sh",
        'and re.fullmatch(r"inet [a-z][a-z_]{0,31}", guard["table"])',
        'and re.fullmatch(r"inet .+", guard["table"])',
        FACTS,
    ),
    (
        "provisioning keeps the names file bytes it checked, read once",
        "ops/provision.py",
        "    return kept\n",
        "    return path.read_bytes() if path.is_file() else None\n",
        PROVISION,
    ),
    (
        "the standing units bind the host's guard unit",
        "ops/standing_units.py",
        'unit = guard["unit"] + ".service"',
        'unit = "receiver-guard.service"',
        STANDING,
    ),
    (
        "receiver staging checks the host's guard unit",
        "ops/stage.py",
        'names()["unit"]',
        '"receiver-guard"',
        GUARD_NAMES,
    ),
    (
        "provisioning refuses a config that holds more than the guard names file",
        "ops/provision.py",
        "        and os.listdir(config) == [GUARD_NAMES]\n",
        "",
        PROVISION,
    ),
    (
        "provisioning refuses a guard names file that changed since it was read",
        "ops/provision.py",
        "        and names_file.read_bytes() == kept\n",
        "",
        PROVISION,
    ),
    (
        "provisioning carries the guard names file over unchanged",
        "ops/provision.py",
        "        f.write(kept)\n",
        '        f.write(b"{}")\n',
        PROVISION,
    ),
    (
        "the edge unit names the host's guard unit",
        "ops/edge_stage.py",
        '.replace("@GUARD@", unit)',
        '.replace("@GUARD@", "receiver-guard")',
        GUARD_NAMES,
    ),
    (
        "the edge unit template must leave both guard references to the host",
        "ops/edge_stage.py",
        ' or template.count("@GUARD@") != 2',
        "",
        GUARD_NAMES,
    ),
    (
        "the standing units check explicitly passed guard names",
        "ops/standing_units.py",
        "guard = names() if guard is None else check(guard)",
        "guard = names() if guard is None else guard",
        STANDING,
    ),
    (
        "the guard unit check holds under python -O",
        "ops/receiver_guard.py",
        (
            '    if not isinstance(unit, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", unit):\n'
            '        raise ValueError("guard unit")\n'
        ),
        '    assert isinstance(unit, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,62}", unit), "guard unit"\n',
        GUARD_NAMES,
    ),
]


def main():
    listed = subprocess.run(
        ["git", "ls-files", "-z", "-co", "--exclude-standard"],
        cwd=here,
        check=True,
        capture_output=True,
    ).stdout
    survivors = 0
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in filter(None, listed.decode().split("\0")):
            if (here / name).is_file():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(here / name, root / name)
        (root / ".venv").symlink_to(
            here / ".venv"
        )  # the Node test starts .venv/bin/python
        for label, path, old, new, *command in MUTANTS:
            target = root / path
            original = target.read_text()
            if original.count(old) != 1:
                raise SystemExit(f"mutation target not found exactly once: {label}")
            target.write_text(original.replace(old, new))
            try:
                run = subprocess.run(
                    *command
                    or [[sys.executable, "-IB", "tests/approval/authorizer_test.py"]],
                    check=False,
                    cwd=root,
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
            finally:
                target.write_text(original)
            failed = [
                line.removeprefix("FAIL ").rsplit(" (", 1)[0]
                for line in run.stdout.splitlines()
                if line.startswith("FAIL")
            ]
            if run.returncode == 0:
                survivors += 1
                print(f"SURVIVED {label}")
            else:
                errors = [line for line in run.stderr.splitlines() if "Error" in line]
                evidence = "; ".join(failed) or (errors or run.stderr.splitlines())[-1]
                print(f"CAUGHT {label}: {evidence}")
    print(f"{len(MUTANTS) - survivors}/{len(MUTANTS)} mutants caught")
    return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
