"""Mutation check for the card authorization rules: each mutant must make its test fail.

Run from the checkout with `.venv/bin/python -IB tests/approval/card_mutations.py`. It mutates a
temporary copy of the working tree, never the checkout. Not part of tests/check.sh (about 25 seconds).
Mutants run tests/approval/authorizer_test.py unless they name the Node provider test.
"""

import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parents[2]
SERVICE = "ztatement/authorizer/service.py"
NODE = ["node", "tests/rakazo/provider_card_test.mjs"]
MUTANTS = [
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
        'if body["text"] != APPROVE:',
        "if False:",
    ),
    (
        "decision field match",
        SERVICE,
        (
            "if set(expected) != set(FIELDS) or any(\n"
            "            stored[k] != expected[k] for k in FIELDS\n        ):"
        ),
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
        (
            "if not (\n"
            '            stored["issued_at"] <= card_created <= body["issued"] < stored["expires_at"]\n'
            "        ):"
        ),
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
        "ztatement/source/source_adapter.py",
        'row["role"] == "bot"\n        and row["botId"] == bot\n',
        'row["role"] == "bot"\n',
    ),
    (
        "bot replies refused (G1)",
        "ztatement/source/source_adapter.py",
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
        "ztatement/source/committed_source.py",
        'and row["replyQuote"] == preview.get("text")',
        "",
    ),
    (
        "500-unit card limit at open",
        SERVICE,
        "> CARD_MAX:",
        "> 10**9:",
    ),
    (
        "DM thread bound by conversationMode",
        "adapters/rakazo/rakazo_provider.mjs",
        "where: { ...threadWhere({ space, group, bot, subject }, mode), spaceId: space },",
        "where: { ...threadWhere({ space, group, bot, subject }), spaceId: space },",
        NODE,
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
