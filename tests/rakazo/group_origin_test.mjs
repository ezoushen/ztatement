import assert from "node:assert/strict";
import {
  mkdtempSync,
  rmSync,
  writeFileSync,
  symlinkSync,
  linkSync,
  unlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { authority, startOrigin } from "../../adapters/rakazo/group_origin.mjs";
import { tenantSource } from "../../adapters/rakazo/group_source.mjs";

const now = Math.floor(Date.now() / 1000);
const dir = mkdtempSync(join(tmpdir(), "grant-"));
const grant = {
  envelope: "f".repeat(64),
  wrappedKey: "a".repeat(80),
  space: "s",
  subject: "u",
  reader: "fixture_reader",
  audience: "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001",
  purpose: "group-observation",
  validFrom: now - 300,
  expiresAt: now + 300,
};
const path = join(dir, "grant.json");
function issue(value = grant, mode = 0o400) {
  writeFileSync(path, JSON.stringify(value), { mode, flag: "wx" });
}
function read(owner = process.getuid()) {
  return authority(path, owner, "s", grant.reader);
}
try {
  assert.throws(() => read());
  for (const change of [
    { reader: "postgres" },
    { space: "other" },
    { subject: "" },
    { audience: "other" },
    { purpose: "sign" },
    { extra: true },
    { validFrom: now + 100 },
    { expiresAt: now },
    { expiresAt: null },
  ]) {
    issue({ ...grant, ...change });
    assert.throws(() => read());
    unlinkSync(path);
  }
  issue();
  const original = read();
  assert.throws(() => read(process.getuid() + 1));
  assert.deepEqual(original.grant, grant);
  const other = join(dir, "second");
  linkSync(path, other);
  assert.throws(() => read());
  unlinkSync(path);
  symlinkSync(other, path);
  assert.throws(() => read());
  unlinkSync(path);
  issue();
  assert.throws(() => original.check());
  const authorization = read();
  for (const url of [
    "postgres://postgres@localhost/db",
    "postgres://fixture_reader@localhost/db?user=other",
    "file:///db",
  ]) {
    await assert.rejects(
      startOrigin({ authorization, connection: url }),
      assert.AssertionError,
    );
  }
  const db = {
    $transaction: async (use) =>
      use({
        $executeRaw: async () => {},
        $queryRaw: async () => [{ permitted: true, login: grant.reader }],
        spaceMember: { findFirst: async () => ({ userId: "u", spaceId: "s" }) },
      }),
  };
  const src = tenantSource({ db, ...grant, check: authorization.check });
  let count = 0;
  await assert.rejects(
    tenantSource({ db, ...grant, reader: "different" }).read(async () => {
      count++;
    }),
  );
  await assert.rejects(
    src.read(async () => {
      count++;
      unlinkSync(path);
      return "must not leave";
    }),
  );
  await assert.rejects(
    src.read(async () => {
      count++;
    }),
  );
  assert.equal(count, 1);
  console.log(
    "PASS protected origin grant, tenant, reader, audience, expiry, revocation before and during a read",
  );
} finally {
  rmSync(dir, { force: true, recursive: true });
}
