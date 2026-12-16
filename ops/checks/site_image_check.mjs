// On a fresh, disconnected image only. Synthetic account lookup and approval.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { reviewRequest, issueApproved } from "/site/ops/site_decision.mjs";
import { envelopeId, delegatedReader } from "/site/adapters/rakazo/group_origin.mjs";
assert.equal(process.getuid(), 65534);
assert(
  !process.env.ENCRYPTION_KEY &&
    !process.env.ENCRYPTION_MASTER_KEYS &&
    !process.env.DATABASE_URL,
);
const { register } = await import(
  createRequire("/app/apps/api/package.json").resolve("tsx/esm/api")
);
register();
const { LocalKeyProvider, masterKeysFromEnv } =
  await import("/app/packages/db/src/encryption/content-keys.ts");
const ctx = { spaceId: "00000000000000000000000000000001", version: 1 };
const user = "synthetic-owner";
const owner = createHash("sha256").update(user).digest("hex");
for (const explicit of [false, true]) {
  const cfg = { ENCRYPTION_KEY: randomBytes(32).toString("hex") };
  if (explicit)
    cfg.ENCRYPTION_MASTER_KEYS = "isolated:" + randomBytes(32).toString("hex");
  const provider = new LocalKeyProvider(masterKeysFromEnv(cfg));
  const plain = randomBytes(32);
  const record = await provider.wrap(plain, ctx);
  const key = randomBytes(32);
  const second = new LocalKeyProvider([{ id: "ztatement-reader", key }]);
  const tx = {
    async query(sql) {
      if (sql.includes("oauthConsent")) return { rows: [{ subject: user }] };
      if (sql.includes(" AS envelope"))
        return { rows: [{ version: 1, envelope: envelopeId(record, ctx) }] };
      assert(sql.includes("public.space_keys"));
      return { rows: [{ ...record, ...ctx }] };
    },
  };
  const now = Math.floor(Date.now() / 1000);
  const receipt = {
    client: "fixture-client",
    redirect: "http://127.0.0.1:19341/callback",
    start: now - 1,
    completed: now,
  };
  const dir = mkdtempSync("/tmp/isolated-");
  try {
    const issue = () => issueApproved(tx, receipt, dir, provider, second);
    const review = await reviewRequest(tx, receipt, owner, now + 60);
    await assert.rejects(issue(), { code: "ENOENT" });
    writeFileSync(dir + "/approved.json", JSON.stringify(review), {
      mode: 0o600,
      flag: "wx",
    });
    const grant = await issue();
    const reader = delegatedReader(
      { LocalKeyProvider },
      {
        grant,
        check() {
          assert(Date.now() / 1000 < grant.expiresAt);
        },
      },
      key.toString("hex"),
    );
    assert.deepEqual(await reader.unwrap(record, ctx), plain);
    await assert.rejects(
      reader.unwrap(record, { ...ctx, spaceId: "vault:" + ctx.spaceId }),
    );
    await assert.rejects(reader.unwrap(record, { ...ctx, version: 2 }));
    await assert.rejects(issue(), { code: "EEXIST" });
    console.log(
      "PASS installed site release + native " +
        (explicit ? "explicit" : "derived") +
        " synthetic local key: no decision denied, scoped grant round trip, Vault, rotation and replay refused",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
