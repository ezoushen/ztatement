// Card-authorization issuer. Same-site stdio only, standing grants only. It runs
// the same steps as site_job.mjs for the card purpose and card reader role.
// The supervisor permits the pinned SELECTs in order. No network or database
// login here. Only the issue job has a key provider.
import assert from "node:assert/strict";
import { createInterface } from "node:readline";
import { createRequire } from "node:module";
import { reviewRequest, issueApproved } from "/site/ops/site_decision.mjs";
import { UNTIL_REVOKED } from "/site/ops/site_issue.mjs";

const input = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const read = async () => JSON.parse((await input.next()).value);
const send = (value) => process.stdout.write(JSON.stringify(value) + "\n");
const tx = {
  async query(sql, args) {
    send({ sql, args });
    return { rows: await read() };
  },
};
async function main() {
  const { receipt, ownerHash, readerKey, standing, card } = await read();
  assert.equal(card, true);
  assert.equal(standing, true);
  assert(!process.env.DATABASE_URL);
  if (readerKey === undefined) {
    assert(!process.env.ENCRYPTION_KEY && !process.env.ENCRYPTION_MASTER_KEYS);
    const review = await reviewRequest(
      tx,
      receipt,
      ownerHash,
      UNTIL_REVOKED,
      true,
    );
    send({ review });
    return;
  }
  assert(/^[a-f0-9]{64}$/.test(readerKey));
  assert.equal(process.env.MASTER_KEY_PROVIDER?.trim() || "local", "local");
  assert(process.env.ENCRYPTION_KEY?.trim());
  const { register } = await import(
    createRequire("/app/apps/api/package.json").resolve("tsx/esm/api")
  );
  register();
  const { LocalKeyProvider, masterKeysFromEnv } =
    await import("/app/packages/db/src/encryption/content-keys.ts");
  // Only this site's approved, envelope-checked path can ask for an unwrap.
  const site = {
    unwrap: (record, context) =>
      new LocalKeyProvider(masterKeysFromEnv()).unwrap(record, context),
  };
  const reader = new LocalKeyProvider([
    { id: "ztatement-reader", key: Buffer.from(readerKey, "hex") },
  ]);
  const grant = await issueApproved(
    tx,
    receipt,
    "/decision",
    site,
    reader,
    true,
  );
  send({ grant });
}
try {
  await main();
} catch {
  process.exitCode = 1;
} finally {
  await input.return();
}
