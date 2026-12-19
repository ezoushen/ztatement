// Runs in the Rakazo trust domain, in the api image an origin is about to use. Before the origin
// serves, the reference match must still find the nominated root with its pinned digest through
// that image's database client, row security and decryption. No history import or signing.
import assert from "node:assert/strict";
import { delegatedReader } from "./group_origin.mjs";
import { matchReference } from "./reference_check.mjs";

const ID = /^[A-Za-z0-9_-]{1,192}$/;

// The nominated root is not there as pinned: the image reads something else. Any other failure
// (the database, decryption, a changed grant) is not a mismatch.
export class CanaryMismatch extends Error {}

export async function checkCanary(
  { native, authorization, connection, key, pin },
  match = matchReference,
) {
  const { grant, check } = authorization;
  const { space, subject, reader, validFrom } = grant;
  assert.deepEqual(Object.keys(pin).sort(), [
    "bot",
    "group",
    "messageId",
    "textSha256",
  ]);
  assert(
    [pin.group, pin.bot, pin.messageId].every((v) => ID.test(v)) &&
      /^[a-f0-9]{64}$/.test(pin.textSha256),
  );
  check();
  const url = new URL(connection);
  assert(
    ["postgres:", "postgresql:"].includes(url.protocol) &&
      url.username === reader,
  );
  assert(!url.search && !url.hash);
  const client = native.createDb(connection, {
    applicationName: "ztatement-canary",
    poolMax: 1,
    encryptContent: true,
    keyProvider: delegatedReader(native, authorization, key),
  });
  try {
    const host = {
      db: client.prisma,
      space,
      subject,
      validFrom,
      directFrom: grant.directFrom,
      reader,
      check,
    };
    let result;
    try {
      result = await native.runAsTenant(
        { spaceId: space, userId: subject },
        () => match(host, pin),
      );
    } catch (error) {
      check();
      if (error instanceof assert.AssertionError) throw new CanaryMismatch();
      throw error;
    }
    if (!(result?.matched === true && result.messageId === pin.messageId)) {
      throw new CanaryMismatch();
    }
    return true;
  } finally {
    await client.prisma.$disconnect();
    await client.pool.end();
  }
}
