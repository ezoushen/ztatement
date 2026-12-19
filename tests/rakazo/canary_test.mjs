// The canary's wiring: the delegated reader, the tenant scope, the login check and the verdict.
// The reference match itself is covered by group_source_test.mjs.
import assert from "node:assert/strict";
import { checkCanary } from "../../adapters/rakazo/canary.mjs";

const grant = {
  space: "s",
  subject: "u",
  reader: "ztatement_reader",
  validFrom: 5,
  envelope: "e".repeat(64),
};
const pin = {
  group: "g",
  bot: "b",
  messageId: "m",
  textSha256: "a".repeat(64),
};
const connection = "postgres://ztatement_reader:pw@172.18.0.2:5432/rakazo";

function setup() {
  const seen = { checks: 0, closed: 0, tenant: null, options: null };
  const native = {
    LocalKeyProvider: class {
      async unwrap() {}
    },
    createDb(url, options) {
      assert.equal(url, connection);
      seen.options = options;
      return {
        prisma: { $disconnect: async () => seen.closed++ },
        pool: { end: async () => seen.closed++ },
      };
    },
    async runAsTenant(scope, fn) {
      seen.tenant = scope;
      return fn();
    },
  };
  const authorization = { grant, check: () => seen.checks++ };
  return { seen, native, authorization };
}

// A match under the Space grant's tenant scope passes, and the client is closed.
{
  const { seen, native, authorization } = setup();
  let host;
  const ok = await checkCanary(
    { native, authorization, connection, key: "c".repeat(64), pin },
    async (h, p) => {
      host = h;
      assert.deepEqual(p, pin);
      return { messageId: "m", matched: true };
    },
  );
  assert.equal(ok, true);
  assert.deepEqual(seen.tenant, { spaceId: "s", userId: "u" });
  assert.equal(seen.options.applicationName, "ztatement-canary");
  assert.equal(seen.options.encryptContent, true);
  await assert.rejects(seen.options.keyProvider.wrap());
  assert.equal(host.space, "s");
  assert.equal(host.subject, "u");
  assert.equal(host.reader, "ztatement_reader");
  assert.equal(host.validFrom, 5);
  assert.equal(seen.closed, 2);
  assert(seen.checks >= 1);
}

// A refused or wrong verdict fails, and the client is still closed.
for (const verdict of [
  async () => {
    throw new Error("no match");
  },
  async () => ({ messageId: "m", matched: false }),
  async () => ({ messageId: "other", matched: true }),
  async () => undefined,
]) {
  const { seen, native, authorization } = setup();
  await assert.rejects(
    checkCanary({ native, authorization, connection, key: "c".repeat(64), pin }, verdict),
  );
  assert.equal(seen.closed, 2);
}

// A bad pin or a login for another reader fails before any database client exists.
for (const [label, change] of [
  ["missing field", { pin: { group: "g", bot: "b", messageId: "m" } }],
  ["extra field", { pin: { ...pin, extra: "x" } }],
  ["digest", { pin: { ...pin, textSha256: "A".repeat(64) } }],
  ["id", { pin: { ...pin, group: "g/../x" } }],
  ["reader", { connection: "postgres://other:pw@172.18.0.2:5432/rakazo" }],
  ["scheme", { connection: "mysql://ztatement_reader:pw@172.18.0.2/rakazo" }],
  ["query", { connection: connection + "?sslmode=disable" }],
]) {
  const { seen, native, authorization } = setup();
  await assert.rejects(
    checkCanary(
      { native, authorization, connection, key: "c".repeat(64), pin, ...change },
      async () => ({ messageId: "m", matched: true }),
    ),
    label,
  );
  assert.equal(seen.options, null, label);
}

console.log(
  "PASS canary: match under the grant's tenant scope, refused or wrong verdicts fail, bad pins and other logins refused before the database",
);
