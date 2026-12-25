// The card origin: a card-authorization grant, the scope its reads accept, and its wiring.
import assert from "node:assert/strict";
import { AsyncLocalStorage } from "node:async_hooks";
import { mkdtempSync, mkdirSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect } from "node:net";
import { once } from "node:events";
import { PURPOSE, cardAuthorize, startCardOrigin } from "../../adapters/rakazo/card_origin.mjs";
import { permittedRead } from "../../adapters/rakazo/group_source.mjs";
import { authority } from "../../adapters/rakazo/group_origin.mjs";

const now = Math.floor(Date.now() / 1000);
const dir = mkdtempSync(join(tmpdir(), "card-origin-"));
const reader = "fixture_reader";
const grant = {
  envelope: "f".repeat(64),
  wrappedKey: "a".repeat(80),
  space: "s",
  subject: "u",
  reader,
  audience: "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001",
  purpose: PURPOSE,
  validFrom: now - 300,
  expiresAt: now + 300,
};
const path = join(dir, "grant.json");
function issue(value) {
  writeFileSync(path, JSON.stringify(value), { mode: 0o400, flag: "wx" });
}
const read = (purpose) => authority(path, process.getuid(), "s", reader, purpose);

// A permitted, read-only tenant transaction as the dedicated login sees it.
function transaction(log, { permitted = true, threads = [{ id: "t", spaceId: "s" }] } = {}) {
  return {
    $executeRaw: (sql) => log.push(sql.join("?")),
    $queryRaw: async () => [{ permitted, login: reader }],
    spaceMember: { findFirst: async () => ({ spaceId: "s", userId: "u" }) },
    bot: { findFirst: async () => ({ conversationMode: "shared" }) },
    thread: { findMany: async () => threads },
  };
}

try {
  issue(grant);
  const card = read(PURPOSE);
  assert.deepEqual(card.grant, grant);
  assert.throws(() => read());
  unlinkSync(path);
  issue({ ...grant, purpose: "group-observation" });
  assert.throws(() => read(PURPOSE));
  read();
  unlinkSync(path);
  issue({ ...grant, directFrom: now - 10, expiresAt: 253402300799 });
  assert.throws(() => read(PURPOSE));
  unlinkSync(path);
  console.log("PASS a card grant is read only as card-authorization, and never with a direct start");

  const scope = { space: "s", group: null, bot: "b", subject: "u", thread: "t" };
  let valid = true;
  const authorization = { grant, check: () => assert(valid) };
  const authorize = cardAuthorize(authorization, scope);
  const log = [];
  const target = { ...scope, digest: "d".repeat(64), after: now, before: now + 60 };
  assert.deepEqual(await authorize(transaction(log), target, "lookup"), {
    authorized: true,
    historyComplete: true,
    apiGrants: [],
  });
  assert.deepEqual(log, ["SET TRANSACTION READ ONLY"]);
  for (const change of [{ space: "x" }, { subject: "x" }, { bot: "x" }, { thread: "x" }, { group: "g" }]) {
    await assert.rejects(authorize(transaction([]), { ...target, ...change }, "lookup"));
  }
  await assert.rejects(authorize(transaction([]), target, "parent"));
  await assert.rejects(authorize(transaction([], { permitted: false }), target, "card"));
  valid = false;
  await assert.rejects(authorize(transaction([]), target, "card"));
  valid = true;
  // Only the card reader's check admits the run columns.
  const checks = [];
  const seen = { ...transaction([]), $queryRaw: async (_, ...values) => (checks.push(values), [{ permitted: true, login: reader }]) };
  await authorize(seen, target, "card");
  await permittedRead(seen, { space: "s", subject: "u", reader });
  assert.deepEqual(checks, [[true, true, "s", "u"], [false, false, "s", "u"]]);
  console.log("PASS reads authorize only the bound bot thread, read-only and row-secured, with no API delegations");

  const events = [];
  const tenantContext = new AsyncLocalStorage();
  class LocalKeyProvider {
    async unwrap() {}
  }
  const native = {
    LocalKeyProvider,
    createDb(connection, options) {
      events.push(["createDb", connection, options.applicationName, options.encryptContent]);
      return {
        prisma: {
          $transaction: async (use, options) => {
            events.push(["transaction", options.isolationLevel]);
            // Rakazo's pool applies the tenant settings of the context that checks the connection out.
            events.push(["transaction-context", tenantContext.getStore()]);
            return use(transaction(events));
          },
          $disconnect: async () => events.push(["disconnect"]),
        },
        pool: { end: async () => events.push(["pool end"]) },
      };
    },
    runAsTenant: async (tenant, use) => {
      events.push(["tenant", tenant]);
      return tenantContext.run(tenant, use);
    },
  };
  const run = join(dir, "run");
  mkdirSync(run, { mode: 0o700 });
  const socket = join(run, "provider.sock");
  const connection = `postgresql://${reader}@db/rakazo`;
  const start = (overrides) =>
    startCardOrigin({ native, authorization, connection, key: "e".repeat(64), socket, bot: "b", ...overrides });
  const mask = process.umask(0o077);
  try {
    await assert.rejects(start({ authorization: { grant: { ...grant, purpose: "group-observation" }, check() {} } }));
    await assert.rejects(start({ connection: "postgresql://postgres@db/rakazo" }));
    await assert.rejects(start({ connection: connection + "?sslmode=disable" }));
    assert.deepEqual(events, []);
    const stop = await start();
    assert.deepEqual(events.slice(0, 5), [
      ["createDb", connection, "ztatement-card-origin", true],
      ["tenant", { spaceId: "s", userId: "u" }],
      ["transaction", "RepeatableRead"],
      ["transaction-context", { spaceId: "s", userId: "u" }],
      "SET TRANSACTION READ ONLY",
    ]);
    const client = connect(socket);
    client.on("error", () => undefined);
    await once(client, "connect");
    client.write(
      JSON.stringify({
        challenge: "c".repeat(64),
        mode: "lookup",
        scope: { space: "s", group: null, bot: "b", subject: "u", thread: "t" },
        locator: { digest: "d".repeat(64), after: now - 10, before: now + 50 },
      }) + "\n",
    );
    await once(client, "close");
    // A read over the socket runs its transaction in the tenant context the origin started in.
    assert.deepEqual(
      events.filter((event) => event[0] === "transaction-context").at(-1),
      ["transaction-context", { spaceId: "s", userId: "u" }],
    );
    await stop();
    assert.deepEqual(events.slice(-2), [["disconnect"], ["pool end"]]);
    console.log("PASS the origin binds the thread under the same checks, serves the private socket and stops cleanly");
  } finally {
    process.umask(mask);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
