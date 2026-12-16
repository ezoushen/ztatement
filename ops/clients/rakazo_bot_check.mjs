// Run only in the disposable Rakazo image, with a dedicated verification
// credential on stdin. The database and Vault are synthetic, the HTTPS link is live.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { lookup } from "node:dns/promises";

async function run() {
  assert(process.getuid() !== 0 && !process.env.DATABASE_URL);
  const { dns, host, token, queries, activatedAt } = JSON.parse(readFileSync(0, "utf8"));
  assert.match(token, /^[0-9a-f]{64}$/);
  const [root, reply, fresh] = queries;
  assert.equal(queries.length, 3);
  assert.equal(root.replyTo, "");
  assert.equal(reply.replyTo, root.messageId);
  assert.equal(fresh.replyTo, "");
  assert.equal(new Set(queries.map((q) => q.textSha256)).size, 3);
  assert.match(dns, /^(?:[a-z0-9-]+\.)+[a-z]{2,63}$/);
  assert.deepEqual(await lookup(dns, { all: true }), [{ address: host, family: 4 }]);
  const require = createRequire("/app/apps/api/package.json");
  const { register } = await import(require.resolve("tsx/esm/api"));
  register();
  const { McpSessions } = await import("/app/packages/adapters/src/mcp/sessions/mcp-sessions.ts");
  const { McpConnector } = await import("/app/packages/adapters/src/mcp/mcp-connector.ts");
  const server = {
    id: "fixture", secretId: "fixture-secret", slug: "ztatement", name: "ztatement", revision: 1,
    transport: "streamable_http", endpoint: `https://${dns}:8443/mcp`,
  };
  const db = { secret: { findFirst: async ({ where }) => {
    assert.equal(where.id, server.secretId);
    return { id: where.id, ciphertext: "fixture-reference" };
  } } };
  const vault = { load: async (ref) => {
    assert.equal(ref, "fixture-reference");
    return JSON.stringify({ secret: token });
  } };
  const sessions = new McpSessions(db, vault, { allowPrivateEndpoint: true });
  const signal = AbortSignal.timeout(25000);
  const context = { userId: "fixture-user", spaceId: "fixture-space", signal };
  // Exercise the Test connection path with the same isolated inputs as the calls.
  const connector = new McpConnector(db, vault, { allowPrivateEndpoint: true });
  try {
    const probe = await connector.probe(server, { ...context, recordHealth: false });
    assert.equal(probe.status, "ok");
    assert.equal(probe.toolCount, 1);
  } finally {
    await connector.close();
  }
  const { session } = await sessions.connectSession(server, context, () => {});
  try {
    const { tools } = await session.listTools({ signal });
    const name = "verify_observation";
    assert.deepEqual(tools.map((t) => t.name), [name]);
    for (const q of queries) {
      const result = await session.callTool(name, q, { signal });
      assert.equal(result.isError, false);
      const body = JSON.parse(result.content[0].text);
      assert.equal(body.observed, true);
      assert.equal(body.messageId, q.messageId);
      assert.equal(body.replyTo, q.replyTo);
      assert.equal(body.origin, "account-only");
      assert.equal(body.humanPresenceProved, false);
      assert.equal(body.executionGranted, false);
      assert.equal(body.expires - body.created, 14 * 86400);
      assert.equal(body.created >= activatedAt, q === fresh);
    }
    for (const q of [
      { ...root, textSha256: fresh.textSha256 },
      { ...reply, replyTo: "" },
      { ...reply, replyTo: fresh.messageId },
      { ...fresh, messageId: root.messageId },
    ]) {
      const result = await session.callTool(name, q, { signal });
      assert.equal(result.isError, true);
      assert.equal(result.content[0].text, "DENIED");
    }
    console.log("PASS Rakazo McpSessions with fixture DB/Vault, stock TLS, one tool, three real receipts accepted, four mutations denied");
  } finally {
    await session.close();
    await sessions.close();
  }
}

run().catch((e) => {
  console.error(JSON.stringify([e.name, e.code, e.cause?.code, e.cause?.cause?.code,
    e.stack?.match(/\[eval\d*\]:(\d+):/)?.[1]]));
  process.exitCode = 1;
});
