// Run once as a non-root client in an isolated copy of the pinned Rakazo API image.
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { setDefaultCACertificates } from "node:tls";

const name = "verify_observation";

async function run() {
  assert(process.getuid() !== 0 && !process.env.DATABASE_URL);
  const { pem, token, queries, activatedAt } = JSON.parse(readFileSync(0, "utf8"));
  assert(queries.length === 2 || queries.length === 3);
  const [root, reply, fresh] = queries;
  const pin = readFileSync("/etc/ztatement-space/receiver.sha256", "utf8").trim();
  assert.match(pin, /^[a-f0-9]{64}$/);
  const cert = new X509Certificate(pem);
  assert.equal(cert.fingerprint256.replaceAll(":", "").toLowerCase(), pin);
  const [, host] = /^IP Address:(\d+\.\d+\.\d+\.\d+)$/.exec(cert.subjectAltName);
  assert.equal(cert.checkIP(host), host);
  assert.match(token, /^[0-9a-f]{64}$/);
  assert.equal(root.replyTo, "");
  assert.equal(reply.replyTo, root.messageId);
  assert.notEqual(root.textSha256, reply.textSha256);
  const invalid = [{ ...root, textSha256: reply.textSha256 }, { ...reply, replyTo: "" }];
  if (queries.length === 3) {
    assert(Number.isSafeInteger(activatedAt) && activatedAt > 0);
    assert.equal(fresh.replyTo, "");
    assert(![root.messageId, reply.messageId].includes(fresh.messageId));
    assert.notEqual(fresh.textSha256, root.textSha256);
    invalid.push({ ...fresh, textSha256: root.textSha256 }, { ...reply, replyTo: fresh.messageId });
  }
  // Trust only the reviewed receiver certificate for this process.
  setDefaultCACertificates([cert.toString()]);
  const require = createRequire("/app/apps/api/package.json");
  const { register } = await import(require.resolve("tsx/esm/api"));
  register();
  const { listRemoteMcpTools, callRemoteMcpTool } =
    await import("/app/packages/adapters/src/mcp/remote-mcp.ts");
  const options = {
    endpoint: "https://" + host + ":8443/mcp",
    allowPrivateEndpoint: true,
    headers: { Authorization: "Bearer " + token },
    signal: AbortSignal.timeout(18000),
  };
  const tools = await listRemoteMcpTools(options);
  assert.deepEqual(tools.map((tool) => tool.name), [name]);
  for (const q of queries) {
    const result = await callRemoteMcpTool(options, name, q);
    assert.equal(result.isError, false);
    const body = JSON.parse(result.content[0].text);
    assert.equal(body.messageId, q.messageId);
    assert.equal(body.replyTo, q.replyTo);
    assert.equal(body.observed, true);
    assert.equal(body.origin, "account-only");
    assert.equal(body.humanPresenceProved, false);
    assert.equal(body.executionGranted, false);
    const now = Math.floor(Date.now() / 1000);
    assert(body.created <= now && now < body.expires);
    assert.equal(body.expires - body.created, 14 * 86400);
    if (fresh) assert.equal(body.created >= activatedAt, q === fresh);
  }
  for (const q of invalid) {
    const result = await callRemoteMcpTool(options, name, q);
    assert.equal(result.isError, true);
    assert.equal(result.content[0].text, "DENIED");
  }
  console.log(
    fresh
      ? "PASS Rakazo remote MCP adapter in a separate container, one tool, original pair and post-approval root accepted, four mutations denied"
      : "PASS Rakazo remote MCP adapter in a separate container, one tool, root and reply accepted, two mutations denied",
  );
}

run().catch(() => {
  // Transport errors can contain headers and private message metadata.
  console.error("Rakazo MCP pair check failed");
  process.exitCode = 1;
});
