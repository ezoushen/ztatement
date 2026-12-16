import { createHash, randomBytes } from "node:crypto";
import { issue } from "./site_issue.mjs";
import { issueApproved, reviewRequest } from "./site_decision.mjs";
import { writeFileSync } from "node:fs";
import { envelopeId, delegatedReader } from "../group_origin.mjs";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import path from "node:path";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { site } from "./account_consent.mjs";
import { ceremony } from "./owner_link.mjs";
const here = path.resolve(process.argv[2]);
const addr = process.argv[3];
assert(/^127[.]0[.]0[.]1:[0-9]+$/.test(addr));
const secret = readFileSync(0, "utf8");
assert(/^[0-9a-f]{64}$/.test(secret));
const databaseUrl = "postgres://postgres:" + secret + "@" + addr + "/postgres";
process.env.DATABASE_URL = databaseUrl;
const testDir = mkdtempSync(path.join(tmpdir(), "ztatement-account-"));
let listener;
const origin = "http://127.0.0.1:5173";
let handles;
try {
  const { createApp } = await import(here + "/apps/api/src/app.ts");
  const { sessionCookieHeader } = await import(
    here + "/packages/testkit/src/index.ts"
  );
  const dataDir = testDir;
  handles = await createApp({
    databaseUrl: databaseUrl,
    dataDir,
    sandboxProvider: "fake",
    agentRuntime: "scripted",
    wakeupDriver: "memory",
    signupsEnabled: "true",
    webOrigin: origin,
    authUrl: origin,
  });

  const { app } = handles;
  const sign = await app.request("/api/auth/sign-up/email", {
    method: "POST",
    headers: { "content-type": "application/json", origin },
    body: JSON.stringify({
      email: "synthetic-owner@example.test",
      password: "synthetic-local-password-123",
      name: "Sample Owner",
    }),
  });
  assert(sign.status < 400);
  const cookie = sessionCookieHeader(sign);
  const { user } = await sign.json();
  const f = async (url, options) => {
    assert(url.startsWith(site + "/"));
    const raw = options.body
      .toString()
      .replaceAll(encodeURIComponent(site), encodeURIComponent(origin));
    const res = await app.request(url.replace(site, origin), {
      ...options,
      body: raw,
    });
    assert(options.redirect === "error" && options.credentials === "omit");
    if (url === site + "/api/mcp")
      assert.equal(JSON.parse(raw).method, "initialize");
    return res;
  };
  let receipt;
  let nodeStatus = "https://unrelated.invalid/a/invalid-test";
  listener = await ceremony(
    async (r) => {
      assert(!receipt);
      receipt = r;
    },
    f,
    async () => nodeStatus,
  );
  const local = new URL(listener.url).origin;
  const get = async (url, opts) => fetch(url, { redirect: "manual", ...opts });
  const page = await get(listener.url);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("referrer-policy"), "same-origin");
  assert.equal(page.headers.get("cache-control"), "no-store");
  assert.equal(
    (
      await get(listener.url, {
        method: "POST",
        headers: { origin: "https://unrelated.invalid" },
      })
    ).status,
    403,
  );
  async function click(suffix) {
    return get(listener.url + suffix, {
      method: "POST",
      headers: { origin: local },
    });
  }
  assert.equal((await click("/node")).status, 503);
  assert.equal((await click("")).status, 409);
  nodeStatus = "https://login.tailscale.com/a/fixture000000";
  const approvedNode = await click("/node");
  assert.equal(approvedNode.status, 303);
  assert.equal(approvedNode.headers.get("location"), nodeStatus);
  nodeStatus = null;
  assert.equal((await click("/node")).status, 200);
  const init = await get(listener.url, {
    method: "POST",
    headers: { origin: local },
  });
  assert.equal(init.status, 303);
  const start = new URL(init.headers.get("location"));
  assert.equal(start.origin, site);
  assert.equal(start.searchParams.get("scope"), "mcp:use");
  assert.equal(start.searchParams.get("code_challenge_method"), "S256");
  const authurl = start.href
    .replace(site, origin)
    .replaceAll(encodeURIComponent(site), encodeURIComponent(origin));
  const authorize = await app.request(authurl, {
    headers: { accept: "text/html" },
  });
  assert.equal(authorize.status, 302);
  const consent = new URL(authorize.headers.get("location"));
  assert.equal(consent.pathname, "/mcp/connect");
  const answer = await app.request("/rpc/mcpConsent", {
    method: "POST",
    headers: { "content-type": "application/json", cookie, origin },
    body: JSON.stringify({
      json: { accept: true, query: consent.search.slice(1) },
    }),
  });

  assert.equal(answer.status, 200);
  const callback = new URL((await answer.json()).json.url);
  assert.equal(callback.origin, local);
  const bad = local + "/callback?state=no&code=none";
  assert.equal((await get(bad)).status, 403);
  assert(!receipt);
  const approved = callback.href.replaceAll(
    encodeURIComponent(origin),
    encodeURIComponent(site),
  );
  const reply = await get(approved);
  assert.equal(reply.status, 303);
  assert.equal((await get(approved)).status, 404);
  assert.equal((await get(local + "/done")).status, 200);
  assert.deepEqual(Object.keys(receipt).sort(), [
    "client",
    "completed",
    "redirect",
    "start",
  ]);
  console.log(
    "PASS interactive, opaque OAuth with S256, no refresh, initialize only, wrong state and replay denied",
  );
  const { Client } = createRequire(here + "/packages/db/package.json")("pg");
  const c = new Client({ connectionString: databaseUrl });
  await c.connect();
  try {
    const sql = readFileSync(
      new URL("./account_match.sql", import.meta.url),
      "utf8",
    ).replaceAll(site, origin);
    const args = [
      receipt.client,
      receipt.redirect,
      receipt.start,
      receipt.completed,
    ];
    async function match(a = args) {
      await c.query("BEGIN READ ONLY");
      try {
        return (await c.query(sql, a)).rows;
      } finally {
        await c.query("ROLLBACK");
      }
    }
    assert.deepEqual(await match(), []);
    const space = "00000000000000000000000000000001";
    await c.query(
      'INSERT INTO public.organization (id,name,slug,"createdAt") VALUES ($1,$1,$1,now())',
      ["synthetic-org"],
    );
    await c.query(
      'INSERT INTO public.spaces (id,"organizationId",name,"createdAt") VALUES ($1,$2,$1,now())',
      [space, "synthetic-org"],
    );
    await c.query(
      'INSERT INTO public.member (id,"organizationId","userId",role,"createdAt") VALUES ($1,$2,$3,$4,now())',
      ["m", "synthetic-org", user.id, "member"],
    );
    await c.query(
      'INSERT INTO public.space_members (id,"spaceId","organizationId","userId","createdAt") VALUES ($1,$2,$3,$4,now())',
      ["sm", space, "synthetic-org", user.id],
    );
    assert.deepEqual(await match(), [{ subject: user.id }]);
    assert.deepEqual((await c.query(sql, args)).rows, []);
    assert.deepEqual(
      await match([args[0], args[1] + "x", args[2], args[3]]),
      [],
    );
    assert.deepEqual(
      await match([args[0], args[1], args[2] - 700, args[3]]),
      [],
    );
    assert.deepEqual(
      await match([args[0], args[1], args[2] - 360, args[3] - 360]),
      [],
    );
    await c.query('UPDATE public.spaces SET "pausedAt"=now() WHERE id=$1', [
      space,
    ]);
    assert.deepEqual(await match(), []);
    await c.query('UPDATE public.spaces SET "pausedAt"=NULL WHERE id=$1', [
      space,
    ]);
    await c.query(
      'UPDATE public."user" SET "deactivatedAt"=now() WHERE id=$1',
      [user.id],
    );
    assert.deepEqual(await match(), []);
    await c.query('UPDATE public."user" SET "deactivatedAt"=NULL WHERE id=$1', [
      user.id,
    ]);
    assert.deepEqual(await match(), [{ subject: user.id }]);
    // This test uses new keys in the disposable site's normal key provider.
    // The two independent grants are deliberately exercised out of order.
    const { LocalKeyProvider } = await import(
      here + "/packages/db/src/encryption/content-keys.ts"
    );
    const siteKey = new LocalKeyProvider([
      { id: "test", key: randomBytes(32) },
    ]);
    const k = randomBytes(32);
    const observerKey = new LocalKeyProvider([
      { id: "ztatement-reader", key: k },
    ]);
    const ctx = { spaceId: space, version: 1 };
    const payload = randomBytes(32);
    const record = await siteKey.wrap(payload, ctx);
    await c.query(
      'INSERT INTO public.space_keys (id,"spaceId",version,"masterKeyId","wrappedKey") VALUES ($1,$2,1,$3,$4)',
      ["k", space, record.masterKeyId, record.wrappedKey],
    );
    let calls = 0;
    let transient;
    const provider = {
      async unwrap(original, context) {
        calls++;
        assert.deepEqual(context, ctx);
        transient = await siteKey.unwrap(original, context);
        return transient;
      },
    };
    const tx = {
      query: (text, args) => c.query(text.replaceAll(site, origin), args),
    };
    const issueOne = async (consume) => {
      await c.query("BEGIN READ ONLY");
      try {
        return await issue(tx, receipt, consume, provider, observerKey);
      } finally {
        await c.query("ROLLBACK");
      }
    };
    const decision = {
      subject: user.id,
      space,
      purpose: "group-observation",
      reader: "ztatement_reader",
      audience: "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001",
      client: receipt.client,
      validFrom: receipt.completed,
      expiresAt: receipt.completed + 300,
    };
    for (const diff of [
      { client: "wrong" },
      { subject: "wrong" },
      { space: "wrong" },
      { purpose: "sign" },
      { audience: "wrong" },
      { expiresAt: 1 },
      { validFrom: 1 },
    ]) {
      await assert.rejects(issueOne(() => ({ ...decision, ...diff })));
    }
    assert.equal(calls, 0);
    const approved = async (dir) => {
      await c.query("BEGIN READ ONLY");
      try {
        return await issueApproved(tx, receipt, dir, provider, observerKey);
      } finally {
        await c.query("ROLLBACK");
      }
    };
    const memberHash = createHash("sha256").update(user.id).digest("hex");
    const review = async (owner = memberHash, expires = decision.expiresAt) => {
      await c.query("BEGIN READ ONLY");
      try {
        return await reviewRequest(tx, receipt, owner, expires);
      } finally {
        await c.query("ROLLBACK");
      }
    };
    await assert.rejects(review("0".repeat(64)));
    await assert.rejects(review(memberHash, receipt.completed));
    const request = await review();
    assert.deepEqual(request, {
      ...decision,
      envelope: envelopeId(record, ctx),
    });
    assert(Object.isFrozen(request));
    await assert.rejects(approved(testDir), { code: "ENOENT" });
    assert.equal(calls, 0);
    console.log(
      "PASS operator review bound to prior member hash and live envelope, no approval or key access from preview",
    );
    const stageDecision = (envelope) => {
      const dir = mkdtempSync(path.join(testDir, "approval-"));
      writeFileSync(
        path.join(dir, "approved.json"),
        JSON.stringify({ ...request, envelope }),
        { mode: 0o600 },
      );
      return dir;
    };
    const wrong = stageDecision("0".repeat(64));
    await assert.rejects(approved(wrong));
    await assert.rejects(approved(wrong), { code: "EEXIST" });
    assert.equal(calls, 0);
    const dir = stageDecision(request.envelope);
    const grant = await approved(dir);
    assert(transient.every((v) => v === 0));
    await assert.rejects(approved(dir), { code: "EEXIST" });
    console.log(
      "PASS durable operator decision, changed envelope denied before unwrap, failed and successful grants cannot replay",
    );
    assert.equal(calls, 1);
    const limited = delegatedReader(
      { LocalKeyProvider },
      { grant, check: () => {} },
      k.toString("hex"),
    );
    assert.deepEqual(Buffer.from(await limited.unwrap(record, ctx)), payload);
    await assert.rejects(limited.unwrap(record, { ...ctx, version: 2 }));
    await assert.rejects(
      limited.unwrap(record, { ...ctx, spaceId: "another" }),
    );
    await c.query(
      'INSERT INTO public.space_keys (id,"spaceId",version,"masterKeyId","wrappedKey") VALUES ($1,$2,2,$3,$4)',
      ["k2", space, record.masterKeyId, record.wrappedKey],
    );
    await assert.rejects(review());
    await assert.rejects(issueOne(() => decision));
    assert.equal(calls, 1);
    console.log(
      "PASS only separate one-time authorization issued scoped envelope; account, client, audience, Space, purpose, window, replay, key rotation rejected",
    );
    await c.query('DELETE FROM public."oauthConsent" WHERE "clientId"=$1', [
      receipt.client,
    ]);
    assert.deepEqual(await match(), []);
    console.log(
      "PASS server account matched without message data; missing membership, write transaction, wrong callback, time, paused space, deactivated account and removed consent denied",
    );
  } finally {
    await c.end();
  }
} finally {
  listener?.close();
  if (handles) await handles.stop();
  rmSync(testDir, { recursive: true, force: true });
}
