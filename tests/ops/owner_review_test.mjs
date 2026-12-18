import assert from "node:assert/strict";
import { ceremony } from "../../ops/owner_link.mjs";
import { site } from "../../ops/account_consent.mjs";

const dummy = async (url) =>
  Response.json(
    url.endsWith("/register")
      ? { client_id: "isotest-client" }
      : url.endsWith("/token")
        ? {
            access_token: "fixture",
            scope: "mcp:use",
            expires_in: 60,
            token_type: "Bearer",
          }
        : { jsonrpc: "2.0", id: 1, result: { serverInfo: { name: "test" } } },
  );

for (const mode of ["cancel", "denied", "granted", "stale", "standing", "direct", "mismatch", "substituted", "card", "card-substituted", "group-substituted"]) {
  let count = 0;
  const direct = ["direct", "mismatch"].includes(mode);
  const card = mode.startsWith("card");
  const standing = direct || card || ["standing", "substituted", "group-substituted"].includes(mode);
  const server = await ceremony(
    async (receipt) => {
      if (mode === "stale") receipt.completed -= 305;
      // A substituted review comes from a console that ran the other mode.
      return { request: "7".repeat(64), direct: mode === "direct", ...(["card", "group-substituted"].includes(mode) && { card: true }), expiresAt: mode === "standing" || mode === "group-substituted" || direct || card ? 253402300799 : receipt.completed + 3600 };
    },
    dummy,
    undefined,
    async (r, p) => {
      assert.equal(r.client, "isotest-client");
      assert.equal(p.request, "7".repeat(64));
      count++;
      if (mode === "denied") throw Error();
    },
    standing,
    direct,
    card,
  );
  try {
    const local = new URL(server.url).origin;
    const post = (url, origin = local) =>
      fetch(url, { method: "POST", headers: { origin }, redirect: "manual" });
    const start = await post(server.url);
    assert.equal(start.status, 303);
    const u = new URL(start.headers.get("location"));
    const cb = new URL(u.searchParams.get("redirect_uri"));
    cb.search = new URLSearchParams({
      state: u.searchParams.get("state"),
      code: "fixture",
      iss: site,
    });
    const ack = await fetch(cb, { redirect: "manual" });
    if (["substituted", "mismatch", "card-substituted", "group-substituted"].includes(mode)) {
      assert.notEqual(ack.status, 303);
      assert.equal(count, 0);
      continue;
    }
    assert.equal(ack.status, 303);
    const review = new URL(ack.headers.get("location"), local);
    assert.match(review.pathname, /^\/review\//);
    assert.equal(count, 0);
    const page = await fetch(review);
    if (mode === "stale") {
      assert.equal(page.status, 410);
      continue;
    }
    assert.equal(page.status, 200);
    const html = await page.text();
    assert.match(html, /777777777777/);
    assert.equal(html.includes("核准常駐讀取與全群組查驗"), standing && !direct && !card);
    assert.equal(html.includes("核准常駐卡片授權讀取"), card);
    if (card) assert(html.includes("卡片授權") && !html.includes("所有有效群組"));
    assert.equal(html.includes("核准新增 Bot 私訊存證"), direct);
    if (direct) assert(!html.includes("排除私訊") && html.includes("不補簽歷史訊息"));
    assert.equal(html.includes("核准本次一小時讀取"), !standing);
    assert.equal((await post(review, "http://example.invalid")).status, 403);
    assert.equal(count, 0);
    if (mode === "cancel") {
      assert.equal((await post(review + "/cancel")).status, 200);
      assert.equal(count, 0);
    } else {
      const results = await Promise.allSettled([post(review), post(review)]);
      if (mode === "denied")
        assert(results.some((r) => r.value?.status === 403));
      assert.equal(
        results.filter((r) => r.value?.status === 200).length,
        mode === "granted" || standing ? 1 : 0,
      );
      assert.equal(count, 1);
    }
  } finally {
    server.close();
  }
}
// A card grant is standing only and has no direct supplement.
for (const [standing, direct, card] of [[false, false, true], [true, true, true], [false, false, 1]])
  await assert.rejects(ceremony(async () => ({}), dummy, undefined, async () => {}, standing, direct, card));
console.log(
  "PASS owner review requires separate confirmation, cancellation, foreign origin, timeout, local denial and duplicate submit",
);
