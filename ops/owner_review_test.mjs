import assert from "node:assert/strict";
import { ceremony } from "./owner_link.mjs";
import { site } from "./account_consent.mjs";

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

for (const mode of ["cancel", "denied", "granted", "stale"]) {
  let count = 0;
  const server = await ceremony(
    async (receipt) => {
      if (mode === "stale") receipt.completed -= 305;
      return { request: "7".repeat(64), expiresAt: receipt.completed + 3600 };
    },
    dummy,
    undefined,
    async (r, p) => {
      assert.equal(r.client, "isotest-client");
      assert.equal(p.request, "7".repeat(64));
      count++;
      if (mode === "denied") throw Error();
    },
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
    assert.match(await page.text(), /777777777777/);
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
        mode === "granted" ? 1 : 0,
      );
      assert.equal(count, 1);
    }
  } finally {
    server.close();
  }
}
console.log(
  "PASS owner review requires separate confirmation, cancellation, foreign origin, timeout, local denial and duplicate submit",
);
