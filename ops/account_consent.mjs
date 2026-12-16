// One-time, interactive identification only. A successful MCP handshake is
// never a database grant and its bearer never reaches the source service.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";

import profile from "./site.json" with { type: "json" };
export const site = profile.origin;
assert(new URL(site).origin === site && site.startsWith("https://"));
export const name = "ztatement account check";
const opaque = () => randomBytes(32).toString("base64url");
const seconds = () => Math.floor(Date.now() / 1000);

export async function begin(port, request = fetch) {
  assert(Number.isInteger(port) && port >= 1024 && port < 65536);
  const redirect = "http://127.0.0.1:" + port + "/callback";
  const resource = site + "/api/mcp";
  const api = site + "/api/auth/oauth2/";
  const start = seconds();
  const state = opaque();
  const verifier = opaque();
  const post = async (url, headers, body) => {
    const response = await request(url, {
      method: "POST",
      redirect: "error",
      credentials: "omit",
      signal: AbortSignal.timeout(12000),
      headers,
      body,
    });
    assert(response.ok);
    return response.json();
  };
  const client = await post(
    api + "register",
    { "content-type": "application/json" },
    JSON.stringify({
      client_name: name,
      grant_types: ["authorization_code"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      redirect_uris: [redirect],
      scope: "mcp:use",
    }),
  );
  assert(
    !client.client_secret &&
      typeof client.client_id === "string" &&
      /^[A-Za-z0-9_-]{8,192}$/.test(client.client_id),
  );
  const params = {
    client_id: client.client_id,
    redirect_uri: redirect,
    resource,
  };
  const query = new URLSearchParams({
    ...params,
    response_type: "code",
    scope: "mcp:use",
    state,
    code_challenge_method: "S256",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
  });
  let used = false;
  return {
    url: api + "authorize?" + query,
    async complete(callback) {
      assert(!used && seconds() >= start && seconds() < start + 600);
      const url = new URL(callback);
      assert(
        url.origin + url.pathname === redirect &&
          !url.hash &&
          !url.username &&
          !url.password,
      );
      const q = url.searchParams;
      assert.deepEqual(q.getAll("state"), [state]);
      assert(!q.has("error") && q.getAll("code").length === 1 && q.get("code"));
      assert.deepEqual(q.getAll("iss"), [site]);
      used = true;
      const result = await post(
        api + "token",
        { "content-type": "application/x-www-form-urlencoded" },
        new URLSearchParams({
          ...params,
          grant_type: "authorization_code",
          code: q.get("code"),
          code_verifier: verifier,
        }),
      );
      assert(
        result.token_type?.toLowerCase() === "bearer" &&
          typeof result.access_token === "string" &&
          result.access_token,
      );
      assert(
        !result.refresh_token &&
          result.scope === "mcp:use" &&
          result.expires_in > 0 &&
          result.expires_in <= 300,
      );
      const response = await post(
        resource,
        {
          authorization: "Bearer " + result.access_token,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
        },
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name, version: "1" },
          },
        }),
      );
      assert(
        response.jsonrpc === "2.0" &&
          response.id === 1 &&
          response.result?.serverInfo &&
          !response.error,
      );
      // Only non-secret registration metadata. Resolve the unique consent
      // from the site's records. Do not read the token as an identity claim.
      return {
        client: client.client_id,
        redirect,
        start,
        completed: seconds(),
      };
    },
  };
}
