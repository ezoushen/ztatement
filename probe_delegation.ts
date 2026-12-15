// Run inside the pinned API tree, in memory, with synthetic identities.
import { Hono } from "hono";
import { expect, it, vi } from "vitest";
import { BOT_MCP_PATH, PublicTaskSchema } from "@rakazo/contracts";
import { mountMcpRoute } from "./mcp-route.js";
import { mountPublicApiRoutes } from "./public-api-routes.js";

it("public API exposes task events and bot output, no group feed or source fields", async () => {
  const app = new Hono();
  mountPublicApiRoutes(app, {} as never);
  const res = await app.request("/api/v1/openapi.json");
  expect(res.status).toBe(200);
  const doc = await res.json();
  expect(Object.keys(doc.paths).sort()).toEqual([
    "/chat/completions",
    "/models",
    "/tasks",
    "/tasks/{id}",
    "/tasks/{id}/events",
    "/tasks/{id}/messages",
  ]);
  expect(Object.keys(PublicTaskSchema.shape).sort()).toEqual([
    "bot_id",
    "created_at",
    "error",
    "id",
    "object",
    "output",
    "question",
    "status",
    "updated_at",
  ]);
});

it.each(["API key", "OAuth"])(
  "%s MCP lists bot and task operations only",
  async (mode) => {
    const app = new Hono();
    const person = { userId: "fixture", email: "fixture@example.invalid" };
    const keyAuth = vi.fn(async () => ({ ...person, keyId: "fixture-key" }));
    const oauthAuth = vi.fn(async () => ({
      ...person,
      clientId: "fixture-client",
    }));
    mountMcpRoute(
      app,
      { authenticate: keyAuth } as never,
      {
        authenticate: oauthAuth,
        requestRetryAfter: async () => null,
      } as never,
    );
    const headers = new Headers({
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    });
    if (mode === "OAuth") headers.set("Authorization", "Bearer synthetic");
    else headers.set("x-api-key", "synthetic");
    const res = await app.request(BOT_MCP_PATH, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
        params: {},
      }),
    });
    expect(res.status).toBe(200);
    expect(keyAuth).toHaveBeenCalledTimes(Number(mode === "API key"));
    expect(oauthAuth).toHaveBeenCalledTimes(Number(mode === "OAuth"));
    const { result } = await res.json();
    expect(result.tools.map((t) => t.name).sort()).toEqual([
      "create_task",
      "get_task",
      "list_bots",
      "send_task_message",
    ]);
    for (const tool of result.tools)
      expect(JSON.stringify(tool.inputSchema)).not.toMatch(
        /groupId|group_id|threadId|thread_id/,
      );
  },
);
