// Single-use loopback ceremony on the operator's device. No login material on disk,
// in the callback receipt, in process arguments, or in the application's logs.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { begin, site } from "./account_consent.mjs";

export async function ceremony(onComplete, request = fetch, enrollment) {
  const path = "/start/" + randomBytes(24).toString("base64url");
  let opening = false;
  let active,
    started = false,
    closed = false;
  const server = createServer(
    { requestTimeout: 15000, headersTimeout: 10000 },
    (req, res) => {
      const respond = (status, content, headers = {}) => {
        res.writeHead(status, {
          "Cache-Control": "no-store",
          "Referrer-Policy": "same-origin",
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' " +
            site +
            " https://login.tailscale.com",
          "X-Content-Type-Options": "nosniff",
          Connection: "close",
          ...headers,
        });
        res.end(
          '<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>ztatement 帳號連結</title><main>' +
            content +
            "</main></html>",
        );
      };
      const finish = () => {
        closed = true;
        clearTimeout(timer);
        server.close();
      };
      async function handle() {
        if (
          closed ||
          (req.method === "POST" && req.headers.origin !== local) ||
          req.headers.host !== "127.0.0.1:" + port ||
          req.socket.remoteAddress !== "127.0.0.1"
        )
          return respond(403, "請從這台裝置 開啟。");
        if (req.method === "GET" && req.url === path && !started) {
          return respond(
            200,
            `<h1>ztatement 首次連線</h1>
          ${
            enrollment
              ? `<h2>1. 加入獨立節點</h2>
          <p>請在 Tailscale 的官方頁面核對目前的網路與裝置 <strong>ztatement-space</strong>。只加入這個新節點，既有 receiver-example 的防護保持開啟。核准後請回到本頁。</p>
          <form method="post" action="${path}/node" target="_blank" rel="noopener"><button>開啟 Tailscale 核准頁</button></form>
          <h2>2. 連結 Rakazo 帳號</h2>`
              : ""
          }

          <p>請確認你在自己的裝置上操作，且準備登入的是 operator 使用的 Rakazo 帳號。</p>
          <p>接下來會前往 <strong>${site}</strong>。請核對要求連線的應用程式名稱為 <strong>ztatement account check</strong>。</p>
          <p>Rakazo 的 mcp:use 可操作 Bot 任務。此工具只建立一次連線，確認帳號，不操作 Bot、不讀訊息，也不要求離線續期。短期權杖不會儲存。</p>
          <p>這次連結只供 ztatement 專案比對 Space 00000000000000000000000000000001 的成員資格。它不會啟用訊息讀取、變更簽署權或證明真人在場。</p>
          <form method="post" action="${path}"><button>前往 Rakazo 核對帳號</button></form>`,
          );
        }
        if (
          enrollment &&
          req.method === "POST" &&
          req.url === path + "/node" &&
          !opening &&
          !started
        ) {
          opening = true;
          try {
            const url = await enrollment();
            if (url === null)
              return respond(
                200,
                "節點已加入。請回到原本分頁繼續連結 Rakazo。",
              );
            assert(
              typeof url === "string" &&
                /^https:\/\/login\.tailscale\.com\/a\/[A-Za-z0-9_-]{8,128}$/.test(
                  url,
                ),
            );
            return respond(303, "請繼續前往 Tailscale。", { Location: url });
          } catch {
            return respond(
              503,
              "尚未取得 Tailscale 核准頁。請回到原本分頁重試。",
            );
          } finally {
            opening = false;
          }
        }
        if (req.method === "POST" && req.url === path && !started && !opening) {
          if (enrollment && (await enrollment(true)) !== null) {
            return respond(
              409,
              `裝置仍待確認。<a href="${path}">返回連線頁</a>，待 Tailscale 顯示完成後再試一次。`,
            );
          }
          if (started) return respond(409, "此連結已使用。");
          started = true;
          active = await begin(port, request);
          return respond(303, "請繼續前往 Rakazo。", { Location: active.url });
        }
        if (
          req.method === "GET" &&
          req.url.startsWith("/callback?") &&
          active
        ) {
          const callback = active;
          const query = new URL(req.url, local);
          if (
            query.searchParams.get("state") !==
            new URL(callback.url).searchParams.get("state")
          )
            return respond(403, "這次回傳不符。");
          active = undefined;
          const receipt = await callback.complete(query.href);
          await onComplete(receipt);
          completed = true;
          respond(303, "已完成。", { Location: "/done" });
          return;
        }
        if (req.url === "/done" && req.method === "GET" && completed) {
          respond(
            200,
            "<h1>帳號連線已確認</h1><p>請回到 T3 通知我。請勿貼上登入網址、驗證碼或任何金鑰。</p>",
          );
          return finish();
        }
        respond(404, "本機連結已失效或不存在。");
      }
      handle().catch(() => {
        respond(
          403,
          "<h1>沒有完成帳號連結</h1><p>請回到 T3。請勿提供密碼、驗證碼或登入網址。</p>",
        );
        finish();
      });
    },
  );
  let completed = false;
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = server.address().port;
  assert(port > 1023);
  const local = "http://127.0.0.1:" + port;
  const timer = setTimeout(
    () => {
      closed = true;
      server.close();
    },
    30 * 60 * 1000,
  ).unref();
  return {
    url: local + path,
    close() {
      closed = true;
      clearTimeout(timer);
      server.close();
    },
  };
}
