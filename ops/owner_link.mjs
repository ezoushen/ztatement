// Single-use loopback ceremony on the operator's device. No login material on disk,
// in the callback receipt, in process arguments, or in the application's logs.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import profile from "./site.json" with { type: "json" };
import { begin, site } from "./account_consent.mjs";
assert.match(profile.space, /^[a-zA-Z0-9_-]{1,192}$/);
assert.match(profile.historicalMessageId, /^[a-zA-Z0-9_-]{1,192}$/);

export async function ceremony(
  onComplete,
  request = fetch,
  enrollment,
  authorize,
  standing = false,
  direct = false,
  card = false,
) {
  assert(typeof direct === "boolean" && (!direct || standing));
  // A card grant is standing only, with no direct-message supplement.
  assert(typeof card === "boolean" && (!card || (standing && !direct)));
  assert.equal(typeof standing, "boolean");
  assert(!standing || typeof authorize === "function");
  const path = "/start/" + randomBytes(24).toString("base64url");
  const review = "/review/" + randomBytes(24).toString("base64url");
  let pending;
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
          return respond(403, "請從這台裝置開啟。");
        if (req.method === "GET" && req.url === path && !started) {
          return respond(
            200,
            `<h1>${direct ? "ztatement 新增 Bot 私訊存證" : card ? "ztatement 卡片授權讀取" : standing ? "ztatement 常駐讀取與查驗" : "ztatement 首次連線"}</h1>
          ${
            enrollment
              ? `<h2>1. 加入獨立節點</h2>
          <p>請在 Tailscale 的官方頁面核對目前的網路與裝置 <strong>ztatement-space</strong>。只加入這個新節點，既有接收端的防護保持開啟。核准後請回到本頁。</p>
          <form method="post" action="${path}/node" target="_blank" rel="noopener"><button>開啟 Tailscale 核准頁</button></form>
          <h2>2. 連結 Rakazo 帳號</h2>`
              : ""
          }

          <p>請確認你在受信任的裝置上操作，且準備登入的是你使用的 Rakazo 帳號。</p>
          <p>接下來會前往 <strong>${site}</strong>。請核對要求連線的應用程式名稱為 <strong>ztatement account check</strong>。</p>
          <p>Rakazo 的 mcp:use 可操作 Bot 任務。此工具只建立一次連線，確認帳號，不操作 Bot、不讀訊息，也不要求離線續期。短期權杖不會儲存。</p>
          <p>這次連結只供 ztatement 專案比對 Space ${profile.space} 的成員資格。它不會啟用訊息讀取、變更簽署權或證明真人在場。</p>
          ${authorize ? "<p>帳號核對後會另列讀取範圍。只有你按下核准並完成 macOS 系統驗證，站台才會簽發所列的讀取授權。</p>" : ""}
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
          const preview = await onComplete(receipt);
          if (authorize) {
            assert.equal(preview.direct ?? false, direct);
            assert.equal(preview.card ?? false, card);
            assert(/^[a-f0-9]{64}$/.test(preview.request));
            assert.equal(
              preview.expiresAt,
              standing ? 253402300799 : receipt.completed + 3600,
            );
            pending = { receipt, preview };
            return respond(303, "請核對本次範圍。", { Location: review });
          }
          completed = true;
          respond(303, "已完成。", { Location: "/done" });
          return;
        }
        if (pending && req.url === review) {
          const { receipt, preview } = pending;
          if (Date.now() >= (receipt.completed + 300) * 1000) {
            pending = undefined;
            respond(410, "本次申請已逾時，請回到 T3。");
            return finish();
          }
          if (req.method === "GET") {
            const time = (s) =>
              new Date(s * 1000).toLocaleTimeString("zh-TW", {
                timeZoneName: "short",
                hour12: false,
              });
            return respond(
              200,
              `<h1>已核對你的 Rakazo 帳號</h1>
            <p>請在本機時間 ${time(receipt.completed + 300)} 前完成核准。${standing ? "常駐讀取會跨主機重啟持續運作，直到撤銷。原有的一小時核准不會轉用。" : `本次讀取至 ${time(preview.expiresAt)}，不自動續期。`}</p>
            ${direct ? `<p>只新增 Space ${profile.space} 中你傳給已核准範圍的 Bot 的新純文字、一般回覆和 API 代發。包括共用 Bot 對話和你的個人 Bot 對話。排除其他作者、背景任務和外部對話。不補簽歷史訊息。</p>
            <p>沿用 來源站台的既有授權金鑰。只新增此範圍的核准，群組設定保持不變。既有 T3 專案與已指派的 Bot 可用訊息 ID、父訊息 ID 和摘要查驗。可在 來源站台 撤銷私訊讀取。</p>` : `<p>來源站台 簽發程式 00000000 僅在站台內重新封裝指定 Space 的當前金鑰。金鑰能解密此版 Space 內容，以下範圍由站台唯讀程式限制。</p>
            ${card ? `<p>只供 Space ${profile.space} 的卡片授權：核對指定 Bot 在你與它的私訊串中發出的授權卡片，以及你對該卡片的第一則直接回覆。不採計群組訊息、其他作者和其他 Bot，也不含 API 代發。不補簽歷史訊息。</p>` : `<p>Space ${profile.space} 的所有有效群組，只採計你帳號的純文字和直接回覆，含 API 代發。排除私訊和其他作者。${standing ? "只收新訊息。過往存證可因編輯、刪除或清空而失效。" : `另限單筆核對舊訊息 ${profile.historicalMessageId}，不補簽。`}</p>`}`}
            <p>來源站台與接收端 的存證效期為 14 天，僅保存摘要與必要識別資料，僅供 ztatement 專案查驗。無逐筆真人簽章或 T3 執行權。</p>
            ${standing && !direct && !card ? "<p>允許既有受信任用戶端查驗這個 Space 各有效群組的存證，不新增 Bot 權限。可要求在 來源站台 撤銷常駐讀取，或在站台移除成員資格。</p>" : ""}
            <p>核准編號 <strong>${preview.request.slice(0, 12)}</strong>。請在 macOS 系統視窗核對相同編號。</p>
            <form method="post" action="${review}"><button>${direct ? "核准新增 Bot 私訊存證" : card ? "核准常駐卡片授權讀取" : standing ? "核准常駐讀取與全群組查驗" : "核准本次一小時讀取"}</button></form>
            <form method="post" action="${review}/cancel"><button>取消申請</button></form>`,
            );
          }
          if (req.method === "POST") {
            pending = undefined;
            await authorize(receipt, preview);
            respond(
              200,
              `<h1>站台已簽發${standing ? "常駐" : "本次"}讀取授權</h1><p>請回到 T3 告知已完成。不要提供其他資料。</p>`,
            );
            return finish();
          }
        }
        if (
          pending &&
          req.url === review + "/cancel" &&
          req.method === "POST"
        ) {
          pending = undefined;
          respond(200, "已取消，未核准讀取。");
          return finish();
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
          "<h1>未能確認操作結果</h1><p>請回到 T3。請勿提供密碼、驗證碼或登入網址。</p>",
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
