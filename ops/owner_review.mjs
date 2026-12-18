// One local operator session. The trusted operator bridge runs the macOS system
// prompt for this exact preview before making a separate SSH request.
import assert from "node:assert/strict";
import {
  readFileSync,
  writeFileSync,
  lstatSync,
  realpathSync,
  unlinkSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { resolve } from "node:path";
import { ceremony } from "./owner_link.mjs";

assert([5, 6].includes(process.argv.length));
const direct = process.argv[5] === "--direct";
const card = process.argv[5] === "--card";
const standing = direct || card || process.argv[5] === "--standing";
assert(standing || process.argv.length === 5);
const [bridge, interpreter, directory] = process.argv
  .slice(2)
  .map((v) => resolve(v));
process.umask(0o077);
const start = directory + "/START.md";
const stat = lstatSync(directory);
assert(stat.isDirectory() && directory === realpathSync(directory));
assert(stat.uid === process.getuid() && (stat.mode & 0o777) === 0o700);
const pin = () =>
  createHash("sha256").update(readFileSync(bridge)).digest("hex");
const expected = pin();
function call(mode, body) {
  assert.equal(pin(), expected);
  return new Promise((ok, fail) => {
    const proc = execFile(
      interpreter,
      ["-IBu", bridge, mode],
      { timeout: 235000, maxBuffer: 4096 },
      (err, out) => {
        if (err) return fail(new Error("site unavailable"));
        try {
          ok(JSON.parse(out.trim().split("\n").at(-1)));
        } catch {
          fail(new Error("site response missing"));
        }
      },
    );
    proc.stdin.on("error", () => {});
    proc.stdin.end(JSON.stringify(card ? { ...body, card } : body));
  });
}
const server = await ceremony(
  async (receipt) => call("review", { receipt }),
  fetch,
  undefined,
  async (receipt, accepted) => {
    const result = await call("operator", { receipt, accepted });
    assert.deepEqual(result, { ...accepted, issued: true });
    console.log(
      direct ? "PASS supplemental direct approval, activation pending" : card
        ? "PASS card grant issued after local operator approval" : standing
        ? "PASS standing grant issued after local operator approval"
        : "PASS site operator accepted, time-limited grant issued; no Watcher activation",
    );
  },
  standing,
  direct,
  card,
);
const end = new Date(Date.now() + 29 * 60000).toLocaleTimeString("zh-TW", {
  timeZoneName: "short",
  hour12: false,
});
const note = `# ztatement 本機核准\n\n[在這台裝置上開始](${server.url})\n\n請在本機時間 ${end} 前開啟。若連結未開啟，請將下列網址貼到同一台裝置上的瀏覽器。\n\n${server.url}\n\n核對 Rakazo 站台和應用程式 ztatement account check。返回本機頁面後檢查讀取範圍，並在五分鐘內按「${direct ? "核准新增 Bot 私訊存證" : card ? "核准常駐卡片授權讀取" : standing ? "核准常駐讀取與全群組查驗" : "核准本次一小時讀取"}」。核對 macOS 視窗和網頁的十二碼編號一致，再自行完成系統驗證。若編號不同請取消。請勿傳送連結、密碼或驗證碼。\n`;
process.on("exit", () => {
  try {
    if (readFileSync(start, "utf8") === note) unlinkSync(start);
  } catch {}
});
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"])
  process.once(sig, () => {
    server.close();
    process.exit(0);
  });
const response = await fetch(server.url, { redirect: "error" });
assert.equal(response.status, 200);
const page = await response.text();
assert(page.includes("macOS 系統驗證") && !page.includes("ztatement-space"));
assert.equal(
  (
    await fetch(server.url, {
      method: "POST",
      headers: { Origin: "http://example.invalid" },
      redirect: "error",
    })
  ).status,
  403,
);
writeFileSync(start, note, { mode: 0o600, flag: "wx" });
console.log("READY on this device until", end);
