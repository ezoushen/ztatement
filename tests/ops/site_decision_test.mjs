import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { consumeDecision } from "../../ops/site_decision.mjs";

const id = {
  subject: "member",
  client: "testclient",
  audience: "project",
  space: "space",
  purpose: "group-observation",
  reader: "ztatement_reader",
};
if (process.argv[2]) {
  try {
    consumeDecision(process.argv[2], id);
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    process.exitCode = 2;
  }
} else {
  const dir = mkdtempSync(join(tmpdir(), "ztatement-decision-"));
  try {
    const now = Math.floor(Date.now() / 1000);
    const permit = {
      ...id,
      validFrom: now - 1,
      expiresAt: now + 60,
      envelope: "e".repeat(64),
    };
    const file = join(dir, "approved.json");
    const set = (data) =>
      writeFileSync(file, JSON.stringify(data), { mode: 0o600 });
    assert.throws(() => consumeDecision(dir, id));
    for (const field of Object.keys(id)) {
      set({ ...permit, [field]: "different" });
      assert.throws(() => consumeDecision(dir, id));
    }
    for (const diff of [
      { expiresAt: now },
      { validFrom: now + 30 },
      { envelope: "" },
      { extra: true },
    ]) {
      set({ ...permit, ...diff });
      assert.throws(() => consumeDecision(dir, id));
    }
    set(permit);
    chmodSync(file, 0o644);
    assert.throws(() => consumeDecision(dir, id));
    chmodSync(file, 0o600);
    const race = Array.from({ length: 5 }, async () => {
      const child = spawn(process.execPath, [import.meta.filename, dir], {
        stdio: "inherit",
      });
      return (await once(child, "exit"))[0];
    });
    assert.deepEqual((await Promise.all(race)).sort(), [0, 2, 2, 2, 2]);
    set({ ...permit, expiresAt: now + 120 });
    assert.throws(() => consumeDecision(dir, id), { code: "EEXIST" });
    console.log(
      "PASS site decision: missing, mismatched, expired, wrong mode denied; one winner across five processes; restart replay denied",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
