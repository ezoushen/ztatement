import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  consumeDecision,
  issueApproved,
  reviewRequest,
} from "../../ops/site_decision.mjs";
import { identify, lookup, UNTIL_REVOKED } from "../../ops/site_issue.mjs";
import { envelopeId } from "../../adapters/rakazo/group_origin.mjs";
import profile from "../../ops/site.json" with { type: "json" };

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
    // Card mode: its own purpose and reader, standing only, never the group grant.
    const card = {
      purpose: "card-authorization",
      reader: "ztatement_card_reader",
    };
    const receipt = {
      client: "cardclient",
      redirect: "http://127.0.0.1:5000/callback",
      start: now - 2,
      completed: now - 1,
    };
    const owner = "member";
    const spaceKey = {
      spaceId: profile.space,
      version: 1,
      masterKeyId: "site",
      wrappedKey: "wrapped",
    };
    const envelope = envelopeId(spaceKey, {
      spaceId: profile.space,
      version: 1,
    });
    const tx = {
      async query(sql) {
        if (sql === lookup) return { rows: [{ subject: owner }] };
        if (sql.includes("sha256(convert_to"))
          return { rows: [{ version: 1, envelope }] };
        return { rows: [spaceKey] };
      },
    };
    const ownerHash = createHash("sha256").update(owner).digest("hex");
    const ids = {
      group: await identify(tx, receipt),
      card: await identify(tx, receipt, true),
    };
    assert.equal(ids.group.purpose, "group-observation");
    assert.equal(ids.group.reader, "ztatement_reader");
    assert.equal(ids.card.purpose, card.purpose);
    assert.equal(ids.card.reader, card.reader);
    await assert.rejects(identify(tx, receipt, "card"));
    assert.equal(
      (await reviewRequest(tx, receipt, ownerHash, now + 60)).reader,
      "ztatement_reader",
    );
    const review = await reviewRequest(
      tx,
      receipt,
      ownerHash,
      UNTIL_REVOKED,
      true,
    );
    assert.deepEqual(
      {
        purpose: review.purpose,
        reader: review.reader,
        expiresAt: review.expiresAt,
      },
      { ...card, expiresAt: UNTIL_REVOKED },
    );
    await assert.rejects(reviewRequest(tx, receipt, ownerHash, now + 60, true));
    const providers = {
      site: { unwrap: async () => new Uint8Array(32) },
      reader: {
        wrap: async () => ({
          masterKeyId: "ztatement-reader",
          wrappedKey: "A".repeat(80),
        }),
      },
    };
    const issued = async (approval, asCard) => {
      const where = mkdtempSync(join(tmpdir(), "ztatement-card-"));
      try {
        writeFileSync(join(where, "approved.json"), JSON.stringify(approval), {
          mode: 0o600,
        });
        return await issueApproved(
          tx,
          receipt,
          where,
          providers.site,
          providers.reader,
          asCard,
        );
      } finally {
        rmSync(where, { recursive: true, force: true });
      }
    };
    const { client, ...fields } = ids.card;
    const approval = {
      ...fields,
      client,
      validFrom: now - 1,
      expiresAt: UNTIL_REVOKED,
      envelope,
    };
    const grant = await issued(approval, true);
    assert.deepEqual(Object.keys(grant).sort(), [
      "audience",
      "envelope",
      "expiresAt",
      "purpose",
      "reader",
      "space",
      "subject",
      "validFrom",
      "wrappedKey",
    ]);
    assert.equal(grant.purpose, card.purpose);
    assert.equal(grant.reader, card.reader);
    assert.equal(grant.expiresAt, UNTIL_REVOKED);
    for (const refused of [
      [approval, false], // card approval cannot issue a group grant
      [{ ...approval, ...ids.group }, true], // group approval cannot issue a card grant
      [{ ...approval, reader: ids.group.reader }, true],
      [{ ...approval, purpose: ids.group.purpose }, true],
      [{ ...approval, expiresAt: now + 3600 }, true], // no timed card grant
    ])
      await assert.rejects(issued(...refused));
    assert.equal(
      (
        await issued(
          { ...approval, ...ids.group, expiresAt: now + 3600 },
          false,
        )
      ).purpose,
      "group-observation",
    );
    console.log(
      "PASS site decision: card mode keeps its own purpose and reader, standing expiry only, and no substitution with the group approval",
    );
    console.log(
      "PASS site decision: missing, mismatched, expired, wrong mode denied; one winner across five processes; restart replay denied",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
