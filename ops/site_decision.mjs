// Site authority only. No approval writer, no Watcher input, no automatic retry.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  openSync,
  readFileSync,
} from "node:fs";
import { join } from "node:path";
import { envelopeId } from "../adapters/rakazo/group_origin.mjs";
import { identify, issue, UNTIL_REVOKED } from "./site_issue.mjs";

// For a site operator to review. No approval, secret material or provider is
// needed here. The expected member hash comes from the previous owner check.
export async function reviewRequest(
  tx,
  receipt,
  ownerHash,
  expiresAt,
  card = false,
) {
  const id = await identify(tx, receipt, card);
  assert.equal(
    createHash("sha256").update(id.subject).digest("hex"),
    ownerHash,
  );
  const now = Math.floor(Date.now() / 1000);
  assert(
    Number.isSafeInteger(expiresAt) &&
      expiresAt > now &&
      now >= receipt.completed,
  );
  assert(!card || expiresAt === UNTIL_REVOKED);

  // Same four values and compact encoding as envelopeId. Only the digest
  // leaves PostgreSQL. Multiple generations require independent review.
  const { rows } = await tx.query(
    `SELECT version, encode(sha256(convert_to(
        '[' || to_json("spaceId")::text || ',' || version::text || ',' ||
        to_json("masterKeyId")::text || ',' || to_json("wrappedKey")::text || ']',
        'UTF8')), 'hex') AS envelope
     FROM public.space_keys
     WHERE "spaceId"=$1 AND current_setting('transaction_read_only')='on'
     LIMIT 2`,
    [id.space],
  );
  assert(
    rows.length === 1 &&
      Number.isSafeInteger(rows[0].version) &&
      rows[0].version > 0,
  );
  const { envelope } = rows[0];
  assert(typeof envelope === "string" && /^[a-f0-9]{64}$/.test(envelope));
  return Object.freeze({
    ...id,
    validFrom: receipt.completed,
    expiresAt,
    envelope,
  });
}

function privateFile(path, directory, use) {
  const fd = openSync(
    path,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const st = fstatSync(fd);
    assert(st.uid === process.geteuid());
    assert((st.mode & 0o777) === (directory ? 0o700 : 0o600));
    assert(
      directory
        ? st.isDirectory()
        : st.isFile() && st.nlink === 1 && st.size <= 4096,
    );
    return use(fd);
  } finally {
    closeSync(fd);
  }
}

export function consumeDecision(dir, id) {
  return privateFile(dir, true, (directory) => {
    const approval = privateFile(join(dir, "approved.json"), false, (fd) =>
      JSON.parse(readFileSync(fd, "utf8")),
    );
    const { validFrom, expiresAt, envelope } = approval;
    assert.deepEqual(approval, { ...id, validFrom, expiresAt, envelope });
    const now = Math.floor(Date.now() / 1000);
    assert(Number.isSafeInteger(validFrom) && Number.isSafeInteger(expiresAt));
    assert(validFrom <= now && now < expiresAt);
    assert(typeof envelope === "string" && /^[a-f0-9]{64}$/.test(envelope));
    // Atomic across local processes. A failed issue burns the approval too.
    const key = createHash("sha256").update(id.client).digest("hex");
    const marker = openSync(join(dir, "used-" + key), "wx", 0o600);
    try {
      fsyncSync(marker);
      fsyncSync(directory);
    } finally {
      closeSync(marker);
    }
    return approval;
  });
}

export async function issueApproved(
  tx,
  receipt,
  dir,
  siteProvider,
  readerProvider,
  card = false,
) {
  let expected;
  return issue(
    tx,
    receipt,
    (id) => {
      const { envelope, ...decision } = consumeDecision(dir, id);
      expected = envelope;
      return decision;
    },
    {
      unwrap(record, ctx) {
        assert.equal(envelopeId(record, ctx), expected);
        return siteProvider.unwrap(record, ctx);
      },
    },
    readerProvider,
    card,
  );
}
