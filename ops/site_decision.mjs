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
import { envelopeId } from "../group_origin.mjs";
import { issue } from "./site_issue.mjs";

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
  );
}
