// Runs only at the Rakazo authority. An authenticated registration identifies
// a member. A separate, one-time operator grant authorizes observation.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { envelopeId } from "../adapters/rakazo/group_origin.mjs";

import profile from "./site.json" with { type: "json" };
const { space, audience, origin } = profile;
assert.match(space, /^[A-Za-z0-9_-]{1,192}$/);
assert.match(origin, /^https:\/\/[a-z0-9.-]+(?::[0-9]{1,5})?$/);
export const lookup = readFileSync(
  new URL("./account_match.sql", import.meta.url),
  "utf8",
).replaceAll("@ORIGIN@", origin).replaceAll("@SPACE@", space);
// Last second of year 9999: an explicitly revocable standing grant.
export const UNTIL_REVOKED = 253402300799;
// Card mode is explicit. A card grant is standing only and has its own reader.
const scope = (card) =>
  card
    ? { purpose: "card-authorization", reader: "ztatement_card_reader" }
    : { purpose: "group-observation", reader: "ztatement_reader" };
const now = () => Math.floor(Date.now() / 1000);

export async function identify(tx, receipt, card = false) {
  assert.equal(typeof card, "boolean");
  const { purpose, reader } = scope(card);
  assert.deepEqual(Object.keys(receipt).sort(), [
    "client",
    "completed",
    "redirect",
    "start",
  ]);
  const { client, redirect, start, completed } = receipt;
  assert(typeof client === "string" && /^[A-Za-z0-9_-]{8,192}$/.test(client));
  assert(
    typeof redirect === "string" &&
      /^http:\/\/127\.0\.0\.1:[0-9]{4,5}\/callback$/.test(redirect),
  );
  assert(Number.isSafeInteger(start) && Number.isSafeInteger(completed));
  const { rows } = await tx.query(lookup, [client, redirect, start, completed]);
  assert(rows.length === 1);
  const { subject } = rows[0];
  assert(typeof subject === "string" && /^[A-Za-z0-9_-]{1,192}$/.test(subject));
  return { subject, space, audience, purpose, reader, client };
}

// The site controls both collaborators. consume() must atomically consume an
// independently approved request, including the exact account and window.
// The scoped provider wraps in place. It never passes a site key to Watcher.
export async function issue(
  tx,
  receipt,
  consume,
  siteProvider,
  readerProvider,
  card = false,
) {
  const id = await identify(tx, receipt, card);
  const { purpose, reader } = id;
  const decision = await consume(Object.freeze(id));
  const { validFrom, expiresAt } = decision;
  assert.deepEqual(decision, { ...id, validFrom, expiresAt });
  assert(Number.isSafeInteger(validFrom) && Number.isSafeInteger(expiresAt));
  assert(!card || expiresAt === UNTIL_REVOKED);
  assert(
    validFrom >= receipt.completed && validFrom <= now() && now() < expiresAt,
  );
  const { rows } = await tx.query(
    'SELECT "spaceId", version, "masterKeyId", "wrappedKey" FROM public.space_keys WHERE "spaceId"=$1 AND current_setting(\'transaction_read_only\')=\'on\' ORDER BY version DESC LIMIT 2',
    [space],
  );
  // No automatic rollover or delegation to another Space or key generation.
  assert(rows.length === 1 && rows[0].spaceId === space);
  const { spaceId, version, masterKeyId, wrappedKey } = rows[0];
  assert(Number.isSafeInteger(version) && version > 0);
  const ctx = Object.freeze({ spaceId, version });
  const original = Object.freeze({ masterKeyId, wrappedKey });
  const envelope = envelopeId(original, ctx);
  // Keep the raw Space key entirely inside the issuer. The pinned Rakazo
  // provider returns a fresh buffer. Clear it even if the second wrap fails.
  const transient = await siteProvider.unwrap(original, ctx);
  let scoped;
  try {
    assert(transient instanceof Uint8Array && transient.length === 32);
    scoped = await readerProvider.wrap(transient, ctx);
  } finally {
    transient.fill(0);
  }
  assert(
    scoped.masterKeyId === "ztatement-reader" &&
      scoped.wrappedKey !== wrappedKey,
  );
  assert(
    typeof scoped.wrappedKey === "string" &&
      /^[A-Za-z0-9_-]{80}$/.test(scoped.wrappedKey),
  );
  assert(now() < expiresAt);
  assert.deepEqual(await identify(tx, receipt, card), id);
  return {
    subject: id.subject,
    space,
    audience,
    purpose,
    reader,
    validFrom,
    expiresAt,
    envelope,
    wrappedKey: scoped.wrappedKey,
  };
}
