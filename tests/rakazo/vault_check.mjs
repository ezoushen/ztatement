// Uses only ephemeral fixtures. Run with tsx against an extracted Rakazo tree.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const root = resolve(process.argv[2]);
const load = (p) => import(pathToFileURL(resolve(root, "packages", p)));
const { sealVaultValue } = await load(
  "adapters/src/secrets/vault/vault-values.ts",
);
const { LocalKeyProvider } = await load("db/src/encryption/content-keys.ts");
const { contentKeyProviderFromEnv } = await load(
  "adapters/src/secrets/key-provider-factory.ts",
);
assert.equal(
  contentKeyProviderFromEnv({ MASTER_KEY_PROVIDER: "local" }),
  undefined,
);

// Drive the actual Vault writer up to its key lookup. A missing Vault key
// selects its legacy store. Neither path should select the message context.
const scopes = [];
const prisma = {
  $contentEncryption: () => ({ ring: { encryptWrites: true } }),
  spaceKey: {
    async findFirst({ where }) {
      scopes.push(where.spaceId);
      return null;
    },
  },
};
const store = {
  describe: () => ({ id: "app-encrypted" }),
  put: async () => ({ ciphertext: "synthetic" }),
};
for (const spaceId of ["space1", null]) {
  const row = { id: "fixture", userId: "alice", spaceId };
  const context = { signal: new AbortController().signal };
  assert.equal(
    await sealVaultValue(prisma, store, row, "fixture", context),
    "synthetic",
  );
}
assert.deepEqual(scopes, ["vault:space1", "user:alice"]);
const provider = new LocalKeyProvider([{ id: "test", key: randomBytes(32) }]);
const contexts = ["space1", ...scopes].map((spaceId) => ({
  spaceId,
  version: 1,
}));
let denied = 0;
for (const source of contexts) {
  const key = randomBytes(32);
  const wrapped = await provider.wrap(key, source);
  assert.deepEqual(await provider.unwrap(wrapped, source), key);
  for (const target of contexts) {
    if (target === source) continue;
    await assert.rejects(
      provider.unwrap(wrapped, target),
      /could not be unwrapped/,
    );
    denied++;
  }
}
assert.equal(denied, 6);
console.log(
  "PASS native Vault lookups, 3 local provider round trips, 6 cross-scope attempts refused",
);
