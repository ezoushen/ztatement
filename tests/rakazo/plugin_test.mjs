import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const { parsePluginDirectory } = await import(pathToFileURL(process.argv[2]));
const files = [".grok-plugin/plugin.json", "skills/ztatement/SKILL.md"].map(path => ({
  path, content: readFileSync(new URL("../../plugin/" + path, import.meta.url), "utf8")
}));
const parsed = parsePluginDirectory({files, resolvedSha:"a".repeat(40)});
assert.equal(parsed.format, "grok");
assert.deepEqual(parsed.skills.map(skill => skill.name), ["ztatement"]);
assert.deepEqual(parsed.skipped, []);
assert.deepEqual(parsed.mcpServers, []);
console.log("PASS Rakazo parser accepts Grok-format ztatement skill without embedded connections");
