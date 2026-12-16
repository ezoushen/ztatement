// Optional compatibility check using the SDK installed beside Rakazo's MCP adapter.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
const sdk = createRequire(process.argv[2]);
const { Client } = sdk("@modelcontextprotocol/sdk/client/index.js");
const { StreamableHTTPClientTransport } = sdk("@modelcontextprotocol/sdk/client/streamableHttp.js");
const {url,token} = JSON.parse(readFileSync(0, "utf8"));
assert.equal(new URL(url).hostname, "127.0.0.1");
const client = new Client({name:"isolated-rakazo-sdk",version:"1"});
try {
  await client.connect(new StreamableHTTPClientTransport(new URL(url), {
    requestInit: {headers:{Authorization:"Bearer "+token}},
  }));
  const {tools}=await client.listTools();
  assert.deepEqual(tools.map(t=>t.name).sort(),["request_revocation","request_statement","verify_statement","verify_status"]);
  const pending=await client.callTool({name:"request_statement",arguments:{}});
  assert.equal(JSON.parse(pending.content[0].text).state,"pending");
  console.log("PASS Rakazo checkout JS SDK over loopback HTTPS: tool list and pending request");
} finally {
  await client.close();
}
