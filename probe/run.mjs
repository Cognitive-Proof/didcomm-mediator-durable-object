// Runs the wallet probes against the mediator: locally under Miniflare (default) or against a deployed
// mediator (`--remote`, using .mediator/admin.json from scripts/mediator.mjs).
import { Miniflare } from "miniflare";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { createServer } from "node:net";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync, readdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";

const remote = process.argv.includes("--remote");
let mf, url, token;
if (remote) {
  ({ url, token } = JSON.parse(readFileSync(".mediator/admin.json", "utf8")));
} else {
  const port = await new Promise((resolve) => {
    const server = createServer().listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
  url = `http://127.0.0.1:${port}/didcomm`;
  token = randomBytes(32).toString("hex");
  const key = generateKeyPairSync("x25519").privateKey.export({ format: "jwk" });
  const wasm = readdirSync("dist").find((f) => f.endsWith(".wasm"));
  const binding = (exportName) => ({ type: "durable-object", worker: "mediator", exportName });
  const sqlite = { type: "durable-object", storage: "sqlite" };
  mf = new Miniflare({
    host: "127.0.0.1",
    port,
    workers: [
      {
        config: {
          name: "mediator",
          compatibilityDate: "2026-06-01",
          manifest: {
            mainModule: "index.js",
            modulesRoot: process.cwd() + "/dist",
            modules: {
              "index.js": { type: "esm", contents: readFileSync("dist/index.js", "utf8") },
              [wasm]: { type: "wasm", contents: readFileSync("dist/" + wasm) },
            },
          },
          env: {
            MEDIATOR_KEY: { type: "text", value: JSON.stringify(key) },
            ADMIN_TOKEN: { type: "text", value: token },
            PUBLIC_URL: { type: "text", value: url },
            BOX: binding("Mailbox"),
            DIR: binding("Directory"),
          },
          exports: { Mailbox: sqlite, Directory: sqlite },
        },
      },
    ],
  });
  await mf.ready;
}

const post = (body, type = "application/didcomm-encrypted+json") =>
  fetch(url, { method: "POST", redirect: "error", headers: { "content-type": type }, body });
const admin = (key = token) =>
  fetch(new URL("/admin/invitations", url), {
    method: "POST",
    headers: { authorization: "Bearer " + key, "content-type": "application/json" },
    body: JSON.stringify({ hours: 1, label: "probe" }),
  });
async function invitation() {
  const response = await admin();
  assert.equal(response.status, 201);
  const { invitation, url: link } = await response.json();
  assert.match(link, /\?_oob=/);
  return JSON.stringify(invitation);
}

async function run(args, exchange) {
  const probe = spawn("probe/target/debug/wallet-probe", args, { stdio: ["pipe", "pipe", "inherit"] });
  const exit = once(probe, "exit");
  let count = 0;
  for await (const line of createInterface({ input: probe.stdout })) {
    const response = await post(line);
    probe.stdin.write(JSON.stringify({ status: response.status, body: await response.text() }) + "\n");
    count++;
  }
  const [code] = await exit;
  assert.equal(code, 0, args[0] + " probe failed");
  return count;
}

const temp = mkdtempSync(join(tmpdir(), "owt-mediator-"));
try {
  // The HTTP surface: no admin without the token, DIDComm only, bounded
  assert.equal((await admin("x".repeat(64))).status, 403);
  assert.equal((await post("{}")).status, 400);
  assert.equal((await post("{}", "application/json")).status, 415);
  assert.equal((await post("x".repeat(262145))).status, 413);
  assert.equal((await fetch(url)).status, 200);
  console.log("http: admin token, media type and size checks");

  const exchanges = await run(["wire", await invitation(), await invitation()]);
  console.log(`wire probe passed (${exchanges} requests)`);
  await run(["agent", temp, await invitation(), await invitation()]);
  console.log("agent probe passed");
} finally {
  rmSync(temp, { recursive: true, force: true });
  await mf?.dispose();
}
