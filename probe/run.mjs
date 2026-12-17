import { Miniflare } from "miniflare";
import { spawn, execFileSync } from "node:child_process";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { randomBytes, randomUUID } from "node:crypto";
import {
  readFileSync,
  readdirSync,
  writeFileSync,
  mkdtempSync,
  unlinkSync,
  rmdirSync,
} from "node:fs";
import assert from "node:assert/strict";
const remote = process.argv.includes("--deploy");
if (remote)
  assert.match(process.env.PROBE_DOMAIN ?? "", /^[a-z0-9-]+\.workers\.dev$/);
const name =
  process.env.PROBE_NAME || "owt-probe-" + randomBytes(5).toString("hex");
assert.match(name, /^owt-probe-[a-f0-9]{10}$/);
const endpoint =
  remote && process.env.PROBE_DOMAIN
    ? "https://" + name + "." + process.env.PROBE_DOMAIN + "/didcomm"
    : "https://fixture.invalid/didcomm";
const wallet = spawn("probe/target/debug/wallet-probe", [endpoint], {
  stdio: ["pipe", "pipe", "inherit"],
});
const done = once(wallet, "exit");
const lines = createInterface({ input: wallet.stdout })[Symbol.asyncIterator]();
const token = randomBytes(32).toString("hex");
const PROBE = JSON.stringify({
  ...JSON.parse((await lines.next()).value),
  token,
  owner: randomUUID(),
  expires: Date.now() + 600000,
});
let mf,
  url = "https://fixture.invalid/didcomm";
try {
  if (remote) {
    const dir = mkdtempSync(".private-owt-");
    const file = dir + "/secrets.json";
    try {
      writeFileSync(file, JSON.stringify({ PROBE }), { mode: 0o600 });
      const output = execFileSync(
        "node_modules/.bin/wrangler",
        ["deploy", "-e", "staging", "--name", name, "--secrets-file", file],
        { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
      );
      url =
        output.match(/https:\/\/[a-z0-9.-]+\.workers\.dev\b/)[0] + "/didcomm";
      console.log(url);
      if (process.env.PROBE_DOMAIN) assert.equal(url, endpoint);
    } finally {
      unlinkSync(file);
      rmdirSync(dir);
    }
  } else {
    const wasm = readdirSync("dist").find((f) => f.endsWith(".wasm"));
    const binding = (exportName) => ({
      type: "durable-object",
      worker: "probe",
      exportName,
    });
    const sqlite = { type: "durable-object", storage: "sqlite" };
    mf = new Miniflare({
      workers: [
        {
          config: {
            name: "probe",
            compatibilityDate: "2026-06-01",
            manifest: {
              mainModule: "index.js",
              modulesRoot: process.cwd() + "/dist",
              modules: {
                "index.js": {
                  type: "esm",
                  contents: readFileSync("dist/index.js", "utf8"),
                },
                [wasm]: {
                  type: "wasm",
                  contents: readFileSync("dist/" + wasm),
                },
              },
            },
            env: {
              PROBE: { type: "text", value: PROBE },
              BOX: binding("Mailbox"),
              DIR: binding("Directory"),
            },
            exports: { Mailbox: sqlite, Directory: sqlite },
          },
        },
      ],
    });
  }
  const send = (body, key = token) =>
    (mf ? mf.dispatchFetch.bind(mf) : fetch)(url, {
      method: "POST",
      redirect: "error",
      headers: {
        "content-type": "application/didcomm-encrypted+json",
        authorization: "Bearer " + key,
      },
      body,
    });
  for (let i = 0; remote && i < 20; i++) {
    if ((await send("{}")).status === 400) break;
    await new Promise((resolve) => setTimeout(resolve, 1500));
  }
  assert.equal((await send("{}", "bad")).status, 403);
  assert.equal((await send("{}")).status, 400);
  assert.equal((await send("x".repeat(262145))).status, 413);
  let count = 0;
  for await (const line of { [Symbol.asyncIterator]: () => lines }) {
    const response = await send(line);
    console.log(++count, response.status);
    assert.ok(response.ok);
    wallet.stdin.write(
      (response.status === 202 ? "202" : await response.text()) + "\n",
    );
  }
  assert.equal((await done)[0], 0);
  assert.equal(count, 10);
  console.log("wallet probe passed");
} finally {
  wallet.kill();
  await mf?.dispose();
}
