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
  rmSync,
} from "node:fs";
import assert from "node:assert/strict";
const agent = process.argv.includes("--agent");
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

const temp = agent ? mkdtempSync(".private-owt-") : null;
const wallet = spawn(
  "probe/target/debug/wallet-probe",
  agent ? ["--agent", temp + "/wallet"] : [endpoint],
  {
    stdio: ["pipe", "pipe", "inherit"],
  },
);
const done = once(wallet, "exit");
const lines = createInterface({ input: wallet.stdout })[Symbol.asyncIterator]();
let token = randomBytes(32).toString("hex");
const config = {
  ...JSON.parse((await lines.next()).value),
  token,
  owner: randomUUID(),
  expires: Date.now() + 600000,
};
const PROBE = JSON.stringify(config);
let options;
let mf,
  url = "https://fixture.invalid/didcomm";
function deploy(PROBE) {
  const dir = mkdtempSync(".private-owt-");
  const file = dir + "/secrets.json";
  try {
    writeFileSync(file, JSON.stringify({ PROBE }), { mode: 0o600 });
    const output = execFileSync(
      "node_modules/.bin/wrangler",
      ["deploy", "-e", "staging", "--name", name, "--secrets-file", file],
      { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
    );
    url = output.match(/https:\/\/[a-z0-9.-]+\.workers\.dev\b/)[0] + "/didcomm";
    console.log(url);
    if (process.env.PROBE_DOMAIN) assert.equal(url, endpoint);
  } finally {
    unlinkSync(file);
    rmdirSync(dir);
  }
}
try {
  if (!remote) {
    const wasm = readdirSync("dist").find((f) => f.endsWith(".wasm"));
    const binding = (exportName) => ({
      type: "durable-object",
      worker: "probe",
      exportName,
    });
    const sqlite = { type: "durable-object", storage: "sqlite" };
    options = {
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
    };
    mf = new Miniflare(options);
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
  async function checkAccess() {
    for (let i = 0; remote && i < 20; i++) {
      if ((await send("{}")).status === 400) break;
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
    assert.equal((await send("{}", "bad")).status, 403);
    assert.equal((await send("{}")).status, 400);
    assert.equal((await send("x".repeat(262145))).status, 413);
  }
  if (!agent) {
    if (remote) deploy(PROBE);
    await checkAccess();
  }
  let previous;
  let count = 0;
  for await (const line of { [Symbol.asyncIterator]: () => lines }) {
    let body = line;
    if (agent) {
      const fixture = JSON.parse(line);
      body = fixture.body;
      const next = JSON.stringify({
        ...config,
        wallet: fixture.wallet,
        publicKey: fixture.publicKey,
        routes: fixture.routes,
      });
      if (previous !== next) {
        previous = next;
        if (remote) {
          token = randomBytes(32).toString("hex");
          deploy(JSON.stringify({ ...JSON.parse(next), token }));
        } else {
          options.workers[0].config.env.PROBE.value = next;
          await mf.setOptions(options);
        }
        await checkAccess();
      }
    }
    const response = await send(body);
    console.log(++count, response.status);
    assert.ok(response.ok);
    wallet.stdin.write(
      (response.status === 202 ? "202" : await response.text()) + "\n",
    );
  }
  assert.equal((await done)[0], 0);
  assert.equal(count, agent ? 15 : 11);
  console.log("wallet probe passed");
} finally {
  wallet.kill();
  await mf?.dispose();
  if (temp) rmSync(temp, { recursive: true, force: true });
}
