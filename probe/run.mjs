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
  ({ url, token } = JSON.parse(
    readFileSync(process.argv.includes("--isolated") ? ".mediator/phase4.json" : ".mediator/admin.json", "utf8"),
  ));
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
    unsafeInspectDurableObjects: true,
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

const revoke = (invitation, key = token) =>
  fetch(new URL("/admin/revoke", url), {
    method: "POST",
    redirect: "error",
    headers: { authorization: "Bearer " + key, "content-type": "application/json" },
    body: JSON.stringify({ invitation }),
  });
async function run(args) {
  const env = { ...process.env };
  delete env.OWT_LOCAL_MIGRATION;
  if (!remote) env.OWT_LOCAL_MIGRATION = "1";
  const probe = spawn("probe/target/debug/wallet-probe", args, { env, stdio: ["pipe", "pipe", "inherit"] });
  const exit = once(probe, "exit");
  let count = 0;
  for await (const line of createInterface({ input: probe.stdout })) {
    if (!remote && line.startsWith("fixture:")) {
      // Exercise each budget without generating a burst of live traffic.
      const bucket = line.slice(8);
      const gate = await mf.unsafeGetDurableObjectStorage("mediator", "Directory", { name: "admission-v1" });
      const boxes = await Promise.all(
        (await mf.listDurableObjectIds("Mailbox", "mediator")).map((id) =>
          mf.unsafeGetDurableObjectStorage("mediator", "Mailbox", { id }),
        ),
      );
      if (bucket === "expire-tickets") {
        for (const id of await mf.listDurableObjectIds("Directory", "mediator")) {
          const db = await mf.unsafeGetDurableObjectStorage("mediator", "Directory", { id });
          await db.exec("UPDATE tickets SET expires=0");
        }
      } else if (bucket === "expire") {
        for (const db of boxes) await db.exec("UPDATE challenges SET expires=0");
      } else if (bucket === "reset") {
        for (const db of [gate, ...boxes]) await db.exec("DELETE FROM budgets");
      } else {
        if (Date.now() % 60000 > 58000) await new Promise((r) => setTimeout(r, 2100));
        for (const db of bucket === "global" ? [gate] : boxes)
          await db.exec(
            "INSERT OR REPLACE INTO budgets VALUES(?,?,?)",
            bucket,
            Math.floor(Date.now() / 60000),
            9999,
          );
      }
      probe.stdin.write(JSON.stringify({ status: 204 }) + "\n");
      continue;
    }
    if (!remote && (line === "hibernate" || line === "disconnect")) {
      let found = 0;
      for (const id of await mf.listDurableObjectIds("Mailbox", "mediator")) {
        const db = await mf.unsafeGetDurableObjectStorage("mediator", "Mailbox", { id });
        if (!(await db.exec("SELECT 1 FROM socket_identity")).length) continue;
        await mf.unsafeEvictDurableObject("mediator", "Mailbox", {
          id,
          webSockets: line === "hibernate" ? "hibernate" : "close",
        });
        found++;
      }
      assert.equal(found, 1);
      console.log("local: forced " + line);
      probe.stdin.write("ready\n");
      continue;
    }
    if (!remote && line === "simulate-upgrade") {
      let changed = 0;
      for (const id of await mf.listDurableObjectIds("Mailbox", "mediator")) {
        const db = await mf.unsafeGetDurableObjectStorage("mediator", "Mailbox", { id });
        if ((await db.exec("SELECT 1 FROM revoked")).length) continue;
        changed += (await db.exec("DELETE FROM verified RETURNING did")).length;
      }
      assert.equal(changed, 1);
      console.log("local: queued message on a pre-upgrade route");
      probe.stdin.write("ready\n");
      continue;
    }
    const response =
      line === "revoke-fixture-b" && args[0] === "wire" ? await revoke(JSON.parse(args[2]).id) : await post(line);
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
  assert.equal((await revoke("unused", "wrong")).status, 403);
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
  if (process.env.OWT_TAURI_DIR) {
    const invite = await invitation();
    const app = spawn("cargo", ["test", "--offline", "-p", "owt-wallet", "--test", "mediator"], {
      cwd: process.env.OWT_TAURI_DIR,
      stdio: "inherit",
      env: { ...process.env, OWT_TEST_MEDIATOR_INVITATION: invite },
    });
    assert.equal((await once(app, "exit"))[0], 0);
  }
  if (!remote) {
    let status;
    for (let i = 0; i < 361; i++) {
      status = (await post("{}")).status;
      if (status === 429) break;
      assert.equal(status, 400);
    }
    assert.equal(status, 429);
    console.log("local: throttled before decryption");
  }
} finally {
  rmSync(temp, { recursive: true, force: true });
  await mf?.dispose();
}
