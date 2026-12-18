// Operate the mediator.
//
//   node scripts/mediator.mjs dev                 run it locally (wrangler dev) on http://127.0.0.1:8787
//   MEDIATOR_DOMAIN=<you>.workers.dev node scripts/mediator.mjs deploy
//                                                 deploy owt-mediator; the first deploy makes its key and admin token
//   node scripts/mediator.mjs invite [--dev] [--hours N] [--label TEXT]
//                                                 a single-use invitation URL for a wallet's Settings → Mediator
//
// The admin token is kept in .mediator/admin.json (dev: .mediator/dev.json), mode 0600, never printed. The
// mediator's private key goes to Cloudflare as a secret and is not kept here: losing it means a new mediator DID,
// and wallets connect again.
import { execFileSync, spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync, rmSync, mkdtempSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const [command, ...args] = process.argv.slice(2);
const option = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const wrangler = "node_modules/.bin/wrangler";
const save = (file, value) => {
  mkdirSync(".mediator", { recursive: true, mode: 0o700 });
  writeFileSync(file, JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
};
const newKey = () => JSON.stringify(generateKeyPairSync("x25519").privateKey.export({ format: "jwk" }));
const newToken = () => randomBytes(32).toString("base64url");

if (command === "dev") {
  const port = Number(option("--port") ?? 8787);
  const url = `http://127.0.0.1:${port}/didcomm`;
  if (!existsSync(".dev.vars")) {
    writeFileSync(".dev.vars", `MEDIATOR_KEY='${newKey()}'\nADMIN_TOKEN='${newToken()}'\n`, { mode: 0o600 });
  }
  const token = /ADMIN_TOKEN='([^']+)'/.exec(readFileSync(".dev.vars", "utf8"))[1];
  save(".mediator/dev.json", { url, token });
  const child = spawn(
    wrangler,
    ["dev", "-e", "mediator", "--ip", "127.0.0.1", "--port", String(port), "--var", `PUBLIC_URL:${url}`],
    { stdio: "inherit" },
  );
  child.on("exit", (code) => process.exit(code ?? 0));
} else if (command === "deploy") {
  const isolated = args.includes("--isolated");
  const file = isolated ? ".mediator/phase4.json" : ".mediator/admin.json";
  const known = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : null;
  const domain = process.env.MEDIATOR_DOMAIN;
  const name = isolated ? known?.name ?? "owt-phase4-" + randomBytes(6).toString("hex") : "owt-mediator";
  if (isolated && !/^owt-phase4-[0-9a-f]{12}$/.test(name)) throw Error("invalid isolated Worker name");
  const url = domain ? `https://${name}.${domain}/didcomm` : known?.url;
  if (!url || !url.startsWith("https://" + name + ".") || !/^https:\/\/(?:owt-mediator|owt-phase4-[0-9a-f]{12})\.[a-z0-9-]+\.workers\.dev\/didcomm$/.test(url))
    throw Error("set MEDIATOR_DOMAIN to your workers.dev subdomain, e.g. MEDIATOR_DOMAIN=you.workers.dev");
  const deploy = ["deploy", "-e", "mediator", "--name", name, "--var", `PUBLIC_URL:${url}`];
  if (known) {
    execFileSync(wrangler, deploy, { stdio: "inherit" });
    if (known.url !== url) save(file, { ...known, url });
  } else {
    const token = newToken();
    const dir = mkdtempSync(join(tmpdir(), "owt-mediator-"));
    try {
      const secrets = join(dir, "secrets.json");
      writeFileSync(secrets, JSON.stringify({ MEDIATOR_KEY: newKey(), ADMIN_TOKEN: token }), { mode: 0o600 });
      execFileSync(wrangler, [...deploy, "--secrets-file", secrets], { stdio: "inherit" });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    save(file, { url, token, name });
  }
  if (isolated) console.log(`Isolated mediator at ${url}`);
  else console.log(`Mediator at ${url}. Mint a wallet invitation with: npm run invite`);
} else if (command === "revoke") {
  // Accept sensitive identifiers on stdin, never in shell arguments.
  const { url, token } = JSON.parse(readFileSync(args.includes("--dev") ? ".mediator/dev.json" : ".mediator/admin.json", "utf8"));
  const target = readFileSync(0,"utf8").trim();
  if (!target.startsWith("did:peer:") && !/^[0-9a-f-]{36}$/.test(target))
    throw Error("expected the original invitation ID or the controller DID on stdin");
  const response = await fetch(new URL("/admin/revoke", url), {
    method: "POST", redirect: "error",
    headers: { authorization: "Bearer " + token, "content-type": "application/json" },
    body: JSON.stringify(target.startsWith("did:") ? { controller: target } : { invitation: target }),
  });
  if(response.status!==204)throw Error("Revocation failed with HTTP "+response.status);
  console.log("Account frozen.");
} else if (command === "invite") {
  const file = args.includes("--dev") ? ".mediator/dev.json" : ".mediator/admin.json";
  if (!existsSync(file)) throw Error(`no ${file}: run ${args.includes("--dev") ? "dev" : "deploy"} first`);
  const { url, token } = JSON.parse(readFileSync(file, "utf8"));
  const response = await fetch(new URL("/admin/invitations", url), {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ hours: Number(option("--hours") ?? 72), label: option("--label") }),
  });
  if (response.status !== 201) throw Error(`the mediator answered HTTP ${response.status}`);
  const { url: link, expires } = await response.json();
  console.error(`Single use, until ${expires}. Paste into the wallet: Settings → Mediator.`);
  console.log(link);
} else {
  console.error("usage: node scripts/mediator.mjs dev | deploy | invite [--dev] | revoke [--dev]");
  process.exit(1);
}
