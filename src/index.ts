import { DurableObject } from "cloudflare:workers";
import { Message, resolvers } from "./crypto";

interface Env {
  PROBE: string;
  BOX: DurableObjectNamespace<Mailbox>;
  DIR: DurableObjectNamespace<Directory>;
}
const cm = "https://didcomm.org/coordinate-mediation/2.0/";
const pickup = "https://didcomm.org/message-pickup/4.0/";
const media = "application/didcomm-encrypted+json";
const cap = 262144;
export async function shard(did: string) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(did),
  );
  return "routes-v1-" + new Uint8Array(hash)[0].toString(16).padStart(2, "0");
}

export class Directory extends DurableObject {
  private sql = this.ctx.storage.sql;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS routes(did TEXT PRIMARY KEY, owner TEXT, gen TEXT, active INTEGER)",
    );
  }
  reserve(did: string, owner: string) {
    return this.ctx.storage.transactionSync(() => {
      this.sql.exec(
        "INSERT OR IGNORE INTO routes VALUES(?,?,?,0)",
        did,
        owner,
        crypto.randomUUID(),
      );
      return this.sql
        .exec("SELECT gen FROM routes WHERE did=? AND owner=?", did, owner)
        .toArray()[0]?.gen as string | undefined;
    });
  }
  activate(did: string, owner: string, gen: string) {
    return (
      this.sql.exec(
        "UPDATE routes SET active=1 WHERE did=? AND owner=? AND gen=?",
        did,
        owner,
        gen,
      ).rowsWritten === 1
    );
  }
  lookup(did: string) {
    return this.sql
      .exec<{ owner: string; gen: string }>(
        "SELECT owner,gen FROM routes WHERE did=? AND active=1",
        did,
      )
      .toArray()[0];
  }
}

export class Mailbox extends DurableObject {
  private sql = this.ctx.storage.sql;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql
      .exec(`CREATE TABLE IF NOT EXISTS account(controller TEXT PRIMARY KEY);
   CREATE TABLE IF NOT EXISTS routes(did TEXT PRIMARY KEY, gen TEXT);
   CREATE TABLE IF NOT EXISTS queue(id TEXT PRIMARY KEY, did TEXT, digest TEXT, payload TEXT, offered INTEGER, UNIQUE(did,digest))`);
  }
  grant(controller: string) {
    this.sql.exec("INSERT OR IGNORE INTO account VALUES(?)", controller);
  }
  authorized(controller: string) {
    return !!this.sql
      .exec("SELECT 1 FROM account WHERE controller=?", controller)
      .toArray().length;
  }
  install(controller: string, did: string, gen: string) {
    if (!this.authorized(controller)) throw Error();
    this.sql.exec("INSERT OR IGNORE INTO routes VALUES(?,?)", did, gen);
    return !!this.sql
      .exec("SELECT 1 FROM routes WHERE did=? AND gen=?", did, gen)
      .toArray().length;
  }
  enqueue(
    controller: string,
    did: string,
    gen: string,
    digest: string,
    payload: string,
  ) {
    return this.ctx.storage.transactionSync(() => {
      if (
        !this.authorized(controller) ||
        !this.sql
          .exec("SELECT 1 FROM routes WHERE did=? AND gen=?", did, gen)
          .toArray().length
      )
        return false;
      if (
        this.sql
          .exec("SELECT 1 FROM queue WHERE did=? AND digest=?", did, digest)
          .toArray().length
      )
        return true;
      if (this.count() >= 20 || new TextEncoder().encode(payload).length > 8192)
        return false;
      this.sql.exec(
        "INSERT INTO queue VALUES(?,?,?,?,0)",
        crypto.randomUUID(),
        did,
        digest,
        payload,
      );
      return true;
    });
  }
  count(did?: string) {
    return Number(
      this.sql
        .exec(
          "SELECT count(*) AS n FROM queue WHERE (? IS NULL OR did=?)",
          did ?? null,
          did ?? null,
        )
        .one().n,
    );
  }
  batch(did: string | null, limit: number) {
    return this.ctx.storage.transactionSync(() => {
      const rows = this.sql
        .exec<{ id: string; payload: string }>(
          "SELECT id,payload FROM queue WHERE (? IS NULL OR did=?) ORDER BY rowid LIMIT ?",
          did,
          did,
          limit,
        )
        .toArray();
      for (const row of rows)
        this.sql.exec("UPDATE queue SET offered=1 WHERE id=?", row.id);
      return rows.map((row) => ({
        id: row.id,
        data: { json: JSON.parse(row.payload) },
      }));
    });
  }
  ack(did: string | null, ids: string[]) {
    this.ctx.storage.transactionSync(() => {
      for (const id of ids)
        this.sql.exec(
          "DELETE FROM queue WHERE (? IS NULL OR did=?) AND id=? AND offered=1",
          did,
          did,
          id,
        );
    });
  }
}

async function handle(req: Request, env: Env) {
  const fail = (status = 400) => new Response(null, { status });
  if (
    !env.PROBE ||
    req.method !== "POST" ||
    new URL(req.url).pathname !== "/didcomm"
  )
    return fail(404);
  const config = JSON.parse(env.PROBE);
  const { wallet, mediator, token, owner, expires } = config;
  const auth = new TextEncoder().encode(req.headers.get("Authorization") ?? "");
  const expected = new TextEncoder().encode("Bearer " + token);
  if (
    !token ||
    !(Date.now() < expires) ||
    auth.length !== expected.length ||
    !crypto.subtle.timingSafeEqual(auth, expected)
  )
    return fail(403);
  if (req.headers.get("content-type") !== media || !req.body) return fail(415);
  const bytes = new Uint8Array(cap);
  let n = 0;
  for await (const part of req.body) {
    if (n + part.length > cap) return fail(413);
    bytes.set(part, n);
    n += part.length;
  }
  const raw = new TextDecoder("utf-8", { fatal: true }).decode(
    bytes.subarray(0, n),
  );
  if (typeof JSON.parse(raw).ciphertext !== "string") return fail();
  const { docs, keys } = resolvers(config);
  const [message, meta] = await Message.unpack(raw, docs, keys, {
    unwrap_re_wrapping_forward: false,
  });
  const msg = message.as_value();
  message.free();
  if (
    !meta.encrypted ||
    !meta.encrypted_to_kids?.includes(mediator + "#key-2") ||
    msg.to?.length !== 1 ||
    msg.to[0] !== mediator
  )
    return fail();
  const box = env.BOX.getByName(owner);
  // Additional routes must be explicitly bound by the enrollment fixture.
  const bound = (did: unknown): did is string =>
    typeof did === "string" &&
    (did === wallet || config.routes?.includes(did) === true);
  const directory = async (did: string) => env.DIR.getByName(await shard(did));
  const body = msg.body as Record<string, any>;
  if (msg.type === "https://didcomm.org/routing/2.0/forward") {
    const destination = body.next;
    if (!bound(destination) || msg.attachments?.length !== 1) return fail();
    const inner = (msg.attachments[0].data as any).json;
    if (
      !inner?.ciphertext ||
      !inner.protected ||
      !inner.iv ||
      !inner.tag ||
      !inner.recipients?.some(
        (r: any) => r.header?.kid === destination + "#key-2",
      )
    )
      return fail();
    const route = await (await directory(destination)).lookup(destination);
    if (!route || route.owner !== owner) return fail(404);
    const payload = JSON.stringify(inner);
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(payload),
    );
    return fail(
      (await box.enqueue(
        wallet,
        destination,
        route.gen,
        btoa(String.fromCharCode(...new Uint8Array(digest))),
        payload,
      ))
        ? 202
        : 429,
    );
  }
  if (
    !meta.authenticated ||
    meta.encrypted_from_kid !== wallet + "#key-2" ||
    msg.from !== wallet ||
    msg.return_route !== "all"
  )
    return fail(403);
  const respond = async (type: string, body: object, attachments?: any[]) => {
    const reply = new Message({
      id: crypto.randomUUID(),
      typ: "application/didcomm-plain+json",
      type,
      from: mediator,
      to: [wallet],
      thid: msg.id,
      body,
      attachments,
    });
    try {
      const [encrypted] = await reply.pack_encrypted(
        wallet,
        mediator,
        null,
        docs,
        keys,
        { forward: false },
      );
      return new Response(encrypted, {
        headers: { "content-type": media, "cache-control": "no-store" },
      });
    } finally {
      reply.free();
    }
  };
  if (msg.type === "https://didcomm.org/trust-ping/2.0/ping")
    return body.response_requested === false
      ? fail(202)
      : respond("https://didcomm.org/trust-ping/2.0/ping-response", {});
  if (msg.type === cm + "mediate-request") {
    await box.grant(wallet);
    return respond(cm + "mediate-grant", { routing_did: mediator });
  }
  if (!(await box.authorized(wallet))) return fail(403);
  if (msg.type === cm + "keylist-update") {
    if (body.updates?.length !== 1) return fail();
    const [u] = body.updates;
    let result = "client_error";
    if (u.action === "add" && bound(u.recipient_did)) {
      const did = u.recipient_did;
      const dir = await directory(did);
      const gen = await dir.reserve(did, owner);
      if (
        gen &&
        (await box.install(wallet, did, gen)) &&
        (await dir.activate(did, owner, gen))
      )
        result = "success";
    }
    return respond(cm + "keylist-update-response", {
      updated: [{ recipient_did: u.recipient_did, action: u.action, result }],
    });
  }
  if (body.recipient_did !== undefined && !bound(body.recipient_did))
    return fail(403);
  if (msg.type === pickup + "messages-received") {
    const ids = body.message_id_list;
    if (
      !Array.isArray(ids) ||
      ids.length > 20 ||
      ids.some((id) => typeof id !== "string")
    )
      return fail();
    await box.ack(body.recipient_did ?? null, ids);
    return fail(202);
  }
  if (msg.type === pickup + "delivery-request") {
    const limit = body.message_count_limit;
    if (
      !Number.isInteger(limit) ||
      limit < 1 ||
      limit > 20 ||
      body.limit !== limit
    )
      return fail();
    const rows = await box.batch(body.recipient_did ?? null, limit);
    if (rows.length) return respond(pickup + "delivery", {}, rows);
  } else if (
    msg.type !== pickup + "status-request" &&
    msg.type !== pickup + "live-delivery-change"
  )
    return fail();
  return respond(pickup + "status", {
    message_count: await box.count(body.recipient_did),
    live_delivery: false,
  });
}
export default {
  async fetch(req: Request, env: Env) {
    try {
      return await handle(req, env);
    } catch {
      return new Response(null, { status: 400 });
    }
  },
};
