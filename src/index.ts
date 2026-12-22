import { Live, ticketLifetime } from "./live";
import { Budgets, policy, digest, fresh, proofNonce } from "./security";
import { DurableObject } from "cloudflare:workers";
import { Message, identity, resolvers, type Identity } from "./crypto";
import { b64url, resolvePeer, routeKey, routesThrough } from "./didpeer";

interface Env {
  /** The mediator's X25519 private key, a JWK (secret). */
  MEDIATOR_KEY: string;
  /** Bearer token for enrollment and account revocation (secret, at least 32 characters). */
  ADMIN_TOKEN: string;
  /** The public DIDComm endpoint, e.g. https://mediator.example.workers.dev/didcomm */
  PUBLIC_URL: string;
  BOX: DurableObjectNamespace<Mailbox>;
  DIR: DurableObjectNamespace<Directory>;
}

const cm = "https://didcomm.org/coordinate-mediation/2.0/";
const pickup = "https://didcomm.org/message-pickup/4.0/";
const ping = "https://didcomm.org/trust-ping/2.0/";
const problem = "https://didcomm.org/report-problem/2.0/problem-report";
const oob = "https://didcomm.org/out-of-band/2.0/invitation";
const media = "application/didcomm-encrypted+json";

export const limits = {
  envelope: 262144, // bytes of one HTTP request
  payload: 196608, // bytes of one queued message
  messages: 100, // queued messages per mailbox
  bytes: 8 << 20, // queued bytes per mailbox
  batch: 50, // messages per delivery
  updates: 20, // keylist updates per message
  retentionDays: 30,
  invitationHours: 72,
};

export async function shard(key: string) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(key),
  );
  return "routes-v1-" + new Uint8Array(hash)[0].toString(16).padStart(2, "0");
}

/** One of 256 shards: routes (DID → mailbox), accounts (controller DID → mailbox) and invitations. */
export class Directory extends DurableObject {
  private sql = this.ctx.storage.sql;
  private budgets = new Budgets(this.sql);
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql
      .exec(`CREATE TABLE IF NOT EXISTS routes(did TEXT PRIMARY KEY, owner TEXT, gen TEXT, active INTEGER);
      CREATE TABLE IF NOT EXISTS accounts(controller TEXT PRIMARY KEY, mailbox TEXT, created INTEGER);
      CREATE TABLE IF NOT EXISTS invites(id TEXT PRIMARY KEY, expires INTEGER, used_by TEXT);
      CREATE TABLE IF NOT EXISTS tickets(hash TEXT PRIMARY KEY, mailbox TEXT, generation TEXT, nonce TEXT, expires INTEGER)`);
  }
  async ticket(
    hash: string,
    mailbox: string,
    generation: string,
    nonce: string,
  ) {
    const expires = Date.now() + ticketLifetime;
    this.sql.exec("DELETE FROM tickets WHERE expires<=?", Date.now());
    this.sql.exec(
      "INSERT INTO tickets VALUES(?,?,?,?,?)",
      hash,
      mailbox,
      generation,
      nonce,
      expires,
    );
    if ((await this.ctx.storage.getAlarm()) === null)
      await this.ctx.storage.setAlarm(expires);
  }
  redeemSocket(hash: string) {
    return this.sql
      .exec<{ mailbox: string; generation: string; nonce: string }>(
        "DELETE FROM tickets WHERE hash=? AND expires>? RETURNING mailbox,generation,nonce",
        hash,
        Date.now(),
      )
      .toArray()[0];
  }
  async alarm() {
    this.sql.exec("DELETE FROM tickets WHERE expires<=?", Date.now());
    const next = this.sql.exec("SELECT min(expires) AS t FROM tickets").one().t;
    if (typeof next === "number") await this.ctx.storage.setAlarm(next);
  }
  admit(ip: string) {
    return this.ctx.storage.transactionSync(() => {
      if (!this.budgets.available("global", policy.global)) return false;
      // Reject a saturated client without consuming another global slot.
      if (!this.budgets.take("ip:" + ip, policy.perIP)) return false;
      return this.budgets.take("global", policy.global);
    });
  }
  invitationOwner(id: string) {
    return this.sql
      .exec<{ used_by: string | null }>(
        "SELECT used_by FROM invites WHERE id=?",
        id,
      )
      .toArray()[0]?.used_by;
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
      ).rowsWritten > 0
    );
  }
  release(did: string, owner: string) {
    return (
      this.sql.exec("DELETE FROM routes WHERE did=? AND owner=?", did, owner)
        .rowsWritten > 0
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
  account(controller: string) {
    return this.sql
      .exec("SELECT mailbox FROM accounts WHERE controller=?", controller)
      .toArray()[0]?.mailbox as string | undefined;
  }
  enroll(controller: string) {
    this.sql.exec(
      "INSERT OR IGNORE INTO accounts VALUES(?,?,?)",
      controller,
      crypto.randomUUID(),
      Date.now(),
    );
    return this.account(controller)!;
  }
  invite(id: string, expires: number) {
    this.sql.exec("INSERT INTO invites VALUES(?,?,NULL)", id, expires);
  }
  /** Use an invitation; repeating it for the same controller is allowed, so a lost reply can be retried. */
  redeem(id: string, controller: string) {
    return (
      this.sql.exec(
        "UPDATE invites SET used_by=? WHERE id=? AND expires>? AND (used_by IS NULL OR used_by=?)",
        controller,
        id,
        Date.now(),
        controller,
      ).rowsWritten > 0
    );
  }
}

/** One account's queue, in its own SQLite database. */
export class Mailbox extends DurableObject<Env> {
  private live: Live;
  private sql = this.ctx.storage.sql;
  private budgets = new Budgets(this.sql);
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql
      .exec(`CREATE TABLE IF NOT EXISTS account(controller TEXT PRIMARY KEY);
      CREATE TABLE IF NOT EXISTS routes(did TEXT PRIMARY KEY, original TEXT, gen TEXT);
      CREATE TABLE IF NOT EXISTS queue(id TEXT PRIMARY KEY, did TEXT, digest TEXT, payload TEXT,
        size INTEGER, created INTEGER, offered INTEGER, UNIQUE(did,digest));
      CREATE TABLE IF NOT EXISTS revoked(id INTEGER PRIMARY KEY, at INTEGER);
      CREATE TABLE IF NOT EXISTS replay(hash TEXT PRIMARY KEY, expires INTEGER);
      CREATE INDEX IF NOT EXISTS replay_expires ON replay(expires);
      CREATE TABLE IF NOT EXISTS challenges(route TEXT PRIMARY KEY, nonce TEXT, expires INTEGER);
      CREATE TABLE IF NOT EXISTS verified(did TEXT PRIMARY KEY, gen TEXT);
      CREATE TABLE IF NOT EXISTS seen(hash TEXT PRIMARY KEY, expires INTEGER);
      CREATE INDEX IF NOT EXISTS seen_expires ON seen(expires)`);
    this.live = new Live(ctx, this, () => me(env));
  }
  socketGeneration(sender: string) {
    return this.live.issue(sender);
  }
  async fetch(req: Request) {
    if (req.headers.get("Upgrade") !== "websocket") return status(400);
    return this.live.upgrade(
      req.headers.get("x-generation") ?? "",
      req.headers.get("x-nonce") ?? "",
    );
  }
  async webSocketMessage(ws: WebSocket, raw: string | ArrayBuffer) {
    if (!this.budgets.take("socket-frames", policy.controls)) {
      ws.close(1008, "rate limit");
      return;
    }
    await this.ctx.blockConcurrencyWhile(() => this.live.control(ws, raw));
  }
  webSocketClose(ws: WebSocket) {
    this.live.closed(ws);
  }
  webSocketError(ws: WebSocket) {
    this.live.closed(ws);
  }
  async alarm() {
    await this.live.alarm();
  }
  private active() {
    return !this.sql.exec("SELECT 1 FROM revoked").toArray().length;
  }
  private guard() {
    if (!this.active()) throw Error("disabled");
  }
  revoke() {
    this.live.revoke();
    this.ctx.storage.transactionSync(() => {
      this.sql.exec("INSERT OR IGNORE INTO revoked VALUES(1,?)", Date.now());
      this.sql.exec("DELETE FROM challenges");
    });
  }
  authorize(controller: string, hash: string, updates: number) {
    return this.ctx.storage.transactionSync(() => {
      if (!this.active()) return "revoked";
      const account = this.sql
        .exec("SELECT controller FROM account")
        .toArray()[0];
      if (account && account.controller !== controller) return "revoked";
      if (!account) this.sql.exec("INSERT INTO account VALUES(?)", controller);
      if (!this.budgets.take("control", policy.controls)) return "limited";
      const now = Date.now();
      this.sql.exec("DELETE FROM replay WHERE expires<=?", now);
      if (
        !this.sql.exec(
          "INSERT OR IGNORE INTO replay VALUES(?,?)",
          hash,
          now + (policy.age + policy.skew + 1) * 1000,
        ).rowsWritten
      )
        return "replay";
      if (
        updates &&
        !this.budgets.take("registration", policy.registrations, updates)
      )
        return "limited";

      return "ok";
    });
  }
  challenge(route: string) {
    this.guard();
    const nonce = crypto.randomUUID();
    this.sql.exec("DELETE FROM challenges WHERE expires<=?", Date.now());
    this.sql.exec(
      "INSERT OR REPLACE INTO challenges VALUES(?,?,?)",
      route,
      nonce,
      Date.now() + policy.challengeMs,
    );
    return nonce;
  }
  consume(route: string, nonce: string) {
    this.guard();
    return (
      this.sql.exec(
        "DELETE FROM challenges WHERE route=? AND nonce=? AND expires>?",
        route,
        nonce,
        Date.now(),
      ).rowsWritten > 0
    );
  }
  verified(did: string, gen: string) {
    this.guard();
    return !!this.sql
      .exec("SELECT 1 FROM verified WHERE did=? AND gen=?", did, gen)
      .toArray().length;
  }
  install(did: string, original: string, gen: string) {
    return this.ctx.storage.transactionSync(() => {
      if (!this.active()) return false;
      this.sql.exec(
        "INSERT OR REPLACE INTO routes VALUES(?,?,?)",
        did,
        original,
        gen,
      );
      this.sql.exec("INSERT OR REPLACE INTO verified VALUES(?,?)", did, gen);
      this.sql.exec("DELETE FROM challenges WHERE route=?", did);
      return true;
    });
  }
  uninstall(did: string) {
    this.ctx.storage.transactionSync(() => {
      this.guard();
      this.sql.exec("DELETE FROM challenges WHERE route=?", did);
      this.sql.exec("DELETE FROM verified WHERE did=?", did);
      this.sql.exec("DELETE FROM routes WHERE did=?", did);
      this.sql.exec("DELETE FROM queue WHERE did=?", did);
    });
  }
  pendingProofs() {
    this.guard();
    return this.sql
      .exec<{ original: string }>(
        `SELECT r.original FROM routes r
      WHERE NOT EXISTS(SELECT 1 FROM verified v WHERE v.did=r.did AND v.gen=r.gen)
      ORDER BY r.rowid LIMIT 4`,
      )
      .toArray()
      .map((r) => r.original);
  }
  routes() {
    this.guard();
    return this.sql
      .exec<{ original: string }>("SELECT original FROM routes ORDER BY rowid")
      .toArray();
  }
  private expire() {
    this.sql.exec(
      "DELETE FROM queue WHERE created<?",
      Date.now() - limits.retentionDays * 86400000,
    );
  }
  /** "ok", "full" or "unknown" (no such route). */
  enqueue(did: string, gen: string, digest: string, payload: string) {
    const result = this.ctx.storage.transactionSync(() => {
      if (
        !this.active() ||
        !this.verified(did, gen) ||
        !this.sql
          .exec("SELECT 1 FROM routes WHERE did=? AND gen=?", did, gen)
          .toArray().length
      )
        return "unknown";
      if (!this.budgets.take("inbound", policy.inbound)) return "full";
      this.sql.exec("DELETE FROM seen WHERE expires<=?", Date.now());
      if (
        this.sql.exec("SELECT 1 FROM seen WHERE hash=?", digest).toArray()
          .length
      )
        return "ok";
      if (
        this.sql
          .exec("SELECT 1 FROM queue WHERE did=? AND digest=?", did, digest)
          .toArray().length
      )
        return "ok";
      this.expire();
      const size = new TextEncoder().encode(payload).length;
      const { n, bytes } = this.sql
        .exec<{ n: number; bytes: number }>(
          "SELECT count(*) AS n, coalesce(sum(size),0) AS bytes FROM queue",
        )
        .one();
      if (n >= limits.messages || bytes + size > limits.bytes) return "full";
      const id = crypto.randomUUID();
      this.sql.exec(
        "INSERT INTO queue VALUES(?,?,?,?,?,?,0)",
        id,
        did,
        digest,
        payload,
        size,
        Date.now(),
      );
      this.sql.exec(
        "INSERT INTO seen VALUES(?,?)",
        digest,
        Date.now() + policy.duplicateMs,
      );
      this.live.mark(id);
      return "ok";
    });
    if (result === "ok") this.ctx.waitUntil(this.live.pump());
    return result;
  }
  count(did?: string | null, except = "") {
    this.guard();
    this.expire();
    return Number(
      this.sql
        .exec(
          "SELECT count(*) AS n FROM queue WHERE did IN (SELECT did FROM verified) AND id NOT IN (SELECT id FROM pushes WHERE session=?) AND (? IS NULL OR did=?)",
          except,
          did ?? null,
          did ?? null,
        )
        .one().n,
    );
  }
  batch(did: string | null, limit: number, except = "") {
    return this.ctx.storage.transactionSync(() => {
      this.guard();
      this.expire();
      const rows = this.sql
        .exec<{ id: string; payload: string }>(
          "SELECT id,payload FROM queue WHERE did IN (SELECT did FROM verified) AND id NOT IN (SELECT id FROM pushes WHERE session=?) AND (? IS NULL OR did=?) ORDER BY rowid LIMIT ?",
          except,
          did,
          did,
          limit,
        )
        .toArray();
      let bytes = 0;
      const bounded = rows.filter(
        (row) =>
          (bytes += new TextEncoder().encode(row.payload).length) <= 524288,
      );
      for (const row of bounded)
        this.sql.exec("UPDATE queue SET offered=1 WHERE id=?", row.id);
      return bounded.map((row) => ({
        id: row.id,
        data: { json: JSON.parse(row.payload) },
      }));
    });
  }
  ack(ids: string[], recipient: string | null) {
    this.ctx.storage.transactionSync(() => {
      this.guard();
      for (const id of ids)
        this.sql.exec(
          "DELETE FROM queue WHERE id=? AND offered=1 AND did IN (SELECT did FROM verified) AND (? IS NULL OR did=?)",
          id,
          recipient,
          recipient,
        );
    });
  }
}

let cached: { key: string; url: string; me: Identity } | undefined;
function me(env: Env) {
  if (cached?.key !== env.MEDIATOR_KEY || cached.url !== env.PUBLIC_URL)
    cached = {
      key: env.MEDIATOR_KEY,
      url: env.PUBLIC_URL,
      me: identity(env.MEDIATOR_KEY, env.PUBLIC_URL),
    };
  return cached.me;
}

const status = (code: number) => new Response(null, { status: code });
const json = (value: unknown, code = 200) =>
  new Response(JSON.stringify(value), {
    status: code,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });
const directory = async (env: Env, key: string) =>
  env.DIR.getByName(await shard(key));

function bearer(req: Request, token: string | undefined) {
  if (!token || token.length < 32) return false;
  const given = new TextEncoder().encode(
    req.headers.get("Authorization") ?? "",
  );
  const expected = new TextEncoder().encode("Bearer " + token);
  return (
    given.length === expected.length &&
    crypto.subtle.timingSafeEqual(given, expected)
  );
}

/** POST /admin/invitations: a single-use mediation invitation. */
async function invitation(req: Request, env: Env) {
  if (!bearer(req, env.ADMIN_TOKEN)) return status(403);
  const options = req.headers
    .get("content-type")
    ?.startsWith("application/json")
    ? ((await req.json()) as { hours?: number; label?: string })
    : {};
  const hours = Math.min(
    Math.max(Number(options.hours) || limits.invitationHours, 1),
    720,
  );
  const expires = Date.now() + hours * 3600000;
  const id = crypto.randomUUID();
  await (await directory(env, "invite:" + id)).invite(id, expires);
  const invitation = {
    type: oob,
    id,
    from: me(env).did,
    body: {
      goal_code: "request-mediate",
      goal:
        typeof options.label === "string"
          ? options.label.slice(0, 100)
          : "Mediator",
      accept: ["didcomm/v2"],
    },
  };
  const url = new URL(env.PUBLIC_URL);
  url.search =
    "_oob=" + b64url(new TextEncoder().encode(JSON.stringify(invitation)));
  return json(
    {
      url: url.toString(),
      invitation,
      expires: new Date(expires).toISOString(),
    },
    201,
  );
}

async function readBody(req: Request) {
  if (!req.headers.get("content-type")?.startsWith(media) || !req.body)
    return 415;
  const bytes = new Uint8Array(limits.envelope);
  let n = 0;
  for await (const part of req.body) {
    if (n + part.length > limits.envelope) return 413;
    bytes.set(part, n);
    n += part.length;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, n));
}

async function revoke(req: Request, env: Env) {
  if (!bearer(req, env.ADMIN_TOKEN)) return status(403);
  const data = await req.json<{ controller?: string; invitation?: string }>();
  let controller: string | undefined | null;
  if (typeof data.invitation === "string" && data.invitation.length === 36) {
    controller = await (
      await directory(env, "invite:" + data.invitation)
    ).invitationOwner(data.invitation);
  } else if (
    typeof data.controller === "string" &&
    data.controller.length <= 16384 &&
    data.controller.startsWith("did:peer:")
  ) {
    controller = routeKey(data.controller);
  } else return status(400);
  if (!controller) return status(404);
  const mailbox = await (await directory(env, controller)).account(controller);
  if (!mailbox) return status(404);
  await env.BOX.getByName(mailbox).revoke();
  return status(204);
}

async function didcomm(req: Request, env: Env) {
  const raw = await readBody(req);
  if (typeof raw === "number") return status(raw);
  if (typeof JSON.parse(raw).ciphertext !== "string") return status(400);
  const mediator = me(env);
  const { docs, keys } = resolvers(mediator);
  const [message, meta] = await Message.unpack(raw, docs, keys, {
    unwrap_re_wrapping_forward: false,
  });
  const msg = message.as_value();
  message.free();
  if (!meta.encrypted || !meta.encrypted_to_kids?.includes(mediator.kid))
    return status(400);
  if (msg.to && !msg.to.includes(mediator.did)) return status(400);
  const body = (msg.body ?? {}) as Record<string, any>;

  // Routing 2.0: queue a message for one of the DIDs we route for. Anyone may send.
  if (msg.type === "https://didcomm.org/routing/2.0/forward") {
    if (typeof body.next !== "string" || msg.attachments?.length !== 1)
      return status(400);
    const data = msg.attachments[0].data as any;
    const inner =
      data?.json ??
      (data?.base64
        ? JSON.parse(atob(data.base64.replace(/-/g, "+").replace(/_/g, "/")))
        : null);
    const destination = routeKey(body.next);
    if (
      typeof inner?.ciphertext !== "string" ||
      !inner.protected ||
      !inner.iv ||
      !inner.tag ||
      !inner.recipients?.some(
        (r: any) =>
          typeof r.header?.kid === "string" &&
          routeKey(r.header.kid) === destination,
      )
    )
      return status(400);
    const route = await (await directory(env, destination)).lookup(destination);
    if (!route) return status(404);
    const payload = JSON.stringify(inner);
    if (new TextEncoder().encode(payload).length > limits.payload)
      return status(413);
    const digest = b64url(
      new Uint8Array(
        await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(
            JSON.stringify([
              destination,
              route.gen,
              inner.protected,
              inner.iv,
              inner.ciphertext,
              inner.tag,
              inner.recipients.map((r: any) => [
                r.header?.kid,
                r.encrypted_key,
              ]),
            ]),
          ),
        ),
      ),
    );
    const queued = await env.BOX.getByName(route.owner).enqueue(
      destination,
      route.gen,
      digest,
      payload,
    );
    return status(queued === "ok" ? 202 : queued === "full" ? 429 : 404);
  }

  // Everything else comes from an account holder, authenticated, and is answered on the same request. So it must ask
  // for that, except a receipt: it has no answer, and Message Pickup 4.0 sends it without return_route.
  const inline = msg.return_route === "all";
  if (
    !meta.authenticated ||
    typeof msg.from !== "string" ||
    !meta.encrypted_from_kid ||
    msg.from.includes("#") ||
    !meta.encrypted_from_kid.startsWith(msg.from + "#") ||
    !(await resolvePeer(msg.from))?.keyAgreement.includes(
      meta.encrypted_from_kid,
    ) ||
    (!inline && msg.type !== pickup + "messages-received")
  )
    return status(403);
  const sender: string = msg.from;
  const controller = routeKey(sender);
  const respond = async (
    type: string,
    replyBody: object,
    attachments?: any[],
  ) => {
    const reply = new Message({
      id: crypto.randomUUID(),
      typ: "application/didcomm-plain+json",
      type,
      from: mediator.did,
      to: [sender],
      thid: msg.thid ?? msg.id,
      body: replyBody,
      attachments,
    });
    try {
      const [encrypted] = await reply.pack_encrypted(
        sender,
        mediator.did,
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
  const report = async (code: string, comment: string) =>
    inline ? respond(problem, { code, comment }) : status(400);

  if (
    !fresh(msg.created_time, msg.expires_time) ||
    !msg.id ||
    msg.id.length > 256 ||
    msg.type.length > 512
  )
    return report(
      "e.p.msg.stale",
      "A fresh timestamp and bounded message ID are required.",
    );
  const accounts = await directory(env, controller);
  let mailbox = await accounts.account(controller);
  if (!mailbox) {
    // Enrollment: the first message answering one of our invitations (its id as the parent thread)
    const invite = typeof msg.pthid === "string" ? msg.pthid : null;
    if (
      msg.type !== ping + "ping" ||
      !invite ||
      invite.length !== 36 ||
      !(await (
        await directory(env, "invite:" + invite)
      ).redeem(invite, controller))
    )
      return report(
        "e.p.req.not-enrolled",
        "This mediator serves enrolled wallets only. Connect with an invitation from its operator; each invitation works once.",
      );
    mailbox = await accounts.enroll(controller);
  }
  const box = env.BOX.getByName(mailbox);
  const hash = await digest(JSON.stringify([controller, msg.type, msg.id]));
  const decision = await box.authorize(
    controller,
    hash,
    msg.type === cm + "keylist-update" && Array.isArray(body.updates)
      ? body.updates.length
      : 0,
  );
  if (decision === "limited") return status(429);
  if (decision === "revoked") return status(403);
  if (decision === "replay")
    return report("e.p.msg.replay", "Use a new message ID.");

  switch (msg.type) {
    case ping + "ping":
      return body.response_requested === false
        ? status(202)
        : respond(ping + "ping-response", {});
    case cm + "mediate-request":
      return respond(cm + "mediate-grant", { routing_did: mediator.did });
    case cm + "keylist-update": {
      const updates = body.updates;
      if (
        !Array.isArray(updates) ||
        !updates.length ||
        updates.length > limits.updates
      )
        return status(400);
      const updated = [];
      for (const update of updates) {
        const did = update?.recipient_did;
        const action = update?.action;
        let result = "client_error";
        if (typeof did === "string" && did.length <= 16384) {
          const key = routeKey(did);
          const dir = await directory(env, key);
          if (action === "add") {
            const doc = await resolvePeer(did).catch(() => null);
            if (doc && !did.includes("#") && routesThrough(doc, mediator.did)) {
              const current = await dir.lookup(key);
              if (
                current?.owner === mailbox &&
                (await box.verified(key, current.gen))
              ) {
                result = "no_change";
              } else if (did !== sender && update.proof === undefined) {
                const challenge = await box.challenge(key);
                updated.push({ recipient_did: did, action, result, challenge });
                continue;
              } else {
                const nonce = await proofNonce(
                  update.proof,
                  did,
                  sender,
                  mediator,
                );
                if (
                  did === sender ||
                  (nonce && (await box.consume(key, nonce)))
                ) {
                  const gen = await dir.reserve(key, mailbox);
                  if (
                    gen &&
                    (await box.install(key, did, gen)) &&
                    (await dir.activate(key, mailbox, gen))
                  )
                    result = "success";
                }
              }
            }
          } else if (action === "remove") {
            result = (await dir.release(key, mailbox))
              ? "success"
              : "no_change";
            await box.uninstall(key);
          }
        }
        updated.push({ recipient_did: did, action, result });
      }
      return respond(cm + "keylist-update-response", { updated });
    }
    case cm + "keylist-query": {
      const routes = await box.routes();
      const offset = Math.max(0, Number(body.paginate?.offset) || 0);
      const limit = Math.min(
        Math.max(1, Number(body.paginate?.limit) || 100),
        100,
      );
      return respond(cm + "keylist", {
        keys: routes
          .slice(offset, offset + limit)
          .map((r) => ({ recipient_did: r.original })),
        pagination: {
          count: Math.min(limit, Math.max(0, routes.length - offset)),
          offset,
          remaining: Math.max(0, routes.length - offset - limit),
        },
      });
    }
  }
  const recipient =
    typeof body.recipient_did === "string"
      ? routeKey(body.recipient_did)
      : null;
  switch (msg.type) {
    case pickup + "messages-received": {
      const ids = body.message_id_list;
      if (
        !Array.isArray(ids) ||
        ids.length > 100 ||
        ids.some((id) => typeof id !== "string")
      )
        return status(400);
      await box.ack(ids, recipient);
      return status(202);
    }
    case pickup + "delivery-request": {
      const limit = body.limit ?? body.message_count_limit;
      if (!Number.isInteger(limit) || limit < 1) return status(400);
      const rows = await box.batch(recipient, Math.min(limit, limits.batch));
      // Also with no messages: Message Pickup 4.0 wants an empty delivery then, not a status
      return respond(
        pickup + "delivery",
        recipient ? { recipient_did: body.recipient_did } : {},
        rows,
      );
    }
    case pickup + "status-request":
      break;
    case pickup + "live-delivery-change": {
      if (body.request_socket === true && body.live_delivery === true) {
        const generation = await box.socketGeneration(sender);
        if (!generation) return status(403);
        const token = b64url(crypto.getRandomValues(new Uint8Array(32)));
        const nonce = crypto.randomUUID(),
          hash = await digest(token);
        await (
          await directory(env, "ticket:" + hash)
        ).ticket(hash, mailbox, generation, nonce);
        return respond(pickup + "status", {
          live_delivery: false,
          message_count: await box.count(),
          socket_ticket: token,
          socket_nonce: nonce,
        });
      }
      break;
    }
    default:
      return report(
        "e.p.msg.unsupported",
        `This mediator does not handle ${String(msg.type).slice(0, 200)}`,
      );
  }
  const pending = await box.pendingProofs();
  return respond(pickup + "status", {
    ...(pending.length ? { reverify_routes: pending } : {}),
    ...(recipient ? { recipient_did: body.recipient_did } : {}),
    message_count: await box.count(recipient),
    live_delivery: false,
  });
}

export default {
  async fetch(req: Request, env: Env) {
    const path = new URL(req.url).pathname;
    try {
      if (
        (req.method === "POST" || req.headers.has("Upgrade")) &&
        (path === "/didcomm" || path.startsWith("/admin/"))
      ) {
        const ip = req.headers.get("CF-Connecting-IP") ?? "local";
        // Keep administrative revocation available if public traffic fills its own budget.
        const gate =
          path === "/didcomm" ? "admission-v1" : "admin-admission-v1";
        if (!(await env.DIR.getByName(gate).admit(await digest(ip))))
          return new Response(null, {
            status: 429,
            headers: {
              "retry-after": String(60 - (Math.floor(Date.now() / 1000) % 60)),
            },
          });
      }
      if (path === "/didcomm" && req.method === "POST")
        return await didcomm(req, env);
      if (path === "/admin/revoke" && req.method === "POST")
        return await revoke(req, env);
      if (path === "/admin/invitations" && req.method === "POST")
        return await invitation(req, env);
      if (
        path === "/didcomm" &&
        req.method === "GET" &&
        req.headers.get("Upgrade")?.toLowerCase() === "websocket"
      ) {
        const token = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(
          req.headers.get("Authorization") ?? "",
        )?.[1];
        if (!token || new URL(req.url).search) return status(403);
        const hash = await digest(token);
        const binding = await (
          await directory(env, "ticket:" + hash)
        ).redeemSocket(hash);
        if (!binding) return status(403);
        return env.BOX.getByName(binding.mailbox).fetch(
          "https://mailbox.internal/",
          {
            headers: {
              Upgrade: "websocket",
              "x-generation": binding.generation,
              "x-nonce": binding.nonce,
            },
          },
        );
      }
      if (path === "/didcomm" && req.method === "GET")
        return json({ did: me(env).did });
      return status(404);
    } catch {
      return status(400);
    }
  },
};
