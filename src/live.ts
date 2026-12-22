import { Message, resolvers, type Identity } from "./crypto";
import { digest, fresh } from "./security";
import { resolvePeer, routeKey } from "./didpeer";

const pickup = "https://didcomm.org/message-pickup/4.0/";
export const ticketLifetime = 60000;
const handshake = 15000,
  session = 3600000,
  receipt = 60000;
type State = {
  id: string;
  openedIn: string;
  generation: string;
  nonce?: string;
  live: boolean;
  expires: number;
  pending?: string;
  ackBy?: number;
};
interface Queue {
  authorize(controller: string, hash: string, updates: number): string;
  count(did?: string | null, except?: string): number;
  batch(
    did: string | null,
    limit: number,
    except?: string,
  ): { id: string; data: { json: unknown } }[];
  ack(ids: string[], recipient: string | null): void;
  pendingProofs(): string[];
}

function state(ws: WebSocket): State {
  return ws.deserializeAttachment();
}
function deadline(s: State) {
  return Math.min(s.expires, s.ackBy ?? Infinity);
}
function close(ws: WebSocket, code = 1008) {
  if (ws.readyState === 1) ws.close(code, "session ended");
}

// Session identity is kept in SQLite. Hibernation attachments contain only
// short identifiers, deadlines, and one outstanding delivery reference.
export class Live {
  private sql: SqlStorage;
  // Only compare within this socket. The instance identifier never leaves the object.
  private readonly incarnation = crypto.randomUUID();
  constructor(
    private ctx: DurableObjectState,
    private queue: Queue,
    private identity: () => Identity,
  ) {
    this.sql = ctx.storage.sql;
    this.sql
      .exec(`CREATE TABLE IF NOT EXISTS socket_identity(singleton INTEGER PRIMARY KEY, sender TEXT, generation TEXT);
   CREATE TABLE IF NOT EXISTS pushes(id TEXT PRIMARY KEY, session TEXT);
   CREATE TRIGGER IF NOT EXISTS clear_push AFTER DELETE ON queue BEGIN DELETE FROM pushes WHERE id=OLD.id; END;`);
  }
  private binding() {
    return this.sql
      .exec<{ sender: string; generation: string }>(
        "SELECT sender,generation FROM socket_identity WHERE singleton=1 AND NOT EXISTS (SELECT 1 FROM revoked)",
      )
      .toArray()[0];
  }
  issue(sender: string) {
    if (
      !this.sql
        .exec(
          "SELECT 1 FROM account WHERE controller=? AND NOT EXISTS (SELECT 1 FROM revoked)",
          routeKey(sender),
        )
        .toArray().length
    )
      return null;
    this.sql.exec(
      "INSERT OR IGNORE INTO socket_identity VALUES(1,?,?)",
      sender,
      crypto.randomUUID(),
    );
    const binding = this.binding();
    return binding?.sender === sender ? binding.generation : null;
  }
  revoke() {
    this.sql.exec("DELETE FROM socket_identity");
    this.sql.exec("DELETE FROM pushes");
    for (const ws of this.ctx.getWebSockets()) close(ws);
  }
  private sockets() {
    return this.ctx.getWebSockets().filter((ws) => ws.readyState === 1);
  }
  private valid(ws: WebSocket, s: State) {
    return (
      ws.readyState === 1 &&
      deadline(s) > Date.now() &&
      this.binding()?.generation === s.generation
    );
  }
  private schedule() {
    const next = Math.min(...this.sockets().map((ws) => deadline(state(ws))));
    if (Number.isFinite(next)) return this.ctx.storage.setAlarm(next);
    return this.ctx.storage.deleteAlarm();
  }
  async upgrade(generation: string, nonce: string) {
    if (!generation || !nonce || this.binding()?.generation !== generation)
      return new Response(null, { status: 403 });
    if (this.sockets().length >= 3) return new Response(null, { status: 429 });
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({
      id: crypto.randomUUID(),
      generation,
      openedIn: this.incarnation,
      nonce,
      live: false,
      expires: Date.now() + handshake,
    } satisfies State);
    await this.schedule();
    return new Response(null, { status: 101, webSocket: client });
  }
  async alarm() {
    for (const ws of this.sockets()) if (!this.valid(ws, state(ws))) close(ws);
    await this.schedule();
  }
  closed(ws: WebSocket) {
    this.sql.exec("DELETE FROM pushes WHERE session=?", state(ws).id);
    close(ws, 1000);
  }
  // Called in the enqueue transaction. Existing offline rows stay on the pickup path.
  mark(id: string) {
    for (const ws of this.sockets()) {
      const s = state(ws);
      if (s.live && !s.nonce && this.valid(ws, s)) {
        this.sql.exec("INSERT INTO pushes VALUES(?,?)", id, s.id);
        break;
      }
    }
  }
  private async send(
    ws: WebSocket,
    type: string,
    body: object,
    thid?: string,
    attachments?: any[],
  ) {
    const s = state(ws);
    if (!this.valid(ws, s) || s.nonce) return close(ws);
    const me = this.identity(),
      { docs, keys } = resolvers(me);
    const sender = this.binding()!.sender;
    const reply = new Message({
      id: crypto.randomUUID(),
      typ: "application/didcomm-plain+json",
      from: me.did,
      to: [sender],
      type: pickup + type,
      body,
      thid,
      attachments,
    });
    try {
      const [encrypted] = await reply.pack_encrypted(
        sender,
        me.did,
        null,
        docs,
        keys,
        { forward: false },
      );
      const current = state(ws);
      if (
        !this.valid(ws, current) ||
        current.id !== s.id ||
        ws.bufferedAmount > 524288
      )
        return close(ws);
      if (
        !thid &&
        (!current.live ||
          current.pending !== s.pending ||
          !this.sql
            .exec(
              "SELECT 1 FROM pushes WHERE id=? AND session=?",
              s.pending!,
              s.id,
            )
            .toArray().length)
      )
        return;
      ws.send(encrypted);
    } finally {
      reply.free();
    }
  }
  async pump() {
    for (const ws of this.sockets()) {
      const s = state(ws);
      if (!s.live || s.nonce || !this.valid(ws, s)) continue;
      try {
        if (
          s.pending &&
          this.sql
            .exec(
              "SELECT 1 FROM pushes WHERE id=? AND session=?",
              s.pending,
              s.id,
            )
            .toArray().length
        )
          continue;
        const hadPending = !!s.pending;
        delete s.pending;
        delete s.ackBy;
        const row = this.sql
          .exec<{ id: string; payload: string }>(
            "SELECT q.id,q.payload FROM queue q JOIN pushes p ON p.id=q.id WHERE p.session=? ORDER BY q.rowid LIMIT 1",
            s.id,
          )
          .toArray()[0];
        if (!row) {
          ws.serializeAttachment(s);
          if (hadPending) await this.schedule();
          continue;
        }
        this.sql.exec("UPDATE queue SET offered=1 WHERE id=?", row.id);
        s.pending = row.id;
        s.ackBy = Date.now() + receipt;
        ws.serializeAttachment(s);
        await this.schedule();
        await this.send(ws, "delivery", {}, undefined, [
          { id: row.id, data: { json: JSON.parse(row.payload) } },
        ]);
      } catch {
        close(ws, 1011);
      }
    }
  }
  async control(ws: WebSocket, raw: string | ArrayBuffer) {
    try {
      const s = state(ws);
      if (
        !this.valid(ws, s) ||
        typeof raw !== "string" ||
        new TextEncoder().encode(raw).length > 262144
      )
        return close(ws);
      const me = this.identity(),
        { docs, keys } = resolvers(me);
      const [message, meta] = await Message.unpack(raw, docs, keys, {
        unwrap_re_wrapping_forward: false,
      });
      const msg = message.as_value();
      message.free();
      const body = msg.body as Record<string, any>,
        sender = this.binding()?.sender;
      if (
        !sender ||
        !meta.authenticated ||
        !meta.encrypted ||
        !meta.encrypted_to_kids?.includes(me.kid) ||
        msg.from !== sender ||
        msg.to?.length !== 1 ||
        msg.to[0] !== me.did ||
        // Once per socket, in the frame that opens the session
        (s.nonce && msg.return_route !== "all") ||
        !meta.encrypted_from_kid?.startsWith(sender + "#") ||
        !(await resolvePeer(sender))?.keyAgreement.includes(
          meta.encrypted_from_kid,
        ) ||
        !fresh(msg.created_time, msg.expires_time) ||
        !msg.id ||
        msg.id.length > 256 ||
        msg.type.length > 512
      )
        return close(ws);
      const controller = routeKey(sender);
      const hash = await digest(JSON.stringify([controller, msg.type, msg.id]));
      if (
        !this.valid(ws, s) ||
        this.queue.authorize(controller, hash, 0) !== "ok"
      )
        return close(ws);
      if (s.nonce) {
        if (
          body.socket_nonce !== s.nonce ||
          msg.type !== pickup + "live-delivery-change"
        )
          return close(ws);
        delete s.nonce;
        s.expires = Date.now() + session;
      }
      const recipient =
        typeof body.recipient_did === "string"
          ? routeKey(body.recipient_did)
          : null;
      const thread = msg.thid ?? msg.id;
      if (msg.type === pickup + "live-delivery-change") {
        if (typeof body.live_delivery !== "boolean" || recipient !== null)
          return close(ws);
        s.live = body.live_delivery;
        if (s.live) {
          for (const peer of this.sockets())
            if (state(peer).id !== s.id && state(peer).live) close(peer, 1000);
          this.sql.exec("DELETE FROM pushes WHERE session<>?", s.id);
        } else {
          this.sql.exec("DELETE FROM pushes WHERE session=?", s.id);
          delete s.pending;
          delete s.ackBy;
        }
        ws.serializeAttachment(s);
        await this.schedule();
      } else if (msg.type === pickup + "messages-received") {
        const ids = body.message_id_list;
        if (
          !Array.isArray(ids) ||
          ids.length > 100 ||
          ids.some((id) => typeof id !== "string")
        )
          return close(ws);
        this.queue.ack(ids, recipient);
        await this.pump();
        return;
      } else if (msg.type === pickup + "delivery-request") {
        const n = body.message_count_limit ?? body.limit;
        if (!Number.isSafeInteger(n) || n < 1) return close(ws);
        const rows = this.queue.batch(recipient, Math.min(50, n), s.id);
        await this.send(
          ws,
          "delivery",
          recipient ? { recipient_did: body.recipient_did } : {},
          thread,
          rows,
        );
        return;
      } else if (msg.type !== pickup + "status-request") return close(ws);
      const pending = this.queue.pendingProofs();
      await this.send(
        ws,
        "status",
        {
          live_delivery: s.live,
          ...(body.report_resume === true
            ? { socket_resumed: s.openedIn !== this.incarnation }
            : {}),
          message_count: this.queue.count(recipient, s.id),
          ...(pending.length ? { reverify_routes: pending } : {}),
          ...(recipient ? { recipient_did: body.recipient_did } : {}),
        },
        thread,
      );
    } catch {
      close(ws);
    }
  }
}
