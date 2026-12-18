import { Message, resolvers, type Identity } from "./crypto";
import { resolvePeer } from "./didpeer";

export const policy = {
  perIP: 180,
  global: 1800,
  controls: 120,
  inbound: 120,
  registrations: 40,
  skew: 60,
  age: 300,
  challengeMs: 60000,
  duplicateMs: 300000,
};

// Fixed windows with synchronous SQLite operations inside the owning object's transaction.
export class Budgets {
  constructor(private sql: SqlStorage) {
    sql.exec(
      "CREATE TABLE IF NOT EXISTS budgets(bucket TEXT PRIMARY KEY, minute INTEGER, used INTEGER)",
    );
    sql.exec("CREATE INDEX IF NOT EXISTS budget_minute ON budgets(minute)");
  }
  available(bucket: string, limit: number) {
    return !this.sql
      .exec(
        "SELECT 1 FROM budgets WHERE bucket=? AND minute=? AND used>=?",
        bucket,
        Math.floor(Date.now() / 60000),
        limit,
      )
      .toArray().length;
  }
  take(bucket: string, limit: number, cost = 1) {
    const minute = Math.floor(Date.now() / 60000);
    this.sql.exec("DELETE FROM budgets WHERE minute<?", minute);
    if (cost > limit) return false;
    return (
      this.sql.exec(
        `INSERT INTO budgets VALUES(?,?,?)
      ON CONFLICT(bucket) DO UPDATE SET used=used+excluded.used
      WHERE used+excluded.used<=?`,
        bucket,
        minute,
        cost,
        limit,
      ).rowsWritten > 0
    );
  }
}

export async function digest(value: string) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value),
  );
  return btoa(String.fromCharCode(...new Uint8Array(hash)));
}

export function fresh(created: unknown, expires: unknown) {
  const now = Math.floor(Date.now() / 1000);
  return (
    typeof created === "number" &&
    Number.isSafeInteger(created) &&
    created >= now - policy.age &&
    created <= now + policy.skew &&
    (expires === undefined ||
      (typeof expires === "number" &&
        Number.isSafeInteger(expires) &&
        expires > now &&
        expires > created))
  );
}

// Private extension: only a nested authcrypt message made by the route key
// for this mediator and this controller can redeem the server's challenge.
export async function proofNonce(
  proof: unknown,
  route: string,
  controller: string,
  me: Identity,
) {
  if (!proof || typeof proof !== "object" || !("ciphertext" in proof))
    return null;
  try {
    const { docs, keys } = resolvers(me);
    const [message, meta] = await Message.unpack(
      JSON.stringify(proof),
      docs,
      keys,
      { unwrap_re_wrapping_forward: false },
    );
    const msg = message.as_value();
    message.free();
    const body = msg.body as Record<string, unknown>;
    if (
      !meta.encrypted ||
      !meta.authenticated ||
      !meta.encrypted_to_kids?.includes(me.kid) ||
      !meta.encrypted_from_kid?.startsWith(route + "#") ||
      !(await resolvePeer(route))?.keyAgreement.includes(
        meta.encrypted_from_kid,
      ) ||
      msg.from !== route ||
      msg.to?.length !== 1 ||
      msg.to[0] !== me.did ||
      msg.type !== "https://cognitive-proof.org/route-proof/1.0/add" ||
      !fresh(msg.created_time, msg.expires_time) ||
      body.controller !== controller ||
      typeof body.nonce !== "string" ||
      body.nonce.length !== 36
    )
      return null;
    return body.nonce;
  } catch {
    return null;
  }
}
