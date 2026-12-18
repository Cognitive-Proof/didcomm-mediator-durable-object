import * as glue from "didcomm/index_bg.js";
import binary from "didcomm/index_bg.wasm";
import type * as Library from "didcomm";
import { mediatorDid, resolvePeer, type DidDoc } from "./didpeer";

const runtime = new WebAssembly.Instance(binary, { "./index_bg.js": glue });
glue.__wbg_set_wasm(runtime.exports);
export const Message = (glue as unknown as typeof Library).Message;

export interface Identity {
  did: string;
  kid: string;
  doc: DidDoc;
  secret: JsonWebKey;
}

/** The mediator's identity: its X25519 key (a JWK with `d`) and public endpoint. */
export function identity(secretJson: string, endpoint: string): Identity {
  const secret = JSON.parse(secretJson) as JsonWebKey;
  if (secret.kty !== "OKP" || secret.crv !== "X25519" || !secret.x || !secret.d)
    throw Error("MEDIATOR_KEY must be an X25519 private JWK");
  const did = mediatorDid(secret.x, endpoint);
  const kid = did + "#key-1";
  const { d, ...publicKeyJwk } = secret;
  return {
    did,
    kid,
    secret,
    doc: {
      id: did,
      keyAgreement: [kid],
      authentication: [],
      verificationMethod: [
        { id: kid, type: "JsonWebKey2020", controller: did, publicKeyJwk },
      ],
      service: [
        {
          id: did + "#service",
          type: "DIDCommMessaging",
          serviceEndpoint: { uri: endpoint, accept: ["didcomm/v2"] },
        },
      ],
    },
  };
}

export function resolvers(me: Identity) {
  return {
    docs: {
      async resolve(did: string) {
        if (did === me.did) return me.doc;
        try {
          return await resolvePeer(did);
        } catch {
          return null;
        }
      },
    },
    keys: {
      async get_secret(kid: string) {
        return kid === me.kid
          ? { id: kid, type: "JsonWebKey2020", privateKeyJwk: me.secret }
          : null;
      },
      async find_secrets(ids: string[]) {
        return ids.filter((k) => k === me.kid);
      },
    },
  };
}
