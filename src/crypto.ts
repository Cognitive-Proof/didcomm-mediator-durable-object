import * as glue from "didcomm/index_bg.js";
import binary from "didcomm/index_bg.wasm";
import type * as Library from "didcomm";

const runtime = new WebAssembly.Instance(binary, { "./index_bg.js": glue });
glue.__wbg_set_wasm(runtime.exports);
export const Message = (glue as unknown as typeof Library).Message;

export function resolvers(config: {
  wallet: string;
  mediator: string;
  publicKey: JsonWebKey;
  secret: JsonWebKey;
}) {
  const { wallet, mediator, publicKey, secret } = config;
  const id = mediator + "#key-2";
  const type = "JsonWebKey2020" as const;
  const { d, ...pub } = secret;
  return {
    docs: {
      async resolve(did: string) {
        if (did !== wallet && did !== mediator) return null;
        const kid = did + "#key-2";
        return {
          id: did,
          keyAgreement: [kid],
          authentication: [],
          service: [],
          verificationMethod: [
            {
              id: kid,
              controller: did,
              type,
              publicKeyJwk: did === wallet ? publicKey : pub,
            },
          ],
        };
      },
    },
    keys: {
      async get_secret(kid: string) {
        return kid === id ? { id, type, privateKeyJwk: secret } : null;
      },
      async find_secrets(ids: string[]) {
        return ids.filter((k) => k === id);
      },
    },
  };
}
