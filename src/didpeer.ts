// did:peer method 2 and method 4 (long form), resolved to DID documents with
// JWK keys, as the DIDComm library expects. Matches the encoding of
// owt-didcomm (multibase base58btc, multicodec varints, sha2-256 multihash).

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const X25519 = 0xec;
const ED25519 = 0xed;
const JSON_CODEC = 0x0200;

export function base58Encode(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits: number[] = [];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  return (
    "1".repeat(zeros) +
    digits
      .reverse()
      .map((d) => B58[d])
      .join("")
  );
}

export function base58Decode(text: string): Uint8Array {
  let zeros = 0;
  while (zeros < text.length && text[zeros] === "1") zeros++;
  const bytes: number[] = [];
  for (let i = zeros; i < text.length; i++) {
    let carry = B58.indexOf(text[i]);
    if (carry < 0) throw Error("invalid base58");
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  return new Uint8Array([...new Array(zeros).fill(0), ...bytes.reverse()]);
}

const multibaseDecode = (text: string) => {
  if (!text.startsWith("z")) throw Error("unsupported multibase");
  return base58Decode(text.slice(1));
};

function varint(code: number): number[] {
  const out: number[] = [];
  while (code >= 0x80) {
    out.push((code & 0x7f) | 0x80);
    code >>>= 7;
  }
  out.push(code);
  return out;
}

function unvarint(bytes: Uint8Array): [number, Uint8Array] {
  let code = 0;
  for (let i = 0, shift = 0; i < 4 && i < bytes.length; i++, shift += 7) {
    code |= (bytes[i] & 0x7f) << shift;
    if (!(bytes[i] & 0x80)) return [code, bytes.subarray(i + 1)];
  }
  throw Error("invalid varint");
}

export function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function unb64url(text: string): Uint8Array {
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** A multicodec key (multibase) as an OKP JWK. */
function multikeyJwk(multibase: string): JsonWebKey {
  const [code, key] = unvarint(multibaseDecode(multibase));
  if (key.length !== 32) throw Error("unexpected key length");
  if (code === X25519) return { kty: "OKP", crv: "X25519", x: b64url(key) };
  if (code === ED25519) return { kty: "OKP", crv: "Ed25519", x: b64url(key) };
  throw Error("unsupported key type");
}

export function x25519Multibase(x: string): string {
  return (
    "z" + base58Encode(new Uint8Array([...varint(X25519), ...unb64url(x)]))
  );
}

export interface VerificationMethod {
  id: string;
  type: "JsonWebKey2020";
  controller: string;
  publicKeyJwk: JsonWebKey;
}
export interface Service {
  id: string;
  type: string;
  serviceEndpoint: unknown;
}
export interface DidDoc {
  id: string;
  keyAgreement: string[];
  authentication: string[];
  verificationMethod: VerificationMethod[];
  service: Service[];
}

const absolute = (did: string, id: string) =>
  id.startsWith("#") ? did + id : id;

function methodJwk(vm: any): JsonWebKey {
  if (vm.publicKeyJwk) return vm.publicKeyJwk;
  if (vm.publicKeyMultibase) return multikeyJwk(vm.publicKeyMultibase);
  if (vm.publicKeyBase58) {
    const crv = /X25519/.test(vm.type)
      ? "X25519"
      : /Ed25519/.test(vm.type)
        ? "Ed25519"
        : null;
    if (crv)
      return { kty: "OKP", crv, x: b64url(base58Decode(vm.publicKeyBase58)) };
  }
  throw Error("unsupported verification method");
}

/** A DID document from the input document of a did:peer:4. */
function fromInputDoc(did: string, input: any): DidDoc {
  const methods: VerificationMethod[] = [];
  const refs = (purpose: unknown) =>
    (Array.isArray(purpose) ? purpose : []).map((entry: any) => {
      if (typeof entry === "string") return absolute(did, entry);
      const id = absolute(did, entry.id);
      methods.push({
        id,
        type: "JsonWebKey2020",
        controller: did,
        publicKeyJwk: methodJwk(entry),
      });
      return id;
    });
  for (const vm of Array.isArray(input.verificationMethod)
    ? input.verificationMethod
    : [])
    methods.push({
      id: absolute(did, vm.id),
      type: "JsonWebKey2020",
      controller: did,
      publicKeyJwk: methodJwk(vm),
    });
  const keyAgreement = refs(input.keyAgreement);
  const authentication = refs(input.authentication);
  const service = (Array.isArray(input.service) ? input.service : []).map(
    (s: any) => ({ ...s, id: absolute(did, s.id ?? "#service") }),
  );
  return {
    id: did,
    keyAgreement,
    authentication,
    verificationMethod: methods,
    service,
  };
}

async function sha256Multibase(text: string): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
  );
  return "z" + base58Encode(new Uint8Array([0x12, 32, ...digest]));
}

/** The short form of a did:peer:4, or the DID itself: the key under which routes are kept. */
export function routeKey(did: string): string {
  const match = /^did:peer:4(z[1-9A-HJ-NP-Za-km-z]{46})(:|#|$)/.exec(did);
  return match ? "did:peer:4" + match[1] : did.split("#")[0];
}

const SERVICE_ABBREVIATIONS: Record<string, string> = {
  t: "type",
  s: "serviceEndpoint",
  r: "routingKeys",
  a: "accept",
};
function expandService(value: any): any {
  if (Array.isArray(value)) return value.map(expandService);
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => {
        const key = SERVICE_ABBREVIATIONS[k] ?? k;
        return [
          key,
          key === "type" && v === "dm" ? "DIDCommMessaging" : expandService(v),
        ];
      }),
    );
  return value;
}

function resolvePeer2(did: string): DidDoc {
  const doc: DidDoc = {
    id: did,
    keyAgreement: [],
    authentication: [],
    verificationMethod: [],
    service: [],
  };
  let index = 0;
  for (const element of did.slice("did:peer:2".length).split(".")) {
    if (!element) continue;
    const purpose = element[0];
    const value = element.slice(1);
    if (purpose === "S") {
      const service = expandService(
        JSON.parse(new TextDecoder().decode(unb64url(value))),
      );
      const n = doc.service.length;
      doc.service.push({
        ...service,
        id: absolute(did, service.id ?? (n ? `#service-${n}` : "#service")),
      });
    } else if ("EVAID".includes(purpose)) {
      const id = `${did}#key-${++index}`;
      doc.verificationMethod.push({
        id,
        type: "JsonWebKey2020",
        controller: did,
        publicKeyJwk: multikeyJwk(value),
      });
      if (purpose === "E") doc.keyAgreement.push(id);
      if (purpose === "V") doc.authentication.push(id);
    } else throw Error("unknown did:peer:2 purpose");
  }
  return doc;
}

async function resolvePeer4(did: string): Promise<DidDoc | null> {
  const match =
    /^did:peer:4(z[1-9A-HJ-NP-Za-km-z]{46}):(z[1-9A-HJ-NP-Za-km-z]+)$/.exec(
      did,
    );
  if (!match) return null; // the short form resolves only from the long form
  if ((await sha256Multibase(match[2])) !== match[1])
    throw Error("did:peer:4 hash mismatch");
  const [code, json] = unvarint(multibaseDecode(match[2]));
  if (code !== JSON_CODEC) throw Error("did:peer:4 document is not JSON");
  return fromInputDoc(did, JSON.parse(new TextDecoder().decode(json)));
}

/** Resolve a did:peer:2 or a long form did:peer:4; null for anything else. */
export async function resolvePeer(did: string): Promise<DidDoc | null> {
  if (did.length > 16384) return null;
  if (did.startsWith("did:peer:2")) return resolvePeer2(did);
  if (did.startsWith("did:peer:4")) return resolvePeer4(did);
  return null;
}

/** Whether the DIDComm services of `doc` deliver through `mediator`. */
export function routesThrough(doc: DidDoc, mediator: string): boolean {
  const isMediator = (value: unknown) =>
    typeof value === "string" && routeKey(value) === routeKey(mediator);
  return doc.service.some((service) => {
    if (service.type !== "DIDCommMessaging") return false;
    const endpoints = Array.isArray(service.serviceEndpoint)
      ? service.serviceEndpoint
      : [service.serviceEndpoint];
    return endpoints.some((endpoint: any) => {
      const uri = typeof endpoint === "string" ? endpoint : endpoint?.uri;
      const routing =
        (typeof endpoint === "object" && endpoint?.routingKeys) ||
        (service as any).routingKeys ||
        [];
      return (
        isMediator(uri) || (Array.isArray(routing) && routing.some(isMediator))
      );
    });
  });
}

/** The did:peer:2 of the mediator: its X25519 key and its endpoint. */
export function mediatorDid(x: string, endpoint: string): string {
  const service = { t: "dm", s: { uri: endpoint, a: ["didcomm/v2"] } };
  return (
    "did:peer:2.E" +
    x25519Multibase(x) +
    ".S" +
    b64url(new TextEncoder().encode(JSON.stringify(service)))
  );
}
