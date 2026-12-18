# DIDComm mediator on Cloudflare Durable Objects

A DIDComm v2 mediator as a TypeScript Worker, queueing encrypted messages in SQLite-backed Durable Objects for
HTTPS pickup. Its first client is the wallet in
[Cognitive-Proof/didcomm-tauri-wallet](https://github.com/Cognitive-Proof/didcomm-tauri-wallet): the desktop app
connects to it directly from an invitation (Settings → Mediator).

Protocols: Coordinate Mediation 2.0 (mediate-request/grant, keylist-update add/remove, keylist-query), Routing 2.0
(forward), Message Pickup 4.0 (status-request, delivery-request, messages-received; `live_delivery` is always
false), Trust Ping 2.0, Report Problem 2.0. DIDComm v2 authcrypt and anoncrypt via npm `didcomm` 0.4.1 (WASM; an
experimental choice pending a maintenance and security review). The wallet uses its own Rust DIDComm, so the tests
exercise two independent implementations.

## How it works

- **Identity.** The mediator is a `did:peer:2` derived from its X25519 key (secret `MEDIATOR_KEY`) and its public
  endpoint (`PUBLIC_URL`). Changing either changes the DID, and wallets must connect again.
- **Enrollment.** Closed: the operator mints single-use invitations (`POST /admin/invitations` with the
  `ADMIN_TOKEN` bearer, or `npm run invite`). A wallet's first message answering an invitation (a trust ping whose
  `pthid` is the invitation id) creates its account, keyed by its DID, with an opaque random mailbox. Anything else
  from an unknown DID gets a problem report `e.p.req.not-enrolled`. An invitation expires (72 h by default) and
  enrolls one DID; the same DID may repeat it, so a lost reply can be retried.
- **Routes.** An account adds a DID (keylist-update) only if that DID's own document (did:peer:2, or long form
  did:peer:4) has a DIDComm service routing through this mediator, and only if no other account holds it. Wallets
  make a fresh DID for each connection and register it before publishing it, so another account cannot claim it
  first. Removing a route drops its queued messages; a released DID can be claimed again.
- **Forwarding.** Anyone may post an anoncrypted forward for a registered DID (did:peer:4 matched by its short
  form). The inner JWE must name that DID among its recipients. Duplicates are queued once.
- **Pickup.** Per account; messages are redelivered with stable ids until acknowledged.

Storage: 256 `Directory` shards (`routes-v1-00` … `ff`, by the first byte of SHA-256 of the key) hold routes,
accounts and invitations; one `Mailbox` per account holds its routes and queue.

| Limit | Value |
| --- | --- |
| Request body | 256 KiB |
| One queued message | 192 KiB |
| Queue per mailbox | 100 messages, 8 MiB |
| Retention | 30 days |
| Delivery batch | 50 messages |
| Keylist updates per message | 20 |

## Operate

```bash
npm ci
MEDIATOR_DOMAIN=<subdomain>.workers.dev npm run deploy   # first time: makes the key and the admin token
npm run invite                                           # a single-use invitation URL for a wallet
```

The first deploy generates the mediator key and admin token and uploads them as Worker secrets. The admin token
and URL are kept in `.mediator/admin.json` (mode 0600, git-ignored). The key is kept only in Cloudflare. Later
deploys keep both. `npm run invite -- --hours 24 --label "Alice's laptop"` sets the expiry and the goal shown in
the wallet.

Locally: `node scripts/mediator.mjs dev [--port 8797]` runs `wrangler dev` with a `.dev.vars` it creates, and
`node scripts/mediator.mjs invite --dev` mints invitations for it.

## Test

```bash
CARGO_NET_GIT_FETCH_WITH_CLI=true npm test   # Miniflare
npm run test:remote                          # the deployed mediator (.mediator/admin.json)
```

The probe (`probe/`) uses the wallet's crates at a pinned revision (Git access to the private wallet repository
needed) and talks to the mediator over HTTP like any client:

- **HTTP:** a wrong admin token gives 403, a wrong media type 415, an oversized body 413.
- **Wire (29 requests):**
  - Enrollment: refused without an invitation; an invitation used by one DID is refused to another.
  - Routes: grants and route rules; a DID that doesn't route here, or that another account holds, is refused.
    keylist-query.
  - Forwarding: duplicates are queued once; a forward to a DID that isn't registered gets 404; an inner message
    not for `next` gets 400.
  - Pickup: redelivery with stable ids; another account can't see or acknowledge the messages.
  - Route removal, and unsupported messages.
- **Agents:** two real wallet agents (owt-agent, as the Tauri app runs it):
  - Mediation, then a pairwise invitation through the mediator.
  - A peer connects and writes while the receiver is offline; the receiver reopens its wallet, picks up and replies.
  - A second wallet can't reuse the first's invitation, and its mailbox stays separate.
  - Deleting the connection removes the route.

Results:
- On 17 December 2026 all of this passed under Miniflare and against `owt-mediator` on workers.dev.
- The wallet repository's `tests/mediator.rs` also passed against both. It drives the Tauri app's own commands: it
  connects, receives through the background pickup without anyone pressing Fetch, and replies.

## Not yet

- **Live delivery:** WebSockets via Durable Object hibernation. The wallet already supports it; for now the app
  picks up every 20 s.
- **Abuse controls:**
  - Ingress rate limiting.
  - Replay records for authenticated requests.
  - Per-sender budgets: the per-mailbox caps above are the only bound.
- **Account and invitation management:**
  - Revoking an account.
  - Listing invitations and expiring them early.
  - Recovering an account for a wallet that lost its controller DID.
  - Key rotation for the mediator, which today means a new DID and every wallet reconnecting.
- **Protocol coverage:**
  - Discover Features.
  - Pickup 4.0 `recipient_did` filtering beyond the basics.
  - Message Pickup 3.0 for other wallets.
- **Interop:** testing with wallets other than owt; Credo should route to it, but this is untested.

Keep the mediator free of application logic: it moves ciphertext. Delivery acknowledgements confirm transport only.
