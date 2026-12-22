# DIDComm mediator on Cloudflare Durable Objects

A DIDComm v2 mediator as a TypeScript Worker, queueing encrypted messages in SQLite-backed Durable Objects for
HTTPS pickup and opt-in WebSocket delivery. Its first client is the wallet in
[Cognitive-Proof/didcomm-tauri-wallet](https://github.com/Cognitive-Proof/didcomm-tauri-wallet): the desktop app
connects to it directly from an invitation (Settings → Mediator).

Protocols: Coordinate Mediation 2.0 (mediate-request/grant, keylist-update add/remove, keylist-query), Routing 2.0
(forward), Message Pickup 4.0 (status-request, delivery-request, messages-received,
live-delivery-change), Trust Ping 2.0, Report Problem 2.0. DIDComm v2 authcrypt and anoncrypt via npm `didcomm` 0.4.1 (WASM; an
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
- **Routes.** The DID document must route through this mediator. Each additional pairwise DID requires
  a single-use proof before reservation. One generation belongs to one mailbox. Removal drops the old queue
  for that route. A new registration requires fresh proof.
- **Forwarding.** Anyone may post an anoncrypted forward for a registered DID (did:peer:4 matched by its short
  form). The inner JWE must name that DID among its recipients. Duplicates are queued once.
- **Pickup.** Per account; messages are redelivered with stable ids until acknowledged. A delivery-request on an empty queue
  is answered with an empty delivery. Every request must have `return_route: all`, except a messages-received, which
  has no answer. On a WebSocket only the first frame needs it.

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

## Phase 4 WebSocket pilot

Wallet revision `b31270ea81497ca86fb83fa16c9b505506176180` adds ticket negotiation. Existing HTTPS
clients and senders keep using the same endpoint and DID. The wallet can enable live delivery in Settings.
For this pilot the URI prefix remains `https://didcomm.org/message-pickup/4.0/`. The ticket handshake
is a private extension. It is optional for HTTPS.

1. The wallet sends an authenticated HTTPS live-delivery-change with `live_delivery` and
   `request_socket` true. A status response contains `socket_ticket` and `socket_nonce`.
   Live mode is still off. The ticket is random, valid for 60 seconds and redeemed once.
2. The wallet upgrades the same URL over WSS (plain WS only on loopback). It presents the ticket
   as an Authorization bearer. Never log the header or put the ticket in a URL. A directory shard
   atomically removes the digest record. The Worker constructs a fresh internal request to the
   bound mailbox. The mailbox verifies the controller session generation and accepts at most
   three simultaneous sockets with the Durable Object Hibernation API.
3. The first frame must be a fresh authcrypted live-delivery-change with the nonce and
   return_route all within 15 seconds. The mailbox checks identity, freshness, replay protection
   and revocation. Only pickup traffic is allowed. Enabling live mode replaces any previous
   live socket for the account. A false value leaves a socket in queued-only mode.
4. The agent retrieves existing queued messages explicitly. New forwards commit to SQLite first.
   Live delivery sends one encrypted delivery at a time in queue order. A messages-received
   receipt removes the offered item. A disconnect or missing receipt leaves the same attachment
   ID eligible for pickup. Delivery is at least once and duplicate handling belongs in the client.
5. The socket attachment stores session metadata and a pending ID. Message data and the controller
   binding stay in SQLite. Alarms enforce the handshake, one-hour session and 60-second receipt
   deadlines. The mailbox closes slow consumers and limits pickup batches to 512 KiB of enclosed
   envelopes. There is no application heartbeat. After disconnect the agent requests a new ticket
   with exponential backoff, then catches up. The desktop app can poll HTTPS when live transport
   is unavailable. Revocation closes sockets and invalidates outstanding tickets.

The test sends `report_resume: true` on an authenticated socket status request. The reply's
`socket_resumed` compares the mailbox instance that accepted that socket with the current one.
No instance identifiers are returned. This distinguishes resumed sockets from fresh connections.

## Phase 3 pilot controls

**Roll out the wallet first.** Use wallet commit `ecbf87fa6910beb9c3d4b6fed77e499246d9b382` or later.
Routes registered before this upgrade remain reserved, but cannot receive or deliver until verified.
The updated agent checks up to four known routes per pickup in response to `reverify_routes`.
It uses the original pairwise keys and retains the existing queue, subject to normal retention.
Senders can receive 404 until the recipient polls. Older wallets cannot answer the challenge.
The active Worker is a separate deployment from the Git repositories.

### Route proof

This is a private extension to keylist-update. An unproved additional DID receives a
`client_error` update with a `challenge`. The wallet retries in a fresh controller message
with a nested `proof` JWE. The pairwise DID authcrypts a
`https://cognitive-proof.org/route-proof/1.0/add` message to this mediator containing
the controller DID and nonce. The server verifies both senders and consumes the nonce
atomically in the requesting mailbox. A nonce lasts 60 seconds and a new challenge replaces
the previous one for this route. The authenticated controller can register itself directly
if its document routes here. Repeating an already verified add returns `no_change`.

### Replay and admission

Authenticated controls require created_time in seconds, at most five minutes old or one minute
ahead. Expired messages fail. A digest of controller, operation URI and message ID is retained
for 361 seconds. Retry a lost response with a fresh ID. Anonymous forwards ignore the sender's
message ID and use the route generation and encrypted envelope fields for deduplication.
A queued duplicate remains suppressed while queued and for at least five minutes from insertion,
including after early acknowledgement. Expired records are pruned on subsequent activity.

Fixed one-minute windows return HTTP 429 on exhaustion. The pilot defaults in `src/security.ts`
are 180 requests per IP and 1,800 total before body processing, with separate admission objects
for DIDComm and administration. Mailboxes allow 120 controls, 120 inbound submissions and 40
keylist entries per minute. Both challenge and proof requests count. The IP key uses a digest
of CF-Connecting-IP with a shared fallback in local development. Treat these digests as sensitive.
The centralized admission object needs load testing before scaling.

### Account revocation

An administrator can freeze a mailbox by posting JSON containing either `controller` (the
mediator connection DID) or `invitation` (the original redeemed invitation ID) to
`/admin/revoke` with the admin bearer. To use the CLI, store just the identifier in a private
file outside the repository and run `npm run revoke < /path/to/identifier`. Add `-- --dev`
before the redirect for local development. Never supply the entire invitation URL.

A successful freeze returns 204, including retries. It cancels outstanding challenges, blocks
controls and pickup (403), rejects new forwards (404) and retains route ownership. The freeze
survives a restart and cannot be undone by reconnecting. This does not delete the mailbox,
recall prior deliveries or automatically recover access. No unfreeze operation exists.
Keep the admin token private.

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
OWT_TAURI_DIR=../Open_Wallet_Tauri npm test  # also exercise Tauri IPC locally
MEDIATOR_DOMAIN=<subdomain>.workers.dev npm run deploy -- --isolated
OWT_TAURI_DIR=../Open_Wallet_Tauri npm run test:remote -- --isolated
```

The isolated deployment has a random Worker name, new secrets and separate Durable Object
storage. Its local admin configuration is `.mediator/phase4.json`. Repeated isolated deployments
reuse this configuration. Omitting `--isolated` targets the standing mediator.

The probe (`probe/`) uses the wallet's crates at a pinned revision (Git access to the private wallet repository
needed) and talks to the mediator over HTTP like any client:

- **HTTP:** a wrong admin token gives 403, a wrong media type 415, an oversized body 413.
- **Wire:**
  - Enrollment: refused without an invitation; an invitation used by one DID is refused to another.
  - Routes: grants and route rules; a DID that doesn't route here, or that another account holds, is refused.
    keylist-query.
  - Forwarding: duplicates are queued once; a forward to a DID that isn't registered gets 404; an inner message
    not for `next` gets 400.
  - Pickup: redelivery with stable ids; another account can't see or acknowledge the messages. A receipt
    without return_route, and an empty delivery from an empty queue, over HTTPS and WebSocket.
  - Wrong keys, stale and repeated messages, proof reuse, route removal and revoked access.
  - The remote probe freezes only its own second disposable wire account. Local-only tests use
    Miniflare storage inspection to expire a challenge, exhaust budgets and simulate an upgrade.
- **Agents:** two real wallet agents (owt-agent, as the Tauri app runs it):
  - Mediation, then a pairwise invitation through the mediator.
  - A peer connects and writes while the receiver is offline; the receiver reopens its wallet, picks up and replies.
  - A second wallet can't reuse the first's invitation, and its mailbox stays separate.
  - WebSocket catch-up, live pushes after idle, return to HTTPS and route deletion.
  - Miniflare forces hibernation and a disconnect separately to check reconnect behavior.
  - The wire probe tests consumed tickets, wrong controller, replay, unacknowledged redelivery
    and revocation. The Tauri test sets the polling interval longer than the test timeout.

Phase 4 passed 63 local wire requests and 56 against an isolated Cloudflare Worker.
The same WSS connection received a message after a mailbox instance change on Cloudflare.
Both the Rust agent and the Tauri mock runtime received live messages with polling disabled
for the test duration. The forced disconnect and expired ticket checks run only in Miniflare.
These results do not imply a rollout to the standing mediator or installed desktop clients.

## Not yet

- Shared WebSocket URLs for third-party clients without ticket support.
- **Abuse controls:**
  - Aggregate storage and account caps, load testing, and reconciliation after interrupted route changes.
- **Account and invitation management:**
  - Listing invitations and expiring them early.
  - Recovering an account for a wallet that lost its controller DID.
  - Key rotation for the mediator, which today means a new DID and every wallet reconnecting.
- **Protocol coverage:**
  - Discover Features.
  - Pickup 4.0 `recipient_did` filtering beyond the basics.
  - Message Pickup 3.0 for other wallets.
- **Interop:** wallets other than owt as clients of the mediator. Credo as a sender is tested: the wallet
  repository's `credo_interop.rs` runs Credo 0.8 credential and proof exchanges through it, polling and live, and
  passed against the deployed mediator on 17 December 2026.

Keep the mediator free of application logic: it moves ciphertext. Delivery acknowledgements confirm transport only.
