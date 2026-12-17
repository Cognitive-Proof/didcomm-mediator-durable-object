# DIDComm mediator on Cloudflare Durable Objects

A TypeScript Worker that queues encrypted DIDComm messages in SQLite-backed
Durable Objects for HTTPS pickup. The restricted test uses the Rust agent from
[Cognitive-Proof/didcomm-tauri-wallet](https://github.com/Cognitive-Proof/didcomm-tauri-wallet)
at revision `6a0bd3916a325eee54da03e7287a01bba8ab6fc4` (0.1.0).
The Worker uses npm didcomm 0.4.1 (WASM) as an experimental candidate.

Fixture contract from those sources: long did:peer:4, #key-2 X25519,
DIDComm v2 authcrypt with return_route all, thid replies. Coordinate
Mediation 2.0 mediate-request {} → mediate-grant {routing_did}, keylist-update
{updates:[{recipient_did,action}]} → updated results. Routing 2.0 forward
anoncrypt with next and one data.json JWE. Exact wallet pickup prefix
https://didcomm.org/message-pickup/4.0/ with status-request {}, delivery-request
{limit:20,message_count_limit:20}, messages-received {message_id_list:[…]}.
No aliasing to messagepickup/3.0 or messagepickup/4.0. This is a wallet
wire profile, not a determination of standards compliance.

## Reproduce

Use Node 25, npm and Rust with Git access to the private wallet repository.
Run `npm ci` then `CARGO_NET_GIT_FETCH_WITH_CLI=true npm test`. Cargo fetches
the pinned revision directly. The tests build the Worker and run both
the wire fixtures and two real wallet agents locally under Miniflare.
For a Worker-only check without wallet access, run `npx tsc` and
`npx wrangler deploy -e staging --dry-run`.

The probe executable emits disposable secret material on its first stdout
line. Only run it via the harness, which consumes that line privately.

For a new private deployment, authenticate Wrangler and run
`PROBE_DOMAIN=<your-subdomain>.workers.dev node probe/run.mjs --deploy`
after local tests. Append `--agent` for the two-agent run. That mode
deploys twice to provision the controller and then its pairwise route,
rotating the staging bearer each time. This creates a randomly named Worker with two SQLite
namespaces. PROBE_NAME can select a previous probe for replacement.
The harness creates a new identity, random mailbox and 256-bit bearer on
each run. Wrangler uploads the configuration as a secret. A temporary
mode 0600 file is removed after deployment. The public host rejects
requests without the test bearer and stops accepting it ten minutes after
generation. Expiration does not delete the Worker, secret or test storage.
Use synthetic data only. Retire the Worker and its namespaces when finished.

## Two-agent integration

The receiving agent imports an OOB invitation, sends a trust ping, obtains
a grant and tries live delivery as the Tauri command does. The Worker
returns live_delivery false. The agent registers its new pairwise DID,
then a second agent accepts its invitation and sends a basic message.
Pickup delivers the queued ping and message. The recipient reads the
expected plaintext and subsequent pickup returns zero. All 15 requests
passed locally and against restricted Cloudflare staging on 17 December 2026.

The test creates a disposable encrypted wallet with an in-memory unlock
key. A loopback HTTP relay passes encrypted bodies to Node, which supplies
the bearer and forwards them to Miniflare or to Cloudflare via HTTPS.
Enrollment uses the controller public key and exact pairwise DIDs from
the disposable store. Only DIDs pointing to this mediator are added as
extra routes. The Worker never receives the wallet's private keys.
The mediator DID in this mode points to the temporary relay. It cannot
be reused as a desktop invitation.

## Original wire fixture results on 17 December 2026

Local Miniflare 5.20261216.0 and the staging deployment with Wrangler 4.176.0
both passed. An initial
404 during DNS/route propagation prompted a bounded readiness check.

| Exchange | Verified |
| --- | --- |
| 1–2 | Authenticated grant and controller DID addition with encrypted replies |
| 3–4 | Two independently wrapped forwards of one encrypted basic message, both HTTP 202 |
| 5 | Queue count one |
| 6–7 | Same delivery ID twice before receipt, equal JWE fields and successful wallet decryption |
| 8–9 | Threaded duplicate receipts accepted |
| 10 | Queue count zero |

Negative checks included wrong bearer (403), missing ciphertext (400)
and 262145 bytes (413). The Worker uses only provisioned public keys.
The directory hashes the exact provisioned DID, reserves a generation,
installs it in the mailbox and activates it. Counts derive from queue
rows. The probe caps the queue at 20 items of 8 KiB each. The WASM
library parses JSON attachments, so byte-for-byte JSON formatting is
unverified. No inner decryption happens in the Worker. Receipts acknowledge
transport only and confer no application permissions.

## Pilot gates

The current wire suite adds an eleventh exchange to check rejection
of an unbound DID. The Tauri GUI has not been exercised. A standalone
desktop connection still needs a stable endpoint, a compatible staging
access policy and durable proof of ownership for additional routes.
Never accept an arbitrary DID from a keylist request.

Keep public enrollment disabled. Review library maintenance and spec
revisions before selecting production crypto. Still needed are durable
operation/replay records, removal and recovery, query, discovery and
problem reports, rate and storage budgets, retention alarms, key rotation,
CI with private wallet access and isolated production configuration.
Test the actual wallet over HTTPS before adding hibernating WebSockets.
Live delivery stays disabled. No durability, billing or conformance claims.
