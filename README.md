# DIDComm mediator on Cloudflare Durable Objects

A TypeScript Worker that queues encrypted DIDComm messages in SQLite-backed
Durable Objects for HTTPS pickup. This repository contains the first
access-restricted interoperability experiment with Open_Wallet_Tauri.

Baseline 2026-12-17, wallet workspace 0.1.0 (no Git revision). Source-level
probe using the sibling wallet's owt-didcomm and owt-agent protocol builders.
Candidate independent Worker library: npm didcomm 0.4.1 (WASM), experimental only.
SHA-256 fingerprints of the wallet checkout:
- protocols.rs ed5b1d1dc68a433295c672744a54c496825394b57ff29784102f50c2090d3bac
- mediation.rs 92cabff3b300106f114b61d1e7f6dfe153bead140f9d91ddd145a7be77cc0714
- Cargo.lock 039be4ea0c977a9461e854b0d0494265ec4c17e9cf84519cb4521040e5b106ff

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

Use Node 25, npm and Rust with ../Open_Wallet_Tauri present. Run
`npm ci` and `npm test` for type checking, Rust build, Wrangler dry run
and an in-memory Miniflare test. The wallet paths are local dependencies.
Review changes to the sibling checkout before interpreting new results.
The probe executable emits disposable secret material on its first stdout
line. Only run it via the harness, which consumes that line privately.

For a new private deployment, authenticate Wrangler and run
`PROBE_DOMAIN=<your-subdomain>.workers.dev node probe/run.mjs --deploy`
after local tests. This creates a randomly named Worker with two SQLite
namespaces. PROBE_NAME can select a previous probe for replacement.
The harness creates a new identity, random mailbox and 256-bit bearer on
each run. Wrangler uploads the configuration as a secret. A temporary
mode 0600 file is removed after deployment. The public host rejects
requests without the test bearer and stops accepting it ten minutes after
generation. Expiration does not delete the Worker, secret or test storage.
Use synthetic data only. Retire the Worker and its namespaces when finished.

## Results on 17 December 2026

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

This test uses wallet protocol constructors and encryption code with a
Node HTTP driver. It does not run Tauri, the full owt-agent, OOB invitation
handling or trust ping. Real connections register other pairwise DIDs.
Implement explicit enrollment binding or verified proof before permitting
them. Never accept an arbitrary DID from a keylist request. The synthetic
sender uses the wallet's own keys and an anonymous outer forward.
The test bearer is a staging gate and cannot be assumed in the wallet.

Keep public enrollment disabled. Review library maintenance and spec
revisions before selecting production crypto. Still needed are durable
operation/replay records, removal and recovery, query, discovery and
problem reports, rate and storage budgets, retention alarms, key rotation,
CI with a pinned wallet checkout and isolated production configuration.
Test the actual wallet over HTTPS before adding hibernating WebSockets.
Live delivery stays disabled. No durability, billing or conformance claims.
