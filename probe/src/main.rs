//! Wire checks against the mediator, using the wallet's own DIDComm crates.
//!
//! `wallet-probe wire <invitation A> <invitation B>`: prints one request body per line on stdout and reads the
//! runner's answer, `{"status":…,"body":…}`, on stdin. `wallet-probe agent <dir> <invitation> <invitation>`:
//! two real wallet agents that reach the mediator over HTTP themselves (see agent.rs).
mod agent;
mod socket;
use owt_agent::protocols;
use owt_didcomm::{did::peer::*, did::resolve_local, envelope::wrap_in_forwards, *};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

struct Identity(String, [u8; 32]);
impl Identity {
    fn new(endpoint: Option<&str>) -> Self {
        let mut seed = [0; 32];
        OsRng.fill_bytes(&mut seed);
        let doc = peer4_input_doc(
            &Ed25519KeyPair::generate().public(),
            &X25519KeyPair::from_secret(seed).public(),
            endpoint,
            &[],
        );
        Self(create_peer4(&doc).unwrap().0, seed)
    }
    fn kid(&self) -> String {
        format!("{}#key-2", self.0)
    }
}
impl SecretsResolver for Identity {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        (kid == self.kid()).then(|| X25519KeyPair::from_secret(self.1))
    }
}

/// The runner posts each body to the mediator and answers with its status and body.
fn post(body: &str) -> (u64, String) {
    println!("{body}");
    std::io::stdout().flush().unwrap();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).unwrap();
    let answer: Value = serde_json::from_str(&line).unwrap();
    (
        answer["status"].as_u64().unwrap(),
        answer["body"].as_str().unwrap_or_default().to_string(),
    )
}

struct Wallet<'a> {
    me: &'a Identity,
    mediator: &'a str,
}
impl Wallet<'_> {
    /// Send `msg` authcrypted to the mediator; the decrypted reply, if it sent one.
    fn pack(&self, mut msg: Message) -> String {
        msg.return_route = Some("all".into());
        self.pack_as_is(msg)
    }
    /// Without asking for an answer on the same channel, as Message Pickup 4.0 sends a receipt.
    fn pack_as_is(&self, mut msg: Message) -> String {
        msg.from = Some(self.me.0.clone());
        msg.to = Some(vec![self.mediator.to_string()]);
        let doc = resolve_local(self.mediator).unwrap();
        let packed = pack_authcrypt(
            &msg,
            &self.me.kid(),
            &X25519KeyPair::from_secret(self.me.1),
            &doc,
        )
        .unwrap();
        packed.to_string()
    }
    fn send(&self, msg: Message) -> (u64, Option<Message>) {
        let (status, body) = post(&self.pack(msg.clone()));
        if status != 200 {
            return (status, None);
        }
        let reply = unpack(body.as_bytes(), &LocalResolver, self.me).unwrap();
        assert!(reply.metadata.authenticated);
        assert_eq!(reply.message.from.as_deref(), Some(self.mediator));
        assert_eq!(reply.message.thread_id(), msg.thread_id());
        (status, Some(reply.message))
    }
    fn expect(&self, msg: Message, reply_type: &str) -> Message {
        let (status, reply) = self.send(msg);
        let reply = reply.unwrap_or_else(|| panic!("HTTP {status}, expected {reply_type}"));
        assert_eq!(reply.type_, reply_type, "{}", reply.body);
        reply
    }
    fn problem(&self, msg: Message, code: &str) {
        let reply = self.expect(msg, protocols::PROBLEM_REPORT);
        assert_eq!(reply.body["code"], code);
    }
    fn keylist(&self, updates: &[(&str, &str)]) -> Vec<String> {
        let reply = self.expect(
            protocols::keylist_update(updates),
            protocols::KEYLIST_UPDATE_RESPONSE,
        );
        reply.body["updated"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["result"].as_str().unwrap().to_string())
            .collect()
    }
    fn challenge(&self, route: &Identity) -> String {
        let reply = self.expect(
            protocols::keylist_update(&[(&route.0, "add")]),
            protocols::KEYLIST_UPDATE_RESPONSE,
        );
        let update = &reply.body["updated"][0];
        assert_eq!(update["result"], "client_error");
        update["challenge"].as_str().unwrap().into()
    }
    fn proof(&self, route: &Identity, nonce: &str) -> Value {
        let mut msg = Message::new(
            "https://cognitive-proof.org/route-proof/1.0/add",
            json!({"nonce":nonce,"controller":self.me.0}),
        );
        msg.from = Some(route.0.clone());
        msg.to = Some(vec![self.mediator.to_string()]);
        pack_authcrypt(
            &msg,
            &route.kid(),
            &X25519KeyPair::from_secret(route.1),
            &resolve_local(self.mediator).unwrap(),
        )
        .unwrap()
    }
    fn register(&self, route: &Identity, proof: &Value, expected: &str) {
        let mut msg = protocols::keylist_update(&[(&route.0, "add")]);
        msg.body["updates"][0]["proof"] = proof.clone();
        let reply = self.expect(msg, protocols::KEYLIST_UPDATE_RESPONSE);
        assert_eq!(reply.body["updated"][0]["result"], expected);
    }
    fn count(&self) -> u64 {
        self.expect(protocols::pickup_status_request(), protocols::PICKUP_STATUS)
            .body["message_count"]
            .as_u64()
            .unwrap()
    }
}

fn forward(inner: &Value, to: &str, mediator: &str) -> u64 {
    let wrapped =
        wrap_in_forwards(inner.clone(), to, &[mediator.to_string()], &LocalResolver).unwrap();
    post(&wrapped.to_string()).0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "agent" {
        return agent::run(&args[2], &args[3], &args[4]);
    }
    let invitation = |s: &str| serde_json::from_str::<Value>(s).unwrap();
    let (inv_a, inv_b) = (invitation(&args[2]), invitation(&args[3]));
    let mediator = inv_a["from"].as_str().unwrap().to_string();
    let (a, b) = (Identity::new(None), Identity::new(None));
    let (a, b) = (
        Wallet {
            me: &a,
            mediator: &mediator,
        },
        Wallet {
            me: &b,
            mediator: &mediator,
        },
    );
    let ping = || protocols::trust_ping(true);

    // Enrollment: only by answering an invitation, and each invitation enrolls one wallet
    a.problem(ping(), "e.p.req.not-enrolled");
    a.problem(protocols::mediate_request(), "e.p.req.not-enrolled");
    a.expect(
        ping().pthid(inv_a["id"].as_str().unwrap()),
        "https://didcomm.org/trust-ping/2.0/ping-response",
    );
    a.expect(
        ping().pthid(inv_a["id"].as_str().unwrap()),
        "https://didcomm.org/trust-ping/2.0/ping-response",
    );
    b.problem(
        ping().pthid(inv_a["id"].as_str().unwrap()),
        "e.p.req.not-enrolled",
    );
    b.expect(
        ping().pthid(inv_b["id"].as_str().unwrap()),
        "https://didcomm.org/trust-ping/2.0/ping-response",
    );
    eprintln!("wire: enrollment by single-use invitation");

    let request = protocols::pickup_status_request();
    a.expect(request.clone(), protocols::PICKUP_STATUS);
    b.expect(request.clone(), protocols::PICKUP_STATUS);
    a.problem(request.clone(), "e.p.msg.replay");
    let mut stale = protocols::pickup_status_request();
    stale.created_time = Some(1);
    a.problem(stale, "e.p.msg.stale");
    let mut expired = protocols::pickup_status_request();
    expired.expires_time = Some(1);
    a.problem(expired, "e.p.msg.stale");
    eprintln!("wire: authenticated replay, freshness and account isolation");
    let grant = a.expect(protocols::mediate_request(), protocols::MEDIATE_GRANT);
    assert_eq!(grant.body["routing_did"], mediator.as_str());
    b.expect(protocols::mediate_request(), protocols::MEDIATE_GRANT);

    // Routes: only DIDs whose documents route through this mediator, and each to one account
    let route = Identity::new(Some(&mediator));
    let elsewhere = Identity::new(Some("https://elsewhere.invalid/didcomm"));
    assert_eq!(
        a.keylist(&[
            (&Identity::new(None).0, "add"),
            (&elsewhere.0, "add"),
            (&route.0, "add")
        ]),
        ["client_error", "client_error", "client_error"]
    );
    let local = std::env::var_os("OWT_LOCAL_MIGRATION").is_some();
    if local {
        let expired = a.proof(&route, &a.challenge(&route));
        assert_eq!(post("fixture:expire").0, 204);
        a.register(&route, &expired, "client_error");
    }
    let nonce = a.challenge(&route);
    let proof = a.proof(&route, &nonce);
    a.register(&route, &a.proof(&elsewhere, &nonce), "client_error");
    b.register(&route, &proof, "client_error");
    assert_eq!(
        a.expect(protocols::keylist_query(0, 100), protocols::KEYLIST)
            .body["keys"],
        json!([])
    );
    a.register(&route, &proof, "success");
    assert_eq!(a.keylist(&[(&route.0, "add")]), ["no_change"]);
    assert_eq!(b.keylist(&[(&route.0, "add")]), ["client_error"]);
    let keys = a.expect(protocols::keylist_query(0, 100), protocols::KEYLIST);
    assert_eq!(keys.body["keys"], json!([{ "recipient_did": route.0 }]));
    eprintln!("wire: route ownership");

    // Forwarding: anyone can send to a registered route; duplicates are queued once
    let mut basic = protocols::basic_message("queued for the route");
    basic.from = Some(b.me.0.clone());
    basic.to = Some(vec![route.0.clone()]);
    let inner = pack_authcrypt(
        &basic,
        &b.me.kid(),
        &X25519KeyPair::from_secret(b.me.1),
        &resolve_peer4(&route.0).unwrap(),
    )
    .unwrap();
    if local {
        for bucket in ["registration", "inbound", "control", "global"] {
            assert_eq!(post(&format!("fixture:{bucket}")).0, 204);
            let status = match bucket {
                "registration" => a.send(protocols::keylist_update(&[(&route.0, "remove")])).0,
                "inbound" => forward(&inner, &route.0, &mediator),
                _ => a.send(protocols::pickup_status_request()).0,
            };
            assert_eq!(status, 429, "budget {bucket}");
            assert_eq!(post("fixture:reset").0, 204);
        }
        eprintln!("local: expired challenge and separate request budgets");
    }
    assert_eq!(forward(&inner, &route.0, &mediator), 202);
    assert_eq!(forward(&inner, &route.0, &mediator), 202);
    let stranger = Identity::new(Some(&mediator));
    assert_eq!(
        forward(&inner, &stranger.0, &mediator),
        400,
        "inner message not for that DID"
    );
    let mut other = basic.clone();
    other.to = Some(vec![stranger.0.clone()]);
    let to_stranger = pack_authcrypt(
        &other,
        &b.me.kid(),
        &X25519KeyPair::from_secret(b.me.1),
        &resolve_peer4(&stranger.0).unwrap(),
    )
    .unwrap();
    assert_eq!(forward(&to_stranger, &stranger.0, &mediator), 404);
    assert_eq!((a.count(), b.count()), (1, 0));
    eprintln!("wire: forwarding");

    // Pickup: redelivered until acknowledged, and only to its account
    let mut ids = vec![];
    for _ in 0..2 {
        let delivery = a.expect(
            protocols::pickup_delivery_request(5),
            protocols::PICKUP_DELIVERY,
        );
        let attachment = &delivery.attachments.as_ref().unwrap()[0];
        ids.push(attachment.id.clone().unwrap());
        assert_eq!(attachment.data["json"], inner);
        let opened = unpack(
            &serde_json::to_vec(&attachment.data["json"]).unwrap(),
            &LocalResolver,
            &route,
        )
        .unwrap();
        assert_eq!(opened.message, basic);
    }
    assert_eq!(ids[0], ids[1]);
    let nothing = b.expect(
        protocols::pickup_delivery_request(5),
        protocols::PICKUP_DELIVERY,
    );
    assert!(
        nothing.attachments.is_some_and(|a| a.is_empty()),
        "an empty queue is an empty delivery"
    );
    assert_eq!(
        b.send(protocols::pickup_messages_received(&ids[..1])).0,
        202
    );
    assert_eq!(a.count(), 1, "another account cannot acknowledge");
    let receipt = a.pack_as_is(protocols::pickup_messages_received(&ids[..1]));
    assert_eq!(post(&receipt).0, 202, "a receipt needs no return_route");
    assert_eq!(a.count(), 0);
    assert_eq!(post(&receipt).0, 400, "a replayed receipt is not answered");
    assert_eq!(
        post(&a.pack_as_is(protocols::pickup_status_request())).0,
        403,
        "a request that wants an answer must ask for it here"
    );
    assert_eq!(forward(&inner, &route.0, &mediator), 202);
    assert_eq!(a.count(), 0, "duplicate after receipt must not requeue");
    eprintln!("wire: pickup");

    // Removal: the route stops taking messages
    assert_eq!(a.keylist(&[(&route.0, "remove")]), ["success"]);
    assert_eq!(forward(&inner, &route.0, &mediator), 404);
    a.register(&route, &proof, "client_error");
    let nonce = b.challenge(&route);
    b.register(&route, &b.proof(&route, &nonce), "success");
    socket::check(&b, &a, &inner, &route.0);
    assert_eq!(post("revoke-fixture-b").0, 204);
    assert_eq!(b.send(protocols::pickup_delivery_request(1)).0, 403);
    assert_eq!(b.send(protocols::mediate_request()).0, 403);
    assert_eq!(b.send(ping().pthid(inv_b["id"].as_str().unwrap())).0, 403);
    assert_eq!(forward(&inner, &route.0, &mediator), 404);
    assert_eq!(a.count(), 0);
    eprintln!("wire: fresh proof on reassignment and idempotent account freeze");
    a.problem(
        protocols::basic_message("hello mediator"),
        "e.p.msg.unsupported",
    );
    eprintln!("wire: removal and unsupported messages");
}
