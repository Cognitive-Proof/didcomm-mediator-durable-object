//! Wire checks against the mediator, using the wallet's own DIDComm crates.
//!
//! `wallet-probe wire <invitation A> <invitation B>`: prints one request body per line on stdout and reads the
//! runner's answer, `{"status":…,"body":…}`, on stdin. `wallet-probe agent <dir> <invitation> <invitation>`:
//! two real wallet agents that reach the mediator over HTTP themselves (see agent.rs).
mod agent;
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
    fn send(&self, mut msg: Message) -> (u64, Option<Message>) {
        msg.from = Some(self.me.0.clone());
        msg.to = Some(vec![self.mediator.to_string()]);
        msg.return_route = Some("all".into());
        let doc = resolve_local(self.mediator).unwrap();
        let packed = pack_authcrypt(&msg, &self.me.kid(), &X25519KeyPair::from_secret(self.me.1), &doc).unwrap();
        let (status, body) = post(&packed.to_string());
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
        let reply = self.expect(protocols::keylist_update(updates), protocols::KEYLIST_UPDATE_RESPONSE);
        reply.body["updated"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["result"].as_str().unwrap().to_string())
            .collect()
    }
    fn count(&self) -> u64 {
        self.expect(protocols::pickup_status_request(), protocols::PICKUP_STATUS).body["message_count"]
            .as_u64()
            .unwrap()
    }
}

fn forward(inner: &Value, to: &str, mediator: &str) -> u64 {
    let wrapped = wrap_in_forwards(inner.clone(), to, &[mediator.to_string()], &LocalResolver).unwrap();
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
    let (a, b) = (Wallet { me: &a, mediator: &mediator }, Wallet { me: &b, mediator: &mediator });
    let ping = || protocols::trust_ping(true);

    // Enrollment: only by answering an invitation, and each invitation enrolls one wallet
    a.problem(ping(), "e.p.req.not-enrolled");
    a.problem(protocols::mediate_request(), "e.p.req.not-enrolled");
    a.expect(ping().pthid(inv_a["id"].as_str().unwrap()), "https://didcomm.org/trust-ping/2.0/ping-response");
    a.expect(ping().pthid(inv_a["id"].as_str().unwrap()), "https://didcomm.org/trust-ping/2.0/ping-response");
    b.problem(ping().pthid(inv_a["id"].as_str().unwrap()), "e.p.req.not-enrolled");
    b.expect(ping().pthid(inv_b["id"].as_str().unwrap()), "https://didcomm.org/trust-ping/2.0/ping-response");
    eprintln!("wire: enrollment by single-use invitation");

    let grant = a.expect(protocols::mediate_request(), protocols::MEDIATE_GRANT);
    assert_eq!(grant.body["routing_did"], mediator.as_str());
    b.expect(protocols::mediate_request(), protocols::MEDIATE_GRANT);

    // Routes: only DIDs whose documents route through this mediator, and each to one account
    let route = Identity::new(Some(&mediator));
    let elsewhere = Identity::new(Some("https://elsewhere.invalid/didcomm"));
    assert_eq!(
        a.keylist(&[(&Identity::new(None).0, "add"), (&elsewhere.0, "add"), (&route.0, "add")]),
        ["client_error", "client_error", "success"]
    );
    assert_eq!(a.keylist(&[(&route.0, "add")]), ["success"]);
    assert_eq!(b.keylist(&[(&route.0, "add")]), ["client_error"]);
    let keys = a.expect(protocols::keylist_query(0, 100), protocols::KEYLIST);
    assert_eq!(keys.body["keys"], json!([{ "recipient_did": route.0 }]));
    eprintln!("wire: route ownership");

    // Forwarding: anyone can send to a registered route; duplicates are queued once
    let mut basic = protocols::basic_message("queued for the route");
    basic.from = Some(b.me.0.clone());
    basic.to = Some(vec![route.0.clone()]);
    let inner = pack_authcrypt(&basic, &b.me.kid(), &X25519KeyPair::from_secret(b.me.1), &resolve_peer4(&route.0).unwrap())
        .unwrap();
    assert_eq!(forward(&inner, &route.0, &mediator), 202);
    assert_eq!(forward(&inner, &route.0, &mediator), 202);
    let stranger = Identity::new(Some(&mediator));
    assert_eq!(forward(&inner, &stranger.0, &mediator), 400, "inner message not for that DID");
    let mut other = basic.clone();
    other.to = Some(vec![stranger.0.clone()]);
    let to_stranger =
        pack_authcrypt(&other, &b.me.kid(), &X25519KeyPair::from_secret(b.me.1), &resolve_peer4(&stranger.0).unwrap())
            .unwrap();
    assert_eq!(forward(&to_stranger, &stranger.0, &mediator), 404);
    assert_eq!((a.count(), b.count()), (1, 0));
    eprintln!("wire: forwarding");

    // Pickup: redelivered until acknowledged, and only to its account
    let mut ids = vec![];
    for _ in 0..2 {
        let delivery = a.expect(protocols::pickup_delivery_request(5), protocols::PICKUP_DELIVERY);
        let attachment = &delivery.attachments.as_ref().unwrap()[0];
        ids.push(attachment.id.clone().unwrap());
        assert_eq!(attachment.data["json"], inner);
        let opened = unpack(&serde_json::to_vec(&attachment.data["json"]).unwrap(), &LocalResolver, &route).unwrap();
        assert_eq!(opened.message, basic);
    }
    assert_eq!(ids[0], ids[1]);
    b.expect(protocols::pickup_delivery_request(5), protocols::PICKUP_STATUS);
    assert_eq!(b.send(protocols::pickup_messages_received(&ids[..1])).0, 202);
    assert_eq!(a.count(), 1, "another account cannot acknowledge");
    assert_eq!(a.send(protocols::pickup_messages_received(&ids[..1])).0, 202);
    assert_eq!(a.count(), 0);
    eprintln!("wire: pickup");

    // Removal: the route stops taking messages
    assert_eq!(a.keylist(&[(&route.0, "remove")]), ["success"]);
    assert_eq!(forward(&inner, &route.0, &mediator), 404);
    assert_eq!(b.keylist(&[(&route.0, "add")]), ["success"], "a released DID can be claimed again");
    a.problem(protocols::basic_message("hello mediator"), "e.p.msg.unsupported");
    eprintln!("wire: removal and unsupported messages");
}
