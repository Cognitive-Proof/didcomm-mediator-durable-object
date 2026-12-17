mod agent;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use owt_agent::protocols;
use owt_didcomm::{did::peer::*, *};
use rand_core::{OsRng, RngCore};
use serde_json::json;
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
    fn jwk(&self) -> serde_json::Value {
        X25519KeyPair::from_secret(self.1).public().to_jwk()
    }
}
impl SecretsResolver for Identity {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        (kid == self.kid()).then(|| X25519KeyPair::from_secret(self.1))
    }
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--agent") {
        return agent::run();
    }
    let w = Identity::new(None);
    let m = Identity::new(Some(&std::env::args().nth(1).unwrap()));
    let mut secret = m.jwk();
    secret["d"] = json!(URL_SAFE_NO_PAD.encode(m.1));
    println!(
        "{}",
        json!({"wallet":w.0,"publicKey":w.jwk(),"mediator":m.0,"secret":secret})
    );
    let mut lines = std::io::stdin().lines();
    let mut basic = protocols::basic_message("offline fixture");
    basic.from = Some(w.0.clone());
    basic.to = Some(vec![w.0.clone()]);
    let inner = pack_authcrypt(
        &basic,
        &w.kid(),
        &X25519KeyPair::from_secret(w.1),
        &resolve_peer4(&w.0).unwrap(),
    )
    .unwrap();
    let mut delivery_id = String::new();
    let mut thread = String::new();
    let mut sent = false;
    for (mut msg, expected) in [
        (protocols::mediate_request(), protocols::MEDIATE_GRANT),
        (
            protocols::keylist_update(&[(&Identity::new(None).0, "add")]),
            protocols::KEYLIST_UPDATE_RESPONSE,
        ),
        (
            protocols::keylist_update(&[(&w.0, "add")]),
            protocols::KEYLIST_UPDATE_RESPONSE,
        ),
        (protocols::pickup_status_request(), protocols::PICKUP_STATUS),
        (
            protocols::pickup_delivery_request(1),
            protocols::PICKUP_DELIVERY,
        ),
        (
            protocols::pickup_delivery_request(1),
            protocols::PICKUP_DELIVERY,
        ),
        (protocols::pickup_messages_received(&[]), "ack"),
        (protocols::pickup_messages_received(&[]), "ack"),
        (protocols::pickup_status_request(), protocols::PICKUP_STATUS),
    ] {
        if expected == protocols::PICKUP_STATUS && !sent {
            sent = true;
            for _ in 0..2 {
                let forward =
                    envelope::wrap_in_forwards(inner.clone(), &w.0, &[m.0.clone()], &LocalResolver)
                        .unwrap();
                println!("{}", forward);
                assert_eq!(lines.next().unwrap().unwrap(), "202");
            }
        }
        if expected == "ack" {
            msg = protocols::pickup_messages_received(&[delivery_id.clone()]).thid(&thread);
        }

        msg.from = Some(w.0.clone());
        msg.to = Some(vec![m.0.clone()]);
        msg.return_route = Some("all".into());
        println!(
            "{}",
            pack_authcrypt(
                &msg,
                &w.kid(),
                &X25519KeyPair::from_secret(w.1),
                &resolve_peer4(&m.0).unwrap()
            )
            .unwrap()
        );
        if expected == "ack" {
            assert_eq!(lines.next().unwrap().unwrap(), "202");
            continue;
        }
        let reply = unpack(
            lines.next().unwrap().unwrap().as_bytes(),
            &LocalResolver,
            &w,
        )
        .unwrap();
        assert!(reply.metadata.authenticated);
        assert_eq!(reply.message.from.as_ref(), Some(&m.0));
        assert_eq!(reply.message.thread_id(), msg.id);
        assert_eq!(reply.message.type_, expected);
        match expected {
            protocols::MEDIATE_GRANT => assert_eq!(reply.message.body["routing_did"], m.0),
            protocols::KEYLIST_UPDATE_RESPONSE => {
                let requested = &msg.body["updates"][0]["recipient_did"];
                let result = &reply.message.body["updated"][0];
                assert_eq!(&result["recipient_did"], requested);
                assert_eq!(
                    result["result"],
                    if requested == &w.0 {
                        "success"
                    } else {
                        "client_error"
                    }
                );
            }
            protocols::PICKUP_DELIVERY => {
                let a = &reply.message.attachments.as_ref().unwrap()[0];
                let id = a.id.clone().unwrap();
                assert!(!id.is_empty() && (delivery_id.is_empty() || delivery_id == id));
                thread = reply.message.thread_id().into();
                delivery_id = id;
                let opened = unpack(
                    &serde_json::to_vec(&a.data["json"]).unwrap(),
                    &LocalResolver,
                    &w,
                )
                .unwrap();
                assert_eq!(opened.message, basic);
                assert_eq!(a.data["json"], inner);
            }
            _ => assert_eq!(
                reply.message.body["message_count"],
                if delivery_id.is_empty() { 1 } else { 0 }
            ),
        }
    }
}
