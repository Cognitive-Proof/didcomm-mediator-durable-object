//! Loopback transport for a disposable wallet. After mediator setup, the
//! runner receives only public enrollment data and encrypted HTTP bodies.
use super::*;
use axum::{http::StatusCode, routing::post, Router};
use owt_agent::{store::Store, Agent, AgentConfig, MemoryKeyStore, Unlock};
use std::{path::PathBuf, sync::Arc};

#[tokio::main]
pub async fn run() {
    let file = PathBuf::from(std::env::args().nth(2).unwrap());
    let unlock = Unlock::KeyStore(Arc::new(MemoryKeyStore::default()));
    let receiver = Agent::open(AgentConfig {
        data_file: Some(file.clone()),
        unlock: Some(unlock.clone()),
        ..Default::default()
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let path = format!("/{}", URL_SAFE_NO_PAD.encode(Identity::new(None).1));
    let m = Identity::new(Some(&format!(
        "http://{}{path}",
        listener.local_addr().unwrap()
    )));
    let mut secret = m.jwk();
    secret["d"] = json!(URL_SAFE_NO_PAD.encode(m.1));
    println!("{}", json!({"mediator":m.0,"secret":secret}));
    let mediator = m.0.clone();
    let pipe = Arc::new(tokio::sync::Mutex::new(()));
    let relay = move |body: String| {
        let file = file.clone();
        let unlock = unlock.clone();
        let mediator = mediator.clone();
        let pipe = pipe.clone();
        async move {
            let _guard = pipe.lock().await;
            let store = Store::open(&file, &unlock).unwrap();
            let controller = &store.data.dids[0];
            let routes: Vec<_> = store
                .data
                .dids
                .iter()
                .filter(|d| d.service.as_deref() == Some(&mediator))
                .map(|d| &d.did)
                .collect();
            println!(
                "{}",
                json!({"body":body,"wallet":controller.did,"publicKey":controller.key_agreement.public().to_jwk(),"routes":routes})
            );
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            if line.trim() == "202" {
                (StatusCode::ACCEPTED, String::new())
            } else {
                (StatusCode::OK, line)
            }
        }
    };
    let app = Router::new().route(&path, post(relay));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let invitation = json!({"id":"probe","type":protocols::OOB_INVITATION,"from":m.0,"body":{"accept":["didcomm/v2"]}});
    let (grant, _) = receiver
        .connect_mediator(&invitation.to_string())
        .await
        .unwrap();
    assert_eq!(grant.routing_did, m.0);
    assert!(receiver.start_live_delivery().await.is_err());
    assert!(!receiver.mediation().unwrap().live_delivery);
    let invite = receiver.create_invitation(None, None, false).await.unwrap();
    assert_eq!(
        receiver.mediation().unwrap().recipient_dids,
        vec![invite.did]
    );
    let sender = Agent::open(AgentConfig::default()).unwrap();
    sender
        .start_http_inbound("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let connection = sender.accept_invitation(&invite.url).await.unwrap();
    assert_eq!(receiver.pickup().await.unwrap(), 1);
    sender
        .send_basic_message(&connection.id, "queued through the mediator")
        .await
        .unwrap();
    assert!(receiver.basic_messages(None).is_empty());
    assert_eq!(receiver.pickup().await.unwrap(), 1);
    assert_eq!(
        receiver.basic_messages(None)[0].content,
        "queued through the mediator"
    );
    assert_eq!(receiver.pickup().await.unwrap(), 0);
}
