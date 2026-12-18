//! Real wallet agents (owt-agent, as the Tauri app runs it) using the mediator directly over HTTP(S): no relay,
//! no bearer, enrolled by the invitations the runner minted.
use owt_agent::{Agent, AgentConfig, MemoryKeyStore, Unlock};
use std::{path::Path, sync::Arc, time::Duration};

fn wallet(file: &Path, unlock: &Unlock) -> Agent {
    Agent::open(AgentConfig { data_file: Some(file.to_path_buf()), unlock: Some(unlock.clone()), ..Default::default() })
        .unwrap()
}

#[tokio::main]
pub async fn run(dir: &str, invitation: &str, second: &str) {
    let file = Path::new(dir).join("receiver.owt");
    let unlock = Unlock::KeyStore(Arc::new(MemoryKeyStore::default()));
    let receiver = wallet(&file, &unlock);
    let mediator = serde_json::from_str::<serde_json::Value>(invitation).unwrap()["from"].as_str().unwrap().to_string();

    // As the app's Settings → Mediator does
    let (grant, _) = receiver.connect_mediator(invitation).await.unwrap();
    assert_eq!(grant.routing_did, mediator);
    assert!(receiver.start_live_delivery().await.is_err(), "this mediator has no live delivery yet");
    eprintln!("agent: mediation granted");

    let invite = receiver.create_invitation(None, None, false).await.unwrap();
    assert_eq!(receiver.mediation().unwrap().recipient_dids, vec![invite.did.clone()]);
    assert_eq!(receiver.mediator_keylist().await.unwrap(), vec![invite.did.clone()]);

    // A wallet without a mediator (its own HTTP endpoint) connects and writes while the receiver is "offline"
    let sender = Agent::open(AgentConfig::default()).unwrap();
    sender.start_http_inbound("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let connection = sender.accept_invitation(&invite.url).await.unwrap();
    assert_eq!(receiver.pickup().await.unwrap(), 1, "the trust ping");
    sender.send_basic_message(&connection.id, "queued through the mediator").await.unwrap();
    assert!(receiver.basic_messages(None).is_empty());
    eprintln!("agent: connected through the mediator");

    // The receiver closes and reopens its wallet before picking up
    drop(receiver);
    if std::env::var_os("OWT_LOCAL_MIGRATION").is_some() {
        println!("simulate-upgrade");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
    }
    let receiver = wallet(&file, &unlock);
    assert_eq!(receiver.pickup().await.unwrap(), 1);
    assert_eq!(receiver.basic_messages(None)[0].content, "queued through the mediator");
    assert_eq!(receiver.pickup().await.unwrap(), 0);
    let mediator_connection = receiver.mediation().unwrap().connection_id;
    let theirs = receiver.connections().into_iter().find(|c| c.id != mediator_connection).unwrap();
    receiver.send_basic_message(&theirs.id, "and back").await.unwrap();
    for _ in 0..50 {
        if sender.basic_messages(None).iter().any(|m| m.content == "and back") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(sender.basic_messages(None).iter().any(|m| m.content == "and back"));
    eprintln!("agent: offline delivery after reopening the wallet, and a reply");

    // An invitation enrolls one wallet; another wallet's mailbox is its own
    let other = Agent::open(AgentConfig::default()).unwrap();
    let refused = other.connect_mediator(invitation).await.unwrap_err().to_string();
    assert!(refused.contains("not-enrolled"), "{refused}");
    other.connect_mediator(second).await.unwrap();
    sender.send_basic_message(&connection.id, "for the receiver only").await.unwrap();
    assert_eq!(other.pickup().await.unwrap(), 0);
    assert_eq!(receiver.pickup().await.unwrap(), 1);
    eprintln!("agent: single-use invitations, separate mailboxes");

    // Deleting the connection takes its DID off the mediator, which then refuses messages for it
    receiver.delete_connection(&theirs.id).await.unwrap();
    assert!(receiver.mediator_keylist().await.unwrap().is_empty());
    assert!(sender.send_basic_message(&connection.id, "too late").await.is_err());
    eprintln!("agent: route removed with the connection");
}
