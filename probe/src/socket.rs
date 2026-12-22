//! Exercise ticket redemption and live acknowledgements independently of the wallet connection pool.
use super::*;
use futures_util::{SinkExt, StreamExt};
use tokio::{
    net::TcpStream,
    time::{timeout, Duration},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Error, Message as Frame},
    MaybeTlsStream, WebSocketStream,
};
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn offer(wallet: &Wallet) -> Message {
    let mut request = protocols::pickup_live_delivery_change(true);
    request.body["request_socket"] = json!(true);
    wallet.expect(request, protocols::PICKUP_STATUS)
}
async fn upgrade(wallet: &Wallet<'_>, ticket: &Message) -> Option<Socket> {
    let doc = resolve_local(wallet.mediator).unwrap();
    let uri = doc.didcomm_v2_services()[0].uri.replacen("http", "ws", 1);
    let mut req = uri.into_client_request().unwrap();
    let token = ticket.body_str("socket_ticket").unwrap();
    req.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    match connect_async(req).await {
        Ok((ws, _)) => Some(ws),
        Err(Error::Http(response)) if response.status() == 403 => None,
        _ => panic!("unexpected upgrade response"),
    }
}
fn enable(wallet: &Wallet, ticket: &Message) -> Frame {
    let mut change = protocols::pickup_live_delivery_change(true);
    change.body["socket_nonce"] = ticket.body["socket_nonce"].clone();
    Frame::Text(wallet.pack(change).into())
}
async fn read(ws: &mut Socket, wallet: &Wallet<'_>) -> Message {
    let frame = timeout(Duration::from_secs(10), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let opened = unpack(&frame.into_data(), &LocalResolver, wallet.me).unwrap();
    assert!(opened.metadata.authenticated);
    assert_eq!(opened.message.from.as_deref(), Some(wallet.mediator));
    opened.message
}
async fn closed(ws: &mut Socket) {
    let frame = timeout(Duration::from_secs(5), ws.next()).await.unwrap();
    assert!(matches!(frame, Some(Ok(Frame::Close(_))) | None));
}

#[tokio::main]
pub async fn check(b: &Wallet<'_>, other: &Wallet<'_>, inner: &Value, route: &str) {
    if std::env::var_os("OWT_LOCAL_MIGRATION").is_some() {
        let expired = offer(b);
        assert_eq!(post("fixture:expire-tickets").0, 204);
        assert!(upgrade(b, &expired).await.is_none());
    }
    let ticket = offer(b);
    let mut wrong = upgrade(b, &ticket).await.unwrap();
    assert!(upgrade(b, &ticket).await.is_none());
    wrong.send(enable(other, &ticket)).await.unwrap();
    closed(&mut wrong).await;
    drop(wrong);

    let ticket = offer(b);
    let mut ws = upgrade(b, &ticket).await.unwrap();
    let first = enable(b, &ticket);
    ws.send(first.clone()).await.unwrap();
    assert_eq!(read(&mut ws, b).await.body["live_delivery"], true);
    if std::env::var_os("OWT_LOCAL_MIGRATION").is_some() {
        agent::fixture("hibernate");
    } else {
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
    assert_eq!(forward(inner, route, b.mediator), 202);
    let live = read(&mut ws, b).await;
    assert_eq!(live.type_, protocols::PICKUP_DELIVERY);
    let id = live.attachments.unwrap()[0].id.clone().unwrap();
    let mut status = protocols::pickup_status_request();
    status.body["report_resume"] = json!(true);
    ws.send(Frame::Text(b.pack(status).into())).await.unwrap();
    assert_eq!(
        read(&mut ws, b).await.body["socket_resumed"],
        true,
        "the socket must survive a new Durable Object instance"
    );
    eprintln!("wire: confirmed the same socket survived a mailbox instance change");
    // The one message is on offer to this socket, so there is nothing else to deliver
    ws.send(Frame::Text(
        b.pack_as_is(protocols::pickup_delivery_request(1)).into(),
    ))
    .await
    .unwrap();
    let nothing = read(&mut ws, b).await;
    assert_eq!(nothing.type_, protocols::PICKUP_DELIVERY);
    assert!(nothing.attachments.is_some_and(|a| a.is_empty()));
    // A receipt without return_route leaves the socket open; this one is for no message
    ws.send(Frame::Text(
        b.pack_as_is(protocols::pickup_messages_received(&["none".into()]))
            .into(),
    ))
    .await
    .unwrap();
    ws.send(Frame::Text(
        b.pack(protocols::pickup_status_request()).into(),
    ))
    .await
    .unwrap();
    assert_eq!(read(&mut ws, b).await.type_, protocols::PICKUP_STATUS);
    ws.send(first).await.unwrap();
    closed(&mut ws).await;
    drop(ws);
    let replay = b.expect(
        protocols::pickup_delivery_request(1),
        protocols::PICKUP_DELIVERY,
    );
    assert_eq!(
        replay.attachments.unwrap()[0].id.as_deref(),
        Some(id.as_str())
    );

    let ticket = offer(b);
    let mut ws = upgrade(b, &ticket).await.unwrap();
    ws.send(enable(b, &ticket)).await.unwrap();
    assert_eq!(read(&mut ws, b).await.body["live_delivery"], true);
    let unused = offer(b);
    assert_eq!(post("revoke-fixture-b").0, 204);
    closed(&mut ws).await;
    assert!(upgrade(b, &unused).await.is_none());
    eprintln!("wire: rejected ticket reuse, wrong controller and replay; redelivery and revocation passed");
}
