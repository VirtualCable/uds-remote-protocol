// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com
// Author: Andres Schumann, aschumann at virtualcable dot es

//! UDP detection end-to-end tests (§4.2): after the TCP handshake the server
//! offers a UDP leg (`UdpOffer`), the client probes it, and lossy channels
//! only move to UDP if a valid `ProbeAck` comes back.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use protocol::crypt::{consts, derive_datagram_keys};
use protocol::{ControlMessage, Probe, ProbeAck, SESSION_STAGE_DISPLAY, channel};
use transport::{
    Connector, DirectConnector, DirectListener, EncryptedDatagram, EncryptedStream, Target,
    TransportError, await_udp_confirmation, await_udp_confirmation_ack, confirm_udp,
    confirm_udp_ack, udp_detect, udp_detect_with_progress, udp_offer,
};

fn ticket() -> [u8; consts::TICKET_LENGTH] {
    [0x42; consts::TICKET_LENGTH]
}

fn secret() -> [u8; consts::KEY_LENGTH] {
    [0x07; consts::KEY_LENGTH]
}

/// Monotonic-ish micros clock for probe timestamps.
fn micros() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap()
}

async fn server_side(
    addr_tx: tokio::sync::oneshot::Sender<SocketAddr>,
    answer_probes: bool,
    progress_first: bool,
) {
    let listener = DirectListener::bind("127.0.0.1:0").await.unwrap();
    addr_tx.send(listener.local_addr().unwrap()).unwrap();

    let (raw, _) = listener.accept().await.unwrap();
    let mut stream = EncryptedStream::server_handshake(raw, &secret(), None)
        .await
        .unwrap();
    if progress_first {
        let stage = ControlMessage::SessionProgress {
            stage: SESSION_STAGE_DISPLAY,
        };
        stream
            .send(channel::CONTROL, &stage.encode().unwrap())
            .await
            .unwrap();
    }
    let (pending, token) = udp_offer(&mut stream, "127.0.0.1:0", &ticket(), &secret())
        .await
        .unwrap();

    if !answer_probes {
        // Blackhole: UDP is offered but never answered (filtered network).
        tokio::time::sleep(Duration::from_secs(2)).await;
        return;
    }

    // The datagram leg uses the SAME per-session salt as the stream (§6.1).
    let salt = *stream
        .session_salt()
        .expect("the server handshake sets the session salt");
    let mut leg = answer_probe(salt, pending, token).await;

    // Then echo one datagram to prove the leg carries real traffic.
    let mut buf = [0u8; 256];
    let (ch, n) = leg.recv_into(&mut buf).await.unwrap();
    leg.send(ch, &buf[..n]).await.unwrap();
}

/// Waits for the first detection probe on the offered leg and answers it.
async fn answer_probe(
    salt: [u8; consts::SESSION_SALT_LENGTH],
    pending: transport::PendingUdpTransport,
    token: [u8; consts::TOKEN_LENGTH],
) -> EncryptedDatagram<transport::UdpTransport> {
    let (udp, first) = pending.wait_first(&token).await.unwrap();
    let keys = derive_datagram_keys(&ticket(), &salt, &secret()).unwrap();
    let mut leg = EncryptedDatagram::new(udp, &keys.s2c, &keys.c2s, &token);

    // Answer the detection probe(s) with NTP-style timestamps.
    let mut first_buf = [0u8; 256];
    if let Some((ch, n)) = leg.decrypt_received(&first, &mut first_buf).unwrap() {
        let probe = Probe::decode(&first_buf[..n]).unwrap();
        let ack = ProbeAck {
            t1: probe.t1,
            t2: micros(),
            t3: micros(),
        };
        leg.send(ch, &ack.encode()).await.unwrap();
    }
    leg
}

async fn client_stream(addr: SocketAddr) -> EncryptedStream<Box<dyn transport::ReliableTransport>> {
    let connector = DirectConnector::new();
    let (raw, _) = connector
        .connect(&Target::new(addr, ticket(), secret()))
        .await
        .unwrap();
    EncryptedStream::client_handshake(raw, &ticket(), &secret(), 0, (0, 0))
        .await
        .unwrap()
}

#[tokio::test]
async fn udp_detection_succeeds_end_to_end() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server_side(tx, true, false));
    let addr = rx.await.unwrap();

    let mut stream = client_stream(addr).await;
    let leg = udp_detect(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        3,
        Duration::from_millis(300),
    )
    .await
    .unwrap()
    .expect("UDP must be detected when the server answers");

    // Loopback RTT is tiny but the measurement must be sane (< 1 s).
    assert!(leg.initial_rtt_micros < 1_000_000);

    // The leg carries real encrypted traffic.
    let mut dgram = leg.dgram;
    dgram.send(channel::CONTROL, b"ping").await.unwrap();
    let mut buf = [0u8; 64];
    let (_ch, n) = dgram.recv_into(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping");

    server.await.unwrap();
}

#[tokio::test]
async fn wait_first_ignores_tokenless_datagrams() {
    // §18.78: an unsolicited datagram must not lock the UDP peer before
    // authentication; only a datagram carrying the session token may.
    use transport::UdpTransport;
    let pending = UdpTransport::accept_first("127.0.0.1:0").unwrap();
    let port = pending.local_addr().unwrap().port();
    let token = [0x5Au8; consts::TOKEN_LENGTH];

    let attacker =
        UdpTransport::connect("127.0.0.1:0", format!("127.0.0.1:{port}").parse().unwrap())
            .await
            .unwrap();
    attacker.send_raw(b"unauthenticated junk").await.unwrap();

    let legit = UdpTransport::connect("127.0.0.1:0", format!("127.0.0.1:{port}").parse().unwrap())
        .await
        .unwrap();
    let mut probe = token.to_vec();
    probe.extend_from_slice(b"probe");
    legit.send_raw(&probe).await.unwrap();

    let (_udp, first) = tokio::time::timeout(Duration::from_secs(2), pending.wait_first(&token))
        .await
        .expect("the legit datagram must win the lock")
        .unwrap();
    assert_eq!(first, probe, "tokenless junk must be ignored");
}

#[tokio::test]
async fn udp_detection_falls_back_on_silence() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server_side(tx, false, false));
    let addr = rx.await.unwrap();

    let mut stream = client_stream(addr).await;
    let leg = udp_detect(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        2,
        Duration::from_millis(100),
    )
    .await
    .unwrap();

    assert!(leg.is_none(), "no ProbeAck -> lossy channels stay on TCP");
    server.await.unwrap();
}

#[tokio::test]
async fn udp_detection_reports_progress_sent_before_the_offer() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(server_side(tx, true, true));
    let addr = rx.await.unwrap();

    let mut stream = client_stream(addr).await;
    let stages = std::sync::Mutex::new(Vec::new());
    let leg = udp_detect_with_progress(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        3,
        Duration::from_millis(300),
        Duration::from_secs(60),
        None,
        |stage| stages.lock().unwrap().push(stage),
    )
    .await
    .unwrap()
    .expect("UDP must be detected after the progress stage");

    assert_eq!(*stages.lock().unwrap(), vec![SESSION_STAGE_DISPLAY]);
    assert!(leg.initial_rtt_micros < 1_000_000);

    // The server waits for one datagram to echo before it finishes.
    let mut dgram = leg.dgram;
    dgram.send(channel::CONTROL, b"ping").await.unwrap();
    let mut buf = [0u8; 64];
    let (_ch, n) = dgram.recv_into(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping");

    server.await.unwrap();
}

async fn silent_server(addr_tx: tokio::sync::oneshot::Sender<SocketAddr>) {
    let listener = DirectListener::bind("127.0.0.1:0").await.unwrap();
    addr_tx.send(listener.local_addr().unwrap()).unwrap();

    let (raw, _) = listener.accept().await.unwrap();
    let _stream = EncryptedStream::server_handshake(raw, &secret(), None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn udp_detection_gives_up_when_no_offer_arrives() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(silent_server(tx));
    let addr = rx.await.unwrap();

    let mut stream = client_stream(addr).await;
    let result = udp_detect_with_progress(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        3,
        Duration::from_millis(300),
        Duration::from_millis(200),
        None,
        |_| {},
    )
    .await;

    match result {
        Err(TransportError::UnexpectedMessage(msg)) if msg.contains("no UDP offer") => {}
        Err(e) => panic!("expected the offer timeout, got: {e}"),
        Ok(_) => panic!("expected the offer timeout, got a UDP leg"),
    }
    server.await.unwrap();
}

async fn stray_channel_server(addr_tx: tokio::sync::oneshot::Sender<SocketAddr>) {
    let listener = DirectListener::bind("127.0.0.1:0").await.unwrap();
    addr_tx.send(listener.local_addr().unwrap()).unwrap();

    let (raw, _) = listener.accept().await.unwrap();
    let mut stream = EncryptedStream::server_handshake(raw, &secret(), None)
        .await
        .unwrap();
    let stage = ControlMessage::SessionProgress {
        stage: SESSION_STAGE_DISPLAY,
    };
    stream
        .send(channel::INPUT, &stage.encode().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn progress_on_another_channel_is_not_accepted() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(stray_channel_server(tx));
    let addr = rx.await.unwrap();

    let mut stream = client_stream(addr).await;
    let stages = std::sync::Mutex::new(Vec::new());
    let result = udp_detect_with_progress(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        3,
        Duration::from_millis(300),
        Duration::from_secs(60),
        None,
        |stage| stages.lock().unwrap().push(stage),
    )
    .await;

    assert!(
        stages.lock().unwrap().is_empty(),
        "stage from a non-control channel was reported"
    );
    match result {
        Err(TransportError::UnexpectedMessage(msg)) if msg.contains("channel") => {}
        Err(e) => panic!("expected the channel error, got: {e}"),
        Ok(_) => panic!("a non-control channel must not be accepted"),
    }
    server.await.unwrap();
}

/// Serves one detection with UDP offered on `preferred`; returns the port actually bound.
async fn serve_detection_on(
    addr_tx: tokio::sync::oneshot::Sender<SocketAddr>,
    preferred: String,
) -> u16 {
    let listener = DirectListener::bind("127.0.0.1:0").await.unwrap();
    addr_tx.send(listener.local_addr().unwrap()).unwrap();

    let (raw, _) = listener.accept().await.unwrap();
    let mut stream = EncryptedStream::server_handshake(raw, &secret(), None)
        .await
        .unwrap();
    let (pending, token) = udp_offer(&mut stream, &preferred, &ticket(), &secret())
        .await
        .unwrap();
    let bound = pending.local_addr().unwrap().port();
    let salt = *stream
        .session_salt()
        .expect("the server handshake sets the session salt");
    let _leg = answer_probe(salt, pending, token).await;
    bound
}

#[tokio::test]
async fn udp_offer_binds_the_preferred_port_when_it_is_free() {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let free = probe.local_addr().unwrap();
    drop(probe);

    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_detection_on(tx, free.to_string()));
    let addr = rx.await.unwrap();

    let mut stream = client_stream(addr).await;
    let leg = udp_detect(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        3,
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    assert!(
        leg.is_some(),
        "the probe must be answered on the announced port"
    );
    assert_eq!(server.await.unwrap(), free.port());
}

#[tokio::test]
async fn udp_offer_falls_back_when_the_preferred_port_is_busy() {
    // Holding the socket makes the preferred bind fail; the offer must still go out.
    let busy = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let busy_addr = busy.local_addr().unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_detection_on(tx, busy_addr.to_string()));
    let addr = rx.await.unwrap();

    let mut stream = client_stream(addr).await;
    let leg = udp_detect(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        3,
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    assert!(leg.is_some(), "the fallback port must answer the probe");
    assert_ne!(server.await.unwrap(), busy_addr.port());
    drop(busy);
}

async fn serve_udp_confirmation(
    addr_tx: tokio::sync::oneshot::Sender<SocketAddr>,
    confirmation_timeout: Duration,
) -> bool {
    let listener = DirectListener::bind("127.0.0.1:0").await.unwrap();
    addr_tx.send(listener.local_addr().unwrap()).unwrap();
    let (raw, _) = listener.accept().await.unwrap();
    let mut stream = EncryptedStream::server_handshake(raw, &secret(), None)
        .await
        .unwrap();
    let (pending, token) = udp_offer(&mut stream, "127.0.0.1:0", &ticket(), &secret())
        .await
        .unwrap();
    let salt = *stream.session_salt().expect("session salt");
    let _leg = answer_probe(salt, pending, token).await;
    let confirmed = await_udp_confirmation(&mut stream, confirmation_timeout)
        .await
        .unwrap();
    if confirmed {
        confirm_udp_ack(&mut stream).await.unwrap();
    }
    stream
        .send(
            channel::CONTROL,
            &ControlMessage::Keepalive.encode().unwrap(),
        )
        .await
        .unwrap();
    confirmed
}

#[tokio::test]
async fn udp_confirmation_activates_the_leg_on_both_peers() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_udp_confirmation(tx, Duration::from_secs(1)));
    let addr = rx.await.unwrap();
    let mut stream = client_stream(addr).await;
    let leg = udp_detect(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        1,
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    assert!(leg.is_some());

    confirm_udp(&mut stream).await.unwrap();
    assert!(
        await_udp_confirmation_ack(&mut stream, Duration::from_secs(1))
            .await
            .unwrap()
    );

    assert!(server.await.unwrap());
    let mut buf = [0u8; 64];
    let (ch, n) = stream.recv_into(&mut buf).await.unwrap();
    assert_eq!(ch, channel::CONTROL);
    assert_eq!(
        ControlMessage::decode(&buf[..n]).unwrap(),
        ControlMessage::Keepalive
    );
}

#[tokio::test]
async fn missing_udp_confirmation_keeps_the_reliable_stream_usable() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(serve_udp_confirmation(tx, Duration::from_millis(50)));
    let addr = rx.await.unwrap();
    let mut stream = client_stream(addr).await;
    let leg = udp_detect(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        1,
        Duration::from_millis(300),
    )
    .await
    .unwrap();
    assert!(leg.is_some());

    assert!(!server.await.unwrap());
    let mut buf = [0u8; 64];
    let (ch, n) = stream.recv_into(&mut buf).await.unwrap();
    assert_eq!(ch, channel::CONTROL);
    assert_eq!(
        ControlMessage::decode(&buf[..n]).unwrap(),
        ControlMessage::Keepalive
    );
}

#[tokio::test]
async fn udp_detection_can_probe_the_local_relay_instead_of_the_offered_port() {
    let (addr_tx, addr_rx) = tokio::sync::oneshot::channel();
    let (relay_tx, relay_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let relay = transport::UdpTransport::accept_first("127.0.0.1:0").unwrap();
        relay_tx.send(relay.local_addr().unwrap().port()).unwrap();
        let listener = DirectListener::bind("127.0.0.1:0").await.unwrap();
        addr_tx.send(listener.local_addr().unwrap()).unwrap();
        let (raw, _) = listener.accept().await.unwrap();
        let mut stream = EncryptedStream::server_handshake(raw, &secret(), None)
            .await
            .unwrap();
        let (offered, token) = udp_offer(&mut stream, "127.0.0.1:0", &ticket(), &secret())
            .await
            .unwrap();
        drop(offered);
        let salt = *stream.session_salt().expect("session salt");
        let _leg = answer_probe(salt, relay, token).await;
    });
    let addr = addr_rx.await.unwrap();
    let relay_port = relay_rx.await.unwrap();
    let mut stream = client_stream(addr).await;
    let leg = udp_detect_with_progress(
        &mut stream,
        addr.ip(),
        &ticket(),
        &secret(),
        micros,
        1,
        Duration::from_millis(300),
        Duration::from_secs(1),
        Some(relay_port),
        |_| {},
    )
    .await
    .unwrap();

    assert!(leg.is_some(), "the probe must reach the local relay");
    server.await.unwrap();
}
