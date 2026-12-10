//! Protocol negotiation over the platform transport (LLP 1016.000).
use super::*;
use ibex2::grant::GrantSet;
use std::io::{Read, Write};

#[test]
#[ignore = "async lane: real WebSocket handshake"]
fn socket_protocols_reach_the_peer_and_report_the_selection() {
    protocols(ibex2::host::Host::new);
}

#[test]
#[ignore = "async lane: real WebSocket handshake"]
fn socket_protocols_on_portable_transport() {
    protocols(crate::tests::abort::portable_host);
}

fn protocols(host: fn() -> ibex2::host::Host) {
    for (offer, selected, accepted) in [
        (vec!["chat.v2", "Chat.v2", "chat.v1"], Some("chat.v1"), true),
        (vec![], None, true),
        (vec!["chat.v2"], None, false),
        (vec!["chat.v2"], Some("unknown"), false),
        (vec![], Some("unknown"), false),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let expected = offer.join(",");
        let peer = std::thread::spawn(move || {
            let (mut wire, _) = listener.accept().unwrap();
            wire.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") {
                assert_eq!(wire.read(&mut byte).unwrap(), 1);
                head.push(byte[0]);
            }
            let head = String::from_utf8(head).unwrap();
            let header = |name: &str| {
                head.lines()
                    .find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case(name).then(|| value.trim())
                    })
                    .unwrap_or("")
            };
            assert_eq!(header("sec-websocket-protocol").replace(" ", ""), expected);
            let accept = ibex2::stdlib::websocket::accept_key(header("sec-websocket-key"));
            let selected = selected
                .map(|s| format!("Sec-WebSocket-Protocol: {s}\r\n"))
                .unwrap_or_default();
            write!(wire, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{selected}\r\n").unwrap();
            let _ = wire.write_all(b"\x81\x05hello");
            let _ = wire.read(&mut byte);
        });
        let grants = GrantSet::parse(&format!("net.websocket {url}")).unwrap();
        let bindings = host().endow(grants);
        let abort = AbortController::new();
        let mut request = Request::get(&url).protocols(offer).unwrap();
        request.stream = true;
        let opened = open_socket(&bindings, request, &abort);
        assert_eq!(opened.is_ok(), accepted, "selection {selected:?}");
        if let Ok(Opened::Socket(mut socket, _)) = opened {
            assert_eq!(socket.protocol(), selected.unwrap_or(""));
            assert!(matches!(socket.next(), Ok(Incoming::Text(s)) if s == "hello"));
            abort.abort();
        }
        peer.join().unwrap();
    }
    let request = Request::get("ws://127.0.0.1:1").protocols(["bad/name"]);
    assert!(request.unwrap_err().contains("bad/name"));
}

#[test]
#[ignore = "async lane: real WebSocket handshake"]
fn socket_request_headers_reach_the_peer() {
    request_headers(ibex2::host::Host::new);
}

#[test]
#[ignore = "async lane: real WebSocket handshake"]
fn socket_request_headers_on_portable_transport() {
    request_headers(crate::tests::abort::portable_host);
}

/// A server that authenticates the upgrade itself gets the request's headers.
fn request_headers(host: fn() -> ibex2::host::Host) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let peer = std::thread::spawn(move || {
        let (mut wire, _) = listener.accept().unwrap();
        wire.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(wire.read(&mut byte).unwrap(), 1);
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let header = |name: &str| {
            head.lines()
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_string())
                })
                .unwrap_or_default()
        };
        let accept = ibex2::stdlib::websocket::accept_key(&header("sec-websocket-key"));
        write!(wire, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
        let _ = wire.read(&mut byte);
        (header("authorization"), header("x-username"))
    });
    let grants = GrantSet::parse(&format!("net.websocket {url}")).unwrap();
    let bindings = host().endow(grants);
    let abort = AbortController::new();
    let mut request = Request::get(&url);
    request.stream = true;
    request.headers = vec![
        ("authorization".into(), "Bearer t0ken".into()),
        ("x-username".into(), "someone@example.com".into()),
    ];
    let opened = open_socket(&bindings, request, &abort);
    assert!(opened.is_ok());
    abort.abort();
    drop(opened);
    let (authorization, username) = peer.join().unwrap();
    assert_eq!(authorization, "Bearer t0ken");
    assert_eq!(username, "someone@example.com");
}

#[test]
fn a_socket_header_the_handshake_owns_is_refused_before_it_connects() {
    let grants = GrantSet::parse("net.websocket ws://127.0.0.1:1").unwrap();
    let bindings = ibex2::host::Host::new().endow(grants);
    let mut request = Request::get("ws://127.0.0.1:1/watch");
    request.stream = true;
    request.headers = vec![("sec-websocket-key".into(), "x".into())];
    match open_socket(&bindings, request, &AbortController::new()) {
        Err(Outcome::Failed { kind, message, .. }) => {
            assert_eq!(kind, FailureKind::Refused);
            assert!(
                message.contains("sets sec-websocket-key itself"),
                "{message}"
            );
        }
        _ => panic!("the header was not refused"),
    }
}
