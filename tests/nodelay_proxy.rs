//! `TCP_NODELAY` on the ws client's socket when it reaches the server through
//! an HTTP `CONNECT` proxy. Its own test binary, since the proxy is chosen
//! through the process environment.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use culvert::config::Config;
use culvert::forward::DialPolicy;
use culvert::keys;
use culvert::serve;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::ws::WsClientTransport;

mod sockets;

use sockets::sockets;

mod stack;
use stack::quiet;

const BOUND: Duration = Duration::from_secs(10);

/// A proxy that answers every `CONNECT` with `200` and splices; reports each
/// target it was asked for, with the address the request came from.
async fn connect_proxy() -> (SocketAddr, mpsc::UnboundedReceiver<(String, SocketAddr)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (asked_tx, asked_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut client, from)) = listener.accept().await {
            let asked_tx = asked_tx.clone();
            tokio::spawn(async move {
                let mut head = vec![];
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if client.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head);
                let Some(target) = head
                    .strip_prefix("CONNECT ")
                    .and_then(|rest| rest.split_whitespace().next())
                else {
                    return;
                };
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                let _ = asked_tx.send((target.to_string(), from));
                if client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_ok()
                {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
            });
        }
    });
    (addr, asked_rx)
}

/// Sets up a ws session through the proxy and returns the `TCP_NODELAY` of
/// the client's socket to the proxy.
async fn proxied_link(
    proxy: SocketAddr,
    asked: &mut mpsc::UnboundedReceiver<(String, SocketAddr)>,
    tuning: Config,
) -> Vec<bool> {
    let server_keys = keys::generate().unwrap();
    let client_keys = keys::generate().unwrap();
    let policy = Arc::new(DialPolicy::parse(&[]).unwrap());
    let server_cfg = quiet(SessionConfig::new(
        server_keys.private.clone(),
        client_keys.public.clone(),
        vec![],
        policy.clone(),
        tuning.clone(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap();
    let link = tuning.transport.clone();
    let serving =
        tokio::spawn(
            async move { serve::listen(listener, serve::router("", server_cfg), &link).await },
        );
    let client_cfg = quiet(SessionConfig::new(
        client_keys.private,
        server_keys.public,
        vec![],
        policy,
        tuning,
    ));

    let t = WsClientTransport::connect(&format!("http://{server}"), &client_cfg.tuning)
        .await
        .unwrap();
    let _mux = session::establish(Box::new(t), &client_cfg, Role::Initiator)
        .await
        .unwrap();
    let (target, client) = asked
        .try_recv()
        .expect("the ws dial did not go through the proxy");
    assert_eq!(target, server.to_string());
    let found = sockets(&[client], &[]);
    assert!(found.iter().all(|(_, peer, _)| *peer == proxy), "{found:?}");
    serving.abort();
    found.into_iter().map(|(_, _, nodelay)| nodelay).collect()
}

#[tokio::test]
async fn the_ws_socket_to_a_connect_proxy_follows_the_config() {
    let (proxy, mut asked) = connect_proxy().await;
    std::env::set_var("http_proxy", format!("http://{proxy}"));
    for on in [true, false] {
        let mut tuning = Config::default();
        tuning.transport.tcp_nodelay = on;
        let found = timeout(BOUND, proxied_link(proxy, &mut asked, tuning))
            .await
            .expect("session through the proxy timed out");
        assert_eq!(found, [on], "configured {on}");
    }
}
