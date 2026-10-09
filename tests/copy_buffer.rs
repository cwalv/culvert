//! A forwarded connection reads its local socket through buffers of
//! `forward.copy_buffer_bytes`, on the listening and the dialing side: no
//! `Data` frame the peer receives is larger.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};

use culvert::config::Config;
use culvert::forward::{DialPolicy, Endpoint, Forward};
use culvert::hello::{Hello, Record, SessionRole, PROTOCOL};
use culvert::keys;
use culvert::proto::{Frame, StreamId};
use culvert::secure::SecureChannel;
use culvert::session::{self, Role, SessionConfig};
use culvert::transport::mem;

mod stack;
use stack::quiet;

const BOUND: Duration = Duration::from_secs(10);
const SENT: usize = 256 * 1024;

/// A local server that writes `SENT` bytes to whoever connects.
async fn source() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = sock.write_all(&[5u8; SENT]).await;
                let _ = sock.flush().await;
                std::future::pending::<()>().await;
            });
        }
    });
    addr
}

fn free_port() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    format!("127.0.0.1:{port}")
}

/// Our session, running `forwards` and allowed to dial `target`, against a
/// raw peer that advertises a window large enough to need no credit.
async fn session(copy_buffer: u32, forwards: Vec<Forward>, target: SocketAddr) -> SecureChannel {
    let us = keys::generate().unwrap();
    let peer = keys::generate().unwrap();
    let mut tuning = Config::default();
    tuning.forward.copy_buffer_bytes = copy_buffer;
    tuning.forward.probe.enabled = false;
    let cfg = quiet(SessionConfig::new(
        us.private.clone(),
        peer.public.clone(),
        forwards,
        Arc::new(DialPolicy::parse(&[format!("tcp:{target}")]).unwrap()),
        tuning,
    ));
    let hello = Hello {
        liveness: true,
        record: Some(Record {
            protocol: PROTOCOL,
            build: "peer".into(),
            transport: "mem".into(),
            window: Some(4 * SENT as u32),
            admission: false,
            role: None,
            instance: None,
            take_over: false,
            pong: false,
            refusals: false,
        }),
    }
    .encode();
    let (a, b) = mem::duplex();
    let (ours, theirs) = timeout(BOUND, async {
        tokio::join!(
            session::establish(Box::new(a), &cfg, Role::Initiator),
            SecureChannel::responder(Box::new(b), &peer.private, &us.public, &hello),
        )
    })
    .await
    .expect("handshake hung");
    let mux = ours.unwrap();
    tokio::spawn(async move {
        session::run(mux, &cfg, SessionRole::Main, std::future::pending()).await
    });
    theirs.unwrap()
}

/// The largest `Data` payload of stream `id` among the first `SENT` bytes.
async fn largest_frame(peer: &mut SecureChannel, id: StreamId) -> usize {
    let (mut got, mut largest) = (0, 0);
    while got < SENT {
        let bytes = timeout(BOUND, peer.recv())
            .await
            .expect("the forwarded bytes stopped")
            .unwrap()
            .expect("our side hung up");
        if let Frame::Data { id: of, bytes } = Frame::decode(&bytes).unwrap() {
            if of == id {
                got += bytes.len();
                largest = largest.max(bytes.len());
            }
        }
    }
    largest
}

/// The peer asks us to dial the source; returns the largest frame back.
async fn dialing_side(copy_buffer: u32) -> usize {
    let target = source().await;
    let mut peer = session(copy_buffer, vec![], target).await;
    let open = Frame::Open {
        id: 2,
        dial: format!("tcp:{target}"),
    };
    peer.send(&open.encode()).await.unwrap();
    largest_frame(&mut peer, 2).await
}

/// A local client of our forward listener sends; returns the largest frame
/// the peer receives.
async fn listening_side(copy_buffer: u32) -> usize {
    let target = source().await;
    let listen = free_port();
    let forward = Forward {
        listen: Endpoint::Tcp(listen.clone()),
        dial_on_peer: Endpoint::Tcp(target.to_string()),
    };
    let mut peer = session(copy_buffer, vec![forward], target).await;
    let deadline = Instant::now() + BOUND;
    let mut client = loop {
        match TcpStream::connect(&listen).await {
            Ok(s) => break s,
            Err(e) => assert!(Instant::now() < deadline, "connect {listen}: {e}"),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    client.write_all(&[6u8; SENT]).await.unwrap();
    largest_frame(&mut peer, 1).await
}

#[tokio::test]
async fn forwarded_reads_follow_the_copy_buffer() {
    let small = 4 * 1024;
    let chunk = Config::default().mux.max_chunk_bytes as usize;
    for (side, largest) in [
        ("dialing", dialing_side(small as u32).await),
        ("listening", listening_side(small as u32).await),
    ] {
        assert!(largest <= small, "{side}: a {largest} byte frame");
    }
    for (side, largest) in [
        ("dialing", dialing_side(64 * 1024).await),
        ("listening", listening_side(64 * 1024).await),
    ] {
        assert_eq!(largest, chunk, "{side}");
    }
}
