//! The load: an HTTP "file" server answering `GET /<n>` with n bytes
//! (keep-alives off, so every GET opens a new tunnel stream), an echo server,
//! and the clients that time them.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::time::Instant;

const PATTERN_BYTES: usize = 1 << 20;
const IO_BUF: usize = 256 * 1024;
const MAX_HEAD: usize = 16 * 1024;

pub const FILE_SOCK: &str = "s/fs.sock";
pub const ECHO_SOCK: &str = "s/echo.sock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    Tcp(String),
    Unix(PathBuf),
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl Addr {
    async fn connect(&self) -> Result<Box<dyn Io>> {
        Ok(match self {
            Addr::Tcp(a) => {
                let s = TcpStream::connect(a)
                    .await
                    .with_context(|| format!("connect {a}"))?;
                s.set_nodelay(true)?;
                Box::new(s)
            }
            Addr::Unix(p) => Box::new(
                UnixStream::connect(p)
                    .await
                    .with_context(|| format!("connect {}", p.display()))?,
            ),
        })
    }
}

/// Serve files and echo on loopback TCP and on Unix sockets under `s/` until
/// killed; prints `<file port> <echo port>` once listening.
pub async fn servers() -> Result<()> {
    std::fs::create_dir_all("s")?;
    for p in [FILE_SOCK, ECHO_SOCK] {
        let _ = std::fs::remove_file(p);
    }
    let pattern: Arc<Vec<u8>> = Arc::new((0..PATTERN_BYTES).map(|i| i as u8).collect());
    let file_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let echo_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let file_unix = UnixListener::bind(FILE_SOCK)?;
    let echo_unix = UnixListener::bind(ECHO_SOCK)?;
    println!(
        "{} {}",
        file_tcp.local_addr()?.port(),
        echo_tcp.local_addr()?.port()
    );

    let tcp = |l: TcpListener, file: bool, pattern: Arc<Vec<u8>>| async move {
        while let Ok((s, _)) = l.accept().await {
            let _ = s.set_nodelay(true);
            tokio::spawn(handle(Box::new(s), file, pattern.clone()));
        }
    };
    let unix = |l: UnixListener, file: bool, pattern: Arc<Vec<u8>>| async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(handle(Box::new(s), file, pattern.clone()));
        }
    };
    tokio::join!(
        tcp(file_tcp, true, pattern.clone()),
        tcp(echo_tcp, false, pattern.clone()),
        unix(file_unix, true, pattern.clone()),
        unix(echo_unix, false, pattern),
    );
    Ok(())
}

async fn handle(mut s: Box<dyn Io>, file: bool, pattern: Arc<Vec<u8>>) {
    let _ = if file {
        serve_file(&mut s, &pattern).await
    } else {
        echo(&mut s).await
    };
}

async fn serve_file(s: &mut Box<dyn Io>, pattern: &[u8]) -> Result<()> {
    let (head, _) = read_head(s).await?;
    let size: usize = head
        .strip_prefix("GET /")
        .and_then(|r| r.split(' ').next())
        .and_then(|n| n.parse().ok())
        .context("bad request line")?;
    s.write_all(
        format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut left = size;
    while left > 0 {
        let n = left.min(pattern.len());
        s.write_all(&pattern[..n]).await?;
        left -= n;
    }
    s.shutdown().await?;
    Ok(())
}

async fn echo(s: &mut Box<dyn Io>) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        s.write_all(&buf[..n]).await?;
    }
}

/// Read up to the blank line; returns the head and any bytes past it.
async fn read_head(s: &mut Box<dyn Io>) -> Result<(String, Vec<u8>)> {
    let mut head = Vec::new();
    let mut buf = vec![0u8; IO_BUF];
    loop {
        let n = s.read(&mut buf).await?;
        ensure!(n > 0, "EOF in the header");
        head.extend_from_slice(&buf[..n]);
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let extra = head.split_off(i + 4);
            head.truncate(i);
            return Ok((String::from_utf8_lossy(&head).into_owned(), extra));
        }
        ensure!(head.len() <= MAX_HEAD, "header too long");
    }
}

/// Byte `i` of every file body is `i as u8`: the 1 MiB pattern repeats on a
/// multiple of 256.
fn check_body(chunk: &[u8], offset: u64) -> Result<()> {
    static EXPECTED: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let expected = EXPECTED.get_or_init(|| (0..IO_BUF + MAX_HEAD + 256).map(|i| i as u8).collect());
    let start = (offset % 256) as usize;
    let want = &expected[start..start + chunk.len()];
    if chunk != want {
        let i = chunk.iter().zip(want).position(|(a, b)| a != b).unwrap();
        bail!(
            "byte {} is {:#04x}, not {:#04x}",
            offset + i as u64,
            chunk[i],
            want[i]
        );
    }
    Ok(())
}

/// GET `size` bytes from the file server at `addr`, checking every byte; the
/// time from connect to the last byte.
pub async fn get(addr: &Addr, size: u64) -> Result<Duration> {
    let t0 = Instant::now();
    let mut s = addr.connect().await?;
    s.write_all(
        format!("GET /{size} HTTP/1.1\r\nHost: bench\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    let (head, extra) = read_head(&mut s).await?;
    ensure!(head.starts_with("HTTP/1.1 200"), "status: {head}");
    check_body(&extra, 0)?;
    let mut got = extra.len() as u64;
    let mut buf = vec![0u8; IO_BUF];
    while got < size {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            bail!("EOF after {got} of {size} bytes");
        }
        check_body(&buf[..n], got)?;
        got += n as u64;
    }
    ensure!(got == size, "{got} bytes instead of {size}");
    Ok(t0.elapsed())
}

/// Round-trip times in microseconds of up to `n` sequential `size`-byte
/// echoes over one connection, stopping early once `budget` is spent; the
/// first `warm` are dropped.
pub async fn echo_rtts(
    addr: &Addr,
    n: usize,
    warm: usize,
    size: usize,
    budget: Duration,
) -> Result<Vec<f64>> {
    let mut s = addr.connect().await?;
    let mut out = vec![0u8; size];
    let mut back = vec![0u8; size];
    let mut rtts = Vec::with_capacity(n);
    let start = Instant::now();
    for i in 0..n + warm {
        for (j, b) in out.iter_mut().enumerate() {
            *b = (i + j) as u8;
        }
        let t0 = Instant::now();
        s.write_all(&out).await?;
        s.read_exact(&mut back)
            .await
            .with_context(|| format!("echo {i}"))?;
        let rtt = t0.elapsed();
        ensure!(out == back, "echo {i} came back different");
        if i >= warm {
            rtts.push(rtt.as_secs_f64() * 1e6);
        }
        if start.elapsed() >= budget && rtts.len() >= 2 {
            break;
        }
    }
    Ok(rtts)
}

#[cfg(test)]
mod tests {
    #[test]
    fn check_body_finds_the_first_wrong_byte() {
        let body: Vec<u8> = (0..3 * super::PATTERN_BYTES).map(|i| i as u8).collect();
        for offset in [
            0,
            1,
            255,
            256,
            super::PATTERN_BYTES - 7,
            super::PATTERN_BYTES + 3,
        ] {
            super::check_body(&body[offset..offset + super::IO_BUF], offset as u64).unwrap();
        }
        let err = super::check_body(&body[10..20], 11)
            .unwrap_err()
            .to_string();
        assert_eq!(err, "byte 11 is 0x0a, not 0x0b");
        let mut swapped = body[1000..1100].to_vec();
        swapped[42] ^= 0xff;
        let err = super::check_body(&swapped, 1000).unwrap_err().to_string();
        assert!(err.starts_with("byte 1042 "), "{err}");
    }
}
