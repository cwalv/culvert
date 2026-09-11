use anyhow::{bail, Context, Result};

/// A forwardable endpoint: a Unix-domain socket path or a TCP host:port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Unix(String),
    Tcp(String),
}

impl Endpoint {
    pub fn parse(s: &str) -> Result<Self> {
        if let Some(path) = s.strip_prefix("unix:") {
            if path.is_empty() {
                bail!("empty unix path in endpoint '{s}'");
            }
            Ok(Endpoint::Unix(path.to_string()))
        } else if let Some(hostport) = s.strip_prefix("tcp:") {
            if !hostport.contains(':') {
                bail!("tcp endpoint needs host:port in '{s}'");
            }
            Ok(Endpoint::Tcp(hostport.to_string()))
        } else {
            bail!("endpoint must start with 'unix:' or 'tcp:': '{s}'");
        }
    }
}

/// A single forward: this side binds a listener at `listen`, and for each
/// accepted connection the peer dials `dial_on_peer` on its side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    pub listen: Endpoint,
    pub dial_on_peer: Endpoint,
}

impl Forward {
    /// Parse `LISTEN => peer:TARGET`, e.g.
    /// `unix:/tmp/x.sock => peer:unix:/run/hatch/y.sock`.
    pub fn parse(spec: &str) -> Result<Self> {
        let (left, right) = spec
            .split_once("=>")
            .with_context(|| format!("forward spec needs '=>': '{spec}'"))?;
        let listen = Endpoint::parse(left.trim())?;
        let right = right.trim();
        let target = right
            .strip_prefix("peer:")
            .with_context(|| format!("forward target must start with 'peer:': '{right}'"))?;
        let dial_on_peer = Endpoint::parse(target.trim())?;
        Ok(Forward {
            listen,
            dial_on_peer,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unix_to_peer_unix() {
        let f = Forward::parse("unix:/tmp/x.sock => peer:unix:/run/hatch/y.sock").unwrap();
        assert_eq!(f.listen, Endpoint::Unix("/tmp/x.sock".into()));
        assert_eq!(f.dial_on_peer, Endpoint::Unix("/run/hatch/y.sock".into()));
    }

    #[test]
    fn parses_tcp_endpoints() {
        let f = Forward::parse("tcp:127.0.0.1:5432 => peer:tcp:db.internal:5432").unwrap();
        assert_eq!(f.listen, Endpoint::Tcp("127.0.0.1:5432".into()));
        assert_eq!(f.dial_on_peer, Endpoint::Tcp("db.internal:5432".into()));
    }

    #[test]
    fn rejects_missing_arrow() {
        assert!(Forward::parse("unix:/tmp/x.sock unix:/y.sock").is_err());
    }

    #[test]
    fn rejects_missing_peer_prefix() {
        assert!(Forward::parse("unix:/tmp/x.sock => unix:/y.sock").is_err());
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(Endpoint::parse("http:/x").is_err());
    }
}
