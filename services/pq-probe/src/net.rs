//! Tokio sockets for pq-core on Cloud Run: every connection goes to the one public address chosen for the request (so a
//! name cannot be pointed at a private address between lookups), with a 7-second deadline per connection, as in the Worker.

use pq_core::net::{Conn, Net};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};

pub const TIMEOUT: Duration = Duration::from_millis(7000);

pub struct TokioConn { s: TcpStream, deadline: Instant }
impl Conn for TokioConn {
    async fn write(&mut self, b: &[u8]) -> Result<(), String> {
        match timeout_at(self.deadline, self.s.write_all(b)).await { Err(_) => Err("timeout".into()), Ok(Err(_)) => Err("read".into()), Ok(Ok(())) => Ok(()) }
    }
    async fn read(&mut self) -> Result<Option<Vec<u8>>, String> {
        let mut buf = vec![0u8; 16384];
        match timeout_at(self.deadline, self.s.read(&mut buf)).await {
            Err(_) => Err("timeout".into()),
            Ok(Err(_)) | Ok(Ok(0)) => Ok(None),
            Ok(Ok(n)) => { buf.truncate(n); Ok(Some(buf)) }
        }
    }
}

/// Connects to `addr` whatever name a test asks for (the name still goes in the TLS greeting).
pub struct Pinned { pub addr: IpAddr }
impl Net for Pinned {
    type C = TokioConn;
    async fn connect(&self, _host: &str, port: u16) -> Result<TokioConn, String> {
        let deadline = Instant::now() + TIMEOUT;
        match timeout_at(deadline, TcpStream::connect(SocketAddr::new(self.addr, port))).await {
            Err(_) => Err("timeout".into()),
            Ok(Err(_)) => Err("connect".into()),
            Ok(Ok(s)) => { let _ = s.set_nodelay(true); Ok(TokioConn { s, deadline }) }
        }
    }
}
