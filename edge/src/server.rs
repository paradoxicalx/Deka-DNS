use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::pipeline::EdgeRuntime;

/// Maximum UDP DNS datagram buffer size (supports EDNS0 up to 4096 bytes).
const UDP_BUFFER_SIZE: usize = 4096;

/// Upper bound on concurrent in-flight UDP packet tasks so floods cannot exhaust memory.
const MAX_UDP_INFLIGHT: usize = 4096;

/// Upper bound on concurrent active TCP DNS connections.
const MAX_TCP_CONNECTIONS: usize = 1024;

/// Idle read timeout per DNS-over-TCP query frame.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default cap on simultaneous TCP connections from one source IP. Generous enough for a CPE or
/// a small NAT, small enough that one host cannot occupy the global slots.
const DEFAULT_MAX_TCP_PER_IP: usize = 32;

/// Default total lifetime of one DNS-over-TCP connection. The idle timeout alone lets a client
/// that sends one query every few seconds hold a slot forever.
const DEFAULT_MAX_TCP_LIFETIME: Duration = Duration::from_secs(60);

/// Default number of queries served on one TCP connection before it is closed.
const DEFAULT_MAX_TCP_QUERIES: usize = 256;

/// How often the UDP loop reports dropped packets (one log line per interval, not per packet).
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(1);

/// Per-connection limits for the DNS-over-TCP listener.
#[derive(Debug, Clone, Copy)]
pub struct TcpLimits {
    /// Simultaneous connections accepted from one source IP.
    pub max_per_ip: usize,
    /// Wall-clock lifetime of a connection, regardless of activity.
    pub max_lifetime: Duration,
    /// Queries served on one connection.
    pub max_queries: usize,
}

impl Default for TcpLimits {
    fn default() -> Self {
        Self {
            max_per_ip: DEFAULT_MAX_TCP_PER_IP,
            max_lifetime: DEFAULT_MAX_TCP_LIFETIME,
            max_queries: DEFAULT_MAX_TCP_QUERIES,
        }
    }
}

/// Counts live TCP connections per source IP; a guard releases the slot when dropped.
#[derive(Debug, Default)]
struct PerIpConnections {
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct PerIpGuard {
    registry: Arc<PerIpConnections>,
    ip: IpAddr,
}

impl PerIpConnections {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<PerIpGuard> {
        let mut counts = self.counts.lock().ok()?;
        let n = counts.entry(ip).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(PerIpGuard {
            registry: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.registry.counts.lock()
            && let Some(n) = counts.get_mut(&self.ip)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// Collapses per-packet drop warnings into one line per interval so a flood cannot also flood the
/// logs (and spend CPU formatting them).
#[derive(Debug)]
struct DropLogThrottle {
    interval: Duration,
    last_report: Instant,
    dropped: u64,
}

impl DropLogThrottle {
    fn new(interval: Duration, now: Instant) -> Self {
        Self {
            interval,
            last_report: now,
            dropped: 0,
        }
    }

    /// Records one drop. Returns `Some(count)` when a report is due, `None` otherwise.
    fn record(&mut self, now: Instant) -> Option<u64> {
        self.dropped += 1;
        if now.duration_since(self.last_report) >= self.interval {
            let count = self.dropped;
            self.dropped = 0;
            self.last_report = now;
            Some(count)
        } else {
            None
        }
    }
}

/// Maximum time to wait for active UDP/TCP tasks to drain during graceful shutdown.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Async UDP and TCP DNS server backed by [`EdgeRuntime`].
#[derive(Debug)]
pub struct DnsServer {
    udp_socket: Arc<UdpSocket>,
    tcp_listener: TcpListener,
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    runtime: Arc<EdgeRuntime>,
    tcp_limits: TcpLimits,
}

impl DnsServer {
    /// Binds both the UDP socket and TCP listener to the configured addresses.
    pub async fn bind(
        udp_addr: SocketAddr,
        tcp_addr: SocketAddr,
        runtime: Arc<EdgeRuntime>,
    ) -> io::Result<Self> {
        let udp_socket = Arc::new(UdpSocket::bind(udp_addr).await?);
        let tcp_listener = TcpListener::bind(tcp_addr).await?;
        let udp_addr = udp_socket.local_addr()?;
        let tcp_addr = tcp_listener.local_addr()?;

        Ok(Self {
            udp_socket,
            tcp_listener,
            udp_addr,
            tcp_addr,
            runtime,
            tcp_limits: TcpLimits::default(),
        })
    }

    /// Overrides the per-connection TCP limits.
    #[must_use]
    pub fn with_tcp_limits(mut self, limits: TcpLimits) -> Self {
        self.tcp_limits = limits;
        self
    }

    /// Returns the bound local UDP socket address.
    pub fn udp_local_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    /// Returns the bound local TCP listener address.
    pub fn tcp_local_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Runs the UDP and TCP server loops concurrently until `shutdown` becomes `true`.
    pub async fn serve(self, shutdown: watch::Receiver<bool>) {
        let Self {
            udp_socket,
            tcp_listener,
            udp_addr: _,
            tcp_addr: _,
            runtime,
            tcp_limits,
        } = self;

        let udp_loop = run_udp_loop(udp_socket, Arc::clone(&runtime), shutdown.clone());
        let tcp_loop = run_tcp_loop(tcp_listener, runtime, shutdown, tcp_limits);
        tokio::join!(udp_loop, tcp_loop);
    }
}

async fn run_udp_loop(
    udp_socket: Arc<UdpSocket>,
    runtime: Arc<EdgeRuntime>,
    mut shutdown: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_UDP_INFLIGHT));
    let mut tasks = JoinSet::new();
    let mut buf = vec![0u8; UDP_BUFFER_SIZE];
    let mut drop_log = DropLogThrottle::new(DROP_LOG_INTERVAL, Instant::now());

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => {
                break;
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            recv_res = udp_socket.recv_from(&mut buf) => {
                match recv_res {
                    Ok((n, peer)) => match sem.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let pkt = buf[..n].to_vec();
                            let rt = Arc::clone(&runtime);
                            let sock = Arc::clone(&udp_socket);
                            tasks.spawn(async move {
                                let _permit = permit;
                                if let Some(resp) = rt.handle_packet(&pkt, peer.ip(), false).await
                                    && let Err(err) = sock.send_to(&resp, peer).await
                                {
                                    tracing::debug!("udp send_to {peer} error: {err}");
                                }
                            });
                        }
                        Err(_) => {
                            if let Some(count) = drop_log.record(Instant::now()) {
                                tracing::warn!(
                                    "udp inflight task limit reached; dropped {count} packet(s) in the last interval (latest from {peer})"
                                );
                            }
                        }
                    },
                    Err(err) => {
                        tracing::warn!("udp recv_from error: {err}");
                        tokio::select! {
                            biased;
                            _ = wait_for_shutdown(&mut shutdown) => break,
                            _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                        }
                    }
                }
            }
        }
    }

    drop(udp_socket);
    drain_tasks(&mut tasks).await;
}

async fn run_tcp_loop(
    tcp_listener: TcpListener,
    runtime: Arc<EdgeRuntime>,
    mut shutdown: watch::Receiver<bool>,
    limits: TcpLimits,
) {
    let sem = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
    let per_ip = Arc::new(PerIpConnections::default());
    let mut tasks = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => {
                break;
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accept_res = tcp_listener.accept() => {
                match accept_res {
                    Ok((stream, peer)) => match sem.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let Some(ip_guard) = per_ip.try_acquire(peer.ip(), limits.max_per_ip) else {
                                tracing::debug!("tcp per-source limit reached; rejecting {peer}");
                                drop(stream);
                                continue;
                            };
                            let rt = Arc::clone(&runtime);
                            let conn_shutdown = shutdown.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                let _ip_guard = ip_guard;
                                // The lifetime cap covers the whole connection; dropping the
                                // future closes the socket.
                                let _ = tokio::time::timeout(
                                    limits.max_lifetime,
                                    handle_tcp_connection(stream, peer, rt, conn_shutdown, limits.max_queries),
                                )
                                .await;
                            });
                        }
                        Err(_) => {
                            tracing::warn!("tcp connection limit reached; rejecting {peer}");
                            drop(stream);
                        }
                    },
                    Err(err) => {
                        tracing::warn!("tcp accept error: {err}");
                        tokio::select! {
                            biased;
                            _ = wait_for_shutdown(&mut shutdown) => break,
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                    }
                }
            }
        }
    }

    drop(tcp_listener);
    drain_tasks(&mut tasks).await;
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    runtime: Arc<EdgeRuntime>,
    mut shutdown: watch::Receiver<bool>,
    max_queries: usize,
) {
    let _ = stream.set_nodelay(true);

    for _ in 0..max_queries {
        let mut len_buf = [0u8; 2];
        let read_len = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break,
            res = tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)) => res,
        };
        match read_len {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }

        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if msg_len == 0 {
            break;
        }

        let mut query_buf = vec![0u8; msg_len];
        let read_payload = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break,
            res = tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut query_buf)) => res,
        };
        match read_payload {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }

        let Some(resp) = runtime.handle_packet(&query_buf, peer.ip(), true).await else {
            break;
        };
        let Ok(resp_len) = u16::try_from(resp.len()) else {
            tracing::warn!("tcp response too large ({} bytes) for {peer}", resp.len());
            break;
        };

        let write_res = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break,
            res = tokio::time::timeout(TCP_IDLE_TIMEOUT, async {
                stream.write_all(&resp_len.to_be_bytes()).await?;
                stream.write_all(&resp).await?;
                stream.flush().await
            }) => res,
        };
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => break,
        }
    }
}

async fn drain_tasks(tasks: &mut JoinSet<()>) {
    if !tasks.is_empty() {
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();
    }
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow_and_update() {
            return;
        }
        if shutdown.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    use tokio::net::TcpStream;

    use crate::cache::L1Cache;
    use crate::pipeline::CompiledSnapshot;
    use crate::telemetry::TelemetryRing;
    use crate::upstream::UpstreamClient;

    fn make_empty_runtime() -> Arc<EdgeRuntime> {
        let telemetry = Arc::new(TelemetryRing::new(64));
        let upstream = UpstreamClient::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353),
            Duration::from_secs(1),
        );
        let cache = L1Cache::new(64, 60);
        Arc::new(EdgeRuntime::new(
            CompiledSnapshot::empty(),
            upstream,
            cache,
            telemetry,
        ))
    }

    #[tokio::test]
    async fn tcp_zero_length_frame_closes_cleanly_and_server_shuts_down() {
        let runtime = make_empty_runtime();
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = DnsServer::bind(bind_addr, bind_addr, runtime)
            .await
            .unwrap();
        assert_ne!(server.udp_local_addr().port(), 0);
        let tcp_addr = server.tcp_local_addr();
        assert_ne!(tcp_addr.port(), 0);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(server.serve(shutdown_rx));

        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        stream.write_all(&0u16.to_be_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "zero-length TCP DNS frame must close connection");

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }

    fn sample_query_frame(id: u16) -> Vec<u8> {
        use hickory_proto::op::{Message, Query};
        use hickory_proto::rr::{Name, RecordType};
        let mut m = Message::query();
        m.metadata.id = id;
        m.metadata.recursion_desired = true;
        m.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        let wire = m.to_vec().unwrap();
        let mut frame = (wire.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&wire);
        frame
    }

    async fn start_server(
        limits: TcpLimits,
    ) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = DnsServer::bind(bind_addr, bind_addr, make_empty_runtime())
            .await
            .unwrap()
            .with_tcp_limits(limits);
        let tcp_addr = server.tcp_local_addr();
        let (tx, rx) = watch::channel(false);
        (tcp_addr, tx, tokio::spawn(server.serve(rx)))
    }

    async fn is_closed_by_server(stream: &mut TcpStream) -> bool {
        let mut buf = [0u8; 1];
        matches!(
            tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await,
            Ok(Ok(0)) | Ok(Err(_))
        )
    }

    #[tokio::test]
    async fn tcp_connections_per_source_ip_are_capped() {
        let (addr, shutdown, handle) = start_server(TcpLimits {
            max_per_ip: 2,
            ..TcpLimits::default()
        })
        .await;

        let mut a = TcpStream::connect(addr).await.unwrap();
        let mut b = TcpStream::connect(addr).await.unwrap();
        let mut c = TcpStream::connect(addr).await.unwrap();
        assert!(
            is_closed_by_server(&mut c).await,
            "third connection from one IP must be refused"
        );
        assert!(
            !is_closed_by_server(&mut a).await,
            "existing connections stay open"
        );

        // Releasing a slot lets the same source connect again.
        drop(b.shutdown().await);
        drop(b);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut d = TcpStream::connect(addr).await.unwrap();
        assert!(
            !is_closed_by_server(&mut d).await,
            "a freed slot must be reusable"
        );

        let _ = shutdown.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_connection_is_closed_after_its_query_budget() {
        let (addr, shutdown, handle) = start_server(TcpLimits {
            max_queries: 2,
            ..TcpLimits::default()
        })
        .await;

        let mut s = TcpStream::connect(addr).await.unwrap();
        for id in 1..=2u16 {
            s.write_all(&sample_query_frame(id)).await.unwrap();
            let mut len = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut len))
                .await
                .expect("response in time")
                .expect("response length");
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
            s.read_exact(&mut body).await.unwrap();
        }
        assert!(
            is_closed_by_server(&mut s).await,
            "the connection must close after max_queries"
        );

        let _ = shutdown.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_connection_lifetime_is_bounded_even_when_idle_timeout_is_longer() {
        let (addr, shutdown, handle) = start_server(TcpLimits {
            max_lifetime: Duration::from_millis(300),
            ..TcpLimits::default()
        })
        .await;

        let mut s = TcpStream::connect(addr).await.unwrap();
        let started = std::time::Instant::now();
        let mut buf = [0u8; 1];
        let res = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await;
        assert!(
            matches!(res, Ok(Ok(0)) | Ok(Err(_))),
            "connection must be closed by the server"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "closed by lifetime, not the 10s idle timeout"
        );

        let _ = shutdown.send(true);
        handle.await.unwrap();
    }

    #[test]
    fn drop_log_throttle_reports_once_per_interval_with_the_count() {
        let t0 = std::time::Instant::now();
        let mut throttle = DropLogThrottle::new(Duration::from_secs(1), t0);
        assert_eq!(throttle.record(t0 + Duration::from_millis(10)), None);
        assert_eq!(throttle.record(t0 + Duration::from_millis(500)), None);
        assert_eq!(throttle.record(t0 + Duration::from_millis(1200)), Some(3));
        // The counter restarts after a report.
        assert_eq!(throttle.record(t0 + Duration::from_millis(1300)), None);
        assert_eq!(throttle.record(t0 + Duration::from_millis(2300)), Some(2));
    }
}
