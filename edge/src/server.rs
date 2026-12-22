use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::pipeline::EdgeRuntime;
use crate::tls::DynamicTlsAcceptor;

/// Maximum UDP DNS datagram buffer size (supports EDNS0 up to 4096 bytes).
const UDP_BUFFER_SIZE: usize = 4096;

/// Upper bound on concurrent in-flight UDP packet tasks so floods cannot exhaust memory.
const MAX_UDP_INFLIGHT: usize = 4096;

/// Upper bound on concurrent active TCP DNS connections.
const MAX_TCP_CONNECTIONS: usize = 1024;

/// Idle read timeout per DNS-over-TCP / DoT query frame.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// TLS handshake timeout for incoming DNS-over-TLS (`:853`) connections.
const DOT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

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

/// Binds a UDP socket at `addr`, setting `IPV6_V6ONLY` for IPv6 sockets so dual-stack
/// `0.0.0.0` + `[::]` binds never conflict regardless of OS sysctl defaults.
fn bind_udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

/// Binds a TCP listener at `addr`, setting `SO_REUSEADDR` and (for IPv6) `IPV6_V6ONLY`.
fn bind_tcp_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    TcpListener::from_std(sock.into())
}

/// Async UDP, TCP, and optional DNS-over-TLS (`:853`) DNS server backed by [`EdgeRuntime`].
#[derive(Debug)]
pub struct DnsServer {
    udp_sockets: Vec<Arc<UdpSocket>>,
    tcp_listeners: Vec<TcpListener>,
    udp_addrs: Vec<SocketAddr>,
    tcp_addrs: Vec<SocketAddr>,
    dot_listeners: Vec<TcpListener>,
    dot_addrs: Vec<SocketAddr>,
    dot_tls: Option<Arc<DynamicTlsAcceptor>>,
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
        Self::bind_many(&[udp_addr], &[tcp_addr], runtime).await
    }

    /// Binds one or more UDP sockets and TCP listeners to the configured addresses.
    pub async fn bind_many(
        udp_addrs: &[SocketAddr],
        tcp_addrs: &[SocketAddr],
        runtime: Arc<EdgeRuntime>,
    ) -> io::Result<Self> {
        if udp_addrs.is_empty() || tcp_addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one UDP and one TCP listen address are required",
            ));
        }

        let mut udp_sockets = Vec::with_capacity(udp_addrs.len());
        let mut bound_udp_addrs = Vec::with_capacity(udp_addrs.len());
        for &addr in udp_addrs {
            let sock = bind_udp_socket(addr)?;
            bound_udp_addrs.push(sock.local_addr()?);
            udp_sockets.push(Arc::new(sock));
        }

        let mut tcp_listeners = Vec::with_capacity(tcp_addrs.len());
        let mut bound_tcp_addrs = Vec::with_capacity(tcp_addrs.len());
        for &addr in tcp_addrs {
            let listener = bind_tcp_listener(addr)?;
            bound_tcp_addrs.push(listener.local_addr()?);
            tcp_listeners.push(listener);
        }

        Ok(Self {
            udp_sockets,
            tcp_listeners,
            udp_addrs: bound_udp_addrs,
            tcp_addrs: bound_tcp_addrs,
            dot_listeners: Vec::new(),
            dot_addrs: Vec::new(),
            dot_tls: None,
            runtime,
            tcp_limits: TcpLimits::default(),
        })
    }

    /// Binds an optional DNS-over-TLS (`:853`) TCP+TLS listener using `tls`.
    pub async fn with_dot(
        self,
        dot_addr: SocketAddr,
        tls: Arc<DynamicTlsAcceptor>,
    ) -> io::Result<Self> {
        self.with_dot_many(&[dot_addr], tls).await
    }

    /// Binds one or more optional DNS-over-TLS (`:853`) TCP+TLS listeners using `tls`.
    pub async fn with_dot_many(
        mut self,
        dot_addrs: &[SocketAddr],
        tls: Arc<DynamicTlsAcceptor>,
    ) -> io::Result<Self> {
        self.bind_dot(dot_addrs, tls).await?;
        Ok(self)
    }

    /// Binds one or more optional DNS-over-TLS (`:853`) TCP+TLS listeners on an existing server.
    pub async fn bind_dot(
        &mut self,
        dot_addrs: &[SocketAddr],
        tls: Arc<DynamicTlsAcceptor>,
    ) -> io::Result<()> {
        let mut listeners = Vec::with_capacity(dot_addrs.len());
        let mut bound_addrs = Vec::with_capacity(dot_addrs.len());
        for &addr in dot_addrs {
            let listener = bind_tcp_listener(addr)?;
            bound_addrs.push(listener.local_addr()?);
            listeners.push(listener);
        }
        self.dot_listeners.extend(listeners);
        self.dot_addrs.extend(bound_addrs);
        self.dot_tls = Some(tls);
        Ok(())
    }

    /// Overrides the per-connection TCP limits.
    #[must_use]
    pub fn with_tcp_limits(mut self, limits: TcpLimits) -> Self {
        self.tcp_limits = limits;
        self
    }

    /// Returns the primary bound local UDP socket address.
    pub fn udp_local_addr(&self) -> SocketAddr {
        self.udp_addrs[0]
    }

    /// Returns all bound local UDP socket addresses.
    pub fn udp_local_addrs(&self) -> &[SocketAddr] {
        &self.udp_addrs
    }

    /// Returns the primary bound local TCP listener address.
    pub fn tcp_local_addr(&self) -> SocketAddr {
        self.tcp_addrs[0]
    }

    /// Returns all bound local TCP listener addresses.
    pub fn tcp_local_addrs(&self) -> &[SocketAddr] {
        &self.tcp_addrs
    }

    /// Returns the primary bound local DNS-over-TLS (`:853`) address if configured.
    pub fn dot_local_addr(&self) -> Option<SocketAddr> {
        self.dot_addrs.first().copied()
    }

    /// Returns all bound local DNS-over-TLS (`:853`) addresses.
    pub fn dot_local_addrs(&self) -> &[SocketAddr] {
        &self.dot_addrs
    }

    /// Runs the UDP, TCP, and optional DoT server loops concurrently until `shutdown` becomes `true`.
    pub async fn serve(self, shutdown: watch::Receiver<bool>) {
        let Self {
            udp_sockets,
            tcp_listeners,
            udp_addrs: _,
            tcp_addrs: _,
            dot_listeners,
            dot_addrs: _,
            dot_tls,
            runtime,
            tcp_limits,
        } = self;

        let mut loops = JoinSet::new();
        for udp_socket in udp_sockets {
            loops.spawn(run_udp_loop(
                udp_socket,
                Arc::clone(&runtime),
                shutdown.clone(),
            ));
        }
        for tcp_listener in tcp_listeners {
            loops.spawn(run_tcp_loop(
                tcp_listener,
                Arc::clone(&runtime),
                shutdown.clone(),
                tcp_limits,
            ));
        }
        if let Some(tls) = dot_tls {
            for dot_listener in dot_listeners {
                loops.spawn(run_dot_loop(
                    dot_listener,
                    Arc::clone(&tls),
                    Arc::clone(&runtime),
                    shutdown.clone(),
                    tcp_limits,
                ));
            }
        }

        while let Some(res) = loops.join_next().await {
            if let Err(err) = res {
                tracing::error!("DNS listener loop panicked: {err}");
            }
        }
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

async fn run_dot_loop(
    dot_listener: TcpListener,
    dot_tls: Arc<DynamicTlsAcceptor>,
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
            accept_res = dot_listener.accept() => {
                match accept_res {
                    Ok((stream, peer)) => match sem.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let Some(ip_guard) = per_ip.try_acquire(peer.ip(), limits.max_per_ip) else {
                                tracing::debug!("dot per-source limit reached; rejecting {peer}");
                                drop(stream);
                                continue;
                            };
                            let rt = Arc::clone(&runtime);
                            let tls = Arc::clone(&dot_tls);
                            let mut conn_shutdown = shutdown.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                let _ip_guard = ip_guard;
                                let _ = stream.set_nodelay(true);
                                let Some(acceptor) = tls.current() else {
                                    tracing::debug!("dot connection closed (no TLS certificate loaded) for {peer}");
                                    return;
                                };
                                let _ = tokio::time::timeout(limits.max_lifetime, async move {
                                    let tls_stream = match tokio::select! {
                                        biased;
                                        _ = wait_for_shutdown(&mut conn_shutdown) => return,
                                        res = tokio::time::timeout(DOT_HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => res,
                                    } {
                                        Ok(Ok(s)) => s,
                                        Ok(Err(err)) => {
                                            tracing::debug!("dot tls handshake error for {peer}: {err}");
                                            return;
                                        }
                                        Err(_) => {
                                            tracing::debug!("dot tls handshake timeout for {peer}");
                                            return;
                                        }
                                    };
                                    handle_dns_stream(tls_stream, peer, rt, conn_shutdown, limits.max_queries).await;
                                })
                                .await;
                            });
                        }
                        Err(_) => {
                            tracing::warn!("dot connection limit reached; rejecting {peer}");
                            drop(stream);
                        }
                    },
                    Err(err) => {
                        tracing::warn!("dot accept error: {err}");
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

    drop(dot_listener);
    drain_tasks(&mut tasks).await;
}

async fn handle_tcp_connection(
    stream: TcpStream,
    peer: SocketAddr,
    runtime: Arc<EdgeRuntime>,
    shutdown: watch::Receiver<bool>,
    max_queries: usize,
) {
    let _ = stream.set_nodelay(true);
    handle_dns_stream(stream, peer, runtime, shutdown, max_queries).await;
}

async fn handle_dns_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: SocketAddr,
    runtime: Arc<EdgeRuntime>,
    mut shutdown: watch::Receiver<bool>,
    max_queries: usize,
) {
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

    #[tokio::test]
    async fn dot_serves_dns_queries_over_tls() {
        use hickory_proto::op::{Message, ResponseCode};
        use tempfile::tempdir;
        use tokio_rustls::TlsConnector;
        use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
        use tokio_rustls::rustls::{ClientConfig, RootCertStore};

        let dir = tempdir().unwrap();
        let rcgen_cert = rcgen::generate_simple_self_signed(vec!["dns.deka.test".into()]).unwrap();
        let cert_path = dir.path().join("dot.crt");
        let key_path = dir.path().join("dot.key");
        std::fs::write(&cert_path, rcgen_cert.cert.pem()).unwrap();
        std::fs::write(&key_path, rcgen_cert.key_pair.serialize_pem()).unwrap();

        let dyn_tls = Arc::new(DynamicTlsAcceptor::from_pem_files(&cert_path, &key_path).unwrap());
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = DnsServer::bind(bind_addr, bind_addr, make_empty_runtime())
            .await
            .unwrap()
            .with_dot(bind_addr, dyn_tls)
            .await
            .unwrap();
        let dot_addr = server.dot_local_addr().expect("dot bound address");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(server.serve(shutdown_rx));

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(rcgen_cert.cert.der().to_vec()))
            .unwrap();
        let client_cfg = ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let tcp = TcpStream::connect(dot_addr).await.unwrap();
        let server_name = ServerName::try_from("dns.deka.test").unwrap();
        let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();

        tls_stream
            .write_all(&sample_query_frame(0x1234))
            .await
            .unwrap();
        tls_stream.flush().await.unwrap();

        let mut len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), tls_stream.read_exact(&mut len_buf))
            .await
            .unwrap()
            .unwrap();
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        let mut body = vec![0u8; resp_len];
        tls_stream.read_exact(&mut body).await.unwrap();
        let msg = Message::from_vec(&body).unwrap();
        assert_eq!(msg.metadata.id, 0x1234);
        assert_eq!(msg.metadata.response_code, ResponseCode::Refused);

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn dual_stack_bind_many_serves_ipv4_and_ipv6_udp_tcp_and_dot() {
        use hickory_proto::op::{Message, ResponseCode};
        use tempfile::tempdir;
        use tokio::net::UdpSocket as TokioUdpSocket;
        use tokio_rustls::TlsConnector;
        use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
        use tokio_rustls::rustls::{ClientConfig, RootCertStore};

        let dir = tempdir().unwrap();
        let rcgen_cert = rcgen::generate_simple_self_signed(vec!["dns.deka.test".into()]).unwrap();
        let cert_path = dir.path().join("dot.crt");
        let key_path = dir.path().join("dot.key");
        std::fs::write(&cert_path, rcgen_cert.cert.pem()).unwrap();
        std::fs::write(&key_path, rcgen_cert.key_pair.serialize_pem()).unwrap();

        let dyn_tls = Arc::new(DynamicTlsAcceptor::from_pem_files(&cert_path, &key_path).unwrap());
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let v6 = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0);

        let server = DnsServer::bind_many(&[v4, v6], &[v4, v6], make_empty_runtime())
            .await
            .unwrap()
            .with_dot_many(&[v4, v6], dyn_tls)
            .await
            .unwrap();

        assert_eq!(server.udp_local_addrs().len(), 2);
        assert_eq!(server.tcp_local_addrs().len(), 2);
        assert_eq!(server.dot_local_addrs().len(), 2);

        let udp_v6 = server.udp_local_addrs()[1];
        let tcp_v6 = server.tcp_local_addrs()[1];
        let dot_v6 = server.dot_local_addrs()[1];
        assert!(udp_v6.is_ipv6());
        assert!(tcp_v6.is_ipv6());
        assert!(dot_v6.is_ipv6());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(server.serve(shutdown_rx));

        // 1. UDP over IPv6 loopback
        let udp_client = TokioUdpSocket::bind("[::1]:0").await.unwrap();
        let frame = sample_query_frame(0x2201);
        udp_client.send_to(&frame[2..], udp_v6).await.unwrap();
        let mut udp_buf = [0u8; 512];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), udp_client.recv_from(&mut udp_buf))
                .await
                .unwrap()
                .unwrap();
        let udp_msg = Message::from_vec(&udp_buf[..n]).unwrap();
        assert_eq!(udp_msg.metadata.id, 0x2201);
        assert_eq!(udp_msg.metadata.response_code, ResponseCode::Refused);

        // 2. TCP over IPv6 loopback
        let mut tcp_stream = TcpStream::connect(tcp_v6).await.unwrap();
        tcp_stream
            .write_all(&sample_query_frame(0x2202))
            .await
            .unwrap();
        let mut len_buf = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), tcp_stream.read_exact(&mut len_buf))
            .await
            .unwrap()
            .unwrap();
        let mut tcp_body = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        tcp_stream.read_exact(&mut tcp_body).await.unwrap();
        let tcp_msg = Message::from_vec(&tcp_body).unwrap();
        assert_eq!(tcp_msg.metadata.id, 0x2202);
        assert_eq!(tcp_msg.metadata.response_code, ResponseCode::Refused);

        // 3. DoT over IPv6 loopback
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(rcgen_cert.cert.der().to_vec()))
            .unwrap();
        let client_cfg = ClientConfig::builder_with_provider(crate::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let dot_tcp = TcpStream::connect(dot_v6).await.unwrap();
        let mut tls_stream = connector
            .connect(ServerName::try_from("dns.deka.test").unwrap(), dot_tcp)
            .await
            .unwrap();
        tls_stream
            .write_all(&sample_query_frame(0x2203))
            .await
            .unwrap();
        tls_stream.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), tls_stream.read_exact(&mut len_buf))
            .await
            .unwrap()
            .unwrap();
        let mut dot_body = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        tls_stream.read_exact(&mut dot_body).await.unwrap();
        let dot_msg = Message::from_vec(&dot_body).unwrap();
        assert_eq!(dot_msg.metadata.id, 0x2203);
        assert_eq!(dot_msg.metadata.response_code, ResponseCode::Refused);

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }
}
