use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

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
        })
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
        } = self;

        let udp_loop = run_udp_loop(udp_socket, Arc::clone(&runtime), shutdown.clone());
        let tcp_loop = run_tcp_loop(tcp_listener, runtime, shutdown);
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
                            tracing::warn!("udp inflight task limit reached; dropping packet from {peer}");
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
) {
    let sem = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS));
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
                            let rt = Arc::clone(&runtime);
                            let conn_shutdown = shutdown.clone();
                            tasks.spawn(async move {
                                let _permit = permit;
                                handle_tcp_connection(stream, peer, rt, conn_shutdown).await;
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
) {
    let _ = stream.set_nodelay(true);

    loop {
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
}
