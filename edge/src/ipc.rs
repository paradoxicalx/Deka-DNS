use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;

use crate::pipeline::{EdgeRuntime, FullEdgeStats};
use crate::telemetry::{EdgeStatsSnapshot, QueryEvent};
use crate::tls::DynamicTlsAcceptor;

/// Maximum NDJSON request line length accepted over the IPC Unix socket (64 KiB).
const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

/// Hard upper bound on events returned per `DRAIN_TELEMETRY` call.
const MAX_TELEMETRY_DRAIN: usize = 65_536;

/// Maximum time to wait for active IPC connections to finish during graceful shutdown.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "SCREAMING_SNAKE_CASE")]
enum IpcRequest {
    Ping,
    Stats,
    ReloadSnapshot { path: String },
    ReloadTls { cert_path: String, key_path: String },
    FlushCache,
    DrainTelemetry { max: usize },
}

#[derive(Debug, Serialize)]
struct StatsPayload {
    snapshot_version: u64,
    komdigi_serial: u32,
    rpz_domain_count: usize,
    cache_entries: usize,
    dot_listening: bool,
    dot_tls_loaded: bool,
    counters: EdgeStatsSnapshot,
}

impl StatsPayload {
    fn from_runtime(s: FullEdgeStats, dot_listening: bool, dot_tls_loaded: bool) -> Self {
        Self {
            snapshot_version: s.snapshot_version,
            komdigi_serial: s.komdigi_serial,
            rpz_domain_count: s.rpz_domain_count,
            cache_entries: s.cache_entries,
            dot_listening,
            dot_tls_loaded,
            counters: s.counters,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum IpcResponse {
    Ping {
        ok: bool,
        version: String,
        snapshot_version: u64,
        komdigi_serial: u32,
        uptime_secs: u64,
    },
    Stats {
        ok: bool,
        stats: StatsPayload,
    },
    Reload {
        ok: bool,
        snapshot_version: u64,
        komdigi_serial: u32,
        rpz_domain_count: usize,
        reload_ms: u64,
    },
    ReloadTls {
        ok: bool,
    },
    Flush {
        ok: bool,
    },
    DrainTelemetry {
        ok: bool,
        dropped_events: u64,
        events: Vec<QueryEvent>,
    },
    Error {
        ok: bool,
        error: String,
    },
}

impl IpcResponse {
    fn error(msg: impl Into<String>) -> Self {
        Self::Error {
            ok: false,
            error: msg.into(),
        }
    }
}

/// NDJSON control and telemetry server over a `0600` Unix domain socket.
#[derive(Debug)]
pub struct IpcServer {
    listener: UnixListener,
    socket_path: PathBuf,
    runtime: Arc<EdgeRuntime>,
    dot_tls: Option<Arc<DynamicTlsAcceptor>>,
    dot_listening: bool,
    reload_mu: Arc<Mutex<()>>,
    version: String,
    started_at: Instant,
}

impl IpcServer {
    /// Creates the parent directory with mode `0700`, removes any stale socket file,
    /// binds a `UnixListener` at `socket_path`, and sets socket file permissions to `0600`.
    pub fn bind(
        socket_path: &Path,
        runtime: Arc<EdgeRuntime>,
        version: String,
    ) -> Result<Self, io::Error> {
        if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }

        match std::fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_socket() {
                    std::fs::remove_file(socket_path)?;
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to remove non-socket path at {}",
                            socket_path.display()
                        ),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let listener = UnixListener::bind(socket_path)?;
        if let Err(err) =
            std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(socket_path);
            return Err(err);
        }

        Ok(Self {
            listener,
            socket_path: socket_path.to_path_buf(),
            runtime,
            dot_tls: None,
            dot_listening: false,
            reload_mu: Arc::new(Mutex::new(())),
            version,
            started_at: Instant::now(),
        })
    }

    /// Attaches the hot-reloadable DNS-over-TLS (`:853`) certificate state for `RELOAD_TLS` and `STATS`.
    #[must_use]
    pub fn with_tls(mut self, tls: Arc<DynamicTlsAcceptor>, dot_listening: bool) -> Self {
        self.dot_tls = Some(tls);
        self.dot_listening = dot_listening;
        self
    }

    /// Runs the IPC accept loop until `shutdown` becomes `true`, then drains active handlers
    /// briefly and removes the Unix socket file.
    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) {
        let Self {
            listener,
            socket_path,
            runtime,
            dot_tls,
            dot_listening,
            reload_mu,
            version,
            started_at,
        } = self;

        let ctx = Arc::new(IpcContext {
            runtime,
            dot_tls,
            dot_listening,
            reload_mu,
            version,
            started_at,
        });

        let mut tasks = JoinSet::new();

        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown) => {
                    break;
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let conn_ctx = Arc::clone(&ctx);
                            let conn_shutdown = shutdown.clone();
                            tasks.spawn(async move {
                                handle_connection(stream, conn_ctx, conn_shutdown).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!("ipc accept error: {err}");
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

        drop(listener);

        if !tasks.is_empty() {
            let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
                while tasks.join_next().await.is_some() {}
            })
            .await;
            tasks.abort_all();
        }

        let _ = std::fs::remove_file(&socket_path);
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

struct IpcContext {
    runtime: Arc<EdgeRuntime>,
    dot_tls: Option<Arc<DynamicTlsAcceptor>>,
    dot_listening: bool,
    reload_mu: Arc<Mutex<()>>,
    version: String,
    started_at: Instant,
}

async fn handle_connection(
    stream: UnixStream,
    ctx: Arc<IpcContext>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(8192, read_half);

    loop {
        let read_res = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break,
            res = read_line_bounded(&mut reader, MAX_IPC_LINE_BYTES) => res,
        };

        let line = match read_res {
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLong) => {
                let err_resp = IpcResponse::error(format!(
                    "request line exceeds maximum of {MAX_IPC_LINE_BYTES} bytes"
                ));
                let _ = write_ndjson_response(&mut write_half, &err_resp).await;
                break;
            }
            Ok(LineRead::Line(bytes)) => bytes,
            Err(err) => {
                tracing::debug!("ipc read error: {err}");
                break;
            }
        };

        let trimmed = trim_ascii_whitespace(&line);
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_slice::<IpcRequest>(trimmed) {
            Ok(req) => dispatch_request(req, &ctx).await,
            Err(err) => IpcResponse::error(format!("invalid IPC request: {err}")),
        };

        if let Err(err) = write_ndjson_response(&mut write_half, &response).await {
            tracing::debug!("ipc write error: {err}");
            break;
        }
    }
}

async fn dispatch_request(req: IpcRequest, ctx: &IpcContext) -> IpcResponse {
    match req {
        IpcRequest::Ping => {
            let stats = ctx.runtime.stats();
            IpcResponse::Ping {
                ok: true,
                version: ctx.version.clone(),
                snapshot_version: stats.snapshot_version,
                komdigi_serial: stats.komdigi_serial,
                uptime_secs: ctx.started_at.elapsed().as_secs(),
            }
        }
        IpcRequest::Stats => IpcResponse::Stats {
            ok: true,
            stats: StatsPayload::from_runtime(
                ctx.runtime.stats(),
                ctx.dot_listening,
                ctx.dot_tls.as_ref().is_some_and(|t| t.is_loaded()),
            ),
        },
        IpcRequest::ReloadSnapshot { path } => {
            let _reload_guard = ctx.reload_mu.lock().await;
            let rt = Arc::clone(&ctx.runtime);
            let path_buf = PathBuf::from(path);
            match tokio::task::spawn_blocking(move || rt.reload_snapshot(&path_buf)).await {
                Ok(Ok(res)) => IpcResponse::Reload {
                    ok: true,
                    snapshot_version: res.snapshot_version,
                    komdigi_serial: res.komdigi_serial,
                    rpz_domain_count: res.rpz_domain_count,
                    reload_ms: res.reload_ms,
                },
                Ok(Err(err)) => IpcResponse::error(err),
                Err(err) => IpcResponse::error(format!("snapshot reload task panicked: {err}")),
            }
        }
        IpcRequest::ReloadTls {
            cert_path,
            key_path,
        } => {
            let _reload_guard = ctx.reload_mu.lock().await;
            let Some(tls) = ctx.dot_tls.as_ref().cloned() else {
                return IpcResponse::error(
                    "DNS-over-TLS is not enabled on this deka-edge instance",
                );
            };
            let cert_pb = PathBuf::from(cert_path);
            let key_pb = PathBuf::from(key_path);
            match tokio::task::spawn_blocking(move || tls.reload_from_pem_files(&cert_pb, &key_pb))
                .await
            {
                Ok(Ok(())) => IpcResponse::ReloadTls { ok: true },
                Ok(Err(err)) => IpcResponse::error(err),
                Err(err) => IpcResponse::error(format!("tls reload task panicked: {err}")),
            }
        }
        IpcRequest::FlushCache => {
            ctx.runtime.flush_cache();
            IpcResponse::Flush { ok: true }
        }
        IpcRequest::DrainTelemetry { max } => {
            let capped = max.min(MAX_TELEMETRY_DRAIN);
            let (events, dropped_events) = ctx.runtime.drain_telemetry(capped);
            IpcResponse::DrainTelemetry {
                ok: true,
                dropped_events,
                events,
            }
        }
    }
}

enum LineRead {
    Line(Vec<u8>),
    Eof,
    TooLong,
}

async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(LineRead::Eof)
            } else {
                Ok(LineRead::Line(buf))
            };
        }

        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let to_copy = newline_pos + 1;
            if buf.len() + to_copy > max_bytes {
                reader.consume(to_copy);
                return Ok(LineRead::TooLong);
            }
            buf.extend_from_slice(&available[..to_copy]);
            reader.consume(to_copy);
            return Ok(LineRead::Line(buf));
        }

        if buf.len() + available.len() > max_bytes {
            let avail_len = available.len();
            reader.consume(avail_len);
            return Ok(LineRead::TooLong);
        }

        buf.extend_from_slice(available);
        let avail_len = available.len();
        reader.consume(avail_len);
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

async fn write_ndjson_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    response: &IpcResponse,
) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::time::Duration;

    use hickory_proto::op::{Message, Query, ResponseCode};
    use hickory_proto::rr::{Name, RData, RecordType};
    use serde_json::Value;
    use tempfile::tempdir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::sync::watch;

    use crate::cache::L1Cache;
    use crate::pipeline::{CompiledSnapshot, EdgeRuntime};
    use crate::snapshot::{
        BlockAction, FLAG_ZSTD, SnapshotMeta, SubnetPolicySpec, wrap_payload_bytes,
        write_uncompressed_snapshot,
    };
    use crate::telemetry::{QueryEvent, TelemetryRing};
    use crate::upstream::UpstreamClient;

    fn make_a_query_wire(id: u16, qname: &str) -> Vec<u8> {
        let mut msg = Message::query();
        msg.metadata.id = id;
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(
            Name::from_ascii(qname).unwrap(),
            RecordType::A,
        ));
        msg.to_vec().unwrap()
    }

    fn filtering_meta(block_ipv4: &str) -> SnapshotMeta {
        SnapshotMeta {
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "pppoe".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: Some(block_ipv4.into()),
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            default_block_ipv4: Some(block_ipv4.into()),
            ..SnapshotMeta::default()
        }
    }

    async fn assert_domain_blocked_ipv4(
        runtime: &EdgeRuntime,
        domain: &str,
        expected_ip: Ipv4Addr,
    ) {
        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 88, 10));
        let resp_wire = runtime
            .handle_packet(&make_a_query_wire(0x4242, domain), client, false)
            .await
            .expect("expected DNS response");
        let resp = Message::from_vec(&resp_wire).unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(
            matches!(resp.answers.first().map(|r| &r.data), Some(RData::A(a)) if a.0 == expected_ip),
            "expected {domain} to resolve to block IP {expected_ip}, got {:?}",
            resp.answers
        );
    }

    fn make_runtime() -> (Arc<EdgeRuntime>, Arc<TelemetryRing>) {
        let telemetry = Arc::new(TelemetryRing::new(128));
        let upstream = UpstreamClient::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353),
            Duration::from_secs(2),
        );
        let cache = L1Cache::new(1024, 60);
        let runtime = Arc::new(EdgeRuntime::new(
            CompiledSnapshot::empty(),
            upstream,
            cache,
            telemetry.clone(),
        ));
        (runtime, telemetry)
    }

    async fn send_cmd(
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
        line: &str,
    ) -> Value {
        writer.write_all(line.as_bytes()).await.unwrap();
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();

        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).await.unwrap();
        assert!(n > 0, "expected NDJSON response line, got EOF");
        serde_json::from_str(resp_line.trim_end()).expect("valid JSON response")
    }

    #[tokio::test]
    async fn ipc_permissions_reload_corrupt_rollback_and_telemetry_drain() {
        let dir = tempdir().unwrap();
        let ipc_dir = dir.path().join("ipc");
        let sock_path = ipc_dir.join("edge.sock");
        let (runtime, telemetry) = make_runtime();

        let server = IpcServer::bind(&sock_path, runtime.clone(), "0.1.0-test".into()).unwrap();

        // 1. Verify parent dir mode 0o700 and socket mode 0o600
        let dir_mode = fs::metadata(&ipc_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_handle = tokio::spawn(server.serve(shutdown_rx));

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        // 2. Send PING -> ok: true, snapshot_version: 0
        let ping = send_cmd(&mut write_half, &mut reader, r#"{"cmd":"PING"}"#).await;
        assert_eq!(ping["ok"], Value::Bool(true));
        assert_eq!(ping["version"], Value::String("0.1.0-test".into()));
        assert_eq!(ping["snapshot_version"], Value::from(0));
        assert_eq!(ping["komdigi_serial"], Value::from(0));
        assert!(ping["uptime_secs"].as_u64().is_some());

        // 3. Write valid DEKASNAP v1 (version=5, rpz=["blocked.test"]) -> RELOAD_SNAPSHOT
        let snap_path = dir.path().join("valid.bin");
        let block_ip = Ipv4Addr::new(103, 180, 196, 169);
        {
            let mut file = File::create(&snap_path).unwrap();
            let meta = filtering_meta("103.180.196.169");
            write_uncompressed_snapshot(
                &mut file,
                5,
                2026120601,
                1_765_000_000,
                &meta,
                &["blocked.test"],
            )
            .unwrap();
        }
        let reload_cmd = serde_json::json!({
            "cmd": "RELOAD_SNAPSHOT",
            "path": snap_path.to_str().unwrap(),
        })
        .to_string();
        let reload_ok = send_cmd(&mut write_half, &mut reader, &reload_cmd).await;
        assert_eq!(reload_ok["ok"], Value::Bool(true));
        assert_eq!(reload_ok["snapshot_version"], Value::from(5));
        assert_eq!(reload_ok["komdigi_serial"], Value::from(2026120601u64));
        assert_eq!(reload_ok["rpz_domain_count"], Value::from(1));
        assert!(reload_ok["reload_ms"].as_u64().is_some());

        // Verify filtering rule is active via handle_packet before corrupt reload attempts
        assert_domain_blocked_ipv4(&runtime, "blocked.test.", block_ip).await;

        // 4a. Write tampered DEKASNAP (flipped byte) -> RELOAD_SNAPSHOT -> ok: false
        let corrupt_path = dir.path().join("corrupt.bin");
        let mut raw = fs::read(&snap_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&corrupt_path, &raw).unwrap();

        let corrupt_cmd = serde_json::json!({
            "cmd": "RELOAD_SNAPSHOT",
            "path": corrupt_path.to_str().unwrap(),
        })
        .to_string();
        let reload_err = send_cmd(&mut write_half, &mut reader, &corrupt_cmd).await;
        assert_eq!(reload_err["ok"], Value::Bool(false));
        assert!(reload_err["error"].as_str().is_some());

        // 4b. Write truncated zstd (FLAG_ZSTD with valid outer SHA-256) -> RELOAD_SNAPSHOT -> ok: false
        let trunc_zstd_path = dir.path().join("truncated-zstd.bin");
        let trunc_zstd_bytes = wrap_payload_bytes(
            6,
            2026120602,
            1_765_000_050,
            FLAG_ZSTD,
            &[0x28, 0xb5, 0x2f, 0xfd, 0x00],
        );
        fs::write(&trunc_zstd_path, &trunc_zstd_bytes).unwrap();
        let trunc_zstd_cmd = serde_json::json!({
            "cmd": "RELOAD_SNAPSHOT",
            "path": trunc_zstd_path.to_str().unwrap(),
        })
        .to_string();
        let reload_zstd_err = send_cmd(&mut write_half, &mut reader, &trunc_zstd_cmd).await;
        assert_eq!(reload_zstd_err["ok"], Value::Bool(false));
        assert!(reload_zstd_err["error"].as_str().is_some());

        // STATS metadata and live handle_packet blocking rule both remain on version 5!
        let stats = send_cmd(&mut write_half, &mut reader, r#"{"cmd":"STATS"}"#).await;
        assert_eq!(stats["ok"], Value::Bool(true));
        assert_eq!(stats["stats"]["snapshot_version"], Value::from(5));
        assert_eq!(stats["stats"]["komdigi_serial"], Value::from(2026120601u64));
        assert_eq!(stats["stats"]["rpz_domain_count"], Value::from(1));
        assert_domain_blocked_ipv4(&runtime, "blocked.test.", block_ip).await;

        // Drain telemetry generated by the handle_packet checks before step 5's exact 2-event check
        let _ = send_cmd(
            &mut write_half,
            &mut reader,
            r#"{"cmd":"DRAIN_TELEMETRY","max":100}"#,
        )
        .await;

        // 5. Push 2 telemetry events -> DRAIN_TELEMETRY max=0 then max=10 -> ok: true, events.len() == 2
        telemetry.try_push(QueryEvent {
            ts: 100,
            client_ip: "192.168.88.10".into(),
            subnet_group: "pppoe".into(),
            domain: "a.test".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            action: "allow".into(),
            rule_source: "unbound".into(),
            latency_us: 50,
            cache_hit: false,
        });
        telemetry.try_push(QueryEvent {
            ts: 101,
            client_ip: "192.168.88.11".into(),
            subnet_group: "pppoe".into(),
            domain: "blocked.test".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            action: "block".into(),
            rule_source: "komdigi_rpz".into(),
            latency_us: 12,
            cache_hit: false,
        });

        let drained_zero = send_cmd(
            &mut write_half,
            &mut reader,
            r#"{"cmd":"DRAIN_TELEMETRY","max":0}"#,
        )
        .await;
        assert_eq!(drained_zero["ok"], Value::Bool(true));
        assert!(drained_zero["events"].as_array().unwrap().is_empty());

        let drained = send_cmd(
            &mut write_half,
            &mut reader,
            r#"{"cmd":"DRAIN_TELEMETRY","max":10}"#,
        )
        .await;
        assert_eq!(drained["ok"], Value::Bool(true));
        assert_eq!(drained["dropped_events"], Value::from(0));
        assert_eq!(drained["events"].as_array().unwrap().len(), 2);

        // 6. Send FLUSH_CACHE -> ok: true
        let flushed = send_cmd(&mut write_half, &mut reader, r#"{"cmd":"FLUSH_CACHE"}"#).await;
        assert_eq!(flushed["ok"], Value::Bool(true));

        drop(write_half);
        drop(reader);

        let _ = shutdown_tx.send(true);
        serve_handle.await.unwrap();
    }

    #[tokio::test]
    async fn ipc_invalid_command_oversized_line_multi_cmd_and_shutdown_cleanup() {
        let dir = tempdir().unwrap();
        let ipc_dir = dir.path().join("ipc");
        // Pre-create directory with overly permissive mode 0o755 to verify bind enforces 0o700
        fs::create_dir_all(&ipc_dir).unwrap();
        fs::set_permissions(&ipc_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let sock_path = ipc_dir.join("edge.sock");
        // Create a stale socket file by binding and dropping a listener first
        {
            let _stale = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        }

        let (runtime, _) = make_runtime();
        let server = IpcServer::bind(&sock_path, runtime, "0.2.0".into()).unwrap();
        assert_eq!(
            fs::metadata(&ipc_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_handle = tokio::spawn(server.serve(shutdown_rx));

        // Multi-command single connection including invalid JSON and valid follow-up
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        let bad_json = send_cmd(&mut write_half, &mut reader, "{invalid json").await;
        assert_eq!(bad_json["ok"], Value::Bool(false));
        assert!(bad_json["error"].as_str().is_some());

        let unknown_cmd = send_cmd(&mut write_half, &mut reader, r#"{"cmd":"NOPE"}"#).await;
        assert_eq!(unknown_cmd["ok"], Value::Bool(false));

        let missing_file = send_cmd(
            &mut write_half,
            &mut reader,
            r#"{"cmd":"RELOAD_SNAPSHOT","path":"/nonexistent/deka-edge-missing.bin"}"#,
        )
        .await;
        assert_eq!(missing_file["ok"], Value::Bool(false));

        let ping_after = send_cmd(&mut write_half, &mut reader, r#"{"cmd":"PING"}"#).await;
        assert_eq!(ping_after["ok"], Value::Bool(true));

        drop(write_half);
        drop(reader);

        // Oversized line (> 64 KiB) should be rejected with ok: false and closed cleanly
        let stream2 = UnixStream::connect(&sock_path).await.unwrap();
        let (read_half2, mut write_half2) = stream2.into_split();
        let mut reader2 = BufReader::new(read_half2);
        let huge = format!(
            r#"{{"cmd":"RELOAD_SNAPSHOT","path":"{}"}}"#,
            "a".repeat(70 * 1024)
        );
        write_half2.write_all(huge.as_bytes()).await.unwrap();
        write_half2.write_all(b"\n").await.unwrap();
        write_half2.flush().await.unwrap();

        let mut resp_line = String::new();
        let n = reader2.read_line(&mut resp_line).await.unwrap();
        assert!(n > 0);
        let huge_resp: Value = serde_json::from_str(resp_line.trim_end()).unwrap();
        assert_eq!(huge_resp["ok"], Value::Bool(false));

        let mut eof_buf = String::new();
        let n2 = reader2.read_line(&mut eof_buf).await.unwrap();
        assert_eq!(n2, 0, "connection should close after oversized line");

        // Graceful shutdown should remove the socket file
        let _ = shutdown_tx.send(true);
        serve_handle.await.unwrap();
        assert!(
            !sock_path.exists(),
            "socket file should be removed on graceful shutdown"
        );
    }

    #[tokio::test]
    async fn ipc_bind_refuses_to_remove_non_socket_file() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("not-a-socket");
        fs::write(&file_path, b"keep me").unwrap();

        let (runtime, _) = make_runtime();
        let err = IpcServer::bind(&file_path, runtime, "0.1.0".into()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&file_path).unwrap(), b"keep me");
    }

    #[tokio::test]
    async fn ipc_concurrent_reload_snapshot_requests_are_serialized() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("ipc").join("edge.sock");
        let (runtime, _) = make_runtime();

        let server = IpcServer::bind(&sock_path, runtime.clone(), "0.1.0".into()).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_handle = tokio::spawn(server.serve(shutdown_rx));

        let snap_a = dir.path().join("snap-a.bin");
        let snap_b = dir.path().join("snap-b.bin");
        let domains_a_owned: Vec<String> = (0..5_000)
            .map(|i| format!("a{i}.alpha-only.test"))
            .collect();
        let domains_a: Vec<&str> = domains_a_owned.iter().map(String::as_str).collect();
        {
            let mut f = File::create(&snap_a).unwrap();
            write_uncompressed_snapshot(
                &mut f,
                10,
                1010,
                1_765_000_000,
                &filtering_meta("103.180.196.10"),
                &domains_a,
            )
            .unwrap();
        }
        {
            let mut f = File::create(&snap_b).unwrap();
            write_uncompressed_snapshot(
                &mut f,
                20,
                2020,
                1_765_000_100,
                &filtering_meta("103.180.196.20"),
                &["beta-only.test"],
            )
            .unwrap();
        }

        let stream_a = UnixStream::connect(&sock_path).await.unwrap();
        let (ra, mut wa) = stream_a.into_split();
        let mut reader_a = BufReader::new(ra);

        let stream_b = UnixStream::connect(&sock_path).await.unwrap();
        let (rb, mut wb) = stream_b.into_split();
        let mut reader_b = BufReader::new(rb);

        let stream_ping = UnixStream::connect(&sock_path).await.unwrap();
        let (rp, mut wp) = stream_ping.into_split();
        let mut reader_p = BufReader::new(rp);

        let cmd_a = serde_json::json!({
            "cmd": "RELOAD_SNAPSHOT",
            "path": snap_a.to_str().unwrap(),
        })
        .to_string();
        let cmd_b = serde_json::json!({
            "cmd": "RELOAD_SNAPSHOT",
            "path": snap_b.to_str().unwrap(),
        })
        .to_string();

        let (resp_a, resp_b, resp_ping) = tokio::join!(
            send_cmd(&mut wa, &mut reader_a, &cmd_a),
            send_cmd(&mut wb, &mut reader_b, &cmd_b),
            send_cmd(&mut wp, &mut reader_p, r#"{"cmd":"PING"}"#),
        );

        assert_eq!(resp_a["ok"], Value::Bool(true));
        assert_eq!(resp_a["snapshot_version"], Value::from(10));
        assert_eq!(resp_a["rpz_domain_count"], Value::from(5_000));
        assert_eq!(resp_b["ok"], Value::Bool(true));
        assert_eq!(resp_b["snapshot_version"], Value::from(20));
        assert_eq!(resp_b["rpz_domain_count"], Value::from(1));
        assert_eq!(resp_ping["ok"], Value::Bool(true));

        // Final runtime state must belong wholly to one snapshot (no torn snapshot/RRL/trie pair).
        let stats = send_cmd(&mut wp, &mut reader_p, r#"{"cmd":"STATS"}"#).await;
        assert_eq!(stats["ok"], Value::Bool(true));
        let final_ver = stats["stats"]["snapshot_version"].as_u64().unwrap();
        match final_ver {
            10 => {
                assert_eq!(stats["stats"]["komdigi_serial"], Value::from(1010));
                assert_eq!(stats["stats"]["rpz_domain_count"], Value::from(5_000));
                assert_domain_blocked_ipv4(
                    &runtime,
                    "a0.alpha-only.test.",
                    Ipv4Addr::new(103, 180, 196, 10),
                )
                .await;
            }
            20 => {
                assert_eq!(stats["stats"]["komdigi_serial"], Value::from(2020));
                assert_eq!(stats["stats"]["rpz_domain_count"], Value::from(1));
                assert_domain_blocked_ipv4(
                    &runtime,
                    "beta-only.test.",
                    Ipv4Addr::new(103, 180, 196, 20),
                )
                .await;
            }
            other => panic!("unexpected final snapshot_version: {other}"),
        }

        drop(wa);
        drop(reader_a);
        drop(wb);
        drop(reader_b);
        drop(wp);
        drop(reader_p);

        let _ = shutdown_tx.send(true);
        serve_handle.await.unwrap();
    }

    #[tokio::test]
    async fn ipc_reload_tls_updates_stats_and_rejects_invalid_cert() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("edge.sock");
        let (runtime, _) = make_runtime();
        let dyn_tls = Arc::new(DynamicTlsAcceptor::new_empty());

        let server = IpcServer::bind(&sock_path, runtime, "0.1.0-test".into())
            .unwrap()
            .with_tls(Arc::clone(&dyn_tls), true);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let serve_handle = tokio::spawn(server.serve(shutdown_rx));

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        let st1 = send_cmd(&mut write_half, &mut reader, r#"{"cmd":"STATS"}"#).await;
        assert_eq!(st1["stats"]["dot_listening"], Value::Bool(true));
        assert_eq!(st1["stats"]["dot_tls_loaded"], Value::Bool(false));

        let cert = rcgen::generate_simple_self_signed(vec!["dot.deka.test".into()]).unwrap();
        let cert_path = dir.path().join("tls-cert.pem");
        let key_path = dir.path().join("tls-key.pem");
        fs::write(&cert_path, cert.cert.pem()).unwrap();
        fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let reload_ok = send_cmd(
            &mut write_half,
            &mut reader,
            &serde_json::json!({
                "cmd": "RELOAD_TLS",
                "cert_path": cert_path.to_str().unwrap(),
                "key_path": key_path.to_str().unwrap(),
            })
            .to_string(),
        )
        .await;
        assert_eq!(reload_ok["ok"], Value::Bool(true));

        let st2 = send_cmd(&mut write_half, &mut reader, r#"{"cmd":"STATS"}"#).await;
        assert_eq!(st2["stats"]["dot_tls_loaded"], Value::Bool(true));

        let reload_bad = send_cmd(
            &mut write_half,
            &mut reader,
            &serde_json::json!({
                "cmd": "RELOAD_TLS",
                "cert_path": dir.path().join("missing.pem").to_str().unwrap(),
                "key_path": key_path.to_str().unwrap(),
            })
            .to_string(),
        )
        .await;
        assert_eq!(reload_bad["ok"], Value::Bool(false));
        assert!(dyn_tls.is_loaded());

        drop(write_half);
        drop(reader);
        let _ = shutdown_tx.send(true);
        serve_handle.await.unwrap();
    }
}
