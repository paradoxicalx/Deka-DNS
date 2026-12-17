use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::sync::watch;

use deka_edge::cache::L1Cache;
use deka_edge::ipc::IpcServer;
use deka_edge::pipeline::{CompiledSnapshot, EdgeRuntime};
use deka_edge::server::DnsServer;
use deka_edge::telemetry::TelemetryRing;
use deka_edge::tls::DynamicTlsAcceptor;
use deka_edge::upstream::UpstreamClient;

const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Parser, PartialEq, Eq)]
#[command(
    name = "deka-edge",
    version,
    about = "Deka-DNS high-speed Rust DNS edge data plane"
)]
struct Cli {
    /// UDP listen address for DNS traffic.
    #[arg(long, default_value = "0.0.0.0:53")]
    listen_udp: SocketAddr,

    /// TCP listen address for DNS traffic.
    #[arg(long, default_value = "0.0.0.0:53")]
    listen_tcp: SocketAddr,

    /// Optional TCP listen address for DNS-over-TLS (`:853`) traffic.
    #[arg(long)]
    listen_dot: Option<SocketAddr>,

    /// Path to DNS-over-TLS certificate chain (PEM).
    #[arg(long, default_value = "/var/lib/deka-dns/certs/tls-cert.pem")]
    dot_cert: PathBuf,

    /// Path to DNS-over-TLS private key (PEM).
    #[arg(long, default_value = "/var/lib/deka-dns/certs/tls-key.pem")]
    dot_key: PathBuf,

    /// Local Unbound recursive backend address.
    #[arg(long, default_value = "127.0.0.1:5353")]
    upstream: SocketAddr,

    /// Path to persisted DEKASNAP snapshot for cold-start loading.
    #[arg(long, default_value = "/var/lib/deka-dns/snapshots/active-edge.bin")]
    snapshot: PathBuf,

    /// Path to the control-plane Unix domain IPC socket.
    #[arg(long, default_value = "/run/deka-dns/edge.sock")]
    ipc_socket: PathBuf,

    /// Maximum number of entries in the L1 hot cache.
    #[arg(long, default_value_t = 200_000)]
    cache_max_entries: usize,

    /// Serve-stale window in seconds when upstream is unreachable.
    #[arg(long, default_value_t = 60)]
    serve_stale_secs: u64,

    /// Bounded telemetry ring-buffer capacity.
    #[arg(long, default_value_t = 65_536)]
    telemetry_capacity: usize,
}

/// Path of the last-known-good copy kept next to the active snapshot (`<name>.lkg`). The control
/// plane refreshes it after every snapshot the edge accepted, so it is always loadable.
fn last_known_good_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".lkg");
    path.with_file_name(name)
}

/// Loads the startup snapshot. A missing, unreadable, or corrupt active snapshot falls back to the
/// last-known-good copy before the empty snapshot, so a damaged file never turns into an outage
/// where every client is REFUSED.
fn load_initial_snapshot(path: &Path) -> CompiledSnapshot {
    match try_load_snapshot(path, "initial") {
        Some(snap) => snap,
        None => {
            let lkg = last_known_good_path(path);
            if let Some(snap) = try_load_snapshot(&lkg, "last-known-good") {
                tracing::warn!(
                    "active snapshot {} unusable; running on last-known-good snapshot {}",
                    path.display(),
                    lkg.display()
                );
                return snap;
            }
            tracing::warn!(
                "no usable snapshot at {} or {}; starting with empty snapshot (unknown recursive queries refused)",
                path.display(),
                lkg.display()
            );
            CompiledSnapshot::empty()
        }
    }
}

fn try_load_snapshot(path: &Path, label: &str) -> Option<CompiledSnapshot> {
    match std::fs::metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            tracing::info!("no {label} snapshot at {}", path.display());
            None
        }
        Err(err) => {
            tracing::error!("failed to stat {label} snapshot {}: {err}", path.display());
            None
        }
        Ok(_) => match CompiledSnapshot::from_snapshot_file(path) {
            Ok(snap) => {
                tracing::info!(
                    version = snap.version,
                    serial = snap.komdigi_serial,
                    rpz_domains = snap.rpz_domain_count,
                    "loaded {label} snapshot from {}",
                    path.display()
                );
                Some(snap)
            }
            Err(err) => {
                tracing::error!("failed to load {label} snapshot {}: {err}", path.display());
                None
            }
        },
    }
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(err) => {
                tracing::warn!("failed to install SIGTERM handler: {err}");
                None
            }
        };
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(err) = res {
                    tracing::warn!("ctrl_c signal handler error: {err}");
                }
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!("ctrl_c signal handler error: {err}");
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init();

    let initial_snapshot = load_initial_snapshot(&cli.snapshot);
    let upstream = UpstreamClient::new(cli.upstream, DEFAULT_UPSTREAM_TIMEOUT);
    let cache = L1Cache::new(cli.cache_max_entries, cli.serve_stale_secs);
    let telemetry = Arc::new(TelemetryRing::new(cli.telemetry_capacity));
    let runtime = Arc::new(EdgeRuntime::new(
        initial_snapshot,
        upstream,
        cache,
        telemetry,
    ));

    let mut dns_server =
        match DnsServer::bind(cli.listen_udp, cli.listen_tcp, Arc::clone(&runtime)).await {
            Ok(srv) => srv,
            Err(err) => {
                tracing::error!(
                    "failed to bind DNS server (udp={}, tcp={}): {err}",
                    cli.listen_udp,
                    cli.listen_tcp
                );
                return ExitCode::FAILURE;
            }
        };

    let dot_tls = cli
        .listen_dot
        .map(|_| Arc::new(DynamicTlsAcceptor::new_empty()));
    if let (Some(dot_addr), Some(tls)) = (cli.listen_dot, dot_tls.as_ref()) {
        if cli.dot_cert.exists() && cli.dot_key.exists() {
            match tls.reload_from_pem_files(&cli.dot_cert, &cli.dot_key) {
                Ok(()) => tracing::info!(
                    cert = %cli.dot_cert.display(),
                    "loaded DNS-over-TLS certificate"
                ),
                Err(err) => tracing::warn!(
                    "failed to load initial DoT certificate ({}): {err}",
                    cli.dot_cert.display()
                ),
            }
        } else {
            tracing::info!(
                "DoT listener enabled on {} (waiting for certificate via RELOAD_TLS)",
                dot_addr
            );
        }
        dns_server = match dns_server.with_dot(dot_addr, Arc::clone(tls)).await {
            Ok(srv) => srv,
            Err(err) => {
                tracing::error!("failed to bind DoT listener ({dot_addr}): {err}");
                return ExitCode::FAILURE;
            }
        };
    }

    let mut ipc_server = match IpcServer::bind(
        &cli.ipc_socket,
        Arc::clone(&runtime),
        env!("CARGO_PKG_VERSION").to_string(),
    ) {
        Ok(srv) => srv,
        Err(err) => {
            tracing::error!(
                "failed to bind IPC socket {}: {err}",
                cli.ipc_socket.display()
            );
            return ExitCode::FAILURE;
        }
    };
    if let Some(tls) = dot_tls {
        ipc_server = ipc_server.with_tls(tls, dns_server.dot_local_addr().is_some());
    }

    tracing::info!(
        udp = %dns_server.udp_local_addr(),
        tcp = %dns_server.tcp_local_addr(),
        dot = ?dns_server.dot_local_addr(),
        upstream = %cli.upstream,
        ipc = %cli.ipc_socket.display(),
        "deka-edge listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let dns_handle = tokio::spawn(dns_server.serve(shutdown_rx.clone()));
    let ipc_handle = tokio::spawn(ipc_server.serve(shutdown_rx));

    wait_for_termination_signal().await;
    tracing::info!("shutdown signal received, draining deka-edge servers");
    let _ = shutdown_tx.send(true);

    let (dns_res, ipc_res) = tokio::join!(dns_handle, ipc_handle);
    if let Err(err) = dns_res {
        tracing::error!("DNS server task panicked: {err}");
        return ExitCode::FAILURE;
    }
    if let Err(err) = ipc_res {
        tracing::error!("IPC server task panicked: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::net::{IpAddr, Ipv4Addr};

    use tempfile::tempdir;

    use deka_edge::snapshot::{
        BlockAction, SnapshotMeta, SubnetPolicySpec, write_uncompressed_snapshot,
    };

    #[test]
    fn cli_defaults_match_specification() {
        let cli = Cli::try_parse_from(["deka-edge"]).unwrap();
        assert_eq!(
            cli.listen_udp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53)
        );
        assert_eq!(
            cli.listen_tcp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 53)
        );
        assert_eq!(
            cli.upstream,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353)
        );
        assert_eq!(
            cli.snapshot,
            PathBuf::from("/var/lib/deka-dns/snapshots/active-edge.bin")
        );
        assert_eq!(cli.ipc_socket, PathBuf::from("/run/deka-dns/edge.sock"));
        assert_eq!(cli.cache_max_entries, 200_000);
        assert_eq!(cli.serve_stale_secs, 60);
        assert_eq!(cli.telemetry_capacity, 65_536);
    }

    #[test]
    fn load_initial_snapshot_handles_missing_valid_and_corrupt_files() {
        let dir = tempdir().unwrap();

        // Missing file -> empty snapshot
        let missing = dir.path().join("does-not-exist.bin");
        let empty = load_initial_snapshot(&missing);
        assert_eq!(empty.version, 0);
        assert_eq!(empty.rpz_domain_count, 0);

        // Valid snapshot -> loaded version & RPZ domain count
        let valid_path = dir.path().join("active-edge.bin");
        let meta = SnapshotMeta {
            subnet_policies: vec![SubnetPolicySpec {
                cidr: "127.0.0.1/32".into(),
                group_name: "pppoe".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: Some("103.180.196.169".into()),
                block_ipv6: None,
                whitelist_domains: vec![],
            }],
            ..SnapshotMeta::default()
        };
        {
            let mut file = File::create(&valid_path).unwrap();
            write_uncompressed_snapshot(
                &mut file,
                12,
                2026120612,
                1_765_000_000,
                &meta,
                &["judi.test"],
            )
            .unwrap();
        }
        let loaded = load_initial_snapshot(&valid_path);
        assert_eq!(loaded.version, 12);
        assert_eq!(loaded.komdigi_serial, 2026120612);
        assert_eq!(loaded.rpz_domain_count, 1);

        // Corrupt snapshot -> safely falls back to empty snapshot without panicking
        let corrupt_path = dir.path().join("corrupt.bin");
        fs::write(&corrupt_path, b"NOT_A_VALID_DEKASNAP").unwrap();
        let fallback = load_initial_snapshot(&corrupt_path);
        assert_eq!(fallback.version, 0);
        assert_eq!(fallback.rpz_domain_count, 0);
    }

    #[test]
    fn load_initial_snapshot_falls_back_to_last_known_good_copy() {
        let dir = tempdir().unwrap();
        let active = dir.path().join("active-edge.bin");
        let lkg = last_known_good_path(&active);
        assert_eq!(lkg, dir.path().join("active-edge.bin.lkg"));

        let good_meta = SnapshotMeta::default();
        {
            let mut file = File::create(&lkg).unwrap();
            write_uncompressed_snapshot(
                &mut file,
                7,
                2026120701,
                1_765_000_000,
                &good_meta,
                &["a.test", "b.test"],
            )
            .unwrap();
        }

        // Active snapshot corrupt -> last-known-good is used, not an empty (all REFUSED) snapshot.
        fs::write(&active, b"NOT_A_VALID_DEKASNAP").unwrap();
        let loaded = load_initial_snapshot(&active);
        assert_eq!(loaded.version, 7);
        assert_eq!(loaded.rpz_domain_count, 2);

        // Active snapshot missing entirely -> same fallback.
        fs::remove_file(&active).unwrap();
        let loaded = load_initial_snapshot(&active);
        assert_eq!(loaded.version, 7);

        // A valid active snapshot always wins over the fallback.
        {
            let mut file = File::create(&active).unwrap();
            write_uncompressed_snapshot(
                &mut file,
                9,
                2026120702,
                1_765_000_100,
                &good_meta,
                &["c.test"],
            )
            .unwrap();
        }
        assert_eq!(load_initial_snapshot(&active).version, 9);

        // Both corrupt -> empty snapshot, never a panic.
        fs::write(&active, b"junk").unwrap();
        fs::write(&lkg, b"junk").unwrap();
        assert_eq!(load_initial_snapshot(&active).version, 0);
    }
}
