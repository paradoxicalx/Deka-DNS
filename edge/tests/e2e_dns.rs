use std::collections::HashMap;
use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, PTR};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::Value;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket, UnixStream};
use tokio::sync::watch;

use deka_edge::cache::L1Cache;
use deka_edge::ipc::IpcServer;
use deka_edge::pipeline::{CompiledSnapshot, EdgeRuntime};
use deka_edge::server::DnsServer;
use deka_edge::snapshot::{
    BlockAction, FLAG_ZSTD, ReverseZoneSpec, SnapshotMeta, SoaSpec, SubnetPolicySpec,
    wrap_payload_bytes, write_uncompressed_snapshot,
};
use deka_edge::telemetry::{QueryEvent, TelemetryRing};
use deka_edge::upstream::UpstreamClient;

fn make_query_wire(id: u16, qname: &str, qtype: RecordType) -> Vec<u8> {
    let mut msg = Message::query();
    msg.metadata.id = id;
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(qname).unwrap(), qtype));
    msg.to_vec().unwrap()
}

async fn udp_query(server_addr: SocketAddr, wire: &[u8]) -> Message {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.connect(server_addr).await.unwrap();
    sock.send(wire).await.unwrap();

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
        .await
        .expect("UDP query timed out")
        .unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

async fn tcp_query(server_addr: SocketAddr, wire: &[u8]) -> Message {
    let mut stream = TcpStream::connect(server_addr).await.unwrap();
    tcp_exchange(&mut stream, wire).await
}

async fn tcp_exchange(stream: &mut TcpStream, wire: &[u8]) -> Message {
    let len = u16::try_from(wire.len()).unwrap().to_be_bytes();
    stream.write_all(&len).await.unwrap();
    stream.write_all(wire).await.unwrap();
    stream.flush().await.unwrap();

    let mut resp_len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut resp_len_buf))
        .await
        .expect("TCP response length timed out")
        .unwrap();
    let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
    let mut resp_buf = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut resp_buf))
        .await
        .expect("TCP response payload timed out")
        .unwrap();
    Message::from_vec(&resp_buf).unwrap()
}

async fn send_ipc_cmd(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    cmd: &str,
) -> Value {
    writer.write_all(cmd.as_bytes()).await.unwrap();
    writer.write_all(b"\n").await.unwrap();
    writer.flush().await.unwrap();

    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
        .await
        .expect("IPC response timed out")
        .unwrap();
    assert!(n > 0, "expected NDJSON line from IPC, got EOF");
    serde_json::from_str(line.trim_end()).expect("valid JSON IPC response")
}

async fn spawn_mock_unbound(
    ttl: u32,
    resolved_ip: Ipv4Addr,
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = calls.clone();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv_res = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = recv_res else {
                        break;
                    };
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    let req = Message::from_vec(&buf[..n]).unwrap();
                    let mut resp = Message::response(req.metadata.id, OpCode::Query);
                    resp.metadata.recursion_desired = req.metadata.recursion_desired;
                    resp.metadata.recursion_available = true;
                    resp.metadata.response_code = ResponseCode::NoError;
                    for q in &req.queries {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                ttl,
                                RData::A(A(resolved_ip)),
                            ));
                        }
                    }
                    let wire = resp.to_vec().unwrap();
                    let _ = sock.send_to(&wire, peer).await;
                }
            }
        }
    });

    (addr, calls, shutdown_tx, handle)
}

fn sample_reverse_zone() -> ReverseZoneSpec {
    let mut overrides = HashMap::new();
    overrides.insert(
        "103.180.196.169".to_string(),
        "103-180-196-169.as149369.deka.net.id.".to_string(),
    );
    ReverseZoneSpec {
        zone: "196.180.103.in-addr.arpa.".to_string(),
        ttl: 3600,
        soa: SoaSpec {
            mname: "ns1.deka.net.id.".to_string(),
            rname: "hostmaster.deka.net.id.".to_string(),
            serial: 2026120601,
            refresh: 3600,
            retry: 900,
            expire: 1209600,
            minimum: 300,
        },
        ns_records: vec!["ns1.deka.net.id.".to_string()],
        glue: vec![],
        auto_ptr_template: None,
        overrides,
    }
}

fn build_snapshot_meta(client_cidr: &str, group_name: &str) -> SnapshotMeta {
    SnapshotMeta {
        reverse_zones: vec![sample_reverse_zone()],
        subnet_policies: vec![SubnetPolicySpec {
            cidr: client_cidr.to_string(),
            group_name: group_name.to_string(),
            policy_profile: 1,
            allow_recursion: true,
            filtering_enabled: true,
            block_action: BlockAction::BlockPageRedirect,
            block_ipv4: Some("103.180.196.169".to_string()),
            block_ipv6: None,
            whitelist_domains: vec![],
        }],
        default_block_ipv4: Some("103.180.196.169".to_string()),
        block_ttl: 60,
        ..SnapshotMeta::default()
    }
}

fn write_snapshot(
    path: &std::path::Path,
    version: u64,
    serial: u32,
    meta: &SnapshotMeta,
    rpz: &[&str],
) {
    let mut f = File::create(path).unwrap();
    write_uncompressed_snapshot(&mut f, version, serial, 1_765_000_000, meta, rpz).unwrap();
}

#[tokio::test]
async fn e2e_cold_start_from_snapshot_without_control_plane() {
    let dir = tempdir().unwrap();
    let snap_path = dir.path().join("active-edge.bin");
    let meta = build_snapshot_meta("127.0.0.1/32", "pppoe");
    write_snapshot(&snap_path, 7, 2026120607, &meta, &["judi.test"]);

    // Cold-start directly from DEKASNAP file with NO IpcServer / control plane running.
    let initial = CompiledSnapshot::from_snapshot_file(&snap_path).unwrap();
    let telemetry = Arc::new(TelemetryRing::new(1024));
    let upstream = UpstreamClient::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
        Duration::from_millis(200),
    );
    let cache = L1Cache::new(1024, 60);
    let runtime = Arc::new(EdgeRuntime::new(initial, upstream, cache, telemetry));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let dns = DnsServer::bind(bind_addr, bind_addr, runtime)
        .await
        .unwrap();
    let udp_addr = dns.udp_local_addr();
    let tcp_addr = dns.tcp_local_addr();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let dns_task = tokio::spawn(dns.serve(shutdown_rx));

    // Verify blocked RPZ domain resolves immediately after cold-start.
    let resp_udp = udp_query(
        udp_addr,
        &make_query_wire(0x1001, "judi.test.", RecordType::A),
    )
    .await;
    assert_eq!(resp_udp.metadata.response_code, ResponseCode::NoError);
    assert!(matches!(
        resp_udp.answers.first().map(|r| &r.data),
        Some(RData::A(a)) if a.0 == Ipv4Addr::new(103, 180, 196, 169)
    ));

    // Verify authoritative reverse DNS PTR works over TCP as well.
    let resp_tcp = tcp_query(
        tcp_addr,
        &make_query_wire(0x1002, "169.196.180.103.in-addr.arpa.", RecordType::PTR),
    )
    .await;
    assert_eq!(resp_tcp.metadata.response_code, ResponseCode::NoError);
    assert!(resp_tcp.metadata.authoritative);
    assert!(matches!(
        resp_tcp.answers.first().map(|r| &r.data),
        Some(RData::PTR(PTR(name))) if name.to_ascii() == "103-180-196-169.as149369.deka.net.id."
    ));

    let _ = shutdown_tx.send(true);
    dns_task.await.unwrap();
}

#[tokio::test]
async fn e2e_pppoe_cache_rpz_reverse_reload_and_telemetry() {
    let dir = tempdir().unwrap();
    let snap_v1 = dir.path().join("snap-v1.bin");
    let snap_v2 = dir.path().join("snap-v2.bin");
    let sock_path = dir.path().join("ipc").join("edge.sock");
    let meta = build_snapshot_meta("127.0.0.1/32", "pppoe");
    write_snapshot(&snap_v1, 1, 2026120601, &meta, &["judi.test"]);
    write_snapshot(
        &snap_v2,
        2,
        2026120602,
        &meta,
        &["judi.test", "baru-blokir.test"],
    );

    let (unbound_addr, unbound_calls, unbound_shutdown, unbound_task) =
        spawn_mock_unbound(300, Ipv4Addr::new(93, 184, 216, 34)).await;

    let initial = CompiledSnapshot::from_snapshot_file(&snap_v1).unwrap();
    let telemetry = Arc::new(TelemetryRing::new(4096));
    let upstream = UpstreamClient::new(unbound_addr, Duration::from_secs(2));
    let cache = L1Cache::new(4096, 60);
    let runtime = Arc::new(EdgeRuntime::new(initial, upstream, cache, telemetry));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let dns = DnsServer::bind(bind_addr, bind_addr, runtime.clone())
        .await
        .unwrap();
    let udp_addr = dns.udp_local_addr();
    let tcp_addr = dns.tcp_local_addr();

    let ipc = IpcServer::bind(&sock_path, runtime.clone(), "0.1.0-e2e".into()).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let dns_task = tokio::spawn(dns.serve(shutdown_rx.clone()));
    let ipc_task = tokio::spawn(ipc.serve(shutdown_rx));

    let stream = UnixStream::connect(&sock_path).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut ipc_reader = BufReader::new(read_half);

    // Scenario 2a: Normal domain -> forwarded to mock Unbound -> cached in L1 (STATS cache_hits increments).
    let q1 = udp_query(
        udp_addr,
        &make_query_wire(0x2001, "example.com.", RecordType::A),
    )
    .await;
    assert_eq!(q1.metadata.response_code, ResponseCode::NoError);
    assert!(matches!(
        q1.answers.first().map(|r| &r.data),
        Some(RData::A(a)) if a.0 == Ipv4Addr::new(93, 184, 216, 34)
    ));
    assert_eq!(unbound_calls.load(Ordering::SeqCst), 1);

    let q2 = udp_query(
        udp_addr,
        &make_query_wire(0x2002, "example.com.", RecordType::A),
    )
    .await;
    assert_eq!(q2.metadata.id, 0x2002);
    assert_eq!(q2.metadata.response_code, ResponseCode::NoError);
    assert!(matches!(
        q2.answers.first().map(|r| &r.data),
        Some(RData::A(a)) if a.0 == Ipv4Addr::new(93, 184, 216, 34)
    ));
    assert_eq!(
        unbound_calls.load(Ordering::SeqCst),
        1,
        "second query must be served from L1 cache"
    );

    let stats_after_cache =
        send_ipc_cmd(&mut write_half, &mut ipc_reader, r#"{"cmd":"STATS"}"#).await;
    assert_eq!(stats_after_cache["ok"], Value::Bool(true));
    assert_eq!(
        stats_after_cache["stats"]["counters"]["cache_hits"],
        Value::from(1)
    );
    assert_eq!(
        stats_after_cache["stats"]["counters"]["cache_misses"],
        Value::from(1)
    );

    // Scenario 2b: Komdigi RPZ blocked domain (judi.test):
    // A -> 103.180.196.169, AAAA -> NODATA, HTTPS (65) -> NODATA, SVCB (64) -> NODATA.
    let block_a = udp_query(
        udp_addr,
        &make_query_wire(0x2003, "judi.test.", RecordType::A),
    )
    .await;
    assert_eq!(block_a.metadata.response_code, ResponseCode::NoError);
    assert_eq!(block_a.answers.len(), 1);
    assert!(matches!(
        block_a.answers.first().map(|r| &r.data),
        Some(RData::A(a)) if a.0 == Ipv4Addr::new(103, 180, 196, 169)
    ));

    for (id, qtype) in [
        (0x2004, RecordType::AAAA),
        (0x2005, RecordType::HTTPS),
        (0x2006, RecordType::SVCB),
    ] {
        let resp = udp_query(udp_addr, &make_query_wire(id, "judi.test.", qtype)).await;
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(
            resp.answers.is_empty(),
            "expected clean NODATA for blocked {qtype} query, got {:?}",
            resp.answers
        );
    }

    // Scenario 2c: Public Authoritative Reverse DNS -> AA=1 PTR over BOTH UDP and TCP.
    let ptr_udp = udp_query(
        udp_addr,
        &make_query_wire(0x2007, "169.196.180.103.in-addr.arpa.", RecordType::PTR),
    )
    .await;
    assert_eq!(ptr_udp.metadata.response_code, ResponseCode::NoError);
    assert!(ptr_udp.metadata.authoritative);
    assert!(matches!(
        ptr_udp.answers.first().map(|r| &r.data),
        Some(RData::PTR(PTR(name))) if name.to_ascii() == "103-180-196-169.as149369.deka.net.id."
    ));

    // Reuse a single TCP connection for two pipelined/sequential queries to verify keep-alive loop.
    let mut tcp_conn = TcpStream::connect(tcp_addr).await.unwrap();
    let ptr_tcp = tcp_exchange(
        &mut tcp_conn,
        &make_query_wire(0x2008, "169.196.180.103.in-addr.arpa.", RecordType::PTR),
    )
    .await;
    assert_eq!(ptr_tcp.metadata.response_code, ResponseCode::NoError);
    assert!(ptr_tcp.metadata.authoritative);
    assert!(matches!(
        ptr_tcp.answers.first().map(|r| &r.data),
        Some(RData::PTR(PTR(name))) if name.to_ascii() == "103-180-196-169.as149369.deka.net.id."
    ));
    let cached_tcp = tcp_exchange(
        &mut tcp_conn,
        &make_query_wire(0x2009, "example.com.", RecordType::A),
    )
    .await;
    assert_eq!(cached_tcp.metadata.response_code, ResponseCode::NoError);
    drop(tcp_conn);

    // Scenario 4: Live zero-drop RELOAD_SNAPSHOT adding baru-blokir.test while concurrent UDP queries are in flight,
    // followed by corrupted snapshot RELOAD_SNAPSHOT returning ok: false and leaving baru-blokir.test blocked.
    let mut query_tasks = Vec::new();
    for worker_idx in 0..8u16 {
        let addr = udp_addr;
        query_tasks.push(tokio::spawn(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sock.connect(addr).await.unwrap();
            let mut buf = vec![0u8; 4096];
            for iter in 0..10u16 {
                let id = 0x3000 + worker_idx * 16 + iter;
                let wire = make_query_wire(id, "example.com.", RecordType::A);
                sock.send(&wire).await.unwrap();
                let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
                    .await
                    .expect("concurrent UDP query timed out during reload")
                    .unwrap();
                let msg = Message::from_vec(&buf[..n]).unwrap();
                assert_eq!(msg.metadata.id, id);
                assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
            }
        }));
    }

    let reload_cmd = serde_json::json!({
        "cmd": "RELOAD_SNAPSHOT",
        "path": snap_v2.to_str().unwrap(),
    })
    .to_string();
    let reload_ok = send_ipc_cmd(&mut write_half, &mut ipc_reader, &reload_cmd).await;
    assert_eq!(reload_ok["ok"], Value::Bool(true));
    assert_eq!(reload_ok["snapshot_version"], Value::from(2));
    assert_eq!(reload_ok["rpz_domain_count"], Value::from(2));

    for task in query_tasks {
        task.await.unwrap();
    }

    let newly_blocked = udp_query(
        udp_addr,
        &make_query_wire(0x2010, "baru-blokir.test.", RecordType::A),
    )
    .await;
    assert_eq!(newly_blocked.metadata.response_code, ResponseCode::NoError);
    assert!(matches!(
        newly_blocked.answers.first().map(|r| &r.data),
        Some(RData::A(a)) if a.0 == Ipv4Addr::new(103, 180, 196, 169)
    ));

    // Corrupt snapshot reload (truncated zstd with valid outer SHA-256) -> ok: false.
    let corrupt_path = dir.path().join("corrupt.bin");
    let corrupt_bytes = wrap_payload_bytes(
        3,
        2026120603,
        1_765_000_050,
        FLAG_ZSTD,
        &[0x28, 0xb5, 0x2f, 0xfd, 0x00],
    );
    fs::write(&corrupt_path, &corrupt_bytes).unwrap();
    let corrupt_cmd = serde_json::json!({
        "cmd": "RELOAD_SNAPSHOT",
        "path": corrupt_path.to_str().unwrap(),
    })
    .to_string();
    let reload_err = send_ipc_cmd(&mut write_half, &mut ipc_reader, &corrupt_cmd).await;
    assert_eq!(reload_err["ok"], Value::Bool(false));
    assert!(reload_err["error"].as_str().is_some());

    // baru-blokir.test MUST still be blocked after failed reload!
    let still_blocked = udp_query(
        udp_addr,
        &make_query_wire(0x2011, "baru-blokir.test.", RecordType::A),
    )
    .await;
    assert_eq!(still_blocked.metadata.response_code, ResponseCode::NoError);
    assert!(matches!(
        still_blocked.answers.first().map(|r| &r.data),
        Some(RData::A(a)) if a.0 == Ipv4Addr::new(103, 180, 196, 169)
    ));

    // Scenario 5: DRAIN_TELEMETRY over edge.sock returns structured QueryEvent records matching served queries.
    let drained = send_ipc_cmd(
        &mut write_half,
        &mut ipc_reader,
        r#"{"cmd":"DRAIN_TELEMETRY","max":500}"#,
    )
    .await;
    assert_eq!(drained["ok"], Value::Bool(true));
    assert_eq!(drained["dropped_events"], Value::from(0));
    let events: Vec<QueryEvent> =
        serde_json::from_value(drained["events"].clone()).expect("valid QueryEvent list");

    assert!(
        events.iter().any(|e| {
            e.domain == "example.com"
                && e.qtype == "A"
                && e.rcode == "NOERROR"
                && e.action == "allow"
                && e.rule_source == "unbound"
                && !e.cache_hit
                && e.subnet_group == "pppoe"
                && e.client_ip == "127.0.0.1"
        }),
        "missing unbound miss event in {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.domain == "example.com"
                && e.qtype == "A"
                && e.rcode == "NOERROR"
                && e.action == "allow"
                && e.rule_source == "l1_cache"
                && e.cache_hit
        }),
        "missing L1 cache hit event in {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.domain == "judi.test"
                && e.qtype == "A"
                && e.rcode == "NOERROR"
                && e.action == "block"
                && e.rule_source == "komdigi_rpz"
        }),
        "missing judi.test block event in {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.domain == "baru-blokir.test"
                && e.qtype == "A"
                && e.rcode == "NOERROR"
                && e.action == "block"
                && e.rule_source == "komdigi_rpz"
        }),
        "missing baru-blokir.test block event in {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.domain == "169.196.180.103.in-addr.arpa"
                && e.qtype == "PTR"
                && e.rcode == "NOERROR"
                && e.action == "reverse_auth"
                && e.rule_source == "reverse"
        }),
        "missing reverse_auth event in {events:?}"
    );

    drop(write_half);
    drop(ipc_reader);

    let _ = shutdown_tx.send(true);
    let _ = unbound_shutdown.send(true);
    dns_task.await.unwrap();
    ipc_task.await.unwrap();
    unbound_task.await.unwrap();
}

#[tokio::test]
async fn e2e_unlisted_client_refused_recursion_but_reverse_auth_allowed() {
    let dir = tempdir().unwrap();
    let snap_path = dir.path().join("unlisted-policy.bin");
    // Only 10.10.0.0/24 is permitted; 127.0.0.1 is unlisted!
    let meta = build_snapshot_meta("10.10.0.0/24", "corp");
    write_snapshot(&snap_path, 1, 2026120601, &meta, &["judi.test"]);

    let (unbound_addr, unbound_calls, unbound_shutdown, unbound_task) =
        spawn_mock_unbound(300, Ipv4Addr::new(142, 250, 1, 1)).await;

    let initial = CompiledSnapshot::from_snapshot_file(&snap_path).unwrap();
    let telemetry = Arc::new(TelemetryRing::new(512));
    let upstream = UpstreamClient::new(unbound_addr, Duration::from_secs(2));
    let cache = L1Cache::new(1024, 60);
    let runtime = Arc::new(EdgeRuntime::new(initial, upstream, cache, telemetry));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let dns = DnsServer::bind(bind_addr, bind_addr, runtime)
        .await
        .unwrap();
    let udp_addr = dns.udp_local_addr();
    let tcp_addr = dns.tcp_local_addr();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let dns_task = tokio::spawn(dns.serve(shutdown_rx));

    // Unlisted IP querying google.com -> REFUSED over both UDP and TCP, upstream never called.
    let refused_udp = udp_query(
        udp_addr,
        &make_query_wire(0x4001, "google.com.", RecordType::A),
    )
    .await;
    assert_eq!(refused_udp.metadata.response_code, ResponseCode::Refused);

    let refused_tcp = tcp_query(
        tcp_addr,
        &make_query_wire(0x4002, "google.com.", RecordType::A),
    )
    .await;
    assert_eq!(refused_tcp.metadata.response_code, ResponseCode::Refused);
    assert_eq!(unbound_calls.load(Ordering::SeqCst), 0);

    // Same unlisted IP querying Public Authoritative Reverse DNS -> AA=1 PTR!
    let rev_udp = udp_query(
        udp_addr,
        &make_query_wire(0x4003, "169.196.180.103.in-addr.arpa.", RecordType::PTR),
    )
    .await;
    assert_eq!(rev_udp.metadata.response_code, ResponseCode::NoError);
    assert!(rev_udp.metadata.authoritative);
    assert!(matches!(
        rev_udp.answers.first().map(|r| &r.data),
        Some(RData::PTR(PTR(name))) if name.to_ascii() == "103-180-196-169.as149369.deka.net.id."
    ));

    let _ = shutdown_tx.send(true);
    let _ = unbound_shutdown.send(true);
    dns_task.await.unwrap();
    unbound_task.await.unwrap();
}
