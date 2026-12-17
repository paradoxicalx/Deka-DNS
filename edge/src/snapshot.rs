use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;

use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SNAPSHOT_MAGIC: [u8; 8] = *b"DEKASNAP";
pub const SNAPSHOT_FORMAT_VERSION: u16 = 1;
pub const FLAG_ZSTD: u16 = 0x0001;

/// Fixed big-endian binary header length in bytes:
/// 8 (magic) + 2 (format_version) + 2 (flags) + 8 (snapshot_version)
/// + 4 (komdigi_serial) + 8 (created_at) + 4 (payload_len) + 32 (payload_sha256) = 68.
pub const HEADER_LEN: usize = 68;

/// Maximum metadata JSON length (128 MiB).
pub const MAX_META_LEN: usize = 128 * 1024 * 1024;

/// Maximum uncompressed payload bytes read from disk or zstd stream (1.5 GiB zip-bomb guard).
pub const MAX_UNCOMPRESSED_PAYLOAD_LEN: u64 = 1536 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHeader {
    pub format_version: u16,
    pub flags: u16,
    pub snapshot_version: u64,
    pub komdigi_serial: u32,
    pub created_at: u64,
    pub payload_len: u32,
    pub payload_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockAction {
    BlockPageRedirect,
    NxDomain,
    NoData,
    Cname(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RrlConfig {
    pub enabled: bool,
    pub per_ip_qps: u32,
    pub per_prefix_qps: u32,
    pub burst: u32,
    pub slip_ratio: u32,
    pub ipv4_prefix_len: u8,
    pub ipv6_prefix_len: u8,
}

impl Default for RrlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            per_ip_qps: 100,
            per_prefix_qps: 1000,
            burst: 50,
            slip_ratio: 2,
            ipv4_prefix_len: 24,
            ipv6_prefix_len: 56,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoaSpec {
    pub mname: String,
    pub rname: String,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlueSpec {
    pub name: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseZoneSpec {
    pub zone: String,
    pub ttl: u32,
    pub soa: SoaSpec,
    pub ns_records: Vec<String>,
    pub glue: Vec<GlueSpec>,
    pub auto_ptr_template: Option<String>,
    pub overrides: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetPolicySpec {
    pub cidr: String,
    pub group_name: String,
    pub policy_profile: u16,
    pub allow_recursion: bool,
    pub filtering_enabled: bool,
    pub block_action: BlockAction,
    pub block_ipv4: Option<String>,
    pub block_ipv6: Option<String>,
    pub whitelist_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalOverrideSpec {
    pub name: String,
    pub ttl: u32,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub cname: Option<String>,
    pub txt: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomBlockRuleSpec {
    pub domain: String,
    pub action: Option<BlockAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub rrl: RrlConfig,
    pub reverse_zones: Vec<ReverseZoneSpec>,
    pub subnet_policies: Vec<SubnetPolicySpec>,
    pub local_overrides: Vec<LocalOverrideSpec>,
    pub whitelist_domains: Vec<String>,
    pub custom_blocklist: Vec<CustomBlockRuleSpec>,
    pub default_block_ipv4: Option<String>,
    pub default_block_ipv6: Option<String>,
    pub block_ttl: u32,
}

impl Default for SnapshotMeta {
    fn default() -> Self {
        Self {
            rrl: RrlConfig::default(),
            reverse_zones: Vec::new(),
            subnet_policies: Vec::new(),
            local_overrides: Vec::new(),
            whitelist_domains: Vec::new(),
            custom_blocklist: Vec::new(),
            default_block_ipv4: None,
            default_block_ipv6: None,
            block_ttl: 60,
        }
    }
}

#[derive(Debug)]
pub enum SnapshotError {
    Io(io::Error),
    InvalidMagic,
    UnsupportedVersion(u16),
    ChecksumMismatch,
    TruncatedPayload,
    Decompress(String),
    InvalidMeta(String),
    InvalidFormat(String),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "snapshot I/O error: {err}"),
            Self::InvalidMagic => write!(f, "invalid snapshot magic header"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported snapshot format version: {v}"),
            Self::ChecksumMismatch => write!(f, "snapshot payload SHA-256 checksum mismatch"),
            Self::TruncatedPayload => write!(f, "truncated snapshot header or payload"),
            Self::Decompress(msg) => write!(f, "snapshot decompression error: {msg}"),
            Self::InvalidMeta(msg) => write!(f, "invalid snapshot metadata JSON: {msg}"),
            Self::InvalidFormat(msg) => write!(f, "invalid snapshot format: {msg}"),
        }
    }
}

impl std::error::Error for SnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for SnapshotError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

pub fn encode_payload(meta: &SnapshotMeta, rpz_domains: &[&str]) -> Result<Vec<u8>, SnapshotError> {
    let meta_json =
        serde_json::to_vec(meta).map_err(|e| SnapshotError::InvalidMeta(e.to_string()))?;
    if meta_json.len() > MAX_META_LEN {
        return Err(SnapshotError::InvalidFormat(format!(
            "metadata length {} exceeds {} bytes",
            meta_json.len(),
            MAX_META_LEN
        )));
    }
    let meta_len = u32::try_from(meta_json.len())
        .map_err(|_| SnapshotError::InvalidFormat("metadata length overflows u32".into()))?;
    let rpz_count = u32::try_from(rpz_domains.len())
        .map_err(|_| SnapshotError::InvalidFormat("rpz domain count overflows u32".into()))?;

    let approx_rpz_bytes: usize = rpz_domains.iter().map(|d| d.len() + 1).sum();
    let mut out = Vec::with_capacity(8 + meta_json.len() + approx_rpz_bytes);
    out.extend_from_slice(&meta_len.to_be_bytes());
    out.extend_from_slice(&meta_json);
    out.extend_from_slice(&rpz_count.to_be_bytes());

    for raw_domain in rpz_domains {
        let normalized = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() || normalized.contains('\n') || normalized.contains('\r') {
            return Err(SnapshotError::InvalidFormat(format!(
                "invalid RPZ domain entry: {raw_domain:?}"
            )));
        }
        out.extend_from_slice(normalized.as_bytes());
        out.push(b'\n');
    }

    Ok(out)
}

pub fn wrap_payload_bytes(
    snapshot_version: u64,
    komdigi_serial: u32,
    created_at: u64,
    flags: u16,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let payload_len = u32::try_from(payload_bytes.len()).expect("payload length overflows u32");
    let payload_sha256: [u8; 32] = Sha256::digest(payload_bytes).into();

    let mut out = Vec::with_capacity(HEADER_LEN + payload_bytes.len());
    out.extend_from_slice(&SNAPSHOT_MAGIC);
    out.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&snapshot_version.to_be_bytes());
    out.extend_from_slice(&komdigi_serial.to_be_bytes());
    out.extend_from_slice(&created_at.to_be_bytes());
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(&payload_sha256);
    out.extend_from_slice(payload_bytes);
    out
}

pub fn write_uncompressed_snapshot<W: Write>(
    mut writer: W,
    snapshot_version: u64,
    komdigi_serial: u32,
    created_at: u64,
    meta: &SnapshotMeta,
    rpz_domains: &[&str],
) -> Result<SnapshotHeader, SnapshotError> {
    let payload = encode_payload(meta, rpz_domains)?;
    let wrapped = wrap_payload_bytes(snapshot_version, komdigi_serial, created_at, 0, &payload);
    writer.write_all(&wrapped)?;
    decode_header(&wrapped[..HEADER_LEN])
}

pub fn decode_snapshot_reader<R: Read, F: FnMut(&str)>(
    mut reader: R,
    on_rpz_domain: F,
) -> Result<(SnapshotHeader, SnapshotMeta, usize), SnapshotError> {
    let mut hdr_buf = [0u8; HEADER_LEN];
    read_exact_or_truncated(&mut reader, &mut hdr_buf)?;
    let header = decode_header(&hdr_buf)?;

    if u64::from(header.payload_len) > MAX_UNCOMPRESSED_PAYLOAD_LEN {
        return Err(SnapshotError::InvalidFormat(format!(
            "payload_len {} exceeds max {} bytes",
            header.payload_len, MAX_UNCOMPRESSED_PAYLOAD_LEN
        )));
    }

    let expected_len = header.payload_len as usize;
    let mut payload_buf = Vec::new();
    reader
        .by_ref()
        .take(u64::from(header.payload_len))
        .read_to_end(&mut payload_buf)?;
    if payload_buf.len() != expected_len {
        return Err(SnapshotError::TruncatedPayload);
    }

    let actual_sha: [u8; 32] = Sha256::digest(&payload_buf).into();
    if actual_sha != header.payload_sha256 {
        return Err(SnapshotError::ChecksumMismatch);
    }

    let (meta, count) = if header.flags & FLAG_ZSTD != 0 {
        let zstd_decoder = StreamingDecoder::new(payload_buf.as_slice())
            .map_err(|e| SnapshotError::Decompress(e.to_string()))?;
        let capped = CappedStreamReader::new(zstd_decoder, MAX_UNCOMPRESSED_PAYLOAD_LEN);
        decode_payload_stream(capped, on_rpz_domain, true)?
    } else {
        let capped = CappedStreamReader::new(payload_buf.as_slice(), MAX_UNCOMPRESSED_PAYLOAD_LEN);
        decode_payload_stream(capped, on_rpz_domain, false)?
    };

    Ok((header, meta, count))
}

pub fn load_snapshot_file<F: FnMut(&str)>(
    path: &Path,
    on_rpz_domain: F,
) -> Result<(SnapshotHeader, SnapshotMeta, usize), SnapshotError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    decode_snapshot_reader(reader, on_rpz_domain)
}

fn decode_header(buf: &[u8]) -> Result<SnapshotHeader, SnapshotError> {
    if buf.len() < HEADER_LEN {
        return Err(SnapshotError::TruncatedPayload);
    }
    if buf[0..8] != SNAPSHOT_MAGIC {
        return Err(SnapshotError::InvalidMagic);
    }

    let format_version = u16::from_be_bytes([buf[8], buf[9]]);
    if format_version != SNAPSHOT_FORMAT_VERSION {
        return Err(SnapshotError::UnsupportedVersion(format_version));
    }

    let flags = u16::from_be_bytes([buf[10], buf[11]]);
    if flags & !FLAG_ZSTD != 0 {
        return Err(SnapshotError::InvalidFormat(format!(
            "unsupported snapshot flags: 0x{flags:04x}"
        )));
    }

    let snapshot_version = u64::from_be_bytes(buf[12..20].try_into().expect("8 bytes"));
    let komdigi_serial = u32::from_be_bytes(buf[20..24].try_into().expect("4 bytes"));
    let created_at = u64::from_be_bytes(buf[24..32].try_into().expect("8 bytes"));
    let payload_len = u32::from_be_bytes(buf[32..36].try_into().expect("4 bytes"));
    let payload_sha256: [u8; 32] = buf[36..68].try_into().expect("32 bytes");

    Ok(SnapshotHeader {
        format_version,
        flags,
        snapshot_version,
        komdigi_serial,
        created_at,
        payload_len,
        payload_sha256,
    })
}

fn read_exact_or_truncated<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<(), SnapshotError> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(SnapshotError::TruncatedPayload),
        Err(e) => Err(SnapshotError::Io(e)),
    }
}

#[derive(Debug)]
struct PayloadLimitExceeded(u64);

impl fmt::Display for PayloadLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "uncompressed payload exceeds max {} bytes", self.0)
    }
}

impl std::error::Error for PayloadLimitExceeded {}

struct CappedStreamReader<R> {
    inner: R,
    read_bytes: u64,
    max_bytes: u64,
}

impl<R> CappedStreamReader<R> {
    fn new(inner: R, max_bytes: u64) -> Self {
        Self {
            inner,
            read_bytes: 0,
            max_bytes,
        }
    }
}

impl<R: Read> Read for CappedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.max_bytes.saturating_sub(self.read_bytes);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n == 0 {
                return Ok(0);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                PayloadLimitExceeded(self.max_bytes),
            ));
        }

        let max_chunk = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.inner.read(&mut buf[..max_chunk])?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        Ok(n)
    }
}

fn map_stream_read_err(err: io::Error, is_compressed: bool) -> SnapshotError {
    if err
        .get_ref()
        .and_then(|e| e.downcast_ref::<PayloadLimitExceeded>())
        .is_some()
    {
        return SnapshotError::InvalidFormat(err.to_string());
    }
    if err.kind() == io::ErrorKind::UnexpectedEof {
        return SnapshotError::TruncatedPayload;
    }
    if is_compressed {
        SnapshotError::Decompress(err.to_string())
    } else {
        SnapshotError::Io(err)
    }
}

fn decode_payload_stream<R: Read, F: FnMut(&str)>(
    stream: CappedStreamReader<R>,
    mut on_rpz_domain: F,
    is_compressed: bool,
) -> Result<(SnapshotMeta, usize), SnapshotError> {
    let mut reader = BufReader::new(stream);

    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| map_stream_read_err(e, is_compressed))?;
    let meta_len = u32::from_be_bytes(len_buf) as usize;
    if meta_len > MAX_META_LEN {
        return Err(SnapshotError::InvalidFormat(format!(
            "meta_len {meta_len} exceeds max {MAX_META_LEN} bytes"
        )));
    }

    let mut meta_buf = vec![0u8; meta_len];
    reader
        .read_exact(&mut meta_buf)
        .map_err(|e| map_stream_read_err(e, is_compressed))?;
    let meta: SnapshotMeta =
        serde_json::from_slice(&meta_buf).map_err(|e| SnapshotError::InvalidMeta(e.to_string()))?;

    reader
        .read_exact(&mut len_buf)
        .map_err(|e| map_stream_read_err(e, is_compressed))?;
    let rpz_count = u32::from_be_bytes(len_buf) as usize;

    let mut line = String::new();
    for _ in 0..rpz_count {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| {
            if e.get_ref()
                .and_then(|inner| inner.downcast_ref::<PayloadLimitExceeded>())
                .is_some()
            {
                SnapshotError::InvalidFormat(e.to_string())
            } else if e.kind() == io::ErrorKind::InvalidData {
                SnapshotError::InvalidFormat(format!("invalid UTF-8 in RPZ domain list: {e}"))
            } else {
                map_stream_read_err(e, is_compressed)
            }
        })?;
        if n == 0 {
            return Err(SnapshotError::TruncatedPayload);
        }
        let domain = line.trim_end_matches(['\r', '\n']);
        if domain.is_empty() {
            return Err(SnapshotError::InvalidFormat(
                "empty RPZ domain line in snapshot".into(),
            ));
        }
        on_rpz_domain(domain);
    }

    // Drain probe to verify no trailing payload bytes and ensure zstd finishes its frame cleanly.
    let mut trailing = [0u8; 1];
    let extra = reader
        .read(&mut trailing)
        .map_err(|e| map_stream_read_err(e, is_compressed))?;
    if extra > 0 {
        return Err(SnapshotError::InvalidFormat(
            "unexpected trailing bytes after RPZ domain list".into(),
        ));
    }

    Ok((meta, rpz_count))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta() -> SnapshotMeta {
        SnapshotMeta {
            default_block_ipv4: Some("103.180.196.169".to_string()),
            default_block_ipv6: None,
            block_ttl: 60,
            ..SnapshotMeta::default()
        }
    }

    #[test]
    fn round_trip_uncompressed_and_zstd_snapshots() {
        let meta = sample_meta();
        let domains = ["judi.test", "phishing.example", "malware.id"];

        // Uncompressed round-trip
        let mut raw = Vec::new();
        let hdr =
            write_uncompressed_snapshot(&mut raw, 7, 2026120501, 1_765_000_000, &meta, &domains)
                .expect("encode uncompressed");
        assert_eq!(hdr.format_version, SNAPSHOT_FORMAT_VERSION);
        assert_eq!(hdr.flags, 0);

        let mut got_domains = Vec::new();
        let (decoded_hdr, decoded_meta, count) =
            decode_snapshot_reader(raw.as_slice(), |d| got_domains.push(d.to_string()))
                .expect("decode uncompressed");
        assert_eq!(decoded_hdr, hdr);
        assert_eq!(
            decoded_meta.default_block_ipv4.as_deref(),
            Some("103.180.196.169")
        );
        assert_eq!(count, 3);
        assert_eq!(got_domains, domains);

        // Zstd compressed round-trip (uses dev-dependency zstd encoder -> production ruzstd decoder)
        let payload = encode_payload(&meta, &domains).expect("encode payload");
        let compressed = zstd::stream::encode_all(payload.as_slice(), 3).expect("zstd compress");
        let zstd_bytes = wrap_payload_bytes(8, 2026120502, 1_765_000_100, FLAG_ZSTD, &compressed);

        let mut zstd_domains = Vec::new();
        let (zhdr, _, zcount) =
            decode_snapshot_reader(zstd_bytes.as_slice(), |d| zstd_domains.push(d.to_string()))
                .expect("decode zstd");
        assert_eq!(zhdr.flags, FLAG_ZSTD);
        assert_eq!(zhdr.snapshot_version, 8);
        assert_eq!(zcount, 3);
        assert_eq!(zstd_domains, domains);
    }

    #[test]
    fn rejects_corrupt_checksum_and_truncated_zstd() {
        let meta = sample_meta();
        let mut raw = Vec::new();
        write_uncompressed_snapshot(&mut raw, 1, 100, 1_700_000_000, &meta, &["bad.test"]).unwrap();

        // Flip 1 byte in payload -> ChecksumMismatch
        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(matches!(
            decode_snapshot_reader(tampered.as_slice(), |_| {}),
            Err(SnapshotError::ChecksumMismatch)
        ));

        // Corrupt zstd bytes with valid outer SHA-256 -> Decompress error
        let bad_zstd = wrap_payload_bytes(
            2,
            101,
            1_700_000_001,
            FLAG_ZSTD,
            &[0x28, 0xb5, 0x2f, 0xfd, 0x00],
        );
        assert!(matches!(
            decode_snapshot_reader(bad_zstd.as_slice(), |_| {}),
            Err(SnapshotError::Decompress(_)) | Err(SnapshotError::TruncatedPayload)
        ));
    }

    #[test]
    fn rejects_bad_magic_version_and_unknown_flags() {
        let mut raw = Vec::new();
        write_uncompressed_snapshot(&mut raw, 1, 1, 1, &sample_meta(), &[]).unwrap();

        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert!(matches!(
            decode_snapshot_reader(bad_magic.as_slice(), |_| {}),
            Err(SnapshotError::InvalidMagic)
        ));

        let mut bad_ver = raw.clone();
        bad_ver[8..10].copy_from_slice(&2u16.to_be_bytes());
        assert!(matches!(
            decode_snapshot_reader(bad_ver.as_slice(), |_| {}),
            Err(SnapshotError::UnsupportedVersion(2))
        ));

        let mut bad_flags = raw.clone();
        bad_flags[10..12].copy_from_slice(&0x0002u16.to_be_bytes());
        assert!(matches!(
            decode_snapshot_reader(bad_flags.as_slice(), |_| {}),
            Err(SnapshotError::InvalidFormat(_))
        ));
    }

    #[test]
    fn snapshot_scale_limits_match_production_rpz_feed() {
        assert_eq!(MAX_META_LEN, 128 * 1024 * 1024);
        assert_eq!(MAX_UNCOMPRESSED_PAYLOAD_LEN, 1536 * 1024 * 1024);
    }

    #[test]
    fn rejects_oversized_meta_len_and_rpz_count_mismatch() {
        // Oversized meta_len (> MAX_META_LEN)
        let mut payload = Vec::new();
        payload.extend_from_slice(&((MAX_META_LEN as u32) + 1).to_be_bytes());
        let wrapped = wrap_payload_bytes(1, 1, 1, 0, &payload);
        assert!(matches!(
            decode_snapshot_reader(wrapped.as_slice(), |_| {}),
            Err(SnapshotError::InvalidFormat(_))
        ));

        // rpz_count = 3, but only 1 domain line provided
        let meta_bytes = serde_json::to_vec(&sample_meta()).unwrap();
        let mut mismatch_payload = Vec::new();
        mismatch_payload.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
        mismatch_payload.extend_from_slice(&meta_bytes);
        mismatch_payload.extend_from_slice(&3u32.to_be_bytes());
        mismatch_payload.extend_from_slice(b"only-one.test\n");
        let wrapped_mismatch = wrap_payload_bytes(1, 1, 1, 0, &mismatch_payload);
        assert!(matches!(
            decode_snapshot_reader(wrapped_mismatch.as_slice(), |_| {}),
            Err(SnapshotError::TruncatedPayload) | Err(SnapshotError::InvalidFormat(_))
        ));
    }

    #[test]
    fn load_snapshot_file_and_block_action_serde() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.bin");
        let mut file = std::fs::File::create(&path).unwrap();
        let meta = sample_meta();
        write_uncompressed_snapshot(
            &mut file,
            42,
            99,
            1_700_000_000,
            &meta,
            &["a.test", "b.test"],
        )
        .unwrap();
        drop(file);

        let mut loaded = Vec::new();
        let (hdr, decoded_meta, count) =
            load_snapshot_file(&path, |d| loaded.push(d.to_string())).unwrap();
        assert_eq!(hdr.snapshot_version, 42);
        assert_eq!(decoded_meta.block_ttl, 60);
        assert_eq!(count, 2);
        assert_eq!(loaded, ["a.test", "b.test"]);

        assert_eq!(
            serde_json::to_string(&BlockAction::BlockPageRedirect).unwrap(),
            "\"block_page_redirect\""
        );
        assert_eq!(
            serde_json::to_string(&BlockAction::NxDomain).unwrap(),
            "\"nx_domain\""
        );
        assert_eq!(
            serde_json::to_string(&BlockAction::NoData).unwrap(),
            "\"no_data\""
        );
        assert_eq!(
            serde_json::to_string(&BlockAction::Cname("sink.deka.net.id".to_string())).unwrap(),
            "{\"cname\":\"sink.deka.net.id\"}"
        );
    }

    #[test]
    fn capped_stream_reader_rejects_oversized_uncompressed_stream() {
        let domains = ["longdomain1.test", "longdomain2.test", "longdomain3.test"];
        let payload = encode_payload(&sample_meta(), &domains).unwrap();
        assert!(payload.len() > 64);
        let capped = CappedStreamReader::new(payload.as_slice(), 64);
        let err = decode_payload_stream(capped, |_| {}, true).unwrap_err();
        assert!(
            matches!(err, SnapshotError::InvalidFormat(ref msg) if msg.contains("exceeds max")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_trailing_bytes_after_rpz_list() {
        let mut payload = encode_payload(&sample_meta(), &["one.test"]).unwrap();
        payload.extend_from_slice(b"extra.test\n");
        let wrapped = wrap_payload_bytes(1, 1, 1, 0, &payload);
        assert!(matches!(
            decode_snapshot_reader(wrapped.as_slice(), |_| {}),
            Err(SnapshotError::InvalidFormat(_))
        ));
    }

    #[test]
    fn truncated_stream_with_huge_header_payload_len_fails_fast_without_huge_alloc() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&SNAPSHOT_MAGIC);
        raw.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_be_bytes());
        raw.extend_from_slice(&0u16.to_be_bytes());
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.extend_from_slice(&1u64.to_be_bytes());
        raw.extend_from_slice(&500_000_000u32.to_be_bytes());
        raw.extend_from_slice(&[0u8; 32]);
        raw.extend_from_slice(b"short-10b!");

        assert!(matches!(
            decode_snapshot_reader(raw.as_slice(), |_| {}),
            Err(SnapshotError::TruncatedPayload)
        ));
    }

    #[test]
    fn invalid_utf8_in_rpz_list_returns_invalid_format() {
        let meta_bytes = serde_json::to_vec(&sample_meta()).unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(&meta_bytes);
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&[0xFF, 0xFE, b'\n']);

        let compressed = zstd::stream::encode_all(payload.as_slice(), 3).unwrap();
        let wrapped = wrap_payload_bytes(1, 1, 1, FLAG_ZSTD, &compressed);
        assert!(matches!(
            decode_snapshot_reader(wrapped.as_slice(), |_| {}),
            Err(SnapshotError::InvalidFormat(_))
        ));
    }
}
