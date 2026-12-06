use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, NS, PTR, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};

use crate::snapshot::ReverseZoneSpec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZoneKind {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy)]
enum ZonePrefix {
    Ipv4 { octets: [u8; 4], len: usize },
    Ipv6 { network: u128, prefix_bits: u8 },
}

impl ZonePrefix {
    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::Ipv4 { octets, len }, IpAddr::V4(v4)) => v4.octets()[..len] == octets[..len],
            (
                Self::Ipv6 {
                    network,
                    prefix_bits,
                },
                IpAddr::V6(v6),
            ) => {
                if prefix_bits == 0 {
                    true
                } else {
                    let mask = !0u128 << (128 - prefix_bits);
                    (u128::from(v6) & mask) == network
                }
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct CompiledGlue {
    ipv4: Vec<Ipv4Addr>,
    ipv6: Vec<Ipv6Addr>,
}

#[derive(Debug, Clone)]
struct CompiledReverseZone {
    zone_name: Name,
    kind: ZoneKind,
    ttl: u32,
    neg_ttl: u32,
    soa: SOA,
    ns_records: Vec<Name>,
    glue_by_name: HashMap<Name, CompiledGlue>,
    auto_ptr_template: Option<String>,
    overrides: HashMap<IpAddr, Name>,
}

#[derive(Debug, Clone)]
enum ParsedHost {
    V4(Ipv4Addr),
    V6 {
        ip: Ipv6Addr,
        reversed_nibbles: String,
    },
}

impl ParsedHost {
    fn ip(&self) -> IpAddr {
        match self {
            Self::V4(ip) => IpAddr::V4(*ip),
            Self::V6 { ip, .. } => IpAddr::V6(*ip),
        }
    }
}

/// Authoritative Reverse DNS (`in-addr.arpa.` and `ip6.arpa.`) responder.
///
/// Answers `AA=1` for any source IP when the query name falls inside a configured
/// reverse zone, returning `None` for non-matching domains so recursive queries
/// continue down the normal policy/filtering/Unbound pipeline.
#[derive(Debug, Clone, Default)]
pub struct ReverseEngine {
    zones: Vec<CompiledReverseZone>,
}

impl ReverseEngine {
    /// Creates an empty [`ReverseEngine`] with no configured zones.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles and validates [`ReverseZoneSpec`] definitions, sorted by longest zone suffix first.
    pub fn compile(specs: &[ReverseZoneSpec]) -> Result<Self, String> {
        let mut seen_zones = HashSet::with_capacity(specs.len());
        let mut zones = Vec::with_capacity(specs.len());
        for spec in specs {
            let zone = compile_zone(spec)?;
            if !seen_zones.insert(zone.zone_name.clone()) {
                return Err(format!("duplicate reverse zone {}", zone.zone_name));
            }
            zones.push(zone);
        }
        zones.sort_by(|a, b| {
            b.zone_name
                .num_labels()
                .cmp(&a.zone_name.num_labels())
                .then_with(|| a.zone_name.cmp(&b.zone_name))
        });
        Ok(Self { zones })
    }

    /// Resolves `query` authoritatively if its name falls inside a configured reverse zone.
    ///
    /// Returns `None` when no configured reverse zone matches `query.name()`.
    pub fn resolve(&self, query: &Query, req_id: u16, req_rd: bool) -> Option<Message> {
        let mut qname = query.name().to_lowercase();
        qname.set_fqdn(true);

        let zone = self.zones.iter().find(|z| z.zone_name.zone_of(&qname))?;

        let qtype = query.query_type();

        if qname == zone.zone_name {
            match qtype {
                RecordType::SOA => {
                    let mut resp = base_response(query, req_id, req_rd, ResponseCode::NoError);
                    resp.add_answer(Record::from_rdata(
                        zone.zone_name.clone(),
                        zone.ttl,
                        RData::SOA(zone.soa.clone()),
                    ));
                    return Some(resp);
                }
                RecordType::NS if !zone.ns_records.is_empty() => {
                    let mut resp = base_response(query, req_id, req_rd, ResponseCode::NoError);
                    let mut seen_glue = HashSet::new();
                    for ns in &zone.ns_records {
                        resp.add_answer(Record::from_rdata(
                            zone.zone_name.clone(),
                            zone.ttl,
                            RData::NS(NS(ns.clone())),
                        ));
                        if seen_glue.insert(ns)
                            && let Some(glue) = zone.glue_by_name.get(ns)
                        {
                            for v4 in &glue.ipv4 {
                                resp.add_additional(Record::from_rdata(
                                    ns.clone(),
                                    zone.ttl,
                                    RData::A(A(*v4)),
                                ));
                            }
                            for v6 in &glue.ipv6 {
                                resp.add_additional(Record::from_rdata(
                                    ns.clone(),
                                    zone.ttl,
                                    RData::AAAA(AAAA(*v6)),
                                ));
                            }
                        }
                    }
                    return Some(resp);
                }
                RecordType::PTR => {
                    if let Some(host) = parse_reverse_host(&qname, zone.kind)
                        && let Some(target) = resolve_ptr_target(zone, &host)
                    {
                        let mut resp = base_response(query, req_id, req_rd, ResponseCode::NoError);
                        resp.add_answer(Record::from_rdata(
                            qname,
                            zone.ttl,
                            RData::PTR(PTR(target)),
                        ));
                        return Some(resp);
                    }
                    return Some(nodata_response(zone, query, req_id, req_rd));
                }
                _ => return Some(nodata_response(zone, query, req_id, req_rd)),
            }
        }

        let Some(host) = parse_reverse_host(&qname, zone.kind) else {
            return Some(nxdomain_response(zone, query, req_id, req_rd));
        };

        let Some(target) = resolve_ptr_target(zone, &host) else {
            return Some(nxdomain_response(zone, query, req_id, req_rd));
        };

        if qtype == RecordType::PTR {
            let mut resp = base_response(query, req_id, req_rd, ResponseCode::NoError);
            resp.add_answer(Record::from_rdata(qname, zone.ttl, RData::PTR(PTR(target))));
            Some(resp)
        } else {
            Some(nodata_response(zone, query, req_id, req_rd))
        }
    }
}

fn compile_zone(spec: &ReverseZoneSpec) -> Result<CompiledReverseZone, String> {
    let zone_name = parse_fqdn_name(&spec.zone, "reverse zone")?;
    let (kind, zone_prefix) = classify_reverse_zone(&zone_name)?;

    let mname = parse_fqdn_name(&spec.soa.mname, "SOA mname")?;
    let rname = parse_fqdn_name(&spec.soa.rname, "SOA rname")?;
    let refresh = i32::try_from(spec.soa.refresh)
        .map_err(|_| format!("SOA refresh {} overflows i32", spec.soa.refresh))?;
    let retry = i32::try_from(spec.soa.retry)
        .map_err(|_| format!("SOA retry {} overflows i32", spec.soa.retry))?;
    let expire = i32::try_from(spec.soa.expire)
        .map_err(|_| format!("SOA expire {} overflows i32", spec.soa.expire))?;

    let soa = SOA::new(
        mname,
        rname,
        spec.soa.serial,
        refresh,
        retry,
        expire,
        spec.soa.minimum,
    );

    let mut ns_records = Vec::with_capacity(spec.ns_records.len());
    for raw_ns in &spec.ns_records {
        ns_records.push(parse_fqdn_name(raw_ns, "NS record")?);
    }

    let mut glue_by_name: HashMap<Name, CompiledGlue> = HashMap::with_capacity(spec.glue.len());
    for g in &spec.glue {
        let name = parse_fqdn_name(&g.name, "glue name")?;
        let entry = glue_by_name.entry(name).or_default();
        for raw_v4 in &g.ipv4 {
            let v4 = raw_v4
                .trim()
                .parse::<Ipv4Addr>()
                .map_err(|e| format!("invalid glue IPv4 {:?}: {e}", raw_v4))?;
            entry.ipv4.push(v4);
        }
        for raw_v6 in &g.ipv6 {
            let v6 = raw_v6
                .trim()
                .parse::<Ipv6Addr>()
                .map_err(|e| format!("invalid glue IPv6 {:?}: {e}", raw_v6))?;
            entry.ipv6.push(v6);
        }
    }

    let auto_ptr_template = match &spec.auto_ptr_template {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return Err(format!("empty auto_ptr_template for zone {zone_name}"));
            }
            let sample = match kind {
                ZoneKind::Ipv4 => ParsedHost::V4(Ipv4Addr::new(192, 0, 2, 1)),
                ZoneKind::Ipv6 => ParsedHost::V6 {
                    ip: "2001:db8::1".parse().expect("valid sample IPv6"),
                    reversed_nibbles: "1000000000000000000000008bd01002".to_string(),
                },
            };
            expand_template(&trimmed, &sample)?;
            Some(trimmed)
        }
        None => None,
    };

    let mut overrides = HashMap::with_capacity(spec.overrides.len());
    for (raw_ip, raw_target) in &spec.overrides {
        let ip: IpAddr = raw_ip
            .trim()
            .parse()
            .map_err(|e| format!("invalid override IP {:?} in zone {zone_name}: {e}", raw_ip))?;
        match (kind, ip) {
            (ZoneKind::Ipv4, IpAddr::V4(_)) | (ZoneKind::Ipv6, IpAddr::V6(_)) => {}
            _ => {
                return Err(format!(
                    "override IP {ip} does not match zone family for {zone_name}"
                ));
            }
        }
        if !zone_prefix.contains(ip) {
            return Err(format!(
                "override IP {ip} is outside reverse zone {zone_name}"
            ));
        }
        let target = parse_fqdn_name(raw_target, "override PTR target")?;
        overrides.insert(ip, target);
    }

    let neg_ttl = spec.ttl.min(spec.soa.minimum);

    Ok(CompiledReverseZone {
        zone_name,
        kind,
        ttl: spec.ttl,
        neg_ttl,
        soa,
        ns_records,
        glue_by_name,
        auto_ptr_template,
        overrides,
    })
}

fn parse_fqdn_name(raw: &str, context: &str) -> Result<Name, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("empty {context}"));
    }
    let fqdn = if trimmed.ends_with('.') {
        trimmed.to_string()
    } else {
        format!("{trimmed}.")
    };
    let mut name = Name::from_ascii(&fqdn)
        .map_err(|e| format!("invalid {context} {raw:?}: {e}"))?
        .to_lowercase();
    name.set_fqdn(true);
    if name.is_root() {
        return Err(format!("{context} cannot be root '.'"));
    }
    Ok(name)
}

fn classify_reverse_zone(zone_name: &Name) -> Result<(ZoneKind, ZonePrefix), String> {
    let labels: Vec<&[u8]> = zone_name.iter().collect();
    if labels.len() >= 3
        && labels[labels.len() - 2] == b"in-addr"
        && labels[labels.len() - 1] == b"arpa"
    {
        let prefix = &labels[..labels.len() - 2];
        if prefix.len() > 4 {
            return Err(format!("invalid IPv4 reverse zone {zone_name}"));
        }
        let mut octets = [0u8; 4];
        for (idx, lbl) in prefix.iter().rev().enumerate() {
            let octet = parse_u8_label(lbl)
                .ok_or_else(|| format!("invalid IPv4 reverse zone {zone_name}"))?;
            octets[idx] = octet;
        }
        return Ok((
            ZoneKind::Ipv4,
            ZonePrefix::Ipv4 {
                octets,
                len: prefix.len(),
            },
        ));
    }

    if labels.len() >= 3
        && labels[labels.len() - 2] == b"ip6"
        && labels[labels.len() - 1] == b"arpa"
    {
        let prefix = &labels[..labels.len() - 2];
        if prefix.len() > 32 {
            return Err(format!("invalid IPv6 reverse zone {zone_name}"));
        }
        let mut network: u128 = 0;
        for (idx, lbl) in prefix.iter().rev().enumerate() {
            if lbl.len() != 1 || !lbl[0].is_ascii_hexdigit() {
                return Err(format!("invalid IPv6 reverse zone {zone_name}"));
            }
            let nibble = (lbl[0] as char)
                .to_digit(16)
                .ok_or_else(|| format!("invalid IPv6 reverse zone {zone_name}"))?
                as u128;
            network |= nibble << (124 - idx * 4);
        }
        return Ok((
            ZoneKind::Ipv6,
            ZonePrefix::Ipv6 {
                network,
                prefix_bits: (prefix.len() * 4) as u8,
            },
        ));
    }

    Err(format!(
        "reverse zone {zone_name} must end with in-addr.arpa. or ip6.arpa."
    ))
}

fn parse_u8_label(label: &[u8]) -> Option<u8> {
    if label.is_empty() || !label.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(label).ok()?.parse::<u8>().ok()
}

fn parse_reverse_host(qname: &Name, kind: ZoneKind) -> Option<ParsedHost> {
    let labels: Vec<&[u8]> = qname.iter().collect();
    match kind {
        ZoneKind::Ipv4 => {
            if labels.len() != 6 || labels[4] != b"in-addr" || labels[5] != b"arpa" {
                return None;
            }
            let d = parse_u8_label(labels[0])?;
            let c = parse_u8_label(labels[1])?;
            let b = parse_u8_label(labels[2])?;
            let a = parse_u8_label(labels[3])?;
            Some(ParsedHost::V4(Ipv4Addr::new(a, b, c, d)))
        }
        ZoneKind::Ipv6 => {
            if labels.len() != 34 || labels[32] != b"ip6" || labels[33] != b"arpa" {
                return None;
            }
            let mut reversed_nibbles = String::with_capacity(32);
            for label in &labels[..32] {
                if label.len() != 1 || !label[0].is_ascii_hexdigit() {
                    return None;
                }
                reversed_nibbles.push((label[0] as char).to_ascii_lowercase());
            }
            let msb_hex: String = reversed_nibbles.chars().rev().collect();
            let val = u128::from_str_radix(&msb_hex, 16).ok()?;
            Some(ParsedHost::V6 {
                ip: Ipv6Addr::from(val),
                reversed_nibbles,
            })
        }
    }
}

fn resolve_ptr_target(zone: &CompiledReverseZone, host: &ParsedHost) -> Option<Name> {
    if let Some(override_name) = zone.overrides.get(&host.ip()) {
        return Some(override_name.clone());
    }
    let template = zone.auto_ptr_template.as_deref()?;
    expand_template(template, host).ok()
}

fn expand_template(template: &str, host: &ParsedHost) -> Result<Name, String> {
    let expanded = match host {
        ParsedHost::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            let ip_dash = format!("{a}-{b}-{c}-{d}");
            let nibble = format!("{d}.{c}.{b}.{a}");
            template
                .replace("{a}", &a.to_string())
                .replace("{b}", &b.to_string())
                .replace("{c}", &c.to_string())
                .replace("{d}", &d.to_string())
                .replace("{ip-dash}", &ip_dash)
                .replace("{nibble}", &nibble)
        }
        ParsedHost::V6 {
            ip,
            reversed_nibbles,
        } => {
            let s = ip.segments();
            let ip_dash = format!(
                "{:04x}-{:04x}-{:04x}-{:04x}-{:04x}-{:04x}-{:04x}-{:04x}",
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]
            );
            template
                .replace("{nibble}", reversed_nibbles)
                .replace("{ip-dash}", &ip_dash)
        }
    };
    parse_fqdn_name(&expanded, "expanded auto_ptr_template")
}

fn base_response(query: &Query, req_id: u16, req_rd: bool, rcode: ResponseCode) -> Message {
    let mut resp = Message::response(req_id, OpCode::Query);
    resp.metadata.authoritative = true;
    resp.metadata.recursion_desired = req_rd;
    resp.metadata.recursion_available = false;
    resp.metadata.response_code = rcode;
    resp.add_query(query.clone());
    resp
}

fn nodata_response(
    zone: &CompiledReverseZone,
    query: &Query,
    req_id: u16,
    req_rd: bool,
) -> Message {
    let mut resp = base_response(query, req_id, req_rd, ResponseCode::NoError);
    resp.add_authority(Record::from_rdata(
        zone.zone_name.clone(),
        zone.neg_ttl,
        RData::SOA(zone.soa.clone()),
    ));
    resp
}

fn nxdomain_response(
    zone: &CompiledReverseZone,
    query: &Query,
    req_id: u16,
    req_rd: bool,
) -> Message {
    let mut resp = base_response(query, req_id, req_rd, ResponseCode::NXDomain);
    resp.add_authority(Record::from_rdata(
        zone.zone_name.clone(),
        zone.neg_ttl,
        RData::SOA(zone.soa.clone()),
    ));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{GlueSpec, ReverseZoneSpec, SoaSpec};
    use hickory_proto::op::{MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use std::collections::HashMap;

    fn deka_zone() -> ReverseZoneSpec {
        let mut overrides = HashMap::new();
        overrides.insert("103.180.196.10".into(), "mail.klien.co.id.".into());
        ReverseZoneSpec {
            zone: "196.180.103.in-addr.arpa.".into(),
            ttl: 3600,
            soa: SoaSpec {
                mname: "ns.deka.net.id.".into(),
                rname: "root.ns.deka.net.id.".into(),
                serial: 2026120501,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            ns_records: vec!["ns.deka.net.id.".into()],
            glue: vec![GlueSpec {
                name: "ns.deka.net.id.".into(),
                ipv4: vec!["103.180.196.169".into()],
                ipv6: vec![],
            }],
            auto_ptr_template: Some("{a}-{b}-{c}-{d}.as149369.deka.net.id.".into()),
            overrides,
        }
    }

    #[test]
    fn answers_authoritative_soa_ns_auto_ptr_override_and_nodata() {
        let engine = ReverseEngine::compile(&[deka_zone()]).unwrap();

        // Auto-PTR for 103.180.196.169
        let q = Query::query(
            Name::from_ascii("169.196.180.103.in-addr.arpa.").unwrap(),
            RecordType::PTR,
        );
        let resp = engine
            .resolve(&q, 42, true)
            .expect("must match reverse zone");
        assert_eq!(resp.metadata.id, 42);
        assert_eq!(resp.metadata.message_type, MessageType::Response);
        assert_eq!(resp.metadata.op_code, OpCode::Query);
        assert!(resp.metadata.authoritative);
        assert!(resp.metadata.recursion_desired);
        assert!(!resp.metadata.recursion_available);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.queries, vec![q]);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(
            resp.answers[0].data.to_string(),
            "103-180-196-169.as149369.deka.net.id."
        );

        // Per-IP override for 103.180.196.10
        let q_ov = Query::query(
            Name::from_ascii("10.196.180.103.in-addr.arpa.").unwrap(),
            RecordType::PTR,
        );
        let resp_ov = engine.resolve(&q_ov, 43, false).unwrap();
        assert!(resp_ov.metadata.authoritative);
        assert!(!resp_ov.metadata.recursion_desired);
        assert_eq!(resp_ov.answers[0].data.to_string(), "mail.klien.co.id.");

        // NS at zone apex includes glue A record
        let q_ns = Query::query(
            Name::from_ascii("196.180.103.in-addr.arpa.").unwrap(),
            RecordType::NS,
        );
        let resp_ns = engine.resolve(&q_ns, 44, false).unwrap();
        assert!(resp_ns.metadata.authoritative);
        assert_eq!(resp_ns.answers.len(), 1);
        assert_eq!(resp_ns.additionals.len(), 1);

        // Non-PTR QTYPE on valid host -> NODATA + SOA in Authority
        let q_a = Query::query(
            Name::from_ascii("169.196.180.103.in-addr.arpa.").unwrap(),
            RecordType::A,
        );
        let resp_a = engine.resolve(&q_a, 45, true).unwrap();
        assert!(resp_a.metadata.authoritative);
        assert_eq!(resp_a.metadata.response_code, ResponseCode::NoError);
        assert!(resp_a.answers.is_empty());
        assert_eq!(resp_a.authorities.len(), 1);

        // Non-reverse domain -> None
        let q_ext = Query::query(Name::from_ascii("google.com.").unwrap(), RecordType::A);
        assert!(engine.resolve(&q_ext, 46, true).is_none());
    }

    #[test]
    fn answers_soa_at_apex_and_nodata_for_other_apex_types() {
        let engine = ReverseEngine::compile(&[deka_zone()]).unwrap();

        let q_soa = Query::query(
            Name::from_ascii("196.180.103.in-addr.arpa.").unwrap(),
            RecordType::SOA,
        );
        let resp = engine.resolve(&q_soa, 77, true).unwrap();
        assert!(resp.metadata.authoritative);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].record_type(), RecordType::SOA);

        let q_txt = Query::query(
            Name::from_ascii("196.180.103.in-addr.arpa.").unwrap(),
            RecordType::TXT,
        );
        let resp_txt = engine.resolve(&q_txt, 78, false).unwrap();
        assert!(resp_txt.metadata.authoritative);
        assert_eq!(resp_txt.metadata.response_code, ResponseCode::NoError);
        assert!(resp_txt.answers.is_empty());
        assert_eq!(resp_txt.authorities.len(), 1);
        assert_eq!(resp_txt.authorities[0].record_type(), RecordType::SOA);
    }

    #[test]
    fn returns_nxdomain_plus_soa_when_template_disabled_or_invalid_host() {
        let mut zone = deka_zone();
        zone.auto_ptr_template = None;
        let engine = ReverseEngine::compile(&[zone]).unwrap();

        // Override still resolves
        let q_ov = Query::query(
            Name::from_ascii("10.196.180.103.in-addr.arpa.").unwrap(),
            RecordType::PTR,
        );
        let resp_ov = engine.resolve(&q_ov, 1, true).unwrap();
        assert_eq!(resp_ov.metadata.response_code, ResponseCode::NoError);
        assert_eq!(resp_ov.answers[0].data.to_string(), "mail.klien.co.id.");

        // Non-overridden host -> NXDOMAIN + SOA in Authority
        let q_miss = Query::query(
            Name::from_ascii("169.196.180.103.in-addr.arpa.").unwrap(),
            RecordType::PTR,
        );
        let resp_miss = engine.resolve(&q_miss, 2, true).unwrap();
        assert!(resp_miss.metadata.authoritative);
        assert_eq!(resp_miss.metadata.response_code, ResponseCode::NXDomain);
        assert!(resp_miss.answers.is_empty());
        assert_eq!(resp_miss.authorities.len(), 1);
        assert_eq!(resp_miss.authorities[0].record_type(), RecordType::SOA);

        // Invalid label inside zone -> NXDOMAIN + SOA
        let q_bad = Query::query(
            Name::from_ascii("foo.196.180.103.in-addr.arpa.").unwrap(),
            RecordType::PTR,
        );
        let resp_bad = engine.resolve(&q_bad, 3, false).unwrap();
        assert!(resp_bad.metadata.authoritative);
        assert_eq!(resp_bad.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(resp_bad.authorities.len(), 1);
    }

    #[test]
    fn ipv6_nibble_template_and_canonical_override() {
        let mut overrides = HashMap::new();
        // Deliberately non-canonical IPv6 formatting
        overrides.insert(
            "2001:0db8:0000:0000:0000:0000:0000:0002".into(),
            "gw.deka.net.id".into(),
        );
        let v6_zone = ReverseZoneSpec {
            zone: "8.b.d.0.1.0.0.2.ip6.arpa.".into(),
            ttl: 3600,
            soa: SoaSpec {
                mname: "ns.deka.net.id".into(),
                rname: "root.ns.deka.net.id".into(),
                serial: 2026120501,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 300,
            },
            ns_records: vec!["ns.deka.net.id".into()],
            glue: vec![GlueSpec {
                name: "ns.deka.net.id".into(),
                ipv4: vec![],
                ipv6: vec!["2001:db8::53".into()],
            }],
            auto_ptr_template: Some("{nibble}.v6.deka.net.id.".into()),
            overrides,
        };
        let engine = ReverseEngine::compile(std::slice::from_ref(&v6_zone)).unwrap();

        // 2001:db8::1 -> reversed nibbles
        let q_auto = Query::query(
            Name::from_ascii(
                "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
            )
            .unwrap(),
            RecordType::PTR,
        );
        let resp_auto = engine.resolve(&q_auto, 10, true).unwrap();
        assert!(resp_auto.metadata.authoritative);
        assert_eq!(resp_auto.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            resp_auto.answers[0].data.to_string(),
            "1000000000000000000000008bd01002.v6.deka.net.id."
        );
        // Verify wire round-trip serialization
        let wire = resp_auto.to_vec().expect("encode v6 PTR response");
        let decoded = Message::from_vec(&wire).expect("decode v6 PTR response");
        assert_eq!(decoded.answers.len(), 1);

        // IPv6 {ip-dash} token expansion
        let mut ip_dash_zone = v6_zone;
        ip_dash_zone.auto_ptr_template = Some("host-{ip-dash}.v6.deka.net.id.".into());
        let ip_dash_engine = ReverseEngine::compile(&[ip_dash_zone]).unwrap();
        let resp_dash = ip_dash_engine.resolve(&q_auto, 13, true).unwrap();
        assert_eq!(
            resp_dash.answers[0].data.to_string(),
            "host-2001-0db8-0000-0000-0000-0000-0000-0001.v6.deka.net.id."
        );

        // 2001:db8::2 -> matches non-canonical override key
        let q_ov = Query::query(
            Name::from_ascii(
                "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
            )
            .unwrap(),
            RecordType::PTR,
        );
        let resp_ov = engine.resolve(&q_ov, 11, false).unwrap();
        assert_eq!(resp_ov.answers[0].data.to_string(), "gw.deka.net.id.");

        // NS at v6 apex includes AAAA glue (using original engine before moving v6_zone)
        let q_ns = Query::query(
            Name::from_ascii("8.b.d.0.1.0.0.2.ip6.arpa.").unwrap(),
            RecordType::NS,
        );
        let resp_ns = engine.resolve(&q_ns, 12, false).unwrap();
        assert_eq!(resp_ns.answers.len(), 1);
        assert_eq!(resp_ns.additionals.len(), 1);
        assert_eq!(resp_ns.additionals[0].record_type(), RecordType::AAAA);
        let ns_wire = resp_ns.to_vec().expect("encode NS+glue response");
        let ns_decoded = Message::from_vec(&ns_wire).expect("decode NS+glue response");
        assert_eq!(ns_decoded.additionals.len(), 1);
    }

    #[test]
    fn case_insensitive_query_and_longest_zone_precedence() {
        let parent = ReverseZoneSpec {
            zone: "180.103.in-addr.arpa".into(),
            auto_ptr_template: Some("parent-{ip-dash}.deka.net.id".into()),
            overrides: HashMap::new(),
            ..deka_zone()
        };
        let child = deka_zone();

        // Register parent before child to verify longest suffix wins regardless of order
        let engine = ReverseEngine::compile(&[parent, child]).unwrap();

        let q = Query::query(
            Name::from_ascii("169.196.180.103.IN-ADDR.ARPA.").unwrap(),
            RecordType::PTR,
        );
        let resp = engine.resolve(&q, 99, true).unwrap();
        assert_eq!(
            resp.answers[0].data.to_string(),
            "103-180-196-169.as149369.deka.net.id."
        );
    }

    #[test]
    fn rejects_invalid_zone_and_override_at_compile_time() {
        let mut bad_zone = deka_zone();
        bad_zone.zone = "example.com.".into();
        assert!(ReverseEngine::compile(&[bad_zone]).is_err());

        let mut bad_override = deka_zone();
        bad_override
            .overrides
            .insert("not-an-ip".into(), "host.deka.net.id.".into());
        assert!(ReverseEngine::compile(&[bad_override]).is_err());

        let mut family_mismatch = deka_zone();
        family_mismatch
            .overrides
            .insert("2001:db8::1".into(), "host.deka.net.id.".into());
        assert!(ReverseEngine::compile(&[family_mismatch]).is_err());

        let mut bad_template = deka_zone();
        bad_template.auto_ptr_template = Some("{unknown-token}.deka.net.id.".into());
        assert!(ReverseEngine::compile(&[bad_template]).is_err());

        let slash32 = ReverseZoneSpec {
            zone: "10.196.180.103.in-addr.arpa.".into(),
            ..deka_zone()
        };
        let slash32_engine = ReverseEngine::compile(&[slash32]).unwrap();
        let q32 = Query::query(
            Name::from_ascii("10.196.180.103.in-addr.arpa.").unwrap(),
            RecordType::PTR,
        );
        let resp32 = slash32_engine.resolve(&q32, 88, true).unwrap();
        assert_eq!(resp32.answers[0].data.to_string(), "mail.klien.co.id.");

        assert!(
            ReverseEngine::empty()
                .resolve(
                    &Query::query(
                        Name::from_ascii("10.196.180.103.in-addr.arpa.").unwrap(),
                        RecordType::PTR
                    ),
                    1,
                    true
                )
                .is_none()
        );
    }

    #[test]
    fn rejects_duplicate_zone_names_and_out_of_zone_overrides() {
        let z1 = deka_zone();
        let mut z2 = deka_zone();
        z2.zone = "196.180.103.IN-ADDR.ARPA".into();
        let dup_err = ReverseEngine::compile(&[z1, z2]).unwrap_err();
        assert!(dup_err.contains("duplicate reverse zone"), "{dup_err}");

        let mut out_v4 = deka_zone();
        out_v4
            .overrides
            .insert("103.180.197.10".into(), "wrong-subnet.deka.net.id.".into());
        let out_v4_err = ReverseEngine::compile(&[out_v4]).unwrap_err();
        assert!(out_v4_err.contains("outside reverse zone"), "{out_v4_err}");

        let mut v6_overrides = HashMap::new();
        v6_overrides.insert("2001:db9::1".into(), "wrong-v6.deka.net.id.".into());
        let out_v6 = ReverseZoneSpec {
            zone: "8.b.d.0.1.0.0.2.ip6.arpa.".into(),
            ttl: 3600,
            soa: deka_zone().soa,
            ns_records: vec!["ns.deka.net.id.".into()],
            glue: vec![],
            auto_ptr_template: None,
            overrides: v6_overrides,
        };
        let out_v6_err = ReverseEngine::compile(&[out_v6]).unwrap_err();
        assert!(out_v6_err.contains("outside reverse zone"), "{out_v6_err}");
    }
}
