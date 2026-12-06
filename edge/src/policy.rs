use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use crate::snapshot::{BlockAction, SubnetPolicySpec};
use crate::trie::{NO_RULE, SuffixTrie, SuffixTrieBuilder};

/// Compiled per-subnet DNS policy stored in a [`PolicyTable`].
#[derive(Debug, Clone)]
pub struct CompiledSubnetPolicy {
    pub group_name: String,
    pub policy_profile: u16,
    pub allow_recursion: bool,
    pub filtering_enabled: bool,
    pub block_action: BlockAction,
    pub block_ipv4: Option<Ipv4Addr>,
    pub block_ipv6: Option<Ipv6Addr>,
    pub whitelist: SuffixTrie,
}

#[derive(Debug, Clone, Copy, Default)]
struct RadixNode {
    children: [Option<usize>; 2],
    policy_idx: Option<usize>,
}

trait PrefixBits: Copy {
    const MAX_LEN: u8;
    fn bit_at(self, depth: u8) -> usize;
}

impl PrefixBits for u32 {
    const MAX_LEN: u8 = 32;

    #[inline]
    fn bit_at(self, depth: u8) -> usize {
        ((self >> (31 - depth)) & 1) as usize
    }
}

impl PrefixBits for u128 {
    const MAX_LEN: u8 = 128;

    #[inline]
    fn bit_at(self, depth: u8) -> usize {
        ((self >> (127 - depth)) & 1) as usize
    }
}

/// Bitwise IPv4/IPv6 CIDR longest-prefix-match policy lookup table.
#[derive(Debug, Clone, Default)]
pub struct PolicyTable {
    policies: Vec<CompiledSubnetPolicy>,
    v4_nodes: Vec<RadixNode>,
    v6_nodes: Vec<RadixNode>,
}

impl PolicyTable {
    /// Creates an empty [`PolicyTable`] that returns `None` for every IP address.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles a slice of [`SubnetPolicySpec`] entries into bitwise radix trees.
    ///
    /// Returns an `Err` if any CIDR or configured `block_ipv4`/`block_ipv6` is malformed.
    pub fn compile(specs: &[SubnetPolicySpec]) -> Result<Self, String> {
        let mut table = Self {
            policies: Vec::with_capacity(specs.len()),
            v4_nodes: Vec::new(),
            v6_nodes: Vec::new(),
        };

        for spec in specs {
            let net: IpNet = spec
                .cidr
                .trim()
                .parse()
                .map_err(|e| format!("invalid CIDR {:?}: {e}", spec.cidr))?;

            let block_ipv4 = match spec.block_ipv4.as_deref() {
                Some(raw) => Some(raw.trim().parse::<Ipv4Addr>().map_err(|e| {
                    format!("invalid block_ipv4 {:?} for CIDR {:?}: {e}", raw, spec.cidr)
                })?),
                None => None,
            };

            let block_ipv6 = match spec.block_ipv6.as_deref() {
                Some(raw) => Some(raw.trim().parse::<Ipv6Addr>().map_err(|e| {
                    format!("invalid block_ipv6 {:?} for CIDR {:?}: {e}", raw, spec.cidr)
                })?),
                None => None,
            };

            let mut wl_builder = SuffixTrieBuilder::new();
            for (idx, domain) in spec.whitelist_domains.iter().enumerate() {
                let rule_id = u32::try_from(idx)
                    .ok()
                    .filter(|&id| id != NO_RULE)
                    .unwrap_or(1);
                wl_builder.insert(domain, rule_id);
            }

            let policy_idx = table.policies.len();
            table.policies.push(CompiledSubnetPolicy {
                group_name: spec.group_name.clone(),
                policy_profile: spec.policy_profile,
                allow_recursion: spec.allow_recursion,
                filtering_enabled: spec.filtering_enabled,
                block_action: spec.block_action.clone(),
                block_ipv4,
                block_ipv6,
                whitelist: wl_builder.build(),
            });

            match net {
                IpNet::V4(v4net) => {
                    let masked = u32::from(v4net.network());
                    insert_prefix(&mut table.v4_nodes, masked, v4net.prefix_len(), policy_idx);
                }
                IpNet::V6(v6net) => {
                    if v6net.addr().to_ipv4_mapped().is_some() {
                        let Some(v4) = v6net.network().to_ipv4_mapped() else {
                            return Err(format!(
                                "invalid IPv4-mapped IPv6 CIDR {:?}: prefix length must be >= 96",
                                spec.cidr
                            ));
                        };
                        let v4_prefix = v6net.prefix_len().saturating_sub(96);
                        insert_prefix(&mut table.v4_nodes, u32::from(v4), v4_prefix, policy_idx);
                    } else {
                        let masked = u128::from(v6net.network());
                        insert_prefix(&mut table.v6_nodes, masked, v6net.prefix_len(), policy_idx);
                    }
                }
            }
        }

        Ok(table)
    }

    /// Performs longest-prefix match for `ip`.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalized to IPv4 before lookup.
    pub fn lookup(&self, ip: IpAddr) -> Option<&CompiledSubnetPolicy> {
        let idx = match ip {
            IpAddr::V4(v4) => lookup_prefix(&self.v4_nodes, u32::from(v4)),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    lookup_prefix(&self.v4_nodes, u32::from(v4))
                } else {
                    lookup_prefix(&self.v6_nodes, u128::from(v6))
                }
            }
        }?;
        self.policies.get(idx)
    }
}

fn insert_prefix<T: PrefixBits>(
    nodes: &mut Vec<RadixNode>,
    network: T,
    prefix_len: u8,
    policy_idx: usize,
) {
    if nodes.is_empty() {
        nodes.push(RadixNode::default());
    }
    let mut node_idx = 0usize;
    for depth in 0..prefix_len {
        let bit = network.bit_at(depth);
        node_idx = if let Some(child) = nodes[node_idx].children[bit] {
            child
        } else {
            let child = nodes.len();
            nodes.push(RadixNode::default());
            nodes[node_idx].children[bit] = Some(child);
            child
        };
    }
    nodes[node_idx].policy_idx = Some(policy_idx);
}

fn lookup_prefix<T: PrefixBits>(nodes: &[RadixNode], addr: T) -> Option<usize> {
    if nodes.is_empty() {
        return None;
    }
    let mut node_idx = 0usize;
    let mut best = nodes[0].policy_idx;
    for depth in 0..T::MAX_LEN {
        let bit = addr.bit_at(depth);
        let Some(next) = nodes[node_idx].children[bit] else {
            break;
        };
        node_idx = next;
        if let Some(policy_idx) = nodes[node_idx].policy_idx {
            best = Some(policy_idx);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_spec(cidr: &str, group_name: &str) -> SubnetPolicySpec {
        SubnetPolicySpec {
            cidr: cidr.into(),
            group_name: group_name.into(),
            policy_profile: 1,
            allow_recursion: true,
            filtering_enabled: true,
            block_action: BlockAction::BlockPageRedirect,
            block_ipv4: None,
            block_ipv6: None,
            whitelist_domains: vec![],
        }
    }

    #[test]
    fn longest_prefix_match_v4_v6_and_unlisted_refused() {
        let specs = vec![
            SubnetPolicySpec {
                cidr: "192.168.88.0/24".into(),
                group_name: "pppoe-pelanggan".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: Some("103.180.196.169".into()),
                block_ipv6: None,
                whitelist_domains: vec![],
            },
            SubnetPolicySpec {
                cidr: "192.168.88.10/32".into(),
                group_name: "noc-bypass".into(),
                policy_profile: 2,
                allow_recursion: true,
                filtering_enabled: false,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: None,
                block_ipv6: None,
                whitelist_domains: vec![],
            },
            SubnetPolicySpec {
                cidr: "2400:1234::/48".into(),
                group_name: "isp-v6".into(),
                policy_profile: 1,
                allow_recursion: true,
                filtering_enabled: true,
                block_action: BlockAction::BlockPageRedirect,
                block_ipv4: None,
                block_ipv6: None,
                whitelist_domains: vec![],
            },
        ];
        let table = PolicyTable::compile(&specs).unwrap();
        assert_eq!(
            table
                .lookup("192.168.88.55".parse().unwrap())
                .unwrap()
                .group_name,
            "pppoe-pelanggan"
        );
        assert_eq!(
            table
                .lookup("192.168.88.10".parse().unwrap())
                .unwrap()
                .group_name,
            "noc-bypass"
        );
        assert_eq!(
            table
                .lookup("::ffff:192.168.88.55".parse().unwrap())
                .unwrap()
                .group_name,
            "pppoe-pelanggan"
        );
        assert_eq!(
            table
                .lookup("2400:1234::1".parse().unwrap())
                .unwrap()
                .group_name,
            "isp-v6"
        );
        assert!(table.lookup("8.8.8.8".parse().unwrap()).is_none());
    }

    #[test]
    fn empty_table_returns_none_for_all_ips() {
        let table = PolicyTable::empty();
        assert!(table.lookup("192.168.88.1".parse().unwrap()).is_none());
        assert!(table.lookup("::1".parse().unwrap()).is_none());
        assert!(table.lookup("::ffff:127.0.0.1".parse().unwrap()).is_none());
    }

    #[test]
    fn slash_zero_slash_32_and_slash_128_edge_cases() {
        let specs = vec![
            base_spec("0.0.0.0/0", "default-v4"),
            base_spec("10.0.0.0/8", "rfc1918-10"),
            base_spec("10.20.30.40/32", "host-v4"),
            base_spec("::/0", "default-v6"),
            base_spec("2001:db8::/32", "doc-v6"),
            base_spec("2001:db8::1/128", "host-v6"),
        ];
        let table = PolicyTable::compile(&specs).unwrap();

        assert_eq!(
            table.lookup("8.8.8.8".parse().unwrap()).unwrap().group_name,
            "default-v4"
        );
        assert_eq!(
            table
                .lookup("10.1.2.3".parse().unwrap())
                .unwrap()
                .group_name,
            "rfc1918-10"
        );
        assert_eq!(
            table
                .lookup("10.20.30.40".parse().unwrap())
                .unwrap()
                .group_name,
            "host-v4"
        );
        assert_eq!(
            table
                .lookup("2606:4700::1".parse().unwrap())
                .unwrap()
                .group_name,
            "default-v6"
        );
        assert_eq!(
            table
                .lookup("2001:db8::2".parse().unwrap())
                .unwrap()
                .group_name,
            "doc-v6"
        );
        assert_eq!(
            table
                .lookup("2001:db8::1".parse().unwrap())
                .unwrap()
                .group_name,
            "host-v6"
        );
    }

    #[test]
    fn non_canonical_host_bits_in_cidr_are_masked() {
        let specs = vec![
            base_spec("192.168.50.99/24", "masked-v4"),
            base_spec("2400:abcd:1234::dead/48", "masked-v6"),
        ];
        let table = PolicyTable::compile(&specs).unwrap();
        assert_eq!(
            table
                .lookup("192.168.50.1".parse().unwrap())
                .unwrap()
                .group_name,
            "masked-v4"
        );
        assert_eq!(
            table
                .lookup("2400:abcd:1234::beef".parse().unwrap())
                .unwrap()
                .group_name,
            "masked-v6"
        );
    }

    #[test]
    fn compiles_block_ips_and_per_policy_whitelist_and_rejects_invalid_inputs() {
        let mut valid = base_spec("172.16.0.0/16", "corp");
        valid.block_ipv4 = Some("103.180.196.169".into());
        valid.block_ipv6 = Some("2001:db8::dead".into());
        valid.whitelist_domains = vec!["bank.co.id".into(), "*.gov.id".into()];

        let table = PolicyTable::compile(&[valid]).unwrap();
        let policy = table.lookup("172.16.5.5".parse().unwrap()).unwrap();
        assert_eq!(policy.block_ipv4, Some("103.180.196.169".parse().unwrap()));
        assert_eq!(policy.block_ipv6, Some("2001:db8::dead".parse().unwrap()));
        assert!(policy.whitelist.lookup("klik.bank.co.id").is_some());
        assert!(policy.whitelist.lookup("komdigi.gov.id").is_some());
        assert!(policy.whitelist.lookup("evil.com").is_none());

        assert!(PolicyTable::compile(&[base_spec("not-a-cidr", "bad")]).is_err());

        let mut bad_v4 = base_spec("10.0.0.0/8", "bad-v4");
        bad_v4.block_ipv4 = Some("999.999.999.999".into());
        assert!(PolicyTable::compile(&[bad_v4]).is_err());

        let mut bad_v6 = base_spec("10.0.0.0/8", "bad-v6");
        bad_v6.block_ipv6 = Some("not::an::ip".into());
        assert!(PolicyTable::compile(&[bad_v6]).is_err());
    }

    #[test]
    fn normalizes_valid_v4_mapped_v6_cidrs_and_rejects_short_mapped_prefix() {
        let specs = vec![
            base_spec("::ffff:192.168.77.99/120", "mapped-pppoe"),
            base_spec("::ffff:10.0.0.1/128", "mapped-host"),
        ];
        let table = PolicyTable::compile(&specs).unwrap();

        assert_eq!(
            table
                .lookup("192.168.77.5".parse().unwrap())
                .unwrap()
                .group_name,
            "mapped-pppoe"
        );
        assert_eq!(
            table
                .lookup("::ffff:192.168.77.5".parse().unwrap())
                .unwrap()
                .group_name,
            "mapped-pppoe"
        );
        assert_eq!(
            table
                .lookup("10.0.0.1".parse().unwrap())
                .unwrap()
                .group_name,
            "mapped-host"
        );

        assert!(
            PolicyTable::compile(&[base_spec("::ffff:192.168.77.0/80", "bad-mapped")]).is_err()
        );
    }
}
