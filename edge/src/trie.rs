use std::collections::hash_map::Entry;

use ahash::AHashMap;

/// Sentinel rule identifier indicating a trie node has no terminal rule.
pub const NO_RULE: u32 = u32::MAX;

/// Maximum length of a single DNS label per RFC 1035.
const MAX_LABEL_LEN: usize = 63;

#[derive(Debug, Clone, Copy)]
struct TrieNode {
    edge_start: u32,
    edge_len: u32,
    rule_id: u32,
}

#[derive(Debug, Clone, Copy)]
struct TrieEdge {
    label_id: u32,
    child: u32,
}

/// Immutable, compact CSR-style Reverse-Label Suffix Trie.
///
/// Designed to hold millions of blocked domains in minimal RAM with
/// zero heap allocations on `lookup`.
#[derive(Debug, Clone)]
pub struct SuffixTrie {
    nodes: Vec<TrieNode>,
    edges: Vec<TrieEdge>,
    label_bytes: Vec<u8>,
    label_offsets: Vec<u32>,
    len: usize,
}

/// Builder for constructing an immutable [`SuffixTrie`].
#[derive(Debug, Clone)]
pub struct SuffixTrieBuilder {
    labels: Vec<Box<[u8]>>,
    label_map: AHashMap<Box<[u8]>, u32>,
    node_rules: Vec<u32>,
    edge_map: AHashMap<(u32, u32), u32>,
    len: usize,
}

impl Default for SuffixTrieBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SuffixTrieBuilder {
    /// Creates an empty [`SuffixTrieBuilder`].
    pub fn new() -> Self {
        Self {
            labels: Vec::new(),
            label_map: AHashMap::new(),
            node_rules: vec![NO_RULE],
            edge_map: AHashMap::new(),
            len: 0,
        }
    }

    /// Inserts a domain suffix rule into the trie.
    ///
    /// Normalizes ASCII case, strips an optional single leading `*.` wildcard
    /// prefix and trailing `.`, and ignores empty or invalid labels.
    /// Re-inserting an already present normalized domain updates its `rule_id`
    /// in place without inflating `len()`.
    pub fn insert(&mut self, domain: &str, rule_id: u32) {
        if rule_id == NO_RULE {
            return;
        }
        let trimmed = domain.trim();
        let stripped = match trimmed.strip_prefix("*.") {
            Some(rest) => {
                if rest.starts_with(char::is_whitespace) {
                    return;
                }
                rest
            }
            None => trimmed,
        };
        let Some(norm) = normalize_domain(stripped) else {
            return;
        };

        let mut node_idx = 0u32;
        for label in norm.as_bytes().rsplit(|&b| b == b'.') {
            let label_id = if let Some(&id) = self.label_map.get(label) {
                id
            } else {
                let id = u32::try_from(self.labels.len()).expect("label table overflow");
                let boxed: Box<[u8]> = label.into();
                self.label_map.insert(boxed.clone(), id);
                self.labels.push(boxed);
                id
            };

            node_idx = match self.edge_map.entry((node_idx, label_id)) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    let child = u32::try_from(self.node_rules.len()).expect("node table overflow");
                    self.node_rules.push(NO_RULE);
                    entry.insert(child);
                    child
                }
            };
        }

        if self.node_rules[node_idx as usize] == NO_RULE {
            self.len += 1;
        }
        self.node_rules[node_idx as usize] = rule_id;
    }

    /// Freezes the builder into a compact, read-only [`SuffixTrie`].
    pub fn build(self) -> SuffixTrie {
        if self.len == 0 {
            return SuffixTrie::empty();
        }

        // Release builder-only lookup hash table before allocating frozen buffers.
        drop(self.label_map);

        let num_labels = self.labels.len();
        let mut order: Vec<u32> =
            (0..u32::try_from(num_labels).expect("label count overflow")).collect();
        order.sort_unstable_by(|&a, &b| self.labels[a as usize].cmp(&self.labels[b as usize]));

        let mut remap = vec![0u32; num_labels];
        let total_label_bytes: usize = self.labels.iter().map(|l| l.len()).sum();
        let mut label_bytes = Vec::with_capacity(total_label_bytes);
        let mut label_offsets = Vec::with_capacity(num_labels + 1);
        label_offsets.push(0);

        for (new_id, &old_id) in order.iter().enumerate() {
            remap[old_id as usize] = u32::try_from(new_id).expect("label ID overflow");
            label_bytes.extend_from_slice(&self.labels[old_id as usize]);
            label_offsets.push(u32::try_from(label_bytes.len()).expect("label bytes overflow"));
        }
        drop(order);
        drop(self.labels);

        let mut nodes: Vec<TrieNode> = self
            .node_rules
            .into_iter()
            .map(|rule_id| TrieNode {
                edge_start: 0,
                edge_len: 0,
                rule_id,
            })
            .collect();

        for &(parent, _) in self.edge_map.keys() {
            nodes[parent as usize].edge_len += 1;
        }

        let mut total_edges: u32 = 0;
        for node in &mut nodes {
            node.edge_start = total_edges;
            total_edges += node.edge_len;
        }

        let mut write_pos: Vec<u32> = nodes.iter().map(|n| n.edge_start).collect();
        let mut edges = vec![
            TrieEdge {
                label_id: 0,
                child: 0,
            };
            total_edges as usize
        ];

        for ((parent, old_label_id), child) in self.edge_map {
            let pos = write_pos[parent as usize] as usize;
            write_pos[parent as usize] += 1;
            edges[pos] = TrieEdge {
                label_id: remap[old_label_id as usize],
                child,
            };
        }

        // Because label IDs were assigned in lexicographical order, sorting each
        // node's edge slice by `label_id` simultaneously orders it lexicographically.
        for node in &nodes {
            if node.edge_len > 1 {
                let start = node.edge_start as usize;
                let end = start + node.edge_len as usize;
                edges[start..end].sort_unstable_by_key(|e| e.label_id);
            }
        }

        SuffixTrie {
            nodes,
            edges,
            label_bytes,
            label_offsets,
            len: self.len,
        }
    }
}

impl Default for SuffixTrie {
    fn default() -> Self {
        Self::empty()
    }
}

impl SuffixTrie {
    /// Returns an empty [`SuffixTrie`] that matches nothing.
    pub fn empty() -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            label_bytes: Vec::new(),
            label_offsets: Vec::new(),
            len: 0,
        }
    }

    /// Returns the number of unique domain suffix rules stored in the trie.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the trie contains no rules.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn label_slice(&self, label_id: u32) -> &[u8] {
        let idx = label_id as usize;
        let start = self.label_offsets[idx] as usize;
        let end = self.label_offsets[idx + 1] as usize;
        &self.label_bytes[start..end]
    }

    /// Looks up `qname` and returns the deepest matching suffix `rule_id`.
    ///
    /// Performs zero heap allocations on the hot path by normalizing each label
    /// into a stack `[u8; 63]` buffer while walking right-to-left. Returns `None`
    /// for empty names, bare `"."`, double dots, whitespace/control chars, or
    /// any label exceeding 63 bytes.
    pub fn lookup(&self, qname: &str) -> Option<u32> {
        if self.nodes.is_empty() || self.len == 0 {
            return None;
        }
        let bytes = qname.as_bytes();
        let bytes = bytes.strip_suffix(b".").unwrap_or(bytes);
        if bytes.is_empty() {
            return None;
        }

        let mut node_idx = 0usize;
        let mut best_rule: Option<u32> = None;
        let mut exhausted = false;
        let mut buf = [0u8; MAX_LABEL_LEN];

        for label in bytes.rsplit(|&b| b == b'.') {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return None;
            }
            if exhausted {
                if label
                    .iter()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    return None;
                }
                continue;
            }

            for (dst, &src) in buf[..label.len()].iter_mut().zip(label.iter()) {
                if src.is_ascii_whitespace() || src.is_ascii_control() {
                    return None;
                }
                *dst = src.to_ascii_lowercase();
            }
            let needle = &buf[..label.len()];

            let node = &self.nodes[node_idx];
            let start = node.edge_start as usize;
            let end = start + node.edge_len as usize;
            let slice = &self.edges[start..end];

            match slice.binary_search_by(|edge| self.label_slice(edge.label_id).cmp(needle)) {
                Ok(pos) => {
                    node_idx = slice[pos].child as usize;
                    let rule_id = self.nodes[node_idx].rule_id;
                    if rule_id != NO_RULE {
                        best_rule = Some(rule_id);
                    }
                }
                Err(_) => {
                    exhausted = true;
                }
            }
        }

        best_rule
    }
}

/// Normalizes a domain string by trimming outer whitespace, stripping a single
/// trailing `.`, lowercasing ASCII, and rejecting empty labels, double dots,
/// whitespace/control bytes, `*` wildcards, or labels longer than 63 bytes.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if stripped.is_empty() {
        return None;
    }
    for label in stripped.as_bytes().split(|&b| b == b'.') {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return None;
        }
        if label
            .iter()
            .any(|&b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'*')
        {
            return None;
        }
    }
    Some(stripped.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_matching_label_boundaries_and_precedence() {
        let mut b = SuffixTrieBuilder::new();
        b.insert("bad.com", 1);
        b.insert("*.gambling.id.", 2);
        b.insert("special.bad.com", 3);
        let trie = b.build();

        assert_eq!(trie.len(), 3);
        assert_eq!(trie.lookup("bad.com"), Some(1));
        assert_eq!(trie.lookup("BAD.COM."), Some(1));
        assert_eq!(trie.lookup("a.b.bad.com."), Some(1));
        assert_eq!(trie.lookup("special.bad.com"), Some(3));
        assert_eq!(trie.lookup("sub.special.bad.com"), Some(3));
        assert_eq!(trie.lookup("www.gambling.id"), Some(2));
        assert_eq!(trie.lookup("gambling.id"), Some(2));

        // Partial label overlaps MUST NOT match
        assert_eq!(trie.lookup("notbad.com"), None);
        assert_eq!(trie.lookup("bad.com.evil.org"), None);
        assert_eq!(trie.lookup("com"), None);
        assert_eq!(trie.lookup(""), None);
    }

    #[test]
    fn scales_cleanly_to_100k_domains() {
        let mut b = SuffixTrieBuilder::new();
        for i in 0..100_000u32 {
            b.insert(&format!("domain-{i}.rpz-test.id"), i);
        }
        let trie = b.build();
        assert_eq!(trie.len(), 100_000);
        assert_eq!(trie.lookup("www.domain-42424.rpz-test.id."), Some(42424));
        assert_eq!(trie.lookup("www.domain-999999.rpz-test.id"), None);
    }

    #[test]
    fn duplicate_insert_overwrites_rule_without_inflating_len() {
        let mut b = SuffixTrieBuilder::new();
        b.insert("bad.com", 10);
        b.insert("BAD.COM.", 20);
        b.insert("*.bad.com", 30);
        let trie = b.build();

        assert_eq!(trie.len(), 1);
        assert_eq!(trie.lookup("bad.com"), Some(30));
        assert_eq!(trie.lookup("sub.bad.com"), Some(30));
    }

    #[test]
    fn rejects_oversized_labels_and_invalid_dots() {
        let mut b = SuffixTrieBuilder::new();
        b.insert("bad.com", 1);

        let long_label = "a".repeat(64);
        b.insert(&format!("{long_label}.invalid.com"), 2);
        b.insert("double..dot.com", 3);
        b.insert(".", 4);
        b.insert("", 5);
        b.insert("*.bad.*.com", 6);

        let trie = b.build();
        assert_eq!(trie.len(), 1);

        assert_eq!(trie.lookup("."), None);
        assert_eq!(trie.lookup(".."), None);
        assert_eq!(trie.lookup("a..bad.com"), None);
        assert_eq!(trie.lookup("bad.com.."), None);
        assert_eq!(trie.lookup(".bad.com"), None);
        assert_eq!(trie.lookup(&format!("{long_label}.bad.com")), None);

        let max_label = "a".repeat(63);
        assert_eq!(trie.lookup(&format!("{max_label}.bad.com")), Some(1));

        assert_eq!(normalize_domain(""), None);
        assert_eq!(normalize_domain("."), None);
        assert_eq!(normalize_domain(".."), None);
        assert_eq!(normalize_domain("a..b"), None);
        assert_eq!(normalize_domain(".a.b"), None);
        assert_eq!(normalize_domain("a.b.."), None);
        assert_eq!(normalize_domain(&format!("{long_label}.com")), None);
        assert_eq!(normalize_domain("bad domain.com"), None);
        assert_eq!(
            normalize_domain("  Sub.Example.COM.  "),
            Some("sub.example.com".to_string())
        );
        assert_eq!(
            normalize_domain(&format!("{max_label}.COM.")),
            Some(format!("{max_label}.com"))
        );
    }

    #[test]
    fn empty_trie_returns_none() {
        let trie = SuffixTrie::empty();
        assert!(trie.is_empty());
        assert_eq!(trie.len(), 0);
        assert_eq!(trie.lookup("example.com"), None);
        assert_eq!(trie.lookup(""), None);
        assert_eq!(trie.lookup("."), None);
    }

    #[test]
    fn rejects_wildcard_whitespace_and_checks_no_rule_fallback_and_exhausted_oversized_label() {
        let mut b = SuffixTrieBuilder::new();
        b.insert("*. bad.com", 99);
        b.insert("*.\tbad.com", 98);
        assert_eq!(b.clone().build().len(), 0);

        b.insert("bad.com", 1);
        b.insert("a.b.bad.com", 2);
        let trie = b.build();

        assert_eq!(trie.len(), 2);
        assert_eq!(trie.lookup("bad.com"), Some(1));
        assert_eq!(trie.lookup("b.bad.com"), Some(1));
        assert_eq!(trie.lookup("other.b.bad.com"), Some(1));
        assert_eq!(trie.lookup("a.b.bad.com"), Some(2));
        assert_eq!(trie.lookup("sub.a.b.bad.com"), Some(2));

        // Exhausted mismatch on "other" followed by >63B label must still return None.
        let long_label = "x".repeat(64);
        assert_eq!(trie.lookup(&format!("{long_label}.other.bad.com")), None);
    }
}
