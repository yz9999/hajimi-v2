#[derive(Clone, Debug)]
struct TrieNode {
    children: Vec<(u8, u32)>,
    /// `(rule_order, policy_idx)` — keeps earliest `rule_order` for strict Surge/Clash First-Match semantics.
    exact_rule: Option<(u32, u32)>,
    suffix_rule: Option<(u32, u32)>,
}

impl TrieNode {
    fn new() -> Self {
        Self {
            children: Vec::new(),
            exact_rule: None,
            suffix_rule: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FlatAsciiSuffixTrie {
    arena: Vec<TrieNode>,
    next_order: u32,
}

impl FlatAsciiSuffixTrie {
    pub fn new() -> Self {
        Self {
            arena: vec![TrieNode::new()],
            next_order: 0,
        }
    }

    pub fn insert_domain(&mut self, domain: &str, policy_idx: u32, match_subdomains: bool) {
        let bytes = domain.trim_end_matches('.').as_bytes();
        if bytes.is_empty() {
            return;
        }
        let order = self.next_order;
        self.next_order = self.next_order.saturating_add(1);
        let mut cursor = 0usize;
        for &raw_b in bytes.iter().rev() {
            let b = raw_b.to_ascii_lowercase();
            let next_idx = if let Some(&(_, child)) = self.arena[cursor].children.iter().find(|&&(ch, _)| ch == b) {
                child as usize
            } else {
                let id = self.arena.len() as u32;
                self.arena.push(TrieNode::new());
                self.arena[cursor].children.push((b, id));
                id as usize
            };
            cursor = next_idx;
        }
        if match_subdomains {
            self.arena[cursor].suffix_rule.get_or_insert((order, policy_idx));
        } else {
            self.arena[cursor].exact_rule.get_or_insert((order, policy_idx));
        }
    }

    pub fn match_domain(&self, host: &str) -> Option<u32> {
        let bytes = host.trim_end_matches('.').as_bytes();
        if bytes.is_empty() {
            return None;
        }
        let mut cursor = 0usize;
        let mut best: Option<(u32, u32)> = None;
        let mut consider = |cand: Option<(u32, u32)>| {
            if let Some(c) = cand {
                if best.map_or(true, |b| c.0 < b.0) {
                    best = Some(c);
                }
            }
        };

        for (rev_pos, &raw_b) in bytes.iter().rev().enumerate() {
            let b = raw_b.to_ascii_lowercase();
            if b == b'.' && rev_pos > 0 {
                consider(self.arena[cursor].suffix_rule);
            }
            match self.arena[cursor].children.iter().find(|&&(ch, _)| ch == b) {
                Some(&(_, next)) => cursor = next as usize,
                None => return best.map(|(_, pol)| pol),
            }
        }
        consider(self.arena[cursor].exact_rule);
        consider(self.arena[cursor].suffix_rule);
        best.map(|(_, pol)| pol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_suffix_label_boundary() {
        let mut trie = FlatAsciiSuffixTrie::new();
        trie.insert_domain("github.com", 7, true);
        assert_eq!(trie.match_domain("github.com"), Some(7));
        assert_eq!(trie.match_domain("api.github.com"), Some(7));
        assert_eq!(trie.match_domain("fakecorp-github.com"), None);
    }

    #[test]
    fn test_first_match_rule_precedence_between_suffix_and_exact() {
        // 1) Broad suffix first, narrow exact second -> broad suffix wins (First-Match)
        let mut t1 = FlatAsciiSuffixTrie::new();
        t1.insert_domain("google.com", 10, true);
        t1.insert_domain("dl.google.com", 20, false);
        assert_eq!(t1.match_domain("dl.google.com"), Some(10));

        // 2) Narrow exact first, broad suffix second -> narrow exact wins (First-Match)
        let mut t2 = FlatAsciiSuffixTrie::new();
        t2.insert_domain("ads.google.com", 30, false);
        t2.insert_domain("google.com", 10, true);
        assert_eq!(t2.match_domain("ads.google.com"), Some(30));
        assert_eq!(t2.match_domain("www.google.com"), Some(10));

        // 3) Duplicate domain rule -> earliest rule wins
        let mut t3 = FlatAsciiSuffixTrie::new();
        t3.insert_domain("example.com", 1, false);
        t3.insert_domain("example.com", 2, false);
        assert_eq!(t3.match_domain("example.com"), Some(1));
    }
}
