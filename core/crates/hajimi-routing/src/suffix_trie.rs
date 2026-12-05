#[derive(Clone, Debug)]
struct TrieNode {
    children: Vec<(u8, u32)>,
    exact_policy: Option<u32>,
    suffix_policy: Option<u32>,
}

impl TrieNode {
    fn new() -> Self {
        Self {
            children: Vec::new(),
            exact_policy: None,
            suffix_policy: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct FlatAsciiSuffixTrie {
    arena: Vec<TrieNode>,
}

impl FlatAsciiSuffixTrie {
    pub fn new() -> Self {
        Self {
            arena: vec![TrieNode::new()],
        }
    }

    pub fn insert_domain(&mut self, domain: &str, policy_idx: u32, match_subdomains: bool) {
        let bytes = domain.trim_end_matches('.').as_bytes();
        if bytes.is_empty() {
            return;
        }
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
            self.arena[cursor].suffix_policy = Some(policy_idx);
        } else {
            self.arena[cursor].exact_policy = Some(policy_idx);
        }
    }

    pub fn match_domain(&self, host: &str) -> Option<u32> {
        let bytes = host.trim_end_matches('.').as_bytes();
        if bytes.is_empty() {
            return None;
        }
        let mut cursor = 0usize;
        let mut best_suffix: Option<u32> = None;

        for (rev_pos, &raw_b) in bytes.iter().rev().enumerate() {
            let b = raw_b.to_ascii_lowercase();
            if b == b'.' && rev_pos > 0 {
                if let Some(pol) = self.arena[cursor].suffix_policy {
                    best_suffix = Some(pol);
                }
            }
            match self.arena[cursor].children.iter().find(|&&(ch, _)| ch == b) {
                Some(&(_, next)) => cursor = next as usize,
                None => return best_suffix,
            }
        }
        self.arena[cursor]
            .exact_policy
            .or(self.arena[cursor].suffix_policy)
            .or(best_suffix)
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
}
