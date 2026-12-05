use crate::geoip::{match_geoip, MmdbDatabase};
use crate::suffix_trie::FlatAsciiSuffixTrie;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleKind {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    ProcessName(String),
    IpCidr { network: IpAddr, prefix_len: u8 },
    GeoIp(String),
    RuleSet(String),
    DstPort(u16),
    Final,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRule {
    pub kind: RuleKind,
    pub target_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub policy: String,
    pub matched_rule: String,
}

#[derive(Clone)]
pub struct RuleSetCompiled {
    domain_trie: FlatAsciiSuffixTrie,
    keywords: Vec<String>,
    cidrs: Vec<(IpAddr, u8)>,
}

impl Default for RuleSetCompiled {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleSetCompiled {
    pub fn new() -> Self {
        Self {
            domain_trie: FlatAsciiSuffixTrie::new(),
            keywords: Vec::new(),
            cidrs: Vec::new(),
        }
    }

    pub fn add_domain(&mut self, domain: &str, suffix: bool) {
        let d = domain.trim().trim_start_matches('.');
        if !d.is_empty() {
            self.domain_trie.insert_domain(d, 1, suffix);
        }
    }

    pub fn add_keyword(&mut self, kw: &str) {
        let k = kw.trim().to_ascii_lowercase();
        if !k.is_empty() {
            self.keywords.push(k);
        }
    }

    pub fn add_cidr(&mut self, net: IpAddr, prefix_len: u8) {
        self.cidrs.push((net, prefix_len));
    }

    pub fn matches(&self, host: Option<&str>, dst_ip: Option<IpAddr>) -> bool {
        if let Some(h) = host {
            if self.domain_trie.match_domain(h).is_some() {
                return true;
            }
            let lower = h.to_ascii_lowercase();
            if self.keywords.iter().any(|k| lower.contains(k)) {
                return true;
            }
        }
        if let Some(ip) = dst_ip {
            if self.cidrs.iter().any(|&(net, plen)| cidr_contains(net, plen, ip)) {
                return true;
            }
        }
        false
    }
}

enum CompiledRuleStep {
    /// Coalesces contiguous `DOMAIN` and `DOMAIN-SUFFIX` rules into an O(1) Radix Suffix Trie
    /// while strictly preserving top-to-bottom First-Match rule precedence relative to
    /// `PROCESS-NAME`, `DST-PORT`, `IP-CIDR`, `GEOIP`, and `RULE-SET` rules!
    DomainTrieBlock(FlatAsciiSuffixTrie),
    Single(RoutingRule),
}

pub struct CompiledRouter {
    policies: Vec<String>,
    steps: Vec<CompiledRuleStep>,
    rulesets: HashMap<String, Arc<RuleSetCompiled>>,
    mmdb: Option<Arc<MmdbDatabase>>,
    final_policy: String,
}

impl CompiledRouter {
    pub fn compile(rules: &[RoutingRule]) -> Self {
        Self::compile_full(rules, HashMap::new(), Self::discover_local_mmdb())
    }

    pub fn compile_full(
        rules: &[RoutingRule],
        rulesets: HashMap<String, Arc<RuleSetCompiled>>,
        mmdb: Option<Arc<MmdbDatabase>>,
    ) -> Self {
        let mut policies = Vec::new();
        let mut steps: Vec<CompiledRuleStep> = Vec::new();
        let mut current_trie: Option<FlatAsciiSuffixTrie> = None;
        let mut final_policy = "DIRECT".to_string();

        let intern = |pol: &str, vec: &mut Vec<String>| -> u32 {
            if let Some(pos) = vec.iter().position(|p| p == pol) {
                pos as u32
            } else {
                vec.push(pol.to_string());
                (vec.len() - 1) as u32
            }
        };

        for rule in rules {
            match &rule.kind {
                RuleKind::Domain(d) => {
                    let idx = intern(&rule.target_policy, &mut policies);
                    current_trie
                        .get_or_insert_with(FlatAsciiSuffixTrie::new)
                        .insert_domain(d, idx, false);
                }
                RuleKind::DomainSuffix(d) => {
                    let idx = intern(&rule.target_policy, &mut policies);
                    current_trie
                        .get_or_insert_with(FlatAsciiSuffixTrie::new)
                        .insert_domain(d, idx, true);
                }
                RuleKind::Final => {
                    if let Some(trie) = current_trie.take() {
                        steps.push(CompiledRuleStep::DomainTrieBlock(trie));
                    }
                    final_policy = rule.target_policy.clone();
                }
                _ => {
                    if let Some(trie) = current_trie.take() {
                        steps.push(CompiledRuleStep::DomainTrieBlock(trie));
                    }
                    steps.push(CompiledRuleStep::Single(rule.clone()));
                }
            }
        }
        if let Some(trie) = current_trie.take() {
            steps.push(CompiledRuleStep::DomainTrieBlock(trie));
        }

        Self {
            policies,
            steps,
            rulesets,
            mmdb,
            final_policy,
        }
    }

    fn discover_local_mmdb() -> Option<Arc<MmdbDatabase>> {
        for cand in ["Country.mmdb", "GeoLite2-Country.mmdb", "geoip.mmdb"] {
            let p = Path::new(cand);
            if p.is_file() {
                if let Some(db) = MmdbDatabase::load_file(p) {
                    return Some(Arc::new(db));
                }
            }
        }
        None
    }

    pub fn evaluate(&self, host: Option<&str>, dst_ip: Option<IpAddr>, process_name: Option<&str>) -> RouteDecision {
        self.evaluate_ext(host, dst_ip, None, process_name)
    }

    pub fn evaluate_ext(
        &self,
        host: Option<&str>,
        dst_ip: Option<IpAddr>,
        dst_port: Option<u16>,
        process_name: Option<&str>,
    ) -> RouteDecision {
        for step in &self.steps {
            match step {
                CompiledRuleStep::DomainTrieBlock(trie) => {
                    if let Some(h) = host {
                        if let Some(idx) = trie.match_domain(h) {
                            return RouteDecision {
                                policy: self.policies[idx as usize].clone(),
                                matched_rule: format!("DOMAIN-TRIE({h})"),
                            };
                        }
                    }
                }
                CompiledRuleStep::Single(rule) => match &rule.kind {
                    RuleKind::DomainKeyword(kw) => {
                        if let Some(h) = host {
                            if h.to_ascii_lowercase().contains(&kw.to_ascii_lowercase()) {
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("DOMAIN-KEYWORD,{kw}"),
                                };
                            }
                        }
                    }
                    RuleKind::ProcessName(pat) => {
                        if let Some(p) = process_name {
                            if p.eq_ignore_ascii_case(pat)
                                || p.trim_end_matches(".exe").eq_ignore_ascii_case(pat.trim_end_matches(".exe"))
                            {
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("PROCESS-NAME,{pat}"),
                                };
                            }
                        }
                    }
                    RuleKind::DstPort(port) => {
                        if dst_port == Some(*port) {
                            return RouteDecision {
                                policy: rule.target_policy.clone(),
                                matched_rule: format!("DST-PORT,{port}"),
                            };
                        }
                    }
                    RuleKind::IpCidr { network, prefix_len } => {
                        if let Some(ip) = dst_ip {
                            if cidr_contains(*network, *prefix_len, ip) {
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("IP-CIDR,{network}/{prefix_len}"),
                                };
                            }
                        }
                    }
                    RuleKind::GeoIp(code) => {
                        if let Some(ip) = dst_ip {
                            if match_geoip(ip, code, self.mmdb.as_deref()) {
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("GEOIP,{code}"),
                                };
                            }
                        }
                    }
                    RuleKind::RuleSet(name_or_url) => {
                        if let Some(rs) = self.rulesets.get(name_or_url) {
                            if rs.matches(host, dst_ip) {
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("RULE-SET,{name_or_url}"),
                                };
                            }
                        }
                    }
                    _ => {}
                },
            }
        }
        RouteDecision {
            policy: self.final_policy.clone(),
            matched_rule: "FINAL".to_string(),
        }
    }
}

pub fn cidr_contains(net: IpAddr, prefix_len: u8, candidate: IpAddr) -> bool {
    match (net, candidate) {
        (IpAddr::V4(n), IpAddr::V4(c)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = (!0u32).checked_shl(32u8.saturating_sub(prefix_len) as u32).unwrap_or(0);
            (u32::from(n) & mask) == (u32::from(c) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(c)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = (!0u128).checked_shl(128u8.saturating_sub(prefix_len) as u32).unwrap_or(0);
            (u128::from(n) & mask) == (u128::from(c) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_first_match_order_process_before_domain_suffix() {
        let rules = vec![
            RoutingRule {
                kind: RuleKind::ProcessName("curl".to_string()),
                target_policy: "DIRECT".to_string(),
            },
            RoutingRule {
                kind: RuleKind::DomainSuffix("google.com".to_string()),
                target_policy: "Proxy".to_string(),
            },
            RoutingRule {
                kind: RuleKind::Final,
                target_policy: "Proxy".to_string(),
            },
        ];
        let router = CompiledRouter::compile(&rules);
        let d_curl = router.evaluate(Some("www.google.com"), None, Some("curl"));
        assert_eq!(d_curl.policy, "DIRECT");
        let d_chrome = router.evaluate(Some("www.google.com"), None, Some("chrome"));
        assert_eq!(d_chrome.policy, "Proxy");
    }
}
