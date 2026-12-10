use crate::builtin_rulesets::{classify_domain_cn_or_proxy, lookup_builtin_ruleset, match_geosite};
use crate::geoip::{match_geoip, normalize_ip_for_routing, MmdbDatabase};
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
    GeoSite(String),
    ProcessName(String),
    IpCidr { network: IpAddr, prefix_len: u8 },
    GeoIp(String),
    RuleSet(String),
    DstPort(u16),
    NetworkProto(String),
    Final,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRule {
    pub kind: RuleKind,
    pub target_policy: String,
    #[serde(default)]
    pub no_resolve: bool,
}

impl RoutingRule {
    pub fn new(kind: RuleKind, target_policy: impl Into<String>) -> Self {
        Self {
            kind,
            target_policy: target_policy.into(),
            no_resolve: false,
        }
    }

    pub fn with_no_resolve(kind: RuleKind, target_policy: impl Into<String>, no_resolve: bool) -> Self {
        Self {
            kind,
            target_policy: target_policy.into(),
            no_resolve,
        }
    }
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
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
    sorted_merged: bool,
}

impl Default for RuleSetCompiled {
    fn default() -> Self {
        Self::new()
    }
}

fn ipv4_cidr_interval(v4: std::net::Ipv4Addr, prefix_len: u8) -> (u32, u32) {
    let plen = prefix_len.min(32);
    let mask = if plen == 0 { 0u32 } else { (!0u32) << (32 - plen) };
    let start = u32::from(v4) & mask;
    let end = start | (!mask);
    (start, end)
}

fn ipv6_cidr_interval(v6: std::net::Ipv6Addr, prefix_len: u8) -> (u128, u128) {
    let plen = prefix_len.min(128);
    let mask = if plen == 0 { 0u128 } else { (!0u128) << (128 - plen) };
    let start = u128::from(v6) & mask;
    let end = start | (!mask);
    (start, end)
}

fn merge_u32_intervals(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let (s, e) = ranges[read];
        if s <= ranges[write].1.saturating_add(1) {
            if e > ranges[write].1 {
                ranges[write].1 = e;
            }
        } else {
            write += 1;
            ranges[write] = (s, e);
        }
    }
    ranges.truncate(write + 1);
}

fn merge_u128_intervals(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let (s, e) = ranges[read];
        if s <= ranges[write].1.saturating_add(1) {
            if e > ranges[write].1 {
                ranges[write].1 = e;
            }
        } else {
            write += 1;
            ranges[write] = (s, e);
        }
    }
    ranges.truncate(write + 1);
}

impl RuleSetCompiled {
    pub fn new() -> Self {
        Self {
            domain_trie: FlatAsciiSuffixTrie::new(),
            keywords: Vec::new(),
            v4_ranges: Vec::new(),
            v6_ranges: Vec::new(),
            sorted_merged: true,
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
        match normalize_ip_for_routing(net) {
            IpAddr::V4(v4) => {
                self.v4_ranges.push(ipv4_cidr_interval(v4, prefix_len));
                if self.v4_ranges.len() > 1 {
                    self.sorted_merged = false;
                }
            }
            IpAddr::V6(v6) => {
                self.v6_ranges.push(ipv6_cidr_interval(v6, prefix_len));
                if self.v6_ranges.len() > 1 {
                    self.sorted_merged = false;
                }
            }
        }
    }

    /// Sorts and merges overlapping IPv4/IPv6 CIDR intervals so `matches()` runs in O(log N).
    pub fn finalize(&mut self) {
        merge_u32_intervals(&mut self.v4_ranges);
        merge_u128_intervals(&mut self.v6_ranges);
        self.sorted_merged = true;
    }

    #[inline]
    pub fn has_cidrs(&self) -> bool {
        !self.v4_ranges.is_empty() || !self.v6_ranges.is_empty()
    }

    pub fn matches_domain_only(&self, host: Option<&str>) -> bool {
        if let Some(h) = host {
            if self.domain_trie.match_domain(h).is_some() {
                return true;
            }
            if !self.keywords.is_empty() {
                let lower = h.to_ascii_lowercase();
                if self.keywords.iter().any(|k| lower.contains(k)) {
                    return true;
                }
            }
        }
        false
    }

    pub fn matches(&self, host: Option<&str>, dst_ip: Option<IpAddr>) -> bool {
        if self.matches_domain_only(host) {
            return true;
        }
        if let Some(raw_ip) = dst_ip {
            match normalize_ip_for_routing(raw_ip) {
                IpAddr::V4(v4) => {
                    let val = u32::from(v4);
                    if self.sorted_merged {
                        let idx = self.v4_ranges.partition_point(|&(start, _)| start <= val);
                        if idx > 0 && val <= self.v4_ranges[idx - 1].1 {
                            return true;
                        }
                    } else if self.v4_ranges.iter().any(|&(s, e)| val >= s && val <= e) {
                        return true;
                    }
                }
                IpAddr::V6(v6) => {
                    let val = u128::from(v6);
                    if self.sorted_merged {
                        let idx = self.v6_ranges.partition_point(|&(start, _)| start <= val);
                        if idx > 0 && val <= self.v6_ranges[idx - 1].1 {
                            return true;
                        }
                    } else if self.v6_ranges.iter().any(|&(s, e)| val >= s && val <= e) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

enum CompiledRuleStep {
    /// Coalesces contiguous `DOMAIN` and `DOMAIN-SUFFIX` rules into an O(1) Radix Suffix Trie
    /// while strictly preserving top-to-bottom First-Match rule precedence relative to
    /// `PROCESS-NAME`, `DST-PORT`, `IP-CIDR`, `GEOIP`, `GEOSITE`, and `RULE-SET` rules!
    DomainTrieBlock(FlatAsciiSuffixTrie),
    DomainKeyword {
        kw_lower: String,
        raw_kw: String,
        target_policy: String,
    },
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
        let resolved_mmdb = mmdb.or_else(Self::discover_local_mmdb);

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
                RuleKind::DomainKeyword(kw) => {
                    if let Some(trie) = current_trie.take() {
                        steps.push(CompiledRuleStep::DomainTrieBlock(trie));
                    }
                    steps.push(CompiledRuleStep::DomainKeyword {
                        kw_lower: kw.to_ascii_lowercase(),
                        raw_kw: kw.clone(),
                        target_policy: rule.target_policy.clone(),
                    });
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
            mmdb: resolved_mmdb,
            final_policy,
        }
    }

    fn discover_local_mmdb() -> Option<Arc<MmdbDatabase>> {
        let mut candidates = Vec::new();
        for name in ["Country.mmdb", "GeoLite2-Country.mmdb", "geoip.mmdb"] {
            // SEC-M02: Never load `.mmdb` from untrusted relative CWD (e.g. ~/Downloads).
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    candidates.push(dir.join(name));
                }
            }
            if let Some(appdata) = std::env::var_os("LOCALAPPDATA") {
                candidates.push(Path::new(&appdata).join("hajimi").join(name));
            }
            if let Some(home) = std::env::var_os("HOME") {
                candidates.push(Path::new(&home).join(".config").join("hajimi").join(name));
            }
        }
        for p in candidates {
            if p.is_file() {
                if let Some(db) = MmdbDatabase::load_file(&p) {
                    return Some(Arc::new(db));
                }
            }
        }
        None
    }

    #[inline]
    fn resolve_ruleset(&self, name_or_url: &str) -> Option<Arc<RuleSetCompiled>> {
        self.rulesets
            .get(name_or_url)
            .cloned()
            .or_else(|| lookup_builtin_ruleset(name_or_url))
    }

    /// Returns `true` ONLY when `dst_ip` is `None`, `host` is a domain name, no earlier domain/port/process
    /// rule matched before an IP-based rule (`IP-CIDR` / `GEOIP` / CIDR `RULE-SET` without `no-resolve`),
    /// AND the built-in 135k-domain GeoSite classifier cannot already decide `GEOIP,CN` in 0ms.
    pub fn requires_ip_lookup(
        &self,
        host: Option<&str>,
        dst_ip: Option<IpAddr>,
        dst_port: Option<u16>,
        is_udp: bool,
        process_name: Option<&str>,
    ) -> bool {
        if dst_ip.is_some() {
            return false;
        }
        let Some(h) = host else {
            return false;
        };
        if h.trim().is_empty() {
            return false;
        }
        let fast_cn_class = classify_domain_cn_or_proxy(h);
        // Never leak known overseas/proxy domains to local ISP DNS!
        if fast_cn_class == Some(false) {
            return false;
        }

        let mut host_lower_cache: Option<String> = None;
        for step in &self.steps {
            match step {
                CompiledRuleStep::DomainTrieBlock(trie) => {
                    if trie.match_domain(h).is_some() {
                        return false;
                    }
                }
                CompiledRuleStep::DomainKeyword { kw_lower, .. } => {
                    let hl = host_lower_cache.get_or_insert_with(|| h.to_ascii_lowercase());
                    if hl.contains(kw_lower.as_str()) {
                        return false;
                    }
                }
                CompiledRuleStep::Single(rule) => match &rule.kind {
                    RuleKind::DomainKeyword(kw) => {
                        let hl = host_lower_cache.get_or_insert_with(|| h.to_ascii_lowercase());
                        if hl.contains(&kw.to_ascii_lowercase()) {
                            return false;
                        }
                    }
                    RuleKind::GeoSite(cat) => {
                        if match_geosite(Some(h), cat) {
                            return false;
                        }
                    }
                    RuleKind::ProcessName(pat) => {
                        if let Some(p) = process_name {
                            if p.eq_ignore_ascii_case(pat)
                                || p.trim_end_matches(".exe").eq_ignore_ascii_case(pat.trim_end_matches(".exe"))
                            {
                                return false;
                            }
                        }
                    }
                    RuleKind::DstPort(port) => {
                        if dst_port == Some(*port) {
                            return false;
                        }
                    }
                    RuleKind::NetworkProto(proto) => {
                        if match_network_proto(proto, is_udp, dst_port) {
                            return false;
                        }
                    }
                    RuleKind::IpCidr { .. } => {
                        if !rule.no_resolve {
                            return true;
                        }
                    }
                    RuleKind::GeoIp(code) => {
                        let norm = code.trim().to_ascii_uppercase();
                        if norm == "CN" || norm == "CHINA" {
                            if fast_cn_class == Some(true) {
                                return false;
                            }
                            if !rule.no_resolve {
                                return true;
                            }
                        } else if !rule.no_resolve && norm != "LAN" && norm != "PRIVATE" {
                            return true;
                        }
                    }
                    RuleKind::RuleSet(name_or_url) => {
                        if let Some(rs) = self.resolve_ruleset(name_or_url) {
                            if rs.matches_domain_only(Some(h)) {
                                return false;
                            }
                            if rs.has_cidrs() && !rule.no_resolve && fast_cn_class.is_none() {
                                return true;
                            }
                        }
                    }
                    _ => {}
                },
            }
        }
        false
    }

    pub fn evaluate(&self, host: Option<&str>, dst_ip: Option<IpAddr>, process_name: Option<&str>) -> RouteDecision {
        self.evaluate_full(host, dst_ip, None, false, process_name)
    }

    pub fn evaluate_ext(
        &self,
        host: Option<&str>,
        dst_ip: Option<IpAddr>,
        dst_port: Option<u16>,
        process_name: Option<&str>,
    ) -> RouteDecision {
        self.evaluate_full(host, dst_ip, dst_port, false, process_name)
    }

    pub fn evaluate_full(
        &self,
        host: Option<&str>,
        dst_ip: Option<IpAddr>,
        dst_port: Option<u16>,
        is_udp: bool,
        process_name: Option<&str>,
    ) -> RouteDecision {
        let norm_ip = dst_ip.map(normalize_ip_for_routing);
        let mut cached_cn_domain_hint: Option<Option<bool>> = None;
        let mut host_lower_cache: Option<String> = None;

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
                CompiledRuleStep::DomainKeyword {
                    kw_lower,
                    raw_kw,
                    target_policy,
                } => {
                    if let Some(h) = host {
                        let hl = host_lower_cache.get_or_insert_with(|| h.to_ascii_lowercase());
                        if hl.contains(kw_lower.as_str()) {
                            return RouteDecision {
                                policy: target_policy.clone(),
                                matched_rule: format!("DOMAIN-KEYWORD,{raw_kw}"),
                            };
                        }
                    }
                }
                CompiledRuleStep::Single(rule) => match &rule.kind {
                    RuleKind::DomainKeyword(kw) => {
                        if let Some(h) = host {
                            let hl = host_lower_cache.get_or_insert_with(|| h.to_ascii_lowercase());
                            if hl.contains(&kw.to_ascii_lowercase()) {
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("DOMAIN-KEYWORD,{kw}"),
                                };
                            }
                        }
                    }
                    RuleKind::GeoSite(cat) => {
                        if match_geosite(host, cat) {
                            return RouteDecision {
                                policy: rule.target_policy.clone(),
                                matched_rule: format!("GEOSITE,{cat}"),
                            };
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
                    RuleKind::NetworkProto(proto) => {
                        if match_network_proto(proto, is_udp, dst_port) {
                            return RouteDecision {
                                policy: rule.target_policy.clone(),
                                matched_rule: format!("NETWORK,{proto}"),
                            };
                        }
                    }
                    RuleKind::IpCidr { network, prefix_len } => {
                        if let Some(ip) = norm_ip {
                            if cidr_contains(normalize_ip_for_routing(*network), *prefix_len, ip) {
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("IP-CIDR,{network}/{prefix_len}"),
                                };
                            }
                        }
                    }
                    RuleKind::GeoIp(code) => {
                        if let Some(ip) = norm_ip {
                            if match_geoip(ip, code, self.mmdb.as_deref()) {
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("GEOIP,{code}"),
                                };
                            }
                        } else if let Some(h) = host {
                            let c_up = code.trim().to_ascii_uppercase();
                            if (c_up == "CN" || c_up == "CHINA") && !rule.no_resolve {
                                let hint = *cached_cn_domain_hint
                                    .get_or_insert_with(|| classify_domain_cn_or_proxy(h));
                                if hint == Some(true) {
                                    return RouteDecision {
                                        policy: rule.target_policy.clone(),
                                        matched_rule: format!("GEOIP,{code}"),
                                    };
                                }
                            }
                        }
                    }
                    RuleKind::RuleSet(name_or_url) => {
                        if let Some(rs) = self.resolve_ruleset(name_or_url) {
                            if rs.matches(host, norm_ip) {
                                let short_label = name_or_url
                                    .rsplit('/')
                                    .next()
                                    .unwrap_or(name_or_url.as_str());
                                return RouteDecision {
                                    policy: rule.target_policy.clone(),
                                    matched_rule: format!("RULE-SET,{short_label}"),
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

#[inline]
fn match_network_proto(proto: &str, is_udp: bool, dst_port: Option<u16>) -> bool {
    match proto.trim().to_ascii_lowercase().as_str() {
        "udp" => is_udp,
        "tcp" => !is_udp,
        "quic" => is_udp && dst_port == Some(443),
        _ => false,
    }
}

pub fn cidr_contains(net: IpAddr, prefix_len: u8, candidate: IpAddr) -> bool {
    match (normalize_ip_for_routing(net), normalize_ip_for_routing(candidate)) {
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
            RoutingRule::new(RuleKind::ProcessName("curl".to_string()), "DIRECT"),
            RoutingRule::new(RuleKind::DomainSuffix("google.com".to_string()), "Proxy"),
            RoutingRule::new(RuleKind::Final, "Proxy"),
        ];
        let router = CompiledRouter::compile(&rules);
        let d_curl = router.evaluate(Some("www.google.com"), None, Some("curl"));
        assert_eq!(d_curl.policy, "DIRECT");
        let d_chrome = router.evaluate(Some("www.google.com"), None, Some("chrome"));
        assert_eq!(d_chrome.policy, "Proxy");
    }

    #[test]
    fn test_geoip_cn_and_builtin_acl4ssr_rulesets_on_pure_domains() {
        // 1. Minimal `GEOIP,CN,DIRECT` + `FINAL,Proxy` (matches `hajimi-all-nodes.conf` & `hajimi-clash-meta.yaml`)
        let minimal_rules = vec![
            RoutingRule::new(RuleKind::GeoIp("CN".to_string()), "DIRECT"),
            RoutingRule::new(RuleKind::Final, "Proxy"),
        ];
        let min_router = CompiledRouter::compile(&minimal_rules);
        for cn_dom in [
            "baidu.com",
            "www.baidu.com",
            "pss.bdstatic.com",
            "psstatic.cdn.bcebos.com",
            "www.qq.com",
            "www.taobao.com",
            "www.bilibili.com",
            "www.zhihu.com",
            "tsinghua.edu.cn",
        ] {
            let dec = min_router.evaluate(Some(cn_dom), None, None);
            assert_eq!(dec.policy, "DIRECT", "{cn_dom} must route DIRECT under GEOIP,CN!");
            assert!(!min_router.requires_ip_lookup(Some(cn_dom), None, Some(443), false, None));
        }
        for overseas_dom in [
            "github.com",
            "github.githubassets.com",
            "www.youtube.com",
            "i.ytimg.com",
            "www.google.com",
            "api.openai.com",
            "ippure.com",
        ] {
            let dec = min_router.evaluate(Some(overseas_dom), None, None);
            assert_eq!(dec.policy, "Proxy", "{overseas_dom} must route Proxy!");
            assert!(!min_router.requires_ip_lookup(Some(overseas_dom), None, Some(443), false, None));
        }

        // 2. ACL4SSR `RULE-SET` offline matching (matches `Qurge Pro SSR` even with empty `rulesets` map!)
        let acl_rules = vec![
            RoutingRule::new(
                RuleKind::RuleSet("https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/Ruleset/YouTube.list".to_string()),
                "📹 YouTube",
            ),
            RoutingRule::new(
                RuleKind::RuleSet("https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/Ruleset/Google.list".to_string()),
                "🔍 谷歌服务",
            ),
            RoutingRule::new(
                RuleKind::RuleSet("https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/ProxyGFWlist.list".to_string()),
                "🇺🇳 国外网站",
            ),
            RoutingRule::new(
                RuleKind::RuleSet("https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/ChinaDomain.list".to_string()),
                "🇨🇳 国内网站",
            ),
            RoutingRule::new(RuleKind::Final, "🐟 漏网之鱼"),
        ];
        let acl_router = CompiledRouter::compile(&acl_rules);
        assert_eq!(acl_router.evaluate(Some("www.baidu.com"), None, None).policy, "🇨🇳 国内网站");
        assert_eq!(acl_router.evaluate(Some("pss.bdstatic.com"), None, None).policy, "🇨🇳 国内网站");
        assert_eq!(acl_router.evaluate(Some("www.youtube.com"), None, None).policy, "📹 YouTube");
        assert_eq!(acl_router.evaluate(Some("www.google.com"), None, None).policy, "🔍 谷歌服务");
        assert_eq!(acl_router.evaluate(Some("github.com"), None, None).policy, "🇺🇳 国外网站");
    }
}
