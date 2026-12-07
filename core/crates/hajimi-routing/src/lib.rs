pub mod builtin_rulesets;
pub mod engine;
pub mod geoip;
pub mod process_matcher;
pub mod suffix_trie;

pub use builtin_rulesets::{classify_domain_cn_or_proxy, lookup_builtin_ruleset, match_geosite};
pub use engine::{CompiledRouter, RouteDecision, RoutingRule, RuleKind, RuleSetCompiled};
pub use geoip::{is_cn_ipv4, is_cn_ipv6, match_geoip, normalize_ip_for_routing, MmdbDatabase};
pub use suffix_trie::FlatAsciiSuffixTrie;
