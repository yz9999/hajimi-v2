//! Built-in Offline ACL4SSR Ruleset Bundle (all 55 `.list` providers) + Authoritative 135k-Domain GeoSite Classifier.
//! Ensures `RULE-SET`, `DOMAIN-SET`, `GEOSITE`, and `GEOIP,CN` work at `T = 0ms` with near-100% accuracy
//! even before remote GitHub rulesets finish downloading or in restricted network environments.

use crate::engine::RuleSetCompiled;
use flate2::read::GzDecoder;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::{Arc, OnceLock};

const ACL4SSR_BUNDLE_GZ: &[u8] = include_bytes!("../assets/acl4ssr_bundle.gz");
const GEOSITE_DOMAINS_GZ: &[u8] = include_bytes!("../assets/geosite_domains.gz");

struct BuiltinAcl4ssrStore {
    by_rel_path: HashMap<String, Arc<RuleSetCompiled>>,
    by_basename: HashMap<String, Arc<RuleSetCompiled>>,
}

pub struct BuiltinGeoSite {
    cn_suffixes: HashSet<Box<str>>,
    cn_full: HashSet<Box<str>>,
    cn_keywords: Vec<Box<str>>,
    proxy_suffixes: HashSet<Box<str>>,
    proxy_full: HashSet<Box<str>>,
    proxy_keywords: Vec<Box<str>>,
}

static BUILTIN_ACL4SSR: OnceLock<BuiltinAcl4ssrStore> = OnceLock::new();
static BUILTIN_GEOSITE: OnceLock<BuiltinGeoSite> = OnceLock::new();

fn parse_builtin_ruleset_lines<'a, I>(lines: I) -> RuleSetCompiled
where
    I: IntoIterator<Item = &'a str>,
{
    let mut compiled = RuleSetCompiled::new();
    for raw_line in lines {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") || line == "payload:" {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- ") {
            line = rest.trim().trim_matches('\'').trim_matches('"');
        }
        if let Some(idx) = line.find(" //") {
            if !line[..idx].ends_with(':') {
                line = line[..idx].trim();
            }
        }
        if let Some(idx) = line.find(" #") {
            line = line[..idx].trim();
        }
        if line.is_empty() {
            continue;
        }
        if let Some((kind_raw, arg_raw)) = line.split_once(',') {
            let k = kind_raw.trim().to_ascii_uppercase();
            let arg = arg_raw.split(',').next().unwrap_or("").trim();
            match k.as_str() {
                "DOMAIN" => compiled.add_domain(arg, false),
                "DOMAIN-SUFFIX" => compiled.add_domain(arg, true),
                "DOMAIN-KEYWORD" => compiled.add_keyword(arg),
                "IP-CIDR" | "IP-CIDR6" => {
                    if let Some((ip_s, p_s)) = arg.split_once('/') {
                        if let (Ok(net), Ok(plen)) = (ip_s.trim().parse(), p_s.trim().parse()) {
                            compiled.add_cidr(net, plen);
                        }
                    }
                }
                _ => {}
            }
        } else if let Some(stripped) = line.strip_prefix("+.") {
            compiled.add_domain(stripped, true);
        } else if let Some(stripped) = line.strip_prefix('.') {
            compiled.add_domain(stripped, true);
        } else if let Some((ip_s, p_s)) = line.split_once('/') {
            if let (Ok(net), Ok(plen)) = (ip_s.trim().parse(), p_s.trim().parse()) {
                compiled.add_cidr(net, plen);
            }
        } else if line.contains('.') && !line.contains(' ') {
            compiled.add_domain(line, false);
        }
    }
    compiled.finalize();
    compiled
}

fn acl4ssr_store() -> &'static BuiltinAcl4ssrStore {
    BUILTIN_ACL4SSR.get_or_init(|| {
        let mut raw = String::new();
        let _ = GzDecoder::new(ACL4SSR_BUNDLE_GZ).read_to_string(&mut raw);
        let mut by_rel_path: HashMap<String, Arc<RuleSetCompiled>> = HashMap::new();
        let mut by_basename: HashMap<String, Arc<RuleSetCompiled>> = HashMap::new();

        let mut cur_key: Option<String> = None;
        let mut cur_lines: Vec<&str> = Vec::new();

        let flush = |key_opt: &mut Option<String>,
                     lines: &mut Vec<&str>,
                     rel_map: &mut HashMap<String, Arc<RuleSetCompiled>>,
                     base_map: &mut HashMap<String, Arc<RuleSetCompiled>>| {
            if let Some(key) = key_opt.take() {
                let compiled = Arc::new(parse_builtin_ruleset_lines(lines.drain(..)));
                let base = key.rsplit('/').next().unwrap_or(&key).to_string();
                // Prefer top-level ACL4SSR list over `other/...` when looking up bare basename unless absent
                if !key.starts_with("other/") || !base_map.contains_key(&base) {
                    base_map.insert(base, compiled.clone());
                }
                rel_map.insert(key, compiled);
            } else {
                lines.clear();
            }
        };

        for line in raw.lines() {
            if let Some(k) = line.strip_prefix("===FILE:") {
                flush(&mut cur_key, &mut cur_lines, &mut by_rel_path, &mut by_basename);
                cur_key = Some(k.trim().to_ascii_lowercase());
            } else {
                cur_lines.push(line);
            }
        }
        flush(&mut cur_key, &mut cur_lines, &mut by_rel_path, &mut by_basename);

        BuiltinAcl4ssrStore {
            by_rel_path,
            by_basename,
        }
    })
}

/// Resolves a `RULE-SET` URL or Clash `rule-provider` name to a built-in compiled ruleset when available.
pub fn lookup_builtin_ruleset(name_or_url: &str) -> Option<Arc<RuleSetCompiled>> {
    let store = acl4ssr_store();
    let clean = name_or_url
        .trim()
        .split('?')
        .next()
        .unwrap_or(name_or_url)
        .split('#')
        .next()
        .unwrap_or(name_or_url)
        .trim_end_matches('/')
        .to_ascii_lowercase();

    if let Some((_, after_clash)) = clean.rsplit_once("/acl4ssr/clash/") {
        if let Some(hit) = store.by_rel_path.get(after_clash) {
            return Some(hit.clone());
        }
    }
    if let Some(hit) = store.by_rel_path.get(&clean) {
        return Some(hit.clone());
    }

    let basename = clean.rsplit('/').next().unwrap_or(&clean);
    if let Some(hit) = store.by_basename.get(basename) {
        return Some(hit.clone());
    }

    let stem = basename
        .trim_end_matches(".list")
        .trim_end_matches(".yaml")
        .trim_end_matches(".txt")
        .replace(['-', '_'], "");
    let alias_file = match stem.as_str() {
        "direct" => Some("direct.list"),
        "localareanetwork" | "lan" | "lancidr" | "private" => Some("localareanetwork.list"),
        "unban" => Some("unban.list"),
        "banad" | "reject" | "ad" | "advertising" | "categoryadsall" => Some("banad.list"),
        "banprogramad" | "appad" => Some("banprogramad.list"),
        "apple" | "icloud" => Some("apple.list"),
        "applenews" => Some("applenews.list"),
        "appletv" => Some("appletv.list"),
        "microsoft" => Some("microsoft.list"),
        "onedrive" => Some("onedrive.list"),
        "telegram" | "telegramcidr" => Some("telegram.list"),
        "whatsapp" => Some("whatsapp.list"),
        "line" => Some("line.list"),
        "kakaotalk" => Some("kakaotalk.list"),
        "openai" => Some("openai.list"),
        "chatgpt" | "ai" => Some("chatgpt.list"),
        "youtube" => Some("youtube.list"),
        "netflix" => Some("netflix.list"),
        "google" => Some("google.list"),
        "googleip" => Some("googleip.list"),
        "googlefcm" => Some("googlefcm.list"),
        "googlecn" => Some("googlecn.list"),
        "chinadomain" | "cn" | "china" => Some("chinadomain.list"),
        "chinacompanyip" | "cncidr" | "chinaip" => Some("chinacompanyip.list"),
        "chinamedia" => Some("chinamedia.list"),
        "proxy" | "gfw" | "gfwlist" | "proxygfwlist" | "tldnotcn" => Some("proxygfwlist.list"),
        "proxymedia" | "globalmedia" => Some("proxymedia.list"),
        "steam" => Some("steam.list"),
        "epic" => Some("epic.list"),
        "sony" => Some("sony.list"),
        "games" => Some("games.list"),
        _ => None,
    }?;
    store.by_basename.get(alias_file).cloned()
}

pub fn builtin_geosite() -> &'static BuiltinGeoSite {
    BUILTIN_GEOSITE.get_or_init(|| {
        let mut raw = String::new();
        let _ = GzDecoder::new(GEOSITE_DOMAINS_GZ).read_to_string(&mut raw);
        let mut cn_suffixes = HashSet::with_capacity(112_000);
        let mut cn_full = HashSet::with_capacity(512);
        let mut cn_keywords = Vec::new();
        let mut proxy_suffixes = HashSet::with_capacity(28_000);
        let mut proxy_full = HashSet::with_capacity(128);
        let mut proxy_keywords = Vec::new();

        let mut sec = 0u8;
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            match t {
                "===CN_SUFFIX===" => {
                    sec = 1;
                    continue;
                }
                "===CN_FULL===" => {
                    sec = 2;
                    continue;
                }
                "===CN_KW===" => {
                    sec = 3;
                    continue;
                }
                "===PROXY_SUFFIX===" => {
                    sec = 4;
                    continue;
                }
                "===PROXY_FULL===" => {
                    sec = 5;
                    continue;
                }
                "===PROXY_KW===" => {
                    sec = 6;
                    continue;
                }
                _ => {}
            }
            let boxed: Box<str> = t.into();
            match sec {
                1 => {
                    cn_suffixes.insert(boxed);
                }
                2 => {
                    cn_full.insert(boxed);
                }
                3 => cn_keywords.push(boxed),
                4 => {
                    proxy_suffixes.insert(boxed);
                }
                5 => {
                    proxy_full.insert(boxed);
                }
                6 => proxy_keywords.push(boxed),
                _ => {}
            }
        }

        BuiltinGeoSite {
            cn_suffixes,
            cn_full,
            cn_keywords,
            proxy_suffixes,
            proxy_full,
            proxy_keywords,
        }
    })
}

#[inline]
fn suffix_set_matches(set: &HashSet<Box<str>>, lower_host: &str) -> bool {
    if set.contains(lower_host) {
        return true;
    }
    let mut rem = lower_host;
    while let Some((_, parent)) = rem.split_once('.') {
        if set.contains(parent) {
            return true;
        }
        rem = parent;
    }
    false
}

impl BuiltinGeoSite {
    pub fn is_proxy_domain(&self, lower_host: &str) -> bool {
        self.proxy_full.contains(lower_host)
            || suffix_set_matches(&self.proxy_suffixes, lower_host)
            || self.proxy_keywords.iter().any(|kw| lower_host.contains(&**kw))
    }

    pub fn is_cn_domain(&self, lower_host: &str) -> bool {
        if lower_host.ends_with(".cn")
            || lower_host.ends_with(".xn--fiqs8s")
            || lower_host.ends_with(".xn--fiqz9s")
        {
            return true;
        }
        self.cn_full.contains(lower_host)
            || suffix_set_matches(&self.cn_suffixes, lower_host)
            || self.cn_keywords.iter().any(|kw| lower_host.contains(&**kw))
    }
}

/// Zero-latency, zero-DNS-leak domain classifier for `GEOIP,CN` fast-path:
/// - `Some(true)`: Domain is definitively Mainland China (`CN`) -> matches `GEOIP,CN` in 0ms!
/// - `Some(false)`: Domain is definitively Overseas/Proxy (`!CN`) -> skips `GEOIP,CN` in 0ms without leaking DNS!
/// - `None`: Ambiguous/unknown domain -> caller resolves real IP via protected Domestic DNS and checks GeoIP CIDRs.
pub fn classify_domain_cn_or_proxy(host: &str) -> Option<bool> {
    let clean = host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() || clean.parse::< std::net::IpAddr >().is_ok() {
        return None;
    }
    let gs = builtin_geosite();
    // Check overseas/proxy set first so overseas CDN domains (e.g. googleapis.cn / github) never false-match CN!
    if gs.is_proxy_domain(&clean) {
        return Some(false);
    }
    if gs.is_cn_domain(&clean) {
        return Some(true);
    }
    if let Some(cn_rs) = lookup_builtin_ruleset("chinadomain.list") {
        if cn_rs.matches(Some(&clean), None) {
            return Some(true);
        }
    }
    if let Some(dir_rs) = lookup_builtin_ruleset("direct.list") {
        if dir_rs.matches(Some(&clean), None) {
            return Some(true);
        }
    }
    None
}

/// Evaluates `GEOSITE,<category>` rules (Clash Meta / Mihomo / v2ray rules-dat conventions).
pub fn match_geosite(host: Option<&str>, category: &str) -> bool {
    let Some(h) = host else {
        return false;
    };
    let clean = h.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    let cat = category.trim().to_ascii_lowercase();
    let gs = builtin_geosite();
    match cat.as_str() {
        "cn" | "china" | "geolocation-cn" | "tld-cn" => !gs.is_proxy_domain(&clean) && gs.is_cn_domain(&clean),
        "geolocation-!cn" | "!cn" | "gfw" | "proxy" | "tld-!cn" => gs.is_proxy_domain(&clean),
        "private" | "lan" => {
            clean == "localhost"
                || clean.ends_with(".localhost")
                || clean.ends_with(".local")
                || clean.ends_with(".lan")
                || clean.ends_with(".home.arpa")
                || lookup_builtin_ruleset("localareanetwork.list")
                    .map(|rs| rs.matches(Some(&clean), None))
                    .unwrap_or(false)
        }
        "category-ads" | "category-ads-all" | "ads" | "ad" | "reject" => {
            lookup_builtin_ruleset("banad.list")
                .map(|rs| rs.matches(Some(&clean), None))
                .unwrap_or(false)
                || lookup_builtin_ruleset("banprogramad.list")
                    .map(|rs| rs.matches(Some(&clean), None))
                    .unwrap_or(false)
        }
        "github" => {
            clean == "github.com"
                || clean.ends_with(".github.com")
                || clean == "github.io"
                || clean.ends_with(".github.io")
                || clean.ends_with(".githubusercontent.com")
                || clean.ends_with(".githubassets.com")
                || clean == "ghcr.io"
                || clean.ends_with(".ghcr.io")
        }
        other => lookup_builtin_ruleset(other)
            .map(|rs| rs.matches(Some(&clean), None))
            .unwrap_or(false),
    }
}
