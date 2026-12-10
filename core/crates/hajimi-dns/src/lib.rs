pub mod cache;
pub mod codec;
pub mod happy_eyeballs;
pub mod resolver;
pub mod wire_analyzer;

pub use codec::{build_dns_query, build_fake_ip_a_reply, parse_dns_response, ParsedDnsMessage};
pub use resolver::{DnsResolverConfig, DnsResolverEngine, UpstreamDnsSpec};
