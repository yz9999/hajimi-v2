use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DnsSecurityError {
    #[error("RFC 2308 SOA poisoning blocked: SOA owner '{soa_zone}' is not an ancestor of '{qname}'")]
    InvalidSoaAncestor { qname: String, soa_zone: String },
    #[error("RFC 9567 §8.1 DE-R loop blocked: agent '{agent_domain}' resides inside QNAME '{qname}' subtree")]
    SelfReferentialReportAgent { qname: String, agent_domain: String },
    #[error("Anomalous DNS tunneling / DGA label detected on '{qname}' (entropy={entropy_milli} mbit/byte)")]
    HighEntropyTunnelDetected { qname: String, entropy_milli: u32 },
}

#[inline]
fn normalize_dns_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

pub fn verify_soa_is_ancestor(qname: &str, soa_owner: &str) -> Result<(), DnsSecurityError> {
    let q = normalize_dns_name(qname);
    let z = normalize_dns_name(soa_owner);
    if z.is_empty() || q == z {
        return Ok(());
    }
    if q.len() > z.len() && q.ends_with(&z) && q.as_bytes()[q.len() - z.len() - 1] == b'.' {
        return Ok(());
    }
    Err(DnsSecurityError::InvalidSoaAncestor { qname: q, soa_zone: z })
}

pub fn verify_der_agent_no_loop(qname: &str, agent_domain: &str) -> Result<(), DnsSecurityError> {
    let q = normalize_dns_name(qname);
    let agent = normalize_dns_name(agent_domain);
    if q.is_empty() || agent.is_empty() {
        return Err(DnsSecurityError::SelfReferentialReportAgent {
            qname: q,
            agent_domain: agent,
        });
    }
    let in_subtree = agent == q
        || (agent.len() > q.len()
            && agent.ends_with(&q)
            && agent.as_bytes()[agent.len() - q.len() - 1] == b'.');
    if in_subtree {
        return Err(DnsSecurityError::SelfReferentialReportAgent {
            qname: q,
            agent_domain: agent,
        });
    }
    Ok(())
}

pub fn shannon_entropy_256(input: &[u8]) -> f64 {
    if input.is_empty() {
        return 0.0;
    }
    let mut buckets = [0u32; 256];
    for &b in input {
        buckets[b as usize] += 1;
    }
    let inv = 1.0 / (input.len() as f64);
    let mut h = 0.0;
    for &c in &buckets {
        if c > 0 {
            let p = (c as f64) * inv;
            h -= p * p.log2();
        }
    }
    h
}

pub fn check_qname_tunnel_anomaly(qname: &str) -> Result<f64, DnsSecurityError> {
    let norm = normalize_dns_name(qname);
    let labels: Vec<&str> = norm.split('.').collect();
    let inspect = if labels.len() > 2 {
        labels[..labels.len() - 2].join("")
    } else {
        labels.first().copied().unwrap_or("").to_string()
    };
    let entropy = shannon_entropy_256(inspect.as_bytes());
    if inspect.len() >= 32 && entropy >= 4.25 {
        return Err(DnsSecurityError::HighEntropyTunnelDetected {
            qname: norm,
            entropy_milli: (entropy * 1000.0) as u32,
        });
    }
    Ok(entropy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_soa_ancestor_and_der_loop_guards() {
        assert!(verify_soa_is_ancestor("api.github.com", "github.com").is_ok());
        assert!(verify_soa_is_ancestor("github.com", "evil.com").is_err());
        assert!(verify_der_agent_no_loop("sub.example.com", "report.cloudflare.com").is_ok());
        assert!(verify_der_agent_no_loop("example.com", "er.example.com").is_err());
    }
}
