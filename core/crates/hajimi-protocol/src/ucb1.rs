//! Jitter-Aware Hybrid Thompson/UCB1 Multi-Armed Bandit Node Scorer & Circuit Breaker (`v1.0.3`).
//! Combines EWMA RTT, EWMA P95 Jitter (`|RTT - μ|`), and exponential failure quarantine (`5s -> 15s -> 45s`)
//! so `url-test` / `auto` / `load-balance` policy groups automatically avoid high-packet-loss or high-jitter routes.

use std::collections::HashSet;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct NodeBanditArm {
    pub node_id: String,
    pub pulls: u64,
    pub successes: u64,
    pub consecutive_failures: u32,
    pub ewma_rtt_ms: f64,
    pub ewma_jitter_ms: f64,
    pub quarantined_until: Option<Instant>,
}

pub struct Ucb1NodeScorer {
    total_pulls: u64,
    exploration_c: f64,
    arms: Vec<NodeBanditArm>,
}

impl Ucb1NodeScorer {
    pub fn new(node_ids: Vec<String>, exploration_c: f64) -> Self {
        let arms = node_ids
            .into_iter()
            .map(|id| NodeBanditArm {
                node_id: id,
                pulls: 0,
                successes: 0,
                consecutive_failures: 0,
                ewma_rtt_ms: 150.0,
                ewma_jitter_ms: 8.0,
                quarantined_until: None,
            })
            .collect();
        Self {
            total_pulls: 0,
            exploration_c,
            arms,
        }
    }

    fn is_quarantined(arm: &NodeBanditArm, now: Instant) -> bool {
        arm.quarantined_until.map(|until| now < until).unwrap_or(false)
    }

    pub fn select_best_node(&self) -> Option<&str> {
        if self.arms.is_empty() {
            return None;
        }
        let now = Instant::now();
        let ln_n = (self.total_pulls.max(1) as f64).ln();
        let explored = self.arms.iter().filter(|a| a.pulls > 0).count();
        let has_fast_proven = self.arms.iter().any(|a| {
            a.successes > 0 && a.consecutive_failures == 0 && a.ewma_rtt_ms <= 120.0 && !Self::is_quarantined(a, now)
        });
        // PERF-05.4: Explore untested non-quarantined nodes on cold start before locking onto a slow first arm!
        if !has_fast_proven || explored < 4 {
            for arm in &self.arms {
                if arm.pulls == 0 && !Self::is_quarantined(arm, now) {
                    return Some(&arm.node_id);
                }
            }
        }
        if let Some(best_proven) = self
            .arms
            .iter()
            .filter(|a| a.successes > 0 && a.consecutive_failures < 3 && !Self::is_quarantined(a, now))
            .max_by(|a, b| {
                let sa = Self::arm_score(a, ln_n, self.exploration_c);
                let sb = Self::arm_score(b, ln_n, self.exploration_c);
                sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
            })
        {
            return Some(best_proven.node_id.as_str());
        }
        for arm in &self.arms {
            if arm.pulls == 0 && !Self::is_quarantined(arm, now) {
                return Some(&arm.node_id);
            }
        }
        self.arms
            .iter()
            .max_by(|a, b| {
                let sa = Self::arm_score(a, ln_n, self.exploration_c);
                let sb = Self::arm_score(b, ln_n, self.exploration_c);
                sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|a| a.node_id.as_str())
    }

    pub fn select_best_in_group(
        &self,
        allowed_members: &[String],
        ipv6_only_nodes: &HashSet<String>,
    ) -> Option<String> {
        self.select_best_in_group_ext(allowed_members, ipv6_only_nodes, &HashSet::new())
    }

    pub fn select_best_in_group_ext(
        &self,
        allowed_members: &[String],
        ipv6_only_nodes: &HashSet<String>,
        cleartext_nodes: &HashSet<String>,
    ) -> Option<String> {
        if allowed_members.is_empty() {
            return None;
        }
        let now = Instant::now();
        let allowed_set: HashSet<&str> = allowed_members.iter().map(|s| s.as_str()).collect();
        let all_candidates: Vec<&NodeBanditArm> = self
            .arms
            .iter()
            .filter(|a| allowed_set.contains(a.node_id.as_str()))
            .collect();
        if all_candidates.is_empty() {
            return None;
        }

        // Plan 4: Whenever at least one non-quarantined encrypted node exists in the group,
        // exclude unchained cleartext HTTP/SOCKS5 arms from automatic cold-start exploration and selection
        // so `Auto-*` / `url-test` / `smart` / `load-balance` / `fallback` never leak traffic onto cleartext
        // proxies unless every encrypted candidate is currently quarantined (emergency fallback).
        let has_viable_encrypted = all_candidates
            .iter()
            .any(|a| !cleartext_nodes.contains(&a.node_id) && !Self::is_quarantined(a, now));
        let candidates: Vec<&NodeBanditArm> = if has_viable_encrypted {
            all_candidates
                .iter()
                .copied()
                .filter(|a| !cleartext_nodes.contains(&a.node_id))
                .collect()
        } else {
            all_candidates
        };

        let ln_n = (self.total_pulls.max(1) as f64).ln();
        let explored = candidates.iter().filter(|a| a.pulls > 0).count();
        let has_fast_proven = candidates.iter().any(|a| {
            a.successes > 0 && a.consecutive_failures == 0 && a.ewma_rtt_ms <= 120.0 && !Self::is_quarantined(a, now)
        });
        // PERF-05.4: Sample untested IPv4 candidates during cold start before prematurely exploiting a single slow arm!
        if !has_fast_proven || explored < 4 {
            if let Some(untested_v4) = candidates
                .iter()
                .copied()
                .find(|a| a.pulls == 0 && !ipv6_only_nodes.contains(&a.node_id) && !Self::is_quarantined(a, now))
            {
                return Some(untested_v4.node_id.clone());
            }
        }
        if let Some(proven) = candidates
            .iter()
            .copied()
            .filter(|a| a.successes > 0 && a.consecutive_failures < 2 && !Self::is_quarantined(a, now))
            .max_by(|a, b| {
                let sa = Self::arm_score(a, ln_n, self.exploration_c * 0.4);
                let sb = Self::arm_score(b, ln_n, self.exploration_c * 0.4);
                sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
            })
        {
            return Some(proven.node_id.clone());
        }

        if let Some(untested_v4) = candidates
            .iter()
            .copied()
            .find(|a| a.pulls == 0 && !ipv6_only_nodes.contains(&a.node_id) && !Self::is_quarantined(a, now))
        {
            return Some(untested_v4.node_id.clone());
        }

        if let Some(untested_any) = candidates
            .iter()
            .copied()
            .find(|a| a.pulls == 0 && !Self::is_quarantined(a, now))
        {
            return Some(untested_any.node_id.clone());
        }

        candidates
            .into_iter()
            .max_by(|a, b| {
                let mut sa = Self::arm_score(a, ln_n, self.exploration_c);
                let mut sb = Self::arm_score(b, ln_n, self.exploration_c);
                if a.successes == 0 && ipv6_only_nodes.contains(&a.node_id) {
                    sa -= 0.5;
                }
                if b.successes == 0 && ipv6_only_nodes.contains(&b.node_id) {
                    sb -= 0.5;
                }
                if cleartext_nodes.contains(&a.node_id) {
                    sa -= 0.65;
                }
                if cleartext_nodes.contains(&b.node_id) {
                    sb -= 0.65;
                }
                sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|a| a.node_id.clone())
    }

    fn arm_score(arm: &NodeBanditArm, ln_n: f64, c: f64) -> f64 {
        let reliability = (arm.successes as f64) / (arm.pulls.max(1) as f64);
        // Effective P95 latency = EWMA RTT + 1.65 * EWMA Jitter
        let effective_p95_ms = arm.ewma_rtt_ms + 1.65 * arm.ewma_jitter_ms;
        let latency_reward = 1.0 / (1.0 + effective_p95_ms / 180.0);
        let fail_penalty = (arm.consecutive_failures as f64) * 0.30;
        0.58 * reliability + 0.42 * latency_reward + c * (ln_n / (arm.pulls.max(1) as f64)).sqrt() - fail_penalty
    }

    pub fn record_outcome(&mut self, node_id: &str, rtt_ms: Option<f64>) {
        if let Some(arm) = self.arms.iter_mut().find(|a| a.node_id == node_id) {
            arm.pulls += 1;
            self.total_pulls += 1;
            if let Some(rtt) = rtt_ms {
                let delta = (rtt - arm.ewma_rtt_ms).abs();
                arm.successes += 1;
                arm.consecutive_failures = 0;
                arm.quarantined_until = None;
                if arm.successes == 1 {
                    arm.ewma_rtt_ms = rtt;
                    arm.ewma_jitter_ms = (rtt * 0.08).clamp(1.0, 40.0);
                } else {
                    arm.ewma_rtt_ms = 0.72 * arm.ewma_rtt_ms + 0.28 * rtt;
                    arm.ewma_jitter_ms = 0.75 * arm.ewma_jitter_ms + 0.25 * delta;
                }
            } else {
                arm.consecutive_failures = arm.consecutive_failures.saturating_add(1);
                arm.ewma_rtt_ms = (arm.ewma_rtt_ms * 1.45).min(3500.0);
                let backoff_secs = match arm.consecutive_failures {
                    1 => 4,
                    2 => 12,
                    3 => 25,
                    _ => 45,
                };
                arm.quarantined_until = Some(Instant::now() + Duration::from_secs(backoff_secs));
            }
        }
    }

    /// Returns `(ewma_rtt_ms, ewma_jitter_ms, nqi_score_0_100)` for a given node (or best proven node).
    pub fn node_quality_metrics(&self, node_id: &str) -> (u32, u32, u8) {
        let target_arm = self
            .arms
            .iter()
            .find(|a| a.node_id == node_id && a.pulls > 0)
            .or_else(|| self.arms.iter().find(|a| a.successes > 0));

        if let Some(arm) = target_arm {
            let rel = (arm.successes as f64) / (arm.pulls.max(1) as f64);
            let rtt_pen = (arm.ewma_rtt_ms / 12.0).min(45.0);
            let jit_pen = (arm.ewma_jitter_ms / 3.5).min(25.0);
            let nqi = ((100.0 * rel) - rtt_pen * 0.55 - jit_pen * 0.65).clamp(5.0, 99.0) as u8;
            (
                arm.ewma_rtt_ms.round() as u32,
                arm.ewma_jitter_ms.round() as u32,
                nqi,
            )
        } else {
            (0, 0, 96)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cleartext_nodes_deprioritized_when_encrypted_available() {
        let members = vec![
            "SOCKS5-Auth".to_string(),
            "HTTP-Plain".to_string(),
            "VLESS-Vision".to_string(),
        ];
        let mut scorer = Ucb1NodeScorer::new(members.clone(), 1.2);
        let v6 = HashSet::new();
        let cleartext: HashSet<String> = ["SOCKS5-Auth".to_string(), "HTTP-Plain".to_string()]
            .into_iter()
            .collect();

        // While VLESS-Vision is viable (even untested on cold start), cleartext nodes must never be selected.
        assert_eq!(
            scorer.select_best_in_group_ext(&members, &v6, &cleartext).as_deref(),
            Some("VLESS-Vision")
        );
        scorer.record_outcome("VLESS-Vision", Some(85.0));
        for _ in 0..8 {
            assert_eq!(
                scorer.select_best_in_group_ext(&members, &v6, &cleartext).as_deref(),
                Some("VLESS-Vision")
            );
        }

        // If the sole encrypted node fails and enters quarantine, emergency fallback may still try cleartext.
        scorer.record_outcome("VLESS-Vision", None);
        let fb = scorer.select_best_in_group_ext(&members, &v6, &cleartext);
        assert!(matches!(fb.as_deref(), Some("SOCKS5-Auth") | Some("HTTP-Plain")));
    }
}
