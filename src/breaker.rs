use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BreakerConfig {
    pub window_secs: u64,
    /// Max identical `tools/call` (same name + canonical args) inside the window.
    pub max_identical: usize,
    pub max_requests: u64,
    /// Estimated tokens: `ceil(byte_len / 4)` summed over request params.
    pub max_tokens: u64,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            window_secs: 60,
            max_identical: 5,
            max_requests: 10_000,
            max_tokens: 2_000_000,
        }
    }
}

#[derive(Debug)]
pub struct Breaker {
    cfg: BreakerConfig,
    recent: VecDeque<(Instant, u64)>,
    requests: u64,
    tokens: u64,
}

impl Breaker {
    pub fn new(cfg: BreakerConfig) -> Self {
        Self {
            cfg,
            recent: VecDeque::new(),
            requests: 0,
            tokens: 0,
        }
    }

    /// `call` = (tool name, canonical arguments JSON) for `tools/call`.
    /// Err = human reason; session stays tripped for quotas.
    pub fn check(
        &mut self,
        now: Instant,
        call: Option<(&str, &str)>,
        byte_len: usize,
    ) -> Result<(), String> {
        self.requests += 1;
        self.tokens += byte_len.div_ceil(4) as u64;
        if self.requests > self.cfg.max_requests {
            return Err(format!("request quota exceeded ({})", self.cfg.max_requests));
        }
        if self.tokens > self.cfg.max_tokens {
            return Err(format!("token quota exceeded ({})", self.cfg.max_tokens));
        }
        let Some((name, args)) = call else {
            return Ok(());
        };
        let window = Duration::from_secs(self.cfg.window_secs);
        while self
            .recent
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > window)
        {
            self.recent.pop_front();
        }
        let mut h = DefaultHasher::new();
        (name, args).hash(&mut h);
        let key = h.finish();
        // Recorded even when tripped, so a persistent loop stays blocked.
        self.recent.push_back((now, key));
        let n = self.recent.iter().filter(|(_, k)| *k == key).count();
        if n > self.cfg.max_identical {
            return Err(format!(
                "identical call to '{name}' repeated {n}x within {}s",
                self.cfg.window_secs
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(max_identical: usize, max_requests: u64, max_tokens: u64) -> BreakerConfig {
        BreakerConfig {
            window_secs: 10,
            max_identical,
            max_requests,
            max_tokens,
        }
    }

    #[test]
    fn identical_loop_trips_then_window_expires() {
        let mut b = Breaker::new(cfg(2, 100, 1000));
        let t0 = Instant::now();
        assert!(b.check(t0, Some(("t", "{}")), 1).is_ok());
        assert!(b.check(t0, Some(("t", "{}")), 1).is_ok());
        assert!(b.check(t0, Some(("t", "{}")), 1).is_err());
        // different args do not count
        assert!(b.check(t0, Some(("t", "{\"a\":1}")), 1).is_ok());
        // after the window, old entries are pruned
        let later = t0 + Duration::from_secs(11);
        assert!(b.check(later, Some(("t", "{}")), 1).is_ok());
    }

    #[test]
    fn request_quota_trips() {
        let mut b = Breaker::new(cfg(10, 2, 1000));
        let t = Instant::now();
        assert!(b.check(t, None, 1).is_ok());
        assert!(b.check(t, None, 1).is_ok());
        assert!(b.check(t, None, 1).unwrap_err().contains("request quota"));
    }

    #[test]
    fn token_quota_uses_ceil_len_div_4() {
        let mut b = Breaker::new(cfg(10, 100, 3));
        let t = Instant::now();
        assert!(b.check(t, None, 5).is_ok()); // ceil(5/4)=2
        assert!(b.check(t, None, 1).is_ok()); // +1 = 3
        assert!(b.check(t, None, 1).unwrap_err().contains("token quota")); // 4 > 3
    }
}
