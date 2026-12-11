use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::common::ip::CidrKey;
use crate::config::{MAX_TARPIT_PER_CIDR, MAX_TARPIT_SLOTS};

/// Front-proxy-safe Anti-Slowloris tarpit limiter (default `32` global slots, max `2`/CIDR,
/// `<= 4s` delay). Overflows cleanly to fast `429 Too Many Requests` instead of exhausting
/// upstream Nginx/Caddy/Traefik workers.
#[derive(Clone)]
pub struct TarpitLimiter {
    global: Arc<Semaphore>,
    per_cidr: Arc<Mutex<HashMap<CidrKey, usize>>>,
    max_per_cidr: usize,
    max_delay_ms: u64,
}

/// RAII guard releasing both the global semaphore permit and per-CIDR slot on drop.
pub struct TarpitPermit {
    _global_permit: OwnedSemaphorePermit,
    cidr: CidrKey,
    per_cidr: Arc<Mutex<HashMap<CidrKey, usize>>>,
}

impl Drop for TarpitPermit {
    fn drop(&mut self) {
        if let Ok(mut map) = self.per_cidr.lock()
            && let Some(count) = map.get_mut(&self.cidr)
        {
            if *count <= 1 {
                map.remove(&self.cidr);
            } else {
                *count -= 1;
            }
        }
    }
}

impl TarpitLimiter {
    pub fn new(max_slots: usize, max_per_cidr: usize, max_delay_ms: u64) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_slots.clamp(1, MAX_TARPIT_SLOTS))),
            per_cidr: Arc::new(Mutex::new(HashMap::new())),
            max_per_cidr: max_per_cidr.clamp(1, MAX_TARPIT_PER_CIDR),
            max_delay_ms: max_delay_ms.clamp(100, 4000),
        }
    }

    /// Tries to acquire a bounded tarpit slot without blocking; returns `None` on overflow (`429`).
    pub fn try_acquire(&self, cidr: CidrKey) -> Option<TarpitPermit> {
        let permit = self.global.clone().try_acquire_owned().ok()?;
        let Ok(mut map) = self.per_cidr.lock() else {
            return None;
        };
        if map.get(&cidr).copied().unwrap_or(0) >= self.max_per_cidr {
            return None;
        }
        *map.entry(cidr).or_insert(0) += 1;
        drop(map);
        Some(TarpitPermit {
            _global_permit: permit,
            cidr,
            per_cidr: self.per_cidr.clone(),
        })
    }

    /// Clamps requested delay to `max_delay_ms` (`<= 4s`) and sleeps while holding the permit.
    pub async fn delay_bounded(&self, cidr: CidrKey, requested_ms: u64) -> bool {
        let Some(_permit) = self.try_acquire(cidr) else {
            return false;
        };
        let clamped = requested_ms.min(self.max_delay_ms);
        tokio::time::sleep(Duration::from_millis(clamped)).await;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_cidr_and_global_tarpit_caps() {
        let limiter = TarpitLimiter::new(3, 2, 4000);
        let c1 = CidrKey::from_ip("198.51.100.1".parse().unwrap());
        let c2 = CidrKey::from_ip("198.51.100.2".parse().unwrap());

        let p1 = limiter.try_acquire(c1);
        let p2 = limiter.try_acquire(c1);
        assert!(p1.is_some());
        assert!(p2.is_some());
        assert!(limiter.try_acquire(c1).is_none());

        let p3 = limiter.try_acquire(c2);
        assert!(p3.is_some());
        assert!(limiter.try_acquire(c2).is_none());

        drop(p1);
        assert!(limiter.try_acquire(c1).is_some());
    }
}
