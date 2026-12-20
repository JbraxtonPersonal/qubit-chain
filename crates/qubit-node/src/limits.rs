//! A cap on how many things may run at once.
//!
//! The RPC and metrics servers start a thread per connection. Without a cap, a
//! peer that opens thousands of connections can exhaust threads and memory.
//! Callers take a [`Permit`] before starting work and shed the connection when
//! none is free; the permit frees its slot when dropped, on every exit path.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
pub struct ConcurrencyLimit {
    in_use: Arc<AtomicUsize>,
    max: usize,
}

/// Holds one slot until dropped.
#[derive(Debug)]
pub struct Permit {
    in_use: Arc<AtomicUsize>,
}

impl ConcurrencyLimit {
    pub fn new(max: usize) -> Self {
        Self {
            in_use: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    /// A slot, or `None` when `max` are already taken.
    pub fn try_acquire(&self) -> Option<Permit> {
        let mut current = self.in_use.load(Ordering::Acquire);
        loop {
            if current >= self.max {
                return None;
            }
            match self.in_use.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Permit {
                        in_use: Arc::clone(&self.in_use),
                    })
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.in_use.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A cap per remote address, so one machine cannot take every slot of a
/// shared [`ConcurrencyLimit`] and shut peers and wallets out. Loopback is
/// exempt: it is this machine's own tools, and tests run whole networks there.
#[derive(Clone, Debug)]
pub struct PerIpLimit {
    held: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max: usize,
}

/// Holds one slot for one address until dropped.
#[derive(Debug)]
pub struct IpPermit {
    held: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: Option<IpAddr>,
}

impl PerIpLimit {
    pub fn new(max: usize) -> Self {
        Self {
            held: Arc::new(Mutex::new(HashMap::new())),
            max,
        }
    }

    /// A slot for `ip`, or `None` when that address already holds `max`.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<IpPermit> {
        if ip.is_loopback() {
            return Some(IpPermit {
                held: Arc::clone(&self.held),
                ip: None,
            });
        }
        let mut held = self.held.lock().unwrap();
        let count = held.entry(ip).or_insert(0);
        if *count >= self.max {
            return None;
        }
        *count += 1;
        Some(IpPermit {
            held: Arc::clone(&self.held),
            ip: Some(ip),
        })
    }
}

impl Drop for IpPermit {
    fn drop(&mut self) {
        let Some(ip) = self.ip else { return };
        let mut held = self.held.lock().unwrap();
        if let Some(count) = held.get_mut(&ip) {
            *count -= 1;
            // Forget idle addresses so the map cannot grow without bound.
            if *count == 0 {
                held.remove(&ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_past_the_cap_and_frees_slots_on_drop() {
        let limit = ConcurrencyLimit::new(2);
        let a = limit.try_acquire().unwrap();
        let _b = limit.try_acquire().unwrap();
        assert!(limit.try_acquire().is_none(), "third must be refused");
        drop(a);
        assert!(limit.try_acquire().is_some(), "a freed slot is reusable");
    }

    #[test]
    fn a_zero_cap_admits_nothing() {
        assert!(ConcurrencyLimit::new(0).try_acquire().is_none());
    }

    #[test]
    fn the_cap_holds_under_contention() {
        let limit = ConcurrencyLimit::new(5);
        let held = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let (limit, held, peak) = (limit.clone(), held.clone(), peak.clone());
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        if let Some(_p) = limit.try_acquire() {
                            let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                            peak.fetch_max(now, Ordering::SeqCst);
                            held.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert!(peak.load(Ordering::SeqCst) <= 5);
    }

    #[test]
    fn one_address_cannot_take_more_than_its_share() {
        let limit = PerIpLimit::new(2);
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        let b: IpAddr = "203.0.113.6".parse().unwrap();
        let p1 = limit.try_acquire(a).unwrap();
        let _p2 = limit.try_acquire(a).unwrap();
        assert!(
            limit.try_acquire(a).is_none(),
            "third from one address is refused"
        );
        assert!(
            limit.try_acquire(b).is_some(),
            "another address is unaffected"
        );
        drop(p1);
        assert!(limit.try_acquire(a).is_some(), "a freed slot is reusable");
    }

    #[test]
    fn loopback_is_never_limited() {
        let limit = PerIpLimit::new(1);
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let _a = limit.try_acquire(lo).unwrap();
        assert!(limit.try_acquire(lo).is_some());
    }

    #[test]
    fn idle_addresses_are_forgotten() {
        let limit = PerIpLimit::new(1);
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        drop(limit.try_acquire(a).unwrap());
        assert!(limit.held.lock().unwrap().is_empty());
    }
}
