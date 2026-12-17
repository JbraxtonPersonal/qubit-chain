//! A cap on how many things may run at once.
//!
//! The RPC and metrics servers start a thread per connection. Without a cap, a
//! peer that opens thousands of connections can exhaust threads and memory.
//! Callers take a [`Permit`] before starting work and shed the connection when
//! none is free; the permit frees its slot when dropped, on every exit path.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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
}
