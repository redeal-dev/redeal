//! Bounded in-memory long-poll wakeup hub (Spec 1).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

const MAX_WAITERS: usize = 512;

/// Coordinates per-deal state-transition wakeups and server shutdown signals.
pub struct LongPollHub {
    deals: Mutex<HashMap<String, watch::Sender<u64>>>,
    waiters: AtomicUsize,
    shutdown_tx: watch::Sender<bool>,
}

/// RAII registration for an active long-poll waiter; cleans up on drop.
pub struct LongPollWaiter {
    hub: Arc<LongPollHub>,
    deal_id: String,
    pub rx: watch::Receiver<u64>,
    pub shutdown: watch::Receiver<bool>,
}

impl LongPollHub {
    pub fn new() -> Arc<Self> {
        let (shutdown_tx, _) = watch::channel(false);
        Arc::new(Self {
            deals: Mutex::new(HashMap::new()),
            waiters: AtomicUsize::new(0),
            shutdown_tx,
        })
    }

    pub fn try_subscribe(self: &Arc<Self>, deal_id: &str) -> Option<LongPollWaiter> {
        let mut cur = self.waiters.load(Ordering::Acquire);
        loop {
            if cur >= MAX_WAITERS {
                return None;
            }
            match self.waiters.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        let mut map = self.deals.lock().unwrap_or_else(|e| e.into_inner());
        let rx = match map.get(deal_id) {
            Some(tx) => tx.subscribe(),
            None => {
                let (tx, rx) = watch::channel(0u64);
                map.insert(deal_id.to_string(), tx);
                rx
            }
        };
        Some(LongPollWaiter {
            hub: Arc::clone(self),
            deal_id: deal_id.to_string(),
            rx,
            shutdown: self.shutdown_tx.subscribe(),
        })
    }

    pub fn notify_deal(&self, deal_id: &str) {
        let map = self.deals.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = map.get(deal_id) {
            let next = tx.borrow().wrapping_add(1);
            let _ = tx.send_replace(next);
        }
    }

    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send_replace(true);
    }

    #[cfg(test)]
    pub fn active_count(&self) -> usize {
        self.waiters.load(Ordering::Acquire)
    }
}

impl Drop for LongPollWaiter {
    fn drop(&mut self) {
        self.hub.waiters.fetch_sub(1, Ordering::AcqRel);
        let mut map = self.hub.deals.lock().unwrap_or_else(|e| e.into_inner());
        // Check while holding deals lock; waiter rx is dropped after drop() returns,
        // so receiver_count() <= 1 means only this closing waiter remained.
        let remove = map
            .get(&self.deal_id)
            .is_some_and(|tx| tx.receiver_count() <= 1);
        if remove {
            map.remove(&self.deal_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiter_drop_and_cap_enforced() {
        let hub = LongPollHub::new();
        let mut guards = Vec::with_capacity(MAX_WAITERS);
        for i in 0..MAX_WAITERS {
            let g = hub.try_subscribe(&format!("d_{i}")).expect("sub");
            guards.push(g);
        }
        assert_eq!(hub.active_count(), MAX_WAITERS);
        assert!(hub.try_subscribe("d_overflow").is_none());
        hub.notify_deal("d_0");
        assert_eq!(*guards[0].rx.borrow(), 1);
        drop(guards);
        assert_eq!(hub.active_count(), 0);
    }
}
