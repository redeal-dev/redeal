//! Isolated 4-table (`a`, `b`, `c`, `webhook`) + 401-penalty 2-generation rate limiters (spec 4.3).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

const SLOTS: usize = 16_384;
const WINDOW_S: i64 = 60;

fn eff(curr: &HashMap<String, u64>, prev: &HashMap<String, u64>, key: &str) -> u64 {
    curr.get(key)
        .copied()
        .unwrap_or(0)
        .saturating_add(prev.get(key).copied().unwrap_or(0))
}

/// Rotating-cursor eviction: inspect 32 entries starting from `cursor` and
/// evict the lowest effective `(curr + prev)` key below `threshold`, falling
/// back to a full scan so 32 pinned buckets cannot freeze the remaining slots.
fn evict_min(
    curr: &mut HashMap<String, u64>,
    prev: &HashMap<String, u64>,
    threshold: u64,
    cursor: &mut usize,
) -> bool {
    let len = curr.len();
    if len == 0 {
        return false;
    }
    let start = *cursor % len;
    let mut victim = curr
        .iter()
        .skip(start)
        .take(32)
        .filter(|(k, _)| eff(curr, prev, k) < threshold)
        .min_by_key(|(k, _)| eff(curr, prev, k))
        .map(|(k, _)| k.clone());
    *cursor = start.saturating_add(32);
    if victim.is_none() {
        victim = curr
            .iter()
            .filter(|(k, _)| eff(curr, prev, k) < threshold)
            .min_by_key(|(k, _)| eff(curr, prev, k))
            .map(|(k, _)| k.clone());
    }
    match victim {
        Some(k) => {
            curr.remove(&k);
            true
        }
        None => false,
    }
}

/// Charge `cost` into a map, evicting a low-count entry when full for a new
/// key; if every entry is at/over threshold, fail closed / return false.
fn add_bounded(
    curr: &mut HashMap<String, u64>,
    prev: &HashMap<String, u64>,
    key: &str,
    cost: u64,
    threshold: u64,
    slots: usize,
    cursor: &mut usize,
) -> bool {
    if let Some(v) = curr.get_mut(key) {
        *v += cost;
        return true;
    }
    if curr.len() >= slots && !evict_min(curr, prev, threshold, cursor) {
        return false;
    }
    curr.insert(key.to_string(), cost);
    true
}

/// One parameterized 60s two-generation table.
pub struct RateTable {
    prefix_cap: u64,
    client_cap: u64,
    global_cap: u64,
    slots: usize,
    cursor: usize,
    window_start: i64,
    curr_prefix: HashMap<String, u64>,
    prev_prefix: HashMap<String, u64>,
    curr_client: HashMap<String, u64>,
    prev_client: HashMap<String, u64>,
    curr_global: u64,
    prev_global: u64,
}

impl RateTable {
    pub fn new(prefix_cap: u64, client_cap: u64, global_cap: u64, now: i64) -> Self {
        RateTable {
            prefix_cap,
            client_cap,
            global_cap,
            slots: SLOTS,
            cursor: 0,
            window_start: now,
            curr_prefix: HashMap::new(),
            prev_prefix: HashMap::new(),
            curr_client: HashMap::new(),
            prev_client: HashMap::new(),
            curr_global: 0,
            prev_global: 0,
        }
    }

    /// Rotate distinct curr/prev generations when the 60s window elapses.
    fn rotate(&mut self, now: i64) {
        if now < self.window_start {
            self.window_start = now;
            return;
        }
        if now < self.window_start.saturating_add(WINDOW_S) {
            return;
        }
        self.prev_prefix = std::mem::take(&mut self.curr_prefix);
        self.prev_client = std::mem::take(&mut self.curr_client);
        self.prev_global = std::mem::take(&mut self.curr_global);
        self.window_start = self.window_start.saturating_add(WINDOW_S);
        if now >= self.window_start.saturating_add(WINDOW_S) {
            // Jumped more than one window: stale generations are dropped.
            self.prev_prefix.clear();
            self.prev_client.clear();
            self.prev_global = 0;
            self.window_start = now;
        }
    }

    /// Atomically charge `1 + extra` cost units to global/prefix/client.
    /// Global only increments after prefix and client pass.
    pub fn charge(&mut self, now: i64, client: &(String, String), extra: u64) -> bool {
        let cost = 1 + extra;
        self.charge_cost(now, client, cost, cost)
    }

    /// Check `map_cost` against maps and `global_cost` against the global
    /// counter; charge both (map inserts may fall back to global-only).
    fn charge_cost(
        &mut self,
        now: i64,
        client: &(String, String),
        map_cost: u64,
        global_cost: u64,
    ) -> bool {
        self.rotate(now);
        if (self.curr_global.saturating_add(self.prev_global)).saturating_add(global_cost)
            > self.global_cap
            || eff(&self.curr_prefix, &self.prev_prefix, &client.1).saturating_add(map_cost)
                > self.prefix_cap
            || eff(&self.curr_client, &self.prev_client, &client.0).saturating_add(map_cost)
                > self.client_cap
        {
            return false;
        }
        let _ = add_bounded(
            &mut self.curr_prefix,
            &self.prev_prefix,
            &client.1,
            map_cost,
            self.prefix_cap,
            self.slots,
            &mut self.cursor,
        );
        let _ = add_bounded(
            &mut self.curr_client,
            &self.prev_client,
            &client.0,
            map_cost,
            self.client_cap,
            self.slots,
            &mut self.cursor,
        );
        self.curr_global = self.curr_global.saturating_add(global_cost);
        true
    }

    /// Table A phase 1 (pre-body): read-only global ceiling check, then
    /// charge base cost 1 to prefix/client only (spec 4.3).
    pub fn charge_phase1(&mut self, now: i64, client: &(String, String)) -> bool {
        self.rotate(now);
        if self.curr_global + self.prev_global >= self.global_cap {
            return false;
        }
        self.charge_cost(now, client, 1, 0)
    }

    /// Table A phase 2 (post-parse): charge dynamic remainder to
    /// prefix/client and `1 + dynamic` to global (spec 4.3).
    pub fn charge_phase2(&mut self, now: i64, client: &(String, String), dynamic: u64) -> bool {
        self.charge_cost(now, client, dynamic, 1 + dynamic)
    }

    /// Penalty insert (401 recording): prefix + client only.
    pub fn record_only(&mut self, now: i64, client: &(String, String)) {
        self.rotate(now);
        let c = &mut self.cursor;
        add_bounded(
            &mut self.curr_prefix,
            &self.prev_prefix,
            &client.1,
            1,
            self.prefix_cap,
            self.slots,
            c,
        );
        add_bounded(
            &mut self.curr_client,
            &self.prev_client,
            &client.0,
            1,
            self.client_cap,
            self.slots,
            c,
        );
    }

    /// Strictly read-only 401-penalty check (spec 4.3 step 2): trips only on 120 prefix / 30 client.
    pub fn penalty_allowed(&mut self, now: i64, client: &(String, String)) -> bool {
        self.rotate(now);
        eff(&self.curr_prefix, &self.prev_prefix, &client.1) < self.prefix_cap
            && eff(&self.curr_client, &self.prev_client, &client.0) < self.client_cap
    }
}

/// All five rate-limit tables, each behind its own lock.
pub struct RateLimiter {
    a: Mutex<RateTable>,
    b: Mutex<RateTable>,
    c: Mutex<RateTable>,
    webhook: Mutex<RateTable>,
    penalty: Mutex<RateTable>,
}

impl RateLimiter {
    pub fn new(now: i64) -> Self {
        RateLimiter {
            a: Mutex::new(RateTable::new(300, 160, 600, now)),
            b: Mutex::new(RateTable::new(600, 120, 20_000, now)),
            c: Mutex::new(RateTable::new(300, 120, 2_000, now)),
            webhook: Mutex::new(RateTable::new(300, 30, 600, now)),
            penalty: Mutex::new(RateTable::new(120, 30, 2_000, now)),
        }
    }
    fn lock<'a>(m: &'a Mutex<RateTable>) -> std::sync::MutexGuard<'a, RateTable> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn charge_a_phase1(&self, now: i64, client: &(String, String)) -> bool {
        Self::lock(&self.a).charge_phase1(now, client)
    }
    pub fn charge_a_phase2(&self, now: i64, client: &(String, String), dynamic: u64) -> bool {
        Self::lock(&self.a).charge_phase2(now, client, dynamic)
    }
    pub fn charge_b(&self, now: i64, client: &(String, String)) -> bool {
        Self::lock(&self.b).charge(now, client, 0)
    }
    pub fn charge_c(&self, now: i64, client: &(String, String)) -> bool {
        Self::lock(&self.c).charge(now, client, 0)
    }
    pub fn charge_webhook(&self, now: i64, client: &(String, String)) -> bool {
        Self::lock(&self.webhook).charge(now, client, 0)
    }
    pub fn penalty_allowed(&self, now: i64, client: &(String, String)) -> bool {
        Self::lock(&self.penalty).penalty_allowed(now, client)
    }
    pub fn penalty_record(&self, now: i64, client: &(String, String)) {
        Self::lock(&self.penalty).record_only(now, client);
    }
}

pub fn ip_keys(ip: IpAddr) -> (String, String) {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let prefix = Ipv4Addr::new(o[0], o[1], o[2], 0);
            (v4.to_string(), prefix.to_string())
        }
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            let client = Ipv6Addr::from(n & !((1u128 << 80) - 1));
            let prefix = Ipv6Addr::from(n & !((1u128 << 88) - 1));
            (client.to_string(), prefix.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(ip: &str, prefix: &str) -> (String, String) {
        (ip.to_string(), prefix.to_string())
    }

    #[test]
    fn phase1_does_not_exhaust_global_on_malformed_flood() {
        let lim = RateLimiter::new(1000);
        for net in 1..=4 {
            let cli = c(&format!("10.0.{net}.1"), &format!("10.0.{net}.0"));
            for _ in 0..150 {
                assert!(lim.charge_a_phase1(1000, &cli));
            }
        }
        let honest = c("192.0.2.5", "192.0.2.0");
        assert!(lim.charge_a_phase1(1000, &honest));
        assert!(lim.charge_a_phase2(1000, &honest, 2));
    }

    #[test]
    fn phase2_enforces_global_ceiling() {
        let lim = RateLimiter::new(1000);
        for net in 1..=6 {
            let cli = c(&format!("10.1.{net}.1"), &format!("10.1.{net}.0"));
            for _ in 0..50 {
                assert!(lim.charge_a_phase1(1000, &cli));
                assert!(lim.charge_a_phase2(1000, &cli, 1));
            }
        }
        let extra = c("198.51.100.7", "198.51.100.0");
        assert!(!lim.charge_a_phase1(1000, &extra));
    }

    #[test]
    fn penalty_allows_concurrent_honest_and_trips_on_30_401s() {
        let lim = RateLimiter::new(1000);
        let cli = c("203.0.113.9", "203.0.113.0");
        for _ in 0..40 {
            assert!(lim.penalty_allowed(1000, &cli));
        }
        for _ in 0..30 {
            lim.penalty_record(1000, &cli);
        }
        assert!(!lim.penalty_allowed(1000, &cli));
        assert!(lim.penalty_allowed(1120, &cli));
    }

    #[test]
    fn ipv6_keys_and_eviction_past_pinned_buckets() {
        let (k, p) = ip_keys("2001:db8:1234:5678::1".parse().expect("ip"));
        assert_eq!(
            (k.as_str(), p.as_str()),
            ("2001:db8:1234::", "2001:db8:1200::")
        );
        let mut t = RateTable::new(100, 10, 100_000, 1000);
        t.slots = 40;
        for i in 0..35u8 {
            let cli = c(&format!("10.0.{i}.1"), &format!("10.0.{i}.0"));
            for _ in 0..10 {
                assert!(t.charge(1000, &cli, 0));
            }
        }
        for i in 0..5u8 {
            let low = c(&format!("10.1.{i}.1"), &format!("10.1.{i}.0"));
            assert!(t.charge(1000, &low, 0));
        }
        // Table now has 40 slots: 35 pinned at cap=10, 5 evictable at count=1.
        let fresh = c("10.2.0.1", "10.2.0.0");
        assert!(t.charge(1000, &fresh, 0));
        // Backward NTP step does not freeze rotation.
        t.rotate(900);
        assert!(t.charge(960, &fresh, 0));
    }

    #[test]
    fn penalty_unaffected_by_distributed_flood_and_charge_falls_back_to_global() {
        let lim = RateLimiter::new(1000);
        for k in 0..70u16 {
            let cli = c(
                &format!("10.{}.{}.1", k / 250, k % 250),
                &format!("10.{}.{}.0", k / 250, k % 250),
            );
            for _ in 0..30 {
                lim.penalty_record(1000, &cli);
            }
        }
        let honest = c("198.51.100.42", "198.51.100.0");
        assert!(lim.penalty_allowed(1000, &honest));

        // When both prefix and client maps are saturated with pinned buckets, phase1 still falls back to global.
        let mut t = RateTable::new(10, 10, 50, 1000);
        t.slots = 4;
        for i in 0..4u8 {
            let cli = c(&format!("10.0.{i}.1"), &format!("10.0.{i}.0"));
            for _ in 0..10 {
                assert!(t.charge_phase1(1000, &cli));
            }
        }
        assert!(t.charge_phase1(1000, &honest));

        // Table B/C, /24 prefix sharing, and 1-window curr -> prev rollover.
        assert_eq!(
            ip_keys("203.0.113.10".parse().expect("ip")).1,
            "203.0.113.0"
        );
        assert!(lim.charge_b(1000, &honest));
        assert!(lim.charge_c(1000, &honest));
        t.rotate(1060);
        assert_eq!(t.curr_global, 0);
    }
}
