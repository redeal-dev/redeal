//! Pure 4-state deal machine helpers (spec section 4.1).

use crate::canon::CanonValue;
use crate::mechanism::{min_commits_of, Mechanism};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Open,
    Committing,
    Revealing,
    Certified,
    Void,
    Expired,
    Cancelled,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Open => "OPEN",
            State::Committing => "COMMITTING",
            State::Revealing => "REVEALING",
            State::Certified => "CERTIFIED",
            State::Void => "VOID",
            State::Expired => "EXPIRED",
            State::Cancelled => "CANCELLED",
        }
    }
    pub fn parse(s: &str) -> Option<State> {
        Some(match s {
            "OPEN" => State::Open,
            "COMMITTING" => State::Committing,
            "REVEALING" => State::Revealing,
            "CERTIFIED" => State::Certified,
            "VOID" => State::Void,
            "EXPIRED" => State::Expired,
            "CANCELLED" => State::Cancelled,
            _ => return None,
        })
    }
    pub fn terminal(self) -> bool {
        matches!(
            self,
            State::Certified | State::Void | State::Expired | State::Cancelled
        )
    }
}

#[derive(Clone, Debug, Default)]
pub struct Party {
    pub index: usize,
    pub label: String,
    pub role: Option<String>,
    pub committed: bool,
    pub commitment: Option<String>,
    pub did_not_bid: bool,
    pub ever_revealed: bool,
    pub invite_token_hash: String,
}

#[derive(Clone, Debug)]
pub struct Deal {
    pub deal_id: String,
    pub mechanism: Mechanism,
    pub params: CanonValue,
    pub terms_hash: Option<String>,
    pub external_ref: Option<String>,
    pub state: State,
    pub created_at: i64,
    pub commit_deadline: i64,
    pub reveal_deadline: i64,
    pub commits_closed_at: Option<i64>,
    pub reveals_closed_at: Option<i64>,
    pub prunable_at: Option<i64>,
    pub creator_token_hash: String,
    pub parties: Vec<Party>,
    pub cert_id: Option<String>,
    pub cert_json: Option<String>,
}

impl Deal {
    pub fn active_count(&self) -> usize {
        self.parties.iter().filter(|p| !p.did_not_bid).count()
    }
    pub fn committed_count(&self) -> usize {
        self.parties.iter().filter(|p| p.committed).count()
    }
    pub fn min_commits(&self) -> usize {
        min_commits_of(self.mechanism, &self.params, self.parties.len())
    }
    /// Active parties that never revealed (the VOID flakers).
    pub fn void_flakers(&self) -> Vec<usize> {
        self.parties
            .iter()
            .filter(|p| !p.did_not_bid && !p.ever_revealed)
            .map(|p| p.index)
            .collect()
    }
}

pub fn clamp_ts(now: i64, prev: Option<i64>) -> i64 {
    match prev {
        Some(p) => now.max(p),
        None => now,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TickAction {
    Nothing,
    CertifiedReady,
    StartVoid,
    ExpiredNoBlame,
    BecameRevealing,
    BecameExpired,
}

/// `tick_check(now)` per spec 2.3/4.1, evaluated in strict order.
/// Mutates deal state/timestamps; signing actions are for the caller.
pub fn tick_check(
    now: i64,
    deal: &mut Deal,
    ram_reveals: usize,
    void_initiated: bool,
) -> TickAction {
    match deal.state {
        State::Open => {
            if now > deal.commit_deadline {
                deal.state = State::Expired;
                deal.prunable_at = Some(now.saturating_add(604_800));
                TickAction::BecameExpired
            } else {
                TickAction::Nothing
            }
        }
        State::Committing => {
            if now <= deal.commit_deadline {
                return TickAction::Nothing;
            }
            if deal.committed_count() >= deal.min_commits() {
                for p in &mut deal.parties {
                    if !p.committed {
                        p.did_not_bid = true;
                    }
                }
                deal.state = State::Revealing;
                deal.commits_closed_at = Some(clamp_ts(now, Some(deal.created_at)));
                TickAction::BecameRevealing
            } else {
                deal.state = State::Expired;
                deal.prunable_at = Some(now.saturating_add(604_800));
                TickAction::BecameExpired
            }
        }
        State::Revealing => {
            let active = deal.active_count();
            if ram_reveals == active && active > 0 {
                return TickAction::CertifiedReady;
            }
            if void_initiated || (ram_reveals < active && now > deal.reveal_deadline) {
                let flakers = deal.void_flakers();
                if void_initiated || !flakers.is_empty() {
                    TickAction::StartVoid
                } else {
                    deal.state = State::Expired;
                    deal.prunable_at = Some(now.saturating_add(604_800));
                    TickAction::ExpiredNoBlame
                }
            } else {
                TickAction::Nothing
            }
        }
        _ => TickAction::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::unsigned_cert;

    fn sample_deal() -> Deal {
        Deal {
            deal_id: format!("d_{}", "11".repeat(32)),
            mechanism: Mechanism::FlipV1,
            params: CanonValue::object(vec![]),
            terms_hash: None,
            external_ref: None,
            state: State::Committing,
            created_at: 2_000,
            commit_deadline: 1_500,
            reveal_deadline: 2_500,
            commits_closed_at: None,
            reveals_closed_at: None,
            prunable_at: None,
            creator_token_hash: String::new(),
            parties: vec![Party {
                index: 0,
                label: "a".to_string(),
                committed: true,
                ..Default::default()
            }],
            cert_id: None,
            cert_json: None,
        }
    }

    #[test]
    fn monotonic_timestamp_clamping_on_backward_clock() {
        let mut deal = sample_deal();
        let action = tick_check(1_600, &mut deal, 0, false);
        assert_eq!(action, TickAction::BecameRevealing);
        assert_eq!(deal.commits_closed_at, Some(2_000));
        deal.reveals_closed_at = Some(2_100);
        let cert = unsigned_cert(&deal, "COMPUTED", Some(CanonValue::Null), &[], &[], 1_800);
        let computed_at = cert
            .get("timing")
            .and_then(|t| t.get("computed_at"))
            .and_then(|v| v.as_int());
        assert_eq!(computed_at, Some(2_100));
    }
}
