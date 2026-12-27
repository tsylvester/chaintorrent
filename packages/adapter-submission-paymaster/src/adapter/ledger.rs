//! Private O(1) synchronous `LC-10` checked-arithmetic liability accounting and `X33@v3` monotonic explicit-`IntentNonce` ledger state for [`super`].
//!
//! Every method executes synchronously inside a short-lived `std::sync::Mutex` critical section dropped strictly before any `.await` point.

use std::collections::BTreeMap;

use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::Caip2ChainId;
use submission_port::declaration::SubmissionDeduplicationKey;

use crate::settings::{PaymasterLiabilityBounds, PaymasterSettingKey};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct IdentityLedgerKey {
    chain_id: Caip2ChainId,
    acting_identity: PrincipalId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IdentityWindowUsage {
    window_start_unix_seconds: u64,
    units_spent: u64,
    intent_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GlobalWindowUsage {
    window_start_unix_seconds: u64,
    units_spent: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LiabilityReservationToken {
    key: IdentityLedgerKey,
    dedup_key: SubmissionDeduplicationKey,
    reserved_units: u64,
    window_start_unix_seconds: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LedgerAdmissionRefusal {
    LiabilityBoundExceeded { governing_key: PaymasterSettingKey },
    IntentNonceReplayed,
}

#[derive(Debug)]
pub(super) struct PaymasterLiabilityAndNonceLedger {
    identity_windows: BTreeMap<IdentityLedgerKey, IdentityWindowUsage>,
    global_window: Option<GlobalWindowUsage>,
    nonce_floors: BTreeMap<IdentityLedgerKey, u64>,
    provisional_reservations: BTreeMap<SubmissionDeduplicationKey, (IdentityLedgerKey, u64, u64)>,
}

impl PaymasterLiabilityAndNonceLedger {
    pub(super) const fn new() -> Self {
        Self {
            identity_windows: BTreeMap::new(),
            global_window: None,
            nonce_floors: BTreeMap::new(),
            provisional_reservations: BTreeMap::new(),
        }
    }

    /// Reserves `requested_units` under `LC-10` checked arithmetic and enforces `X33@v3` strictly increasing explicit `IntentNonce` ahead of broadcast.
    pub(super) fn try_reserve(
        &mut self,
        bounds: &PaymasterLiabilityBounds,
        dedup_key: &SubmissionDeduplicationKey,
        requested_units: u64,
        now_unix_seconds: u64,
    ) -> Result<LiabilityReservationToken, LedgerAdmissionRefusal> {
        if requested_units > bounds.max_sponsor_units_per_intent() {
            return Err(LedgerAdmissionRefusal::LiabilityBoundExceeded {
                governing_key: PaymasterSettingKey::MaxSponsorUnitsPerIntent,
            });
        }

        let id_key = IdentityLedgerKey {
            chain_id: dedup_key.chain_id().clone(),
            acting_identity: dedup_key.acting_identity().clone(),
        };
        let nonce_counter = dedup_key.intent_nonce().counter();
        if let Some(&highest_seen) = self.nonce_floors.get(&id_key)
            && nonce_counter <= highest_seen
        {
            return Err(LedgerAdmissionRefusal::IntentNonceReplayed);
        }

        let window_secs = bounds.liability_window_seconds();
        let current_window_start = now_unix_seconds
            .checked_div(window_secs)
            .and_then(|bucket| bucket.checked_mul(window_secs))
            .unwrap_or(0);

        let id_usage = match self.identity_windows.get(&id_key).copied() {
            Some(existing) if existing.window_start_unix_seconds == current_window_start => {
                existing
            }
            Some(_) | None => IdentityWindowUsage {
                window_start_unix_seconds: current_window_start,
                units_spent: 0,
                intent_count: 0,
            },
        };

        let next_id_intents = id_usage.intent_count.checked_add(1).ok_or(
            LedgerAdmissionRefusal::LiabilityBoundExceeded {
                governing_key: PaymasterSettingKey::MaxSponsoredIntentsPerIdentityWindow,
            },
        )?;
        if next_id_intents > bounds.max_sponsored_intents_per_identity_window() {
            return Err(LedgerAdmissionRefusal::LiabilityBoundExceeded {
                governing_key: PaymasterSettingKey::MaxSponsoredIntentsPerIdentityWindow,
            });
        }

        let next_id_units = id_usage.units_spent.checked_add(requested_units).ok_or(
            LedgerAdmissionRefusal::LiabilityBoundExceeded {
                governing_key: PaymasterSettingKey::MaxSponsorUnitsPerIdentityWindow,
            },
        )?;
        if next_id_units > bounds.max_sponsor_units_per_identity_window() {
            return Err(LedgerAdmissionRefusal::LiabilityBoundExceeded {
                governing_key: PaymasterSettingKey::MaxSponsorUnitsPerIdentityWindow,
            });
        }

        let global_usage = match self.global_window {
            Some(existing) if existing.window_start_unix_seconds == current_window_start => {
                existing
            }
            Some(_) | None => GlobalWindowUsage {
                window_start_unix_seconds: current_window_start,
                units_spent: 0,
            },
        };

        let next_global_units = global_usage
            .units_spent
            .checked_add(requested_units)
            .ok_or(LedgerAdmissionRefusal::LiabilityBoundExceeded {
                governing_key: PaymasterSettingKey::MaxGlobalSponsorUnitsPerWindow,
            })?;
        if next_global_units > bounds.max_global_sponsor_units_per_window() {
            return Err(LedgerAdmissionRefusal::LiabilityBoundExceeded {
                governing_key: PaymasterSettingKey::MaxGlobalSponsorUnitsPerWindow,
            });
        }

        self.identity_windows.insert(
            id_key.clone(),
            IdentityWindowUsage {
                window_start_unix_seconds: current_window_start,
                units_spent: next_id_units,
                intent_count: next_id_intents,
            },
        );
        self.global_window = Some(GlobalWindowUsage {
            window_start_unix_seconds: current_window_start,
            units_spent: next_global_units,
        });
        self.provisional_reservations.insert(
            dedup_key.clone(),
            (id_key.clone(), requested_units, current_window_start),
        );

        Ok(LiabilityReservationToken {
            key: id_key,
            dedup_key: dedup_key.clone(),
            reserved_units: requested_units,
            window_start_unix_seconds: current_window_start,
        })
    }

    /// Commits the monotonic `X33@v3` explicit-`IntentNonce` floor once submission is accepted.
    pub(super) fn commit_nonce_floor(&mut self, token: &LiabilityReservationToken) {
        let counter = token.dedup_key.intent_nonce().counter();
        let entry = self.nonce_floors.entry(token.key.clone()).or_insert(0);
        if counter > *entry {
            *entry = counter;
        }
    }

    /// Rolls back an uncommitted `LC-10` reservation on pre-broadcast failure.
    pub(super) fn rollback_reservation(&mut self, token: &LiabilityReservationToken) {
        self.provisional_reservations.remove(&token.dedup_key);
        if let Some(usage) = self.identity_windows.get_mut(&token.key)
            && usage.window_start_unix_seconds == token.window_start_unix_seconds
        {
            usage.units_spent = usage.units_spent.saturating_sub(token.reserved_units);
            usage.intent_count = usage.intent_count.saturating_sub(1);
        }
        if let Some(global) = self.global_window.as_mut()
            && global.window_start_unix_seconds == token.window_start_unix_seconds
        {
            global.units_spent = global.units_spent.saturating_sub(token.reserved_units);
        }
    }

    /// Releases reserved `LC-10` liability units idempotently upon provisional compensation.
    pub(super) fn release_provisional_by_key(&mut self, dedup_key: &SubmissionDeduplicationKey) {
        if let Some((id_key, units, window_start)) = self.provisional_reservations.remove(dedup_key)
        {
            if let Some(usage) = self.identity_windows.get_mut(&id_key)
                && usage.window_start_unix_seconds == window_start
            {
                usage.units_spent = usage.units_spent.saturating_sub(units);
                usage.intent_count = usage.intent_count.saturating_sub(1);
            }
            if let Some(global) = self.global_window.as_mut()
                && global.window_start_unix_seconds == window_start
            {
                global.units_spent = global.units_spent.saturating_sub(units);
            }
        }
    }

    /// Clears tracking entry on provisional finalization while retaining spent `LC-10` accounting.
    pub(super) fn finalize_provisional_by_key(&mut self, dedup_key: &SubmissionDeduplicationKey) {
        let _ = self.provisional_reservations.remove(dedup_key);
    }
}
