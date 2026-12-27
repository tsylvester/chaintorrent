//! Single-owner synchronous `RelayerAccountingState` helpers and drop-rollback guard (zero lock guards held across `.await`, `RO-04`, `LC-10`, `X33@v3`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, IntentNonce};
use submission_port::declaration::SubmissionDeduplicationKey;

use crate::settings::{RelayerLiabilityCeilings, RelayerSettingsField};

use super::interface::{
    RelayerAccountingState, RelayerIdentityWindowAccounting, RelayerProvisionalReservation,
};

impl RelayerAccountingState {
    pub(super) const fn new() -> Self {
        Self {
            nonce_floors: BTreeMap::new(),
            global_window_start_unix_seconds: 0,
            global_window_units_spent: 0,
            per_identity_windows: BTreeMap::new(),
            provisional_reservations: BTreeMap::new(),
        }
    }
}

/// Closed reason for synchronous local accounting refusal ahead of custody/dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AccountingReservationRefusal {
    /// Explicit `IntentNonce` is not strictly greater than the committed monotonic floor (`X33@v3`).
    NonceReplay { intent_nonce: IntentNonce },
    /// `LC-10` liability ceiling exceeded, naming the exact governing [`RelayerSettingsField`].
    LiabilityCeiling {
        governing_field: RelayerSettingsField,
        requested_units: u64,
        ceiling_units: u64,
    },
}

/// Parameters for reserving a provisional `LC-10` slot synchronously ahead of `.await`.
pub(super) struct ReserveProvisionalParams {
    pub(super) chain_id: Caip2ChainId,
    pub(super) acting_identity: PrincipalId,
    pub(super) intent_nonce: IntentNonce,
    pub(super) deduplication_key: SubmissionDeduplicationKey,
    pub(super) requested_units: u64,
    pub(super) now_unix_seconds: u64,
    pub(super) ceilings: RelayerLiabilityCeilings,
}

/// Cancel/drop-safe guard rolling back an uncommitted provisional reservation if the future is dropped before dispatch (`RO-04`, `XA-03@v3`).
pub(super) struct PreDispatchAccountingGuard<'a> {
    accounting: &'a Mutex<RelayerAccountingState>,
    deduplication_key: SubmissionDeduplicationKey,
    armed: bool,
}

impl<'a> PreDispatchAccountingGuard<'a> {
    pub(super) const fn new(
        accounting: &'a Mutex<RelayerAccountingState>,
        deduplication_key: SubmissionDeduplicationKey,
    ) -> Self {
        Self {
            accounting,
            deduplication_key,
            armed: true,
        }
    }

    /// Disarms rollback once irreversible dispatch has begun or reservation has committed.
    pub(super) const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PreDispatchAccountingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut guard = match self.accounting.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let _ = guard
                .provisional_reservations
                .remove(&self.deduplication_key);
        }
    }
}

fn lock_state(
    accounting: &Mutex<RelayerAccountingState>,
) -> std::sync::MutexGuard<'_, RelayerAccountingState> {
    match accounting.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Synchronously checks monotonic `IntentNonce` replay floor and `LC-10` checked-arithmetic ceilings and records a provisional reservation before any `.await`.
pub(super) fn check_and_reserve_provisional<'a>(
    accounting: &'a Mutex<RelayerAccountingState>,
    params: &ReserveProvisionalParams,
) -> Result<PreDispatchAccountingGuard<'a>, AccountingReservationRefusal> {
    let mut state = lock_state(accounting);
    let key = (params.chain_id.clone(), params.acting_identity.clone());

    if let Some(&last_nonce) = state.nonce_floors.get(&key)
        && params.intent_nonce.counter() <= last_nonce.counter()
    {
        return Err(AccountingReservationRefusal::NonceReplay {
            intent_nonce: params.intent_nonce,
        });
    }

    if params.requested_units > params.ceilings.max_per_intent_sponsor_units() {
        return Err(AccountingReservationRefusal::LiabilityCeiling {
            governing_field: RelayerSettingsField::MaxPerIntentSponsorUnits,
            requested_units: params.requested_units,
            ceiling_units: params.ceilings.max_per_intent_sponsor_units(),
        });
    }

    let window_secs = params.ceilings.quota_window_duration_seconds();
    if state.global_window_start_unix_seconds == 0
        || params
            .now_unix_seconds
            .saturating_sub(state.global_window_start_unix_seconds)
            >= window_secs
    {
        state.global_window_start_unix_seconds = params.now_unix_seconds;
        state.global_window_units_spent = 0;
    }

    let next_global = state
        .global_window_units_spent
        .checked_add(params.requested_units);
    if next_global.is_none_or(|total| total > params.ceilings.max_global_window_units()) {
        return Err(AccountingReservationRefusal::LiabilityCeiling {
            governing_field: RelayerSettingsField::MaxGlobalWindowUnits,
            requested_units: params.requested_units,
            ceiling_units: params.ceilings.max_global_window_units(),
        });
    }

    let identity_entry = state
        .per_identity_windows
        .get(&key)
        .copied()
        .filter(|entry| {
            params
                .now_unix_seconds
                .saturating_sub(entry.window_start_unix_seconds)
                < window_secs
        })
        .unwrap_or(RelayerIdentityWindowAccounting {
            window_start_unix_seconds: params.now_unix_seconds,
            units_spent: 0,
            intents_submitted: 0,
        });

    let next_id_units = identity_entry
        .units_spent
        .checked_add(params.requested_units);
    if next_id_units.is_none_or(|total| total > params.ceilings.max_per_identity_window_units()) {
        return Err(AccountingReservationRefusal::LiabilityCeiling {
            governing_field: RelayerSettingsField::MaxPerIdentityWindowUnits,
            requested_units: params.requested_units,
            ceiling_units: params.ceilings.max_per_identity_window_units(),
        });
    }

    let next_id_intents = identity_entry.intents_submitted.checked_add(1_u32);
    if next_id_intents
        .is_none_or(|count| count > params.ceilings.max_intents_per_identity_per_window())
    {
        return Err(AccountingReservationRefusal::LiabilityCeiling {
            governing_field: RelayerSettingsField::MaxIntentsPerIdentityPerWindow,
            requested_units: params.requested_units,
            ceiling_units: u64::from(params.ceilings.max_intents_per_identity_per_window()),
        });
    }

    state.provisional_reservations.insert(
        params.deduplication_key.clone(),
        RelayerProvisionalReservation {
            reserved_units: params.requested_units,
            committed: false,
        },
    );
    drop(state);

    Ok(PreDispatchAccountingGuard::new(
        accounting,
        params.deduplication_key.clone(),
    ))
}

/// Parameters for committing monotonic `IntentNonce` floor and checked `LC-10` window counters after dispatch.
pub(super) struct CommitProvisionalParams<'a> {
    pub(super) chain_id: Caip2ChainId,
    pub(super) acting_identity: PrincipalId,
    pub(super) intent_nonce: IntentNonce,
    pub(super) deduplication_key: &'a SubmissionDeduplicationKey,
    pub(super) consumed_units: u64,
    pub(super) now_unix_seconds: u64,
    pub(super) window_secs: u64,
}

/// Synchronously commits the monotonic `IntentNonce` floor and checked `LC-10` window counters after a successful dispatch.
pub(super) fn commit_provisional_accounting(
    accounting: &Mutex<RelayerAccountingState>,
    params: CommitProvisionalParams<'_>,
) {
    let mut state = lock_state(accounting);
    let key = (params.chain_id, params.acting_identity);

    let should_advance_nonce = state
        .nonce_floors
        .get(&key)
        .is_none_or(|existing| params.intent_nonce.counter() > existing.counter());
    if should_advance_nonce {
        state.nonce_floors.insert(key.clone(), params.intent_nonce);
    }

    if state.global_window_start_unix_seconds == 0
        || params
            .now_unix_seconds
            .saturating_sub(state.global_window_start_unix_seconds)
            >= params.window_secs
    {
        state.global_window_start_unix_seconds = params.now_unix_seconds;
        state.global_window_units_spent = 0;
    }
    state.global_window_units_spent = state
        .global_window_units_spent
        .saturating_add(params.consumed_units);

    let mut id_entry = state
        .per_identity_windows
        .get(&key)
        .copied()
        .filter(|entry| {
            params
                .now_unix_seconds
                .saturating_sub(entry.window_start_unix_seconds)
                < params.window_secs
        })
        .unwrap_or(RelayerIdentityWindowAccounting {
            window_start_unix_seconds: params.now_unix_seconds,
            units_spent: 0,
            intents_submitted: 0,
        });
    id_entry.units_spent = id_entry.units_spent.saturating_add(params.consumed_units);
    id_entry.intents_submitted = id_entry.intents_submitted.saturating_add(1_u32);
    state.per_identity_windows.insert(key, id_entry);

    if let Some(entry) = state
        .provisional_reservations
        .get_mut(params.deduplication_key)
    {
        entry.reserved_units = params.consumed_units;
        entry.committed = true;
    }
}

/// Synchronously marks or removes a provisional reservation upon `CompensateProvisional` or `FinalizeProvisional`.
pub(super) fn settle_provisional_reservation(
    accounting: &Mutex<RelayerAccountingState>,
    deduplication_key: &SubmissionDeduplicationKey,
) {
    let mut state = lock_state(accounting);
    let _ = state.provisional_reservations.remove(deduplication_key);
}
