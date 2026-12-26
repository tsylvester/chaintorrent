//! Stateful in-memory [`SubmissionPortSubstitute`], constructor parameters, control/confirmation/refusal/budget/snapshot structs, and internal mutex-guarded storage types for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedSettlementFactKind,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalId, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, IntentNonce};

use crate::declaration::{
    SubmissionDeduplicationKey, SubmissionFinalityMode, SubmissionMemberDeclaration,
    SubmissionReceiptFormDescriptor, SubmissionSettlementStatus,
};

use super::interface_identifiers_and_errors::{
    SubmissionConfirmationMode, SubmissionSubstituteState,
};

pub(super) type AccountScopeKey = (Caip2ChainId, PrincipalId);

pub(super) struct StoredSubmissionRecord {
    pub(super) form_descriptor: SubmissionReceiptFormDescriptor,
    pub(super) finality_mode: SubmissionFinalityMode,
    pub(super) settlement_status: SubmissionSettlementStatus,
    pub(super) settlement_tier: SettlementTierIdentifier,
    pub(super) observed_tier: Option<SettlementTierIdentifier>,
    pub(super) tx_or_operation_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) submitted_at_unix_millis: u64,
    pub(super) settled_at_unix_millis: u64,
    pub(super) sponsorship_units_consumed: u64,
}

pub(super) enum StoredSubmissionEntry {
    Positive(Box<StoredSubmissionRecord>),
    ObservedRefusal(Box<ObservedServiceSettlement>),
}

pub(super) struct SubstituteState {
    pub(super) submissions: BTreeMap<SubmissionDeduplicationKey, StoredSubmissionEntry>,
    pub(super) consumed_nonces:
        BTreeMap<AccountScopeKey, BTreeMap<IntentNonce, SubmissionDeduplicationKey>>,
    pub(super) highest_consumed_nonce: BTreeMap<AccountScopeKey, IntentNonce>,
    pub(super) grantee_spent_units: BTreeMap<AccountScopeKey, u64>,
    pub(super) active_state: SubmissionSubstituteState,
    pub(super) confirmation_mode: SubmissionConfirmationMode,
    pub(super) current_unix_millis: NonZeroU64,
    pub(super) remaining_sponsor_budget_units: u64,
}

/// Constructor parameters for [`SubmissionPortSubstitute::try_new`] validating initial virtual clock and funding-mode sponsorship invariants (`LC-13`, `LC07`, `RO-01`, `RO-02`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionPortSubstituteConstructorParams {
    /// Validated submission member capability, funding, operation, confirmation, and version declaration.
    pub declaration: SubmissionMemberDeclaration,
    /// Initial explicit outer-edge refusal, deadline, ambiguous-broadcast, pool-depletion, revert, or healthy state.
    pub initial_state: SubmissionSubstituteState,
    /// Initial chain confirmation progression mode (`ImmediateAtRequestedTier` vs `PendingUntilAdvanced`).
    pub confirmation_mode: SubmissionConfirmationMode,
    /// Initial virtual-clock Unix timestamp in milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub initial_unix_millis: u64,
    /// Initial remaining sponsor pool budget (`0` on `SelfFunded`; `<= MAX_SPONSOR_UNITS` on `Sponsored`).
    pub initial_sponsor_budget_units: u64,
    /// Per-submission sponsorship cost (`0` on `SelfFunded`; `MIN_SPONSOR_UNITS..=declaration.max_sponsor_units()` on `Sponsored`).
    pub units_per_sponsored_submission: u64,
    /// When `true`, refuses any `IntentNonce` with `counter <= highest_consumed_nonce.counter()` per `(chain_id, acting_identity)`.
    pub enforce_monotonic_nonce_floor: bool,
}

/// Stateful, virtual-clock-driven in-memory [`crate::port::ISubmissionPort`] substitute simulating explicit-`IntentNonce` replay refusal, sponsorship budget/quota exhaustion, `0-RTT`-rejecting TLS checks, provisional lifecycle hooks, and staged chain confirmation (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-03`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v2, RO-02@v2, XA-11@v2, X33@v2, BRANCH-SETUP-VALID, BRANCH-CONTROL-TRANSITION-STATE, BRANCH-CONTROL-CLOCK-ADVANCE, BRANCH-CONTROL-INSPECT-SNAPSHOT
/// // Contract: SubmissionPortSubstitute initializes via try_new, transitions states, advances its virtual clock deterministically, and projects a secret-free snapshot.
/// // Arrange: valid SelfFunded SubmissionPortSubstituteConstructorParams at timestamp 1_700_000_000_000.
/// // Act: construct the substitute, transition to PreEffectUnavailable, advance the clock by 500ms, and inspect its snapshot.
/// // Assert: snapshot reports PreEffectUnavailable, advanced timestamp 1_700_000_000_500, zero submissions, and zero sponsor budget.
/// use submission_port::port_substitute::{
///     AdvanceSubmissionClockParams, AdvanceSubmissionClockPayload,
///     InspectSubmissionSnapshotParams, InspectSubmissionSnapshotPayload, SubmissionPortSubstitute,
///     SubmissionPortSubstituteConstructorParamsOverrides, SubmissionSubstituteState,
///     TransitionSubmissionStateParams, TransitionSubmissionStatePayload,
///     build_submission_port_substitute_constructor_params,
/// };
///
/// // Arrange
/// let params = build_submission_port_substitute_constructor_params(
///     SubmissionPortSubstituteConstructorParamsOverrides {
///         initial_unix_millis: Some(1_700_000_000_000),
///         ..Default::default()
///     },
/// );
///
/// // Act
/// let sub = SubmissionPortSubstitute::try_new(params)?;
/// let _ = sub.transition_service_state(
///     TransitionSubmissionStateParams {
///         target_state: SubmissionSubstituteState::PreEffectUnavailable,
///     },
///     TransitionSubmissionStatePayload,
/// );
/// let _ = sub.advance_virtual_clock(
///     AdvanceSubmissionClockParams { delta_millis: 500 },
///     AdvanceSubmissionClockPayload,
/// )?;
/// let snap = sub.inspect_snapshot(
///     InspectSubmissionSnapshotParams,
///     InspectSubmissionSnapshotPayload,
/// );
///
/// // Assert
/// assert_eq!(snap.active_state, SubmissionSubstituteState::PreEffectUnavailable);
/// assert_eq!(snap.current_unix_millis, 1_700_000_000_500);
/// assert_eq!(snap.submission_count, 0);
/// assert_eq!(snap.remaining_sponsor_budget_units, 0);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct SubmissionPortSubstitute {
    pub(super) declaration: SubmissionMemberDeclaration,
    pub(super) units_per_sponsored_submission: u64,
    pub(super) enforce_monotonic_nonce_floor: bool,
    pub(super) shared_state: Arc<Mutex<SubstituteState>>,
}

/// Control parameters for [`SubmissionPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionSubmissionStateParams {
    /// Target [`SubmissionSubstituteState`] active for subsequent port invocations.
    pub target_state: SubmissionSubstituteState,
}

/// Fieldless invocation payload for [`SubmissionPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransitionSubmissionStatePayload;

/// Outcome returned by [`SubmissionPortSubstitute::transition_service_state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionStateTransitioned {
    /// Active [`SubmissionSubstituteState`] prior to the transition.
    pub previous_state: SubmissionSubstituteState,
    /// Newly active [`SubmissionSubstituteState`] after the transition.
    pub active_state: SubmissionSubstituteState,
}

/// Control parameters for [`SubmissionPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSubmissionClockParams {
    /// Virtual-clock advance delta in Unix milliseconds.
    pub delta_millis: u64,
}

/// Fieldless invocation payload for [`SubmissionPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceSubmissionClockPayload;

/// Outcome returned by [`SubmissionPortSubstitute::advance_virtual_clock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubmissionClockAdvanced {
    /// Virtual-clock Unix timestamp in milliseconds before advancing.
    pub previous_unix_millis: u64,
    /// Virtual-clock Unix timestamp in milliseconds after advancing.
    pub current_unix_millis: u64,
}

/// Control parameters for [`SubmissionPortSubstitute::advance_confirmation_tier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceConfirmationTierParams {
    /// Target non-regressing [`SettlementTierIdentifier`] supported by the member declaration.
    pub target_tier: SettlementTierIdentifier,
}

/// Invocation payload for [`SubmissionPortSubstitute::advance_confirmation_tier`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdvanceConfirmationTierPayload {
    /// Signature-byte-independent `X33` explicit-`IntentNonce` deduplication key identifying the submission.
    pub deduplication_key: SubmissionDeduplicationKey,
}

/// Outcome returned by [`SubmissionPortSubstitute::advance_confirmation_tier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfirmationTierAdvanced {
    /// Previously observed confirmation tier, or `None` when advancing out of pending broadcast.
    pub previous_tier: Option<SettlementTierIdentifier>,
    /// Newly observed confirmation tier.
    pub observed_tier: SettlementTierIdentifier,
    /// Virtual-clock Unix timestamp in milliseconds at confirmation.
    pub confirmed_at_unix_millis: u64,
}

/// Control parameters for [`SubmissionPortSubstitute::record_observed_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordObservedRefusalParams {
    /// Strictly data-only outside-service negative settlement observation (`XA-03`).
    pub observation: ObservedServiceSettlement,
}

/// Invocation payload for [`SubmissionPortSubstitute::record_observed_refusal`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordObservedRefusalPayload {
    /// Signature-byte-independent `X33` explicit-`IntentNonce` deduplication key associated with the observed refusal.
    pub deduplication_key: SubmissionDeduplicationKey,
}

/// Outcome returned by [`SubmissionPortSubstitute::record_observed_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedRefusalRecorded {
    /// Signature-byte-independent `X33` explicit-`IntentNonce` deduplication key recorded as an observed refusal.
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Closed [`ObservedSettlementFactKind`] recorded in the observation.
    pub fact_kind: ObservedSettlementFactKind,
}

/// Control parameters for [`SubmissionPortSubstitute::set_remaining_sponsor_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetSponsorBudgetParams {
    /// Replacement remaining sponsor pool units (`0` on `SelfFunded`; `<= MAX_SPONSOR_UNITS` on `Sponsored`).
    pub remaining_units: u64,
}

/// Fieldless invocation payload for [`SubmissionPortSubstitute::set_remaining_sponsor_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SetSponsorBudgetPayload;

/// Outcome returned by [`SubmissionPortSubstitute::set_remaining_sponsor_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SponsorBudgetUpdated {
    /// Remaining sponsor pool units before the update.
    pub previous_units: u64,
    /// Replacement remaining sponsor pool units after the update.
    pub remaining_units: u64,
}

/// Fieldless control parameters for [`SubmissionPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSubmissionSnapshotParams;

/// Fieldless invocation payload for [`SubmissionPortSubstitute::inspect_snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InspectSubmissionSnapshotPayload;

/// Secret-free diagnostic snapshot projected by [`SubmissionPortSubstitute::inspect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionPortSubstituteSnapshot {
    /// Submission member capability declaration bound to the substitute.
    pub declaration: SubmissionMemberDeclaration,
    /// Current active [`SubmissionSubstituteState`].
    pub active_state: SubmissionSubstituteState,
    /// Current [`SubmissionConfirmationMode`].
    pub confirmation_mode: SubmissionConfirmationMode,
    /// Current virtual-clock Unix timestamp in milliseconds.
    pub current_unix_millis: u64,
    /// Current remaining sponsor pool budget units.
    pub remaining_sponsor_budget_units: u64,
    /// Total entries stored in the submissions table (positive plus observed refusals).
    pub submission_count: usize,
    /// Count of positive submission entries whose `observed_tier` is `Some(_)`.
    pub confirmed_submission_count: usize,
    /// Count of positive submission entries whose `observed_tier` is `None`.
    pub pending_submission_count: usize,
    /// Count of recorded data-only `ObservedServiceSettlement` refusal entries.
    pub observed_refusal_count: usize,
    /// Total consumed explicit `IntentNonce` entries across all `(chain_id, acting_identity)` scopes.
    pub consumed_nonce_count: usize,
}
