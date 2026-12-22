//! Reusable `test-support` builders for [`super::SubmissionPortSubstitute`] control, clock, confirmation-staging, observed-refusal, sponsor-budget, and snapshot structs.

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, build_observed_service_settlement,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::{
    SubmissionDeduplicationKey, SubmissionDeduplicationKeyConstructorParamsOverrides,
    SubmissionMemberDeclaration, SubmissionMemberDeclarationConstructorParamsOverrides,
    build_submission_deduplication_key, build_submission_member_declaration,
};

use super::interface::{
    AdvanceConfirmationTierParams, AdvanceConfirmationTierPayload, AdvanceSubmissionClockParams,
    AdvanceSubmissionClockPayload, ConfirmationTierAdvanced, InspectSubmissionSnapshotParams,
    InspectSubmissionSnapshotPayload, ObservedRefusalRecorded, RecordObservedRefusalParams,
    RecordObservedRefusalPayload, SetSponsorBudgetParams, SetSponsorBudgetPayload,
    SponsorBudgetUpdated, SubmissionClockAdvanced, SubmissionConfirmationMode,
    SubmissionPortSubstituteSnapshot, SubmissionStateTransitioned, SubmissionSubstituteState,
    TransitionSubmissionStateParams, TransitionSubmissionStatePayload,
};
use super::mock::DEFAULT_INITIAL_UNIX_MILLIS;

const DEFAULT_CLOCK_DELTA_MILLIS: u64 = 5_000;

/// Optional field overrides for [`build_transition_submission_state_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransitionSubmissionStateParamsOverrides {
    /// Optional replacement target [`SubmissionSubstituteState`].
    pub target_state: Option<SubmissionSubstituteState>,
}

/// Builds valid [`TransitionSubmissionStateParams`].
#[must_use]
pub const fn build_transition_submission_state_params(
    overrides: TransitionSubmissionStateParamsOverrides,
) -> TransitionSubmissionStateParams {
    TransitionSubmissionStateParams {
        target_state: match overrides.target_state {
            Some(state) => state,
            None => SubmissionSubstituteState::Healthy,
        },
    }
}

/// Fieldless overrides struct for [`build_transition_submission_state_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TransitionSubmissionStatePayloadOverrides;

/// Builds valid [`TransitionSubmissionStatePayload`].
#[must_use]
pub const fn build_transition_submission_state_payload(
    _overrides: TransitionSubmissionStatePayloadOverrides,
) -> TransitionSubmissionStatePayload {
    TransitionSubmissionStatePayload
}

/// Optional field overrides for [`build_submission_state_transitioned`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionStateTransitionedOverrides {
    /// Optional replacement `previous_state`.
    pub previous_state: Option<SubmissionSubstituteState>,
    /// Optional replacement `active_state`.
    pub active_state: Option<SubmissionSubstituteState>,
}

/// Builds valid [`SubmissionStateTransitioned`].
#[must_use]
pub const fn build_submission_state_transitioned(
    overrides: SubmissionStateTransitionedOverrides,
) -> SubmissionStateTransitioned {
    SubmissionStateTransitioned {
        previous_state: match overrides.previous_state {
            Some(state) => state,
            None => SubmissionSubstituteState::Healthy,
        },
        active_state: match overrides.active_state {
            Some(state) => state,
            None => SubmissionSubstituteState::PreEffectUnavailable,
        },
    }
}

/// Optional field overrides for [`build_advance_submission_clock_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvanceSubmissionClockParamsOverrides {
    /// Optional replacement `delta_millis`.
    pub delta_millis: Option<u64>,
}

/// Builds valid [`AdvanceSubmissionClockParams`].
#[must_use]
pub const fn build_advance_submission_clock_params(
    overrides: AdvanceSubmissionClockParamsOverrides,
) -> AdvanceSubmissionClockParams {
    AdvanceSubmissionClockParams {
        delta_millis: match overrides.delta_millis {
            Some(delta) => delta,
            None => DEFAULT_CLOCK_DELTA_MILLIS,
        },
    }
}

/// Fieldless overrides struct for [`build_advance_submission_clock_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvanceSubmissionClockPayloadOverrides;

/// Builds valid [`AdvanceSubmissionClockPayload`].
#[must_use]
pub const fn build_advance_submission_clock_payload(
    _overrides: AdvanceSubmissionClockPayloadOverrides,
) -> AdvanceSubmissionClockPayload {
    AdvanceSubmissionClockPayload
}

/// Optional field overrides for [`build_submission_clock_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SubmissionClockAdvancedOverrides {
    /// Optional replacement `previous_unix_millis`.
    pub previous_unix_millis: Option<u64>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
}

/// Builds valid [`SubmissionClockAdvanced`].
#[must_use]
pub const fn build_submission_clock_advanced(
    overrides: SubmissionClockAdvancedOverrides,
) -> SubmissionClockAdvanced {
    let previous = match overrides.previous_unix_millis {
        Some(ts) => ts,
        None => DEFAULT_INITIAL_UNIX_MILLIS,
    };
    SubmissionClockAdvanced {
        previous_unix_millis: previous,
        current_unix_millis: match overrides.current_unix_millis {
            Some(ts) => ts,
            None => previous.saturating_add(DEFAULT_CLOCK_DELTA_MILLIS),
        },
    }
}

/// Optional field overrides for [`build_advance_confirmation_tier_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvanceConfirmationTierParamsOverrides {
    /// Optional replacement target [`SettlementTierIdentifier`].
    pub target_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`AdvanceConfirmationTierParams`].
#[must_use]
pub const fn build_advance_confirmation_tier_params(
    overrides: AdvanceConfirmationTierParamsOverrides,
) -> AdvanceConfirmationTierParams {
    AdvanceConfirmationTierParams {
        target_tier: match overrides.target_tier {
            Some(tier) => tier,
            None => SettlementTierIdentifier::Soft,
        },
    }
}

/// Optional field overrides for [`build_advance_confirmation_tier_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvanceConfirmationTierPayloadOverrides {
    /// Optional replacement explicit-`IntentNonce` [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
}

/// Builds valid [`AdvanceConfirmationTierPayload`].
#[must_use]
pub fn build_advance_confirmation_tier_payload(
    overrides: AdvanceConfirmationTierPayloadOverrides,
) -> AdvanceConfirmationTierPayload {
    AdvanceConfirmationTierPayload {
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_confirmation_tier_advanced`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConfirmationTierAdvancedOverrides {
    /// Optional replacement `previous_tier` (`Some(None)` clears it).
    pub previous_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement `observed_tier`.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `confirmed_at_unix_millis`.
    pub confirmed_at_unix_millis: Option<u64>,
}

/// Builds valid [`ConfirmationTierAdvanced`].
#[must_use]
pub const fn build_confirmation_tier_advanced(
    overrides: ConfirmationTierAdvancedOverrides,
) -> ConfirmationTierAdvanced {
    ConfirmationTierAdvanced {
        previous_tier: match overrides.previous_tier {
            Some(prev) => prev,
            None => None,
        },
        observed_tier: match overrides.observed_tier {
            Some(tier) => tier,
            None => SettlementTierIdentifier::Soft,
        },
        confirmed_at_unix_millis: match overrides.confirmed_at_unix_millis {
            Some(ts) => ts,
            None => DEFAULT_INITIAL_UNIX_MILLIS,
        },
    }
}

/// Optional field overrides for [`build_record_observed_refusal_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordObservedRefusalParamsOverrides {
    /// Optional replacement data-only [`ObservedServiceSettlement`].
    pub observation: Option<ObservedServiceSettlement>,
}

/// Builds valid [`RecordObservedRefusalParams`].
#[must_use]
pub fn build_record_observed_refusal_params(
    overrides: RecordObservedRefusalParamsOverrides,
) -> RecordObservedRefusalParams {
    RecordObservedRefusalParams {
        observation: overrides.observation.unwrap_or_else(|| {
            build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_record_observed_refusal_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RecordObservedRefusalPayloadOverrides {
    /// Optional replacement explicit-`IntentNonce` [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
}

/// Builds valid [`RecordObservedRefusalPayload`].
#[must_use]
pub fn build_record_observed_refusal_payload(
    overrides: RecordObservedRefusalPayloadOverrides,
) -> RecordObservedRefusalPayload {
    RecordObservedRefusalPayload {
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_observed_refusal_recorded`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedRefusalRecordedOverrides {
    /// Optional replacement explicit-`IntentNonce` [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement [`ObservedSettlementFactKind`].
    pub fact_kind: Option<ObservedSettlementFactKind>,
}

/// Builds valid [`ObservedRefusalRecorded`].
#[must_use]
pub fn build_observed_refusal_recorded(
    overrides: ObservedRefusalRecordedOverrides,
) -> ObservedRefusalRecorded {
    ObservedRefusalRecorded {
        deduplication_key: overrides.deduplication_key.unwrap_or_else(|| {
            build_submission_deduplication_key(
                SubmissionDeduplicationKeyConstructorParamsOverrides::default(),
            )
        }),
        fact_kind: overrides
            .fact_kind
            .unwrap_or(ObservedSettlementFactKind::NoEffectObserved),
    }
}

/// Optional field overrides for [`build_set_sponsor_budget_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SetSponsorBudgetParamsOverrides {
    /// Optional replacement `remaining_units`.
    pub remaining_units: Option<u64>,
}

/// Builds valid [`SetSponsorBudgetParams`].
#[must_use]
pub const fn build_set_sponsor_budget_params(
    overrides: SetSponsorBudgetParamsOverrides,
) -> SetSponsorBudgetParams {
    SetSponsorBudgetParams {
        remaining_units: match overrides.remaining_units {
            Some(units) => units,
            None => 0,
        },
    }
}

/// Fieldless overrides struct for [`build_set_sponsor_budget_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SetSponsorBudgetPayloadOverrides;

/// Builds valid [`SetSponsorBudgetPayload`].
#[must_use]
pub const fn build_set_sponsor_budget_payload(
    _overrides: SetSponsorBudgetPayloadOverrides,
) -> SetSponsorBudgetPayload {
    SetSponsorBudgetPayload
}

/// Optional field overrides for [`build_sponsor_budget_updated`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SponsorBudgetUpdatedOverrides {
    /// Optional replacement `previous_units`.
    pub previous_units: Option<u64>,
    /// Optional replacement `remaining_units`.
    pub remaining_units: Option<u64>,
}

/// Builds valid [`SponsorBudgetUpdated`].
#[must_use]
pub const fn build_sponsor_budget_updated(
    overrides: SponsorBudgetUpdatedOverrides,
) -> SponsorBudgetUpdated {
    SponsorBudgetUpdated {
        previous_units: match overrides.previous_units {
            Some(units) => units,
            None => 1_000,
        },
        remaining_units: match overrides.remaining_units {
            Some(units) => units,
            None => 500,
        },
    }
}

/// Fieldless overrides struct for [`build_inspect_submission_snapshot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InspectSubmissionSnapshotParamsOverrides;

/// Builds valid [`InspectSubmissionSnapshotParams`].
#[must_use]
pub const fn build_inspect_submission_snapshot_params(
    _overrides: InspectSubmissionSnapshotParamsOverrides,
) -> InspectSubmissionSnapshotParams {
    InspectSubmissionSnapshotParams
}

/// Fieldless overrides struct for [`build_inspect_submission_snapshot_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InspectSubmissionSnapshotPayloadOverrides;

/// Builds valid [`InspectSubmissionSnapshotPayload`].
#[must_use]
pub const fn build_inspect_submission_snapshot_payload(
    _overrides: InspectSubmissionSnapshotPayloadOverrides,
) -> InspectSubmissionSnapshotPayload {
    InspectSubmissionSnapshotPayload
}

/// Optional field overrides for [`build_submission_port_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionPortSubstituteSnapshotOverrides {
    /// Optional replacement [`SubmissionMemberDeclaration`].
    pub declaration: Option<SubmissionMemberDeclaration>,
    /// Optional replacement `active_state`.
    pub active_state: Option<SubmissionSubstituteState>,
    /// Optional replacement `confirmation_mode`.
    pub confirmation_mode: Option<SubmissionConfirmationMode>,
    /// Optional replacement `current_unix_millis`.
    pub current_unix_millis: Option<u64>,
    /// Optional replacement `remaining_sponsor_budget_units`.
    pub remaining_sponsor_budget_units: Option<u64>,
    /// Optional replacement `submission_count`.
    pub submission_count: Option<usize>,
    /// Optional replacement `confirmed_submission_count`.
    pub confirmed_submission_count: Option<usize>,
    /// Optional replacement `pending_submission_count`.
    pub pending_submission_count: Option<usize>,
    /// Optional replacement `observed_refusal_count`.
    pub observed_refusal_count: Option<usize>,
    /// Optional replacement `consumed_nonce_count`.
    pub consumed_nonce_count: Option<usize>,
}

/// Builds valid [`SubmissionPortSubstituteSnapshot`].
#[must_use]
pub fn build_submission_port_substitute_snapshot(
    overrides: SubmissionPortSubstituteSnapshotOverrides,
) -> SubmissionPortSubstituteSnapshot {
    SubmissionPortSubstituteSnapshot {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        active_state: overrides
            .active_state
            .unwrap_or(SubmissionSubstituteState::Healthy),
        confirmation_mode: overrides
            .confirmation_mode
            .unwrap_or(SubmissionConfirmationMode::ImmediateAtRequestedTier),
        current_unix_millis: overrides
            .current_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        remaining_sponsor_budget_units: overrides.remaining_sponsor_budget_units.unwrap_or(0),
        submission_count: overrides.submission_count.unwrap_or(0),
        confirmed_submission_count: overrides.confirmed_submission_count.unwrap_or(0),
        pending_submission_count: overrides.pending_submission_count.unwrap_or(0),
        observed_refusal_count: overrides.observed_refusal_count.unwrap_or(0),
        consumed_nonce_count: overrides.consumed_nonce_count.unwrap_or(0),
    }
}
