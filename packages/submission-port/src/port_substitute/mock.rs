//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed function mock [`mock_run_submission_port_contract`] for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use crate::declaration::{
    MIN_SPONSOR_UNITS, SubmissionFundingMode, SubmissionMemberDeclaration,
    SubmissionMemberDeclarationConstructorParamsOverrides, build_submission_member_declaration,
};

use super::interface::{
    SubmissionConfirmationMode, SubmissionPortSubstitute,
    SubmissionPortSubstituteConstructorParams, SubmissionSubstituteState,
    SubmissionSubstituteSubjectFactory, SubmissionSubstituteSubjectFactoryConstructorParams,
};
use super::interface_substitute::SubstituteState;

pub use super::mock_contract::{
    AdvancePortContractClockParamsOverrides, AdvancePortContractClockPayloadOverrides,
    AdvancePortContractConfirmationParamsOverrides,
    AdvancePortContractConfirmationPayloadOverrides,
    PrepareSubmissionContractSubjectParamsOverrides,
    PrepareSubmissionContractSubjectPayloadOverrides,
    PreparedSubmissionPortContractSubjectOverrides, SubmissionPortContractReportOverrides,
    SubmissionPortContractRunnerDepsOverrides, SubmissionPortContractRunnerParamsOverrides,
    SubmissionPortContractRunnerPayloadOverrides, build_advance_port_contract_clock_params,
    build_advance_port_contract_clock_payload, build_advance_port_contract_confirmation_params,
    build_advance_port_contract_confirmation_payload,
    build_prepare_submission_contract_subject_params,
    build_prepare_submission_contract_subject_payload,
    build_prepared_submission_port_contract_subject, build_submission_port_contract_report,
    build_submission_port_contract_runner_deps, build_submission_port_contract_runner_params,
    build_submission_port_contract_runner_payload, mock_run_submission_port_contract,
};
pub use super::mock_control::{
    AdvanceConfirmationTierParamsOverrides, AdvanceConfirmationTierPayloadOverrides,
    AdvanceSubmissionClockParamsOverrides, AdvanceSubmissionClockPayloadOverrides,
    ConfirmationTierAdvancedOverrides, InspectSubmissionSnapshotParamsOverrides,
    InspectSubmissionSnapshotPayloadOverrides, ObservedRefusalRecordedOverrides,
    RecordObservedRefusalParamsOverrides, RecordObservedRefusalPayloadOverrides,
    SetSponsorBudgetParamsOverrides, SetSponsorBudgetPayloadOverrides,
    SponsorBudgetUpdatedOverrides, SubmissionClockAdvancedOverrides,
    SubmissionPortSubstituteSnapshotOverrides, SubmissionStateTransitionedOverrides,
    TransitionSubmissionStateParamsOverrides, TransitionSubmissionStatePayloadOverrides,
    build_advance_confirmation_tier_params, build_advance_confirmation_tier_payload,
    build_advance_submission_clock_params, build_advance_submission_clock_payload,
    build_confirmation_tier_advanced, build_inspect_submission_snapshot_params,
    build_inspect_submission_snapshot_payload, build_observed_refusal_recorded,
    build_record_observed_refusal_params, build_record_observed_refusal_payload,
    build_set_sponsor_budget_params, build_set_sponsor_budget_payload,
    build_sponsor_budget_updated, build_submission_clock_advanced,
    build_submission_port_substitute_snapshot, build_submission_state_transitioned,
    build_transition_submission_state_params, build_transition_submission_state_payload,
};

pub(super) const DEFAULT_INITIAL_UNIX_MILLIS: u64 = 1_700_000_000_000;
const DEFAULT_SPONSOR_COST_UNITS: u64 = MIN_SPONSOR_UNITS;

fn default_budget_and_cost(declaration: &SubmissionMemberDeclaration) -> (u64, u64) {
    match declaration.funding_mode() {
        SubmissionFundingMode::SelfFunded => (0, 0),
        SubmissionFundingMode::Sponsored => {
            let max_units = declaration.max_sponsor_units();
            let cost = DEFAULT_SPONSOR_COST_UNITS
                .min(max_units)
                .max(MIN_SPONSOR_UNITS);
            (max_units, cost)
        }
    }
}

/// Optional field overrides for [`build_submission_port_substitute_constructor_params`] and [`build_submission_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionPortSubstituteConstructorParamsOverrides {
    /// Optional replacement [`SubmissionMemberDeclaration`].
    pub declaration: Option<SubmissionMemberDeclaration>,
    /// Optional replacement initial [`SubmissionSubstituteState`].
    pub initial_state: Option<SubmissionSubstituteState>,
    /// Optional replacement initial [`SubmissionConfirmationMode`].
    pub confirmation_mode: Option<SubmissionConfirmationMode>,
    /// Optional replacement `initial_unix_millis`.
    pub initial_unix_millis: Option<u64>,
    /// Optional replacement `initial_sponsor_budget_units`.
    pub initial_sponsor_budget_units: Option<u64>,
    /// Optional replacement `units_per_sponsored_submission`.
    pub units_per_sponsored_submission: Option<u64>,
    /// Optional replacement `enforce_monotonic_nonce_floor`.
    pub enforce_monotonic_nonce_floor: Option<bool>,
}

/// Builds valid [`SubmissionPortSubstituteConstructorParams`] aligned with `declaration.funding_mode()`.
#[must_use]
pub fn build_submission_port_substitute_constructor_params(
    overrides: SubmissionPortSubstituteConstructorParamsOverrides,
) -> SubmissionPortSubstituteConstructorParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_submission_member_declaration(
            SubmissionMemberDeclarationConstructorParamsOverrides::default(),
        )
    });
    let (default_budget, default_cost) = default_budget_and_cost(&declaration);
    SubmissionPortSubstituteConstructorParams {
        declaration,
        initial_state: overrides
            .initial_state
            .unwrap_or(SubmissionSubstituteState::Healthy),
        confirmation_mode: overrides
            .confirmation_mode
            .unwrap_or(SubmissionConfirmationMode::ImmediateAtRequestedTier),
        initial_unix_millis: overrides
            .initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        initial_sponsor_budget_units: overrides
            .initial_sponsor_budget_units
            .unwrap_or(default_budget),
        units_per_sponsored_submission: overrides
            .units_per_sponsored_submission
            .unwrap_or(default_cost),
        enforce_monotonic_nonce_floor: overrides.enforce_monotonic_nonce_floor.unwrap_or(true),
    }
}

/// Builds a real stateful [`SubmissionPortSubstitute`] via [`SubmissionPortSubstitute::try_new`].
#[must_use]
pub fn build_submission_port_substitute(
    overrides: SubmissionPortSubstituteConstructorParamsOverrides,
) -> SubmissionPortSubstitute {
    let params = build_submission_port_substitute_constructor_params(overrides);
    match SubmissionPortSubstitute::try_new(params) {
        Ok(substitute) => substitute,
        Err(_) => {
            let declaration = build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides::default(),
            );
            SubmissionPortSubstitute {
                declaration,
                units_per_sponsored_submission: 0,
                enforce_monotonic_nonce_floor: true,
                shared_state: Arc::new(Mutex::new(SubstituteState {
                    submissions: BTreeMap::new(),
                    consumed_nonces: BTreeMap::new(),
                    highest_consumed_nonce: BTreeMap::new(),
                    grantee_spent_units: BTreeMap::new(),
                    active_state: SubmissionSubstituteState::Healthy,
                    confirmation_mode: SubmissionConfirmationMode::ImmediateAtRequestedTier,
                    current_unix_millis: NonZeroU64::MIN
                        .saturating_add(DEFAULT_INITIAL_UNIX_MILLIS.saturating_sub(1)),
                    remaining_sponsor_budget_units: 0,
                })),
            }
        }
    }
}

/// Optional field overrides for [`build_submission_substitute_subject_factory_constructor_params`] and [`build_submission_substitute_subject_factory`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
    /// Optional replacement [`SubmissionMemberDeclaration`].
    pub declaration: Option<SubmissionMemberDeclaration>,
    /// Optional replacement `default_initial_unix_millis`.
    pub default_initial_unix_millis: Option<u64>,
    /// Optional replacement `default_sponsor_budget_units`.
    pub default_sponsor_budget_units: Option<u64>,
    /// Optional replacement `units_per_sponsored_submission`.
    pub units_per_sponsored_submission: Option<u64>,
    /// Optional replacement `enforce_monotonic_nonce_floor`.
    pub enforce_monotonic_nonce_floor: Option<bool>,
}

/// Builds valid [`SubmissionSubstituteSubjectFactoryConstructorParams`] aligned with `declaration.funding_mode()`.
#[must_use]
pub fn build_submission_substitute_subject_factory_constructor_params(
    overrides: SubmissionSubstituteSubjectFactoryConstructorParamsOverrides,
) -> SubmissionSubstituteSubjectFactoryConstructorParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_submission_member_declaration(
            SubmissionMemberDeclarationConstructorParamsOverrides::default(),
        )
    });
    let (default_budget, default_cost) = default_budget_and_cost(&declaration);
    SubmissionSubstituteSubjectFactoryConstructorParams {
        declaration,
        default_initial_unix_millis: overrides
            .default_initial_unix_millis
            .unwrap_or(DEFAULT_INITIAL_UNIX_MILLIS),
        default_sponsor_budget_units: overrides
            .default_sponsor_budget_units
            .unwrap_or(default_budget),
        units_per_sponsored_submission: overrides
            .units_per_sponsored_submission
            .unwrap_or(default_cost),
        enforce_monotonic_nonce_floor: overrides.enforce_monotonic_nonce_floor.unwrap_or(true),
    }
}

/// Builds a real validated [`SubmissionSubstituteSubjectFactory`] via [`SubmissionSubstituteSubjectFactory::try_new`].
#[must_use]
pub fn build_submission_substitute_subject_factory(
    overrides: SubmissionSubstituteSubjectFactoryConstructorParamsOverrides,
) -> SubmissionSubstituteSubjectFactory {
    let params = build_submission_substitute_subject_factory_constructor_params(overrides);
    match SubmissionSubstituteSubjectFactory::try_new(params) {
        Ok(factory) => factory,
        Err(_) => SubmissionSubstituteSubjectFactory {
            declaration: build_submission_member_declaration(
                SubmissionMemberDeclarationConstructorParamsOverrides::default(),
            ),
            default_initial_unix_millis: NonZeroU64::MIN
                .saturating_add(DEFAULT_INITIAL_UNIX_MILLIS.saturating_sub(1)),
            default_sponsor_budget_units: 0,
            units_per_sponsored_submission: 0,
            enforce_monotonic_nonce_floor: true,
        },
    }
}
