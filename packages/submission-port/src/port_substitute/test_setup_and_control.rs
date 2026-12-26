//! Unit tests covering `SubmissionPortSubstitute::try_new`, `SubmissionSubstituteSubjectFactory::try_new`, and control/clock/confirmation/refusal/budget/snapshot methods for [`super::super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    build_observed_service_settlement,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    MAX_SPONSOR_UNITS, MIN_SPONSOR_UNITS, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionIdentifier, SubmissionMemberDeclarationConstructorParamsOverrides,
    SubmissionPlanParametersConstructorParamsOverrides, build_submission_member_declaration,
    build_submission_plan_parameters,
};
use crate::port::{ISubmissionPort, SubmissionPortParams};

use super::super::{
    AdvanceConfirmationTierParams, AdvanceConfirmationTierPayload, AdvanceSubmissionClockParams,
    AdvanceSubmissionClockPayload, ConfirmationTierAdvanced, InspectSubmissionSnapshotParams,
    InspectSubmissionSnapshotPayload, ObservedRefusalRecorded, RecordObservedRefusalParams,
    RecordObservedRefusalPayload, SetSponsorBudgetParams, SetSponsorBudgetPayload,
    SponsorBudgetUpdated, SubmissionClockAdvanced, SubmissionConfirmationMode,
    SubmissionPortSubstitute, SubmissionPortSubstituteConstructorParamsOverrides,
    SubmissionStateTransitioned, SubmissionSubstituteControlError, SubmissionSubstituteSetupError,
    SubmissionSubstituteState, SubmissionSubstituteSubjectFactory,
    SubmissionSubstituteSubjectFactoryConstructorParamsOverrides, TransitionSubmissionStateParams,
    TransitionSubmissionStatePayload, build_submission_port_substitute,
    build_submission_port_substitute_constructor_params,
    build_submission_substitute_subject_factory_constructor_params,
};
use super::fixtures::{
    TEST_INITIAL_UNIX_MILLIS, block_on_test, build_base_intent_and_dedup, build_fresh_payload,
    build_sponsored_declaration, build_valid_tls_profile,
};

/// Covers: LC-13@v2, RO-01@v2, RO-02@v2, LC07@v2, BRANCH-SETUP-ZERO-INITIAL-TIMESTAMP, BRANCH-SETUP-SELF-FUNDED-BUDGET-OR-COST-NONZERO, BRANCH-SETUP-SPONSORED-BUDGET-OR-COST-OUT-OF-BOUNDS, BRANCH-SETUP-VALID
/// Contract: SubmissionPortSubstitute::try_new and SubmissionSubstituteSubjectFactory::try_new refuse zero initial timestamps, nonzero SelfFunded budgets/costs, and out-of-bounds Sponsored budgets/costs, and construct valid instances with expected accessors and initial snapshots.
/// Arrange: invalid and valid constructor params for both SelfFunded and Sponsored declarations.
/// Act: invoke try_new on SubmissionPortSubstitute and SubmissionSubstituteSubjectFactory for each case.
/// Assert: every invalid case returns its exact SubmissionSubstituteSetupError variant; valid cases initialize with exact clock, budget, state, confirmation mode, and empty tables.
#[test]
fn setup_validates_timestamp_and_funding_mode_invariants() -> Result<(), String> {
    // Arrange
    let zero_sub_params = build_submission_port_substitute_constructor_params(
        SubmissionPortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let zero_factory_params = build_submission_substitute_subject_factory_constructor_params(
        SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
            default_initial_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let sf_budget_params = build_submission_port_substitute_constructor_params(
        SubmissionPortSubstituteConstructorParamsOverrides {
            initial_sponsor_budget_units: Some(1),
            ..Default::default()
        },
    );
    let sf_cost_params = build_submission_port_substitute_constructor_params(
        SubmissionPortSubstituteConstructorParamsOverrides {
            units_per_sponsored_submission: Some(1),
            ..Default::default()
        },
    );
    let sponsored_decl = build_sponsored_declaration(
        SubmissionIdentifier::Paymaster,
        SubmissionFinalityMode::Terminal,
    );
    let sp_budget_high = build_submission_port_substitute_constructor_params(
        SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(sponsored_decl.clone()),
            initial_sponsor_budget_units: Some(MAX_SPONSOR_UNITS.saturating_add(1)),
            ..Default::default()
        },
    );
    let sp_cost_zero = build_submission_port_substitute_constructor_params(
        SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(sponsored_decl.clone()),
            units_per_sponsored_submission: Some(0),
            ..Default::default()
        },
    );
    let sp_cost_high = build_submission_substitute_subject_factory_constructor_params(
        SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
            declaration: Some(sponsored_decl.clone()),
            units_per_sponsored_submission: Some(
                sponsored_decl.max_sponsor_units().saturating_add(1),
            ),
            ..Default::default()
        },
    );
    let valid_sp_sub = build_submission_port_substitute_constructor_params(
        SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(sponsored_decl.clone()),
            initial_sponsor_budget_units: Some(500),
            units_per_sponsored_submission: Some(100),
            ..Default::default()
        },
    );
    let valid_sp_factory = build_submission_substitute_subject_factory_constructor_params(
        SubmissionSubstituteSubjectFactoryConstructorParamsOverrides {
            declaration: Some(sponsored_decl.clone()),
            default_sponsor_budget_units: Some(500),
            units_per_sponsored_submission: Some(100),
            enforce_monotonic_nonce_floor: Some(false),
            ..Default::default()
        },
    );

    // Act
    let r_zero_sub = SubmissionPortSubstitute::try_new(zero_sub_params);
    let r_zero_fac = SubmissionSubstituteSubjectFactory::try_new(zero_factory_params);
    let r_sf_budget = SubmissionPortSubstitute::try_new(sf_budget_params);
    let r_sf_cost = SubmissionPortSubstitute::try_new(sf_cost_params);
    let r_sp_budget_high = SubmissionPortSubstitute::try_new(sp_budget_high);
    let r_sp_cost_zero = SubmissionPortSubstitute::try_new(sp_cost_zero);
    let r_sp_cost_high = SubmissionSubstituteSubjectFactory::try_new(sp_cost_high);
    let sub = SubmissionPortSubstitute::try_new(valid_sp_sub).map_err(|e| e.to_string())?;
    let factory =
        SubmissionSubstituteSubjectFactory::try_new(valid_sp_factory).map_err(|e| e.to_string())?;
    let snap = sub.inspect_snapshot(
        InspectSubmissionSnapshotParams,
        InspectSubmissionSnapshotPayload,
    );

    // Assert
    assert_eq!(
        r_zero_sub.err(),
        Some(SubmissionSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        r_zero_fac.err(),
        Some(SubmissionSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert_eq!(
        r_sf_budget.err(),
        Some(SubmissionSubstituteSetupError::SelfFundedForbidsSponsorBudget { actual_units: 1 })
    );
    assert_eq!(
        r_sf_cost.err(),
        Some(SubmissionSubstituteSetupError::SponsorCostOutOfBounds {
            funding_mode: SubmissionFundingMode::SelfFunded,
            actual_units: 1,
            min_units: 0,
            max_units: 0,
        })
    );
    assert_eq!(
        r_sp_budget_high.err(),
        Some(
            SubmissionSubstituteSetupError::SponsorBudgetExceedsMaximum {
                actual_units: MAX_SPONSOR_UNITS.saturating_add(1),
                max_units: MAX_SPONSOR_UNITS,
            }
        )
    );
    assert_eq!(
        r_sp_cost_zero.err(),
        Some(SubmissionSubstituteSetupError::SponsorCostOutOfBounds {
            funding_mode: SubmissionFundingMode::Sponsored,
            actual_units: 0,
            min_units: MIN_SPONSOR_UNITS,
            max_units: sponsored_decl.max_sponsor_units(),
        })
    );
    assert_eq!(
        r_sp_cost_high.err(),
        Some(SubmissionSubstituteSetupError::SponsorCostOutOfBounds {
            funding_mode: SubmissionFundingMode::Sponsored,
            actual_units: sponsored_decl.max_sponsor_units().saturating_add(1),
            min_units: MIN_SPONSOR_UNITS,
            max_units: sponsored_decl.max_sponsor_units(),
        })
    );
    assert_eq!(snap.active_state, SubmissionSubstituteState::Healthy);
    assert_eq!(
        snap.confirmation_mode,
        SubmissionConfirmationMode::ImmediateAtRequestedTier
    );
    assert_eq!(snap.current_unix_millis, TEST_INITIAL_UNIX_MILLIS);
    assert_eq!(snap.remaining_sponsor_budget_units, 500);
    assert_eq!(snap.submission_count, 0);
    assert_eq!(factory.declaration(), &sponsored_decl);
    assert_eq!(
        factory.default_initial_unix_millis(),
        TEST_INITIAL_UNIX_MILLIS
    );
    assert_eq!(factory.default_sponsor_budget_units(), 500);
    assert_eq!(factory.units_per_sponsored_submission(), 100);
    assert!(!factory.enforce_monotonic_nonce_floor());
    Ok(())
} // setup_validates_timestamp_and_funding_mode_invariants

/// Covers: LC-13@v2, RO-01@v2, RO-02@v2, LC07@v2, BRANCH-CONTROL-TRANSITION-STATE, BRANCH-CONTROL-CLOCK-OVERFLOW, BRANCH-CONTROL-CLOCK-ADVANCE, BRANCH-CONTROL-SPONSOR-BUDGET-REFUSED, BRANCH-CONTROL-SPONSOR-BUDGET-UPDATED, BRANCH-CONTROL-INSPECT-SNAPSHOT
/// Contract: transition_service_state, advance_virtual_clock, set_remaining_sponsor_budget, and inspect_snapshot enforce checked overflow and funding-mode budget bounds and project accurate metadata counts.
/// Arrange: a SelfFunded substitute and a Sponsored substitute at TEST_INITIAL_UNIX_MILLIS.
/// Act: transition state, attempt overflowing and valid virtual-clock advances, attempt invalid and valid sponsor budget updates, and inspect snapshots.
/// Assert: state transitions record previous/active states, clock overflow fails without mutating current_unix_millis, valid advance increments clock, invalid budgets fail without mutating, valid budget updates remaining_units, and snapshot matches.
#[test]
fn control_state_clock_budget_and_snapshot_methods() -> Result<(), String> {
    // Arrange
    let sf_sub = build_submission_port_substitute(Default::default());
    let sp_sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(build_sponsored_declaration(
                SubmissionIdentifier::Paymaster,
                SubmissionFinalityMode::Terminal,
            )),
            initial_sponsor_budget_units: Some(500),
            units_per_sponsored_submission: Some(100),
            ..Default::default()
        });

    // Act
    let transitioned = sf_sub.transition_service_state(
        TransitionSubmissionStateParams {
            target_state: SubmissionSubstituteState::PreEffectUnavailable,
        },
        TransitionSubmissionStatePayload,
    );
    let clock_overflow = sf_sub.advance_virtual_clock(
        AdvanceSubmissionClockParams {
            delta_millis: u64::MAX,
        },
        AdvanceSubmissionClockPayload,
    );
    let clock_ok = sf_sub
        .advance_virtual_clock(
            AdvanceSubmissionClockParams { delta_millis: 750 },
            AdvanceSubmissionClockPayload,
        )
        .map_err(|e| e.to_string())?;
    let sf_budget_err = sf_sub.set_remaining_sponsor_budget(
        SetSponsorBudgetParams { remaining_units: 1 },
        SetSponsorBudgetPayload,
    );
    let sf_budget_zero = sf_sub
        .set_remaining_sponsor_budget(
            SetSponsorBudgetParams { remaining_units: 0 },
            SetSponsorBudgetPayload,
        )
        .map_err(|e| e.to_string())?;
    let sp_budget_err = sp_sub.set_remaining_sponsor_budget(
        SetSponsorBudgetParams {
            remaining_units: MAX_SPONSOR_UNITS.saturating_add(1),
        },
        SetSponsorBudgetPayload,
    );
    let sp_budget_ok = sp_sub
        .set_remaining_sponsor_budget(
            SetSponsorBudgetParams {
                remaining_units: 250,
            },
            SetSponsorBudgetPayload,
        )
        .map_err(|e| e.to_string())?;
    let sf_snap = sf_sub.inspect_snapshot(
        InspectSubmissionSnapshotParams,
        InspectSubmissionSnapshotPayload,
    );
    let sp_snap = sp_sub.inspect_snapshot(
        InspectSubmissionSnapshotParams,
        InspectSubmissionSnapshotPayload,
    );

    // Assert
    assert_eq!(
        transitioned,
        SubmissionStateTransitioned {
            previous_state: SubmissionSubstituteState::Healthy,
            active_state: SubmissionSubstituteState::PreEffectUnavailable,
        }
    );
    assert_eq!(
        clock_overflow,
        Err(SubmissionSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            delta_millis: u64::MAX,
        })
    );
    assert_eq!(
        clock_ok,
        SubmissionClockAdvanced {
            previous_unix_millis: TEST_INITIAL_UNIX_MILLIS,
            current_unix_millis: TEST_INITIAL_UNIX_MILLIS.saturating_add(750),
        }
    );
    assert_eq!(
        sf_budget_err,
        Err(SubmissionSubstituteControlError::SelfFundedForbidsSponsorBudget { actual_units: 1 })
    );
    assert_eq!(
        sf_budget_zero,
        SponsorBudgetUpdated {
            previous_units: 0,
            remaining_units: 0,
        }
    );
    assert_eq!(
        sp_budget_err,
        Err(
            SubmissionSubstituteControlError::SponsorBudgetExceedsMaximum {
                actual_units: MAX_SPONSOR_UNITS.saturating_add(1),
                max_units: MAX_SPONSOR_UNITS,
            }
        )
    );
    assert_eq!(
        sp_budget_ok,
        SponsorBudgetUpdated {
            previous_units: 500,
            remaining_units: 250,
        }
    );
    assert_eq!(
        sf_snap.active_state,
        SubmissionSubstituteState::PreEffectUnavailable
    );
    assert_eq!(
        sf_snap.current_unix_millis,
        TEST_INITIAL_UNIX_MILLIS.saturating_add(750)
    );
    assert_eq!(sp_snap.remaining_sponsor_budget_units, 250);
    Ok(())
} // control_state_clock_budget_and_snapshot_methods

/// Covers: LC-13@v2, XA-03@v2, X33@v2, BRANCH-CONTROL-CONFIRMATION-TIER-REFUSED, BRANCH-CONTROL-CONFIRMATION-TIER-ADVANCED, BRANCH-CONTROL-RECORD-OBSERVED-REFUSAL-REFUSED, BRANCH-CONTROL-RECORD-OBSERVED-REFUSAL-STORED
/// Contract: advance_confirmation_tier enforces supported tiers, submission presence, immutability of observed refusals, and monotonic tier progression; record_observed_refusal stores refusals on absent or pending keys while refusing positive receipts, duplicate refusals, and backwards timestamps.
/// Arrange: a PendingUntilAdvanced substitute supporting Included/Soft/Hard (not Settled), one submitted pending intent, and one unsubmitted deduplication key.
/// Act: exercise unsupported tier, unknown key, valid monotonic tier advances, tier regression, positive-receipt refusal overwrite, backwards observation timestamp, valid refusal recording, duplicate refusal recording, and advancing confirmation on an observed refusal.
/// Assert: every valid control returns its exact confirmation struct and snapshot counts match; every invalid control returns its exact SubmissionSubstituteControlError variant.
#[test]
fn control_confirmation_staging_and_observed_refusal_rules() -> Result<(), String> {
    // Arrange
    let limited_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            supported_confirmation_tiers: Some(BTreeSet::from([
                SettlementTierIdentifier::Included,
                SettlementTierIdentifier::Soft,
                SettlementTierIdentifier::Hard,
            ])),
            ..Default::default()
        },
    );
    let sub =
        build_submission_port_substitute(SubmissionPortSubstituteConstructorParamsOverrides {
            declaration: Some(limited_decl),
            confirmation_mode: Some(SubmissionConfirmationMode::PendingUntilAdvanced),
            ..Default::default()
        });
    let (intent_a, dedup_a) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 1, 0x66, vec![1])?;
    let (intent_b, dedup_b) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 2, 0x67, vec![2])?;
    let (_intent_c, dedup_c) =
        build_base_intent_and_dedup(IntentActionKind::Grant, 3, 0x68, vec![3])?;
    let plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            minimum_confirmation_tier: Some(SettlementTierIdentifier::Soft),
            ..Default::default()
        });
    let tls = build_valid_tls_profile();
    let _ = block_on_test(sub.invoke(
        SubmissionPortParams {
            plan_params: plan.clone(),
        },
        build_fresh_payload(intent_a, tls.clone(), None, None),
    ))
    .map_err(|e| e.to_string())?;
    let _ = sub
        .advance_virtual_clock(
            AdvanceSubmissionClockParams { delta_millis: 500 },
            AdvanceSubmissionClockPayload,
        )
        .map_err(|e| e.to_string())?;
    let _ = block_on_test(sub.invoke(
        SubmissionPortParams { plan_params: plan },
        build_fresh_payload(intent_b, tls, None, None),
    ))
    .map_err(|e| e.to_string())?;

    let earlier_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            observed_at_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS.saturating_add(100)),
            ..Default::default()
        });
    let valid_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            observed_at_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS.saturating_add(600)),
            ..Default::default()
        });

    // Act
    let unsupported_tier = sub.advance_confirmation_tier(
        AdvanceConfirmationTierParams {
            target_tier: SettlementTierIdentifier::Settled,
        },
        AdvanceConfirmationTierPayload {
            deduplication_key: dedup_a.clone(),
        },
    );
    let unknown_key = sub.advance_confirmation_tier(
        AdvanceConfirmationTierParams {
            target_tier: SettlementTierIdentifier::Soft,
        },
        AdvanceConfirmationTierPayload {
            deduplication_key: dedup_c.clone(),
        },
    );
    let adv_hard = sub
        .advance_confirmation_tier(
            AdvanceConfirmationTierParams {
                target_tier: SettlementTierIdentifier::Hard,
            },
            AdvanceConfirmationTierPayload {
                deduplication_key: dedup_a.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
    let regress_soft = sub.advance_confirmation_tier(
        AdvanceConfirmationTierParams {
            target_tier: SettlementTierIdentifier::Soft,
        },
        AdvanceConfirmationTierPayload {
            deduplication_key: dedup_a.clone(),
        },
    );
    let refuse_positive = sub.record_observed_refusal(
        RecordObservedRefusalParams {
            observation: valid_obs.clone(),
        },
        RecordObservedRefusalPayload {
            deduplication_key: dedup_a.clone(),
        },
    );
    let refuse_backwards = sub.record_observed_refusal(
        RecordObservedRefusalParams {
            observation: earlier_obs,
        },
        RecordObservedRefusalPayload {
            deduplication_key: dedup_b.clone(),
        },
    );
    let stored_b = sub
        .record_observed_refusal(
            RecordObservedRefusalParams {
                observation: valid_obs.clone(),
            },
            RecordObservedRefusalPayload {
                deduplication_key: dedup_b.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
    let stored_c = sub
        .record_observed_refusal(
            RecordObservedRefusalParams {
                observation: valid_obs.clone(),
            },
            RecordObservedRefusalPayload {
                deduplication_key: dedup_c.clone(),
            },
        )
        .map_err(|e| e.to_string())?;
    let dup_refusal = sub.record_observed_refusal(
        RecordObservedRefusalParams {
            observation: valid_obs,
        },
        RecordObservedRefusalPayload {
            deduplication_key: dedup_b.clone(),
        },
    );
    let adv_on_refusal = sub.advance_confirmation_tier(
        AdvanceConfirmationTierParams {
            target_tier: SettlementTierIdentifier::Soft,
        },
        AdvanceConfirmationTierPayload {
            deduplication_key: dedup_b.clone(),
        },
    );
    let snap = sub.inspect_snapshot(
        InspectSubmissionSnapshotParams,
        InspectSubmissionSnapshotPayload,
    );

    // Assert
    assert_eq!(
        unsupported_tier,
        Err(
            SubmissionSubstituteControlError::ConfirmationTierNotSupported {
                tier: SettlementTierIdentifier::Settled,
            }
        )
    );
    assert_eq!(
        unknown_key,
        Err(SubmissionSubstituteControlError::UnknownSubmissionKey)
    );
    assert_eq!(
        adv_hard,
        ConfirmationTierAdvanced {
            previous_tier: None,
            observed_tier: SettlementTierIdentifier::Hard,
            confirmed_at_unix_millis: TEST_INITIAL_UNIX_MILLIS.saturating_add(500),
        }
    );
    assert_eq!(
        regress_soft,
        Err(
            SubmissionSubstituteControlError::ConfirmationTierRegression {
                current_tier: SettlementTierIdentifier::Hard,
                requested_tier: SettlementTierIdentifier::Soft,
            }
        )
    );
    assert_eq!(
        refuse_positive,
        Err(SubmissionSubstituteControlError::RecordAlreadyPositiveReceipt)
    );
    assert_eq!(
        refuse_backwards,
        Err(
            SubmissionSubstituteControlError::ObservationPrecedesSubmission {
                submitted_at_unix_millis: TEST_INITIAL_UNIX_MILLIS.saturating_add(500),
                observed_at_unix_millis: TEST_INITIAL_UNIX_MILLIS.saturating_add(100),
            }
        )
    );
    assert_eq!(
        stored_b,
        ObservedRefusalRecorded {
            deduplication_key: dedup_b,
            fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
        }
    );
    assert_eq!(
        stored_c,
        ObservedRefusalRecorded {
            deduplication_key: dedup_c,
            fact_kind: ObservedSettlementFactKind::RevertedOnServiceState,
        }
    );
    assert_eq!(
        dup_refusal,
        Err(SubmissionSubstituteControlError::RecordAlreadyObservedRefusal)
    );
    assert_eq!(
        adv_on_refusal,
        Err(SubmissionSubstituteControlError::RecordAlreadyObservedRefusal)
    );
    assert_eq!(snap.submission_count, 3);
    assert_eq!(snap.confirmed_submission_count, 1);
    assert_eq!(snap.pending_submission_count, 0);
    assert_eq!(snap.observed_refusal_count, 2);
    assert_eq!(snap.consumed_nonce_count, 2);
    Ok(())
} // control_confirmation_staging_and_observed_refusal_rules
