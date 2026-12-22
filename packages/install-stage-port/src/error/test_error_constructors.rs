//! Unit tests proving all eleven member-source and family-refusal constructors on [`super::InstallStageError`], including whole outer error equality, opaque member-source downcasting, and by-value single-use input recovery.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;

use crate::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageIdentifier, InstallStageInputSlot,
};

use super::interface::{
    InstallStageDisposition, InstallStageError, InstallStageRefusalDetail,
    UnconsumedInstallStageInputs,
};
use super::mock::{
    InstallStageContextParamsOverrides, InstallStageErrorOverrides,
    InstallStageMemberRecoveryErrorParamsOverrides,
    InstallStagePostEffectMemberErrorParamsOverrides, InstallStagePreEffectRefusalParamsOverrides,
    InstallStageReceiptFormRefusalParamsOverrides, InstallStageReplayedFailureParamsOverrides,
    InstallStageUnselectedIdentifierParamsOverrides, TestInstallStageMemberError,
    TestInstallStageMemberErrorOverrides, build_install_stage_context_params,
    build_install_stage_error, build_install_stage_member_recovery_error_params,
    build_install_stage_post_effect_member_error_params,
    build_install_stage_pre_effect_refusal_params, build_install_stage_receipt_form_refusal_params,
    build_install_stage_replayed_failure_params, build_install_stage_unselected_identifier_params,
    build_test_install_stage_member_error, build_unconsumed_install_stage_inputs,
};

/// Covers: SI-01, SI-02, SI-03, SI-04, SI-05, SI-06, SI-07, SI-08, SI-09, SI-10, SI-11, SI-12, SI-13, SI-14, SI-15, SI-16, SI-17, SI-18, SI-19, SI-20, IC-01, IC-02, IC-03, IC-04, IC-05, IC-06, IC-07, IC-08, XA-04, BRANCH-ERROR-VALUE-REFUSAL-MEMBER
/// Contract: `InstallStageError::value_refusal_member` pairs `ValueRefusal` with the opaque member source, stage context, and moved unconsumed single-use inputs.
/// Arrange: `InstallStageMemberRecoveryErrorParams` carrying a `TestInstallStageMemberError`, `CleanInstall`, `CompositionAdmitted`, and default unconsumed onboarding inputs.
/// Act: construct `InstallStageError::value_refusal_member`, downcast the opaque member source, and extract unconsumed inputs by move.
/// Assert: outer error equals expected, disposition is `ValueRefusal`, `refusal_detail()` is `None`, `source()` is `Some`, downcast recovers the exact `TestInstallStageMemberError`, and extracted inputs equal the expected default inputs.
#[test]
fn value_refusal_member_preserves_opaque_source_and_unconsumed_inputs() {
    // Arrange
    let member_error =
        build_test_install_stage_member_error(TestInstallStageMemberErrorOverrides {
            code: Some(2001_u32),
            detail: Some(String::from("consent policy refused")),
        });
    let params = build_install_stage_member_recovery_error_params(
        InstallStageMemberRecoveryErrorParamsOverrides {
            member_source: Some(Box::new(member_error.clone())),
            operation: Some(Some(InstallOperationKind::CleanInstall)),
            checkpoint: Some(Some(InstallCheckpointKind::CompositionAdmitted)),
            unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(Default::default())),
        },
    );
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::ValueRefusal),
        operation: Some(Some(InstallOperationKind::CleanInstall)),
        checkpoint: Some(Some(InstallCheckpointKind::CompositionAdmitted)),
        ..Default::default()
    });
    let expected_inputs = build_unconsumed_install_stage_inputs(Default::default());

    // Act
    let error = InstallStageError::value_refusal_member(params);
    let downcast = error.downcast_member_source_ref::<TestInstallStageMemberError>();

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(error.disposition(), InstallStageDisposition::ValueRefusal);
    assert_eq!(error.refusal_detail(), None);
    assert!(error.source().is_some());
    assert_eq!(downcast, Some(&member_error));
    assert_eq!(error.into_unconsumed_inputs(), expected_inputs);
} // value_refusal_member_preserves_opaque_source_and_unconsumed_inputs

/// Covers: SI-11, IC-04, XA-04, BRANCH-ERROR-PRE-EFFECT-MEMBER
/// Contract: `InstallStageError::pre_effect_member` pairs `PreEffectFailure` with the opaque member source, stage context, and moved unconsumed single-use inputs.
/// Arrange: `InstallStageMemberRecoveryErrorParams` carrying a `TestInstallStageMemberError` and default unconsumed onboarding inputs.
/// Act: construct `InstallStageError::pre_effect_member`, downcast the opaque member source, and extract unconsumed inputs by move.
/// Assert: outer error equals expected, downcast recovers the exact `TestInstallStageMemberError`, and extracted inputs equal the expected default inputs.
#[test]
fn pre_effect_member_preserves_opaque_source_and_unconsumed_inputs() {
    // Arrange
    let member_error =
        build_test_install_stage_member_error(TestInstallStageMemberErrorOverrides {
            code: Some(2002_u32),
            detail: Some(String::from("custody pre-flight unavailable")),
        });
    let params = build_install_stage_member_recovery_error_params(
        InstallStageMemberRecoveryErrorParamsOverrides {
            member_source: Some(Box::new(member_error.clone())),
            operation: Some(Some(InstallOperationKind::CleanInstall)),
            checkpoint: Some(Some(InstallCheckpointKind::IdentityAndCustodyInitialized)),
            unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(Default::default())),
        },
    );
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::PreEffectFailure),
        operation: Some(Some(InstallOperationKind::CleanInstall)),
        checkpoint: Some(Some(InstallCheckpointKind::IdentityAndCustodyInitialized)),
        ..Default::default()
    });
    let expected_inputs = build_unconsumed_install_stage_inputs(Default::default());

    // Act
    let error = InstallStageError::pre_effect_member(params);
    let downcast = error.downcast_member_source_ref::<TestInstallStageMemberError>();

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.disposition(),
        InstallStageDisposition::PreEffectFailure
    );
    assert_eq!(downcast, Some(&member_error));
    assert_eq!(error.into_unconsumed_inputs(), expected_inputs);
} // pre_effect_member_preserves_opaque_source_and_unconsumed_inputs

/// Covers: SI-14, SI-15, IC-07, XA-04, BRANCH-ERROR-SETTLED-POST-EFFECT-MEMBER
/// Contract: `InstallStageError::settled_post_effect_member` pairs `SettledPostEffectFailure` with the opaque member source, stage context, and empty unconsumed inputs.
/// Arrange: `InstallStagePostEffectMemberErrorParams` carrying a `TestInstallStageMemberError` for `SignedAtomicUpdate` at `ServiceRegistered`.
/// Act: construct `InstallStageError::settled_post_effect_member`, downcast the opaque member source, and extract unconsumed inputs.
/// Assert: outer error equals expected, downcast recovers the exact `TestInstallStageMemberError`, `has_unconsumed_inputs()` is `false`, and extracted inputs are empty.
#[test]
fn settled_post_effect_member_preserves_opaque_source_with_empty_inputs() {
    // Arrange
    let member_error =
        build_test_install_stage_member_error(TestInstallStageMemberErrorOverrides {
            code: Some(2003_u32),
            detail: Some(String::from("post-update health check failed")),
        });
    let params = build_install_stage_post_effect_member_error_params(
        InstallStagePostEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(member_error.clone())),
            operation: Some(Some(InstallOperationKind::SignedAtomicUpdate)),
            checkpoint: Some(Some(InstallCheckpointKind::ServiceRegistered)),
        },
    );
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::SettledPostEffectFailure),
        operation: Some(Some(InstallOperationKind::SignedAtomicUpdate)),
        checkpoint: Some(Some(InstallCheckpointKind::ServiceRegistered)),
        ..Default::default()
    });

    // Act
    let error = InstallStageError::settled_post_effect_member(params);
    let downcast = error.downcast_member_source_ref::<TestInstallStageMemberError>();

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.disposition(),
        InstallStageDisposition::SettledPostEffectFailure
    );
    assert!(!error.has_unconsumed_inputs());
    assert_eq!(downcast, Some(&member_error));
    assert_eq!(
        error.into_unconsumed_inputs(),
        UnconsumedInstallStageInputs::empty()
    );
} // settled_post_effect_member_preserves_opaque_source_with_empty_inputs

/// Covers: SI-15, IC-07, XA-04, BRANCH-ERROR-AMBIGUOUS-IN-FLIGHT-MEMBER
/// Contract: `InstallStageError::ambiguous_in_flight_member` pairs `AmbiguousInFlightFailure` with the opaque member source, stage context, and empty unconsumed inputs.
/// Arrange: `InstallStagePostEffectMemberErrorParams` carrying a `TestInstallStageMemberError` for `StoreRootMigration` at `StoresProvisioned`.
/// Act: construct `InstallStageError::ambiguous_in_flight_member`, downcast the opaque member source, and extract unconsumed inputs.
/// Assert: outer error equals expected, downcast recovers the exact `TestInstallStageMemberError`, `has_unconsumed_inputs()` is `false`, and extracted inputs are empty.
#[test]
fn ambiguous_in_flight_member_preserves_opaque_source_with_empty_inputs() {
    // Arrange
    let member_error =
        build_test_install_stage_member_error(TestInstallStageMemberErrorOverrides {
            code: Some(2004_u32),
            detail: Some(String::from(
                "lease renewal lost while migrating store root",
            )),
        });
    let params = build_install_stage_post_effect_member_error_params(
        InstallStagePostEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(member_error.clone())),
            operation: Some(Some(InstallOperationKind::StoreRootMigration)),
            checkpoint: Some(Some(InstallCheckpointKind::StoresProvisioned)),
        },
    );
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::AmbiguousInFlightFailure),
        operation: Some(Some(InstallOperationKind::StoreRootMigration)),
        checkpoint: Some(Some(InstallCheckpointKind::StoresProvisioned)),
        ..Default::default()
    });

    // Act
    let error = InstallStageError::ambiguous_in_flight_member(params);
    let downcast = error.downcast_member_source_ref::<TestInstallStageMemberError>();

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.disposition(),
        InstallStageDisposition::AmbiguousInFlightFailure
    );
    assert!(!error.has_unconsumed_inputs());
    assert_eq!(downcast, Some(&member_error));
    assert_eq!(
        error.into_unconsumed_inputs(),
        UnconsumedInstallStageInputs::empty()
    );
} // ambiguous_in_flight_member_preserves_opaque_source_with_empty_inputs

/// Covers: SI-10, IC-05, XA-04, BRANCH-ERROR-RECEIPT-FORM-REFUSAL
/// Contract: `InstallStageError::receipt_form_refusal` pairs `ValueRefusal` with `ReceiptFormRefusal { expected_slot }`, `source() == None`, and moved unconsumed inputs.
/// Arrange: `InstallStageReceiptFormRefusalParams` for `InstallStageInputSlot::CompositionPlan` carrying default unconsumed onboarding inputs.
/// Act: construct `InstallStageError::receipt_form_refusal` and extract unconsumed inputs.
/// Assert: outer error equals expected, `source()` is `None`, refusal detail carries `CompositionPlan`, and extracted inputs equal the expected default inputs.
#[test]
fn receipt_form_refusal_sets_value_refusal_and_returns_unconsumed_inputs() {
    // Arrange
    let params = build_install_stage_receipt_form_refusal_params(
        InstallStageReceiptFormRefusalParamsOverrides {
            expected_slot: Some(InstallStageInputSlot::CompositionPlan),
            ..Default::default()
        },
    );
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        operation: Some(Some(InstallOperationKind::CleanInstall)),
        checkpoint: Some(Some(InstallCheckpointKind::CompositionAdmitted)),
        refusal_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::CompositionPlan,
        }),
        ..Default::default()
    });
    let expected_inputs = build_unconsumed_install_stage_inputs(Default::default());

    // Act
    let error = InstallStageError::receipt_form_refusal(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(error.disposition(), InstallStageDisposition::ValueRefusal);
    assert_eq!(
        error.refusal_detail(),
        Some(&InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::CompositionPlan,
        })
    );
    assert!(error.source().is_none());
    assert_eq!(error.into_unconsumed_inputs(), expected_inputs);
} // receipt_form_refusal_sets_value_refusal_and_returns_unconsumed_inputs

/// Covers: IC-01, IC-05, XA-04, BRANCH-ERROR-UNSELECTED-IDENTIFIER
/// Contract: `InstallStageError::unselected_identifier` pairs `ValueRefusal` with `UnselectedIdentifier { identifier }`, `source() == None`, and moved unconsumed inputs.
/// Arrange: `InstallStageUnselectedIdentifierParams` for `InstallStageIdentifier::Coordinator` carrying default unconsumed onboarding inputs.
/// Act: construct `InstallStageError::unselected_identifier` and extract unconsumed inputs.
/// Assert: outer error equals expected, `source()` is `None`, refusal detail carries `Coordinator`, and extracted inputs equal the expected default inputs.
#[test]
fn unselected_identifier_sets_value_refusal_and_returns_unconsumed_inputs() {
    // Arrange
    let params = build_install_stage_unselected_identifier_params(
        InstallStageUnselectedIdentifierParamsOverrides {
            identifier: Some(InstallStageIdentifier::Coordinator),
            ..Default::default()
        },
    );
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        operation: Some(Some(InstallOperationKind::CleanInstall)),
        checkpoint: Some(Some(InstallCheckpointKind::PlatformDetected)),
        refusal_detail: Some(InstallStageRefusalDetail::UnselectedIdentifier {
            identifier: InstallStageIdentifier::Coordinator,
        }),
        ..Default::default()
    });
    let expected_inputs = build_unconsumed_install_stage_inputs(Default::default());

    // Act
    let error = InstallStageError::unselected_identifier(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(error.disposition(), InstallStageDisposition::ValueRefusal);
    assert_eq!(
        error.refusal_detail(),
        Some(&InstallStageRefusalDetail::UnselectedIdentifier {
            identifier: InstallStageIdentifier::Coordinator,
        })
    );
    assert!(error.source().is_none());
    assert_eq!(error.into_unconsumed_inputs(), expected_inputs);
} // unselected_identifier_sets_value_refusal_and_returns_unconsumed_inputs

/// Covers: SI-14, SI-15, IC-07, XA-04, BRANCH-ERROR-KEY-PAYLOAD-MISMATCH
/// Contract: `InstallStageError::key_payload_mismatch` pairs `ValueRefusal` with `KeyPayloadMismatch`, `source() == None`, and moved unconsumed inputs.
/// Arrange: `InstallStagePreEffectRefusalParams` carrying default unconsumed onboarding inputs.
/// Act: construct `InstallStageError::key_payload_mismatch` and extract unconsumed inputs.
/// Assert: outer error equals expected, `source()` is `None`, refusal detail is `KeyPayloadMismatch`, and extracted inputs equal the expected default inputs.
#[test]
fn key_payload_mismatch_sets_value_refusal_and_returns_unconsumed_inputs() {
    // Arrange
    let params = build_install_stage_pre_effect_refusal_params(
        InstallStagePreEffectRefusalParamsOverrides::default(),
    );
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        operation: Some(Some(InstallOperationKind::CleanInstall)),
        checkpoint: Some(Some(InstallCheckpointKind::ConfigBackedUp)),
        refusal_detail: Some(InstallStageRefusalDetail::KeyPayloadMismatch),
        ..Default::default()
    });
    let expected_inputs = build_unconsumed_install_stage_inputs(Default::default());

    // Act
    let error = InstallStageError::key_payload_mismatch(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(error.disposition(), InstallStageDisposition::ValueRefusal);
    assert_eq!(
        error.refusal_detail(),
        Some(&InstallStageRefusalDetail::KeyPayloadMismatch)
    );
    assert!(error.source().is_none());
    assert_eq!(error.into_unconsumed_inputs(), expected_inputs);
} // key_payload_mismatch_sets_value_refusal_and_returns_unconsumed_inputs

/// Covers: SI-15, IC-07, XA-04, BRANCH-ERROR-LIVE-LEASE-CONFLICT-PRE-EFFECT
/// Contract: `InstallStageError::live_lease_conflict_pre_effect` pairs `PreEffectFailure` with `LiveLeaseConflict` and returns all unconsumed single-use inputs by move.
/// Arrange: `InstallStagePreEffectRefusalParams` carrying default unconsumed onboarding inputs.
/// Act: construct `InstallStageError::live_lease_conflict_pre_effect` and extract unconsumed inputs.
/// Assert: outer error equals expected, disposition is `PreEffectFailure`, refusal detail is `LiveLeaseConflict`, `source()` is `None`, and extracted inputs equal the expected default inputs.
#[test]
fn live_lease_conflict_pre_effect_sets_pre_effect_and_returns_unconsumed_inputs() {
    // Arrange
    let params = build_install_stage_pre_effect_refusal_params(
        InstallStagePreEffectRefusalParamsOverrides::default(),
    );
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::PreEffectFailure),
        operation: Some(Some(InstallOperationKind::CleanInstall)),
        checkpoint: Some(Some(InstallCheckpointKind::ConfigBackedUp)),
        refusal_detail: Some(InstallStageRefusalDetail::LiveLeaseConflict),
        ..Default::default()
    });
    let expected_inputs = build_unconsumed_install_stage_inputs(Default::default());

    // Act
    let error = InstallStageError::live_lease_conflict_pre_effect(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.disposition(),
        InstallStageDisposition::PreEffectFailure
    );
    assert_eq!(
        error.refusal_detail(),
        Some(&InstallStageRefusalDetail::LiveLeaseConflict)
    );
    assert!(error.source().is_none());
    assert_eq!(error.into_unconsumed_inputs(), expected_inputs);
} // live_lease_conflict_pre_effect_sets_pre_effect_and_returns_unconsumed_inputs

/// Covers: SI-15, IC-07, XA-04, BRANCH-ERROR-LIVE-LEASE-CONFLICT-IN-FLIGHT
/// Contract: `InstallStageError::live_lease_conflict_in_flight` pairs `AmbiguousInFlightFailure` with `LiveLeaseConflict` and empty unconsumed inputs.
/// Arrange: `InstallStageContextParams` for `ResumeInterrupted` at `ServiceRegistered`.
/// Act: construct `InstallStageError::live_lease_conflict_in_flight` and extract unconsumed inputs.
/// Assert: outer error equals expected, disposition is `AmbiguousInFlightFailure`, refusal detail is `LiveLeaseConflict`, and extracted inputs are empty.
#[test]
fn live_lease_conflict_in_flight_sets_ambiguous_with_empty_inputs() {
    // Arrange
    let params = build_install_stage_context_params(InstallStageContextParamsOverrides {
        operation: Some(Some(InstallOperationKind::ResumeInterrupted)),
        checkpoint: Some(Some(InstallCheckpointKind::ServiceRegistered)),
    });
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::AmbiguousInFlightFailure),
        operation: Some(Some(InstallOperationKind::ResumeInterrupted)),
        checkpoint: Some(Some(InstallCheckpointKind::ServiceRegistered)),
        refusal_detail: Some(InstallStageRefusalDetail::LiveLeaseConflict),
        ..Default::default()
    });

    // Act
    let error = InstallStageError::live_lease_conflict_in_flight(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.disposition(),
        InstallStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        error.refusal_detail(),
        Some(&InstallStageRefusalDetail::LiveLeaseConflict)
    );
    assert!(!error.has_unconsumed_inputs());
    assert_eq!(
        error.into_unconsumed_inputs(),
        UnconsumedInstallStageInputs::empty()
    );
} // live_lease_conflict_in_flight_sets_ambiguous_with_empty_inputs

/// Covers: SI-14, SI-15, IC-07, XA-04, BRANCH-ERROR-REPLAYED-FAILURE
/// Contract: `InstallStageError::replayed_failure` pairs `SettledPostEffectFailure` with `ReplayedFailure { outcome }` and empty unconsumed inputs.
/// Arrange: `InstallStageReplayedFailureParams` carrying a data-only `ObservedSettlementOutcome`.
/// Act: construct `InstallStageError::replayed_failure` and extract unconsumed inputs.
/// Assert: outer error equals expected, disposition is `SettledPostEffectFailure`, refusal detail holds the exact outcome, and extracted inputs are empty.
#[test]
fn replayed_failure_sets_settled_post_effect_with_outcome_and_empty_inputs() {
    // Arrange
    let outcome = build_observed_settlement_outcome(Default::default());
    let params =
        build_install_stage_replayed_failure_params(InstallStageReplayedFailureParamsOverrides {
            outcome: Some(outcome.clone()),
            operation: Some(Some(InstallOperationKind::StatePreservingUninstall)),
            checkpoint: Some(Some(InstallCheckpointKind::RedirectApplied)),
        });
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        operation: Some(Some(InstallOperationKind::StatePreservingUninstall)),
        checkpoint: Some(Some(InstallCheckpointKind::RedirectApplied)),
        refusal_detail: Some(InstallStageRefusalDetail::ReplayedFailure {
            outcome: outcome.clone(),
        }),
        ..Default::default()
    });

    // Act
    let error = InstallStageError::replayed_failure(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.disposition(),
        InstallStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        error.refusal_detail(),
        Some(&InstallStageRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(!error.has_unconsumed_inputs());
    assert_eq!(
        error.into_unconsumed_inputs(),
        UnconsumedInstallStageInputs::empty()
    );
} // replayed_failure_sets_settled_post_effect_with_outcome_and_empty_inputs

/// Covers: SI-14, SI-15, IC-07, XA-04, BRANCH-ERROR-ALREADY-CLAIMED-OUTPUT
/// Contract: `InstallStageError::already_claimed_single_use_output` pairs `SettledPostEffectFailure` with `AlreadyClaimedSingleUseOutput` and empty unconsumed inputs.
/// Arrange: `InstallStageContextParams` with `operation: None` and `checkpoint: None`.
/// Act: construct `InstallStageError::already_claimed_single_use_output` and extract unconsumed inputs.
/// Assert: outer error equals expected, disposition is `SettledPostEffectFailure`, refusal detail is `AlreadyClaimedSingleUseOutput`, and extracted inputs are empty.
#[test]
fn already_claimed_single_use_output_sets_settled_post_effect_with_empty_inputs() {
    // Arrange
    let params = build_install_stage_context_params(InstallStageContextParamsOverrides {
        operation: Some(None),
        checkpoint: Some(None),
    });
    let expected_error = build_install_stage_error(InstallStageErrorOverrides {
        operation: Some(None),
        checkpoint: Some(None),
        refusal_detail: Some(InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput),
        ..Default::default()
    });

    // Act
    let error = InstallStageError::already_claimed_single_use_output(params);

    // Assert
    assert_eq!(error, expected_error);
    assert_eq!(
        error.disposition(),
        InstallStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        error.refusal_detail(),
        Some(&InstallStageRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(!error.has_unconsumed_inputs());
    assert_eq!(
        error.into_unconsumed_inputs(),
        UnconsumedInstallStageInputs::empty()
    );
} // already_claimed_single_use_output_sets_settled_post_effect_with_empty_inputs
