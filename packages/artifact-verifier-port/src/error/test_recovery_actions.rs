//! Unit tests for fail-closed `ArtifactVerifierError::recovery_action` classification in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{ArtifactVerifierIdentifier, SignedArtifactBundleFormDescriptor};

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierErrorCause,
    ArtifactVerifierRecoveryAction, ArtifactVerifierRefusalDetail, ArtifactVerifierSlotForm,
};
use super::mock::{ArtifactVerifierErrorConstructorParamsOverrides, build_artifact_verifier_error};

struct RecoveryActionCase {
    name: &'static str,
    branch: &'static str,
    error: ArtifactVerifierError,
    expected: ArtifactVerifierRecoveryAction,
}

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-RECOVERY-ACTION-LEASE-OR-IN-FLIGHT, BRANCH-RECOVERY-ACTION-KEY-MISMATCH-OR-CLAIMED-OUTPUT, BRANCH-RECOVERY-ACTION-REPLAYED-OR-SETTLED-FAILURE, BRANCH-RECOVERY-ACTION-VALUE-REFUSAL, BRANCH-RECOVERY-ACTION-PRE-EFFECT-FAILURE
/// Contract: recovery_action maps every (disposition, cause) combination exhaustively to its fail-closed ArtifactVerifierRecoveryAction without ever suggesting verification bypass.
/// Arrange: named case table spanning LiveLeaseConflict, AmbiguousInFlightFailure with MemberSource/ReceiptForm/UnselectedIdentifier, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput, ReplayedFailure, SettledPostEffectFailure with MemberSource/ReceiptForm/UnselectedIdentifier, ValueRefusal with MemberSource/ReceiptForm/UnselectedIdentifier, and PreEffectFailure with MemberSource/ReceiptForm/UnselectedIdentifier.
/// Act: evaluate recovery_action() on every case in the table.
/// Assert: every case returns its exact declared ArtifactVerifierRecoveryAction.
#[test]
fn recovery_action_classifies_all_disposition_and_refusal_combinations_fail_closed() {
    // Arrange
    let cases = [
        RecoveryActionCase {
            name: "live_lease_conflict_on_pre_effect",
            branch: "BRANCH-RECOVERY-ACTION-LEASE-OR-IN-FLIGHT",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::LiveLeaseConflict,
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::AwaitActiveLease,
        },
        RecoveryActionCase {
            name: "ambiguous_in_flight_member_source",
            branch: "BRANCH-RECOVERY-ACTION-LEASE-OR-IN-FLIGHT",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::AmbiguousInFlightFailure),
                cause: None,
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::AwaitActiveLease,
        },
        RecoveryActionCase {
            name: "ambiguous_in_flight_receipt_form",
            branch: "BRANCH-RECOVERY-ACTION-LEASE-OR-IN-FLIGHT",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::AmbiguousInFlightFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                        verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                        slot_form: ArtifactVerifierSlotForm::SignedBundle {
                            received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                        },
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::AwaitActiveLease,
        },
        RecoveryActionCase {
            name: "ambiguous_in_flight_unselected_identifier",
            branch: "BRANCH-RECOVERY-ACTION-LEASE-OR-IN-FLIGHT",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::AmbiguousInFlightFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                        identifier: ArtifactVerifierIdentifier::Authenticode,
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::AwaitActiveLease,
        },
        RecoveryActionCase {
            name: "key_payload_mismatch",
            branch: "BRANCH-RECOVERY-ACTION-KEY-MISMATCH-OR-CLAIMED-OUTPUT",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::IssueFreshExecutionKey,
        },
        RecoveryActionCase {
            name: "already_claimed_single_use_output",
            branch: "BRANCH-RECOVERY-ACTION-KEY-MISMATCH-OR-CLAIMED-OUTPUT",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::AlreadyClaimedSingleUseOutput,
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::IssueFreshExecutionKey,
        },
        RecoveryActionCase {
            name: "replayed_failure_on_value_refusal",
            branch: "BRANCH-RECOVERY-ACTION-REPLAYED-OR-SETTLED-FAILURE",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::ReplayedFailure {
                        outcome: build_observed_settlement_outcome(
                            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                        ),
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::InspectRecordedSettlement,
        },
        RecoveryActionCase {
            name: "settled_post_effect_member_source",
            branch: "BRANCH-RECOVERY-ACTION-REPLAYED-OR-SETTLED-FAILURE",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
                cause: None,
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::InspectRecordedSettlement,
        },
        RecoveryActionCase {
            name: "settled_post_effect_receipt_form",
            branch: "BRANCH-RECOVERY-ACTION-REPLAYED-OR-SETTLED-FAILURE",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                        verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                        slot_form: ArtifactVerifierSlotForm::SignedBundle {
                            received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                        },
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::InspectRecordedSettlement,
        },
        RecoveryActionCase {
            name: "settled_post_effect_unselected_identifier",
            branch: "BRANCH-RECOVERY-ACTION-REPLAYED-OR-SETTLED-FAILURE",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                        identifier: ArtifactVerifierIdentifier::Authenticode,
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::InspectRecordedSettlement,
        },
        RecoveryActionCase {
            name: "value_refusal_member_source",
            branch: "BRANCH-RECOVERY-ACTION-VALUE-REFUSAL",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: None,
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
        },
        RecoveryActionCase {
            name: "value_refusal_receipt_form",
            branch: "BRANCH-RECOVERY-ACTION-VALUE-REFUSAL",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                        verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                        slot_form: ArtifactVerifierSlotForm::SignedBundle {
                            received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                        },
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
        },
        RecoveryActionCase {
            name: "value_refusal_unselected_identifier",
            branch: "BRANCH-RECOVERY-ACTION-VALUE-REFUSAL",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                        identifier: ArtifactVerifierIdentifier::Authenticode,
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
        },
        RecoveryActionCase {
            name: "pre_effect_failure_member_source",
            branch: "BRANCH-RECOVERY-ACTION-PRE-EFFECT-FAILURE",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                cause: None,
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry,
        },
        RecoveryActionCase {
            name: "pre_effect_failure_receipt_form",
            branch: "BRANCH-RECOVERY-ACTION-PRE-EFFECT-FAILURE",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                        verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                        slot_form: ArtifactVerifierSlotForm::SignedBundle {
                            received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                        },
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry,
        },
        RecoveryActionCase {
            name: "pre_effect_failure_unselected_identifier",
            branch: "BRANCH-RECOVERY-ACTION-PRE-EFFECT-FAILURE",
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                        identifier: ArtifactVerifierIdentifier::Authenticode,
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
            expected: ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry,
        },
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|case| {
            (
                case.name,
                case.branch,
                case.error.recovery_action(),
                case.expected,
            )
        })
        .collect();

    // Assert
    for (name, branch, actual, expected) in results {
        assert_eq!(actual, expected, "case {name} ({branch})");
    }
} // recovery_action_classifies_all_disposition_and_refusal_combinations_fail_closed
