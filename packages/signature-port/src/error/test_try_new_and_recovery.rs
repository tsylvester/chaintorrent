//! Unit tests for [`super::SignatureError::try_new`] invariant refusals, move-preserving [`super::SignatureErrorBuildError`] recovery, and valid construction admissions.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    build_observed_service_settlement, build_settlement_outcome_envelope,
};

use crate::declaration::{
    SignatureIdentifier, SignatureInputSlot, SignatureOperationKind,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    build_single_use_signing_material,
};

use super::{
    SignatureCauseKind, SignatureDisposition, SignatureError, SignatureErrorBuildError,
    SignatureErrorBuildErrorOverrides, SignatureErrorCause,
    SignatureErrorConstructorParamsOverrides, SignatureErrorValidationReason,
    SignatureRefusalDetail, SignatureRefusalKind, build_signature_error_build_error,
    build_signature_error_constructor_params,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct NestedInnerPortError {
    detail_code: u16,
}

impl Display for NestedInnerPortError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "nested inner port failure {}", self.detail_code)
    }
}

impl Error for NestedInnerPortError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestMemberError {
    context_tag: &'static str,
    inner_port: NestedInnerPortError,
}

impl Display for TestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "member failure ({}): {}",
            self.context_tag, self.inner_port
        )
    }
}

impl Error for TestMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner_port)
    }
}

/// Covers: CR-03, BRANCH-TRY-NEW-UNSELECTED-IDENTIFIER-MISMATCH
/// Contract: SignatureError::try_new refuses UnselectedIdentifier whose inner identifier disagrees with params.member_identifier and preserves unconsumed SingleUseSigningMaterial inside SignatureErrorBuildError.
/// Arrange: Sign ValueRefusal params with outer MlDsa87, inner UnselectedIdentifier { Ed25519 }, and Some(MlDsa87PqAnchorSeed) SingleUseSigningMaterial.
/// Act: invoke SignatureError::try_new and recover unconsumed signing material from the returned SignatureErrorBuildError.
/// Assert: try_new returns Err equal to the whole expected SignatureErrorBuildError with UnselectedIdentifierMismatch, and into_unconsumed_signing_material recovers the exact SingleUseSigningMaterial.
#[test]
fn try_new_refuses_unselected_identifier_mismatch_and_preserves_signing_material() {
    // Arrange
    let params =
        build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::UnselectedIdentifier {
                    identifier: SignatureIdentifier::Ed25519,
                },
            )),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
    let expected_error = build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
        reason: Some(
            SignatureErrorValidationReason::UnselectedIdentifierMismatch {
                member_identifier: SignatureIdentifier::MlDsa87,
                refusal_identifier: SignatureIdentifier::Ed25519,
            },
        ),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
                ..SigningKeyConstructorParamsOverrides::default()
            },
        ))),
    });
    let expected_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87PqAnchorSeed),
            ..SigningKeyConstructorParamsOverrides::default()
        });

    // Act
    let outcome = SignatureError::try_new(params);

    // Assert
    let build_err = outcome
        .expect_err("contradictory outer and UnselectedIdentifier member identifiers must fail");
    assert_eq!(build_err, expected_error);
    assert_eq!(
        build_err.into_unconsumed_signing_material(),
        Some(expected_material)
    );
} // try_new_refuses_unselected_identifier_mismatch_and_preserves_signing_material

/// Covers: CR-03, BRANCH-TRY-NEW-SLOT-DISALLOWED-FOR-OPERATION
/// Contract: SignatureError::try_new refuses ReceiptFormRefusal naming VerifyingKey or DigitalSignature on Sign, or SigningKey on Verify, preserving any unconsumed SingleUseSigningMaterial.
/// Arrange: three disallowed (operation, expected_slot) cases carrying SingleUseSigningMaterial.
/// Act: invoke SignatureError::try_new on each disallowed slot case and recover unconsumed signing material.
/// Assert: each call returns Err matching the whole expected SignatureErrorBuildError with SlotDisallowedForOperation and recovers Some(expected_material).
#[test]
fn try_new_refuses_disallowed_input_slots_for_sign_and_verify_operations() {
    // Arrange
    let cases = [
        (
            "sign_verifying_key",
            SignatureOperationKind::Sign,
            SignatureInputSlot::VerifyingKey,
        ),
        (
            "sign_digital_signature",
            SignatureOperationKind::Sign,
            SignatureInputSlot::DigitalSignature,
        ),
        (
            "verify_signing_key",
            SignatureOperationKind::Verify,
            SignatureInputSlot::SigningKey,
        ),
    ]
    .map(|(label, operation, expected_slot)| {
        let params =
            build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
                operation: Some(operation),
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::ReceiptFormRefusal { expected_slot },
                )),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            });
        let expected_err = build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
            reason: Some(SignatureErrorValidationReason::SlotDisallowedForOperation {
                operation,
                expected_slot,
            }),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default(),
            ))),
        });
        let expected_material =
            build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());
        (label, params, expected_err, expected_material)
    });

    // Act
    let outcomes = cases.map(|(label, params, expected_err, expected_material)| {
        (
            label,
            SignatureError::try_new(params),
            expected_err,
            expected_material,
        )
    });

    // Assert
    for (label, outcome, expected_err, expected_material) in outcomes {
        let actual_err = outcome.expect_err(label);
        assert_eq!(actual_err, expected_err, "{label}");
        assert_eq!(
            actual_err.into_unconsumed_signing_material(),
            Some(expected_material),
            "{label} material"
        );
    }
} // try_new_refuses_disallowed_input_slots_for_sign_and_verify_operations

/// Covers: CR-03, BRANCH-TRY-NEW-REPLAYED-FAILURE-OUTPUT-PRODUCTS
/// Contract: SignatureError::try_new refuses ReplayedFailure carrying SettlementOutcomePayload::OutputProducts and moves any supplied SingleUseSigningMaterial into SignatureErrorBuildError.
/// Arrange: default SettlementOutcomeEnvelope (OutputProducts payload) inside ReplayedFailure with Some(SingleUseSigningMaterial).
/// Act: invoke SignatureError::try_new and recover unconsumed signing material from the returned build error.
/// Assert: try_new returns Err equal to the whole expected SignatureErrorBuildError with ReplayedFailureCarriesOutputProducts and preserves Some(expected_material).
#[test]
fn try_new_refuses_replayed_failure_carrying_output_products_envelope() {
    // Arrange
    let output_products_envelope = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let params =
        build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReplayedFailure {
                    outcome: output_products_envelope,
                },
            )),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default(),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
    let expected_err = build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
        reason: Some(SignatureErrorValidationReason::ReplayedFailureCarriesOutputProducts),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides::default(),
        ))),
    });
    let expected_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());

    // Act
    let outcome = SignatureError::try_new(params);

    // Assert
    let build_err = outcome.expect_err("ReplayedFailure carrying OutputProducts must be refused");
    assert_eq!(build_err, expected_err);
    assert_eq!(
        build_err.into_unconsumed_signing_material(),
        Some(expected_material)
    );
} // try_new_refuses_replayed_failure_carrying_output_products_envelope

/// Covers: CR-03, BRANCH-TRY-NEW-VERIFY-REJECTS-SIGNING-MATERIAL
/// Contract: SignatureError::try_new refuses Some(SingleUseSigningMaterial) on SignatureOperationKind::Verify and preserves the unconsumed SingleUseSigningMaterial inside SignatureErrorBuildError.
/// Arrange: Verify ValueRefusal ReceiptFormRefusal { DigitalSignature } params carrying Some(Ed25519IdentitySeed) SingleUseSigningMaterial.
/// Act: invoke SignatureError::try_new and recover unconsumed signing material from the returned build error.
/// Assert: try_new returns Err equal to the whole expected SignatureErrorBuildError with VerifyOperationRejectsSigningMaterial and recovers Some(expected_material).
#[test]
fn try_new_refuses_single_use_signing_material_on_verify_operation() {
    // Arrange
    let params =
        build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
            operation: Some(SignatureOperationKind::Verify),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReceiptFormRefusal {
                    expected_slot: SignatureInputSlot::DigitalSignature,
                },
            )),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
    let expected_err = build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
        reason: Some(SignatureErrorValidationReason::VerifyOperationRejectsSigningMaterial),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
                ..SigningKeyConstructorParamsOverrides::default()
            },
        ))),
    });
    let expected_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
            ..SigningKeyConstructorParamsOverrides::default()
        });

    // Act
    let outcome = SignatureError::try_new(params);

    // Assert
    let build_err = outcome.expect_err("Verify operation must refuse SingleUseSigningMaterial");
    assert_eq!(build_err, expected_err);
    assert_eq!(
        build_err.into_unconsumed_signing_material(),
        Some(expected_material)
    );
} // try_new_refuses_single_use_signing_material_on_verify_operation

/// Covers: CR-03, BRANCH-TRY-NEW-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: SignatureError::try_new refuses Some(SingleUseSigningMaterial) on Sign when disposition is SettledPostEffectFailure or AmbiguousInFlightFailure, preserving unconsumed material in SignatureErrorBuildError.
/// Arrange: Sign constructor params for SettledPostEffectFailure and AmbiguousInFlightFailure each carrying Some(SingleUseSigningMaterial).
/// Act: invoke SignatureError::try_new on both non-recoverable dispositions and recover unconsumed signing material.
/// Assert: both calls return Err matching DispositionForbidsSingleUseRecovery and preserve Some(expected_material).
#[test]
fn try_new_refuses_single_use_signing_material_on_non_recoverable_dispositions() {
    // Arrange
    let cases = [
        SignatureDisposition::SettledPostEffectFailure,
        SignatureDisposition::AmbiguousInFlightFailure,
    ]
    .map(|disposition| {
        let params =
            build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                operation: Some(SignatureOperationKind::Sign),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            });
        let expected_err = build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
            reason: Some(
                SignatureErrorValidationReason::DispositionForbidsSingleUseRecovery { disposition },
            ),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default(),
            ))),
        });
        let expected_material =
            build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());
        (disposition, params, expected_err, expected_material)
    });

    // Act
    let outcomes = cases.map(|(disposition, params, expected_err, expected_material)| {
        (
            disposition,
            SignatureError::try_new(params),
            expected_err,
            expected_material,
        )
    });

    // Assert
    for (disposition, outcome, expected_err, expected_material) in outcomes {
        let build_err = outcome.expect_err(disposition.name());
        assert_eq!(build_err, expected_err, "{}", disposition.name());
        assert_eq!(
            build_err.into_unconsumed_signing_material(),
            Some(expected_material),
            "{} material",
            disposition.name()
        );
    }
} // try_new_refuses_single_use_signing_material_on_non_recoverable_dispositions

/// Covers: CR-03, BRANCH-TRY-NEW-REFUSAL-KIND-FORBIDS-SINGLE-USE-RECOVERY
/// Contract: SignatureError::try_new refuses Some(SingleUseSigningMaterial) on Sign pre-effect dispositions when cause is ReplayedFailure (carrying ObservedSettlement) or AlreadyClaimedSingleUseOutput.
/// Arrange: Sign ValueRefusal with ObservedSettlement ReplayedFailure and Sign PreEffectFailure with AlreadyClaimedSingleUseOutput, both carrying Some(SingleUseSigningMaterial).
/// Act: invoke SignatureError::try_new on both cases and extract unconsumed signing material from SignatureErrorBuildError.
/// Assert: both calls return Err matching RefusalKindForbidsSingleUseRecovery for the exact refusal_kind and preserve Some(expected_material).
#[test]
fn try_new_refuses_single_use_signing_material_on_replayed_or_already_claimed_refusals() {
    // Arrange
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let cases = [
        (
            "replayed_failure",
            SignatureDisposition::ValueRefusal,
            SignatureRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
            SignatureRefusalKind::ReplayedFailure,
        ),
        (
            "already_claimed",
            SignatureDisposition::PreEffectFailure,
            SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
            SignatureRefusalKind::AlreadyClaimedSingleUseOutput,
        ),
    ]
    .map(|(label, disposition, detail, refusal_kind)| {
        let params =
            build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                operation: Some(SignatureOperationKind::Sign),
                cause: Some(SignatureErrorCause::RefusalDetail(detail)),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            });
        let expected_err = build_signature_error_build_error(SignatureErrorBuildErrorOverrides {
            reason: Some(
                SignatureErrorValidationReason::RefusalKindForbidsSingleUseRecovery {
                    refusal_kind,
                },
            ),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default(),
            ))),
        });
        let expected_material =
            build_single_use_signing_material(SigningKeyConstructorParamsOverrides::default());
        (label, params, expected_err, expected_material)
    });

    // Act
    let outcomes = cases.map(|(label, params, expected_err, expected_material)| {
        (
            label,
            SignatureError::try_new(params),
            expected_err,
            expected_material,
        )
    });

    // Assert
    for (label, outcome, expected_err, expected_material) in outcomes {
        let build_err = outcome.expect_err(label);
        assert_eq!(build_err, expected_err, "{label}");
        assert_eq!(
            build_err.into_unconsumed_signing_material(),
            Some(expected_material),
            "{label} material"
        );
    }
} // try_new_refuses_single_use_signing_material_on_replayed_or_already_claimed_refusals

/// Covers: CR-03, BRANCH-TRY-NEW-VALID
/// Contract: SignatureError::try_new admits valid MemberSource and RefusalDetail parameters across allowed slots, matching UnselectedIdentifier, ObservedSettlement ReplayedFailure, and pre-effect Sign single-use recovery while enforcing Send + Sync + 'static.
/// Arrange: valid Sign MemberSource with Some(SingleUseSigningMaterial) and valid Verify ObservedSettlement ReplayedFailure with None.
/// Act: invoke SignatureError::try_new on both parameter sets and check thread-safety bounds.
/// Assert: both calls return Ok(SignatureError) preserving disposition, member_identifier, operation, cause_kind, and single-use recovery presence.
#[test]
fn try_new_admits_valid_member_source_and_refusal_detail_configurations() {
    fn assert_thread_safe<T: Send + Sync + 'static>() {}
    assert_thread_safe::<SignatureError>();
    assert_thread_safe::<SignatureErrorBuildError>();
    assert_thread_safe::<SignatureErrorCause>();
    assert_thread_safe::<SignatureErrorValidationReason>();

    // Arrange
    let sign_params =
        build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::PreEffectFailure),
            member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
            operation: Some(SignatureOperationKind::Sign),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                TestMemberError {
                    context_tag: "hedged-entropy",
                    inner_port: NestedInnerPortError { detail_code: 77 },
                },
            ))),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });
    let replay_params =
        build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::SettledPostEffectFailure),
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            operation: Some(SignatureOperationKind::Verify),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::ReplayedFailure {
                    outcome: observed_outcome.clone(),
                },
            )),
            unconsumed_signing_material: Some(None),
            ..SignatureErrorConstructorParamsOverrides::default()
        });

    // Act
    let sign_err = SignatureError::try_new(sign_params).expect("valid Sign MemberSource error");
    let replay_err =
        SignatureError::try_new(replay_params).expect("valid Verify ObservedSettlement replay");

    // Assert
    assert_eq!(
        sign_err.disposition(),
        SignatureDisposition::PreEffectFailure
    );
    assert_eq!(
        sign_err.member_identifier(),
        SignatureIdentifier::CompositeMlDsa87P384
    );
    assert_eq!(sign_err.operation(), SignatureOperationKind::Sign);
    assert_eq!(sign_err.cause_kind(), SignatureCauseKind::MemberSource);
    assert!(sign_err.has_unconsumed_signing_material());
    assert_eq!(
        replay_err.refusal_detail(),
        Some(&SignatureRefusalDetail::ReplayedFailure {
            outcome: observed_outcome,
        })
    );
    assert!(!replay_err.has_unconsumed_signing_material());
} // try_new_admits_valid_member_source_and_refusal_detail_configurations
