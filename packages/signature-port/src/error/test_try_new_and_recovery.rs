//! Unit tests for [`super::SignatureError::try_new`] invariant refusals, move-preserving [`super::SignatureErrorBuildError`] recovery, and valid construction admissions (`CR-03@v2`).

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    SignatureIdentifier, SignatureInputSlot, SignatureOperationKind, SignatureSignInputSlot,
    SignatureVerifyInputSlot, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    build_single_use_signing_material,
};

use super::{
    SignatureDisposition, SignatureError, SignatureErrorBuildErrorOverrides, SignatureErrorCause,
    SignatureErrorClassification, SignatureErrorConstructorParamsOverrides,
    SignatureErrorParamsOverrides, SignatureErrorValidationReason, SignaturePreEffectDisposition,
    SignatureRecoverableSignCause, SignatureRefusalDetail, SignatureRefusalKind,
    SignatureVerifyCause, build_signature_error_build_error,
    build_signature_error_constructor_params, build_signature_error_params,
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

/// Covers: CR-03@v2, BRANCH-TRY-NEW-UNSELECTED-IDENTIFIER-MISMATCH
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

/// Covers: CR-03@v2, BRANCH-TRY-NEW-SLOT-DISALLOWED-FOR-OPERATION@v2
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

/// Covers: CR-03@v2, BRANCH-TRY-NEW-VERIFY-REJECTS-SIGNING-MATERIAL@v2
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

/// Covers: CR-03@v2, BRANCH-TRY-NEW-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY@v2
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

/// Covers: CR-03@v2, BRANCH-TRY-NEW-REFUSAL-KIND-FORBIDS-SINGLE-USE-RECOVERY@v2
/// Contract: SignatureError::try_new refuses Some(SingleUseSigningMaterial) on Sign pre-effect dispositions when cause is ReplayedFailure (carrying ObservedSettlementOutcome) or AlreadyClaimedSingleUseOutput.
/// Arrange: Sign ValueRefusal with ObservedSettlementOutcome ReplayedFailure and Sign PreEffectFailure with AlreadyClaimedSingleUseOutput, both carrying Some(SingleUseSigningMaterial).
/// Act: invoke SignatureError::try_new on both cases and extract unconsumed signing material from SignatureErrorBuildError.
/// Assert: both calls return Err matching RefusalKindForbidsSingleUseRecovery for the exact refusal_kind and preserve Some(expected_material).
#[test]
fn try_new_refuses_single_use_signing_material_on_replayed_or_already_claimed_refusals() {
    // Arrange
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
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

/// Covers: CR-03@v2, BRANCH-TRY-NEW-VALID@v2
/// Contract: SignatureError::try_new admits valid MemberSource and RefusalDetail parameters across allowed Sign and Verify slots, matching UnselectedIdentifier, ObservedSettlementOutcome ReplayedFailure, and pre-effect Sign single-use recovery while enforcing Send + Sync + 'static.
/// Arrange: valid Sign MemberSource with Some(SingleUseSigningMaterial) and nested NestedInnerPortError, valid Sign and Verify ReceiptFormRefusal cases across every allowed input slot, valid matching UnselectedIdentifier, and valid Verify ObservedSettlementOutcome ReplayedFailure with None.
/// Act: check Send + Sync + 'static bounds, invoke SignatureError::try_new on each valid parameter set, and downcast the opaque member error and nested inner source.
/// Assert: thread-safety bounds hold, every call returns Ok(SignatureError) equal to its whole expected SignatureError from SignatureError::new, MemberSource downcasts to exact TestMemberError and nested NestedInnerPortError, and into_unconsumed_signing_material recovers Some(expected_material) on Sign and None on Verify replay.
#[test]
fn try_new_admits_valid_member_source_and_refusal_detail_configurations() {
    fn assert_thread_safe<T: Send + Sync + 'static>() {}
    assert_thread_safe::<SignatureError>();
    assert_thread_safe::<super::SignatureErrorBuildError>();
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
    let expected_sign = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::PreEffectFailure,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(TestMemberError {
                    context_tag: "hedged-entropy",
                    inner_port: NestedInnerPortError { detail_code: 77 },
                })),
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let expected_sign_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
            ..SigningKeyConstructorParamsOverrides::default()
        });
    let sign_slot_cases = [
        SignatureSignInputSlot::SigningKey,
        SignatureSignInputSlot::MessageTranscript,
    ]
    .map(|slot| {
        let params =
            build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
                operation: Some(SignatureOperationKind::Sign),
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::ReceiptFormRefusal {
                        expected_slot: slot.into_input_slot(),
                    },
                )),
                ..SignatureErrorConstructorParamsOverrides::default()
            });
        let expected = SignatureError::new(build_signature_error_params(
            SignatureErrorParamsOverrides {
                classification: Some(SignatureErrorClassification::SignPreEffect {
                    disposition: SignaturePreEffectDisposition::ValueRefusal,
                    cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                        expected_slot: slot,
                    },
                    unconsumed_signing_material: None,
                }),
                ..SignatureErrorParamsOverrides::default()
            },
        ));
        (slot, params, expected)
    });
    let verify_slot_cases = [
        SignatureVerifyInputSlot::VerifyingKey,
        SignatureVerifyInputSlot::MessageTranscript,
        SignatureVerifyInputSlot::DigitalSignature,
    ]
    .map(|slot| {
        let params =
            build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
                operation: Some(SignatureOperationKind::Verify),
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::ReceiptFormRefusal {
                        expected_slot: slot.into_input_slot(),
                    },
                )),
                unconsumed_signing_material: Some(None),
                ..SignatureErrorConstructorParamsOverrides::default()
            });
        let expected = SignatureError::new(build_signature_error_params(
            SignatureErrorParamsOverrides {
                classification: Some(SignatureErrorClassification::Verify {
                    disposition: SignatureDisposition::ValueRefusal,
                    cause: SignatureVerifyCause::ReceiptFormRefusal {
                        expected_slot: slot,
                    },
                }),
                ..SignatureErrorParamsOverrides::default()
            },
        ));
        (slot, params, expected)
    });
    let unselected_params =
        build_signature_error_constructor_params(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::P384),
            operation: Some(SignatureOperationKind::Verify),
            cause: Some(SignatureErrorCause::RefusalDetail(
                SignatureRefusalDetail::UnselectedIdentifier {
                    identifier: SignatureIdentifier::P384,
                },
            )),
            unconsumed_signing_material: Some(None),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
    let expected_unselected = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::P384),
            classification: Some(SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::ValueRefusal,
                cause: SignatureVerifyCause::UnselectedIdentifier,
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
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
    let expected_replay = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            classification: Some(SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::SettledPostEffectFailure,
                cause: SignatureVerifyCause::ReplayedFailure {
                    outcome: observed_outcome,
                },
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));

    // Act
    let sign_err = SignatureError::try_new(sign_params).expect("valid Sign MemberSource error");
    let downcast_member = sign_err.downcast_member_source::<TestMemberError>();
    let downcast_inner = downcast_member
        .and_then(Error::source)
        .and_then(<dyn Error + 'static>::downcast_ref::<NestedInnerPortError>);
    let sign_slot_outcomes = sign_slot_cases.map(|(slot, params, expected)| {
        (
            slot.name(),
            SignatureError::try_new(params).expect("allowed Sign input slot admitted"),
            expected,
        )
    });
    let verify_slot_outcomes = verify_slot_cases.map(|(slot, params, expected)| {
        (
            slot.name(),
            SignatureError::try_new(params).expect("allowed Verify input slot admitted"),
            expected,
        )
    });
    let unselected_err =
        SignatureError::try_new(unselected_params).expect("matching UnselectedIdentifier");
    let replay_err =
        SignatureError::try_new(replay_params).expect("valid Verify ObservedSettlement replay");

    // Assert
    assert_eq!(
        downcast_member,
        Some(&TestMemberError {
            context_tag: "hedged-entropy",
            inner_port: NestedInnerPortError { detail_code: 77 },
        })
    );
    assert_eq!(
        downcast_inner,
        Some(&NestedInnerPortError { detail_code: 77 })
    );
    assert_eq!(sign_err, expected_sign);
    assert_eq!(
        sign_err.into_unconsumed_signing_material(),
        Some(expected_sign_material)
    );
    for (label, actual, expected) in sign_slot_outcomes {
        assert_eq!(actual, expected, "{label}");
    }
    for (label, actual, expected) in verify_slot_outcomes {
        assert_eq!(actual, expected, "{label}");
    }
    assert_eq!(unselected_err, expected_unselected);
    assert_eq!(replay_err, expected_replay);
    assert_eq!(replay_err.into_unconsumed_signing_material(), None);
} // try_new_admits_valid_member_source_and_refusal_detail_configurations
