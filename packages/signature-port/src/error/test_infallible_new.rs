//! Unit tests for infallible [`super::SignatureError::new`] construction across [`super::SignatureErrorClassification::SignPreEffect`], [`super::SignatureErrorClassification::SignWithoutRecovery`], and [`super::SignatureErrorClassification::Verify`] (`CR-03@v2`).

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};

use crate::declaration::{
    SignatureIdentifier, SignatureInputSlot, SignatureOperationKind, SignatureSignInputSlot,
    SignatureVerifyInputSlot, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    build_single_use_signing_material,
};

use super::{
    SignatureDisposition, SignatureError, SignatureErrorCause, SignatureErrorClassification,
    SignatureErrorConstructorParamsOverrides, SignatureErrorParams, SignatureErrorParamsOverrides,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureRefusalDetail,
    SignatureSignCause, SignatureVerifyCause, build_signature_error, build_signature_error_params,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct InfallibleTestInnerError {
    code: u16,
}

impl Display for InfallibleTestInnerError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "inner collaborator refusal {}", self.code)
    }
}

impl Error for InfallibleTestInnerError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InfallibleTestMemberError {
    label: &'static str,
    inner: InfallibleTestInnerError,
}

impl Display for InfallibleTestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "member refusal {}: {}", self.label, self.inner)
    }
}

impl Error for InfallibleTestMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner)
    }
}

/// Covers: CR-03@v2, BRANCH-NEW-SIGN-PRE-EFFECT
/// Contract: SignatureError::new admits SignatureErrorClassification::SignPreEffect infallibly across ValueRefusal and PreEffectFailure, all five SignatureRecoverableSignCause arms, and optional SingleUseSigningMaterial, matching whole outer SignatureError equality, opaque downcasting, and move recovery.
/// Arrange: default SignatureErrorParams from build_signature_error_params plus five SignPreEffect parameter sets covering MemberSource (with nested InfallibleTestInnerError and Some(SingleUseSigningMaterial)), ReceiptFormRefusal over SigningKey and MessageTranscript, UnselectedIdentifier bound to outer member_identifier, LiveLeaseConflict, and KeyPayloadMismatch.
/// Act: construct SignatureError::new on each parameter set, downcast the opaque member error, compare whole outer errors against build_signature_error, and extract unconsumed signing material by move.
/// Assert: thread-safety bounds hold, operation() equals Sign, disposition() matches into_disposition(), every SignatureError::new value equals its whole expected SignatureError, MemberSource downcasts to InfallibleTestMemberError and nested InfallibleTestInnerError, and into_unconsumed_signing_material recovers the exact SingleUseSigningMaterial.
#[test]
fn new_constructs_sign_pre_effect_errors_infallibly_and_preserves_signing_material() {
    fn assert_thread_safe<T: Send + Sync + 'static>() {}
    assert_thread_safe::<SignatureRecoverableSignCause>();
    assert_thread_safe::<SignatureSignCause>();
    assert_thread_safe::<SignatureVerifyCause>();
    assert_thread_safe::<SignatureErrorClassification>();
    assert_thread_safe::<SignatureErrorParams>();

    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_111_000),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let default_params = build_signature_error_params(SignatureErrorParamsOverrides::default());
    let member_params = build_signature_error_params(SignatureErrorParamsOverrides {
        member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
        stage_idempotency_key: Some(Some(stage_key)),
        classification: Some(SignatureErrorClassification::SignPreEffect {
            disposition: SignaturePreEffectDisposition::PreEffectFailure,
            cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                InfallibleTestMemberError {
                    label: "hedged-sign",
                    inner: InfallibleTestInnerError { code: 42 },
                },
            )),
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            )),
        }),
    });
    let refusal_cases = [
        (
            SignatureIdentifier::MlDsa87,
            SignaturePreEffectDisposition::ValueRefusal,
            SignatureRecoverableSignCause::ReceiptFormRefusal {
                expected_slot: SignatureSignInputSlot::SigningKey,
            },
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::SigningKey,
            },
        ),
        (
            SignatureIdentifier::Ed25519,
            SignaturePreEffectDisposition::ValueRefusal,
            SignatureRecoverableSignCause::UnselectedIdentifier,
            SignatureRefusalDetail::UnselectedIdentifier {
                identifier: SignatureIdentifier::Ed25519,
            },
        ),
        (
            SignatureIdentifier::MlDsa65,
            SignaturePreEffectDisposition::PreEffectFailure,
            SignatureRecoverableSignCause::LiveLeaseConflict,
            SignatureRefusalDetail::LiveLeaseConflict,
        ),
        (
            SignatureIdentifier::Secp256k1,
            SignaturePreEffectDisposition::ValueRefusal,
            SignatureRecoverableSignCause::KeyPayloadMismatch,
            SignatureRefusalDetail::KeyPayloadMismatch,
        ),
    ];

    // Act
    let default_err = SignatureError::new(default_params);
    let member_err = SignatureError::new(member_params);
    let downcast_member = member_err.downcast_member_source::<InfallibleTestMemberError>();
    let downcast_inner = downcast_member
        .and_then(Error::source)
        .and_then(<dyn Error + 'static>::downcast_ref::<InfallibleTestInnerError>);
    let refusal_outcomes =
        refusal_cases.map(|(member_identifier, pre_disp, cause, expected_detail)| {
            let actual = SignatureError::new(build_signature_error_params(
                SignatureErrorParamsOverrides {
                    member_identifier: Some(member_identifier),
                    stage_idempotency_key: Some(Some(stage_key)),
                    classification: Some(SignatureErrorClassification::SignPreEffect {
                        disposition: pre_disp,
                        cause,
                        unconsumed_signing_material: Some(build_single_use_signing_material(
                            SigningKeyConstructorParamsOverrides::default(),
                        )),
                    }),
                },
            ));
            let expected = build_signature_error(SignatureErrorConstructorParamsOverrides {
                disposition: Some(pre_disp.into_disposition()),
                member_identifier: Some(member_identifier),
                operation: Some(SignatureOperationKind::Sign),
                stage_idempotency_key: Some(Some(stage_key)),
                cause: Some(SignatureErrorCause::RefusalDetail(expected_detail)),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
            });
            (actual, expected)
        });

    // Assert
    assert_eq!(
        default_err,
        build_signature_error(SignatureErrorConstructorParamsOverrides::default())
    );
    assert_eq!(member_err.operation(), SignatureOperationKind::Sign);
    assert_eq!(
        member_err.disposition(),
        SignatureDisposition::PreEffectFailure
    );
    assert_eq!(
        downcast_member,
        Some(&InfallibleTestMemberError {
            label: "hedged-sign",
            inner: InfallibleTestInnerError { code: 42 },
        })
    );
    assert_eq!(downcast_inner, Some(&InfallibleTestInnerError { code: 42 }));
    assert_eq!(
        member_err,
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::PreEffectFailure),
            member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
            operation: Some(SignatureOperationKind::Sign),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                InfallibleTestMemberError {
                    label: "hedged-sign",
                    inner: InfallibleTestInnerError { code: 42 },
                },
            ))),
            unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            ))),
        })
    );
    assert_eq!(
        member_err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                form_descriptor: Some(SigningKeyFormDescriptor::CompositeMlDsa87P384Seed),
                ..SigningKeyConstructorParamsOverrides::default()
            },
        ))
    );
    for (actual, expected) in refusal_outcomes {
        assert_eq!(actual, expected);
        assert_eq!(
            actual.into_unconsumed_signing_material(),
            Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides::default()
            ))
        );
    }
} // new_constructs_sign_pre_effect_errors_infallibly_and_preserves_signing_material

/// Covers: CR-03@v2, BRANCH-NEW-SIGN-WITHOUT-RECOVERY
/// Contract: SignatureError::new admits SignatureErrorClassification::SignWithoutRecovery infallibly across all four SignatureDisposition variants and all seven SignatureSignCause arms with operation Sign and unconsumed_signing_material set to None.
/// Arrange: explicit ObservedSettlementOutcome plus eight SignWithoutRecovery parameter sets covering MemberSource, ReceiptFormRefusal over SigningKey and MessageTranscript, UnselectedIdentifier bound to outer member_identifier, ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput.
/// Act: construct SignatureError::new on each SignWithoutRecovery parameter set, downcast the opaque member error, and compare whole outer errors against build_signature_error.
/// Assert: every constructed error reports operation() == Sign and !has_unconsumed_signing_material(), MemberSource downcasts to InfallibleTestMemberError, and every instance equals its whole expected SignatureError.
#[test]
fn new_constructs_sign_without_recovery_errors_across_every_sign_cause() {
    // Arrange
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let member_params = build_signature_error_params(SignatureErrorParamsOverrides {
        classification: Some(SignatureErrorClassification::SignWithoutRecovery {
            disposition: SignatureDisposition::AmbiguousInFlightFailure,
            cause: SignatureSignCause::MemberSource(Box::new(InfallibleTestMemberError {
                label: "in-flight-adapter",
                inner: InfallibleTestInnerError { code: 504 },
            })),
        }),
        ..SignatureErrorParamsOverrides::default()
    });
    let detail_cases = [
        (
            SignatureIdentifier::MlDsa87,
            SignatureDisposition::ValueRefusal,
            SignatureSignCause::ReceiptFormRefusal {
                expected_slot: SignatureSignInputSlot::SigningKey,
            },
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::SigningKey,
            },
        ),
        (
            SignatureIdentifier::MlDsa65,
            SignatureDisposition::ValueRefusal,
            SignatureSignCause::ReceiptFormRefusal {
                expected_slot: SignatureSignInputSlot::MessageTranscript,
            },
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::MessageTranscript,
            },
        ),
        (
            SignatureIdentifier::P256,
            SignatureDisposition::PreEffectFailure,
            SignatureSignCause::UnselectedIdentifier,
            SignatureRefusalDetail::UnselectedIdentifier {
                identifier: SignatureIdentifier::P256,
            },
        ),
        (
            SignatureIdentifier::Secp256k1,
            SignatureDisposition::SettledPostEffectFailure,
            SignatureSignCause::ReplayedFailure {
                outcome: observed_outcome.clone(),
            },
            SignatureRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
        ),
        (
            SignatureIdentifier::P384,
            SignatureDisposition::AmbiguousInFlightFailure,
            SignatureSignCause::LiveLeaseConflict,
            SignatureRefusalDetail::LiveLeaseConflict,
        ),
        (
            SignatureIdentifier::Ed25519,
            SignatureDisposition::ValueRefusal,
            SignatureSignCause::KeyPayloadMismatch,
            SignatureRefusalDetail::KeyPayloadMismatch,
        ),
        (
            SignatureIdentifier::CompositeMlDsa65P384,
            SignatureDisposition::SettledPostEffectFailure,
            SignatureSignCause::AlreadyClaimedSingleUseOutput,
            SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let member_err = SignatureError::new(member_params);
    let member_downcast = member_err.downcast_member_source::<InfallibleTestMemberError>();
    let detail_outcomes =
        detail_cases.map(|(member_identifier, disposition, cause, expected_detail)| {
            let actual = SignatureError::new(build_signature_error_params(
                SignatureErrorParamsOverrides {
                    member_identifier: Some(member_identifier),
                    classification: Some(SignatureErrorClassification::SignWithoutRecovery {
                        disposition,
                        cause,
                    }),
                    ..SignatureErrorParamsOverrides::default()
                },
            ));
            let expected = build_signature_error(SignatureErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                member_identifier: Some(member_identifier),
                operation: Some(SignatureOperationKind::Sign),
                cause: Some(SignatureErrorCause::RefusalDetail(expected_detail)),
                unconsumed_signing_material: Some(None),
                ..SignatureErrorConstructorParamsOverrides::default()
            });
            (actual, expected, disposition)
        });

    // Assert
    assert_eq!(member_err.operation(), SignatureOperationKind::Sign);
    assert_eq!(
        member_err.disposition(),
        SignatureDisposition::AmbiguousInFlightFailure
    );
    assert!(!member_err.has_unconsumed_signing_material());
    assert_eq!(
        member_downcast,
        Some(&InfallibleTestMemberError {
            label: "in-flight-adapter",
            inner: InfallibleTestInnerError { code: 504 },
        })
    );
    assert_eq!(
        member_err,
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::AmbiguousInFlightFailure),
            operation: Some(SignatureOperationKind::Sign),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                InfallibleTestMemberError {
                    label: "in-flight-adapter",
                    inner: InfallibleTestInnerError { code: 504 },
                },
            ))),
            unconsumed_signing_material: Some(None),
            ..SignatureErrorConstructorParamsOverrides::default()
        })
    );
    for (actual, expected, expected_disposition) in detail_outcomes {
        assert_eq!(actual.operation(), SignatureOperationKind::Sign);
        assert_eq!(actual.disposition(), expected_disposition);
        assert!(!actual.has_unconsumed_signing_material());
        assert_eq!(actual, expected);
    }
} // new_constructs_sign_without_recovery_errors_across_every_sign_cause

/// Covers: CR-03@v2, BRANCH-NEW-VERIFY
/// Contract: SignatureError::new admits SignatureErrorClassification::Verify infallibly across all four SignatureDisposition variants and all seven SignatureVerifyCause arms (including all three SignatureVerifyInputSlot variants) with operation Verify and unconsumed_signing_material set to None.
/// Arrange: explicit ObservedSettlementOutcome plus Verify parameter sets covering MemberSource, ReceiptFormRefusal over VerifyingKey, MessageTranscript, and DigitalSignature, UnselectedIdentifier bound to outer member_identifier, ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput.
/// Act: construct SignatureError::new on each Verify parameter set, downcast the opaque member error, and compare whole outer errors against build_signature_error.
/// Assert: every constructed error reports operation() == Verify and !has_unconsumed_signing_material(), MemberSource downcasts to InfallibleTestMemberError, and every instance equals its whole expected SignatureError.
#[test]
fn new_constructs_verify_errors_across_every_verify_slot_and_cause() {
    // Arrange
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let member_params = build_signature_error_params(SignatureErrorParamsOverrides {
        member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
        stage_idempotency_key: Some(None),
        classification: Some(SignatureErrorClassification::Verify {
            disposition: SignatureDisposition::ValueRefusal,
            cause: SignatureVerifyCause::MemberSource(Box::new(InfallibleTestMemberError {
                label: "verify-signature-mismatch",
                inner: InfallibleTestInnerError { code: 401 },
            })),
        }),
    });
    let detail_cases = [
        (
            SignatureIdentifier::MlDsa87,
            SignatureDisposition::ValueRefusal,
            SignatureVerifyCause::ReceiptFormRefusal {
                expected_slot: SignatureVerifyInputSlot::VerifyingKey,
            },
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::VerifyingKey,
            },
        ),
        (
            SignatureIdentifier::MlDsa65,
            SignatureDisposition::ValueRefusal,
            SignatureVerifyCause::ReceiptFormRefusal {
                expected_slot: SignatureVerifyInputSlot::MessageTranscript,
            },
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::MessageTranscript,
            },
        ),
        (
            SignatureIdentifier::Ed25519,
            SignatureDisposition::ValueRefusal,
            SignatureVerifyCause::ReceiptFormRefusal {
                expected_slot: SignatureVerifyInputSlot::DigitalSignature,
            },
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::DigitalSignature,
            },
        ),
        (
            SignatureIdentifier::P384,
            SignatureDisposition::PreEffectFailure,
            SignatureVerifyCause::UnselectedIdentifier,
            SignatureRefusalDetail::UnselectedIdentifier {
                identifier: SignatureIdentifier::P384,
            },
        ),
        (
            SignatureIdentifier::Secp256k1,
            SignatureDisposition::SettledPostEffectFailure,
            SignatureVerifyCause::ReplayedFailure {
                outcome: observed_outcome.clone(),
            },
            SignatureRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
        ),
        (
            SignatureIdentifier::P256,
            SignatureDisposition::AmbiguousInFlightFailure,
            SignatureVerifyCause::LiveLeaseConflict,
            SignatureRefusalDetail::LiveLeaseConflict,
        ),
        (
            SignatureIdentifier::CompositeMlDsa65P384,
            SignatureDisposition::ValueRefusal,
            SignatureVerifyCause::KeyPayloadMismatch,
            SignatureRefusalDetail::KeyPayloadMismatch,
        ),
        (
            SignatureIdentifier::MlDsa87,
            SignatureDisposition::SettledPostEffectFailure,
            SignatureVerifyCause::AlreadyClaimedSingleUseOutput,
            SignatureRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let member_err = SignatureError::new(member_params);
    let member_downcast = member_err.downcast_member_source::<InfallibleTestMemberError>();
    let detail_outcomes =
        detail_cases.map(|(member_identifier, disposition, cause, expected_detail)| {
            let actual = SignatureError::new(build_signature_error_params(
                SignatureErrorParamsOverrides {
                    member_identifier: Some(member_identifier),
                    stage_idempotency_key: Some(None),
                    classification: Some(SignatureErrorClassification::Verify {
                        disposition,
                        cause,
                    }),
                },
            ));
            let expected = build_signature_error(SignatureErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                member_identifier: Some(member_identifier),
                operation: Some(SignatureOperationKind::Verify),
                stage_idempotency_key: Some(None),
                cause: Some(SignatureErrorCause::RefusalDetail(expected_detail)),
                unconsumed_signing_material: Some(None),
            });
            (actual, expected, disposition)
        });

    // Assert
    assert_eq!(member_err.operation(), SignatureOperationKind::Verify);
    assert_eq!(member_err.disposition(), SignatureDisposition::ValueRefusal);
    assert!(!member_err.has_unconsumed_signing_material());
    assert_eq!(
        member_downcast,
        Some(&InfallibleTestMemberError {
            label: "verify-signature-mismatch",
            inner: InfallibleTestInnerError { code: 401 },
        })
    );
    assert_eq!(
        member_err,
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            member_identifier: Some(SignatureIdentifier::CompositeMlDsa87P384),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(None),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                InfallibleTestMemberError {
                    label: "verify-signature-mismatch",
                    inner: InfallibleTestInnerError { code: 401 },
                },
            ))),
            unconsumed_signing_material: Some(None),
        })
    );
    for (actual, expected, expected_disposition) in detail_outcomes {
        assert_eq!(actual.operation(), SignatureOperationKind::Verify);
        assert_eq!(actual.disposition(), expected_disposition);
        assert!(!actual.has_unconsumed_signing_material());
        assert_eq!(actual, expected);
    }
} // new_constructs_verify_errors_across_every_verify_slot_and_cause
