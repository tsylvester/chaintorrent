//! Unit tests for `MlDsa87Error` and `MlDsa87ErrorReason` pre-effect and family failure dispositions (`CR-03@v2`).

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use entropy_port::acceptance::EntropyCompositionRefusal;
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawFormDescriptor, EntropyIdentifier,
};
use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, MlDsa87SigningKeyForm, SignatureContextPolicy,
    SignatureDeclarationError, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};
use signature_port::error::{SignatureDisposition, SignaturePreEffectDisposition};

use crate::error::{
    MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, MlDsa87ExpandedSigningKeyForm,
    build_ml_dsa_87_error,
};

/// Covers: CR-03@v2, BRANCH-DISPOSITION-INNER-ENTROPY-VALUE-REFUSAL
/// Contract: MlDsa87ErrorReason::Entropy wrapping a ValueRefusal EntropyError maps to SignaturePreEffectDisposition::ValueRefusal and SignatureDisposition::ValueRefusal.
/// Arrange: ValueRefusal EntropyError wrapped in MlDsa87Error.
/// Act: evaluate reason.pre_effect_disposition(), err.pre_effect_disposition(), and err.disposition().
/// Assert: pre_effect_disposition equals SignaturePreEffectDisposition::ValueRefusal and disposition equals SignatureDisposition::ValueRefusal.
#[test]
fn disposition_preserves_value_refusal_for_inner_entropy_value_refusal() {
    // Arrange
    let inner = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::ValueRefusal),
        cause: None,
    });
    let err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::Entropy(inner)),
    });

    // Act
    let reason_pre = err.reason().pre_effect_disposition();
    let err_pre = err.pre_effect_disposition();
    let full = err.disposition();

    // Assert
    assert_eq!(reason_pre, SignaturePreEffectDisposition::ValueRefusal);
    assert_eq!(err_pre, SignaturePreEffectDisposition::ValueRefusal);
    assert_eq!(full, SignatureDisposition::ValueRefusal);
} // disposition_preserves_value_refusal_for_inner_entropy_value_refusal

/// Covers: CR-03@v2, BRANCH-DISPOSITION-COLLABORATOR-PRE-EFFECT-FAILURE
/// Contract: non-ValueRefusal inner EntropyError dispositions (PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure) plus IdempotencyPrimitive, EntropyDeclaration, EntropyAcceptance, UnexpectedEntropyDrawForm, and EntropyDrawByteWidth all map to SignaturePreEffectDisposition::PreEffectFailure and SignatureDisposition::PreEffectFailure.
/// Arrange: all three non-ValueRefusal EntropyDisposition variants and all five other inner-collaborator failure reasons wrapped in built MlDsa87Error instances.
/// Act: evaluate pre_effect_disposition() and disposition() for each case.
/// Assert: every case returns SignaturePreEffectDisposition::PreEffectFailure and SignatureDisposition::PreEffectFailure.
#[test]
fn disposition_classifies_collaborator_failures_as_pre_effect_failure() {
    // Arrange
    let cases = vec![
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                    cause: None,
                },
            ))),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::SettledPostEffectFailure),
                    cause: None,
                },
            ))),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
                    cause: None,
                },
            ))),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::IdempotencyPrimitive(
                IdempotencyPrimitiveError::EmptyChildIdentityLabel,
            )),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::EntropyDeclaration(
                EntropyDeclarationError::ZeroDrawByteLength,
            )),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::EntropyAcceptance(
                EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                    identifier: EntropyIdentifier::Os,
                },
            )),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                actual_form: EntropyDrawFormDescriptor::SecretRandomBytes {
                    draw_byte_length: 64,
                },
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::EntropyDrawByteWidth { actual_bytes: 16 }),
        }),
    ];

    for err in cases {
        // Act
        let reason_pre = err.reason().pre_effect_disposition();
        let err_pre = err.pre_effect_disposition();
        let full = err.disposition();

        // Assert
        assert_eq!(reason_pre, SignaturePreEffectDisposition::PreEffectFailure);
        assert_eq!(err_pre, SignaturePreEffectDisposition::PreEffectFailure);
        assert_eq!(full, SignatureDisposition::PreEffectFailure);
    }
} // disposition_classifies_collaborator_failures_as_pre_effect_failure

/// Covers: CR-03@v2, BRANCH-DISPOSITION-SIGNATURE-AND-FIPS204-VALUE-REFUSAL@v2
/// Contract: SignatureDeclaration, SignatureAcceptance, all five Disallowed* form/role variants, and all nine confined FIPS 204 / CT-KEY-COMMIT-V1 key/context/signing/signature/verification/commitment refusal variants map to SignaturePreEffectDisposition::ValueRefusal and SignatureDisposition::ValueRefusal.
/// Arrange: SignatureDeclaration, SignatureAcceptance, and the fourteen signature/FIPS-204/CT-KEY-COMMIT-V1 confined local reasons (covering both Sign and Verify KeyCommitmentMismatch) wrapped in built MlDsa87Error instances.
/// Act: evaluate pre_effect_disposition() and disposition() for each error.
/// Assert: every case returns SignaturePreEffectDisposition::ValueRefusal and SignatureDisposition::ValueRefusal.
#[test]
fn disposition_classifies_signature_and_fips204_refusals_as_value_refusal() {
    // Arrange
    let cases = vec![
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::SignatureDeclaration(
                SignatureDeclarationError::EmptyProductEncoding,
            )),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::SignatureAcceptance(
                SignatureCompositionRefusal::ZeroProvenanceCommitment,
            )),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::DisallowedLayerRole {
                layer_role: SignatureLayerRole::UpstreamIngestAttestation,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::DisallowedMessageForm {
                message_form: SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::DisallowedSigningKeyForm {
                key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::DisallowedVerifyingKeyForm {
                key_form: VerifyingKeyFormDescriptor::Secp256k1,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::DisallowedDigitalSignatureForm {
                signature_form: DigitalSignatureFormDescriptor::EcdsaP256,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::SigningKeyByteWidth {
                key_form: MlDsa87SigningKeyForm::IdentitySeed,
                actual_bytes: 31,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::MalformedExpandedSigningKey {
                key_form: MlDsa87ExpandedSigningKeyForm::PqAnchor,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::VerifyingKeyByteWidth {
                actual_bytes: 2_591,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::MalformedVerifyingKey),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                actual_bytes: 0,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::HedgedSigningRejected {
                key_form: MlDsa87SigningKeyForm::PqAnchorExpanded,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                context_bytes: 29,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::SignatureByteWidth {
                actual_bytes: 4_626,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Sign,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            }),
        }),
    ];

    assert_eq!(cases.len(), 17);
    for err in cases {
        // Act
        let reason_pre = err.reason().pre_effect_disposition();
        let err_pre = err.pre_effect_disposition();
        let full = err.disposition();

        // Assert
        assert_eq!(reason_pre, SignaturePreEffectDisposition::ValueRefusal);
        assert_eq!(err_pre, SignaturePreEffectDisposition::ValueRefusal);
        assert_eq!(full, SignatureDisposition::ValueRefusal);
    }
} // disposition_classifies_signature_and_fips204_refusals_as_value_refusal
