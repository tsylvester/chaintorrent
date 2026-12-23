//! Unit tests for `MlDsa87Error` inner callee-error preservation and confined local refusals (`CR-03@v2`).

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use entropy_port::acceptance::EntropyCompositionRefusal;
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawFormDescriptor, EntropyIdentifier,
};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, MlDsa87SigningKeyForm, SignatureContextPolicy,
    SignatureDeclarationError, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMessageFormDescriptor, SignatureOperationKind, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};

use crate::error::{
    MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason, MlDsa87ExpandedSigningKeyForm,
    build_ml_dsa_87_error,
};

/// Covers: CR-03@v2, BRANCH-ERROR-PRESERVE-INNER-ENTROPY-ERROR
/// Contract: MlDsa87ErrorReason::Entropy preserves inner EntropyError intact via entropy_error() and Error::source(), while the other five callee-error accessors return None.
/// Arrange: PreEffectFailure EntropyError carrying EntropyDeclarationError::ZeroDrawByteLength as opaque member source alongside an independent expected EntropyError.
/// Act: construct MlDsa87Error and query all six callee-error accessors plus Error::source().
/// Assert: entropy_error() and downcasted Error::source() both equal the expected whole EntropyError with nested EntropyDeclarationError::ZeroDrawByteLength intact, and the other five accessors return None.
#[test]
fn error_preserves_inner_entropy_error_and_chains_error_source() {
    // Arrange
    let inner = EntropyError::from_member_source(build_entropy_member_source_params(
        EntropyDeclarationError::ZeroDrawByteLength,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
        },
    ));
    let expected_inner = EntropyError::from_member_source(build_entropy_member_source_params(
        EntropyDeclarationError::ZeroDrawByteLength,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
        },
    ));
    let err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::Entropy(inner)),
    });

    // Act
    let borrowed = err.entropy_error();
    let chained = err
        .source()
        .and_then(|source| source.downcast_ref::<EntropyError>());

    // Assert
    assert_eq!(borrowed, Some(&expected_inner));
    assert_eq!(chained, Some(&expected_inner));
    assert_eq!(
        borrowed.and_then(EntropyError::downcast_member_source::<EntropyDeclarationError>),
        Some(&EntropyDeclarationError::ZeroDrawByteLength),
    );
    assert_eq!(err.idempotency_primitive_error(), None);
    assert_eq!(err.entropy_declaration_error(), None);
    assert_eq!(err.entropy_composition_refusal(), None);
    assert_eq!(err.signature_declaration_error(), None);
    assert_eq!(err.signature_composition_refusal(), None);
} // error_preserves_inner_entropy_error_and_chains_error_source

/// Covers: CR-03@v2, BRANCH-ERROR-PRESERVE-IDEMPOTENCY-PRIMITIVE-ERROR
/// Contract: MlDsa87ErrorReason::IdempotencyPrimitive preserves inner IdempotencyPrimitiveError intact via idempotency_primitive_error() and Error::source(), while the other five callee-error accessors return None.
/// Arrange: IdempotencyPrimitiveError::EmptyChildIdentityLabel wrapped in MlDsa87Error.
/// Act: query all six callee-error accessors and Error::source().
/// Assert: idempotency_primitive_error() and downcasted Error::source() both equal Some(&EmptyChildIdentityLabel), and the other five accessors return None.
#[test]
fn error_preserves_idempotency_primitive_error_and_chains_error_source() {
    // Arrange
    let err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyChildIdentityLabel,
        )),
    });

    // Act
    let borrowed = err.idempotency_primitive_error();
    let chained = err
        .source()
        .and_then(|source| source.downcast_ref::<IdempotencyPrimitiveError>());

    // Assert
    assert_eq!(
        borrowed,
        Some(&IdempotencyPrimitiveError::EmptyChildIdentityLabel),
    );
    assert_eq!(
        chained,
        Some(&IdempotencyPrimitiveError::EmptyChildIdentityLabel),
    );
    assert_eq!(err.entropy_error(), None);
    assert_eq!(err.entropy_declaration_error(), None);
    assert_eq!(err.entropy_composition_refusal(), None);
    assert_eq!(err.signature_declaration_error(), None);
    assert_eq!(err.signature_composition_refusal(), None);
} // error_preserves_idempotency_primitive_error_and_chains_error_source

/// Covers: CR-03@v2, BRANCH-ERROR-PRESERVE-INNER-ENTROPY-DECLARATION-ERROR
/// Contract: MlDsa87ErrorReason::EntropyDeclaration preserves inner EntropyDeclarationError intact via entropy_declaration_error() and Error::source(), while the other five callee-error accessors return None.
/// Arrange: EntropyDeclarationError::ZeroDrawByteLength wrapped in MlDsa87Error.
/// Act: query all six callee-error accessors and Error::source().
/// Assert: entropy_declaration_error() and downcasted Error::source() both equal Some(&ZeroDrawByteLength), and the other five accessors return None.
#[test]
fn error_preserves_inner_entropy_declaration_error_and_chains_error_source() {
    // Arrange
    let err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::EntropyDeclaration(
            EntropyDeclarationError::ZeroDrawByteLength,
        )),
    });

    // Act
    let borrowed = err.entropy_declaration_error();
    let chained = err
        .source()
        .and_then(|source| source.downcast_ref::<EntropyDeclarationError>());

    // Assert
    assert_eq!(borrowed, Some(&EntropyDeclarationError::ZeroDrawByteLength));
    assert_eq!(chained, Some(&EntropyDeclarationError::ZeroDrawByteLength));
    assert_eq!(err.entropy_error(), None);
    assert_eq!(err.idempotency_primitive_error(), None);
    assert_eq!(err.entropy_composition_refusal(), None);
    assert_eq!(err.signature_declaration_error(), None);
    assert_eq!(err.signature_composition_refusal(), None);
} // error_preserves_inner_entropy_declaration_error_and_chains_error_source

/// Covers: CR-03@v2, BRANCH-ERROR-PRESERVE-INNER-ENTROPY-ACCEPTANCE-REFUSAL
/// Contract: MlDsa87ErrorReason::EntropyAcceptance preserves inner EntropyCompositionRefusal intact via entropy_composition_refusal() and Error::source(), while the other five callee-error accessors return None.
/// Arrange: EntropyCompositionRefusal::ZeroPlanDrawByteLength for Os wrapped in MlDsa87Error.
/// Act: query all six callee-error accessors and Error::source().
/// Assert: entropy_composition_refusal() and downcasted Error::source() both equal Some(&ZeroPlanDrawByteLength { identifier: Os }), and the other five accessors return None.
#[test]
fn error_preserves_inner_entropy_composition_refusal_and_chains_error_source() {
    // Arrange
    let err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::EntropyAcceptance(
            EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                identifier: EntropyIdentifier::Os,
            },
        )),
    });

    // Act
    let borrowed = err.entropy_composition_refusal();
    let chained = err
        .source()
        .and_then(|source| source.downcast_ref::<EntropyCompositionRefusal>());

    // Assert
    assert_eq!(
        borrowed,
        Some(&EntropyCompositionRefusal::ZeroPlanDrawByteLength {
            identifier: EntropyIdentifier::Os,
        }),
    );
    assert_eq!(
        chained,
        Some(&EntropyCompositionRefusal::ZeroPlanDrawByteLength {
            identifier: EntropyIdentifier::Os,
        }),
    );
    assert_eq!(err.entropy_error(), None);
    assert_eq!(err.idempotency_primitive_error(), None);
    assert_eq!(err.entropy_declaration_error(), None);
    assert_eq!(err.signature_declaration_error(), None);
    assert_eq!(err.signature_composition_refusal(), None);
} // error_preserves_inner_entropy_composition_refusal_and_chains_error_source

/// Covers: CR-03@v2, BRANCH-ERROR-PRESERVE-SIGNATURE-DECLARATION-ERROR
/// Contract: MlDsa87ErrorReason::SignatureDeclaration preserves inner SignatureDeclarationError intact via signature_declaration_error() and Error::source(), while the other five callee-error accessors return None.
/// Arrange: SignatureDeclarationError::EmptyProductEncoding wrapped in MlDsa87Error.
/// Act: query all six callee-error accessors and Error::source().
/// Assert: signature_declaration_error() and downcasted Error::source() both equal Some(&EmptyProductEncoding), and the other five accessors return None.
#[test]
fn error_preserves_signature_declaration_error_and_chains_error_source() {
    // Arrange
    let err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SignatureDeclaration(
            SignatureDeclarationError::EmptyProductEncoding,
        )),
    });

    // Act
    let borrowed = err.signature_declaration_error();
    let chained = err
        .source()
        .and_then(|source| source.downcast_ref::<SignatureDeclarationError>());

    // Assert
    assert_eq!(
        borrowed,
        Some(&SignatureDeclarationError::EmptyProductEncoding),
    );
    assert_eq!(
        chained,
        Some(&SignatureDeclarationError::EmptyProductEncoding),
    );
    assert_eq!(err.entropy_error(), None);
    assert_eq!(err.idempotency_primitive_error(), None);
    assert_eq!(err.entropy_declaration_error(), None);
    assert_eq!(err.entropy_composition_refusal(), None);
    assert_eq!(err.signature_composition_refusal(), None);
} // error_preserves_signature_declaration_error_and_chains_error_source

/// Covers: CR-03@v2, BRANCH-ERROR-PRESERVE-SIGNATURE-ACCEPTANCE-REFUSAL
/// Contract: MlDsa87ErrorReason::SignatureAcceptance preserves post-decode SignatureKeyProvenance refusals (CompositeComponentKeyReuseForbidden and ProvenanceSignerCommitmentMismatch) intact via signature_composition_refusal() and Error::source(), while the other five callee-error accessors return None.
/// Arrange: SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden and ProvenanceSignerCommitmentMismatch paired with independent expected values.
/// Act: build MlDsa87Error and query all six callee-error accessors and Error::source() on both refusals.
/// Assert: signature_composition_refusal() and downcasted Error::source() both preserve each refusal unchanged, and the other five accessors return None.
#[test]
fn error_preserves_signature_composition_refusals_and_chains_error_source() {
    // Arrange
    let cases = [
        (
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SignatureAcceptance(
                    SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                        scheme_id: SignatureSchemeId::MlDsa87,
                        isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                    },
                )),
            }),
            SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                scheme_id: SignatureSchemeId::MlDsa87,
                isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            },
        ),
        (
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SignatureAcceptance(
                    SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                        operation: SignatureOperationKind::Verify,
                    },
                )),
            }),
            SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            },
        ),
    ];

    for (err, expected) in cases {
        // Act
        let borrowed = err.signature_composition_refusal();
        let chained = err
            .source()
            .and_then(|source| source.downcast_ref::<SignatureCompositionRefusal>());

        // Assert
        assert_eq!(borrowed, Some(&expected));
        assert_eq!(chained, Some(&expected));
        assert_eq!(err.entropy_error(), None);
        assert_eq!(err.idempotency_primitive_error(), None);
        assert_eq!(err.entropy_declaration_error(), None);
        assert_eq!(err.entropy_composition_refusal(), None);
        assert_eq!(err.signature_declaration_error(), None);
    }
} // error_preserves_signature_composition_refusals_and_chains_error_source

/// Covers: CR-03@v2, BRANCH-ERROR-CONFINED-LOCAL-REFUSAL-NO-SOURCE@v2
/// Contract: all sixteen concrete-originated confined local MlDsa87ErrorReason variants (including KeyCommitmentMismatch) return None from all six callee-error accessors and from Error::source().
/// Arrange: all sixteen concrete-originated built MlDsa87Error variants (plus Verify KeyCommitmentMismatch).
/// Act: inspect all six callee-error accessors and Error::source() on each variant.
/// Assert: all seven queries return None for every confined local variant.
#[test]
fn confined_local_refusals_expose_no_callee_error_or_std_error_source() {
    // Arrange
    let local_errors = vec![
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

    assert_eq!(local_errors.len(), 17);
    for err in local_errors {
        // Act
        let entropy = err.entropy_error();
        let idempotency = err.idempotency_primitive_error();
        let entropy_decl = err.entropy_declaration_error();
        let entropy_acc = err.entropy_composition_refusal();
        let sig_decl = err.signature_declaration_error();
        let sig_acc = err.signature_composition_refusal();
        let lower_source = err.source();

        // Assert
        assert_eq!(entropy, None);
        assert_eq!(idempotency, None);
        assert_eq!(entropy_decl, None);
        assert_eq!(entropy_acc, None);
        assert_eq!(sig_decl, None);
        assert_eq!(sig_acc, None);
        assert!(lower_source.is_none());
    }
} // confined_local_refusals_expose_no_callee_error_or_std_error_source
