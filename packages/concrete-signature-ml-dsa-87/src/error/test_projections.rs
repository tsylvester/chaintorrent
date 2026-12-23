//! Unit tests for `MlDsa87Error::new`, identity and kind projections, and `into_reason` across all twenty-two variants (`CR-03@v2`).

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use entropy_port::acceptance::EntropyCompositionRefusal;
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawFormDescriptor, EntropyIdentifier,
};
use entropy_port::error::{EntropyErrorConstructorParamsOverrides, build_entropy_error};
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, MlDsa87SigningKeyForm, SignatureContextPolicy,
    SignatureDeclarationError, SignatureIdentifier, SignatureLayerRole,
    SignatureMessageFormDescriptor, SignatureOperationKind, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};

use crate::declaration::ML_DSA_87_INNER_ENTROPY_IDENTIFIER;
use crate::error::{
    MlDsa87Error, MlDsa87ErrorKind, MlDsa87ErrorParams, MlDsa87ErrorParamsOverrides,
    MlDsa87ErrorReason, MlDsa87ExpandedSigningKeyForm, build_ml_dsa_87_error,
    build_ml_dsa_87_error_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-03@v2, BRANCH-ERROR-CONSTRUCT-KIND-AND-REASON-PROJECTIONS@v2
/// Contract: MlDsa87Error::new moves params.reason into private custody, projects SignatureIdentifier::MlDsa87, EntropyIdentifier::Os, matching MlDsa87ErrorKind across all 22 variants (including KeyCommitmentMismatch), borrowed reason(), and consuming into_reason(), and MlDsa87Error / MlDsa87ErrorReason / MlDsa87ErrorParams are Send + Sync + 'static.
/// Arrange: all 22 MlDsa87ErrorReason variants paired with their expected MlDsa87ErrorKind and independent expected MlDsa87ErrorReason values, plus built default params and error and a Verify KeyCommitmentMismatch check.
/// Act: construct each MlDsa87Error via MlDsa87Error::new, query member_identifier(), inner_entropy_identifier(), reason(), kind(), reason.kind(), and into_reason().
/// Assert: default construction equals built error, member_identifier is MlDsa87, inner_entropy_identifier is Os, kind matches the expected MlDsa87ErrorKind for all 22 variants (and both Sign and Verify KeyCommitmentMismatch), borrowed reason() and moved into_reason() equal the exact expected reason.
#[test]
fn error_new_and_projections_cover_all_twenty_two_reason_variants() {
    // Arrange
    assert_send_sync_static::<MlDsa87ErrorReason>();
    assert_send_sync_static::<MlDsa87ErrorParams>();
    assert_send_sync_static::<MlDsa87Error>();
    let default_params = build_ml_dsa_87_error_params(MlDsa87ErrorParamsOverrides::default());
    let default_built = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides::default());
    let cases = vec![
        (
            MlDsa87ErrorKind::Entropy,
            MlDsa87ErrorReason::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides::default(),
            )),
            MlDsa87ErrorReason::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides::default(),
            )),
        ),
        (
            MlDsa87ErrorKind::IdempotencyPrimitive,
            MlDsa87ErrorReason::IdempotencyPrimitive(
                IdempotencyPrimitiveError::EmptyChildIdentityLabel,
            ),
            MlDsa87ErrorReason::IdempotencyPrimitive(
                IdempotencyPrimitiveError::EmptyChildIdentityLabel,
            ),
        ),
        (
            MlDsa87ErrorKind::EntropyDeclaration,
            MlDsa87ErrorReason::EntropyDeclaration(EntropyDeclarationError::ZeroDrawByteLength),
            MlDsa87ErrorReason::EntropyDeclaration(EntropyDeclarationError::ZeroDrawByteLength),
        ),
        (
            MlDsa87ErrorKind::EntropyAcceptance,
            MlDsa87ErrorReason::EntropyAcceptance(
                EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                    identifier: EntropyIdentifier::Os,
                },
            ),
            MlDsa87ErrorReason::EntropyAcceptance(
                EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                    identifier: EntropyIdentifier::Os,
                },
            ),
        ),
        (
            MlDsa87ErrorKind::SignatureDeclaration,
            MlDsa87ErrorReason::SignatureDeclaration(
                SignatureDeclarationError::EmptyProductEncoding,
            ),
            MlDsa87ErrorReason::SignatureDeclaration(
                SignatureDeclarationError::EmptyProductEncoding,
            ),
        ),
        (
            MlDsa87ErrorKind::SignatureAcceptance,
            MlDsa87ErrorReason::SignatureAcceptance(
                SignatureCompositionRefusal::ZeroProvenanceCommitment,
            ),
            MlDsa87ErrorReason::SignatureAcceptance(
                SignatureCompositionRefusal::ZeroProvenanceCommitment,
            ),
        ),
        (
            MlDsa87ErrorKind::UnexpectedEntropyDrawForm,
            MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                actual_form: EntropyDrawFormDescriptor::SecretRandomBytes {
                    draw_byte_length: 64,
                },
            },
            MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                actual_form: EntropyDrawFormDescriptor::SecretRandomBytes {
                    draw_byte_length: 64,
                },
            },
        ),
        (
            MlDsa87ErrorKind::EntropyDrawByteWidth,
            MlDsa87ErrorReason::EntropyDrawByteWidth { actual_bytes: 16 },
            MlDsa87ErrorReason::EntropyDrawByteWidth { actual_bytes: 16 },
        ),
        (
            MlDsa87ErrorKind::DisallowedLayerRole,
            MlDsa87ErrorReason::DisallowedLayerRole {
                layer_role: SignatureLayerRole::UpstreamIngestAttestation,
            },
            MlDsa87ErrorReason::DisallowedLayerRole {
                layer_role: SignatureLayerRole::UpstreamIngestAttestation,
            },
        ),
        (
            MlDsa87ErrorKind::DisallowedMessageForm,
            MlDsa87ErrorReason::DisallowedMessageForm {
                message_form: SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
            },
            MlDsa87ErrorReason::DisallowedMessageForm {
                message_form: SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
            },
        ),
        (
            MlDsa87ErrorKind::DisallowedSigningKeyForm,
            MlDsa87ErrorReason::DisallowedSigningKeyForm {
                key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            },
            MlDsa87ErrorReason::DisallowedSigningKeyForm {
                key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            },
        ),
        (
            MlDsa87ErrorKind::DisallowedVerifyingKeyForm,
            MlDsa87ErrorReason::DisallowedVerifyingKeyForm {
                key_form: VerifyingKeyFormDescriptor::Secp256k1,
            },
            MlDsa87ErrorReason::DisallowedVerifyingKeyForm {
                key_form: VerifyingKeyFormDescriptor::Secp256k1,
            },
        ),
        (
            MlDsa87ErrorKind::DisallowedDigitalSignatureForm,
            MlDsa87ErrorReason::DisallowedDigitalSignatureForm {
                signature_form: DigitalSignatureFormDescriptor::EcdsaP256,
            },
            MlDsa87ErrorReason::DisallowedDigitalSignatureForm {
                signature_form: DigitalSignatureFormDescriptor::EcdsaP256,
            },
        ),
        (
            MlDsa87ErrorKind::SigningKeyByteWidth,
            MlDsa87ErrorReason::SigningKeyByteWidth {
                key_form: MlDsa87SigningKeyForm::IdentitySeed,
                actual_bytes: 31,
            },
            MlDsa87ErrorReason::SigningKeyByteWidth {
                key_form: MlDsa87SigningKeyForm::IdentitySeed,
                actual_bytes: 31,
            },
        ),
        (
            MlDsa87ErrorKind::MalformedExpandedSigningKey,
            MlDsa87ErrorReason::MalformedExpandedSigningKey {
                key_form: MlDsa87ExpandedSigningKeyForm::PqAnchor,
            },
            MlDsa87ErrorReason::MalformedExpandedSigningKey {
                key_form: MlDsa87ExpandedSigningKeyForm::PqAnchor,
            },
        ),
        (
            MlDsa87ErrorKind::VerifyingKeyByteWidth,
            MlDsa87ErrorReason::VerifyingKeyByteWidth {
                actual_bytes: 2_591,
            },
            MlDsa87ErrorReason::VerifyingKeyByteWidth {
                actual_bytes: 2_591,
            },
        ),
        (
            MlDsa87ErrorKind::MalformedVerifyingKey,
            MlDsa87ErrorReason::MalformedVerifyingKey,
            MlDsa87ErrorReason::MalformedVerifyingKey,
        ),
        (
            MlDsa87ErrorKind::DomainContextLengthOutOfBounds,
            MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                actual_bytes: 0,
            },
            MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                actual_bytes: 0,
            },
        ),
        (
            MlDsa87ErrorKind::HedgedSigningRejected,
            MlDsa87ErrorReason::HedgedSigningRejected {
                key_form: MlDsa87SigningKeyForm::PqAnchorExpanded,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                context_bytes: 29,
            },
            MlDsa87ErrorReason::HedgedSigningRejected {
                key_form: MlDsa87SigningKeyForm::PqAnchorExpanded,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                context_bytes: 29,
            },
        ),
        (
            MlDsa87ErrorKind::SignatureByteWidth,
            MlDsa87ErrorReason::SignatureByteWidth {
                actual_bytes: 4_626,
            },
            MlDsa87ErrorReason::SignatureByteWidth {
                actual_bytes: 4_626,
            },
        ),
        (
            MlDsa87ErrorKind::CryptographicVerificationFailed,
            MlDsa87ErrorReason::CryptographicVerificationFailed {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
            },
            MlDsa87ErrorReason::CryptographicVerificationFailed {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
            },
        ),
        (
            MlDsa87ErrorKind::KeyCommitmentMismatch,
            MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Sign,
            },
            MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Sign,
            },
        ),
    ];

    assert_eq!(MlDsa87Error::new(default_params), default_built);
    assert_eq!(cases.len(), MlDsa87ErrorKind::ALL.len());
    for (expected_kind, reason, expected_reason) in cases {
        // Act
        let reason_kind = reason.kind();
        let err = MlDsa87Error::new(build_ml_dsa_87_error_params(MlDsa87ErrorParamsOverrides {
            reason: Some(reason),
        }));
        let member_id = err.member_identifier();
        let inner_entropy_id = err.inner_entropy_identifier();
        let err_kind = err.kind();
        let borrowed_matches = err.reason() == &expected_reason;
        let moved_reason = err.into_reason();

        // Assert
        assert_eq!(member_id, SignatureIdentifier::MlDsa87);
        assert_eq!(inner_entropy_id, ML_DSA_87_INNER_ENTROPY_IDENTIFIER);
        assert_eq!(inner_entropy_id, EntropyIdentifier::Os);
        assert_eq!(reason_kind, expected_kind);
        assert_eq!(err_kind, expected_kind);
        assert!(borrowed_matches);
        assert_eq!(moved_reason, expected_reason);
    }

    let verify_commitment =
        MlDsa87Error::new(build_ml_dsa_87_error_params(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            }),
        }));
    assert_eq!(
        verify_commitment.kind(),
        MlDsa87ErrorKind::KeyCommitmentMismatch
    );
    assert_eq!(
        verify_commitment.into_reason(),
        MlDsa87ErrorReason::KeyCommitmentMismatch {
            operation: SignatureOperationKind::Verify,
        },
    );
} // error_new_and_projections_cover_all_twenty_two_reason_variants
