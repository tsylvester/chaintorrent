//! Unit tests for structural `PartialEq` and `Eq` on `MlDsa87Error`, `MlDsa87ErrorReason`, and `MlDsa87ErrorParams` (`CR-03@v2`).

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use entropy_port::acceptance::EntropyCompositionRefusal;
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawFormDescriptor, EntropyIdentifier,
};
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorConstructorParamsOverrides,
    EntropyMemberSourceParamsOverrides, build_entropy_error, build_entropy_member_source_params,
};
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, MlDsa87SigningKeyForm, SignatureContextPolicy,
    SignatureDeclarationError, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};

use crate::error::{
    MlDsa87ErrorKind, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason,
    MlDsa87ExpandedSigningKeyForm, build_ml_dsa_87_error, build_ml_dsa_87_error_params,
};

/// Covers: CR-03@v2, BRANCH-ERROR-STRUCTURAL-EQUALITY@v2
/// Contract: derived PartialEq and Eq on MlDsa87Error, MlDsa87ErrorReason, and MlDsa87ErrorParams compare active variants and fields structurally across all 22 variants (including KeyCommitmentMismatch), delegating inner error equality including EntropyError's opaque-source outer comparison.
/// Arrange: two independently built lists of all 22 MlDsa87Error variants, PreEffectFailure and ValueRefusal EntropyError pairs, same-variant field-differing pairs (including Sign vs Verify KeyCommitmentMismatch), and built MlDsa87ErrorParams values.
/// Act: compare matching pairs, cross-variant pairs, same-variant field-differing pairs, and MlDsa87ErrorParams pairs with == and !=.
/// Assert: every identical pair compares equal across MlDsa87Error, MlDsa87ErrorReason, and MlDsa87ErrorParams, every cross-variant pair compares unequal, same-variant different-field pairs compare unequal, and EntropyError opaque-source outer equality matches equal dispositions while separating distinct dispositions.
#[test]
fn structural_equality_matches_identical_variants_and_distinguishes_differences() {
    // Arrange
    let first_list = vec![
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides::default(),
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
                key_form: MlDsa87SigningKeyForm::IdentityExpanded,
                actual_bytes: 32,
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
                actual_bytes: 256,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::HedgedSigningRejected {
                key_form: MlDsa87SigningKeyForm::PqAnchorSeed,
                context_policy: SignatureContextPolicy::EmptyExternalStandard,
                context_bytes: 0,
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
    ];
    let second_list = vec![
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::Entropy(build_entropy_error(
                EntropyErrorConstructorParamsOverrides::default(),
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
                key_form: MlDsa87SigningKeyForm::IdentityExpanded,
                actual_bytes: 32,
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
                actual_bytes: 256,
            }),
        }),
        build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
            reason: Some(MlDsa87ErrorReason::HedgedSigningRejected {
                key_form: MlDsa87SigningKeyForm::PqAnchorSeed,
                context_policy: SignatureContextPolicy::EmptyExternalStandard,
                context_bytes: 0,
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
    ];
    let entropy_pre_a = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::Entropy(
            EntropyError::from_member_source(build_entropy_member_source_params(
                EntropyDeclarationError::ZeroDrawByteLength,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
        )),
    });
    let entropy_pre_b = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::Entropy(
            EntropyError::from_member_source(build_entropy_member_source_params(
                EntropyDeclarationError::UnknownIdentifierSpelling,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
        )),
    });
    let entropy_val = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::Entropy(
            EntropyError::from_member_source(build_entropy_member_source_params(
                EntropyDeclarationError::ZeroDrawByteLength,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::ValueRefusal),
                },
            )),
        )),
    });
    let width_31 = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SigningKeyByteWidth {
            key_form: MlDsa87SigningKeyForm::IdentitySeed,
            actual_bytes: 31,
        }),
    });
    let width_33 = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SigningKeyByteWidth {
            key_form: MlDsa87SigningKeyForm::IdentitySeed,
            actual_bytes: 33,
        }),
    });
    let commit_sign = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
            operation: SignatureOperationKind::Sign,
        }),
    });
    let commit_verify = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
            operation: SignatureOperationKind::Verify,
        }),
    });
    let params_a = build_ml_dsa_87_error_params(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::MalformedVerifyingKey),
    });
    let params_b = build_ml_dsa_87_error_params(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::MalformedVerifyingKey),
    });
    let params_c = build_ml_dsa_87_error_params(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SignatureByteWidth { actual_bytes: 10 }),
    });

    // Act
    let entropy_pre_equal = entropy_pre_a == entropy_pre_b;
    let entropy_val_equal = entropy_pre_a == entropy_val;
    let width_equal = width_31 == width_33;
    let commit_op_equal = commit_sign == commit_verify;
    let params_same_equal = params_a == params_b;
    let params_diff_equal = params_a == params_c;

    // Assert
    assert!(entropy_pre_equal);
    assert!(!entropy_val_equal);
    assert!(!width_equal);
    assert!(!commit_op_equal);
    assert!(params_same_equal);
    assert!(!params_diff_equal);
    assert_eq!(first_list.len(), MlDsa87ErrorKind::ALL.len());
    assert_eq!(second_list.len(), MlDsa87ErrorKind::ALL.len());
    for (left_idx, left_err) in first_list.iter().enumerate() {
        for (right_idx, right_err) in second_list.iter().enumerate() {
            if left_idx == right_idx {
                assert_eq!(left_err, right_err);
                assert_eq!(left_err.reason(), right_err.reason());
            } else {
                assert_ne!(left_err, right_err);
                assert_ne!(left_err.reason(), right_err.reason());
            }
        }
    }
} // structural_equality_matches_identical_variants_and_distinguishes_differences
