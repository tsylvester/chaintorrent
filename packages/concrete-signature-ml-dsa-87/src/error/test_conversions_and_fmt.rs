//! Unit tests for secret-free and vendor-free `Display` and `Debug` formatting on `MlDsa87Error` (`CR-03@v2`).

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use entropy_port::acceptance::EntropyCompositionRefusal;
use entropy_port::declaration::{
    EntropyDeclarationError, EntropyDrawFormDescriptor, EntropyIdentifier,
};
use entropy_port::error::{EntropyErrorConstructorParamsOverrides, build_entropy_error};
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, MlDsa87SigningKeyForm, SignatureContextPolicy,
    SignatureDeclarationError, SignatureLayerRole, SignatureMessageFormDescriptor,
    SignatureOperationKind, SigningKeyFormDescriptor, VerifyingKeyFormDescriptor,
};

use crate::error::{
    MlDsa87Error, MlDsa87ErrorKind, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason,
    MlDsa87ExpandedSigningKeyForm, build_ml_dsa_87_error, build_ml_dsa_87_error_params,
};

/// Covers: CR-03@v2, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-AND-VENDOR-FREE@v2
/// Contract: Display and Debug across all 22 MlDsa87ErrorReason variants (including KeyCommitmentMismatch for both Sign and Verify) render canonical snake-case identifier spellings, declared widths, or inner error Display text without Debug-spelled identifiers, raw secret or commitment bytes, or vendor crate names ("fips204", "tiny-keccak", "tiny_keccak").
/// Arrange: all 22 distinct built MlDsa87Error variants paired with their expected canonical substrings, plus a Sign KeyCommitmentMismatch check.
/// Act: format each MlDsa87Error with Display and Debug, plus MlDsa87ErrorReason and MlDsa87ErrorParams with Debug.
/// Assert: Display contains every expected canonical token, omits PascalCase Debug identifier spellings and vendor crate names, and Debug on MlDsa87Error, MlDsa87ErrorReason, and MlDsa87ErrorParams is non-empty and omits vendor crate names.
#[test]
fn display_and_debug_across_all_twenty_two_variants_are_canonical_and_vendor_free() {
    // Arrange
    let cases: Vec<(MlDsa87ErrorKind, MlDsa87Error, &'static [&'static str])> = vec![
        (
            MlDsa87ErrorKind::Entropy,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::Entropy(build_entropy_error(
                    EntropyErrorConstructorParamsOverrides::default(),
                ))),
            }),
            &["ml_dsa_87", "entropy", "os"],
        ),
        (
            MlDsa87ErrorKind::IdempotencyPrimitive,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::IdempotencyPrimitive(
                    IdempotencyPrimitiveError::EmptyChildIdentityLabel,
                )),
            }),
            &["ml_dsa_87", "idempotency_primitive"],
        ),
        (
            MlDsa87ErrorKind::EntropyDeclaration,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::EntropyDeclaration(
                    EntropyDeclarationError::ZeroDrawByteLength,
                )),
            }),
            &["ml_dsa_87", "entropy_declaration", "os"],
        ),
        (
            MlDsa87ErrorKind::EntropyAcceptance,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::EntropyAcceptance(
                    EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                        identifier: EntropyIdentifier::Os,
                    },
                )),
            }),
            &["ml_dsa_87", "entropy_acceptance", "os"],
        ),
        (
            MlDsa87ErrorKind::SignatureDeclaration,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SignatureDeclaration(
                    SignatureDeclarationError::EmptyProductEncoding,
                )),
            }),
            &["ml_dsa_87", "signature_declaration"],
        ),
        (
            MlDsa87ErrorKind::SignatureAcceptance,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SignatureAcceptance(
                    SignatureCompositionRefusal::ZeroProvenanceCommitment,
                )),
            }),
            &["ml_dsa_87", "signature_acceptance"],
        ),
        (
            MlDsa87ErrorKind::UnexpectedEntropyDrawForm,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::UnexpectedEntropyDrawForm {
                    actual_form: EntropyDrawFormDescriptor::SecretRandomBytes {
                        draw_byte_length: 64,
                    },
                }),
            }),
            &[
                "ml_dsa_87",
                "unexpected_entropy_draw_form",
                "os",
                "32B",
                "64B",
            ],
        ),
        (
            MlDsa87ErrorKind::EntropyDrawByteWidth,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::EntropyDrawByteWidth { actual_bytes: 16 }),
            }),
            &["ml_dsa_87", "entropy_draw_byte_width", "os", "32", "16"],
        ),
        (
            MlDsa87ErrorKind::DisallowedLayerRole,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::DisallowedLayerRole {
                    layer_role: SignatureLayerRole::UpstreamIngestAttestation,
                }),
            }),
            &[
                "ml_dsa_87",
                "disallowed_layer_role",
                "upstream_ingest_attestation",
            ],
        ),
        (
            MlDsa87ErrorKind::DisallowedMessageForm,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::DisallowedMessageForm {
                    message_form: SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
                }),
            }),
            &[
                "ml_dsa_87",
                "disallowed_message_form",
                "base_chain_eip712_digest_intent",
            ],
        ),
        (
            MlDsa87ErrorKind::DisallowedSigningKeyForm,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::DisallowedSigningKeyForm {
                    key_form: SigningKeyFormDescriptor::Ed25519IdentitySeed,
                }),
            }),
            &[
                "ml_dsa_87",
                "disallowed_signing_key_form",
                "ed25519_identity_seed",
            ],
        ),
        (
            MlDsa87ErrorKind::DisallowedVerifyingKeyForm,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::DisallowedVerifyingKeyForm {
                    key_form: VerifyingKeyFormDescriptor::Secp256k1,
                }),
            }),
            &[
                "ml_dsa_87",
                "disallowed_verifying_key_form",
                "verifying_key_secp256k1",
            ],
        ),
        (
            MlDsa87ErrorKind::DisallowedDigitalSignatureForm,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::DisallowedDigitalSignatureForm {
                    signature_form: DigitalSignatureFormDescriptor::EcdsaP256,
                }),
            }),
            &[
                "ml_dsa_87",
                "disallowed_digital_signature_form",
                "digital_signature_p256",
            ],
        ),
        (
            MlDsa87ErrorKind::SigningKeyByteWidth,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SigningKeyByteWidth {
                    key_form: MlDsa87SigningKeyForm::IdentityExpanded,
                    actual_bytes: 32,
                }),
            }),
            &[
                "ml_dsa_87",
                "signing_key_byte_width",
                "ml_dsa_87_identity_expanded",
                "4896",
                "32",
            ],
        ),
        (
            MlDsa87ErrorKind::MalformedExpandedSigningKey,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::MalformedExpandedSigningKey {
                    key_form: MlDsa87ExpandedSigningKeyForm::PqAnchor,
                }),
            }),
            &[
                "ml_dsa_87",
                "malformed_expanded_signing_key",
                "ml_dsa_87_pq_anchor_expanded",
                "4896",
            ],
        ),
        (
            MlDsa87ErrorKind::VerifyingKeyByteWidth,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::VerifyingKeyByteWidth {
                    actual_bytes: 2_591,
                }),
            }),
            &["ml_dsa_87", "verifying_key_byte_width", "2592", "2591"],
        ),
        (
            MlDsa87ErrorKind::MalformedVerifyingKey,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::MalformedVerifyingKey),
            }),
            &["ml_dsa_87", "malformed_verifying_key", "2592"],
        ),
        (
            MlDsa87ErrorKind::DomainContextLengthOutOfBounds,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::DomainContextLengthOutOfBounds {
                    context_policy: SignatureContextPolicy::RequiredNonEmpty,
                    actual_bytes: 256,
                }),
            }),
            &[
                "ml_dsa_87",
                "domain_context_length_out_of_bounds",
                "required_non_empty",
                "1..=255",
                "256",
            ],
        ),
        (
            MlDsa87ErrorKind::HedgedSigningRejected,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::HedgedSigningRejected {
                    key_form: MlDsa87SigningKeyForm::PqAnchorSeed,
                    context_policy: SignatureContextPolicy::EmptyExternalStandard,
                    context_bytes: 0,
                }),
            }),
            &[
                "ml_dsa_87",
                "hedged_signing_rejected",
                "ml_dsa_87_pq_anchor_seed",
                "empty_external_standard",
                "0..=0",
            ],
        ),
        (
            MlDsa87ErrorKind::SignatureByteWidth,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::SignatureByteWidth {
                    actual_bytes: 4_626,
                }),
            }),
            &["ml_dsa_87", "signature_byte_width", "4627", "4626"],
        ),
        (
            MlDsa87ErrorKind::CryptographicVerificationFailed,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
                    layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                    context_policy: SignatureContextPolicy::RequiredNonEmpty,
                }),
            }),
            &[
                "ml_dsa_87",
                "cryptographic_verification_failed",
                "pq_anchor_rotation_and_migration",
                "required_non_empty",
            ],
        ),
        (
            MlDsa87ErrorKind::KeyCommitmentMismatch,
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
                    operation: SignatureOperationKind::Verify,
                }),
            }),
            &[
                "ml_dsa_87",
                "key_commitment_mismatch",
                "CT-KEY-COMMIT-V1",
                "verify",
            ],
        ),
    ];

    assert_eq!(cases.len(), MlDsa87ErrorKind::ALL.len());
    for (kind, err, expected_tokens) in cases {
        // Act
        let display_text = format!("{err}");
        let err_debug = format!("{err:?}");
        let reason_debug = format!("{:?}", err.reason());
        let params = build_ml_dsa_87_error_params(MlDsa87ErrorParamsOverrides {
            reason: Some(err.into_reason()),
        });
        let params_debug = format!("{params:?}");

        // Assert
        assert!(
            display_text.contains(kind.name()),
            "Display '{display_text}' must contain kind '{}'",
            kind.name(),
        );
        for token in expected_tokens {
            assert!(
                display_text.contains(token),
                "Display '{display_text}' for kind '{}' must contain '{token}'",
                kind.name(),
            );
        }
        assert!(!display_text.contains("MlDsa87"));
        assert!(!display_text.contains("fips204"));
        assert!(!display_text.contains("tiny-keccak"));
        assert!(!display_text.contains("tiny_keccak"));
        assert!(!err_debug.is_empty());
        assert!(!err_debug.contains("fips204"));
        assert!(!err_debug.contains("tiny-keccak"));
        assert!(!err_debug.contains("tiny_keccak"));
        assert!(!reason_debug.is_empty());
        assert!(!reason_debug.contains("fips204"));
        assert!(!reason_debug.contains("tiny-keccak"));
        assert!(!reason_debug.contains("tiny_keccak"));
        assert!(!params_debug.is_empty());
        assert!(!params_debug.contains("fips204"));
        assert!(!params_debug.contains("tiny-keccak"));
        assert!(!params_debug.contains("tiny_keccak"));
    }

    let sign_commitment_err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::KeyCommitmentMismatch {
            operation: SignatureOperationKind::Sign,
        }),
    });
    let sign_commitment_display = format!("{sign_commitment_err}");
    assert!(sign_commitment_display.contains("ml_dsa_87"));
    assert!(sign_commitment_display.contains("key_commitment_mismatch"));
    assert!(sign_commitment_display.contains("CT-KEY-COMMIT-V1"));
    assert!(sign_commitment_display.contains("sign"));
    assert!(!sign_commitment_display.contains("Sign"));
    assert!(!sign_commitment_display.contains("fips204"));
    assert!(!sign_commitment_display.contains("tiny-keccak"));
    assert!(!sign_commitment_display.contains("tiny_keccak"));
} // display_and_debug_across_all_twenty_two_variants_are_canonical_and_vendor_free
