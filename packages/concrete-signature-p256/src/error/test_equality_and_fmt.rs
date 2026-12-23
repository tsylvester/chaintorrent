//! Unit tests covering unconditional `PartialEq` / `Eq` (match and mismatch across reasons,
//! single-use presence, form descriptors, and test-mode secret content) and secret-free `Debug`
//! and `Display` rendering across `P256Error`, `P256ErrorClassification`, and `P256ErrorParams`
//! (`CR-03`, `LC08`).

use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    ECDSA_P256_SIGNING_KEY_BYTES, SignatureContextPolicy, SignatureDeclarationError,
    SignatureLayerRole, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    build_single_use_signing_material,
};

use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorParamsOverrides, P256SignDeclarationStage,
    P256SignErrorReason, P256VerifyDeclarationStage, P256VerifyErrorReason, build_p256_error,
    build_p256_error_params,
};

use super::test::build_p256_single_use_material;

const fn assert_eq_trait<T: Eq>() {}

/// Covers: CR-03, LC08, BRANCH-ERROR-EQUALITY-MATCH, BRANCH-ERROR-EQUALITY-MISMATCH
/// Contract: P256Error::eq returns true when reason and unconsumed_signing_material match (including identical SingleUseSigningMaterial under test/test-support) and false when reason, material presence, form descriptor, or test-mode secret content differs.
/// Arrange: identical pairs of Sign (with and without SingleUseSigningMaterial) and Verify errors, plus mismatched pairs differing by reason, operation, material presence, form descriptor, and secret scalar bytes.
/// Act: evaluate == and != across every matching and mismatched pair and assert P256Error: Eq.
/// Assert: all matching pairs satisfy == (and reflexive/symmetric Eq), and all mismatched pairs satisfy !=.
#[test]
fn error_equality_matches_identical_errors_and_detects_every_mismatch_axis() {
    // Arrange
    let sign_with_mat_a = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x19_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x2A,
            )),
        }),
    });
    let sign_with_mat_b = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x19_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x2A,
            )),
        }),
    });
    let sign_diff_secret = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_p256_single_use_material(
                [0x91_u8; ECDSA_P256_SIGNING_KEY_BYTES],
                0x2A,
            )),
        }),
    });
    let sign_diff_form = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
                    view: None,
                },
            )),
        }),
    });
    let sign_no_mat_a = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: None,
        }),
    });
    let sign_no_mat_b = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: None,
        }),
    });
    let sign_diff_reason = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Sign {
            reason: P256SignErrorReason::SigningFailed,
            unconsumed_signing_material: None,
        }),
    });
    let verify_a = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::VerificationFailed,
        }),
    });
    let verify_b = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::VerificationFailed,
        }),
    });

    // Act
    assert_eq_trait::<P256Error>();
    let sign_reflexive_eq = sign_with_mat_a == sign_with_mat_a;
    let same_sign_eq = sign_with_mat_a == sign_with_mat_b;
    let same_sign_sym_eq = sign_with_mat_b == sign_with_mat_a;
    let sign_no_mat_reflexive_eq = sign_no_mat_a == sign_no_mat_a;
    let same_sign_no_mat_eq = sign_no_mat_a == sign_no_mat_b;
    let same_sign_no_mat_sym_eq = sign_no_mat_b == sign_no_mat_a;
    let verify_reflexive_eq = verify_a == verify_a;
    let same_verify_eq = verify_a == verify_b;
    let same_verify_sym_eq = verify_b == verify_a;
    let diff_secret_ne = sign_with_mat_a != sign_diff_secret;
    let diff_form_ne = sign_with_mat_a != sign_diff_form;
    let diff_presence_ne = sign_with_mat_a != sign_no_mat_a;
    let diff_reason_ne = sign_no_mat_a != sign_diff_reason;
    let diff_operation_ne = sign_no_mat_a != verify_a;

    // Assert
    assert!(sign_reflexive_eq);
    assert!(same_sign_eq);
    assert!(same_sign_sym_eq);
    assert!(sign_no_mat_reflexive_eq);
    assert!(same_sign_no_mat_eq);
    assert!(same_sign_no_mat_sym_eq);
    assert!(verify_reflexive_eq);
    assert!(same_verify_eq);
    assert!(same_verify_sym_eq);
    assert!(diff_secret_ne);
    assert!(diff_form_ne);
    assert!(diff_presence_ne);
    assert!(diff_reason_ne);
    assert!(diff_operation_ne);
} // error_equality_matches_identical_errors_and_detects_every_mismatch_axis

/// Covers: CR-03, LC08, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on P256Error plus Debug on P256ErrorClassification and P256ErrorParams render canonical .name() spellings, non-secret byte bounds, upstream Display text, and form-descriptor-only SingleUseSigningMaterial without leaking raw secret scalars or commitments.
/// Arrange: sentinel 32-byte ASCII secret scalar inside SingleUseSigningMaterial, P256ErrorClassification, P256ErrorParams, and P256Error values covering every Sign and Verify P256ErrorReason variant.
/// Act: format P256ErrorClassification and P256ErrorParams with Debug, and format every P256Error variant with both Display and Debug.
/// Assert: classification and params Debug strings omit the raw secret sentinel bytes and render "EcdsaP256IdentityScalar"; every P256Error Display omits the sentinel bytes and renders "p256", operation name, reason kind name, and expected stage/layer/context/bounds/form-descriptor text; every P256Error Debug omits the sentinel bytes and renders "P256Error", "p256", operation name, and reason kind name.
#[test]
fn debug_and_display_render_canonical_metadata_and_never_leak_secret_bytes() {
    // Arrange
    let sentinel_secret = *b"P256-SENTINEL-SECRET-SCALAR-0001";
    let sentinel_str = "P256-SENTINEL-SECRET-SCALAR-0001";
    let classification = P256ErrorClassification::Sign {
        reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
        unconsumed_signing_material: Some(build_p256_single_use_material(sentinel_secret, 0xAB)),
    };
    let params = build_p256_error_params(P256ErrorParamsOverrides {
        classification: Some(classification),
    });

    let error_cases = [
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::SignatureAcceptance(
                        SignatureCompositionRefusal::ZeroProvenanceCommitment,
                    ),
                    unconsumed_signing_material: Some(build_p256_single_use_material(
                        sentinel_secret,
                        0xAB,
                    )),
                }),
            }),
            vec![
                "p256",
                "sign",
                "signature_acceptance",
                "ecdsa_p256_identity_scalar",
            ],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::SignatureDeclaration {
                        stage: P256SignDeclarationStage::DigitalSignatureOutputEncode,
                        source: SignatureDeclarationError::EmptyProductEncoding,
                    },
                    unconsumed_signing_material: None,
                }),
            }),
            vec![
                "p256",
                "sign",
                "signature_declaration",
                "digital_signature_output_encode",
            ],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::DomainContextOutsideStageBounds {
                        min_bytes: 1,
                        max_bytes: 255,
                        actual_bytes: 0,
                    },
                    unconsumed_signing_material: None,
                }),
            }),
            vec![
                "p256",
                "sign",
                "domain_context_outside_stage_bounds",
                "1..=255",
                "0",
            ],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::ExcludedKeyCommitment,
                    unconsumed_signing_material: None,
                }),
            }),
            vec!["p256", "sign", "excluded_key_commitment"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::InvalidSigningKeyScalar,
                    unconsumed_signing_material: None,
                }),
            }),
            vec!["p256", "sign", "invalid_signing_key_scalar"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::SigningKeyCommitmentMismatch,
                    unconsumed_signing_material: None,
                }),
            }),
            vec!["p256", "sign", "signing_key_commitment_mismatch"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Sign {
                    reason: P256SignErrorReason::SigningFailed,
                    unconsumed_signing_material: None,
                }),
            }),
            vec!["p256", "sign", "signing_failed"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::SignatureAcceptance(
                        SignatureCompositionRefusal::ZeroProvenanceCommitment,
                    ),
                }),
            }),
            vec!["p256", "verify", "signature_acceptance"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::SignatureDeclaration {
                        stage: P256VerifyDeclarationStage::VerificationOutputEncode,
                        source: SignatureDeclarationError::NonCanonicalProductEncoding,
                    },
                }),
            }),
            vec![
                "p256",
                "verify",
                "signature_declaration",
                "verification_output_encode",
            ],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::DomainContextOutsideStageBounds {
                        min_bytes: 1,
                        max_bytes: 64,
                        actual_bytes: 99,
                    },
                }),
            }),
            vec![
                "p256",
                "verify",
                "domain_context_outside_stage_bounds",
                "1..=64",
                "99",
            ],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::ExcludedKeyCommitment,
                }),
            }),
            vec!["p256", "verify", "excluded_key_commitment"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::InvalidVerifyingKeyEncoding,
                }),
            }),
            vec!["p256", "verify", "invalid_verifying_key_encoding"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::VerifyingKeyCommitmentMismatch,
                }),
            }),
            vec!["p256", "verify", "verifying_key_commitment_mismatch"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::SignerKeyCommitmentMismatch,
                }),
            }),
            vec!["p256", "verify", "signer_key_commitment_mismatch"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::SignatureLayerOrContextMismatch {
                        expected_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                        actual_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
                        expected_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                        actual_context_policy: SignatureContextPolicy::EmptyExternalStandard,
                    },
                }),
            }),
            vec![
                "p256",
                "verify",
                "signature_layer_or_context_mismatch",
                "base_chain_account_and_intent",
                "claim_voucher_attestation",
                "required_non_empty",
                "empty_external_standard",
            ],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::InvalidSignatureEncoding,
                }),
            }),
            vec!["p256", "verify", "invalid_signature_encoding"],
        ),
        (
            build_p256_error(P256ErrorParamsOverrides {
                classification: Some(P256ErrorClassification::Verify {
                    reason: P256VerifyErrorReason::VerificationFailed,
                }),
            }),
            vec!["p256", "verify", "verification_failed"],
        ),
    ];

    // Act
    let classification_debug = format!("{:?}", params.classification);
    let params_debug = format!("{params:?}");
    let rendered_cases: Vec<(String, String, Vec<&str>)> = error_cases
        .into_iter()
        .map(|(err, required_tokens)| (err.to_string(), format!("{err:?}"), required_tokens))
        .collect();

    // Assert
    assert!(classification_debug.contains("EcdsaP256IdentityScalar"));
    assert!(!classification_debug.contains(sentinel_str));
    assert!(params_debug.contains("EcdsaP256IdentityScalar"));
    assert!(!params_debug.contains(sentinel_str));
    for (display_rendered, debug_rendered, required_tokens) in rendered_cases {
        assert!(!display_rendered.contains(sentinel_str));
        assert!(!debug_rendered.contains(sentinel_str));
        for token in &required_tokens {
            assert!(
                display_rendered.contains(token),
                "Display missing token `{token}`: {display_rendered}",
            );
        }
        assert!(debug_rendered.contains("P256Error"));
        for token in required_tokens.iter().take(3) {
            assert!(
                debug_rendered.contains(token),
                "Debug missing token `{token}`: {debug_rendered}",
            );
        }
    }
} // debug_and_display_render_canonical_metadata_and_never_leak_secret_bytes
