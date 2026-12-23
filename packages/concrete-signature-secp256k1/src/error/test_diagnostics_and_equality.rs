//! Unit tests for `std::error::Error::source` chaining, `PartialEq`/`Eq` semantics, and secret-free `Debug`/`Display` diagnostics across all owned types in [`super`] (`CR-03`, `X33`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureContextPolicy,
    SignatureDeclarationError, SignatureLayerRole, SigningKeyConstructorParamsOverrides,
    SigningKeyFormDescriptor, SigningKeyViewOverrides, build_signature_byte_width_bounds,
    build_signing_key_view, build_single_use_signing_material,
};

use crate::declaration::{
    SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS, SECP256K1_MEMBER_IDENTIFIER,
    SECP256K1_SIGNATURE_BYTE_MAX, SECP256K1_SIGNATURE_BYTE_MIN, SECP256K1_SIGNING_KEY_SCALAR_BYTES,
};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorCause, Secp256k1ErrorClassification, Secp256k1ErrorOverrides,
    Secp256k1ErrorParamsOverrides, Secp256k1ReceiptRefusalOperation,
    Secp256k1ReceiptRefusalParamsOverrides, Secp256k1SignReason, Secp256k1VerifyReason,
    build_secp256k1_error, build_secp256k1_error_params, build_secp256k1_receipt_refusal_params,
};

struct DelegatedSourceOutcome {
    reason_src: Option<SignatureDeclarationError>,
    cause_src: Option<SignatureDeclarationError>,
    error_src: Option<SignatureDeclarationError>,
    expected: SignatureDeclarationError,
}

/// Covers: CR-03, BRANCH-ERROR-SOURCE-DECLARATION-DELEGATED
/// Contract: Error::source delegates strictly to carried SignatureDeclarationError values across all four Sign variants and all four Verify variants through reason, cause, and Secp256k1Error.
/// Arrange: all four SignatureDeclarationError-carrying Secp256k1SignReason variants and all four SignatureDeclarationError-carrying Secp256k1VerifyReason variants.
/// Act: evaluate std::error::Error::source on each reason, its Secp256k1ErrorCause, and its Secp256k1Error, and downcast to SignatureDeclarationError.
/// Assert: every source() returns Some referencing the exact carried SignatureDeclarationError.
#[test]
fn error_source_delegates_to_carried_signature_declaration_error() {
    // Arrange
    let sign_cases = [
        (
            Secp256k1SignReason::SigningKeyReceipt(SignatureDeclarationError::EmptyProductEncoding),
            SignatureDeclarationError::EmptyProductEncoding,
        ),
        (
            Secp256k1SignReason::MessageReceipt(
                SignatureDeclarationError::NonCanonicalProductEncoding,
            ),
            SignatureDeclarationError::NonCanonicalProductEncoding,
        ),
        (
            Secp256k1SignReason::SingleUseCustody(
                SignatureDeclarationError::ProductFrameLengthOverflow,
            ),
            SignatureDeclarationError::ProductFrameLengthOverflow,
        ),
        (
            Secp256k1SignReason::SignatureProduct(
                SignatureDeclarationError::UnsupportedEncodingVersion { wire_code: 99 },
            ),
            SignatureDeclarationError::UnsupportedEncodingVersion { wire_code: 99 },
        ),
    ];
    let verify_cases = [
        (
            Secp256k1VerifyReason::VerifyingKeyReceipt(
                SignatureDeclarationError::EmptyProductEncoding,
            ),
            SignatureDeclarationError::EmptyProductEncoding,
        ),
        (
            Secp256k1VerifyReason::MessageReceipt(
                SignatureDeclarationError::NonCanonicalProductEncoding,
            ),
            SignatureDeclarationError::NonCanonicalProductEncoding,
        ),
        (
            Secp256k1VerifyReason::DigitalSignatureReceipt(
                SignatureDeclarationError::ProductFrameLengthOverflow,
            ),
            SignatureDeclarationError::ProductFrameLengthOverflow,
        ),
        (
            Secp256k1VerifyReason::VerificationProduct(
                SignatureDeclarationError::UnsupportedEncodingVersion { wire_code: 77 },
            ),
            SignatureDeclarationError::UnsupportedEncodingVersion { wire_code: 77 },
        ),
    ];

    // Act
    let sign_results: Vec<DelegatedSourceOutcome> = sign_cases
        .into_iter()
        .map(|(reason, expected)| {
            let cause = Secp256k1ErrorCause::Sign(reason.clone());
            let error = build_secp256k1_error(Secp256k1ErrorOverrides {
                classification: Some(Secp256k1ErrorClassification::Sign {
                    reason: reason.clone(),
                    unconsumed_signing_material: None,
                }),
            });
            DelegatedSourceOutcome {
                reason_src: reason
                    .source()
                    .and_then(|err| err.downcast_ref::<SignatureDeclarationError>())
                    .cloned(),
                cause_src: cause
                    .source()
                    .and_then(|err| err.downcast_ref::<SignatureDeclarationError>())
                    .cloned(),
                error_src: error
                    .source()
                    .and_then(|err| err.downcast_ref::<SignatureDeclarationError>())
                    .cloned(),
                expected,
            }
        })
        .collect();
    let verify_results: Vec<DelegatedSourceOutcome> = verify_cases
        .into_iter()
        .map(|(reason, expected)| {
            let cause = Secp256k1ErrorCause::Verify(reason.clone());
            let error = build_secp256k1_error(Secp256k1ErrorOverrides {
                classification: Some(Secp256k1ErrorClassification::Verify {
                    reason: reason.clone(),
                }),
            });
            DelegatedSourceOutcome {
                reason_src: reason
                    .source()
                    .and_then(|err| err.downcast_ref::<SignatureDeclarationError>())
                    .cloned(),
                cause_src: cause
                    .source()
                    .and_then(|err| err.downcast_ref::<SignatureDeclarationError>())
                    .cloned(),
                error_src: error
                    .source()
                    .and_then(|err| err.downcast_ref::<SignatureDeclarationError>())
                    .cloned(),
                expected,
            }
        })
        .collect();

    // Assert
    for outcome in sign_results.into_iter().chain(verify_results) {
        assert_eq!(outcome.reason_src, Some(outcome.expected.clone()));
        assert_eq!(outcome.cause_src, Some(outcome.expected.clone()));
        assert_eq!(outcome.error_src, Some(outcome.expected));
    }
} // error_source_delegates_to_carried_signature_declaration_error

/// Covers: CR-03, X33, BRANCH-ERROR-SOURCE-CONFINED-LEAF
/// Contract: Error::source returns None for all confined leaf Sign and Verify refusal variants so zero k256 vendor error handles cross the boundary.
/// Arrange: all seven confined leaf Secp256k1SignReason variants and all eleven confined leaf Secp256k1VerifyReason variants.
/// Act: evaluate std::error::Error::source on each reason, its Secp256k1ErrorCause, and its Secp256k1Error.
/// Assert: every source() returns None.
#[test]
fn error_source_returns_none_for_every_confined_leaf_variant() {
    // Arrange
    let bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(16),
            max_bytes: Some(16),
        });
    let sign_leaves = [
        Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        },
        Secp256k1SignReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1SignReason::DomainContextOutsideDeclaredBounds {
            declared_bounds: bounds,
            actual_bytes: 64,
        },
        Secp256k1SignReason::DisallowedSignerKeyCommitment,
        Secp256k1SignReason::InvalidSigningKeyScalar { actual_bytes: 31 },
        Secp256k1SignReason::SigningKeyCommitmentMismatch,
        Secp256k1SignReason::DeterministicSigningRefused,
    ];
    let verify_leaves = [
        Secp256k1VerifyReason::PqRotationAndMigrationAuthorityDenied {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        },
        Secp256k1VerifyReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::ChainPqNativeIntent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1VerifyReason::DomainContextOutsideDeclaredBounds {
            declared_bounds: bounds,
            actual_bytes: 64,
        },
        Secp256k1VerifyReason::DisallowedSignerKeyCommitment,
        Secp256k1VerifyReason::SignerKeyCommitmentMismatch,
        Secp256k1VerifyReason::SignatureLayerOrContextMismatch {
            message_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            signature_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
            message_context_policy: SignatureContextPolicy::EmptyExternalStandard,
            signature_context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1VerifyReason::InvalidVerifyingKeyEncoding { actual_bytes: 32 },
        Secp256k1VerifyReason::VerifyingKeyCommitmentMismatch,
        Secp256k1VerifyReason::InvalidSignatureEncoding { actual_bytes: 63 },
        Secp256k1VerifyReason::NonCanonicalHighSSignature,
        Secp256k1VerifyReason::VerificationRejected,
    ];

    // Act
    let sign_sources: Vec<(bool, bool, bool)> = sign_leaves
        .into_iter()
        .map(|reason| {
            let cause = Secp256k1ErrorCause::Sign(reason.clone());
            let error = build_secp256k1_error(Secp256k1ErrorOverrides {
                classification: Some(Secp256k1ErrorClassification::Sign {
                    reason: reason.clone(),
                    unconsumed_signing_material: None,
                }),
            });
            (
                reason.source().is_none(),
                cause.source().is_none(),
                error.source().is_none(),
            )
        })
        .collect();
    let verify_sources: Vec<(bool, bool, bool)> = verify_leaves
        .into_iter()
        .map(|reason| {
            let cause = Secp256k1ErrorCause::Verify(reason.clone());
            let error = build_secp256k1_error(Secp256k1ErrorOverrides {
                classification: Some(Secp256k1ErrorClassification::Verify {
                    reason: reason.clone(),
                }),
            });
            (
                reason.source().is_none(),
                cause.source().is_none(),
                error.source().is_none(),
            )
        })
        .collect();

    // Assert
    assert_eq!(sign_sources.len(), 7);
    assert_eq!(verify_sources.len(), 11);
    for (reason_none, cause_none, error_none) in sign_sources.into_iter().chain(verify_sources) {
        assert!(reason_none);
        assert!(cause_none);
        assert!(error_none);
    }
} // error_source_returns_none_for_every_confined_leaf_variant

/// Covers: CR-03, BRANCH-ERROR-EQUALITY-MATCH, BRANCH-ERROR-EQUALITY-MISMATCH
/// Contract: Secp256k1Error::eq returns true when cause and unconsumed_signing_material match (including constant-time material equality under test configuration) and false when cause, material presence, form descriptor, or secret content differs.
/// Arrange: pairs of Secp256k1Error values matching on None material, matching on identical SingleUseSigningMaterial, differing on cause, differing on presence, differing on SigningKeyFormDescriptor, and differing on secret scalar bytes.
/// Act: evaluate == and != across every pair.
/// Assert: matching pairs compare equal and every mismatching pair compares not equal.
#[test]
fn error_equality_matches_and_detects_cause_metadata_and_secret_mismatches() {
    // Arrange
    let none_a = build_secp256k1_error(Secp256k1ErrorOverrides::default());
    let none_b = build_secp256k1_error(Secp256k1ErrorOverrides::default());
    let same_mat_a = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            )),
        }),
    });
    let same_mat_b = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            )),
        }),
    });
    let diff_cause = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::DeterministicSigningRefused,
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            )),
        }),
    });
    let diff_form = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
                    ..SigningKeyConstructorParamsOverrides::default()
                },
            )),
        }),
    });
    let diff_secret = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    view: Some(build_signing_key_view(SigningKeyViewOverrides {
                        scheme_id: Some(SignatureSchemeId::Secp256k1),
                        signing_key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    SigningKeyFormDescriptor::Secp256k1IdentityScalar
                                        .raw_key_secret_form_descriptor(),
                                ),
                                secret_bytes: Some(vec![
                                    0x22_u8;
                                    SECP256K1_SIGNING_KEY_SCALAR_BYTES
                                ]),
                            },
                        )),
                        ..SigningKeyViewOverrides::default()
                    })),
                },
            )),
        }),
    });
    let verify_err = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: Secp256k1VerifyReason::VerificationRejected,
        }),
    });

    // Act
    let match_none = none_a == none_b;
    let match_material = same_mat_a == same_mat_b;
    let mismatch_cause = same_mat_a == diff_cause;
    let mismatch_presence = same_mat_a == none_a;
    let mismatch_form = same_mat_a == diff_form;
    let mismatch_secret = same_mat_a == diff_secret;
    let mismatch_operation = none_a == verify_err;

    // Assert
    assert!(match_none);
    assert!(match_material);
    assert!(!mismatch_cause);
    assert!(!mismatch_presence);
    assert!(!mismatch_form);
    assert!(!mismatch_secret);
    assert!(!mismatch_operation);
} // error_equality_matches_and_detects_cause_metadata_and_secret_mismatches

/// Covers: CR-03, X33, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across Secp256k1SignReason, Secp256k1VerifyReason, Secp256k1ErrorCause, Secp256k1ErrorClassification, Secp256k1ErrorParams, Secp256k1ReceiptRefusalOperation, Secp256k1ReceiptRefusalParams, and Secp256k1Error render canonical identifier spellings, declared width bounds, secret-free upstream Display summaries, and form-descriptor-only SingleUseSigningMaterial diagnostics while never emitting raw secret bytes or vendor error text.
/// Arrange: all eleven Secp256k1SignReason variants, all fifteen Secp256k1VerifyReason variants, and move-only error/classification/parameter values carrying a SingleUseSigningMaterial containing the 32-byte ASCII sentinel "SECP256K1-SECRET-SCALAR-SENTINEL".
/// Act: format every value via std::fmt::Debug and Display where implemented.
/// Assert: canonical .name() spellings and declared width bounds (32, [33, 64, 65], 64..=65) appear in diagnostics, form descriptors appear without raw bytes, and the ASCII secret sentinel never appears in any Debug or Display output.
#[test]
fn debug_and_display_render_canonical_spellings_and_bounds_without_secret_leakage() {
    // Arrange
    const SENTINEL_TEXT: &str = "SECP256K1-SECRET-SCALAR-SENTINEL";
    let sentinel_bytes: [u8; SECP256K1_SIGNING_KEY_SCALAR_BYTES] =
        *b"SECP256K1-SECRET-SCALAR-SENTINEL";
    let bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(16),
            max_bytes: Some(16),
        });

    let sign_reasons = [
        Secp256k1SignReason::SigningKeyReceipt(SignatureDeclarationError::EmptyProductEncoding),
        Secp256k1SignReason::MessageReceipt(SignatureDeclarationError::NonCanonicalProductEncoding),
        Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        },
        Secp256k1SignReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1SignReason::DomainContextOutsideDeclaredBounds {
            declared_bounds: bounds,
            actual_bytes: 32,
        },
        Secp256k1SignReason::DisallowedSignerKeyCommitment,
        Secp256k1SignReason::InvalidSigningKeyScalar { actual_bytes: 31 },
        Secp256k1SignReason::SigningKeyCommitmentMismatch,
        Secp256k1SignReason::DeterministicSigningRefused,
        Secp256k1SignReason::SingleUseCustody(
            SignatureDeclarationError::ProductFrameLengthOverflow,
        ),
        Secp256k1SignReason::SignatureProduct(SignatureDeclarationError::EmptyProductEncoding),
    ];
    let verify_reasons = [
        Secp256k1VerifyReason::VerifyingKeyReceipt(SignatureDeclarationError::EmptyProductEncoding),
        Secp256k1VerifyReason::MessageReceipt(
            SignatureDeclarationError::NonCanonicalProductEncoding,
        ),
        Secp256k1VerifyReason::DigitalSignatureReceipt(
            SignatureDeclarationError::ProductFrameLengthOverflow,
        ),
        Secp256k1VerifyReason::PqRotationAndMigrationAuthorityDenied {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        },
        Secp256k1VerifyReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::ChainPqNativeIntent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1VerifyReason::DomainContextOutsideDeclaredBounds {
            declared_bounds: bounds,
            actual_bytes: 40,
        },
        Secp256k1VerifyReason::DisallowedSignerKeyCommitment,
        Secp256k1VerifyReason::SignerKeyCommitmentMismatch,
        Secp256k1VerifyReason::SignatureLayerOrContextMismatch {
            message_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            signature_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
            message_context_policy: SignatureContextPolicy::EmptyExternalStandard,
            signature_context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        Secp256k1VerifyReason::InvalidVerifyingKeyEncoding { actual_bytes: 32 },
        Secp256k1VerifyReason::VerifyingKeyCommitmentMismatch,
        Secp256k1VerifyReason::InvalidSignatureEncoding { actual_bytes: 63 },
        Secp256k1VerifyReason::NonCanonicalHighSSignature,
        Secp256k1VerifyReason::VerificationRejected,
        Secp256k1VerifyReason::VerificationProduct(SignatureDeclarationError::EmptyProductEncoding),
    ];

    let error_params = build_secp256k1_error_params(Secp256k1ErrorParamsOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::InvalidSigningKeyScalar { actual_bytes: 31 },
            unconsumed_signing_material: Some(build_single_use_signing_material(
                SigningKeyConstructorParamsOverrides {
                    form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                    view: Some(build_signing_key_view(SigningKeyViewOverrides {
                        scheme_id: Some(SignatureSchemeId::Secp256k1),
                        signing_key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(
                                    SigningKeyFormDescriptor::Secp256k1IdentityScalar
                                        .raw_key_secret_form_descriptor(),
                                ),
                                secret_bytes: Some(sentinel_bytes.to_vec()),
                            },
                        )),
                        ..SigningKeyViewOverrides::default()
                    })),
                },
            )),
        }),
    });
    let verify_classification = Secp256k1ErrorClassification::Verify {
        reason: Secp256k1VerifyReason::InvalidSignatureEncoding { actual_bytes: 63 },
    };
    let sign_refusal_params =
        build_secp256k1_receipt_refusal_params(Secp256k1ReceiptRefusalParamsOverrides {
            refusal: Some(SignatureCompositionRefusal::UnacceptedSigningKeyForm {
                member_identifier: SECP256K1_MEMBER_IDENTIFIER,
                form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            }),
            operation: Some(Secp256k1ReceiptRefusalOperation::Sign {
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(SigningKeyFormDescriptor::Secp256k1IdentityScalar),
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SignatureSchemeId::Secp256k1),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        SigningKeyFormDescriptor::Secp256k1IdentityScalar
                                            .raw_key_secret_form_descriptor(),
                                    ),
                                    secret_bytes: Some(sentinel_bytes.to_vec()),
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                    },
                )),
            }),
            ..Secp256k1ReceiptRefusalParamsOverrides::default()
        });
    let verify_refusal_params =
        build_secp256k1_receipt_refusal_params(Secp256k1ReceiptRefusalParamsOverrides {
            refusal: Some(SignatureCompositionRefusal::ZeroProvenanceCommitment),
            stage_idempotency_key: Some(None),
            operation: Some(Secp256k1ReceiptRefusalOperation::Verify),
        });

    // Act
    let params_debug = format!("{error_params:?}");
    let verify_class_debug = format!("{verify_classification:?}");
    let sign_refusal_debug = format!("{sign_refusal_params:?}");
    let verify_refusal_debug = format!("{verify_refusal_params:?}");
    let sign_err = Secp256k1Error::new(error_params);
    let sign_err_display = sign_err.to_string();
    let sign_err_debug = format!("{sign_err:?}");

    let sign_rendered: Vec<String> = sign_reasons
        .iter()
        .map(|reason| {
            let cause = Secp256k1ErrorCause::Sign(reason.clone());
            format!("{reason} | {cause} | {reason:?} | {cause:?}")
        })
        .collect();
    let verify_rendered: Vec<String> = verify_reasons
        .iter()
        .map(|reason| {
            let cause = Secp256k1ErrorCause::Verify(reason.clone());
            format!("{reason} | {cause} | {reason:?} | {cause:?}")
        })
        .collect();

    // Assert
    assert_eq!(sign_rendered.len(), 11);
    assert_eq!(verify_rendered.len(), 15);
    assert!(sign_rendered[2].contains(SECP256K1_MEMBER_IDENTIFIER.name()));
    assert!(sign_rendered[2].contains(SignatureLayerRole::PqAnchorRotationAndMigration.name()));
    assert!(sign_rendered[3].contains(SignatureLayerRole::HandshakeAndContent.name()));
    assert!(sign_rendered[3].contains(SignatureContextPolicy::RequiredNonEmpty.name()));
    assert!(sign_rendered[6].contains(&SECP256K1_SIGNING_KEY_SCALAR_BYTES.to_string()));
    assert!(verify_rendered[8].contains(SignatureLayerRole::BaseChainAccountAndIntent.name()));
    assert!(verify_rendered[8].contains(SignatureLayerRole::ClaimVoucherAttestation.name()));
    assert!(verify_rendered[8].contains(SignatureContextPolicy::EmptyExternalStandard.name()));
    assert!(verify_rendered[8].contains(SignatureContextPolicy::RequiredNonEmpty.name()));
    assert!(verify_rendered[9].contains(&format!("{SECP256K1_ACCEPTED_PUBLIC_KEY_WIDTHS:?}")));
    assert!(verify_rendered[11].contains(&format!(
        "{SECP256K1_SIGNATURE_BYTE_MIN}..={SECP256K1_SIGNATURE_BYTE_MAX}"
    )));

    assert!(sign_err_display.contains(SECP256K1_MEMBER_IDENTIFIER.name()));
    assert!(sign_err_display.contains("sign"));
    assert!(sign_err_display.contains("value_refusal"));
    assert!(sign_err_display.contains(SigningKeyFormDescriptor::Secp256k1IdentityScalar.name()));
    assert!(sign_err_debug.contains(SECP256K1_MEMBER_IDENTIFIER.name()));
    assert!(sign_err_debug.contains(SigningKeyFormDescriptor::Secp256k1IdentityScalar.name()));
    assert!(params_debug.contains(SigningKeyFormDescriptor::Secp256k1IdentityScalar.name()));
    assert!(verify_class_debug.contains("InvalidSignatureEncoding"));
    assert!(sign_refusal_debug.contains(SigningKeyFormDescriptor::Secp256k1IdentityScalar.name()));
    assert!(sign_refusal_debug.contains("ed25519_identity_seed"));
    assert!(verify_refusal_debug.contains("Verify"));

    for output in [
        params_debug.as_str(),
        verify_class_debug.as_str(),
        sign_refusal_debug.as_str(),
        verify_refusal_debug.as_str(),
        sign_err_display.as_str(),
        sign_err_debug.as_str(),
    ] {
        assert!(!output.contains(SENTINEL_TEXT));
    }
    for output in sign_rendered.iter().chain(verify_rendered.iter()) {
        assert!(!output.is_empty());
        assert!(!output.contains(SENTINEL_TEXT));
        assert!(!output.contains("k256::"));
    }
} // debug_and_display_render_canonical_spellings_and_bounds_without_secret_leakage
