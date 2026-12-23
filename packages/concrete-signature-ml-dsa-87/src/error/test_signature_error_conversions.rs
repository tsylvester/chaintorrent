//! Unit tests for `MlDsa87Error` conversions into `SignPreEffect` and `Verify` `SignatureError` values (`CR-03@v2`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::acceptance::SignatureCompositionRefusal;
use signature_port::declaration::{
    ML_DSA_SEED_SIGNING_KEY_BYTES, MlDsa87SigningKeyForm, SignatureContextPolicy,
    SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole, SignatureOperationKind,
    SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor, SigningKeyViewOverrides,
    build_signing_key_view, build_single_use_signing_material,
};
use signature_port::error::{
    SignatureDisposition, SignatureErrorCause, SignatureErrorConstructorParamsOverrides,
    build_signature_error,
};

use crate::declaration::{
    MlDsa87DeclarationFromSettingsParamsOverrides, build_ml_dsa_87_declaration,
};
use crate::error::{
    MlDsa87Error, MlDsa87ErrorParamsOverrides, MlDsa87ErrorReason,
    MlDsa87SignErrorConversionParamsOverrides, MlDsa87VerifyErrorConversionParamsOverrides,
    build_ml_dsa_87_error, build_ml_dsa_87_sign_error_conversion_params,
    build_ml_dsa_87_verify_error_conversion_params,
};

/// Covers: CR-03@v2, BRANCH-INTO-SIGN-SIGNATURE-ERROR-WITH-SINGLE-USE-RECOVERY
/// Contract: into_sign_signature_error boxes MlDsa87Error unchanged into SignPreEffect SignatureError carrying SignatureIdentifier::MlDsa87, pre_effect_disposition, optional StageIdempotencyKey, and move-preserved SingleUseSigningMaterial without leaking secret bytes.
/// Arrange: built MlDsa87Declaration, PreEffectFailure EntropyError inside MlDsa87Error, SingleUseSigningMaterial with sentinel secret bytes, both Some(StageIdempotencyKey) and None conversion parameters, and independent expected whole SignatureError, MlDsa87Error, EntropyError, and SingleUseSigningMaterial values.
/// Act: convert both MlDsa87Error instances via into_sign_signature_error, format Display and Debug, downcast_member_source::<MlDsa87Error>(), and extract unconsumed_signing_material.
/// Assert: both outcomes equal their expected whole SignatureError values, both downcasts equal their expected whole MlDsa87Error values with nested EntropyError and EntropyDeclarationError intact, Display and Debug omit sentinel secret bytes, and extracted SingleUseSigningMaterial equals the expected material in constant time once.
#[test]
fn into_sign_signature_error_preserves_member_source_idempotency_key_and_single_use_material() {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let material = build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            usage_isolation: Some(SignatureKeyUsageIsolation::SingleSchemeIsolated),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
                    }),
                    secret_bytes: Some(b"SIGNING-KEY-SENTINEL-NEVER-LOGGD".to_vec()),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let expected_outer_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                usage_isolation: Some(SignatureKeyUsageIsolation::SingleSchemeIsolated),
                signing_key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
                        }),
                        secret_bytes: Some(b"SIGNING-KEY-SENTINEL-NEVER-LOGGD".to_vec()),
                    },
                )),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let expected_recovered_material =
        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
            form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                usage_isolation: Some(SignatureKeyUsageIsolation::SingleSchemeIsolated),
                signing_key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
                            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
                        }),
                        secret_bytes: Some(b"SIGNING-KEY-SENTINEL-NEVER-LOGGD".to_vec()),
                    },
                )),
                ..SigningKeyViewOverrides::default()
            })),
        });
    let inner_entropy = EntropyError::from_member_source(build_entropy_member_source_params(
        EntropyDeclarationError::ZeroDrawByteLength,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
        },
    ));
    let expected_inner_entropy =
        EntropyError::from_member_source(build_entropy_member_source_params(
            EntropyDeclarationError::ZeroDrawByteLength,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
            },
        ));
    let err_with_material = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::Entropy(inner_entropy)),
    });
    let expected_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::Entropy(
            EntropyError::from_member_source(build_entropy_member_source_params(
                EntropyDeclarationError::ZeroDrawByteLength,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                },
            )),
        )),
    });
    let expected_sig_err_with = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::PreEffectFailure),
        member_identifier: Some(SignatureIdentifier::MlDsa87),
        operation: Some(SignatureOperationKind::Sign),
        stage_idempotency_key: Some(Some(stage_key)),
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                reason: Some(MlDsa87ErrorReason::Entropy(
                    EntropyError::from_member_source(build_entropy_member_source_params(
                        EntropyDeclarationError::ZeroDrawByteLength,
                        EntropyMemberSourceParamsOverrides {
                            disposition: Some(EntropyDisposition::PreEffectFailure),
                        },
                    )),
                )),
            }),
        ))),
        unconsumed_signing_material: Some(Some(expected_outer_material)),
    });
    let params_with_material = build_ml_dsa_87_sign_error_conversion_params(
        &declaration,
        MlDsa87SignErrorConversionParamsOverrides {
            stage_idempotency_key: Some(Some(stage_key)),
            unconsumed_signing_material: Some(Some(material)),
        },
    );
    let err_without_material = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SigningKeyByteWidth {
            key_form: MlDsa87SigningKeyForm::IdentitySeed,
            actual_bytes: 31,
        }),
    });
    let expected_without_member = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SigningKeyByteWidth {
            key_form: MlDsa87SigningKeyForm::IdentitySeed,
            actual_bytes: 31,
        }),
    });
    let expected_sig_err_without =
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            operation: Some(SignatureOperationKind::Sign),
            stage_idempotency_key: Some(None),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(MlDsa87ErrorReason::SigningKeyByteWidth {
                        key_form: MlDsa87SigningKeyForm::IdentitySeed,
                        actual_bytes: 31,
                    }),
                }),
            ))),
            unconsumed_signing_material: Some(None),
        });
    let params_without_material = build_ml_dsa_87_sign_error_conversion_params(
        &declaration,
        MlDsa87SignErrorConversionParamsOverrides {
            stage_idempotency_key: Some(None),
            unconsumed_signing_material: Some(None),
        },
    );

    // Act
    let mut sig_err_with = err_with_material.into_sign_signature_error(params_with_material);
    let sig_err_without = err_without_material.into_sign_signature_error(params_without_material);
    let rendered_display = format!("{sig_err_with}");
    let rendered_debug = format!("{sig_err_with:?}");

    // Assert
    assert_eq!(sig_err_with, expected_sig_err_with);
    let downcast_with = sig_err_with.downcast_member_source::<MlDsa87Error>();
    assert_eq!(downcast_with, Some(&expected_member));
    assert_eq!(
        downcast_with.and_then(MlDsa87Error::entropy_error),
        Some(&expected_inner_entropy),
    );
    assert_eq!(
        downcast_with
            .and_then(MlDsa87Error::entropy_error)
            .and_then(EntropyError::downcast_member_source::<EntropyDeclarationError>),
        Some(&EntropyDeclarationError::ZeroDrawByteLength),
    );
    assert!(!rendered_display.contains("SIGNING-KEY-SENTINEL-NEVER-LOGGD"));
    assert!(!rendered_debug.contains("SIGNING-KEY-SENTINEL-NEVER-LOGGD"));
    assert!(sig_err_with.has_unconsumed_signing_material());
    let recovered = sig_err_with.take_unconsumed_signing_material();
    assert_eq!(recovered, Some(expected_recovered_material));
    assert!(!sig_err_with.has_unconsumed_signing_material());

    assert_eq!(sig_err_without, expected_sig_err_without);
    assert!(!sig_err_without.has_unconsumed_signing_material());
    assert_eq!(
        sig_err_without.downcast_member_source::<MlDsa87Error>(),
        Some(&expected_without_member),
    );
} // into_sign_signature_error_preserves_member_source_idempotency_key_and_single_use_material

/// Covers: CR-03@v2, BRANCH-INTO-VERIFY-SIGNATURE-ERROR
/// Contract: into_verify_signature_error boxes MlDsa87Error unchanged into Verify SignatureError carrying SignatureIdentifier::MlDsa87, disposition, optional StageIdempotencyKey, and zero unconsumed signing material.
/// Arrange: built MlDsa87Declaration, CryptographicVerificationFailed and SignatureAcceptance MlDsa87Error instances, Verify conversion parameters with default Some(stage_key) and None, and independent expected whole SignatureError and MlDsa87Error values.
/// Act: convert both errors via into_verify_signature_error and inspect outer equality, single-use material absence, and downcast_member_source::<MlDsa87Error>().
/// Assert: both outcomes equal their expected whole SignatureError values, neither carries unconsumed signing material, and both downcasts equal their expected whole MlDsa87Error values with preserved SignatureCompositionRefusal.
#[test]
fn into_verify_signature_error_preserves_member_source_and_idempotency_key() {
    // Arrange
    let declaration =
        build_ml_dsa_87_declaration(MlDsa87DeclarationFromSettingsParamsOverrides::default());
    let default_params = build_ml_dsa_87_verify_error_conversion_params(
        &declaration,
        MlDsa87VerifyErrorConversionParamsOverrides::default(),
    );
    let expected_default_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let none_params = build_ml_dsa_87_verify_error_conversion_params(
        &declaration,
        MlDsa87VerifyErrorConversionParamsOverrides {
            stage_idempotency_key: Some(None),
        },
    );
    let verify_fail = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        }),
    });
    let expected_verify_fail = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        }),
    });
    let expected_sig_err_with_key =
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(expected_default_key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(MlDsa87ErrorReason::CryptographicVerificationFailed {
                        layer_role: SignatureLayerRole::HandshakeAndContent,
                        context_policy: SignatureContextPolicy::RequiredNonEmpty,
                    }),
                }),
            ))),
            unconsumed_signing_material: Some(None),
        });
    let acceptance_err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SignatureAcceptance(
            SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            },
        )),
    });
    let expected_acceptance_err = build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
        reason: Some(MlDsa87ErrorReason::SignatureAcceptance(
            SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            },
        )),
    });
    let expected_sig_err_without_key =
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            disposition: Some(SignatureDisposition::ValueRefusal),
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(None),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_ml_dsa_87_error(MlDsa87ErrorParamsOverrides {
                    reason: Some(MlDsa87ErrorReason::SignatureAcceptance(
                        SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                            operation: SignatureOperationKind::Verify,
                        },
                    )),
                }),
            ))),
            unconsumed_signing_material: Some(None),
        });

    // Act
    let sig_err_with_key = verify_fail.into_verify_signature_error(default_params);
    let sig_err_without_key = acceptance_err.into_verify_signature_error(none_params);

    // Assert
    assert_eq!(sig_err_with_key, expected_sig_err_with_key);
    assert!(!sig_err_with_key.has_unconsumed_signing_material());
    assert_eq!(
        sig_err_with_key.downcast_member_source::<MlDsa87Error>(),
        Some(&expected_verify_fail),
    );

    assert_eq!(sig_err_without_key, expected_sig_err_without_key);
    assert!(!sig_err_without_key.has_unconsumed_signing_material());
    let downcast_without = sig_err_without_key.downcast_member_source::<MlDsa87Error>();
    assert_eq!(downcast_without, Some(&expected_acceptance_err));
    assert_eq!(
        downcast_without.and_then(MlDsa87Error::signature_composition_refusal),
        Some(
            &SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Verify,
            }
        ),
    );
} // into_verify_signature_error_preserves_member_source_and_idempotency_key
