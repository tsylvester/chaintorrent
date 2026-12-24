//! Unit tests covering pre-effect `<Secp256k1Concrete as ISignaturePort>::sign` failures (deterministic signing refusal, digital-signature product construction failure, and single-use custody commit failure) with move recovery (`CR-03`).

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseScope, SingleUseWrapperError,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureViewOverrides,
    SignatureDeclarationError, SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides,
    SigningMaterialSlot, build_digital_signature_constructor_params, build_digital_signature_view,
    build_signing_key_view, build_single_use_signing_material,
};
use signature_port::error::{
    SignatureError, SignatureErrorClassification, SignatureErrorParamsOverrides,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, build_signature_error_params,
};

use crate::concrete::Secp256k1Concrete;
use crate::concrete::crypto::sign_prehash_slice_canonical_low_s;
use crate::concrete::sign::FinalizeSignParams;
use crate::concrete::test::Secp256k1TestKeypair;
use crate::declaration::{
    SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID, SECP256K1_SIGNATURE_BYTE_MIN,
};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1SignReason,
    build_secp256k1_error,
};

/// Covers: CR-03, BRANCH-SIGN-PRE-EFFECT-SIGNING-PRODUCT-OR-CUSTODY-FAILURE
/// Contract: pre-effect deterministic signing failure, DigitalSignatureProduct::try_new failure, and SingleUseSigningMaterial::commit failure map to PreEffectFailure with DeterministicSigningRefused, SignatureProduct (source preserved), and SingleUseCustody (source preserved) while recovering SingleUseSigningMaterial by move.
/// Arrange: valid k256 SigningKey paired with a 31-byte prehash slice, an invalid DigitalSignatureConstructorParams (all-zero signature bytes), and a valid DigitalSignatureConstructorParams paired with refused SingleUseCommitMode::HolderAssistedGrantEmission.
/// Act: invoke sign_prehash_slice_canonical_low_s with 31 bytes and finalize_sign_output_and_commit for product failure and custody commit failure.
/// Assert: prehash signing returns Err(DeterministicSigningRefused); product and custody failures equal exact expected outer PreEffectFailure SignatureError values, downcast whole Secp256k1Error values match SignatureProduct / SingleUseCustody with Error::source Some, and SingleUseSigningMaterial values recover intact.
#[test]
fn sign_pre_effect_signing_product_and_custody_failures_recover_single_use() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x0E_u8; 32]);
    let k256_sk =
        k256::ecdsa::SigningKey::from_slice(&keypair.scalar_bytes).expect("valid k256 key");
    let invalid_product_params =
        build_digital_signature_constructor_params(DigitalSignatureConstructorParamsOverrides {
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    signer_key_commitment: Some(keypair.compressed_commitment),
                    signature_bytes: Some(vec![0_u8; SECP256K1_SIGNATURE_BYTE_MIN]),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
            ..DigitalSignatureConstructorParamsOverrides::default()
        });
    let valid_product_params =
        build_digital_signature_constructor_params(DigitalSignatureConstructorParamsOverrides {
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    signer_key_commitment: Some(keypair.compressed_commitment),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
            ..DigitalSignatureConstructorParamsOverrides::default()
        });
    let expected_product_reason =
        Secp256k1SignReason::SignatureProduct(SignatureDeclarationError::ZeroSignatureBytes {
            scheme_id: SECP256K1_SCHEME_ID,
        });
    let expected_product_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: expected_product_reason.clone(),
            unconsumed_signing_material: None,
        }),
    });
    let expected_product_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            stage_idempotency_key: Some(Some(stage_key)),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::PreEffectFailure,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: expected_product_reason,
                            unconsumed_signing_material: None,
                        }),
                    }),
                )),
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(keypair.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
        },
    ));

    let expected_custody_reason =
        Secp256k1SignReason::SingleUseCustody(SignatureDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ));
    let expected_custody_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: expected_custody_reason.clone(),
            unconsumed_signing_material: None,
        }),
    });
    let expected_custody_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            stage_idempotency_key: Some(Some(stage_key)),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::PreEffectFailure,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: expected_custody_reason,
                            unconsumed_signing_material: None,
                        }),
                    }),
                )),
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(keypair.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
        },
    ));

    // Act
    let signing_err = sign_prehash_slice_canonical_low_s(&k256_sk, &[0xAA_u8; 31]);
    let product_err = Secp256k1Concrete::finalize_sign_output_and_commit(FinalizeSignParams {
        product_params: invalid_product_params,
        signing_material: SigningMaterialSlot::SingleUse(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                view: Some(build_signing_key_view(SigningKeyViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    public_key_commitment: Some(keypair.compressed_commitment),
                    signing_key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    )),
                    ..SigningKeyViewOverrides::default()
                })),
                ..SigningKeyConstructorParamsOverrides::default()
            },
        )),
        commit_mode: SingleUseCommitMode::OutputEmission,
        stage_idempotency_key: stage_key,
        duration_micros: 12,
    })
    .expect_err("all-zero signature bytes must fail product construction");
    let custody_err = Secp256k1Concrete::finalize_sign_output_and_commit(FinalizeSignParams {
        product_params: valid_product_params,
        signing_material: SigningMaterialSlot::SingleUse(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                view: Some(build_signing_key_view(SigningKeyViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    public_key_commitment: Some(keypair.compressed_commitment),
                    signing_key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    )),
                    ..SigningKeyViewOverrides::default()
                })),
                ..SigningKeyConstructorParamsOverrides::default()
            },
        )),
        commit_mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        stage_idempotency_key: stage_key,
        duration_micros: 14,
    })
    .expect_err("unscoped signing material must refuse HolderAssistedGrantEmission commit");

    // Assert
    assert_eq!(
        signing_err,
        Err(Secp256k1SignReason::DeterministicSigningRefused)
    );

    assert_eq!(*product_err, expected_product_outer);
    let product_member = product_err
        .downcast_member_source::<Secp256k1Error>()
        .expect("downcast Secp256k1Error");
    assert_eq!(product_member, &expected_product_member);
    assert!(product_member.source().is_some());
    assert_eq!(
        (*product_err).into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                view: Some(build_signing_key_view(SigningKeyViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    public_key_commitment: Some(keypair.compressed_commitment),
                    signing_key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    )),
                    ..SigningKeyViewOverrides::default()
                })),
                ..SigningKeyConstructorParamsOverrides::default()
            }
        ))
    );

    assert_eq!(*custody_err, expected_custody_outer);
    let custody_member = custody_err
        .downcast_member_source::<Secp256k1Error>()
        .expect("downcast Secp256k1Error");
    assert_eq!(custody_member, &expected_custody_member);
    assert!(custody_member.source().is_some());
    assert_eq!(
        (*custody_err).into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                view: Some(build_signing_key_view(SigningKeyViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    public_key_commitment: Some(keypair.compressed_commitment),
                    signing_key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    )),
                    ..SigningKeyViewOverrides::default()
                })),
                ..SigningKeyConstructorParamsOverrides::default()
            }
        ))
    );
} // sign_pre_effect_signing_product_and_custody_failures_recover_single_use
