//! Unit tests covering `<Secp256k1Concrete as ISignaturePort>::sign` post-decode validation refusals (defense-in-depth layer/context checks, declared context bounds, and disallowed signer key commitments) (`CR-03`, `X33`).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use signature_port::declaration::{
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureContextPolicy, SignatureLayerRole,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageViewOverrides, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    build_signature_byte_width_bounds, build_signature_message_product,
    build_signature_message_view, build_signature_stage_plan_params, build_signing_key_view,
    build_single_use_signing_material,
};
use signature_port::error::{
    SignatureError, SignatureErrorClassification, SignatureErrorParamsOverrides,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, build_signature_error_params,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload,
};

use crate::concrete::test::{Secp256k1TestKeypair, poll_ready};
use crate::concrete::{Secp256k1ConcreteOverrides, build_secp256k1_concrete};
use crate::declaration::{SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1SignReason,
    build_secp256k1_error,
};

/// Covers: CR-03@v2, X33, BRANCH-SIGN-PQ-ROTATION-OR-DISALLOWED-LAYER-CONTEXT@v2
/// Contract: runtime defense-in-depth refuses PqAnchorRotationAndMigration with PqRotationAndMigrationAuthorityDenied and any other disallowed (layer_role, context_policy) pair with DisallowedLayerOrContextPolicy.
/// Arrange: Secp256k1Concrete and layer/context pairs for PqAnchorRotationAndMigration, ChainPqNativeIntent, and ClaimVoucherAttestation with EmptyExternalStandard.
/// Act: evaluate check_sign_layer_and_context on each disallowed pair and on admitted Base/voucher pairs.
/// Assert: PqAnchorRotationAndMigration yields PqRotationAndMigrationAuthorityDenied, ChainPqNativeIntent and ClaimVoucher+EmptyExternalStandard yield DisallowedLayerOrContextPolicy, and Base/voucher valid pairs return Ok(()).
#[test]
fn sign_runtime_defense_in_depth_refuses_pq_rotation_and_disallowed_layer_context() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());

    // Act
    let pq_err = concrete.check_sign_layer_and_context(
        SignatureLayerRole::PqAnchorRotationAndMigration,
        SignatureContextPolicy::RequiredNonEmpty,
    );
    let chain_pq_err = concrete.check_sign_layer_and_context(
        SignatureLayerRole::ChainPqNativeIntent,
        SignatureContextPolicy::RequiredNonEmpty,
    );
    let bad_policy_err = concrete.check_sign_layer_and_context(
        SignatureLayerRole::ClaimVoucherAttestation,
        SignatureContextPolicy::EmptyExternalStandard,
    );
    let base_ok = concrete.check_sign_layer_and_context(
        SignatureLayerRole::BaseChainAccountAndIntent,
        SignatureContextPolicy::EmptyExternalStandard,
    );
    let voucher_ok = concrete.check_sign_layer_and_context(
        SignatureLayerRole::ClaimVoucherAttestation,
        SignatureContextPolicy::RequiredNonEmpty,
    );

    // Assert
    assert_eq!(
        pq_err,
        Err(Secp256k1SignReason::PqRotationAndMigrationAuthorityDenied {
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        })
    );
    assert_eq!(
        chain_pq_err,
        Err(Secp256k1SignReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::ChainPqNativeIntent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
        })
    );
    assert_eq!(
        bad_policy_err,
        Err(Secp256k1SignReason::DisallowedLayerOrContextPolicy {
            layer_role: SignatureLayerRole::ClaimVoucherAttestation,
            context_policy: SignatureContextPolicy::EmptyExternalStandard,
        })
    );
    assert_eq!(base_ok, Ok(()));
    assert_eq!(voucher_ok, Ok(()));
} // sign_runtime_defense_in_depth_refuses_pq_rotation_and_disallowed_layer_context

/// Covers: CR-03@v2, BRANCH-SIGN-CONTEXT-OUTSIDE-BOUNDS-OR-DISALLOWED-COMMITMENT@v2
/// Contract: sign refuses domain_context outside declared_context_bounds with DomainContextOutsideDeclaredBounds and refuses signing keys whose commitment lies in disallowed_component_commitments with DisallowedSignerKeyCommitment, preserving SingleUseSigningMaterial by move.
/// Arrange: Secp256k1Concrete, keypair, narrow 8..=16 declared_context_bounds plan with 4-byte domain_context, and a second plan excluding the keypair's compressed commitment.
/// Act: invoke ISignaturePort::sign for both plans with SingleUseSigningMaterial.
/// Assert: both errors equal exact expected outer SignatureError values, downcast Secp256k1Error values equal exact DomainContextOutsideDeclaredBounds / DisallowedSignerKeyCommitment errors, and SingleUseSigningMaterial values recover intact.
#[test]
fn sign_refuses_context_outside_declared_bounds_and_disallowed_signer_commitment() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x0B_u8; 32]);
    let narrow_bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(8),
            max_bytes: Some(16),
        });
    let expected_bounds_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::DomainContextOutsideDeclaredBounds {
                declared_bounds: narrow_bounds,
                actual_bytes: 4,
            },
            unconsumed_signing_material: None,
        }),
    });
    let expected_bounds_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: Secp256k1SignReason::DomainContextOutsideDeclaredBounds {
                                declared_bounds: narrow_bounds,
                                actual_bytes: 4,
                            },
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
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let expected_excluded_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::DisallowedSignerKeyCommitment,
            unconsumed_signing_material: None,
        }),
    });
    let expected_excluded_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: Secp256k1SignReason::DisallowedSignerKeyCommitment,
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
            ..SignatureErrorParamsOverrides::default()
        },
    ));

    // Act
    let bounds_err = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                    declared_context_bounds: Some(narrow_bounds),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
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
                    }),
                )),
                message: Some(build_signature_message_product(
                    SignatureMessageConstructorParamsOverrides {
                        view: Some(build_signature_message_view(
                            SignatureMessageViewOverrides {
                                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                                domain_context: Some(b"tiny".to_vec()),
                                ..SignatureMessageViewOverrides::default()
                            },
                        )),
                        ..SignatureMessageConstructorParamsOverrides::default()
                    },
                )),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect_err("short domain_context must be refused");
    let excluded_err = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                    disallowed_component_commitments: Some(BTreeSet::from([
                        keypair.compressed_commitment,
                    ])),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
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
                    }),
                )),
                message: Some(build_signature_message_product(
                    SignatureMessageConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
                        ),
                        ..SignatureMessageConstructorParamsOverrides::default()
                    },
                )),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect_err("excluded signer commitment must be refused");

    // Assert
    assert_eq!(bounds_err, expected_bounds_outer);
    assert_eq!(
        bounds_err.downcast_member_source::<Secp256k1Error>(),
        Some(&expected_bounds_member)
    );
    assert_eq!(
        bounds_err.into_unconsumed_signing_material(),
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

    assert_eq!(excluded_err, expected_excluded_outer);
    assert_eq!(
        excluded_err.downcast_member_source::<Secp256k1Error>(),
        Some(&expected_excluded_member)
    );
    assert_eq!(
        excluded_err.into_unconsumed_signing_material(),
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
} // sign_refuses_context_outside_declared_bounds_and_disallowed_signer_commitment
