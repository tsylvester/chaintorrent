//! Unit tests for key-slot receipt decode refusals, empty/oversized byte-transcript refusals, opaque `Kmac256Error` downcasting, and constant-time by-move single-use input recovery on [`super::Kmac256Kdf`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextKind, KdfDeclarationError,
    KdfDomainProfile, KdfInputSlot, KdfOperationMode, KdfOutputFormDescriptor,
    KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides, build_kdf_plan_params,
};
use kdf_port::error::{
    KdfError, KdfPreEffectMemberErrorParamsOverrides, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, build_kdf_pre_effect_member_error_params, build_kdf_unconsumed_inputs,
};
use kdf_port::port::{
    BoundedPublicTranscriptContextOverrides, IKdfPort, KdfContextInput, KdfInputOverrides,
    KdfInvocationEnvelope, KdfKeyInput, KdfPayloadOverrides, KdfPortParamsOverrides,
    PairwiseSessionTranscriptContextOverrides, build_bounded_public_transcript_context,
    build_dual_kem_capsule_transcript_context, build_kdf_input, build_kdf_payload,
    build_kdf_port_params, build_pairwise_session_transcript_context,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, EncapsulatedKeyFormDescriptor,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    arb_malformed_encapsulated_key_product, arb_malformed_single_use_encapsulated_key_product,
    build_single_use_encapsulated_key_product,
};

use crate::declaration::KMAC256_MAX_CONTEXT_BYTES;
use crate::error::Kmac256Error;

use super::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};

fn sample_from_strategy<T: std::fmt::Debug>(
    strategy: proptest::prelude::BoxedStrategy<T>,
    seed: u8,
) -> T {
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    );
    strategy
        .new_tree(&mut runner)
        .expect("seeded malformed strategy constructs a valid ValueTree")
        .current()
}

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-KEY-INPUT-RECEIPT-DECODE-REFUSAL@v2
/// Contract: Kmac256Kdf::derive refuses malformed EncapsulatedKeyProduct and SingleUseEncapsulatedKeyProduct on PrimaryKey and SecondaryKey with whole KdfError::pre_effect_member_source carrying Kmac256Error::InputDecode, preserving the inner CapsuleAndKeyFormsError and recovering all unconsumed single-use wrappers in constant time.
/// Arrange: real Kmac256Kdf, AlternativeDDualKem plan, one case with malformed SingleUseEncapsulatedKeyProduct on PrimaryKey plus valid SecondaryKey, and one case with valid PrimaryKey plus malformed MultiUseEncapsulatedKeyProduct on SecondaryKey.
/// Act: invoke IKdfPort::derive on both cases, downcast Kmac256Error and inner CapsuleAndKeyFormsError, and extract recovered single-use inputs via into_unconsumed_inputs.
/// Assert: both cases match exact whole expected KdfError and Kmac256Error::InputDecode on PrimaryKey and SecondaryKey with recoverable CapsuleAndKeyFormsError and constant-time equality on recovered KdfUnconsumedInputs.
#[test]
fn derive_refuses_malformed_primary_and_secondary_key_receipts_with_downcast_and_recovery() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let plan_params = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        }),
        ..Default::default()
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let dual_ctx = KdfContextInput::DualKemCapsuleTranscript(
        build_dual_kem_capsule_transcript_context(Default::default()),
    );
    let malformed_primary = sample_from_strategy(
        arb_malformed_single_use_encapsulated_key_product(
            EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        ),
        0x19_u8,
    );
    let valid_secondary = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement),
            view: None,
        },
    );
    let valid_primary = build_single_use_encapsulated_key_product(
        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: None,
        },
    );
    let malformed_secondary = sample_from_strategy(
        arb_malformed_encapsulated_key_product(
            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
        ),
        0x27_u8,
    );
    let expected_primary_kmac = Kmac256Error::InputDecode {
        slot: KdfInputSlot::PrimaryKey,
        source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
    };
    let expected_secondary_kmac = Kmac256Error::InputDecode {
        slot: KdfInputSlot::SecondaryKey,
        source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
    };
    let expected_primary_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            sample_from_strategy(
                arb_malformed_single_use_encapsulated_key_product(
                    EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                ),
                0x19_u8,
            ),
        ))),
        secondary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                    ),
                    view: None,
                },
            ),
        ))),
    });
    let expected_primary_err = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            domain_profile: Some(Some(KdfDomainProfile::AlternativeDDualKem)),
            stage_key: Some(Some(stage_key)),
            source: Some(
                Kmac256Error::InputDecode {
                    slot: KdfInputSlot::PrimaryKey,
                    source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
                }
                .into_opaque_member_error(),
            ),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                    sample_from_strategy(
                        arb_malformed_single_use_encapsulated_key_product(
                            EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
                        ),
                        0x19_u8,
                    ),
                ))),
                secondary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                            ),
                            view: None,
                        },
                    ),
                ))),
            })),
            ..Default::default()
        }),
    );
    let expected_secondary_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
            build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            ),
        ))),
        secondary_key: Some(None),
    });
    let expected_secondary_err = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            domain_profile: Some(Some(KdfDomainProfile::AlternativeDDualKem)),
            stage_key: Some(Some(stage_key)),
            source: Some(
                Kmac256Error::InputDecode {
                    slot: KdfInputSlot::SecondaryKey,
                    source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
                }
                .into_opaque_member_error(),
            ),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
                    ),
                ))),
                secondary_key: Some(None),
            })),
            ..Default::default()
        }),
    );

    // Act
    let primary_err = kdf
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan_params.clone()),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseEncapsulatedKey(malformed_primary)),
                        secondary_key: Some(Some(KdfKeyInput::SingleUseEncapsulatedKey(
                            valid_secondary,
                        ))),
                        derivation_context: Some(dual_ctx.clone()),
                    },
                )))),
            }),
        )
        .expect_err("malformed primary key receipt fails decode");
    let secondary_err = kdf
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan_params),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseEncapsulatedKey(valid_primary)),
                        secondary_key: Some(Some(KdfKeyInput::MultiUseEncapsulatedKey(
                            malformed_secondary,
                        ))),
                        derivation_context: Some(dual_ctx),
                    },
                )))),
            }),
        )
        .expect_err("malformed secondary key receipt fails decode");

    // Assert
    assert_eq!(primary_err, expected_primary_err);
    let primary_kmac = Kmac256Error::downcast_from_kdf_error(&primary_err)
        .expect("primary error downcasts to Kmac256Error");
    assert_eq!(primary_kmac, &expected_primary_kmac);
    assert!(
        primary_kmac
            .downcast_inner_source::<CapsuleAndKeyFormsError>()
            .is_some()
    );
    assert_eq!(
        primary_err.into_unconsumed_inputs(),
        expected_primary_unconsumed
    );

    assert_eq!(secondary_err, expected_secondary_err);
    let secondary_kmac = Kmac256Error::downcast_from_kdf_error(&secondary_err)
        .expect("secondary error downcasts to Kmac256Error");
    assert_eq!(secondary_kmac, &expected_secondary_kmac);
    assert!(
        secondary_kmac
            .downcast_inner_source::<CapsuleAndKeyFormsError>()
            .is_some()
    );
    assert_eq!(
        secondary_err.into_unconsumed_inputs(),
        expected_secondary_unconsumed
    );
} // derive_refuses_malformed_primary_and_secondary_key_receipts_with_downcast_and_recovery

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-CONTEXT-EMPTY-OR-EXCEEDS-CEILING-REFUSAL@v2
/// Contract: Kmac256Kdf::derive refuses empty PairwiseSessionTranscript with EmptyRequiredContext and transcripts exceeding KMAC256_MAX_CONTEXT_BYTES with ContextLengthExceedsMaximum while matching whole KdfError equality and recovering single-use key inputs by move in constant time.
/// Arrange: real Kmac256Kdf, a Q17gHybridKem plan with empty PairwiseSessionTranscript, and an AssetSeed plan with a BoundedPublicTranscript of KMAC256_MAX_CONTEXT_BYTES + 1 bytes carrying a single-use primary key.
/// Act: invoke IKdfPort::derive on both boundary-violating context inputs, downcast both Kmac256Error values, and extract unconsumed inputs via into_unconsumed_inputs.
/// Assert: both outcomes match exact whole expected KdfError, downcast to EmptyRequiredContext and ContextLengthExceedsMaximum, and recover exact single-use wrappers in constant time.
#[test]
fn derive_refuses_empty_pairwise_and_oversized_context_with_single_use_recovery() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let q17g_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::Q17gHybridKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..Default::default()
    });
    let ml_kem_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 32,
    };
    let p384_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 48,
    };
    let asset_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::AssetSeed),
        ..Default::default()
    });
    let seed_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: KDF_OUTPUT_512_BYTES,
    };
    let oversized_len = KMAC256_MAX_CONTEXT_BYTES
        .checked_add(1_usize)
        .expect("max context bytes + 1 fits usize");
    let ml_su = SingleUseFormDescriptor::Unscoped {
        secret_form: ml_kem_form,
    };
    let p384_su = SingleUseFormDescriptor::Unscoped {
        secret_form: p384_form,
    };
    let seed_su = SingleUseFormDescriptor::Unscoped {
        secret_form: seed_form,
    };
    let expected_empty_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ml_su),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ml_kem_form),
                        secret_bytes: Some(vec![0x11_u8; 32]),
                    },
                ))),
            }),
        ))),
        secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(p384_su),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(p384_form),
                        secret_bytes: Some(vec![0x22_u8; 48]),
                    },
                ))),
            }),
        ))),
    });
    let expected_empty_err = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            domain_profile: Some(Some(KdfDomainProfile::Q17gHybridKem)),
            stage_key: Some(Some(stage_key)),
            source: Some(
                Kmac256Error::EmptyRequiredContext {
                    domain_profile: KdfDomainProfile::Q17gHybridKem,
                    context_kind: KdfContextKind::PairwiseSessionTranscript,
                }
                .into_opaque_member_error(),
            ),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ml_su),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ml_kem_form),
                                secret_bytes: Some(vec![0x11_u8; 32]),
                            },
                        ))),
                    }),
                ))),
                secondary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(p384_su),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(p384_form),
                                secret_bytes: Some(vec![0x22_u8; 48]),
                            },
                        ))),
                    }),
                ))),
            })),
            ..Default::default()
        }),
    );
    let expected_oversized_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
        primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(seed_su),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_form),
                        secret_bytes: Some(vec![0x33_u8; KDF_OUTPUT_512_BYTES]),
                    },
                ))),
            }),
        ))),
        secondary_key: Some(None),
    });
    let expected_oversized_err = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            domain_profile: Some(Some(KdfDomainProfile::AssetSeed)),
            stage_key: Some(Some(stage_key)),
            source: Some(
                Kmac256Error::ContextLengthExceedsMaximum {
                    context_kind: KdfContextKind::BoundedPublicTranscript,
                    actual_bytes: oversized_len,
                    max_bytes: KMAC256_MAX_CONTEXT_BYTES,
                }
                .into_opaque_member_error(),
            ),
            unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_su),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(seed_form),
                                secret_bytes: Some(vec![0x33_u8; KDF_OUTPUT_512_BYTES]),
                            },
                        ))),
                    }),
                ))),
                secondary_key: Some(None),
            })),
            ..Default::default()
        }),
    );

    // Act
    let empty_err = kdf
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(q17g_plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ml_su),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(ml_kem_form),
                                        secret_bytes: Some(vec![0x11_u8; 32]),
                                    },
                                ))),
                            },
                        ))),
                        secondary_key: Some(Some(KdfKeyInput::SingleUseSecret(
                            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(p384_su),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(p384_form),
                                        secret_bytes: Some(vec![0x22_u8; 48]),
                                    },
                                ))),
                            }),
                        ))),
                        derivation_context: Some(KdfContextInput::PairwiseSessionTranscript(
                            build_pairwise_session_transcript_context(
                                PairwiseSessionTranscriptContextOverrides {
                                    transcript_bytes: Some(Vec::new()),
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect_err("empty PairwiseSessionTranscript fails closed");
    let oversized_err = kdf
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(asset_plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(seed_su),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(seed_form),
                                        secret_bytes: Some(vec![0x33_u8; KDF_OUTPUT_512_BYTES]),
                                    },
                                ))),
                            },
                        ))),
                        secondary_key: Some(None),
                        derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                            build_bounded_public_transcript_context(
                                BoundedPublicTranscriptContextOverrides {
                                    transcript_bytes: Some(vec![0xAA_u8; oversized_len]),
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect_err("oversized BoundedPublicTranscript fails closed");

    // Assert
    assert_eq!(empty_err, expected_empty_err);
    assert_eq!(
        Kmac256Error::downcast_from_kdf_error(&empty_err),
        Some(&Kmac256Error::EmptyRequiredContext {
            domain_profile: KdfDomainProfile::Q17gHybridKem,
            context_kind: KdfContextKind::PairwiseSessionTranscript,
        })
    );
    assert_eq!(
        empty_err.into_unconsumed_inputs(),
        expected_empty_unconsumed
    );

    assert_eq!(oversized_err, expected_oversized_err);
    assert_eq!(
        Kmac256Error::downcast_from_kdf_error(&oversized_err),
        Some(&Kmac256Error::ContextLengthExceedsMaximum {
            context_kind: KdfContextKind::BoundedPublicTranscript,
            actual_bytes: oversized_len,
            max_bytes: KMAC256_MAX_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        oversized_err.into_unconsumed_inputs(),
        expected_oversized_unconsumed
    );
} // derive_refuses_empty_pairwise_and_oversized_context_with_single_use_recovery
