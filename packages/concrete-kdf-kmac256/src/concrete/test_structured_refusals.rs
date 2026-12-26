//! Unit tests for structured-context product receipt decode refusals, opaque `Kmac256Error` and inner-source downcasting, and constant-time by-move single-use input recovery on [`super::Kmac256Kdf`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfDeclarationError, KdfDomainProfile,
    KdfInputSlot, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, build_kdf_plan_params,
};
use kdf_port::error::{
    KdfError, KdfPreEffectMemberErrorParamsOverrides, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, build_kdf_pre_effect_member_error_params, build_kdf_unconsumed_inputs,
};
use kdf_port::port::{
    DeploymentPieceGroupContextOverrides, DualKemCapsuleTranscriptContextOverrides, IKdfPort,
    KdfContextInput, KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput, KdfPayloadOverrides,
    KdfPortParamsOverrides, SidecarParameterSetGroupContextOverrides,
    build_deployment_piece_group_context, build_dual_kem_capsule_transcript_context,
    build_kdf_input, build_kdf_payload, build_kdf_port_params,
    build_sidecar_parameter_set_group_context,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
    PieceGroupKeyFormDescriptor, SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    arb_malformed_capsule_product, build_single_use_encapsulated_key_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdentityError, ParameterSetDigestFormDescriptor,
    arb_malformed_deployment_id, arb_malformed_parameter_set_digest,
};
use protocol_products::piece_geometry::{
    GroupIndexForm, MalformedGroupIndexStrategyParams, PieceGeometryError,
    arb_malformed_group_index_product,
};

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

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-STRUCTURED-CONTEXT-RECEIPT-DECODE-REFUSAL@v2
/// Contract: Kmac256Kdf::derive refuses malformed DeploymentId, GroupIndexProduct, ParameterSetDigest, and CapsuleProduct inside structured contexts with whole KdfError equality, Kmac256Error::InputDecode on DerivationContext, preserved inner typed product errors, and constant-time by-move single-use recovery.
/// Arrange: real Kmac256Kdf alongside malformed DeploymentId, GroupIndexProduct, ParameterSetDigest, and CapsuleProduct structured-context invocations carrying single-use primary keys.
/// Act: invoke IKdfPort::derive across all four malformed structured-context cases, downcast Kmac256Error and each inner error type, and extract unconsumed inputs via into_unconsumed_inputs.
/// Assert: all four match whole expected KdfError and Kmac256Error::InputDecode on DerivationContext, recover exact inner DeploymentIdentityError/PieceGeometryError/CapsuleAndKeyFormsError, and match expected KdfUnconsumedInputs in constant time.
#[test]
fn derive_refuses_malformed_structured_context_products_with_inner_source_and_recovery() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let piece_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        }),
        ..Default::default()
    });
    let sidecar_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..Default::default()
    });
    let dual_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        }),
        ..Default::default()
    });
    let seed_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: KDF_OUTPUT_512_BYTES,
    };
    let seed_su = SingleUseFormDescriptor::Unscoped {
        secret_form: seed_form,
    };
    let expected_ctx_kmac = Kmac256Error::InputDecode {
        slot: KdfInputSlot::DerivationContext,
        source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
    };
    let cases = [
        (
            "malformed_deployment_id",
            KdfDomainProfile::PublisherPieceGroupKey,
            piece_plan.clone(),
            KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(seed_su),
                    material: None,
                },
            )),
            None,
            KdfContextInput::DeploymentPieceGroup(build_deployment_piece_group_context(
                DeploymentPieceGroupContextOverrides {
                    deployment_id: Some(sample_from_strategy(
                        arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
                        0x41_u8,
                    )),
                    ..Default::default()
                },
            )),
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_su),
                        material: None,
                    }),
                ))),
                secondary_key: Some(None),
            }),
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_su),
                        material: None,
                    }),
                ))),
                secondary_key: Some(None),
            }),
        ),
        (
            "malformed_group_index",
            KdfDomainProfile::PublisherPieceGroupKey,
            piece_plan,
            KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(seed_su),
                    material: None,
                },
            )),
            None,
            KdfContextInput::DeploymentPieceGroup(build_deployment_piece_group_context(
                DeploymentPieceGroupContextOverrides {
                    group_index: Some(sample_from_strategy(
                        arb_malformed_group_index_product(MalformedGroupIndexStrategyParams {
                            form: GroupIndexForm::EvmAbi,
                        }),
                        0x42_u8,
                    )),
                    ..Default::default()
                },
            )),
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_su),
                        material: None,
                    }),
                ))),
                secondary_key: Some(None),
            }),
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(seed_su),
                        material: None,
                    }),
                ))),
                secondary_key: Some(None),
            }),
        ),
        (
            "malformed_parameter_set_digest",
            KdfDomainProfile::SidecarWrappingMask,
            sidecar_plan,
            KdfKeyInput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            )),
            None,
            KdfContextInput::SidecarParameterSetGroup(build_sidecar_parameter_set_group_context(
                SidecarParameterSetGroupContextOverrides {
                    parameter_set_digest: Some(sample_from_strategy(
                        arb_malformed_parameter_set_digest(
                            ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        ),
                        0x43_u8,
                    )),
                    ..Default::default()
                },
            )),
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
                    ),
                ))),
                secondary_key: Some(None),
            }),
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
                    ),
                ))),
                secondary_key: Some(None),
            }),
        ),
        (
            "malformed_capsule",
            KdfDomainProfile::AlternativeDDualKem,
            dual_plan,
            KdfKeyInput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            )),
            Some(KdfKeyInput::SingleUseEncapsulatedKey(
                build_single_use_encapsulated_key_product(
                    SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                        ),
                        view: None,
                    },
                ),
            )),
            KdfContextInput::DualKemCapsuleTranscript(build_dual_kem_capsule_transcript_context(
                DualKemCapsuleTranscriptContextOverrides {
                    capsule: Some(sample_from_strategy(
                        arb_malformed_capsule_product(
                            CapsuleFormDescriptor::AlternativeDDualEntitlement,
                        ),
                        0x44_u8,
                    )),
                    ..Default::default()
                },
            )),
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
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
            }),
            build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
                primary_key: Some(Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                    build_single_use_encapsulated_key_product(
                        SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                            view: None,
                        },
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
            }),
        ),
    ];

    // Act & Assert
    for (
        case_name,
        profile,
        plan_params,
        primary_key,
        secondary_key,
        derivation_context,
        err_unconsumed,
        expected_unconsumed,
    ) in cases
    {
        let expected_err = KdfError::pre_effect_member_source(
            build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
                domain_profile: Some(Some(profile)),
                stage_key: Some(Some(stage_key)),
                source: Some(
                    Kmac256Error::InputDecode {
                        slot: KdfInputSlot::DerivationContext,
                        source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
                    }
                    .into_opaque_member_error(),
                ),
                unconsumed_inputs: Some(err_unconsumed),
                ..Default::default()
            }),
        );

        // Act
        let actual_err = kdf
            .derive(
                build_kdf_port_params(KdfPortParamsOverrides {
                    plan_params: Some(plan_params),
                }),
                build_kdf_payload(KdfPayloadOverrides {
                    stage_key: Some(stage_key),
                    envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                        KdfInputOverrides {
                            primary_key: Some(primary_key),
                            secondary_key: Some(secondary_key),
                            derivation_context: Some(derivation_context),
                        },
                    )))),
                }),
            )
            .expect_err(case_name);

        // Assert
        assert_eq!(actual_err, expected_err, "{case_name}");
        let kmac = Kmac256Error::downcast_from_kdf_error(&actual_err)
            .expect("structured context error downcasts to Kmac256Error");
        assert_eq!(kmac, &expected_ctx_kmac, "{case_name}");
        let inner_matched = match case_name {
            "malformed_deployment_id" | "malformed_parameter_set_digest" => kmac
                .downcast_inner_source::<DeploymentIdentityError>()
                .is_some(),
            "malformed_group_index" => kmac.downcast_inner_source::<PieceGeometryError>().is_some(),
            "malformed_capsule" => kmac
                .downcast_inner_source::<CapsuleAndKeyFormsError>()
                .is_some(),
            _ => false,
        };
        assert!(inner_matched, "{case_name}");
        assert_eq!(
            actual_err.into_unconsumed_inputs(),
            expected_unconsumed,
            "{case_name}"
        );
    }
} // derive_refuses_malformed_structured_context_products_with_inner_source_and_recovery
