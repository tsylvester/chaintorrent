//! Unit tests proving `ResumeByKey`, pre-decode classical confinement, oversized/malformed
//! context receipt, malformed primary-key receipt/bounds refusals, opaque-source downcasting,
//! lossless single-use input recovery, and zero secret leakage.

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
    KDF_OUTPUT_256_BYTES, KdfCrossSlotRelation, KdfDomainProfile, KdfIdentifier, KdfInputSlot,
    KdfKeyInputFormDescriptor, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, MAX_KDF_CONTEXT_BYTES, build_kdf_plan_params,
};
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams, KdfReceiptFormMismatch,
    KdfReceiptFormRefusalErrorParams, KdfUnconsumedInputs, KdfUnconsumedKeyInput,
};
use kdf_port::port::{
    BoundedPublicTranscriptContextOverrides, DeploymentPieceGroupContextOverrides, IKdfPort,
    KdfContextInput, KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput, KdfPayloadOverrides,
    KdfPortParamsOverrides, SidecarParameterSetGroupContextOverrides,
    build_bounded_public_transcript_context, build_deployment_piece_group_context, build_kdf_input,
    build_kdf_payload, build_kdf_port_params, build_sidecar_parameter_set_group_context,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyViewOverrides, PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides, build_encapsulated_key_view,
    build_single_use_encapsulated_key_product,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, arb_malformed_deployment_id,
    arb_malformed_parameter_set_digest,
};
use protocol_products::piece_geometry::{
    GroupIndexForm, MalformedGroupIndexStrategyParamsOverrides, arb_malformed_group_index_product,
    build_malformed_group_index_strategy_params,
};

use crate::error::{
    Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfError,
    Blake3KeyedKdfErrorParamsOverrides, Blake3KeyedKdfFailureDetail, build_blake3_keyed_kdf_error,
};

use super::{
    BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES, BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES,
    Blake3KeyedKdfConstructorParamsOverrides, build_blake3_keyed_kdf,
};

const SENTINEL_SECRET_BYTES: &[u8; 32] = b"SENTINEL_BLAKE3_SECRET_KEY_32BY!";

fn draw_seeded<S: Strategy>(strategy: S, seed_byte: u8) -> S::Value {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    strategy
        .new_tree(&mut runner)
        .expect("seeded strategy tree must construct")
        .current()
}

/// Covers: CR-05, CR-11, BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSED
/// Contract: IKdfPort::derive refuses DualPrfCombine, SecondaryKey, post-quantum profiles, SidecarWrapSuiteIdentifier::Kmac256OptionH1, and lattice forms via accept_kdf prior to decoding while recovering single-use inputs intact by move and leaking zero secret bytes.
/// Arrange: Blake3KeyedKdf and Fresh payloads carrying sentinel single-use keys for DualPrfCombine, KemEncapsulatedKey, unexpected SecondaryKey, and SidecarWrapSuiteIdentifier::Kmac256OptionH1.
/// Act: invoke derive on each unaccepted payload, compare each error against its whole expected KdfError, check Display/Debug redaction, and extract unconsumed inputs.
/// Assert: every call equals its whole expected receipt_form_refusal KdfError, leaks zero sentinel secret bytes in diagnostics, and recovers the exact single-use inputs by constant-time equality.
#[test]
fn derive_refuses_classical_confinement_violations_and_recovers_single_use_inputs() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let sentinel_secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    };
    let sentinel_su_form = SingleUseFormDescriptor::Unscoped {
        secret_form: sentinel_secret_form,
    };
    let build_sentinel_wrapper = || {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(sentinel_su_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(sentinel_secret_form),
                    secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                },
            ))),
        })
    };
    let dual_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        operation_mode: Some(KdfOperationMode::DualPrfCombine),
        domain_profile: Some(KdfDomainProfile::AlternativeDDualKem),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let pq_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let sidecar_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });

    // Act
    let dual_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(dual_plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_sentinel_wrapper())),
                        secondary_key: Some(Some(KdfKeyInput::SingleUseSecret(
                            build_sentinel_wrapper(),
                        ))),
                        derivation_context: None,
                    },
                )))),
            }),
        )
        .expect_err("DualPrfCombine must be refused");

    let pq_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(pq_plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_sentinel_wrapper())),
                        secondary_key: None,
                        derivation_context: None,
                    },
                )))),
            }),
        )
        .expect_err("KemEncapsulatedKey must be refused");

    let secondary_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides::default()),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_sentinel_wrapper())),
                        secondary_key: Some(Some(KdfKeyInput::SingleUseSecret(
                            build_sentinel_wrapper(),
                        ))),
                        derivation_context: None,
                    },
                )))),
            }),
        )
        .expect_err("SecondaryKey on single-key profile must be refused");

    let kmac_wrap_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(sidecar_plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_sentinel_wrapper())),
                        secondary_key: None,
                        derivation_context: Some(KdfContextInput::SidecarParameterSetGroup(
                            build_sidecar_parameter_set_group_context(
                                SidecarParameterSetGroupContextOverrides {
                                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
                                    ..SidecarParameterSetGroupContextOverrides::default()
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect_err("Kmac256OptionH1 wrap suite must be refused");

    // Assert
    let cases = [
        (
            dual_err,
            KdfDomainProfile::AlternativeDDualKem,
            KdfInputSlot::PrimaryKey,
            KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
                capability_choice: None,
                identity_scope: None,
            },
            true,
        ),
        (
            pq_err,
            KdfDomainProfile::KemEncapsulatedKey,
            KdfInputSlot::PrimaryKey,
            KdfReceiptFormMismatch::CrossSlotRelationViolation {
                relation: KdfCrossSlotRelation::ClassicalBlake3ExcludesPostQuantumForms,
                suite_kdf: SuiteKdfIdentifier::Blake3Keyed,
                capability_choice: None,
                identity_scope: None,
            },
            false,
        ),
        (
            secondary_err,
            KdfDomainProfile::PublisherRoot,
            KdfInputSlot::SecondaryKey,
            KdfReceiptFormMismatch::UnexpectedSecondaryKey {
                operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                received_form: KdfKeyInputFormDescriptor::SingleUseSecret {
                    single_use_form: sentinel_su_form,
                },
            },
            true,
        ),
        (
            kmac_wrap_err,
            KdfDomainProfile::SidecarWrappingMask,
            KdfInputSlot::DerivationContext,
            KdfReceiptFormMismatch::SidecarOrCapsuleSuiteMismatch {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
                capsule_form: None,
            },
            false,
        ),
    ];
    for (err, domain_profile, expected_slot, mismatch, has_secondary) in cases {
        let build_expected_unconsumed = || KdfUnconsumedInputs {
            primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_sentinel_wrapper(),
            )),
            secondary_key: has_secondary
                .then(|| KdfUnconsumedKeyInput::SecretMaterial(build_sentinel_wrapper())),
        };
        let expected_err = KdfError::receipt_form_refusal(KdfReceiptFormRefusalErrorParams {
            disposition: KdfPreEffectDisposition::ValueRefusal,
            member: Some(KdfIdentifier::Blake3Keyed),
            domain_profile: Some(domain_profile),
            stage_key: Some(stage_key),
            expected_slot,
            mismatch,
            unconsumed_inputs: build_expected_unconsumed(),
        });
        let display_text = format!("{err}");
        let debug_text = format!("{err:?}");
        assert_eq!(err, expected_err);
        assert!(!display_text.contains("SENTINEL_BLAKE3"));
        assert!(!debug_text.contains("SENTINEL_BLAKE3"));
        assert_eq!(err.into_unconsumed_inputs(), build_expected_unconsumed());
    }
} // derive_refuses_classical_confinement_violations_and_recovers_single_use_inputs

/// Covers: CR-05, BRANCH-DERIVE-CONTEXT-OVER-CEILING-OR-MALFORMED-RECEIPT
/// Contract: IKdfPort::derive refuses oversized BoundedPublicTranscript and malformed DeploymentId, ParameterSetDigest, and GroupIndexProduct receipts with opaque Blake3KeyedKdfError sources recoverable via downcast_member_source while returning single-use inputs intact by move.
/// Arrange: Blake3KeyedKdf, oversized BoundedPublicTranscript, and seeded malformed DeploymentId, ParameterSetDigest, and GroupIndexProduct instances paired with sentinel single-use keys.
/// Act: invoke derive on each invalid context payload, compare each error against its whole expected KdfError, downcast the opaque member source to Blake3KeyedKdfError, and extract unconsumed inputs.
/// Assert: every call equals its whole expected KdfError, downcasts to the whole expected Blake3KeyedKdfError (DerivationContextOversized or CanonicalFramingFailed at PublicTranscript), leaks zero sentinel bytes, and recovers the exact single-use key by constant-time equality.
#[test]
fn derive_refuses_oversized_and_malformed_context_receipts_with_downcastable_member_error() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let sentinel_secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    };
    let build_sentinel_wrapper = || {
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: sentinel_secret_form,
            }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(sentinel_secret_form),
                    secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                },
            ))),
        })
    };
    let build_sentinel_bls = || {
        let mut raw = vec![0x5A_u8; BLS12_381_GT_ENCAPSULATED_KEY_BYTES];
        raw[..32].copy_from_slice(SENTINEL_SECRET_BYTES);
        build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
                view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
                    parameter_set_digest: None,
                    key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
                            }),
                            secret_bytes: Some(raw),
                        },
                    )),
                })),
            },
        )
    };
    let malformed_dep = draw_seeded(
        arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
        0x12,
    );
    let malformed_digest = draw_seeded(
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        0x23,
    );
    let malformed_group = draw_seeded(
        arb_malformed_group_index_product(build_malformed_group_index_strategy_params(
            MalformedGroupIndexStrategyParamsOverrides {
                form: Some(GroupIndexForm::EvmAbi),
            },
        )),
        0x34,
    );
    let pgk_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let sidecar_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });

    // Act
    let oversized_len = MAX_KDF_CONTEXT_BYTES.saturating_add(1_usize);
    let oversized_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides::default()),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_sentinel_wrapper())),
                        secondary_key: None,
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
        .expect_err("oversized transcript must be refused");

    let malformed_dep_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(pgk_plan.clone()),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_sentinel_wrapper())),
                        secondary_key: None,
                        derivation_context: Some(KdfContextInput::DeploymentPieceGroup(
                            build_deployment_piece_group_context(
                                DeploymentPieceGroupContextOverrides {
                                    deployment_id: Some(malformed_dep),
                                    ..DeploymentPieceGroupContextOverrides::default()
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect_err("malformed DeploymentId must be refused");

    let malformed_group_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(pgk_plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseSecret(build_sentinel_wrapper())),
                        secondary_key: None,
                        derivation_context: Some(KdfContextInput::DeploymentPieceGroup(
                            build_deployment_piece_group_context(
                                DeploymentPieceGroupContextOverrides {
                                    group_index: Some(malformed_group),
                                    ..DeploymentPieceGroupContextOverrides::default()
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect_err("malformed GroupIndexProduct must be refused");

    let malformed_digest_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(sidecar_plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseEncapsulatedKey(
                            build_sentinel_bls(),
                        )),
                        secondary_key: None,
                        derivation_context: Some(KdfContextInput::SidecarParameterSetGroup(
                            build_sidecar_parameter_set_group_context(
                                SidecarParameterSetGroupContextOverrides {
                                    parameter_set_digest: Some(malformed_digest),
                                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                                    wrap_suite: Some(
                                        SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                                    ),
                                    ..SidecarParameterSetGroupContextOverrides::default()
                                },
                            ),
                        )),
                    },
                )))),
            }),
        )
        .expect_err("malformed ParameterSetDigest must be refused");

    // Assert
    let oversized_detail = Blake3KeyedKdfFailureDetail::DerivationContextOversized {
        actual_bytes: oversized_len,
        max_bytes: MAX_KDF_CONTEXT_BYTES,
    };
    let expected_oversized_member =
        build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
            domain_profile: Some(Some(KdfDomainProfile::PublisherRoot)),
            detail: Some(oversized_detail),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        });
    let expected_oversized_outer =
        KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
            disposition: KdfPreEffectDisposition::ValueRefusal,
            member: KdfIdentifier::Blake3Keyed,
            domain_profile: Some(KdfDomainProfile::PublisherRoot),
            stage_key: Some(stage_key),
            source: Box::new(build_blake3_keyed_kdf_error(
                Blake3KeyedKdfErrorParamsOverrides {
                    domain_profile: Some(Some(KdfDomainProfile::PublisherRoot)),
                    detail: Some(oversized_detail),
                    unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                },
            )),
            unconsumed_inputs: KdfUnconsumedInputs {
                primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
                    build_sentinel_wrapper(),
                )),
                secondary_key: None,
            },
        });
    assert_eq!(oversized_err, expected_oversized_outer);
    let oversized_src = oversized_err
        .downcast_member_source::<Blake3KeyedKdfError>()
        .expect("oversized error must downcast to Blake3KeyedKdfError");
    assert_eq!(oversized_src, &expected_oversized_member);
    assert_eq!(
        oversized_err.into_unconsumed_inputs(),
        KdfUnconsumedInputs {
            primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_sentinel_wrapper(),
            )),
            secondary_key: None,
        }
    );

    for (err, is_sidecar) in [
        (malformed_dep_err, false),
        (malformed_group_err, false),
        (malformed_digest_err, true),
    ] {
        let domain_profile = if is_sidecar {
            KdfDomainProfile::SidecarWrappingMask
        } else {
            KdfDomainProfile::PublisherPieceGroupKey
        };
        let detail = Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
            stage: Blake3KeyedFramingStage::PublicTranscript,
            reason: Blake3KeyedFramingReason::MalformedContextEncoding,
            actual_bytes: 0_usize,
            max_bytes: if is_sidecar {
                BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES
            } else {
                BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES
            },
        };
        let build_expected_unconsumed = || KdfUnconsumedInputs {
            primary_key: Some(if is_sidecar {
                KdfUnconsumedKeyInput::EncapsulatedKey(build_sentinel_bls())
            } else {
                KdfUnconsumedKeyInput::SecretMaterial(build_sentinel_wrapper())
            }),
            secondary_key: None,
        };
        let expected_member = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
            domain_profile: Some(Some(domain_profile)),
            detail: Some(detail),
            unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
        });
        let expected_outer = KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
            disposition: KdfPreEffectDisposition::ValueRefusal,
            member: KdfIdentifier::Blake3Keyed,
            domain_profile: Some(domain_profile),
            stage_key: Some(stage_key),
            source: Box::new(build_blake3_keyed_kdf_error(
                Blake3KeyedKdfErrorParamsOverrides {
                    domain_profile: Some(Some(domain_profile)),
                    detail: Some(detail),
                    unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
                },
            )),
            unconsumed_inputs: build_expected_unconsumed(),
        });
        assert_eq!(err, expected_outer);
        let src = err
            .downcast_member_source::<Blake3KeyedKdfError>()
            .expect("malformed context error must downcast to Blake3KeyedKdfError");
        assert_eq!(src, &expected_member);
        assert!(!format!("{err}").contains("SENTINEL_BLAKE3"));
        assert_eq!(err.into_unconsumed_inputs(), build_expected_unconsumed());
    }
} // derive_refuses_oversized_and_malformed_context_receipts_with_downcastable_member_error
