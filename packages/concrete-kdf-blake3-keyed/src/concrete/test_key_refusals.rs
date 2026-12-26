//! Unit tests proving `ResumeByKey` refusal, malformed primary-key receipt refusals, opaque
//! `Blake3KeyedKdfError` downcasting, lossless single-use key recovery, out-of-bounds primary-key
//! length refusals, and internal domain-customization/output-descriptor/output-builder refusals.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KdfContextKind, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputKind, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, build_kdf_plan_params,
};
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfPreEffectMemberErrorParams,
    KdfPreEffectProtocolRefusalKind, KdfPreEffectProtocolRefusalParams, KdfUnconsumedInputs,
    KdfUnconsumedKeyInput,
};
use kdf_port::port::{
    IKdfPort, KdfContextInput, KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput,
    KdfPayloadOverrides, KdfPortParamsOverrides, SidecarParameterSetGroupContextOverrides,
    build_kdf_input, build_kdf_payload, build_kdf_port_params,
    build_sidecar_parameter_set_group_context,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES, BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
    arb_malformed_encapsulated_key_product, arb_malformed_single_use_encapsulated_key_product,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::piece_geometry::CounterLayout;

use crate::error::{
    Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfError,
    Blake3KeyedKdfErrorParamsOverrides, Blake3KeyedKdfFailureDetail, build_blake3_keyed_kdf_error,
};

use super::derive_ops::build_target_output;
use super::framing::{
    frame_domain_customization, frame_output_descriptor, frame_primary_key_bytes,
};
use super::{Blake3KeyedKdfConstructorParamsOverrides, build_blake3_keyed_kdf};

fn draw_seeded<S: Strategy>(strategy: S, seed_byte: u8) -> S::Value {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    strategy
        .new_tree(&mut runner)
        .expect("seeded strategy tree must construct")
        .current()
}

/// Covers: CR-05@v2, BRANCH-DERIVE-PRIMARY-KEY-RECEIPT-OR-BOUNDS-REFUSED@v2
/// Contract: IKdfPort::derive refuses malformed EncapsulatedKeyProduct and SingleUseEncapsulatedKeyProduct primary keys with opaque Blake3KeyedKdfError sources and recovers single-use keys intact by move, and frame_primary_key_bytes refuses out-of-bounds key lengths.
/// Arrange: Blake3KeyedKdf, seeded malformed MultiUse and SingleUse BLS12-381 encapsulated keys, valid SidecarParameterSetGroup context, and an out-of-bounds 8-byte key slice.
/// Act: invoke derive on both malformed encapsulated-key payloads and invoke frame_primary_key_bytes on an 8-byte key against 16..=1024 bounds.
/// Assert: multi_err equals its whole expected KdfError and downcasts to its whole expected Blake3KeyedKdfError, single_err equals its whole expected KdfError, downcasts to its whole expected Blake3KeyedKdfError, and recovers the exact SingleUseEncapsulatedKey by constant-time equality, and frame_primary_key_bytes returns PrimaryKeyLengthInvalid.
#[test]
fn derive_refuses_malformed_primary_key_receipts_and_out_of_bounds_key_lengths() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let malformed_multi = draw_seeded(
        arb_malformed_encapsulated_key_product(
            EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        0x45,
    );
    let draw_malformed_single = || {
        draw_seeded(
            arb_malformed_single_use_encapsulated_key_product(
                EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
            ),
            0x56,
        )
    };
    let malformed_single = draw_malformed_single();
    let expected_malformed_single_outer = draw_malformed_single();
    let expected_malformed_single = draw_malformed_single();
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
    let sidecar_ctx = KdfContextInput::SidecarParameterSetGroup(
        build_sidecar_parameter_set_group_context(SidecarParameterSetGroupContextOverrides {
            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            ..SidecarParameterSetGroupContextOverrides::default()
        }),
    );

    // Act
    let multi_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(sidecar_plan.clone()),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::MultiUseEncapsulatedKey(malformed_multi)),
                        secondary_key: None,
                        derivation_context: Some(sidecar_ctx.clone()),
                    },
                )))),
            }),
        )
        .expect_err("malformed multi-use encapsulated key must be refused");
    let single_err = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(sidecar_plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: Some(stage_key),
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::SingleUseEncapsulatedKey(malformed_single)),
                        secondary_key: None,
                        derivation_context: Some(sidecar_ctx),
                    },
                )))),
            }),
        )
        .expect_err("malformed single-use encapsulated key must be refused");
    let bounds_err = frame_primary_key_bytes(&[0x11_u8; 8], 16, 1_024)
        .err()
        .expect("short primary key must fail bounds check");

    // Assert
    let multi_detail = Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
        stage: Blake3KeyedFramingStage::KeyMaterial,
        reason: Blake3KeyedFramingReason::MalformedContextEncoding,
        actual_bytes: BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
        max_bytes: concrete.port_declaration().max_key_bytes(),
    };
    let expected_multi_member = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(Some(KdfDomainProfile::SidecarWrappingMask)),
        detail: Some(multi_detail),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });
    let expected_multi_outer = KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
        disposition: KdfPreEffectDisposition::ValueRefusal,
        member: KdfIdentifier::Blake3Keyed,
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        stage_key: Some(stage_key),
        source: Box::new(build_blake3_keyed_kdf_error(
            Blake3KeyedKdfErrorParamsOverrides {
                domain_profile: Some(Some(KdfDomainProfile::SidecarWrappingMask)),
                detail: Some(multi_detail),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            },
        )),
        unconsumed_inputs: KdfUnconsumedInputs::empty(),
    });
    assert_eq!(multi_err, expected_multi_outer);
    let multi_src = multi_err
        .downcast_member_source::<Blake3KeyedKdfError>()
        .expect("multi-use key error must downcast");
    assert_eq!(multi_src, &expected_multi_member);

    let single_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES,
    };
    let single_detail = Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody {
        source: SingleUseWrapperError::ReceiptFormMismatch {
            expected_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: single_secret_form,
            },
            actual_form: SingleUseFormDescriptor::Unscoped {
                secret_form: single_secret_form,
            },
        },
    };
    let expected_single_member = build_blake3_keyed_kdf_error(Blake3KeyedKdfErrorParamsOverrides {
        domain_profile: Some(Some(KdfDomainProfile::SidecarWrappingMask)),
        detail: Some(single_detail),
        unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
    });
    let expected_single_outer = KdfError::pre_effect_member_source(KdfPreEffectMemberErrorParams {
        disposition: KdfPreEffectDisposition::ValueRefusal,
        member: KdfIdentifier::Blake3Keyed,
        domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
        stage_key: Some(stage_key),
        source: Box::new(build_blake3_keyed_kdf_error(
            Blake3KeyedKdfErrorParamsOverrides {
                domain_profile: Some(Some(KdfDomainProfile::SidecarWrappingMask)),
                detail: Some(single_detail),
                unconsumed_inputs: Some(KdfUnconsumedInputs::empty()),
            },
        )),
        unconsumed_inputs: KdfUnconsumedInputs {
            primary_key: Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                expected_malformed_single_outer,
            )),
            secondary_key: None,
        },
    });
    assert_eq!(single_err, expected_single_outer);
    let single_src = single_err
        .downcast_member_source::<Blake3KeyedKdfError>()
        .expect("single-use key error must downcast");
    assert_eq!(single_src, &expected_single_member);
    assert_eq!(
        single_err.into_unconsumed_inputs(),
        KdfUnconsumedInputs {
            primary_key: Some(KdfUnconsumedKeyInput::EncapsulatedKey(
                expected_malformed_single,
            )),
            secondary_key: None,
        }
    );
    assert_eq!(
        bounds_err,
        Blake3KeyedKdfFailureDetail::PrimaryKeyLengthInvalid {
            actual_bytes: 8,
            min_bytes: 16,
            max_bytes: 1_024,
        }
    );
} // derive_refuses_malformed_primary_key_receipts_and_out_of_bounds_key_lengths

/// Covers: CR-05@v2, BRANCH-DERIVE-RESUME-BY-KEY-REFUSED@v2
/// Contract: IKdfPort::derive refuses ResumeByKey immediately with ValueRefusal, FamilyRefusal, KeyPayloadMismatch, Blake3Keyed attribution, exact stage_key, and empty unconsumed inputs.
/// Arrange: Blake3KeyedKdf, PublisherRoot KdfPortParams, and KdfInvocationEnvelope::ResumeByKey.
/// Act: invoke derive on the ResumeByKey payload.
/// Assert: returns Err(KdfError) equal to the whole expected pre_effect_protocol_refusal KdfError (ValueRefusal, Blake3Keyed, PublisherRoot, stage_key, KeyPayloadMismatch, and empty unconsumed inputs).
#[test]
fn derive_refuses_resume_by_key_immediately_with_key_payload_mismatch() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0xAB_u8; 32]),
        stage_identity_digest: Some([0xCD_u8; 64]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let params = build_kdf_port_params(KdfPortParamsOverrides::default());
    let payload = build_kdf_payload(KdfPayloadOverrides {
        stage_key: Some(stage_key),
        envelope: Some(KdfInvocationEnvelope::ResumeByKey),
    });
    let expected = KdfError::pre_effect_protocol_refusal(KdfPreEffectProtocolRefusalParams {
        disposition: KdfPreEffectDisposition::ValueRefusal,
        member: Some(KdfIdentifier::Blake3Keyed),
        domain_profile: Some(KdfDomainProfile::PublisherRoot),
        stage_key: Some(stage_key),
        refusal_kind: KdfPreEffectProtocolRefusalKind::KeyPayloadMismatch,
        unconsumed_inputs: KdfUnconsumedInputs::empty(),
    });

    // Act
    let err = concrete
        .derive(params, payload)
        .expect_err("ResumeByKey must be refused");

    // Assert
    assert_eq!(err, expected);
} // derive_refuses_resume_by_key_immediately_with_key_payload_mismatch

/// Covers: CR-05@v2, BRANCH-DERIVE-DOMAIN-OR-OUTPUT-CONSTRUCTION-OR-COMMIT-REFUSED@v2
/// Contract: internal domain-customization framing, output-descriptor framing, and target output construction refuse out-of-bounds customization labels, out-of-bounds output widths, mismatched derived lengths, missing piece-group context bindings, and non-classical encapsulated-key target forms with exact secret-free Blake3KeyedKdfFailureDetail values.
/// Arrange: invalid empty customization slice, invalid 32-byte width against 64..=256 bounds, mismatched derived buffer for MultiUseSecret, missing piece-group binding for MultiUsePieceGroupKey, and non-classical MultiUseEncapsulatedKey target form.
/// Act: invoke frame_domain_customization, frame_output_descriptor, and build_target_output on each invalid input.
/// Assert: each helper returns its exact typed Blake3KeyedKdfFailureDetail without panicking.
#[test]
fn internal_framing_and_output_builders_refuse_invalid_domain_width_and_target_forms() {
    // Arrange
    let custom_err = frame_domain_customization(
        KdfOperationMode::DomainSeparatedDerivation,
        KdfDomainProfile::PublisherRoot,
        b"",
        1,
        256,
    );
    let width_err = frame_output_descriptor(
        KdfOutputWidthDescriptor::Bits256,
        KdfOutputKind::MultiUseSecret,
        64,
        256,
    );

    // Act
    let secret_mismatch_err = build_target_output(
        KdfDomainProfile::PublisherRoot,
        KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 64,
            },
        },
        KdfContextKind::BoundedPublicTranscript,
        None,
        zeroize::Zeroizing::new(vec![0xAA_u8; 32]),
    );
    let missing_binding_err = build_target_output(
        KdfDomainProfile::PublisherPieceGroupKey,
        KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
        KdfContextKind::BoundedPublicTranscript,
        None,
        zeroize::Zeroizing::new(vec![0xBB_u8; 32]),
    );
    let encap_target_err = build_target_output(
        KdfDomainProfile::PublisherRoot,
        KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        },
        KdfContextKind::BoundedPublicTranscript,
        None,
        zeroize::Zeroizing::new(vec![0xCC_u8; 64]),
    );

    // Assert
    assert_eq!(
        custom_err,
        Err(Blake3KeyedKdfFailureDetail::CustomizationLabelInvalid {
            actual_bytes: 0,
            min_bytes: 1,
            max_bytes: 256,
        })
    );
    assert_eq!(
        width_err,
        Err(Blake3KeyedKdfFailureDetail::OutputWidthInvalid {
            requested_bytes: 32,
            expected_min_bytes: 64,
            expected_max_bytes: 256,
        })
    );
    assert_eq!(
        secret_mismatch_err.err(),
        Some(Blake3KeyedKdfFailureDetail::SecretBoundaryCustody {
            source: SecretWrapperError::ByteLengthMismatch {
                declared_byte_length: 64,
                actual_byte_length: 32,
            },
        })
    );
    assert_eq!(
        missing_binding_err.err(),
        Some(Blake3KeyedKdfFailureDetail::ContextKindRefused {
            context_kind: KdfContextKind::BoundedPublicTranscript,
        })
    );
    assert_eq!(
        encap_target_err.err(),
        Some(Blake3KeyedKdfFailureDetail::DomainProfileRefused {
            domain_profile: KdfDomainProfile::PublisherRoot,
        })
    );
} // internal_framing_and_output_builders_refuse_invalid_domain_width_and_target_forms
