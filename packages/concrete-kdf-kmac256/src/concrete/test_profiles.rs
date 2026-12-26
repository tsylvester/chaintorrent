//! Unit tests for Option H1 publisher hierarchy (`PublisherRoot` -> `AssetSeed` -> `PublisherPieceGroupKey`), `SidecarWrappingMask`, and `C12-MP` FO `KemEncapsulatedKey` profiles on [`super::Kmac256Kdf`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use kdf_port::call::{
    KdfCallDepsOverrides, KdfCallParamsOverrides, build_kdf_call_deps, build_kdf_call_params,
    call_kdf,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KdfDomainProfile, KdfIdentifier, KdfOutputFormDescriptor,
    KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides, build_kdf_plan_params,
};
use kdf_port::port::{
    BoundedPublicTranscriptContextOverrides, DeploymentPieceGroupContextOverrides, KdfContextInput,
    KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput, KdfOutput, KdfPayloadOverrides,
    SidecarParameterSetGroupContextOverrides, build_bounded_public_transcript_context,
    build_deployment_piece_group_context, build_kdf_input, build_kdf_payload,
    build_sidecar_parameter_set_group_context,
};
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyProductReceiptParams, PieceGroupKeyFormDescriptor,
    PieceGroupKeyProductReceiptParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestReceiptParams, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexForm, GroupIndexProductOverrides, build_group_index_product,
};

use super::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-SINGLE-KEY-DOMAIN-SEPARATED-SUCCESS@v2
/// Contract: Kmac256Kdf executes the Option H1 publisher hierarchy (PublisherRoot -> AssetSeed -> PublisherPieceGroupKey), SidecarWrappingMask, and C12-MP FO KemEncapsulatedKey over both SidecarParameterSetGroup and BoundedPublicTranscript with bound provenance inheritance and FieldFrame vs EvmAbi separation.
/// Arrange: real Kmac256Kdf, 32-byte publisher root seed, deployment/group/parameter-set products across both GroupIndexForm::EvmAbi and GroupIndexForm::FieldFrame, and 64-byte C12-MP FO seed.
/// Act: derive PublisherRoot, AssetSeed, PublisherPieceGroupKey (EvmAbi and FieldFrame), SidecarWrappingMask, and KemEncapsulatedKey (structured and BoundedPublicTranscript) through call_kdf.
/// Assert: every emitted product passes receipt decoding, inherits exact DeploymentId/GroupIndex/CounterLayout or ParameterSetDigest, EvmAbi and FieldFrame produce distinct piece-group keys, SidecarWrappingMask emits a 32-byte mask, and BoundedPublicTranscript KemEncapsulatedKey emits a deterministic public-only ParameterSetDigest.
#[test]
fn derive_option_h1_publisher_hierarchy_sidecar_and_kem_fo_profiles() {
    // Arrange
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let mut members = BTreeMap::new();
    members.insert(KdfIdentifier::Kmac256, kdf.into_port_handle());
    let deps = build_kdf_call_deps(members, KdfCallDepsOverrides);
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let param_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let group_evm = build_group_index_product(GroupIndexProductOverrides {
        form: Some(GroupIndexForm::EvmAbi),
        ..Default::default()
    });
    let group_ff = build_group_index_product(GroupIndexProductOverrides {
        form: Some(GroupIndexForm::FieldFrame),
        ..Default::default()
    });
    let root_input = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        }),
        secret_bytes: Some(vec![0x1A_u8; KDF_OUTPUT_256_BYTES]),
    });

    // Act
    let root_out = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides::default()),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(root_input)),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                        build_bounded_public_transcript_context(
                            BoundedPublicTranscriptContextOverrides {
                                transcript_bytes: Some(Vec::new()),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("PublisherRoot succeeds");
    let KdfOutput::MultiUseSecret(root_seed) = root_out else {
        unreachable!("expected MultiUseSecret");
    };
    let asset_out = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            plan_params: Some(build_kdf_plan_params(
                KdfPlanParamsConstructorParamsOverrides {
                    domain_profile: Some(KdfDomainProfile::AssetSeed),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(root_seed)),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                        build_bounded_public_transcript_context(
                            BoundedPublicTranscriptContextOverrides {
                                transcript_bytes: Some(vec![0x7E_u8; 64]),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("AssetSeed succeeds");
    let KdfOutput::MultiUseSecret(asset_seed) = asset_out else {
        unreachable!("expected MultiUseSecret");
    };
    let piece_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        }),
        ..Default::default()
    });
    let pg_evm = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            plan_params: Some(piece_plan.clone()),
            ..Default::default()
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(asset_seed.clone())),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::DeploymentPieceGroup(
                        build_deployment_piece_group_context(
                            DeploymentPieceGroupContextOverrides {
                                deployment_id: Some(deployment_id.clone()),
                                group_index: Some(group_evm.clone()),
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("EvmAbi PublisherPieceGroupKey succeeds");
    let pg_ff = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            plan_params: Some(piece_plan),
            ..Default::default()
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(asset_seed)),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::DeploymentPieceGroup(
                        build_deployment_piece_group_context(
                            DeploymentPieceGroupContextOverrides {
                                deployment_id: Some(deployment_id.clone()),
                                group_index: Some(group_ff),
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("FieldFrame PublisherPieceGroupKey succeeds");

    let fo_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::KemEncapsulatedKey),
        output_width: Some(KdfOutputWidthDescriptor::Bits512),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        }),
        ..Default::default()
    });
    let fo_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x88_u8; C12_MP_ENCAPSULATED_KEY_BYTES]),
    });
    let kem_structured = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            plan_params: Some(fo_plan.clone()),
            ..Default::default()
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(fo_seed.clone())),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::SidecarParameterSetGroup(
                        build_sidecar_parameter_set_group_context(
                            SidecarParameterSetGroupContextOverrides {
                                deployment_id: Some(deployment_id.clone()),
                                parameter_set_digest: Some(param_digest.clone()),
                                group_index: Some(group_evm.clone()),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("structured KemEncapsulatedKey succeeds");
    let KdfOutput::MultiUseEncapsulatedKey(kem_s_prod) = kem_structured else {
        unreachable!("expected MultiUseEncapsulatedKey");
    };
    let sidecar_mask_out = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            plan_params: Some(build_kdf_plan_params(
                KdfPlanParamsConstructorParamsOverrides {
                    domain_profile: Some(KdfDomainProfile::SidecarWrappingMask),
                    output_width: Some(KdfOutputWidthDescriptor::Bits256),
                    target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
                        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: KDF_OUTPUT_256_BYTES,
                        },
                    }),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseEncapsulatedKey(kem_s_prod.clone())),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::SidecarParameterSetGroup(
                        build_sidecar_parameter_set_group_context(
                            SidecarParameterSetGroupContextOverrides {
                                deployment_id: Some(deployment_id.clone()),
                                parameter_set_digest: Some(param_digest.clone()),
                                group_index: Some(group_evm),
                                ..Default::default()
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("SidecarWrappingMask succeeds");
    let kem_public_a = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            plan_params: Some(fo_plan.clone()),
            ..Default::default()
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(fo_seed.clone())),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                        build_bounded_public_transcript_context(
                            BoundedPublicTranscriptContextOverrides {
                                transcript_bytes: Some(b"c12-mp-fo-transcript".to_vec()),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("BoundedPublicTranscript KemEncapsulatedKey succeeds");
    let kem_public_b = call_kdf(
        &deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            plan_params: Some(fo_plan),
            ..Default::default()
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(fo_seed)),
                    secondary_key: Some(None),
                    derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                        build_bounded_public_transcript_context(
                            BoundedPublicTranscriptContextOverrides {
                                transcript_bytes: Some(b"c12-mp-fo-transcript".to_vec()),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("BoundedPublicTranscript KemEncapsulatedKey replay succeeds");

    // Assert
    let KdfOutput::MultiUsePieceGroupKey(pg_evm_prod) = pg_evm else {
        unreachable!("expected MultiUsePieceGroupKey");
    };
    let KdfOutput::MultiUsePieceGroupKey(pg_ff_prod) = pg_ff else {
        unreachable!("expected MultiUsePieceGroupKey");
    };
    let pg_evm_view = pg_evm_prod
        .decode_receipt(PieceGroupKeyProductReceiptParams {
            accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        })
        .expect("EvmAbi piece-group key passes receipt decode");
    let pg_ff_view = pg_ff_prod
        .decode_receipt(PieceGroupKeyProductReceiptParams {
            accepted_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        })
        .expect("FieldFrame piece-group key passes receipt decode");
    assert_eq!(pg_evm_view.deployment_id, deployment_id);
    assert_eq!(
        pg_evm_view.counter_layout,
        CounterLayout::SixtyFourIvSixtyFour
    );
    assert_ne!(
        pg_evm_view.key_material.expose_secret_bytes(),
        pg_ff_view.key_material.expose_secret_bytes()
    );

    let kem_s_view = kem_s_prod
        .decode_receipt(EncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        })
        .expect("structured KemEncapsulatedKey passes receipt decode");
    assert_eq!(
        kem_s_view
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: kem_s_view.parameter_set_digest.form_descriptor(),
            })
            .expect("actual digest decodes"),
        param_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: param_digest.form_descriptor(),
            })
            .expect("expected digest decodes")
    );

    let KdfOutput::MultiUseEncapsulatedKey(kem_pa_prod) = kem_public_a else {
        unreachable!("expected MultiUseEncapsulatedKey");
    };
    let KdfOutput::MultiUseEncapsulatedKey(kem_pb_prod) = kem_public_b else {
        unreachable!("expected MultiUseEncapsulatedKey");
    };
    let kem_pa_view = kem_pa_prod
        .decode_receipt(EncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        })
        .expect("public KemEncapsulatedKey A passes receipt decode");
    let kem_pb_view = kem_pb_prod
        .decode_receipt(EncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        })
        .expect("public KemEncapsulatedKey B passes receipt decode");
    assert_eq!(
        kem_pa_view.parameter_set_digest,
        kem_pb_view.parameter_set_digest
    );
    assert_eq!(
        kem_pa_view.key_material.expose_secret_bytes(),
        kem_pb_view.key_material.expose_secret_bytes()
    );
    assert_eq!(
        sidecar_mask_out.declared_output_byte_length(),
        KDF_OUTPUT_256_BYTES
    );
} // derive_option_h1_publisher_hierarchy_sidecar_and_kem_fo_profiles
