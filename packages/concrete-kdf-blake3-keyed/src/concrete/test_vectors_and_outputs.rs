//! Unit tests proving frozen known-answer vectors (`CR-11`), deterministic publisher-hierarchy
//! reproducibility, domain separation across customization labels / `DeploymentId` /
//! `ParameterSetDigest` / `GroupIndex` (`CR-05`), and `MultiUse`/`SingleUse` secret and
//! piece-group key output emission.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParamsOverrides, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_receipt_inspection_params, build_single_use_commit_params, build_single_use_wrapper,
};
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue,
    ICanonicalWordCodec,
};
use kdf_port::declaration::{
    CustomDomainLabelConstructorParamsOverrides, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES,
    KdfContextKind, KdfCustomizationPolicy, KdfDomainProfile, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputKind, KdfOutputWidthDescriptor,
    KdfPlanParamsConstructorParamsOverrides, MAX_KDF_CONTEXT_BYTES, MAX_KDF_CUSTOMIZATION_BYTES,
    MIN_KDF_CUSTOMIZATION_BYTES, PUBLISHER_ROOT_CUSTOMIZATION, build_custom_domain_label,
    build_kdf_plan_params,
};
use kdf_port::port::{
    BoundedPublicTranscriptContextOverrides, DeploymentPieceGroupContextOverrides, IKdfPort,
    KdfContextInput, KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput, KdfOutput,
    KdfPayloadOverrides, KdfPortParamsOverrides, SidecarParameterSetGroupContextOverrides,
    build_bounded_public_transcript_context, build_deployment_piece_group_context, build_kdf_input,
    build_kdf_payload, build_kdf_port_params, build_sidecar_parameter_set_group_context,
};
use protocol_products::capsule_and_key_forms::{
    BN254_GT_ENCAPSULATED_KEY_BYTES, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyProductConstructorParamsOverrides, EncapsulatedKeyViewOverrides,
    PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductReceiptParamsOverrides, build_encapsulated_key_product,
    build_encapsulated_key_view, build_single_use_encapsulated_key_product,
    build_single_use_piece_group_key_product_receipt_params,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    build_deployment_id, build_deployment_id_view, build_parameter_set_digest,
    build_parameter_set_digest_view,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexConstructorParamsOverrides, GroupIndexForm,
    GroupIndexProductOverrides, GroupIndexViewOverrides, build_group_index,
    build_group_index_product, build_group_index_view,
};

use super::{
    BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES, BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
    BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES, Blake3KeyedKdfConstructorParamsOverrides,
    build_blake3_keyed_kdf,
};

const FROZEN_PUBLISHER_ROOT_KAT_BYTES: [u8; KDF_OUTPUT_512_BYTES] = [
    0x18, 0x1D, 0x99, 0x31, 0xB4, 0x6A, 0xBE, 0x5E, 0x9E, 0x70, 0xEA, 0xB6, 0x14, 0xBE, 0x6D, 0x58,
    0x7A, 0x31, 0x1F, 0x88, 0xAD, 0x4A, 0x36, 0x3F, 0xA7, 0x8F, 0x5A, 0x86, 0xB6, 0xD7, 0xE3, 0x25,
    0xB1, 0xE3, 0x90, 0xE1, 0x01, 0x7B, 0x2A, 0x03, 0x04, 0xA5, 0x4A, 0xD3, 0xF8, 0xE6, 0xC4, 0x0F,
    0x0D, 0x8D, 0x7F, 0x67, 0xB2, 0x89, 0x77, 0x4A, 0x57, 0xF8, 0x8D, 0xC0, 0x08, 0xD3, 0xC1, 0xF0,
];

fn reference_blake3_kat_publisher_root(
    primary_key_bytes: &[u8],
    transcript_bytes: &[u8],
    output_len: usize,
) -> Vec<u8> {
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    let encode_abi =
        |descriptors: Vec<FieldDescriptor>, fields: Vec<FieldValue>, max_encoded_bytes: usize| {
            let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
                descriptors,
                max_encoded_bytes,
            })
            .expect("valid KAT schema");
            let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
                .expect("valid KAT frame");
            codec
                .encode_frame(
                    EncodeFrameParams { schema },
                    EncodeFramePayload { frame: &frame },
                )
                .expect("KAT frame encodes")
                .bytes
        };

    let domain_encoded = encode_abi(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_KDF_CUSTOMIZATION_BYTES,
                max_bytes: MAX_KDF_CUSTOMIZATION_BYTES,
            }),
        ],
        vec![
            FieldValue::Uint8(KdfOperationMode::DomainSeparatedDerivation.wire_code()),
            FieldValue::Uint8(KdfDomainProfile::PublisherRoot.wire_code()),
            FieldValue::Bytes(PUBLISHER_ROOT_CUSTOMIZATION.as_bytes().to_vec()),
        ],
        BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES,
    );
    let transcript_encoded = encode_abi(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_KDF_CONTEXT_BYTES,
            }),
        ],
        vec![
            FieldValue::Uint8(KdfContextKind::BoundedPublicTranscript.wire_code()),
            FieldValue::Bytes(transcript_bytes.to_vec()),
        ],
        BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES,
    );
    let output_encoded = encode_abi(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint8,
        ],
        vec![
            FieldValue::Uint8(KdfOutputWidthDescriptor::Bits512.kind().wire_code()),
            FieldValue::Uint64(u64::try_from(output_len).expect("output len fits u64")),
            FieldValue::Uint8(KdfOutputKind::MultiUseSecret.wire_code()),
        ],
        BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
    );

    let mut key_schedule_input = Vec::new();
    key_schedule_input.extend_from_slice(
        &u64::try_from(primary_key_bytes.len())
            .expect("len fits u64")
            .to_be_bytes(),
    );
    key_schedule_input.extend_from_slice(primary_key_bytes);
    let subkey = blake3::derive_key(
        "chaintorrent.kdf.blake3-keyed.v1.key-schedule",
        &key_schedule_input,
    );
    let mut hasher = blake3::Hasher::new_keyed(&subkey);
    hasher.update(&domain_encoded);
    hasher.update(&transcript_encoded);
    hasher.update(&output_encoded);
    let mut out = vec![0_u8; output_len];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-SECRET-OUTPUT-EMITTED@v2
/// Contract: Blake3KeyedKdf::derive matches the independent canonical three-frame EvmAbiCodec plus blake3::derive_key and blake3::Hasher::new_keyed XOF known-answer vector bit-for-bit across repeated calls.
/// Arrange: fixed 32-byte primary key [0x01..=0x20], fixed public transcript b"kat-publisher-root-v1", and PublisherRoot 512-bit plan.
/// Act: derive twice via Blake3KeyedKdf::derive and compute the independent reference vector.
/// Assert: the independent reference vector and both derived outputs match the frozen 64-byte literal FROZEN_PUBLISHER_ROOT_KAT_BYTES bit-for-bit.
#[test]
fn derive_publisher_root_matches_independent_canonical_blake3_known_answer_vector() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let key_bytes: Vec<u8> = (1_u8..=32_u8).collect();
    let transcript = b"kat-publisher-root-v1";
    let expected =
        reference_blake3_kat_publisher_root(&key_bytes, transcript, KDF_OUTPUT_512_BYTES);
    let plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default());
    let primary_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(key_bytes),
    });
    let context = KdfContextInput::BoundedPublicTranscript(
        build_bounded_public_transcript_context(BoundedPublicTranscriptContextOverrides {
            transcript_bytes: Some(transcript.to_vec()),
        }),
    );

    // Act
    let first = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan.clone()),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: None,
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::MultiUseSecret(primary_secret.clone())),
                        secondary_key: None,
                        derivation_context: Some(context.clone()),
                    },
                )))),
            }),
        )
        .expect("first KAT derivation must succeed");
    let second = concrete
        .derive(
            build_kdf_port_params(KdfPortParamsOverrides {
                plan_params: Some(plan),
            }),
            build_kdf_payload(KdfPayloadOverrides {
                stage_key: None,
                envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                    KdfInputOverrides {
                        primary_key: Some(KdfKeyInput::MultiUseSecret(primary_secret)),
                        secondary_key: None,
                        derivation_context: Some(context),
                    },
                )))),
            }),
        )
        .expect("second KAT derivation must succeed");

    // Assert
    assert_eq!(
        expected.as_slice(),
        FROZEN_PUBLISHER_ROOT_KAT_BYTES.as_slice()
    );
    match (first, second) {
        (KdfOutput::MultiUseSecret(a), KdfOutput::MultiUseSecret(b)) => {
            assert_eq!(
                a.expose_secret_bytes(),
                FROZEN_PUBLISHER_ROOT_KAT_BYTES.as_slice()
            );
            assert_eq!(
                b.expose_secret_bytes(),
                FROZEN_PUBLISHER_ROOT_KAT_BYTES.as_slice()
            );
        }
        (left, right) => unreachable!("expected MultiUseSecret outputs, got {left} and {right}"),
    }
} // derive_publisher_root_matches_independent_canonical_blake3_known_answer_vector

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-SECRET-OUTPUT-EMITTED@v2, BRANCH-DERIVE-PIECE-GROUP-KEY-OUTPUT-EMITTED@v2
/// Contract: classical BLAKE3 derivation separates outputs across distinct customization labels, DeploymentId values, ParameterSetDigest values, and GroupIndex values, emits identical bytes across MultiUseEncapsulatedKey and SingleUseEncapsulatedKey BN254 inputs, and commits SingleUseSecret and SingleUseEncapsulatedKey primary inputs on success.
/// Arrange: fixed primary key material and paired classical inputs varying one domain dimension at a time across CustomDerivationLabel, DeploymentPieceGroup, and SidecarParameterSetGroup (with SingleUseSecret, SingleUseEncapsulatedKey, and MultiUseEncapsulatedKey BN254 inputs and SingleUseSecret / SingleUsePieceGroupKey / MultiUseSecret outputs).
/// Act: invoke Blake3KeyedKdf::derive on each pair plus the MultiUseEncapsulatedKey BN254 sidecar workload and inspect/decode emitted MultiUse and SingleUse outputs.
/// Assert: every domain variation produces strictly distinct derived bytes, MultiUseEncapsulatedKey BN254 produces bytes equal to SingleUseEncapsulatedKey BN254 for the same digest and key material, single-use outputs decode and commit cleanly under OutputEmission, and piece-group key outputs inherit DeploymentId, GroupIndex, and CounterLayout.
#[test]
fn derive_enforces_domain_separation_and_emits_single_use_secret_and_piece_group_key_outputs() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let label_a = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some(String::from("app.custom.alpha.v1")),
    });
    let label_b = build_custom_domain_label(CustomDomainLabelConstructorParamsOverrides {
        label: Some(String::from("app.custom.beta.v1")),
    });
    let single_use_secret_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: KDF_OUTPUT_256_BYTES,
        },
    };
    let custom_plan_a = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(label_a)),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
            single_use_form: single_use_secret_form,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let custom_plan_b = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::CustomDerivationLabel),
        customization_policy: Some(KdfCustomizationPolicy::Custom(label_b)),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUseSecret {
            single_use_form: single_use_secret_form,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });
    let primary_secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: 32,
    };
    let build_su_primary = || {
        KdfKeyInput::SingleUseSecret(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: primary_secret_form,
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(primary_secret_form),
                        secret_bytes: Some(vec![0x7E_u8; 32]),
                    },
                ))),
            },
        ))
    };

    let dep_a = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let dep_b = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let group_0 = build_group_index(GroupIndexConstructorParamsOverrides { index: Some(0) });
    let group_0_prod = build_group_index_product(GroupIndexProductOverrides {
        form: Some(GroupIndexForm::EvmAbi),
        view: Some(build_group_index_view(GroupIndexViewOverrides {
            group_index: Some(group_0),
        })),
    });
    let group_1 = build_group_index(GroupIndexConstructorParamsOverrides { index: Some(1) });
    let group_1_prod = build_group_index_product(GroupIndexProductOverrides {
        form: Some(GroupIndexForm::EvmAbi),
        view: Some(build_group_index_view(GroupIndexViewOverrides {
            group_index: Some(group_1),
        })),
    });
    let pgk_su_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
        output_width: Some(KdfOutputWidthDescriptor::Bits256),
        target_output_form: Some(KdfOutputFormDescriptor::SingleUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });

    let digest_a = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0x33_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..ParameterSetDigestConstructorParamsOverrides::default()
    });
    let digest_b = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0x44_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..ParameterSetDigestConstructorParamsOverrides::default()
    });
    let bn254_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: BN254_GT_ENCAPSULATED_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x88_u8; BN254_GT_ENCAPSULATED_KEY_BYTES]),
    });
    let bn254_su_a =
        KdfKeyInput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                    parameter_set_digest: Some(digest_a.clone()),
                    key_material: Some(bn254_secret.clone()),
                })),
            },
        ));
    let bn254_su_b =
        KdfKeyInput::SingleUseEncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                    parameter_set_digest: Some(digest_b.clone()),
                    key_material: Some(bn254_secret.clone()),
                })),
            },
        ));
    let bn254_multi_a = KdfKeyInput::MultiUseEncapsulatedKey(build_encapsulated_key_product(
        EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                parameter_set_digest: Some(digest_a.clone()),
                key_material: Some(bn254_secret),
            })),
        },
    ));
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
    let same_transcript_ctx = KdfContextInput::BoundedPublicTranscript(
        build_bounded_public_transcript_context(BoundedPublicTranscriptContextOverrides {
            transcript_bytes: Some(b"same-transcript".to_vec()),
        }),
    );
    let sidecar_ctx_a = KdfContextInput::SidecarParameterSetGroup(
        build_sidecar_parameter_set_group_context(SidecarParameterSetGroupContextOverrides {
            deployment_id: Some(dep_a.clone()),
            parameter_set_digest: Some(digest_a),
            group_index: Some(group_0_prod.clone()),
            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
            credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
        }),
    );
    let sidecar_ctx_b = KdfContextInput::SidecarParameterSetGroup(
        build_sidecar_parameter_set_group_context(SidecarParameterSetGroupContextOverrides {
            deployment_id: Some(dep_a.clone()),
            parameter_set_digest: Some(digest_b),
            group_index: Some(group_0_prod.clone()),
            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
            credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
        }),
    );

    // Act
    let derive_fresh = |plan_params, primary_key, derivation_context, msg| {
        concrete
            .derive(
                build_kdf_port_params(KdfPortParamsOverrides {
                    plan_params: Some(plan_params),
                }),
                build_kdf_payload(KdfPayloadOverrides {
                    stage_key: None,
                    envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                        KdfInputOverrides {
                            primary_key: Some(primary_key),
                            secondary_key: None,
                            derivation_context: Some(derivation_context),
                        },
                    )))),
                }),
            )
            .expect(msg)
    };
    let out_label_a = derive_fresh(
        custom_plan_a,
        build_su_primary(),
        same_transcript_ctx.clone(),
        "label A derivation must succeed",
    );
    let out_label_b = derive_fresh(
        custom_plan_b,
        build_su_primary(),
        same_transcript_ctx,
        "label B derivation must succeed",
    );
    let pgk_dep_a_g0 = derive_fresh(
        pgk_su_plan.clone(),
        build_su_primary(),
        KdfContextInput::DeploymentPieceGroup(build_deployment_piece_group_context(
            DeploymentPieceGroupContextOverrides {
                deployment_id: Some(dep_a.clone()),
                group_index: Some(group_0_prod.clone()),
                counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            },
        )),
        "dep A group 0 derivation must succeed",
    );
    let pgk_dep_b_g0 = derive_fresh(
        pgk_su_plan.clone(),
        build_su_primary(),
        KdfContextInput::DeploymentPieceGroup(build_deployment_piece_group_context(
            DeploymentPieceGroupContextOverrides {
                deployment_id: Some(dep_b),
                group_index: Some(group_0_prod),
                counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            },
        )),
        "dep B group 0 derivation must succeed",
    );
    let pgk_dep_a_g1 = derive_fresh(
        pgk_su_plan,
        build_su_primary(),
        KdfContextInput::DeploymentPieceGroup(build_deployment_piece_group_context(
            DeploymentPieceGroupContextOverrides {
                deployment_id: Some(dep_a.clone()),
                group_index: Some(group_1_prod),
                counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
            },
        )),
        "dep A group 1 derivation must succeed",
    );
    let sidecar_digest_a = derive_fresh(
        sidecar_plan.clone(),
        bn254_su_a,
        sidecar_ctx_a.clone(),
        "sidecar digest A derivation must succeed",
    );
    let sidecar_digest_b = derive_fresh(
        sidecar_plan.clone(),
        bn254_su_b,
        sidecar_ctx_b,
        "sidecar digest B derivation must succeed",
    );
    let sidecar_multi_a = derive_fresh(
        sidecar_plan,
        bn254_multi_a,
        sidecar_ctx_a,
        "sidecar MultiUseEncapsulatedKey BN254 derivation must succeed",
    );

    // Assert
    let (bytes_a, bytes_b) = match (out_label_a, out_label_b) {
        (KdfOutput::SingleUseSecret(wa), KdfOutput::SingleUseSecret(wb)) => {
            let inspect_params =
                build_receipt_inspection_params(ReceiptInspectionParamsOverrides {
                    accepted_form: Some(single_use_secret_form),
                });
            let commit_params = build_single_use_commit_params(SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            });
            let ba = wa
                .inspect_for_receipt(inspect_params)
                .expect("inspect label A")
                .to_vec();
            let bb = wb
                .inspect_for_receipt(inspect_params)
                .expect("inspect label B")
                .to_vec();
            wa.commit(commit_params).expect("commit label A");
            wb.commit(commit_params).expect("commit label B");
            (ba, bb)
        }
        (left, right) => unreachable!("expected SingleUseSecret, got {left} and {right}"),
    };
    assert_ne!(bytes_a, bytes_b);

    let decode_su_pgk = |output: KdfOutput| match output {
        KdfOutput::SingleUsePieceGroupKey(product) => {
            let view = product
                .decode_receipt(build_single_use_piece_group_key_product_receipt_params(
                    SingleUsePieceGroupKeyProductReceiptParamsOverrides {
                        accepted_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                    },
                ))
                .expect("single-use pgk receipt must decode");
            product
                .commit(build_single_use_commit_params(
                    SingleUseCommitParamsOverrides {
                        mode: Some(SingleUseCommitMode::OutputEmission),
                    },
                ))
                .expect("single-use pgk must commit");
            view
        }
        other @ (KdfOutput::MultiUseSecret(_)
        | KdfOutput::SingleUseSecret(_)
        | KdfOutput::MultiUsePieceGroupKey(_)
        | KdfOutput::MultiUseEncapsulatedKey(_)
        | KdfOutput::SingleUseEncapsulatedKey(_)) => {
            unreachable!("expected SingleUsePieceGroupKey, got {other}")
        }
    };
    let view_a_g0 = decode_su_pgk(pgk_dep_a_g0);
    let view_b_g0 = decode_su_pgk(pgk_dep_b_g0);
    let view_a_g1 = decode_su_pgk(pgk_dep_a_g1);
    assert_eq!(view_a_g0.deployment_id, dep_a);
    assert_eq!(view_a_g0.group_index, group_0);
    assert_eq!(
        view_a_g0.counter_layout,
        CounterLayout::NinetySixIvThirtyTwo
    );
    assert_eq!(view_a_g1.group_index, group_1);
    assert_ne!(
        view_a_g0.key_material.expose_secret_bytes(),
        view_b_g0.key_material.expose_secret_bytes()
    );
    assert_ne!(
        view_a_g0.key_material.expose_secret_bytes(),
        view_a_g1.key_material.expose_secret_bytes()
    );

    match (sidecar_digest_a, sidecar_digest_b, sidecar_multi_a) {
        (
            KdfOutput::MultiUseSecret(sa),
            KdfOutput::MultiUseSecret(sb),
            KdfOutput::MultiUseSecret(sm),
        ) => {
            assert_ne!(sa.expose_secret_bytes(), sb.expose_secret_bytes());
            assert_eq!(sa.expose_secret_bytes(), sm.expose_secret_bytes());
        }
        (a, b, m) => {
            unreachable!("expected MultiUseSecret sidecar masks, got {a}, {b}, {m}")
        }
    }
} // derive_enforces_domain_separation_and_emits_single_use_secret_and_piece_group_key_outputs
