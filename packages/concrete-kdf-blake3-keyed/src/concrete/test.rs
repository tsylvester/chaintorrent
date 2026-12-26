//! Unit and contract tests for classical `BLAKE3` concrete construction, read-only accessors,
//! `kdf-port` producer and consumer contract runners, and representative classical `E93`
//! derivation workloads.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use kdf_port::call::{
    KdfCallDepsOverrides, KdfCallParamsOverrides, KdfConsumerContractDepsOverrides,
    KdfConsumerContractParamsOverrides, KdfConsumerContractPayloadOverrides, KdfPortHandle,
    KdfProducerContractDepsOverrides, KdfProducerContractParamsOverrides,
    KdfProducerContractPayloadOverrides, build_kdf_call_deps, build_kdf_call_params,
    build_kdf_consumer_contract_deps, build_kdf_consumer_contract_params,
    build_kdf_consumer_contract_payload, build_kdf_producer_contract_deps,
    build_kdf_producer_contract_params, build_kdf_producer_contract_payload, call_kdf,
    run_kdf_consumer_contract, run_kdf_producer_contract,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfDomainProfile, KdfIdentifier,
    KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParamsConstructorParamsOverrides,
    build_kdf_plan_params,
};
use kdf_port::port::{
    BoundedPublicTranscriptContextOverrides, DeploymentPieceGroupContextOverrides, IKdfPort,
    KdfContextInput, KdfInputOverrides, KdfInvocationEnvelope, KdfKeyInput, KdfOutput,
    KdfPayloadOverrides, SidecarParameterSetGroupContextOverrides,
    build_bounded_public_transcript_context, build_deployment_piece_group_context, build_kdf_input,
    build_kdf_payload, build_sidecar_parameter_set_group_context,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, EncapsulatedKeyProductConstructorParamsOverrides,
    EncapsulatedKeyViewOverrides, PieceGroupKeyFormDescriptor,
    PieceGroupKeyProductReceiptParamsOverrides, SidecarWrapSuiteIdentifier,
    build_encapsulated_key_product, build_encapsulated_key_view,
    build_piece_group_key_product_receipt_params,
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

use crate::declaration::{
    BLAKE3_KEYED_KDF_IDENTIFIER, Blake3KeyedKdfDeclarationOverrides,
    build_blake3_keyed_kdf_declaration,
};
use crate::settings::{Blake3KeyedSettingsOverrides, build_blake3_keyed_settings};

use super::{
    BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES, BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES,
    BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT, BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
    BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES, BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES,
    BLAKE3_KEYED_SUBKEY_BYTES, Blake3KeyedKdf, Blake3KeyedKdfConstructorParams,
    Blake3KeyedKdfConstructorParamsOverrides, build_blake3_keyed_kdf,
    build_blake3_keyed_kdf_constructor_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05@v2, CR-11, BRANCH-CONCRETE-CONSTRUCT-AND-ACCESSORS
/// Contract: Blake3KeyedKdf::new moves validated Blake3KeyedKdfDeclaration into immutable Send + Sync + 'static state implementing dyn IKdfPort, and accessors project exact Blake3Keyed metadata and framing constants.
/// Arrange: admitted Blake3KeyedSettings, validated Blake3KeyedKdfDeclaration, and builder-constructed Blake3KeyedKdfConstructorParams.
/// Act: construct Blake3KeyedKdf directly and through test-support builders, coerce to Arc<dyn IKdfPort>, and inspect member(), settings(), declaration(), port_declaration(), and framing constants.
/// Assert: constructed concretes compare equal, implement Send + Sync + 'static and dyn IKdfPort, project exact member/settings/declaration/port_declaration, and expose pinned BLAKE3 key-schedule and frame ceiling constants.
#[test]
fn concrete_construct_and_accessors_project_validated_classical_declaration() {
    // Arrange
    assert_send_sync_static::<Blake3KeyedKdf>();
    assert_send_sync_static::<Blake3KeyedKdfConstructorParams>();
    let settings = build_blake3_keyed_settings(Blake3KeyedSettingsOverrides::default());
    let declaration = build_blake3_keyed_kdf_declaration(Blake3KeyedKdfDeclarationOverrides {
        settings: Some(settings),
    });
    let params =
        build_blake3_keyed_kdf_constructor_params(Blake3KeyedKdfConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
        });

    // Act
    let direct = Blake3KeyedKdf::new(params);
    let built = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides {
        declaration: Some(declaration.clone()),
    });
    let dyn_handle: Arc<dyn IKdfPort> = Arc::new(direct.clone());

    // Assert
    assert_eq!(direct, built);
    assert_eq!(direct.member(), BLAKE3_KEYED_KDF_IDENTIFIER);
    assert_eq!(direct.member(), KdfIdentifier::Blake3Keyed);
    assert_eq!(direct.settings(), settings);
    assert_eq!(direct.declaration(), &declaration);
    assert_eq!(direct.port_declaration(), declaration.port_declaration());
    assert_eq!(Arc::strong_count(&dyn_handle), 1_usize);
    assert_eq!(BLAKE3_KEYED_SUBKEY_BYTES, 32_usize);
    assert_eq!(
        BLAKE3_KEYED_KEY_SCHEDULE_CONTEXT,
        "chaintorrent.kdf.blake3-keyed.v1.key-schedule"
    );
    assert_eq!(BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES, 384_usize);
    assert_eq!(
        BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES,
        262_240_usize
    );
    assert_eq!(BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES, 160_usize);
    assert_eq!(BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES, 288_usize);
    assert_eq!(BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES, 96_usize);
} // concrete_construct_and_accessors_project_validated_classical_declaration

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-SECRET-OUTPUT-EMITTED@v2, BRANCH-DERIVE-PIECE-GROUP-KEY-OUTPUT-EMITTED@v2
/// Contract: Blake3KeyedKdf wired into KdfCallDeps passes kdf-port's reusable run_kdf_producer_contract runner across every accepted classical domain profile, receipt decoder, custody gate, deterministic replay, and domain-separation check.
/// Arrange: Blake3KeyedKdf wired into KdfCallDeps under KdfIdentifier::Blake3Keyed, canonical port declaration, and deterministic seed.
/// Act: execute run_kdf_producer_contract with 4 seeded proptest cases per accepted profile.
/// Assert: runner succeeds with member == Blake3Keyed, profiles_verified == 9, and non-zero samples_verified.
#[test]
fn blake3_keyed_kdf_passes_kdf_port_producer_contract_runner() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let port_declaration = concrete.port_declaration().clone();
    let handle: KdfPortHandle = Arc::new(concrete);
    let deps = build_kdf_producer_contract_deps(
        build_kdf_call_deps(
            BTreeMap::from([(KdfIdentifier::Blake3Keyed, handle)]),
            KdfCallDepsOverrides,
        ),
        KdfProducerContractDepsOverrides,
    );
    let params = build_kdf_producer_contract_params(KdfProducerContractParamsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
        declaration: Some(port_declaration),
        proptest_cases_per_profile: Some(4),
        deterministic_seed: Some([0x3B_u8; 32]),
    });
    let payload =
        build_kdf_producer_contract_payload(KdfProducerContractPayloadOverrides::default());

    // Act
    let outcome = run_kdf_producer_contract(&deps, params, payload)
        .expect("Blake3KeyedKdf must satisfy kdf-port producer contract");

    // Assert
    assert_eq!(outcome.member, KdfIdentifier::Blake3Keyed);
    assert_eq!(outcome.profiles_verified, 9_usize);
    assert!(outcome.samples_verified >= 36_usize);
} // blake3_keyed_kdf_passes_kdf_port_producer_contract_runner

/// Covers: CR-05@v2, CR-11, BRANCH-DERIVE-RESUME-BY-KEY-REFUSED@v2, BRANCH-DERIVE-PRE-DECODE-ACCEPTANCE-REFUSED@v2, BRANCH-DERIVE-CONTEXT-OVER-CEILING-OR-MALFORMED-RECEIPT@v2, BRANCH-DERIVE-PRIMARY-KEY-RECEIPT-OR-BOUNDS-REFUSED@v2
/// Contract: Blake3KeyedKdf wired into KdfCallDeps passes kdf-port's reusable run_kdf_consumer_contract runner across accepted tuples, unaccepted variants, exact/outside bounds, and malformed product encodings with lossless single-use recovery.
/// Arrange: Blake3KeyedKdf wired into KdfCallDeps under KdfIdentifier::Blake3Keyed, canonical port declaration, and deterministic seed.
/// Act: execute run_kdf_consumer_contract with 4 seeded proptest cases per consumer check.
/// Assert: runner succeeds with member == Blake3Keyed and non-zero verified counts across accepted, unaccepted, boundary, and malformed checks.
#[test]
fn blake3_keyed_kdf_passes_kdf_port_consumer_contract_runner() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let port_declaration = concrete.port_declaration().clone();
    let handle: KdfPortHandle = Arc::new(concrete);
    let deps = build_kdf_consumer_contract_deps(
        build_kdf_call_deps(
            BTreeMap::from([(KdfIdentifier::Blake3Keyed, handle)]),
            KdfCallDepsOverrides,
        ),
        KdfConsumerContractDepsOverrides,
    );
    let params = build_kdf_consumer_contract_params(KdfConsumerContractParamsOverrides {
        member: Some(KdfIdentifier::Blake3Keyed),
        declaration: Some(port_declaration),
        proptest_cases_per_check: Some(4),
        deterministic_seed: Some([0x5C_u8; 32]),
    });
    let payload =
        build_kdf_consumer_contract_payload(KdfConsumerContractPayloadOverrides::default());

    // Act
    let outcome = run_kdf_consumer_contract(&deps, params, payload)
        .expect("Blake3KeyedKdf must satisfy kdf-port consumer contract");

    // Assert
    assert_eq!(outcome.member, KdfIdentifier::Blake3Keyed);
    assert!(outcome.accepted_combinations_verified > 0_usize);
    assert!(outcome.unaccepted_variants_refused > 0_usize);
    assert!(outcome.boundary_cases_verified > 0_usize);
    assert!(outcome.malformed_cases_refused > 0_usize);
} // blake3_keyed_kdf_passes_kdf_port_consumer_contract_runner

/// Covers: CR-05@v2, CR-11, E93, BRANCH-DERIVE-SECRET-OUTPUT-EMITTED@v2, BRANCH-DERIVE-PIECE-GROUP-KEY-OUTPUT-EMITTED@v2
/// Contract: representative classical BLAKE3 benchmark workloads (PublisherPieceGroupKey 32 B, SidecarWrappingMask 32 B over 576-byte BLS12-381 encapsulated key, PublisherRoot 64 B, and PieceGroupCapsuleCoins 64 B) execute end-to-end through call_kdf and produce conformant secret and piece-group key products.
/// Arrange: KdfCallDeps holding Blake3KeyedKdf and valid classical inputs for all four representative benchmark workloads.
/// Act: invoke call_kdf for each representative workload and decode the piece-group key receipt.
/// Assert: every workload returns Ok with exact expected output form, declared byte length, and inherited deployment/group/counter-layout metadata.
#[test]
fn representative_benchmark_workloads_derive_conformant_outputs_through_call_kdf() {
    // Arrange
    let concrete = build_blake3_keyed_kdf(Blake3KeyedKdfConstructorParamsOverrides::default());
    let handle: KdfPortHandle = Arc::new(concrete);
    let call_deps = build_kdf_call_deps(
        BTreeMap::from([(KdfIdentifier::Blake3Keyed, handle)]),
        KdfCallDepsOverrides,
    );
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x91_u8; 32]),
        stage_identity_digest: Some([0x92_u8; 64]),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0x21_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let parameter_set_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides {
                    bytes: Some([0x31_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
            ..ParameterSetDigestConstructorParamsOverrides::default()
        });
    let group_index = build_group_index(GroupIndexConstructorParamsOverrides { index: Some(42) });
    let group_index_product = build_group_index_product(GroupIndexProductOverrides {
        form: Some(GroupIndexForm::EvmAbi),
        view: Some(build_group_index_view(GroupIndexViewOverrides {
            group_index: Some(group_index),
        })),
    });
    let seed_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x44_u8; 32]),
    });
    let bls_encap_key =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
                parameter_set_digest: Some(parameter_set_digest.clone()),
                key_material: None,
            })),
        });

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
    let root_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default());
    let coins_plan = build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides {
        domain_profile: Some(KdfDomainProfile::PieceGroupCapsuleCoins),
        target_output_form: Some(KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        }),
        ..KdfPlanParamsConstructorParamsOverrides::default()
    });

    // Act
    let pgk_out = call_kdf(
        &call_deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Blake3Keyed),
            plan_params: Some(pgk_plan),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(seed_key.clone())),
                    secondary_key: None,
                    derivation_context: Some(KdfContextInput::DeploymentPieceGroup(
                        build_deployment_piece_group_context(
                            DeploymentPieceGroupContextOverrides {
                                deployment_id: Some(deployment_id.clone()),
                                group_index: Some(group_index_product.clone()),
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("PublisherPieceGroupKey workload must succeed");

    let sidecar_out = call_kdf(
        &call_deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Blake3Keyed),
            plan_params: Some(sidecar_plan),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseEncapsulatedKey(bls_encap_key)),
                    secondary_key: None,
                    derivation_context: Some(KdfContextInput::SidecarParameterSetGroup(
                        build_sidecar_parameter_set_group_context(
                            SidecarParameterSetGroupContextOverrides {
                                deployment_id: Some(deployment_id.clone()),
                                parameter_set_digest: Some(parameter_set_digest),
                                group_index: Some(group_index_product.clone()),
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                                credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                                wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("SidecarWrappingMask workload must succeed");

    let root_out = call_kdf(
        &call_deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Blake3Keyed),
            plan_params: Some(root_plan),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(seed_key.clone())),
                    secondary_key: None,
                    derivation_context: Some(KdfContextInput::BoundedPublicTranscript(
                        build_bounded_public_transcript_context(
                            BoundedPublicTranscriptContextOverrides {
                                transcript_bytes: Some(b"bench-publisher-root".to_vec()),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("PublisherRoot workload must succeed");

    let coins_out = call_kdf(
        &call_deps,
        build_kdf_call_params(KdfCallParamsOverrides {
            identifier: Some(KdfIdentifier::Blake3Keyed),
            plan_params: Some(coins_plan),
        }),
        build_kdf_payload(KdfPayloadOverrides {
            stage_key: Some(stage_key),
            envelope: Some(KdfInvocationEnvelope::Fresh(Box::new(build_kdf_input(
                KdfInputOverrides {
                    primary_key: Some(KdfKeyInput::MultiUseSecret(seed_key)),
                    secondary_key: None,
                    derivation_context: Some(KdfContextInput::DeploymentPieceGroup(
                        build_deployment_piece_group_context(
                            DeploymentPieceGroupContextOverrides {
                                deployment_id: Some(deployment_id.clone()),
                                group_index: Some(group_index_product),
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                            },
                        ),
                    )),
                },
            )))),
        }),
    )
    .expect("PieceGroupCapsuleCoins workload must succeed");

    // Assert
    match pgk_out {
        KdfOutput::MultiUsePieceGroupKey(product) => {
            let view = product
                .decode_receipt(build_piece_group_key_product_receipt_params(
                    PieceGroupKeyProductReceiptParamsOverrides {
                        accepted_form: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                    },
                ))
                .expect("derived piece-group key receipt must decode");
            assert_eq!(view.deployment_id, deployment_id);
            assert_eq!(view.group_index, group_index);
            assert_eq!(view.counter_layout, CounterLayout::SixtyFourIvSixtyFour);
            assert_eq!(
                view.key_material.form_descriptor().declared_byte_length(),
                KDF_OUTPUT_256_BYTES
            );
        }
        other @ (KdfOutput::MultiUseSecret(_)
        | KdfOutput::SingleUseSecret(_)
        | KdfOutput::SingleUsePieceGroupKey(_)
        | KdfOutput::MultiUseEncapsulatedKey(_)
        | KdfOutput::SingleUseEncapsulatedKey(_)) => {
            unreachable!("expected MultiUsePieceGroupKey, got {other}")
        }
    }
    assert_eq!(
        sidecar_out.declared_output_byte_length(),
        KDF_OUTPUT_256_BYTES
    );
    assert_eq!(root_out.declared_output_byte_length(), KDF_OUTPUT_512_BYTES);
    assert_eq!(
        coins_out.declared_output_byte_length(),
        KDF_OUTPUT_512_BYTES
    );
} // representative_benchmark_workloads_derive_conformant_outputs_through_call_kdf
