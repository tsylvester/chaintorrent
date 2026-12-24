//! External `criterion` microbenchmark (`[[bench]] name = "concrete"`) measuring classical
//! `BLAKE3` keyed derivation throughput and latency strictly over the public and `test-support`
//! surface (`admit_settings`, `declare_member`, `Blake3KeyedKdf::new`, `call_kdf`) (`E93`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use concrete_kdf_blake3_keyed::concrete::{Blake3KeyedKdf, Blake3KeyedKdfConstructorParams};
use concrete_kdf_blake3_keyed::declaration::{
    DeclareMemberDeps, DeclareMemberParams, DeclareMemberPayload, declare_member,
};
use concrete_kdf_blake3_keyed::settings::{AdmitSettingsDeps, AdmitSettingsParams, admit_settings};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use kdf_port::call::{KdfCallDeps, KdfCallParams, KdfPortHandle, call_kdf};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfCustomizationPolicy, KdfDomainProfile,
    KdfIdentifier, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
    KdfPlanParams, KdfPlanParamsConstructorParams,
};
use kdf_port::port::{
    BoundedPublicTranscriptContext, DeploymentPieceGroupContext, KdfContextInput, KdfInput,
    KdfInvocationEnvelope, KdfKeyInput, KdfPayload, SidecarParameterSetGroupContext,
};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_GT_ENCAPSULATED_KEY_BYTES, EncapsulatedKeyFormDescriptor, EncapsulatedKeyProduct,
    EncapsulatedKeyProductConstructorParams, EncapsulatedKeyView, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};
use protocol_products::piece_geometry::{
    CounterLayout, EncodeGroupIndexParams, GroupIndex, GroupIndexConstructorParams, GroupIndexForm,
    GroupIndexProduct, GroupIndexView,
};

fn build_call_deps() -> KdfCallDeps {
    let settings = admit_settings(
        &AdmitSettingsDeps {},
        AdmitSettingsParams {},
        serde_json::json!({}),
    )
    .expect("empty JSON object must admit")
    .settings;
    let declaration = declare_member(
        &DeclareMemberDeps {},
        DeclareMemberParams {},
        DeclareMemberPayload { settings },
    )
    .expect("admitted settings must declare Blake3Keyed")
    .declaration;
    let concrete = Blake3KeyedKdf::new(Blake3KeyedKdfConstructorParams { declaration });
    let handle: KdfPortHandle = Arc::new(concrete);
    KdfCallDeps {
        members: BTreeMap::from([(KdfIdentifier::Blake3Keyed, handle)]),
    }
}

fn bench_blake3_keyed_derivation(criterion: &mut Criterion) {
    let call_deps = build_call_deps();
    let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [0x11_u8; 32],
        stage_identity_digest: [0x22_u8; 64],
        issued_at_unix_millis: 1,
    })
    .expect("valid stage key");
    let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid deployment id");
    let parameter_set_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid parameter set digest");
    let group_index =
        GroupIndex::try_new(GroupIndexConstructorParams { index: 7 }).expect("valid group index");
    let group_index_product = GroupIndexProduct::encode(EncodeGroupIndexParams {
        form: GroupIndexForm::EvmAbi,
        view: GroupIndexView { group_index },
    })
    .expect("valid group index product");
    let seed_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x55_u8; 32],
    })
    .expect("valid 32-byte seed");
    let bls_encap_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: BLS12_381_GT_ENCAPSULATED_KEY_BYTES,
        },
        secret_bytes: vec![0x66_u8; BLS12_381_GT_ENCAPSULATED_KEY_BYTES],
    })
    .expect("valid 576-byte BLS12-381 key material");
    let bls_encap_key = EncapsulatedKeyProduct::try_new(EncapsulatedKeyProductConstructorParams {
        form_descriptor: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
        view: EncapsulatedKeyView {
            form_descriptor: EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
            parameter_set_digest: parameter_set_digest.clone(),
            key_material: bls_encap_secret,
        },
    })
    .expect("valid BLS12-381 encapsulated key");

    let mut group = criterion.benchmark_group("concrete_kdf_blake3_keyed");

    let pgk_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits256,
        target_output_form: KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
    })
    .expect("valid pgk plan");
    group.throughput(Throughput::Bytes(32_u64));
    group.bench_function(BenchmarkId::new("publisher_piece_group_key", "32B"), |b| {
        b.iter(|| {
            let output = call_kdf(
                black_box(&call_deps),
                KdfCallParams {
                    identifier: KdfIdentifier::Blake3Keyed,
                    plan_params: pgk_plan.clone(),
                },
                KdfPayload {
                    stage_key,
                    envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                        primary_key: KdfKeyInput::MultiUseSecret(seed_key.clone()),
                        secondary_key: None,
                        derivation_context: KdfContextInput::DeploymentPieceGroup(
                            DeploymentPieceGroupContext {
                                deployment_id: deployment_id.clone(),
                                group_index: group_index_product.clone(),
                                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                            },
                        ),
                    })),
                },
            )
            .expect("benchmark PublisherPieceGroupKey derivation must succeed");
            black_box(output)
        });
    });

    let sidecar_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::SidecarWrappingMask,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits256,
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_256_BYTES,
            },
        },
    })
    .expect("valid sidecar plan");
    group.throughput(Throughput::Bytes(32_u64));
    group.bench_function(
        BenchmarkId::new("sidecar_wrapping_mask_bls12_381", "32B_from_576B"),
        |b| {
            b.iter(|| {
                let output = call_kdf(
                    black_box(&call_deps),
                    KdfCallParams {
                        identifier: KdfIdentifier::Blake3Keyed,
                        plan_params: sidecar_plan.clone(),
                    },
                    KdfPayload {
                        stage_key,
                        envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                            primary_key: KdfKeyInput::MultiUseEncapsulatedKey(
                                bls_encap_key.clone(),
                            ),
                            secondary_key: None,
                            derivation_context: KdfContextInput::SidecarParameterSetGroup(
                                SidecarParameterSetGroupContext {
                                    deployment_id: deployment_id.clone(),
                                    parameter_set_digest: parameter_set_digest.clone(),
                                    group_index: group_index_product.clone(),
                                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                                    credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                                    wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                                },
                            ),
                        })),
                    },
                )
                .expect("benchmark SidecarWrappingMask derivation must succeed");
                black_box(output)
            });
        },
    );

    let root_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::PublisherRoot,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits512,
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        },
    })
    .expect("valid root plan");
    group.throughput(Throughput::Bytes(64_u64));
    group.bench_function(BenchmarkId::new("publisher_root", "64B"), |b| {
        b.iter(|| {
            let output = call_kdf(
                black_box(&call_deps),
                KdfCallParams {
                    identifier: KdfIdentifier::Blake3Keyed,
                    plan_params: root_plan.clone(),
                },
                KdfPayload {
                    stage_key,
                    envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                        primary_key: KdfKeyInput::MultiUseSecret(seed_key.clone()),
                        secondary_key: None,
                        derivation_context: KdfContextInput::BoundedPublicTranscript(
                            BoundedPublicTranscriptContext {
                                transcript_bytes: b"bench-publisher-root-v1".to_vec(),
                            },
                        ),
                    })),
                },
            )
            .expect("benchmark PublisherRoot derivation must succeed");
            black_box(output)
        });
    });

    let coins_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::PieceGroupCapsuleCoins,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits512,
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: KDF_OUTPUT_512_BYTES,
            },
        },
    })
    .expect("valid capsule coins plan");
    group.throughput(Throughput::Bytes(64_u64));
    group.bench_function(BenchmarkId::new("piece_group_capsule_coins", "64B"), |b| {
        b.iter(|| {
            let output = call_kdf(
                black_box(&call_deps),
                KdfCallParams {
                    identifier: KdfIdentifier::Blake3Keyed,
                    plan_params: coins_plan.clone(),
                },
                KdfPayload {
                    stage_key,
                    envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                        primary_key: KdfKeyInput::MultiUseSecret(seed_key.clone()),
                        secondary_key: None,
                        derivation_context: KdfContextInput::DeploymentPieceGroup(
                            DeploymentPieceGroupContext {
                                deployment_id: deployment_id.clone(),
                                group_index: group_index_product.clone(),
                                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                            },
                        ),
                    })),
                },
            )
            .expect("benchmark PieceGroupCapsuleCoins derivation must succeed");
            black_box(output)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_blake3_keyed_derivation);
criterion_main!(benches);
