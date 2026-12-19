//! External `criterion` microbenchmark (`E93`) measuring synchronous `NIST SP 800-185` `KMAC256` derivation latency and throughput over the public and `test-support` surface of `concrete-kdf-kmac256`.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::hint::black_box;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use concrete_kdf_kmac256::concrete::{Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use kdf_port::call::{KdfCallDeps, KdfCallParams, call_kdf};
use kdf_port::declaration::{
    BoundedStreamWidth, BoundedStreamWidthConstructorParams, CustomDomainLabel,
    CustomDomainLabelConstructorParams, KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES,
    KdfCustomizationPolicy, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
    KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParams,
};
use kdf_port::port::{
    BoundedPublicTranscriptContext, DeploymentPieceGroupContext, DualKemCapsuleTranscriptContext,
    KdfContextInput, KdfInput, KdfInvocationEnvelope, KdfKeyInput, KdfPayload,
    SidecarParameterSetGroupContext,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProductConstructorParamsOverrides, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyProductConstructorParamsOverrides, PieceGroupKeyFormDescriptor,
    SidecarWrapSuiteIdentifier, build_capsule_product, build_encapsulated_key_product,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    build_deployment_id, build_parameter_set_digest,
};
use protocol_products::piece_geometry::{
    CounterLayout, GroupIndexForm, GroupIndexProductOverrides, build_group_index_product,
};

const MP12_STREAM_BYTES: usize = 8_192;

fn make_call_deps() -> KdfCallDeps {
    let kdf = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
    let mut members = BTreeMap::new();
    members.insert(KdfIdentifier::Kmac256, kdf.into_port_handle());
    KdfCallDeps { members }
}

fn bench_kmac256_kdf(c: &mut Criterion) {
    let deps = make_call_deps();
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let param_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let group_index = build_group_index_product(GroupIndexProductOverrides {
        form: Some(GroupIndexForm::EvmAbi),
        ..Default::default()
    });

    let mut group = c.benchmark_group("concrete_kdf_kmac256");

    let pub_root_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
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
    .expect("valid PublisherRoot benchmark plan");
    let pub_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
            declared_byte_length: KDF_OUTPUT_512_BYTES,
        }),
        secret_bytes: Some(vec![0x11_u8; KDF_OUTPUT_512_BYTES]),
    });
    group.throughput(Throughput::Bytes(
        u64::try_from(KDF_OUTPUT_512_BYTES).unwrap_or(u64::MAX),
    ));
    group.bench_function("option_h1_publisher_root_512b", |b| {
        b.iter(|| {
            let output = call_kdf(
                black_box(&deps),
                KdfCallParams {
                    identifier: KdfIdentifier::Kmac256,
                    plan_params: pub_root_plan.clone(),
                },
                KdfPayload {
                    stage_key,
                    envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                        primary_key: KdfKeyInput::MultiUseSecret(pub_seed.clone()),
                        secondary_key: None,
                        derivation_context: KdfContextInput::BoundedPublicTranscript(
                            BoundedPublicTranscriptContext {
                                transcript_bytes: Vec::new(),
                            },
                        ),
                    })),
                },
            )
            .expect("PublisherRoot benchmark derivation succeeds");
            black_box(output)
        });
    });

    let piece_group_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits256,
        target_output_form: KdfOutputFormDescriptor::MultiUsePieceGroupKey {
            piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
        },
    })
    .expect("valid PublisherPieceGroupKey benchmark plan");
    let pg_ctx = KdfContextInput::DeploymentPieceGroup(DeploymentPieceGroupContext {
        deployment_id: deployment_id.clone(),
        group_index: group_index.clone(),
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
    });
    group.throughput(Throughput::Bytes(
        u64::try_from(KDF_OUTPUT_256_BYTES).unwrap_or(u64::MAX),
    ));
    group.bench_function("option_h1_piece_group_key_256b", |b| {
        b.iter(|| {
            let output = call_kdf(
                black_box(&deps),
                KdfCallParams {
                    identifier: KdfIdentifier::Kmac256,
                    plan_params: piece_group_plan.clone(),
                },
                KdfPayload {
                    stage_key,
                    envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                        primary_key: KdfKeyInput::MultiUseSecret(pub_seed.clone()),
                        secondary_key: None,
                        derivation_context: pg_ctx.clone(),
                    })),
                },
            )
            .expect("PublisherPieceGroupKey benchmark derivation succeeds");
            black_box(output)
        });
    });

    let primary_ek =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
            view: None,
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
    .expect("valid SidecarWrappingMask benchmark plan");
    let sidecar_ctx = KdfContextInput::SidecarParameterSetGroup(SidecarParameterSetGroupContext {
        deployment_id: deployment_id.clone(),
        parameter_set_digest: param_digest.clone(),
        group_index: group_index.clone(),
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
    });
    group.bench_function("sidecar_wrapping_mask_32b", |b| {
        b.iter(|| {
            let output = call_kdf(
                black_box(&deps),
                KdfCallParams {
                    identifier: KdfIdentifier::Kmac256,
                    plan_params: sidecar_plan.clone(),
                },
                KdfPayload {
                    stage_key,
                    envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                        primary_key: KdfKeyInput::MultiUseEncapsulatedKey(primary_ek.clone()),
                        secondary_key: None,
                        derivation_context: sidecar_ctx.clone(),
                    })),
                },
            )
            .expect("SidecarWrappingMask benchmark derivation succeeds");
            black_box(output)
        });
    });

    let alt_d_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DualPrfCombine,
        domain_profile: KdfDomainProfile::AlternativeDDualKem,
        customization_policy: KdfCustomizationPolicy::ProtocolDefault,
        output_width: KdfOutputWidthDescriptor::Bits512,
        target_output_form: KdfOutputFormDescriptor::MultiUseEncapsulatedKey {
            encapsulated_key_form: EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement,
        },
    })
    .expect("valid AlternativeDDualKem benchmark plan");
    let secondary_ek =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement),
            view: None,
        });
    let dual_capsule = build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(CapsuleFormDescriptor::AlternativeDDualEntitlement),
        view: None,
    });
    let dual_ctx = KdfContextInput::DualKemCapsuleTranscript(DualKemCapsuleTranscriptContext {
        deployment_id,
        parameter_set_digest: param_digest,
        group_index,
        capsule: dual_capsule,
    });
    group.throughput(Throughput::Bytes(
        u64::try_from(KDF_OUTPUT_512_BYTES).unwrap_or(u64::MAX),
    ));
    group.bench_function("alternative_d_dual_prf_combine_512b", |b| {
        b.iter(|| {
            let output = call_kdf(
                black_box(&deps),
                KdfCallParams {
                    identifier: KdfIdentifier::Kmac256,
                    plan_params: alt_d_plan.clone(),
                },
                KdfPayload {
                    stage_key,
                    envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                        primary_key: KdfKeyInput::MultiUseEncapsulatedKey(primary_ek.clone()),
                        secondary_key: Some(KdfKeyInput::MultiUseEncapsulatedKey(
                            secondary_ek.clone(),
                        )),
                        derivation_context: dual_ctx.clone(),
                    })),
                },
            )
            .expect("AlternativeDDualKem benchmark derivation succeeds");
            black_box(output)
        });
    });

    let stream_width = BoundedStreamWidth::try_new(BoundedStreamWidthConstructorParams {
        byte_length: MP12_STREAM_BYTES,
    })
    .expect("8192-byte MP12 stream width is valid");
    let stream_label = CustomDomainLabel::try_new(CustomDomainLabelConstructorParams {
        label: "mp12-setup-stream-bench".to_owned(),
    })
    .expect("valid custom stream label");
    let stream_plan = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
        operation_mode: KdfOperationMode::DomainSeparatedDerivation,
        domain_profile: KdfDomainProfile::CustomDerivationLabel,
        customization_policy: KdfCustomizationPolicy::Custom(stream_label),
        output_width: KdfOutputWidthDescriptor::BoundedStream(stream_width),
        target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
            secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: MP12_STREAM_BYTES,
            },
        },
    })
    .expect("valid MP12 BoundedStream benchmark plan");
    group.throughput(Throughput::Bytes(
        u64::try_from(MP12_STREAM_BYTES).unwrap_or(u64::MAX),
    ));
    group.bench_function("mp12_bounded_stream_8192b", |b| {
        b.iter(|| {
            let output = call_kdf(
                black_box(&deps),
                KdfCallParams {
                    identifier: KdfIdentifier::Kmac256,
                    plan_params: stream_plan.clone(),
                },
                KdfPayload {
                    stage_key,
                    envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                        primary_key: KdfKeyInput::MultiUseSecret(pub_seed.clone()),
                        secondary_key: None,
                        derivation_context: KdfContextInput::BoundedPublicTranscript(
                            BoundedPublicTranscriptContext {
                                transcript_bytes: b"mp12-setup-expansion-seed".to_vec(),
                            },
                        ),
                    })),
                },
            )
            .expect("MP12 BoundedStream benchmark derivation succeeds");
            black_box(output)
        });
    });

    group.finish();
}

criterion_group!(benches, bench_kmac256_kdf);
criterion_main!(benches);
