//! External deterministic `criterion` microbenchmark over [`lattice_capability::mp12_trapdoor`] public and
//! `test-support` surface (`E93`, `E94`).

#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::time::Duration;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use lattice_capability::discrete_gaussian::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, C12_TRAPDOOR_STD_DENOMINATOR,
    C12_TRAPDOOR_STD_NUMERATOR, DiscreteGaussianEngineConstructorParamsOverrides,
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use lattice_capability::mp12_trapdoor::{
    CompleteSampleDParams, CompleteSampleDPayload, DEFAULT_M2_CONST_COEFF, DEFAULT_M2_X_COEFF,
    GenTrapParams, GenTrapPayload, GenerateErasedRzHintColumnsParams,
    GenerateErasedRzHintColumnsPayload, IMp12TrapdoorCapability,
    InspectSingleUseTrapdoorSecretParams, InspectSingleUseTrapdoorSecretPayload,
    MAX_BEZOUT_SPECTRAL_TRIALS, Mp12GadgetDescriptorConstructorParamsOverrides,
    Mp12TrapdoorDistribution, Mp12TrapdoorEngineConstructorParamsOverrides,
    PackSingleUseTrapdoorSecretParams, PackSingleUseTrapdoorSecretPayload,
    PackTrapdoorSecretParams, PackTrapdoorSecretPayload, PlantBezoutHintColumnsParams,
    PlantBezoutHintColumnsPayload, SampleDExtendedParams, SampleDExtendedPayload, SampleDParams,
    SampleDPayload, SampleGParams, SampleGPayload, SamplePerturbationParams,
    SamplePerturbationPayload, UnpackTrapdoorSecretParams, UnpackTrapdoorSecretPayload,
    build_mp12_gadget_descriptor, build_mp12_trapdoor_engine,
};
use lattice_capability::ntt_ring::{
    C12_CAT3_STAT_P, C12_CAT5_STAT_P, CT_MLWE_CAT3_NTT_P, CyclotomicDegree, LatticeRingEngine,
    LatticeRingEngineConstructorParams, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomial, SeededRingPolynomialParams, SignedPolynomialConstructorParamsOverrides,
    build_prime_ring_descriptor, build_seeded_ring_polynomial, build_signed_polynomial,
};

const BENCH_SEED_BYTES: [u8; 32] = [
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x4D, 0x50, 0x31, 0x32,
    0x54, 0x72, 0x61, 0x70, 0x64, 0x6F, 0x6F, 0x72, 0x53, 0x65, 0x65, 0x64, 0x56, 0x31, 0x01, 0x02,
];
const BENCH_DOMAIN_TAG: &[u8] = b"chaintorrent.lattice_capability.mp12_trapdoor.v1";
const BENCH_TRANSCRIPT_CONTEXT: &[u8] = b"default-mp12-trapdoor-transcript-context";

fn bench_gentrap_and_hint_columns(c: &mut Criterion) {
    let engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(BENCH_SEED_BYTES.to_vec()),
    });
    let r0_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
        denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
    });
    let dist = Mp12TrapdoorDistribution::ZeroCenteredGaussian { width: r0_width };

    let ring_cat3 = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(C12_CAT3_STAT_P),
    });
    let ring_cat5 = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(C12_CAT5_STAT_P),
    });
    let ring_e94 = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });

    let presets = [
        (
            "e93_cat3_five_mod_8_nu7_b64",
            ring_cat3.clone(),
            7_usize,
            64_u64,
        ),
        ("e93_cat3_five_mod_8_nu8_b64", ring_cat3, 8_usize, 64_u64),
        (
            "e93_cat5_five_mod_8_nu10_b128",
            ring_cat5.clone(),
            10_usize,
            128_u64,
        ),
        (
            "e93_cat5_five_mod_8_nu11_b128",
            ring_cat5,
            11_usize,
            128_u64,
        ),
        (
            "e94_ntt_native_nu8_b512",
            ring_e94.clone(),
            8_usize,
            512_u64,
        ),
        (
            "e94_ntt_native_nu8_b609",
            ring_e94.clone(),
            8_usize,
            609_u64,
        ),
    ];

    let mut gentrap_group = c.benchmark_group("mp12_trapdoor_gentrap");
    gentrap_group.sample_size(10);
    gentrap_group.warm_up_time(Duration::from_millis(200));
    gentrap_group.measurement_time(Duration::from_millis(600));
    for (label, ring, rank, base) in presets {
        let descriptor =
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
                ring: Some(ring),
                module_rank: Some(rank),
                gadget_base: Some(base),
            });
        let total_polys = u64::try_from(
            descriptor
                .semi_random_columns()
                .saturating_mul(descriptor.gadget_columns()),
        )
        .expect("poly count fits u64");
        gentrap_group.throughput(Throughput::Elements(total_polys));
        gentrap_group.bench_function(label, |b| {
            b.iter(|| {
                black_box(
                    engine
                        .gen_trap(
                            GenTrapParams {
                                descriptor: descriptor.clone(),
                                distribution: dist,
                            },
                            GenTrapPayload {
                                seed: black_box(&seed),
                                domain_tag: BENCH_DOMAIN_TAG,
                                transcript_context: BENCH_TRANSCRIPT_CONTEXT,
                            },
                        )
                        .expect("bench gen_trap"),
                )
            });
        });
    }
    gentrap_group.finish();

    let hint_desc = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(ring_e94),
        module_rank: Some(4),
        gadget_base: Some(609),
    });
    let generated = engine
        .gen_trap(
            GenTrapParams {
                descriptor: hint_desc.clone(),
                distribution: Mp12TrapdoorDistribution::CenteredBinomialEta2,
            },
            GenTrapPayload {
                seed: &seed,
                domain_tag: BENCH_DOMAIN_TAG,
                transcript_context: BENCH_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("hint setup gen_trap");
    let mut m2_coeffs = vec![0_i64; hint_desc.degree().degree()];
    m2_coeffs[0] = DEFAULT_M2_CONST_COEFF;
    m2_coeffs[1] = DEFAULT_M2_X_COEFF;
    let m2 = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(hint_desc.degree()),
        coefficients: Some(m2_coeffs),
    });

    let mut hint_group = c.benchmark_group("mp12_trapdoor_hint_columns");
    hint_group.sample_size(10);
    hint_group.warm_up_time(Duration::from_millis(200));
    hint_group.measurement_time(Duration::from_millis(600));
    hint_group.throughput(Throughput::Elements(2));
    hint_group.bench_function("erased_rz_linear_hint_d256_nu4_b609", |b| {
        b.iter(|| {
            black_box(
                engine
                    .generate_erased_rz_hint_columns(
                        GenerateErasedRzHintColumnsParams {
                            rz_distribution: Mp12TrapdoorDistribution::CenteredBinomialEta2,
                        },
                        GenerateErasedRzHintColumnsPayload {
                            parity_matrix: black_box(&generated.parity_matrix),
                            m2: black_box(&m2),
                            rz_seed: black_box(&seed),
                            domain_tag: BENCH_DOMAIN_TAG,
                            transcript_context: BENCH_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("bench erased_rz"),
            )
        });
    });
    hint_group.bench_function("planted_bezout_hint_d256_nu4_b609", |b| {
        b.iter(|| {
            black_box(
                engine
                    .plant_bezout_hint_columns(
                        PlantBezoutHintColumnsParams {
                            d_tilde_ternary_weight: BEZOUT_D_TILDE_TERNARY_WEIGHT,
                            fg_ternary_weight: BEZOUT_FG_TERNARY_WEIGHT,
                            spectral_ratio_bound: None,
                            max_trials: MAX_BEZOUT_SPECTRAL_TRIALS,
                        },
                        PlantBezoutHintColumnsPayload {
                            parity_matrix: black_box(&generated.parity_matrix),
                            seed: black_box(&seed),
                            domain_tag: BENCH_DOMAIN_TAG,
                            transcript_context: BENCH_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("bench planted_bezout"),
            )
        });
    });
    hint_group.finish();
}

fn bench_sampling_and_packing(c: &mut Criterion) {
    let engine = build_mp12_trapdoor_engine(
        LatticeRingEngine::new(LatticeRingEngineConstructorParams),
        build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(BENCH_SEED_BYTES.to_vec()),
    });
    let coin_secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    let coin_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(coin_secret_form),
        secret_bytes: Some(BENCH_SEED_BYTES.to_vec()),
    });
    let coin_form = SingleUseFormDescriptor::Unscoped {
        secret_form: coin_secret_form,
    };
    let ring_e94 = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let descriptor = build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
        ring: Some(ring_e94),
        module_rank: Some(4),
        gadget_base: Some(609),
    });
    let generated = engine
        .gen_trap(
            GenTrapParams {
                descriptor: descriptor.clone(),
                distribution: Mp12TrapdoorDistribution::CenteredBinomialEta2,
            },
            GenTrapPayload {
                seed: &seed,
                domain_tag: BENCH_DOMAIN_TAG,
                transcript_context: BENCH_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("sampling setup gen_trap");
    let bezout = engine
        .plant_bezout_hint_columns(
            PlantBezoutHintColumnsParams {
                d_tilde_ternary_weight: BEZOUT_D_TILDE_TERNARY_WEIGHT,
                fg_ternary_weight: BEZOUT_FG_TERNARY_WEIGHT,
                spectral_ratio_bound: None,
                max_trials: MAX_BEZOUT_SPECTRAL_TRIALS,
            },
            PlantBezoutHintColumnsPayload {
                parity_matrix: &generated.parity_matrix,
                seed: &seed,
                domain_tag: BENCH_DOMAIN_TAG,
                transcript_context: BENCH_TRANSCRIPT_CONTEXT,
            },
        )
        .expect("sampling setup bezout")
        .hint_bundle;

    let gadget_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(descriptor.gadget_base().saturating_add(1)),
        denominator: Some(1),
    });
    let s1_factor = generated
        .trapdoor
        .max_slot_s1_squared_q30()
        .wrapping_shr(30)
        .saturating_add(2)
        .isqrt()
        .saturating_add(2);
    let target_num = u64::try_from(
        u128::from(gadget_width.numerator())
            .saturating_add(2)
            .saturating_mul(s1_factor)
            .saturating_mul(2)
            .saturating_add(16),
    )
    .expect("target width fits u64");
    let target_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(target_num),
        denominator: Some(1),
    });
    let syndrome: Vec<RingPolynomial> = (0..descriptor.module_rank())
        .map(|row| {
            let row_u64 = u64::try_from(row).expect("row fits u64");
            build_seeded_ring_polynomial(SeededRingPolynomialParams {
                ring: descriptor.ring().clone(),
                seed: BENCH_SEED_BYTES,
                sample_index: 28_u64.saturating_add(row_u64),
            })
        })
        .collect();

    let mut sampling_group = c.benchmark_group("mp12_trapdoor_sampling");
    sampling_group.sample_size(10);
    sampling_group.warm_up_time(Duration::from_millis(200));
    sampling_group.measurement_time(Duration::from_millis(600));
    sampling_group.throughput(Throughput::Elements(
        u64::try_from(descriptor.gadget_columns()).expect("fits u64"),
    ));
    sampling_group.bench_function("sample_g_d256_nu4_b609", |b| {
        b.iter(|| {
            black_box(
                engine
                    .sample_g(
                        SampleGParams {
                            descriptor: descriptor.clone(),
                            gadget_width,
                        },
                        SampleGPayload {
                            syndrome: black_box(&syndrome),
                            seed: black_box(&seed),
                            domain_tag: BENCH_DOMAIN_TAG,
                            transcript_context: BENCH_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("bench sample_g"),
            )
        });
    });

    sampling_group.throughput(Throughput::Elements(
        u64::try_from(descriptor.base_columns()).expect("fits u64"),
    ));
    sampling_group.bench_function(
        "offline_perturbation_plus_online_complete_d256_nu4_b609",
        |b| {
            b.iter(|| {
                let perturbation_coin =
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(coin_form),
                        material: Some(SingleUseMaterial::Secret(coin_secret.clone())),
                    });
                let online_coin =
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(coin_form),
                        material: Some(SingleUseMaterial::Secret(coin_secret.clone())),
                    });
                let pert = engine
                    .sample_perturbation(
                        SamplePerturbationParams {
                            gadget_width,
                            target_width,
                        },
                        SamplePerturbationPayload {
                            parity_matrix: black_box(&generated.parity_matrix),
                            trapdoor: black_box(&generated.trapdoor),
                            perturbation_coin,
                            domain_tag: BENCH_DOMAIN_TAG,
                            transcript_context: BENCH_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("bench sample_perturbation")
                    .perturbation;
                black_box(
                    engine
                        .complete_sample_d(
                            CompleteSampleDParams,
                            CompleteSampleDPayload {
                                trapdoor: black_box(&generated.trapdoor),
                                perturbation: pert,
                                syndrome: black_box(&syndrome),
                                online_coin,
                                domain_tag: BENCH_DOMAIN_TAG,
                                transcript_context: BENCH_TRANSCRIPT_CONTEXT,
                            },
                        )
                        .expect("bench complete_sample_d"),
                )
            });
        },
    );
    sampling_group.bench_function("sample_d_d256_nu4_b609", |b| {
        b.iter(|| {
            let sampling_coin =
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(coin_form),
                    material: Some(SingleUseMaterial::Secret(coin_secret.clone())),
                });
            black_box(
                engine
                    .sample_d(
                        SampleDParams {
                            gadget_width,
                            target_width,
                        },
                        SampleDPayload {
                            parity_matrix: black_box(&generated.parity_matrix),
                            trapdoor: black_box(&generated.trapdoor),
                            syndrome: black_box(&syndrome),
                            sampling_coin,
                            domain_tag: BENCH_DOMAIN_TAG,
                            transcript_context: BENCH_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("bench sample_d"),
            )
        });
    });

    sampling_group.throughput(Throughput::Elements(
        u64::try_from(descriptor.extended_columns()).expect("fits u64"),
    ));
    sampling_group.bench_function("sample_d_extended_d256_nu4_b609", |b| {
        b.iter(|| {
            let sampling_coin =
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(coin_form),
                    material: Some(SingleUseMaterial::Secret(coin_secret.clone())),
                });
            black_box(
                engine
                    .sample_d_extended(
                        SampleDExtendedParams {
                            gadget_width,
                            target_width,
                        },
                        SampleDExtendedPayload {
                            parity_matrix: black_box(&generated.parity_matrix),
                            trapdoor: black_box(&generated.trapdoor),
                            a1_columns: black_box(bezout.a1_columns()),
                            syndrome: black_box(&syndrome),
                            sampling_coin,
                            domain_tag: BENCH_DOMAIN_TAG,
                            transcript_context: BENCH_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("bench sample_d_extended"),
            )
        });
    });
    sampling_group.finish();

    let packed_sw = engine
        .pack_trapdoor_secret(
            PackTrapdoorSecretParams,
            PackTrapdoorSecretPayload {
                trapdoor: &generated.trapdoor,
            },
        )
        .expect("setup pack_trapdoor_secret")
        .secret_wrapper;
    let packed_bytes_len = u64::try_from(packed_sw.form_descriptor().declared_byte_length())
        .expect("byte length fits u64");
    let packed_su = engine
        .pack_single_use_trapdoor_secret(
            PackSingleUseTrapdoorSecretParams {
                scope: SingleUseScope::AssetScope,
            },
            PackSingleUseTrapdoorSecretPayload {
                trapdoor: &generated.trapdoor,
            },
        )
        .expect("setup pack_single_use_trapdoor_secret")
        .single_use_wrapper;
    let su_form = packed_su.form_descriptor();

    let mut packing_group = c.benchmark_group("mp12_trapdoor_custody_packing");
    packing_group.sample_size(20);
    packing_group.warm_up_time(Duration::from_millis(200));
    packing_group.measurement_time(Duration::from_millis(500));
    packing_group.throughput(Throughput::Bytes(packed_bytes_len));
    packing_group.bench_function("pack_trapdoor_secret_d256_nu4_b609", |b| {
        b.iter(|| {
            black_box(
                engine
                    .pack_trapdoor_secret(
                        PackTrapdoorSecretParams,
                        PackTrapdoorSecretPayload {
                            trapdoor: black_box(&generated.trapdoor),
                        },
                    )
                    .expect("bench pack_trapdoor_secret"),
            )
        });
    });
    packing_group.bench_function("unpack_trapdoor_secret_d256_nu4_b609", |b| {
        b.iter(|| {
            black_box(
                engine
                    .unpack_trapdoor_secret(
                        UnpackTrapdoorSecretParams {
                            expected_descriptor: descriptor.clone(),
                        },
                        UnpackTrapdoorSecretPayload {
                            secret_wrapper: black_box(&packed_sw),
                        },
                    )
                    .expect("bench unpack_trapdoor_secret"),
            )
        });
    });
    packing_group.bench_function("pack_single_use_trapdoor_secret_d256_nu4_b609", |b| {
        b.iter(|| {
            black_box(
                engine
                    .pack_single_use_trapdoor_secret(
                        PackSingleUseTrapdoorSecretParams {
                            scope: SingleUseScope::AssetScope,
                        },
                        PackSingleUseTrapdoorSecretPayload {
                            trapdoor: black_box(&generated.trapdoor),
                        },
                    )
                    .expect("bench pack_single_use_trapdoor_secret"),
            )
        });
    });
    packing_group.bench_function("inspect_single_use_trapdoor_secret_d256_nu4_b609", |b| {
        b.iter(|| {
            black_box(
                engine
                    .inspect_single_use_trapdoor_secret(
                        InspectSingleUseTrapdoorSecretParams {
                            expected_descriptor: descriptor.clone(),
                            accepted_form: su_form,
                        },
                        InspectSingleUseTrapdoorSecretPayload {
                            single_use_wrapper: black_box(&packed_su),
                        },
                    )
                    .expect("bench inspect_single_use_trapdoor_secret"),
            )
        });
    });
    packing_group.finish();
}

criterion_group!(
    mp12_trapdoor_benches,
    bench_gentrap_and_hint_columns,
    bench_sampling_and_packing
);
criterion_main!(mp12_trapdoor_benches);
