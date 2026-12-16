//! External deterministic `criterion` microbenchmark over [`lattice_capability::discrete_gaussian`] public and
//! `test-support` surface (`E93`, `E94`).

#![allow(clippy::expect_used)]

use std::hint::black_box;
use std::time::Duration;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use lattice_capability::discrete_gaussian::{
    BEZOUT_D_TILDE_TERNARY_WEIGHT, BEZOUT_FG_TERNARY_WEIGHT, C12_CAPSULE_X0_STD_DENOMINATOR,
    C12_CAPSULE_X0_STD_NUMERATOR, C12_REISSUE_HALF_STD_DENOMINATOR, C12_REISSUE_HALF_STD_NUMERATOR,
    C12_SALE_STD_DENOMINATOR, C12_SALE_STD_NUMERATOR, C12_TRAPDOOR_STD_DENOMINATOR,
    C12_TRAPDOOR_STD_NUMERATOR, DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED, DEFAULT_SAMPLER_DOMAIN_TAG,
    DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT, DiscreteGaussianEngineConstructorParamsOverrides,
    GaussianWidthConstructorParamsOverrides, IDiscreteGaussianCapability,
    MIN_SAMPLER_SEED_BYTE_LENGTH, SampleCbd2PolynomialParams, SampleCbd2PolynomialPayload,
    SampleCosetPolynomialParams, SampleCosetPolynomialPayload, SampleCosetScalarsParams,
    SampleCosetScalarsPayload, SampleFixedWeightTernaryPolynomialParams,
    SampleFixedWeightTernaryPolynomialPayload, SampleGaussianPolynomialParams,
    SampleGaussianPolynomialPayload, SampleUniformTernaryPolynomialParams,
    SampleUniformTernaryPolynomialPayload, SeededRationalCosetCentersParams,
    build_discrete_gaussian_engine, build_gaussian_width, build_seeded_rational_coset_centers,
};
use lattice_capability::ntt_ring::CyclotomicDegree;

fn bench_direct_cdf_and_wide_rejection_gaussians(c: &mut Criterion) {
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });

    let width_r0 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
        denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
    });
    let width_x0 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_CAPSULE_X0_STD_NUMERATOR),
        denominator: Some(C12_CAPSULE_X0_STD_DENOMINATOR),
    });

    let mut direct_group = c.benchmark_group("discrete_gaussian_direct_cdf");
    direct_group.sample_size(20);
    direct_group.warm_up_time(Duration::from_millis(300));
    direct_group.measurement_time(Duration::from_millis(700));
    direct_group.throughput(Throughput::Elements(256));
    direct_group.bench_function("d256_sigma_r0_1p5", |b| {
        b.iter(|| {
            black_box(
                engine
                    .sample_gaussian_polynomial(
                        SampleGaussianPolynomialParams {
                            degree: CyclotomicDegree::Primary256,
                            width: width_r0,
                            stream_counter: 0,
                        },
                        SampleGaussianPolynomialPayload {
                            seed: black_box(&seed),
                            domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                            transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("direct sigma 1.5"),
            )
        });
    });
    direct_group.bench_function("d256_sigma_x0_2p0", |b| {
        b.iter(|| {
            black_box(
                engine
                    .sample_gaussian_polynomial(
                        SampleGaussianPolynomialParams {
                            degree: CyclotomicDegree::Primary256,
                            width: width_x0,
                            stream_counter: 1,
                        },
                        SampleGaussianPolynomialPayload {
                            seed: black_box(&seed),
                            domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                            transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("direct sigma 2.0"),
            )
        });
    });
    direct_group.finish();

    let width_sale = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_SALE_STD_NUMERATOR),
        denominator: Some(C12_SALE_STD_DENOMINATOR),
    });
    let width_mp12_a = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(296_147),
        denominator: Some(1),
    });
    let width_e77_stdev1 = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(1_u64 << 30),
        denominator: Some(1),
    });

    let mut wide_group = c.benchmark_group("discrete_gaussian_wide_rejection");
    wide_group.sample_size(10);
    wide_group.warm_up_time(Duration::from_millis(300));
    wide_group.measurement_time(Duration::from_millis(800));
    wide_group.throughput(Throughput::Elements(256));
    for (label, width) in [
        ("d256_sigma_sale_9p0", width_sale),
        ("d256_mp12_sigma_a_296147", width_mp12_a),
        ("d256_e77_stdev1_2pow30", width_e77_stdev1),
    ] {
        wide_group.bench_function(label, |b| {
            b.iter(|| {
                black_box(
                    engine
                        .sample_gaussian_polynomial(
                            SampleGaussianPolynomialParams {
                                degree: CyclotomicDegree::Primary256,
                                width,
                                stream_counter: 2,
                            },
                            SampleGaussianPolynomialPayload {
                                seed: black_box(&seed),
                                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                            },
                        )
                        .expect("wide rejection gaussian"),
                )
            });
        });
    }
    wide_group.finish();
}

fn bench_coset_reissue_cbd2_and_ternary(c: &mut Criterion) {
    let engine = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::HolderSeed {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        }),
        secret_bytes: Some(DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED.to_vec()),
    });

    let reissue_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_REISSUE_HALF_STD_NUMERATOR),
        denominator: Some(C12_REISSUE_HALF_STD_DENOMINATOR),
    });
    let mp12_coset_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(296_147),
        denominator: Some(1),
    });
    let half_int_centers = build_seeded_rational_coset_centers(SeededRationalCosetCentersParams {
        count: 256,
        denominator: 2,
        max_abs_numerator: 1_000_000,
        seed: DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED,
        sample_index: 10,
    });
    let mp12_batch_centers =
        build_seeded_rational_coset_centers(SeededRationalCosetCentersParams {
            count: 64,
            denominator: 1_000,
            max_abs_numerator: 50_000_000,
            seed: DEFAULT_DISCRETE_GAUSSIAN_TEST_SEED,
            sample_index: 11,
        });

    let mut coset_group = c.benchmark_group("discrete_gaussian_coset");
    coset_group.sample_size(10);
    coset_group.warm_up_time(Duration::from_millis(300));
    coset_group.measurement_time(Duration::from_millis(800));
    coset_group.throughput(Throughput::Elements(256));
    coset_group.bench_function("c12_mp_d256_coset_reissue_sigma_4p5", |b| {
        b.iter(|| {
            black_box(
                engine
                    .sample_coset_polynomial(
                        SampleCosetPolynomialParams {
                            degree: CyclotomicDegree::Primary256,
                            width: reissue_width,
                            stream_counter: 10,
                        },
                        SampleCosetPolynomialPayload {
                            seed: black_box(&seed),
                            domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                            transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                            coset_centers: black_box(&half_int_centers),
                        },
                    )
                    .expect("c12-mp coset reissue"),
            )
        });
    });
    coset_group.throughput(Throughput::Elements(64));
    coset_group.bench_function("mp12_scalar_batch64_wide_coset", |b| {
        b.iter(|| {
            black_box(
                engine
                    .sample_coset_scalars(
                        SampleCosetScalarsParams {
                            width: mp12_coset_width,
                            stream_counter: 11,
                        },
                        SampleCosetScalarsPayload {
                            seed: black_box(&seed),
                            domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                            transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                            coset_centers: black_box(&mp12_batch_centers),
                        },
                    )
                    .expect("mp12 scalar batch coset"),
            )
        });
    });
    coset_group.finish();

    let mut short_group = c.benchmark_group("discrete_gaussian_cbd2_and_ternary");
    short_group.sample_size(20);
    short_group.warm_up_time(Duration::from_millis(300));
    short_group.measurement_time(Duration::from_millis(700));
    short_group.throughput(Throughput::Elements(256));
    short_group.bench_function("d256_cbd2_eta2", |b| {
        b.iter(|| {
            black_box(
                engine
                    .sample_cbd2_polynomial(
                        SampleCbd2PolynomialParams {
                            degree: CyclotomicDegree::Primary256,
                            stream_counter: 20,
                        },
                        SampleCbd2PolynomialPayload {
                            seed: black_box(&seed),
                            domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                            transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("cbd2 polynomial"),
            )
        });
    });
    short_group.bench_function("d256_uniform_ternary", |b| {
        b.iter(|| {
            black_box(
                engine
                    .sample_uniform_ternary_polynomial(
                        SampleUniformTernaryPolynomialParams {
                            degree: CyclotomicDegree::Primary256,
                            stream_counter: 21,
                        },
                        SampleUniformTernaryPolynomialPayload {
                            seed: black_box(&seed),
                            domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                            transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                        },
                    )
                    .expect("uniform ternary polynomial"),
            )
        });
    });
    for (label, weight) in [
        (
            "d256_e94_bezout_d_tilde_weight_8",
            BEZOUT_D_TILDE_TERNARY_WEIGHT,
        ),
        ("d256_e94_bezout_fg_weight_32", BEZOUT_FG_TERNARY_WEIGHT),
    ] {
        short_group.bench_function(label, |b| {
            b.iter(|| {
                black_box(
                    engine
                        .sample_fixed_weight_ternary_polynomial(
                            SampleFixedWeightTernaryPolynomialParams {
                                degree: CyclotomicDegree::Primary256,
                                ternary_weight: weight,
                                stream_counter: 22,
                            },
                            SampleFixedWeightTernaryPolynomialPayload {
                                seed: black_box(&seed),
                                domain_tag: DEFAULT_SAMPLER_DOMAIN_TAG,
                                transcript_context: DEFAULT_SAMPLER_TRANSCRIPT_CONTEXT,
                            },
                        )
                        .expect("fixed-weight ternary polynomial"),
                )
            });
        });
    }
    short_group.finish();
}

criterion_group!(
    discrete_gaussian_benches,
    bench_direct_cdf_and_wide_rejection_gaussians,
    bench_coset_reissue_cbd2_and_ternary
);
criterion_main!(discrete_gaussian_benches);
