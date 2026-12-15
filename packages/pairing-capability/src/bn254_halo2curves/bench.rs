//! External `criterion` microbenchmarks for `BN254` `halo2curves` algebraic capability operations (`E93`).

#![allow(clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use pairing_capability::bn254_halo2curves::{
    Bn254Halo2CurvesG1ElementOverrides, Bn254Halo2CurvesG2ElementOverrides,
    Bn254Halo2CurvesPairingConstructorParamsOverrides, Bn254Halo2CurvesScalarOverrides,
    build_bn254_halo2curves_g1_element, build_bn254_halo2curves_g2_element,
    build_bn254_halo2curves_pairing, build_bn254_halo2curves_scalar,
};
use pairing_capability::pairing_trait::{
    CheckSubgroupParams, EncodePairingProductParams, EncodePointParams, EncodedPointPayload,
    GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, IPairingCapability, MsmTerm,
    PairingCurveIdentifier, PairingProductParams, PairingProductPayload, PairingTerm,
    ReduceWideScalarParams, ReduceWideScalarPayload, ScalarBinaryParams, ScalarBinaryPayload,
    ScalarInvertParams, ScalarUnaryPayload, ScalarZeroPolicy, SourceGroupEncodingFormat,
    WIDE_SCALAR_REDUCTION_BYTES,
};

fn bench_bn254_halo2curves_scalar_arithmetic(criterion: &mut Criterion) {
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let lhs = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(101) });
    let rhs = build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(211) });
    let wide_sample = [0x5A_u8; WIDE_SCALAR_REDUCTION_BYTES];
    let mut group = criterion.benchmark_group("bn254_halo2curves_scalar");

    group.bench_function("scalar_mul", |bencher| {
        bencher.iter(|| {
            capability.scalar_mul(
                ScalarBinaryParams,
                ScalarBinaryPayload {
                    lhs: black_box(&lhs),
                    rhs: black_box(&rhs),
                },
            )
        });
    });

    group.bench_function("scalar_invert", |bencher| {
        bencher.iter(|| {
            capability
                .scalar_invert(
                    ScalarInvertParams,
                    ScalarUnaryPayload {
                        scalar: black_box(&lhs),
                    },
                )
                .expect("nonzero benchmark scalar is invertible")
        });
    });

    group.bench_function("reduce_wide_scalar_64b", |bencher| {
        bencher.iter(|| {
            capability
                .reduce_wide_scalar(
                    ReduceWideScalarParams {
                        zero_policy: ScalarZeroPolicy::Allow,
                    },
                    ReduceWideScalarPayload {
                        wide_bytes: black_box(&wide_sample),
                    },
                )
                .expect("64-byte wide scalar sample reduces cleanly")
        });
    });

    group.finish();
}

fn bench_bn254_halo2curves_source_group_mul_and_msm(criterion: &mut Criterion) {
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let scalar =
        build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides { seed: Some(307) });
    let g1_point =
        build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides { seed: Some(17) });
    let g2_point =
        build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides { seed: Some(29) });
    let g1_msm_terms: Vec<MsmTerm<_, _>> = (1_u64..=16_u64)
        .map(|seed| MsmTerm {
            base: build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides {
                seed: Some(seed),
            }),
            scalar: build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides {
                seed: Some(seed.saturating_add(100)),
            }),
        })
        .collect();
    let g2_msm_terms: Vec<MsmTerm<_, _>> = (1_u64..=16_u64)
        .map(|seed| MsmTerm {
            base: build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides {
                seed: Some(seed),
            }),
            scalar: build_bn254_halo2curves_scalar(Bn254Halo2CurvesScalarOverrides {
                seed: Some(seed.saturating_add(200)),
            }),
        })
        .collect();
    let mut group = criterion.benchmark_group("bn254_halo2curves_groups");

    group.bench_function("g1_mul", |bencher| {
        bencher.iter(|| {
            capability.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: black_box(&g1_point),
                    scalar: black_box(&scalar),
                },
            )
        });
    });

    group.bench_function("g2_mul", |bencher| {
        bencher.iter(|| {
            capability.g2_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: black_box(&g2_point),
                    scalar: black_box(&scalar),
                },
            )
        });
    });

    group.bench_function("g1_msm_16", |bencher| {
        bencher.iter(|| {
            capability
                .g1_msm(
                    GroupMsmParams,
                    GroupMsmPayload {
                        terms: black_box(&g1_msm_terms),
                    },
                )
                .expect("16-term G1 MSM within MAX_MSM_TERMS")
        });
    });

    group.bench_function("g2_msm_16", |bencher| {
        bencher.iter(|| {
            capability
                .g2_msm(
                    GroupMsmParams,
                    GroupMsmPayload {
                        terms: black_box(&g2_msm_terms),
                    },
                )
                .expect("16-term G2 MSM within MAX_MSM_TERMS")
        });
    });

    group.finish();
}

fn bench_bn254_halo2curves_subgroup_and_pairing(criterion: &mut Criterion) {
    let capability =
        build_bn254_halo2curves_pairing(Bn254Halo2CurvesPairingConstructorParamsOverrides);
    let g1 =
        build_bn254_halo2curves_g1_element(Bn254Halo2CurvesG1ElementOverrides { seed: Some(11) });
    let neg_g1 = capability.g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &g1 });
    let g2 =
        build_bn254_halo2curves_g2_element(Bn254Halo2CurvesG2ElementOverrides { seed: Some(13) });
    let g2_evm = capability.encode_g2(
        EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        },
        GroupInspectPayload { element: &g2 },
    );
    let g2_compressed = capability.encode_g2(
        EncodePointParams {
            format: SourceGroupEncodingFormat::Compressed,
        },
        GroupInspectPayload { element: &g2 },
    );
    let cancelling_pairs = [
        PairingTerm {
            g1: g1.clone(),
            g2: g2.clone(),
        },
        PairingTerm {
            g1: neg_g1,
            g2: g2.clone(),
        },
    ];
    let single_pair = [PairingTerm { g1, g2 }];
    let gt_form = PairingCurveIdentifier::Bn254.ephemeral_target_group_secret_form();
    let mut group = criterion.benchmark_group("bn254_halo2curves_pairing");

    group.bench_function("check_g2_subgroup_evm", |bencher| {
        bencher.iter(|| {
            capability
                .check_g2_subgroup(
                    CheckSubgroupParams {
                        format: SourceGroupEncodingFormat::EvmPrecompile,
                    },
                    EncodedPointPayload {
                        bytes: black_box(&g2_evm.bytes),
                    },
                )
                .expect("valid G2 EVM encoding passes subgroup check")
        });
    });

    group.bench_function("check_g2_subgroup_compressed", |bencher| {
        bencher.iter(|| {
            capability
                .check_g2_subgroup(
                    CheckSubgroupParams {
                        format: SourceGroupEncodingFormat::Compressed,
                    },
                    EncodedPointPayload {
                        bytes: black_box(&g2_compressed.bytes),
                    },
                )
                .expect("valid G2 compressed encoding passes subgroup check")
        });
    });

    group.bench_function("pairing_product_is_one_2_pairs", |bencher| {
        bencher.iter(|| {
            capability
                .pairing_product_is_one(
                    PairingProductParams,
                    PairingProductPayload {
                        terms: black_box(&cancelling_pairs),
                    },
                )
                .expect("2-pair pairing product check succeeds")
        });
    });

    group.bench_function("encode_pairing_product_exact_384b", |bencher| {
        bencher.iter(|| {
            capability
                .encode_pairing_product(
                    EncodePairingProductParams {
                        form_descriptor: gt_form,
                    },
                    PairingProductPayload {
                        terms: black_box(&single_pair),
                    },
                )
                .expect("exact 384-byte BN254 GT pairing product encodes cleanly")
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_bn254_halo2curves_scalar_arithmetic,
    bench_bn254_halo2curves_source_group_mul_and_msm,
    bench_bn254_halo2curves_subgroup_and_pairing
);
criterion_main!(benches);
