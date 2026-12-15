//! External `criterion` microbenchmark (`E93`) measuring `BLS12-381` `halo2curves` scalar arithmetic, `G1`/`G2` MSM, wire codecs, subgroup checks, `pairing_product_is_one`, and exact `(p^12 - 1) / r` `encode_pairing_product` over the public and `test-support` surface of `pairing_capability`.

#![allow(clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use pairing_capability::bls12_381_halo2curves::{
    Bls12_381Halo2CurvesG1ElementOverrides, Bls12_381Halo2CurvesG2ElementOverrides,
    Bls12_381Halo2CurvesPairingConstructorParamsOverrides, Bls12_381Halo2CurvesScalarOverrides,
    build_bls12_381_halo2curves_g1_element, build_bls12_381_halo2curves_g2_element,
    build_bls12_381_halo2curves_pairing, build_bls12_381_halo2curves_scalar,
};
use pairing_capability::pairing_trait::{
    CheckSubgroupParamsOverrides, DecodePointParamsOverrides, EncodePairingProductParamsOverrides,
    EncodePointParamsOverrides, EncodeScalarParamsOverrides, EncodedPointPayloadOverrides,
    GroupConstantParamsOverrides, GroupConstantPayloadOverrides, GroupInspectPayloadOverrides,
    GroupMsmParamsOverrides, GroupMsmPayloadOverrides, GroupScalarMulParamsOverrides,
    GroupScalarMulPayloadOverrides, IPairingCapability, IdentityPointPolicy, MsmTermOverrides,
    PairingCurveIdentifier, PairingProductParamsOverrides, PairingProductPayloadOverrides,
    PairingTerm, ReduceWideScalarParamsOverrides, ReduceWideScalarPayloadOverrides,
    ScalarBinaryParamsOverrides, ScalarBinaryPayloadOverrides, ScalarInspectPayloadOverrides,
    ScalarInvertParamsOverrides, ScalarUnaryParamsOverrides, ScalarUnaryPayloadOverrides,
    ScalarZeroPolicy, SourceGroupEncodingFormat, WIDE_SCALAR_REDUCTION_BYTES,
    build_check_subgroup_params, build_decode_point_params, build_encode_pairing_product_params,
    build_encode_point_params, build_encode_scalar_params, build_encoded_point_payload,
    build_g1_msm_term, build_g2_msm_term, build_group_constant_params,
    build_group_constant_payload, build_group_inspect_payload, build_group_msm_params,
    build_group_msm_payload, build_group_scalar_mul_params, build_group_scalar_mul_payload,
    build_pairing_product_params, build_pairing_product_payload, build_reduce_wide_scalar_params,
    build_reduce_wide_scalar_payload, build_scalar_binary_params, build_scalar_binary_payload,
    build_scalar_inspect_payload, build_scalar_invert_params, build_scalar_unary_params,
    build_scalar_unary_payload,
};

fn bench_scalar_arithmetic_and_wide_reduction(criterion: &mut Criterion) {
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let lhs =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(17) });
    let rhs =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(29) });
    let mut wide_sample = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    wide_sample[0] = 0x5a;
    wide_sample[63] = 0x9d;

    let mut group = criterion.benchmark_group("bls12_381_halo2curves_scalars");
    group.bench_function("scalar_mul_and_encode", |bencher| {
        bencher.iter(|| {
            let product = capability.scalar_mul(
                build_scalar_binary_params(ScalarBinaryParamsOverrides),
                build_scalar_binary_payload(
                    black_box(&lhs),
                    black_box(&rhs),
                    ScalarBinaryPayloadOverrides,
                ),
            );
            black_box(capability.encode_scalar(
                build_encode_scalar_params(EncodeScalarParamsOverrides),
                build_scalar_inspect_payload(&product, ScalarInspectPayloadOverrides),
            ))
        });
    });
    group.bench_function("scalar_invert", |bencher| {
        bencher.iter(|| {
            black_box(
                capability
                    .scalar_invert(
                        build_scalar_invert_params(ScalarInvertParamsOverrides),
                        build_scalar_unary_payload(black_box(&lhs), ScalarUnaryPayloadOverrides),
                    )
                    .expect("nonzero benchmark scalar is invertible"),
            )
        });
    });
    group.bench_function("reduce_wide_scalar_64b", |bencher| {
        bencher.iter(|| {
            black_box(
                capability
                    .reduce_wide_scalar(
                        build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
                            zero_policy: Some(ScalarZeroPolicy::Reject),
                        }),
                        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                            wide_bytes: Some(black_box(&wide_sample)),
                        }),
                    )
                    .expect("nonzero benchmark wide scalar reduces cleanly"),
            )
        });
    });
    group.finish();
}

fn bench_source_group_msm(criterion: &mut Criterion) {
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let g1_terms: Vec<_> = (1_u64..=8_u64)
        .map(|seed| {
            build_g1_msm_term(
                &capability,
                MsmTermOverrides {
                    base: Some(build_bls12_381_halo2curves_g1_element(
                        Bls12_381Halo2CurvesG1ElementOverrides { seed: Some(seed) },
                    )),
                    scalar: Some(build_bls12_381_halo2curves_scalar(
                        Bls12_381Halo2CurvesScalarOverrides {
                            seed: Some(seed.saturating_add(10)),
                        },
                    )),
                },
            )
        })
        .collect();
    let g2_terms: Vec<_> = (1_u64..=8_u64)
        .map(|seed| {
            build_g2_msm_term(
                &capability,
                MsmTermOverrides {
                    base: Some(build_bls12_381_halo2curves_g2_element(
                        Bls12_381Halo2CurvesG2ElementOverrides { seed: Some(seed) },
                    )),
                    scalar: Some(build_bls12_381_halo2curves_scalar(
                        Bls12_381Halo2CurvesScalarOverrides {
                            seed: Some(seed.saturating_add(20)),
                        },
                    )),
                },
            )
        })
        .collect();

    let mut group = criterion.benchmark_group("bls12_381_halo2curves_msm");
    group.bench_function("g1_msm_8_terms", |bencher| {
        bencher.iter(|| {
            black_box(
                capability
                    .g1_msm(
                        build_group_msm_params(GroupMsmParamsOverrides),
                        build_group_msm_payload(black_box(&g1_terms), GroupMsmPayloadOverrides),
                    )
                    .expect("8-term G1 MSM within MAX_MSM_TERMS"),
            )
        });
    });
    group.bench_function("g2_msm_8_terms", |bencher| {
        bencher.iter(|| {
            black_box(
                capability
                    .g2_msm(
                        build_group_msm_params(GroupMsmParamsOverrides),
                        build_group_msm_payload(black_box(&g2_terms), GroupMsmPayloadOverrides),
                    )
                    .expect("8-term G2 MSM within MAX_MSM_TERMS"),
            )
        });
    });
    group.finish();
}

fn bench_point_wire_codecs_and_subgroup_checks(criterion: &mut Criterion) {
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let g1_sample =
        build_bls12_381_halo2curves_g1_element(Bls12_381Halo2CurvesG1ElementOverrides::default());
    let g2_sample =
        build_bls12_381_halo2curves_g2_element(Bls12_381Halo2CurvesG2ElementOverrides::default());
    let g1_evm = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::EvmPrecompile),
            }),
            build_group_inspect_payload(&g1_sample, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_comp = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides {
                format: Some(SourceGroupEncodingFormat::Compressed),
            }),
            build_group_inspect_payload(&g2_sample, GroupInspectPayloadOverrides),
        )
        .bytes;

    let mut group = criterion.benchmark_group("bls12_381_halo2curves_point_codecs");
    group.bench_function("g1_evm_encode_check_and_decode", |bencher| {
        bencher.iter(|| {
            let encoded = capability.encode_g1(
                build_encode_point_params(EncodePointParamsOverrides {
                    format: Some(SourceGroupEncodingFormat::EvmPrecompile),
                }),
                build_group_inspect_payload(black_box(&g1_sample), GroupInspectPayloadOverrides),
            );
            let subgroup = capability
                .check_g1_subgroup(
                    build_check_subgroup_params(CheckSubgroupParamsOverrides {
                        format: Some(SourceGroupEncodingFormat::EvmPrecompile),
                    }),
                    build_encoded_point_payload(EncodedPointPayloadOverrides {
                        bytes: Some(black_box(&g1_evm)),
                    }),
                )
                .expect("valid G1 EVM bytes pass subgroup check");
            let decoded = capability
                .decode_g1(
                    build_decode_point_params(DecodePointParamsOverrides {
                        format: Some(SourceGroupEncodingFormat::EvmPrecompile),
                        identity_policy: Some(IdentityPointPolicy::Reject),
                    }),
                    build_encoded_point_payload(EncodedPointPayloadOverrides {
                        bytes: Some(&encoded.bytes),
                    }),
                )
                .expect("valid G1 EVM bytes decode cleanly");
            black_box((subgroup, decoded))
        });
    });
    group.bench_function("g2_cfrg_compressed_encode_check_and_decode", |bencher| {
        bencher.iter(|| {
            let encoded = capability.encode_g2(
                build_encode_point_params(EncodePointParamsOverrides {
                    format: Some(SourceGroupEncodingFormat::Compressed),
                }),
                build_group_inspect_payload(black_box(&g2_sample), GroupInspectPayloadOverrides),
            );
            let subgroup = capability
                .check_g2_subgroup(
                    build_check_subgroup_params(CheckSubgroupParamsOverrides {
                        format: Some(SourceGroupEncodingFormat::Compressed),
                    }),
                    build_encoded_point_payload(EncodedPointPayloadOverrides {
                        bytes: Some(black_box(&g2_comp)),
                    }),
                )
                .expect("valid G2 compressed bytes pass subgroup check");
            let decoded = capability
                .decode_g2(
                    build_decode_point_params(DecodePointParamsOverrides {
                        format: Some(SourceGroupEncodingFormat::Compressed),
                        identity_policy: Some(IdentityPointPolicy::Reject),
                    }),
                    build_encoded_point_payload(EncodedPointPayloadOverrides {
                        bytes: Some(&encoded.bytes),
                    }),
                )
                .expect("valid G2 compressed bytes decode cleanly");
            black_box((subgroup, decoded))
        });
    });
    group.finish();
}

fn bench_pairing_products_and_exact_gt_encoding(criterion: &mut Criterion) {
    let capability =
        build_bls12_381_halo2curves_pairing(Bls12_381Halo2CurvesPairingConstructorParamsOverrides);
    let gt_form = PairingCurveIdentifier::Bls12_381.ephemeral_target_group_secret_form();
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let a =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(7) });
    let b =
        build_bls12_381_halo2curves_scalar(Bls12_381Halo2CurvesScalarOverrides { seed: Some(19) });
    let ab = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );
    let neg_ab = capability.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&ab, ScalarUnaryPayloadOverrides),
    );
    let g1_a = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &a, GroupScalarMulPayloadOverrides),
    );
    let g2_b = capability.g2_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g2_gen, &b, GroupScalarMulPayloadOverrides),
    );
    let g1_neg_ab = capability.g1_mul(
        build_group_scalar_mul_params(GroupScalarMulParamsOverrides),
        build_group_scalar_mul_payload(&g1_gen, &neg_ab, GroupScalarMulPayloadOverrides),
    );
    let cancelling_terms = [
        PairingTerm {
            g1: g1_a.clone(),
            g2: g2_b.clone(),
        },
        PairingTerm {
            g1: g1_neg_ab,
            g2: g2_gen,
        },
    ];
    let single_pair = [PairingTerm { g1: g1_a, g2: g2_b }];

    let mut group = criterion.benchmark_group("bls12_381_halo2curves_pairing");
    group.bench_function("pairing_product_is_one_2_pairs", |bencher| {
        bencher.iter(|| {
            black_box(
                capability
                    .pairing_product_is_one(
                        build_pairing_product_params(PairingProductParamsOverrides),
                        build_pairing_product_payload(
                            black_box(&cancelling_terms),
                            PairingProductPayloadOverrides,
                        ),
                    )
                    .expect("2-pair product within MAX_PAIRING_PRODUCT_PAIRS"),
            )
        });
    });
    group.bench_function("encode_pairing_product_exact_cfrg_576b", |bencher| {
        bencher.iter(|| {
            black_box(
                capability
                    .encode_pairing_product(
                        build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
                            form_descriptor: Some(gt_form),
                        }),
                        build_pairing_product_payload(
                            black_box(&single_pair),
                            PairingProductPayloadOverrides,
                        ),
                    )
                    .expect("exact 576B Bls12_381Cfrg target-group encoding succeeds"),
            )
        });
    });
    group.finish();
}

criterion_group!(
    bls12_381_halo2curves_benches,
    bench_scalar_arithmetic_and_wide_reduction,
    bench_source_group_msm,
    bench_point_wire_codecs_and_subgroup_checks,
    bench_pairing_products_and_exact_gt_encoding
);
criterion_main!(bls12_381_halo2curves_benches);
