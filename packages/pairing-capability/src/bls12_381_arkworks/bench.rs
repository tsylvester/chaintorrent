//! External Criterion microbenchmark (`E93`) exercising `BLS12-381` `arkworks` scalar arithmetic, `G1`/`G2` MSM, wire codecs, subgroup checks, `pairing_product_is_one`, and exact-exponent `encode_pairing_product` strictly through the public and `test-support` surface of `pairing-capability`.

#![allow(clippy::expect_used)]

use std::hint::black_box;

use criterion::Criterion;
use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParamsOverrides,
    Bls12_381ArkworksG1ElementOverrides, Bls12_381ArkworksG2ElementOverrides,
    Bls12_381ArkworksScalarOverrides, build_bls12_381_arkworks_capability,
    build_bls12_381_arkworks_g1_element, build_bls12_381_arkworks_g2_element,
    build_bls12_381_arkworks_scalar,
};
use pairing_capability::pairing_trait::{
    CheckSubgroupParamsOverrides, DecodePointParamsOverrides, EncodePairingProductParamsOverrides,
    EncodePointParamsOverrides, EncodedPointPayloadOverrides, GroupConstantParamsOverrides,
    GroupConstantPayloadOverrides, GroupInspectPayloadOverrides, GroupMsmParamsOverrides,
    GroupMsmPayloadOverrides, GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides,
    IPairingCapability, IdentityPointPolicy, MsmTermOverrides, PairingCurveIdentifier,
    PairingProductParamsOverrides, PairingProductPayloadOverrides, PairingTermOverrides,
    ReduceWideScalarParamsOverrides, ReduceWideScalarPayloadOverrides, ScalarBinaryParamsOverrides,
    ScalarBinaryPayloadOverrides, ScalarInvertParamsOverrides, ScalarUnaryParamsOverrides,
    ScalarUnaryPayloadOverrides, ScalarZeroPolicy, SourceGroupEncodingFormat,
    WIDE_SCALAR_REDUCTION_BYTES, build_check_subgroup_params, build_decode_point_params,
    build_encode_pairing_product_params, build_encode_point_params, build_encoded_point_payload,
    build_g1_msm_term, build_g2_msm_term, build_group_constant_params,
    build_group_constant_payload, build_group_inspect_payload, build_group_msm_params,
    build_group_msm_payload, build_group_scalar_mul_params, build_group_scalar_mul_payload,
    build_pairing_product_params, build_pairing_product_payload, build_pairing_term,
    build_reduce_wide_scalar_params, build_reduce_wide_scalar_payload, build_scalar_binary_params,
    build_scalar_binary_payload, build_scalar_invert_params, build_scalar_unary_params,
    build_scalar_unary_payload,
};

fn bench_scalar_arithmetic(c: &mut Criterion, capability: &Bls12_381ArkworksCapability) {
    let lhs = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(17) });
    let rhs = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(29) });
    let mut wide_input = [0_u8; WIDE_SCALAR_REDUCTION_BYTES];
    wide_input[31] = 0x13;
    wide_input[63] = 0x37;
    let binary_params = build_scalar_binary_params(ScalarBinaryParamsOverrides);
    let invert_params = build_scalar_invert_params(ScalarInvertParamsOverrides);
    let wide_params = build_reduce_wide_scalar_params(ReduceWideScalarParamsOverrides {
        zero_policy: Some(ScalarZeroPolicy::Reject),
    });

    c.bench_function("bls12_381_arkworks/scalar_mul", |b| {
        b.iter(|| {
            black_box(capability.scalar_mul(
                binary_params,
                build_scalar_binary_payload(
                    black_box(&lhs),
                    black_box(&rhs),
                    ScalarBinaryPayloadOverrides,
                ),
            ))
        });
    });

    c.bench_function("bls12_381_arkworks/scalar_invert", |b| {
        b.iter(|| {
            black_box(
                capability
                    .scalar_invert(
                        invert_params,
                        build_scalar_unary_payload(black_box(&lhs), ScalarUnaryPayloadOverrides),
                    )
                    .expect("nonzero benchmark scalar inverts cleanly"),
            )
        });
    });

    c.bench_function("bls12_381_arkworks/reduce_wide_scalar", |b| {
        b.iter(|| {
            black_box(
                capability
                    .reduce_wide_scalar(
                        wide_params,
                        build_reduce_wide_scalar_payload(ReduceWideScalarPayloadOverrides {
                            wide_bytes: Some(black_box(&wide_input)),
                        }),
                    )
                    .expect("nonzero 64-byte benchmark integer reduces cleanly"),
            )
        });
    });
}

fn bench_msm_codecs_and_subgroups(c: &mut Criterion, capability: &Bls12_381ArkworksCapability) {
    let g1_terms: Vec<_> = (1_u64..=16_u64)
        .map(|seed| {
            build_g1_msm_term(
                capability,
                MsmTermOverrides {
                    base: Some(build_bls12_381_arkworks_g1_element(
                        Bls12_381ArkworksG1ElementOverrides { seed: Some(seed) },
                    )),
                    scalar: Some(build_bls12_381_arkworks_scalar(
                        Bls12_381ArkworksScalarOverrides {
                            seed: Some(seed.saturating_add(100)),
                        },
                    )),
                },
            )
        })
        .collect();
    let g2_terms: Vec<_> = (1_u64..=16_u64)
        .map(|seed| {
            build_g2_msm_term(
                capability,
                MsmTermOverrides {
                    base: Some(build_bls12_381_arkworks_g2_element(
                        Bls12_381ArkworksG2ElementOverrides { seed: Some(seed) },
                    )),
                    scalar: Some(build_bls12_381_arkworks_scalar(
                        Bls12_381ArkworksScalarOverrides {
                            seed: Some(seed.saturating_add(200)),
                        },
                    )),
                },
            )
        })
        .collect();
    let msm_params = build_group_msm_params(GroupMsmParamsOverrides);

    c.bench_function("bls12_381_arkworks/g1_msm_16", |b| {
        b.iter(|| {
            black_box(
                capability
                    .g1_msm(
                        msm_params,
                        build_group_msm_payload(black_box(&g1_terms), GroupMsmPayloadOverrides),
                    )
                    .expect("16-term G1 MSM within MAX_MSM_TERMS"),
            )
        });
    });

    c.bench_function("bls12_381_arkworks/g2_msm_16", |b| {
        b.iter(|| {
            black_box(
                capability
                    .g2_msm(
                        msm_params,
                        build_group_msm_payload(black_box(&g2_terms), GroupMsmPayloadOverrides),
                    )
                    .expect("16-term G2 MSM within MAX_MSM_TERMS"),
            )
        });
    });

    let sample_g1 =
        build_bls12_381_arkworks_g1_element(Bls12_381ArkworksG1ElementOverrides { seed: Some(19) });
    let sample_g2 =
        build_bls12_381_arkworks_g2_element(Bls12_381ArkworksG2ElementOverrides { seed: Some(23) });
    let evm = SourceGroupEncodingFormat::EvmPrecompile;
    let comp = SourceGroupEncodingFormat::Compressed;
    let g1_comp_bytes = capability
        .encode_g1(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
            build_group_inspect_payload(&sample_g1, GroupInspectPayloadOverrides),
        )
        .bytes;
    let g2_evm_bytes = capability
        .encode_g2(
            build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
            build_group_inspect_payload(&sample_g2, GroupInspectPayloadOverrides),
        )
        .bytes;

    c.bench_function("bls12_381_arkworks/g1_compressed_encode_decode", |b| {
        b.iter(|| {
            let encoded = capability.encode_g1(
                build_encode_point_params(EncodePointParamsOverrides { format: Some(comp) }),
                build_group_inspect_payload(black_box(&sample_g1), GroupInspectPayloadOverrides),
            );
            black_box(
                capability
                    .decode_g1(
                        build_decode_point_params(DecodePointParamsOverrides {
                            format: Some(comp),
                            identity_policy: Some(IdentityPointPolicy::Reject),
                        }),
                        build_encoded_point_payload(EncodedPointPayloadOverrides {
                            bytes: Some(&encoded.bytes),
                        }),
                    )
                    .expect("valid G1 compressed point decodes cleanly"),
            )
        });
    });

    c.bench_function("bls12_381_arkworks/g2_evm_encode_decode", |b| {
        b.iter(|| {
            let encoded = capability.encode_g2(
                build_encode_point_params(EncodePointParamsOverrides { format: Some(evm) }),
                build_group_inspect_payload(black_box(&sample_g2), GroupInspectPayloadOverrides),
            );
            black_box(
                capability
                    .decode_g2(
                        build_decode_point_params(DecodePointParamsOverrides {
                            format: Some(evm),
                            identity_policy: Some(IdentityPointPolicy::Reject),
                        }),
                        build_encoded_point_payload(EncodedPointPayloadOverrides {
                            bytes: Some(&encoded.bytes),
                        }),
                    )
                    .expect("valid G2 EVM point decodes cleanly"),
            )
        });
    });

    c.bench_function("bls12_381_arkworks/check_g1_and_g2_subgroup", |b| {
        b.iter(|| {
            let g1_ok = capability
                .check_g1_subgroup(
                    build_check_subgroup_params(CheckSubgroupParamsOverrides {
                        format: Some(comp),
                    }),
                    build_encoded_point_payload(EncodedPointPayloadOverrides {
                        bytes: Some(black_box(&g1_comp_bytes)),
                    }),
                )
                .expect("valid G1 encoding passes locus check");
            let g2_ok = capability
                .check_g2_subgroup(
                    build_check_subgroup_params(CheckSubgroupParamsOverrides { format: Some(evm) }),
                    build_encoded_point_payload(EncodedPointPayloadOverrides {
                        bytes: Some(black_box(&g2_evm_bytes)),
                    }),
                )
                .expect("valid G2 encoding passes twist check");
            black_box((g1_ok, g2_ok))
        });
    });
}

fn bench_pairing_products(c: &mut Criterion, capability: &Bls12_381ArkworksCapability) {
    let g1_gen = capability.g1_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let g2_gen = capability.g2_generator(
        build_group_constant_params(GroupConstantParamsOverrides),
        build_group_constant_payload(GroupConstantPayloadOverrides),
    );
    let a = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(7) });
    let b = build_bls12_381_arkworks_scalar(Bls12_381ArkworksScalarOverrides { seed: Some(13) });
    let ab = capability.scalar_mul(
        build_scalar_binary_params(ScalarBinaryParamsOverrides),
        build_scalar_binary_payload(&a, &b, ScalarBinaryPayloadOverrides),
    );
    let neg_ab = capability.scalar_neg(
        build_scalar_unary_params(ScalarUnaryParamsOverrides),
        build_scalar_unary_payload(&ab, ScalarUnaryPayloadOverrides),
    );
    let mul_params = build_group_scalar_mul_params(GroupScalarMulParamsOverrides);
    let g1_a = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &a, GroupScalarMulPayloadOverrides),
    );
    let g2_b = capability.g2_mul(
        mul_params,
        build_group_scalar_mul_payload(&g2_gen, &b, GroupScalarMulPayloadOverrides),
    );
    let g1_neg_ab = capability.g1_mul(
        mul_params,
        build_group_scalar_mul_payload(&g1_gen, &neg_ab, GroupScalarMulPayloadOverrides),
    );
    let cancelling_pairs = [
        build_pairing_term(
            capability,
            PairingTermOverrides {
                g1: Some(g1_a.clone()),
                g2: Some(g2_b.clone()),
            },
        ),
        build_pairing_term(
            capability,
            PairingTermOverrides {
                g1: Some(g1_neg_ab),
                g2: Some(g2_gen),
            },
        ),
    ];
    let single_pair = [build_pairing_term(
        capability,
        PairingTermOverrides {
            g1: Some(g1_a),
            g2: Some(g2_b),
        },
    )];
    let check_params = build_pairing_product_params(PairingProductParamsOverrides);
    let encode_params = build_encode_pairing_product_params(EncodePairingProductParamsOverrides {
        form_descriptor: Some(
            PairingCurveIdentifier::Bls12_381.ephemeral_target_group_secret_form(),
        ),
    });

    c.bench_function("bls12_381_arkworks/pairing_product_is_one_2_pairs", |b| {
        b.iter(|| {
            black_box(
                capability
                    .pairing_product_is_one(
                        check_params,
                        build_pairing_product_payload(
                            black_box(&cancelling_pairs),
                            PairingProductPayloadOverrides,
                        ),
                    )
                    .expect("2-pair pairing check within MAX_PAIRING_PRODUCT_PAIRS"),
            )
        });
    });

    c.bench_function("bls12_381_arkworks/encode_pairing_product_exact_gt", |b| {
        b.iter(|| {
            black_box(
                capability
                    .encode_pairing_product(
                        encode_params,
                        build_pairing_product_payload(
                            black_box(&single_pair),
                            PairingProductPayloadOverrides,
                        ),
                    )
                    .expect("exact (p^12 - 1) / r GT encoding succeeds"),
            )
        });
    });
}

fn main() {
    let mut criterion = Criterion::default().configure_from_args();
    let capability =
        build_bls12_381_arkworks_capability(Bls12_381ArkworksConstructorParamsOverrides);
    bench_scalar_arithmetic(&mut criterion, &capability);
    bench_msm_codecs_and_subgroups(&mut criterion, &capability);
    bench_pairing_products(&mut criterion, &capability);
    criterion.final_summary();
}
