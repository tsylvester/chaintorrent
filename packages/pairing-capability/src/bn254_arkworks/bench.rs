//! External `criterion` microbenchmarks (`E93`) for [`pairing_capability::bn254_arkworks`] over the public and `test-support` surface.

#![allow(clippy::expect_used)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use pairing_capability::bn254_arkworks::{
    Bn254ArkworksG1ElementOverrides, Bn254ArkworksG2ElementOverrides,
    Bn254ArkworksPairingCapabilityConstructorParamsOverrides, Bn254ArkworksScalarOverrides,
    build_bn254_arkworks_g1_element, build_bn254_arkworks_g2_element,
    build_bn254_arkworks_pairing_capability, build_bn254_arkworks_scalar,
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

fn bench_bn254_arkworks_scalar_arithmetic(c: &mut Criterion) {
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let lhs = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(101) });
    let rhs = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides { seed: Some(211) });
    let wide = [0x5a_u8; WIDE_SCALAR_REDUCTION_BYTES];

    c.bench_function("bn254_arkworks/scalar_mul", |b| {
        b.iter(|| {
            black_box(capability.scalar_mul(
                ScalarBinaryParams,
                ScalarBinaryPayload {
                    lhs: black_box(&lhs),
                    rhs: black_box(&rhs),
                },
            ))
        });
    });

    c.bench_function("bn254_arkworks/scalar_invert", |b| {
        b.iter(|| {
            black_box(
                capability
                    .scalar_invert(
                        ScalarInvertParams,
                        ScalarUnaryPayload {
                            scalar: black_box(&lhs),
                        },
                    )
                    .expect("nonzero benchmark scalar is invertible"),
            )
        });
    });

    c.bench_function("bn254_arkworks/reduce_wide_scalar", |b| {
        b.iter(|| {
            black_box(
                capability
                    .reduce_wide_scalar(
                        ReduceWideScalarParams {
                            zero_policy: ScalarZeroPolicy::Allow,
                        },
                        ReduceWideScalarPayload {
                            wide_bytes: black_box(&wide),
                        },
                    )
                    .expect("64-byte wide scalar reduces modulo r"),
            )
        });
    });
}

fn bench_bn254_arkworks_group_mul_and_msm(c: &mut Criterion) {
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let scalar = build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides {
        seed: Some(0x0123_4567_89ab_cdef),
    });
    let g1_base =
        build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides { seed: Some(17) });
    let g2_base =
        build_bn254_arkworks_g2_element(Bn254ArkworksG2ElementOverrides { seed: Some(29) });

    let g1_msm_terms: Vec<_> = (1_u64..=8_u64)
        .map(|seed| MsmTerm {
            base: build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides {
                seed: Some(seed),
            }),
            scalar: build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides {
                seed: seed.checked_add(100),
            }),
        })
        .collect();

    let g2_msm_terms: Vec<_> = (1_u64..=8_u64)
        .map(|seed| MsmTerm {
            base: build_bn254_arkworks_g2_element(Bn254ArkworksG2ElementOverrides {
                seed: Some(seed),
            }),
            scalar: build_bn254_arkworks_scalar(Bn254ArkworksScalarOverrides {
                seed: seed.checked_add(200),
            }),
        })
        .collect();

    c.bench_function("bn254_arkworks/g1_mul_ct", |b| {
        b.iter(|| {
            black_box(capability.g1_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: black_box(&g1_base),
                    scalar: black_box(&scalar),
                },
            ))
        });
    });

    c.bench_function("bn254_arkworks/g2_mul_ct", |b| {
        b.iter(|| {
            black_box(capability.g2_mul(
                GroupScalarMulParams,
                GroupScalarMulPayload {
                    element: black_box(&g2_base),
                    scalar: black_box(&scalar),
                },
            ))
        });
    });

    c.bench_function("bn254_arkworks/g1_msm_8", |b| {
        b.iter(|| {
            black_box(
                capability
                    .g1_msm(
                        GroupMsmParams,
                        GroupMsmPayload {
                            terms: black_box(&g1_msm_terms),
                        },
                    )
                    .expect("8-term G1 MSM succeeds"),
            )
        });
    });

    c.bench_function("bn254_arkworks/g2_msm_8", |b| {
        b.iter(|| {
            black_box(
                capability
                    .g2_msm(
                        GroupMsmParams,
                        GroupMsmPayload {
                            terms: black_box(&g2_msm_terms),
                        },
                    )
                    .expect("8-term G2 MSM succeeds"),
            )
        });
    });
}

fn bench_bn254_arkworks_g2_subgroup_and_pairings(c: &mut Criterion) {
    let capability = build_bn254_arkworks_pairing_capability(
        Bn254ArkworksPairingCapabilityConstructorParamsOverrides,
    );
    let g1_a = build_bn254_arkworks_g1_element(Bn254ArkworksG1ElementOverrides { seed: Some(23) });
    let g1_neg_a = capability.g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &g1_a });
    let g2_b = build_bn254_arkworks_g2_element(Bn254ArkworksG2ElementOverrides { seed: Some(31) });
    let g2_evm = capability.encode_g2(
        EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        },
        GroupInspectPayload { element: &g2_b },
    );

    let cancelling_terms = [
        PairingTerm {
            g1: g1_a.clone(),
            g2: g2_b.clone(),
        },
        PairingTerm {
            g1: g1_neg_a,
            g2: g2_b.clone(),
        },
    ];
    let single_terms = [PairingTerm { g1: g1_a, g2: g2_b }];
    let gt_form = PairingCurveIdentifier::Bn254.ephemeral_target_group_secret_form();

    c.bench_function("bn254_arkworks/check_g2_subgroup_evm", |b| {
        b.iter(|| {
            black_box(
                capability
                    .check_g2_subgroup(
                        CheckSubgroupParams {
                            format: SourceGroupEncodingFormat::EvmPrecompile,
                        },
                        EncodedPointPayload {
                            bytes: black_box(&g2_evm.bytes),
                        },
                    )
                    .expect("encoded prime-subgroup G2 point passes subgroup check"),
            )
        });
    });

    c.bench_function("bn254_arkworks/pairing_product_is_one_2_pairs", |b| {
        b.iter(|| {
            black_box(
                capability
                    .pairing_product_is_one(
                        PairingProductParams,
                        PairingProductPayload {
                            terms: black_box(&cancelling_terms),
                        },
                    )
                    .expect("2-pair pairing product check succeeds"),
            )
        });
    });

    c.bench_function("bn254_arkworks/encode_pairing_product_exact", |b| {
        b.iter(|| {
            black_box(
                capability
                    .encode_pairing_product(
                        EncodePairingProductParams {
                            form_descriptor: gt_form,
                        },
                        PairingProductPayload {
                            terms: black_box(&single_terms),
                        },
                    )
                    .expect("exact (p^12 - 1) / r GT encoding succeeds"),
            )
        });
    });
}

criterion_group!(
    bn254_arkworks_benches,
    bench_bn254_arkworks_scalar_arithmetic,
    bench_bn254_arkworks_group_mul_and_msm,
    bench_bn254_arkworks_g2_subgroup_and_pairings,
);
criterion_main!(bn254_arkworks_benches);
