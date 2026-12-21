//! External deterministic `criterion` microbenchmark over [`lattice_capability::ntt_ring`] public and
//! `test-support` surface (`E93`).

#![allow(clippy::expect_used)]

use std::hint::black_box;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use lattice_capability::ntt_ring::{
    C12_CAT3_CS_P, C12_CAT5_CS_P, CT_MLWE_CAT3_NTT_P, CheckNormBoundsParams,
    CheckNormBoundsPayload, CompositeCrtRingDescriptorConstructorParamsOverrides,
    CrtEmbedSignedParams, CrtEmbedSignedPayload, CrtMultiplyParams, CrtMultiplyPayload,
    CrtReconstructCenteredParams, CrtReconstructCenteredPayload, CyclotomicDegree,
    DEFAULT_LATTICE_RING_TEST_SEED, DecomposeRadix2Pow18Params, DecomposeRadix2Pow18Payload,
    E77_SET1_Q, E77_SET2_P, E77_SET2_Q2, ILatticeRingCapability,
    LatticeRingEngineConstructorParamsOverrides, NttForwardParams, NttForwardPayload,
    NttInnerProductParams, NttInnerProductPayload, NttInverseParams, NttInversePayload,
    PackBitPackedPolynomialParams, PackBitPackedPolynomialPayload, PackSecretPolynomialsParams,
    PackSecretPolynomialsPayload, PackU64LeCoeffsParams, PackU64LeCoeffsPayload,
    PrimeRingDescriptor, PrimeRingDescriptorConstructorParamsOverrides, SeededRingPolynomialParams,
    SeededSignedPolynomialParams, SignedNegacyclicInnerProductParams,
    SignedNegacyclicInnerProductPayload, SignedNegacyclicMulParams, SignedNegacyclicMulPayload,
    SignedPolynomial, UnpackBitPackedPolynomialParams, UnpackBitPackedPolynomialPayload,
    UnpackSecretPolynomialsParams, UnpackSecretPolynomialsPayload, UnpackU64LeCoeffsParams,
    UnpackU64LeCoeffsPayload, build_composite_crt_ring_descriptor, build_lattice_ring_engine,
    build_prime_ring_descriptor, build_seeded_ring_polynomial, build_seeded_signed_polynomial,
};

fn build_bench_signed_vec(count: usize, offset: usize) -> Vec<SignedPolynomial> {
    (0..count)
        .map(|idx| {
            build_seeded_signed_polynomial(SeededSignedPolynomialParams {
                degree: CyclotomicDegree::Primary256,
                coefficient_bound: 63,
                seed: DEFAULT_LATTICE_RING_TEST_SEED,
                sample_index: u64::try_from(idx.saturating_add(offset)).expect("idx fits u64"),
            })
        })
        .collect()
}

fn build_bench_ntt_vec<C: ILatticeRingCapability>(
    engine: &C,
    ring: &PrimeRingDescriptor,
    count: usize,
    offset: usize,
) -> Vec<lattice_capability::ntt_ring::NttPolynomial> {
    (0..count)
        .map(|idx| {
            let p = build_seeded_ring_polynomial(SeededRingPolynomialParams {
                ring: ring.clone(),
                seed: DEFAULT_LATTICE_RING_TEST_SEED,
                sample_index: u64::try_from(idx.saturating_add(offset)).expect("idx fits u64"),
            });
            engine
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload { polynomial: &p },
                )
                .expect("bench ntt")
                .ntt_polynomial
        })
        .collect()
}

fn bench_primary256_ntt_and_c12_inner_products(c: &mut Criterion) {
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let native_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(CT_MLWE_CAT3_NTT_P),
    });
    let five_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET1_Q),
    });
    let native_poly = build_seeded_ring_polynomial(SeededRingPolynomialParams {
        ring: native_ring.clone(),
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 1,
    });
    let five_poly = build_seeded_ring_polynomial(SeededRingPolynomialParams {
        ring: five_ring.clone(),
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 2,
    });
    let native_ntt = engine
        .ntt_forward(
            NttForwardParams {
                ring: native_ring.clone(),
            },
            NttForwardPayload {
                polynomial: &native_poly,
            },
        )
        .expect("native ntt_forward")
        .ntt_polynomial;
    let five_ntt = engine
        .ntt_forward(
            NttForwardParams {
                ring: five_ring.clone(),
            },
            NttForwardPayload {
                polynomial: &five_poly,
            },
        )
        .expect("five_mod_eight ntt_forward")
        .ntt_polynomial;

    let mut group = c.benchmark_group("ntt_ring_primary256");
    group.throughput(Throughput::Elements(256));
    group.bench_function("d256_7layer_ntt_forward_native", |b| {
        b.iter(|| {
            black_box(
                engine
                    .ntt_forward(
                        NttForwardParams {
                            ring: native_ring.clone(),
                        },
                        NttForwardPayload {
                            polynomial: black_box(&native_poly),
                        },
                    )
                    .expect("native forward"),
            )
        });
    });
    group.bench_function("d256_7layer_ntt_inverse_native", |b| {
        b.iter(|| {
            black_box(
                engine
                    .ntt_inverse(
                        NttInverseParams {
                            ring: native_ring.clone(),
                        },
                        NttInversePayload {
                            ntt_polynomial: black_box(&native_ntt),
                        },
                    )
                    .expect("native inverse"),
            )
        });
    });
    group.bench_function("d256_7layer_ntt_forward_crt_five_mod_eight", |b| {
        b.iter(|| {
            black_box(
                engine
                    .ntt_forward(
                        NttForwardParams {
                            ring: five_ring.clone(),
                        },
                        NttForwardPayload {
                            polynomial: black_box(&five_poly),
                        },
                    )
                    .expect("crt forward"),
            )
        });
    });
    group.bench_function("d256_7layer_ntt_inverse_crt_five_mod_eight", |b| {
        b.iter(|| {
            black_box(
                engine
                    .ntt_inverse(
                        NttInverseParams {
                            ring: five_ring.clone(),
                        },
                        NttInversePayload {
                            ntt_polynomial: black_box(&five_ntt),
                        },
                    )
                    .expect("crt inverse"),
            )
        });
    });
    let signed_a = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
        degree: CyclotomicDegree::Primary256,
        coefficient_bound: 63,
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 3,
    });
    let signed_b = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
        degree: CyclotomicDegree::Primary256,
        coefficient_bound: 63,
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 4,
    });
    group.bench_function("d256_4limb_crt_signed_negacyclic_mul", |b| {
        b.iter(|| {
            black_box(
                engine
                    .signed_negacyclic_mul(
                        SignedNegacyclicMulParams {
                            degree: CyclotomicDegree::Primary256,
                        },
                        SignedNegacyclicMulPayload {
                            lhs: black_box(&signed_a),
                            rhs: black_box(&signed_b),
                        },
                    )
                    .expect("signed negacyclic mul"),
            )
        });
    });
    group.finish();

    for (label, w_cols) in [
        ("c12_cat3_w42_signed_negacyclic_inner_product", 42_usize),
        ("c12_cat5_w55_signed_negacyclic_inner_product", 55_usize),
    ] {
        let lhs_signed = build_bench_signed_vec(w_cols, 200);
        let rhs_signed = build_bench_signed_vec(w_cols, 300);
        let mut signed_ip_group = c.benchmark_group("ntt_ring_c12_signed_inner_product");
        signed_ip_group.throughput(Throughput::Elements(
            u64::try_from(w_cols.saturating_mul(256)).expect("fits u64"),
        ));
        signed_ip_group.bench_function(label, |b| {
            b.iter(|| {
                black_box(
                    engine
                        .signed_negacyclic_inner_product(
                            SignedNegacyclicInnerProductParams {
                                degree: CyclotomicDegree::Primary256,
                            },
                            SignedNegacyclicInnerProductPayload {
                                lhs: black_box(&lhs_signed),
                                rhs: black_box(&rhs_signed),
                            },
                        )
                        .expect("signed negacyclic inner product"),
                )
            });
        });
        signed_ip_group.finish();
    }

    for (label, modulus, mu) in [
        ("c12_cat3_mu58_inner_product", C12_CAT3_CS_P, 58_usize),
        ("c12_cat5_mu79_inner_product", C12_CAT5_CS_P, 79_usize),
    ] {
        let c12_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Primary256),
            modulus: Some(modulus),
        });
        let lhs_vec = build_bench_ntt_vec(&engine, &c12_ring, mu, 0);
        let rhs_vec = build_bench_ntt_vec(&engine, &c12_ring, mu, 100);

        let mut ip_group = c.benchmark_group("ntt_ring_c12_inner_product");
        ip_group.throughput(Throughput::Elements(
            u64::try_from(mu.saturating_mul(256)).expect("fits u64"),
        ));
        ip_group.bench_function(label, |b| {
            b.iter(|| {
                black_box(
                    engine
                        .ntt_inner_product(
                            NttInnerProductParams {
                                ring: c12_ring.clone(),
                            },
                            NttInnerProductPayload {
                                lhs: black_box(&lhs_vec),
                                rhs: black_box(&rhs_vec),
                            },
                        )
                        .expect("inner product"),
                )
            });
        });
        ip_group.finish();
    }
}

fn bench_subring128_crt_norms_and_packing(c: &mut Criterion) {
    let engine = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let subring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Subring128),
        modulus: Some(E77_SET1_Q),
    });
    let subring_poly = build_seeded_ring_polynomial(SeededRingPolynomialParams {
        ring: subring.clone(),
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 10,
    });
    let subring_ntt = engine
        .ntt_forward(
            NttForwardParams {
                ring: subring.clone(),
            },
            NttForwardPayload {
                polynomial: &subring_poly,
            },
        )
        .expect("subring forward")
        .ntt_polynomial;
    let wide_signed = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
        degree: CyclotomicDegree::Subring128,
        coefficient_bound: 1_000_000_000,
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 11,
    });

    let mut sub_group = c.benchmark_group("ntt_ring_subring128_and_radix");
    sub_group.throughput(Throughput::Elements(128));
    sub_group.bench_function("d128_6layer_ntt_forward", |b| {
        b.iter(|| {
            black_box(
                engine
                    .ntt_forward(
                        NttForwardParams {
                            ring: subring.clone(),
                        },
                        NttForwardPayload {
                            polynomial: black_box(&subring_poly),
                        },
                    )
                    .expect("d128 forward"),
            )
        });
    });
    sub_group.bench_function("d128_6layer_ntt_inverse", |b| {
        b.iter(|| {
            black_box(
                engine
                    .ntt_inverse(
                        NttInverseParams {
                            ring: subring.clone(),
                        },
                        NttInversePayload {
                            ntt_polynomial: black_box(&subring_ntt),
                        },
                    )
                    .expect("d128 inverse"),
            )
        });
    });
    sub_group.bench_function("d128_3limb_radix_2_18_decompose", |b| {
        b.iter(|| {
            black_box(
                engine
                    .decompose_radix_2_18(
                        DecomposeRadix2Pow18Params {
                            target_ring: subring.clone(),
                            limb_count: 3,
                        },
                        DecomposeRadix2Pow18Payload {
                            polynomial: black_box(&wide_signed),
                        },
                    )
                    .expect("radix decompose"),
            )
        });
    });
    sub_group.finish();

    let p_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET2_P),
    });
    let q2_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET2_Q2),
    });
    let crt_ring =
        build_composite_crt_ring_descriptor(CompositeCrtRingDescriptorConstructorParamsOverrides {
            primary_ring: Some(p_ring),
            auxiliary_ring: Some(q2_ring),
        });
    let crt_signed = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
        degree: CyclotomicDegree::Primary256,
        coefficient_bound: 63,
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 12,
    });
    let crt_a = engine
        .crt_embed_signed(
            CrtEmbedSignedParams {
                crt_ring: crt_ring.clone(),
            },
            CrtEmbedSignedPayload {
                polynomial: &crt_signed,
            },
        )
        .expect("crt embed")
        .crt_polynomial;
    let crt_prod = engine
        .crt_multiply(
            CrtMultiplyParams {
                crt_ring: crt_ring.clone(),
            },
            CrtMultiplyPayload {
                lhs: &crt_a,
                rhs: &crt_a,
            },
        )
        .expect("crt mul")
        .product;

    let primary_ring = build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
        degree: Some(CyclotomicDegree::Primary256),
        modulus: Some(E77_SET1_Q),
    });
    let primary_poly = build_seeded_ring_polynomial(SeededRingPolynomialParams {
        ring: primary_ring.clone(),
        seed: DEFAULT_LATTICE_RING_TEST_SEED,
        sample_index: 13,
    });
    let packed_u64le = engine
        .pack_u64le_coeffs(
            PackU64LeCoeffsParams {
                ring: primary_ring.clone(),
            },
            PackU64LeCoeffsPayload {
                polynomial: &primary_poly,
            },
        )
        .expect("pack u64le")
        .packed;
    let bit_width = primary_ring.modulus_bits();
    let packed_bits = engine
        .pack_bit_packed_polynomial(
            PackBitPackedPolynomialParams {
                ring: primary_ring.clone(),
                bit_width,
            },
            PackBitPackedPolynomialPayload {
                polynomial: &primary_poly,
            },
        )
        .expect("pack bits")
        .bytes;
    let secret_vec = [crt_signed.clone(), crt_signed];
    let secret_wrapper = engine
        .pack_secret_polynomials(
            PackSecretPolynomialsParams {
                degree: CyclotomicDegree::Primary256,
                coefficient_bound: 63,
                material_kind: SecretMaterialKind::ProtocolWitness,
            },
            PackSecretPolynomialsPayload {
                polynomials: &secret_vec,
            },
        )
        .expect("pack secret")
        .secret_wrapper;

    let mut pack_group = c.benchmark_group("ntt_ring_crt_norms_and_packing");
    pack_group.throughput(Throughput::Elements(256));
    pack_group.bench_function("crt_garner_reconstruct_centered", |b| {
        b.iter(|| {
            black_box(
                engine
                    .crt_reconstruct_centered(
                        CrtReconstructCenteredParams {
                            crt_ring: crt_ring.clone(),
                        },
                        CrtReconstructCenteredPayload {
                            crt_polynomial: black_box(&crt_prod),
                        },
                    )
                    .expect("crt reconstruct"),
            )
        });
    });
    pack_group.bench_function("check_norm_bounds_vector2", |b| {
        b.iter(|| {
            black_box(
                engine
                    .check_norm_bounds(
                        CheckNormBoundsParams {
                            degree: CyclotomicDegree::Primary256,
                            max_linf: 64,
                            max_l2_squared: 10_000_000,
                        },
                        CheckNormBoundsPayload {
                            polynomials: black_box(&secret_vec),
                        },
                    )
                    .expect("norm check"),
            )
        });
    });
    pack_group.bench_function("u64le_pack_and_unpack", |b| {
        b.iter(|| {
            let p = engine
                .pack_u64le_coeffs(
                    PackU64LeCoeffsParams {
                        ring: primary_ring.clone(),
                    },
                    PackU64LeCoeffsPayload {
                        polynomial: black_box(&primary_poly),
                    },
                )
                .expect("pack")
                .packed;
            black_box(
                engine
                    .unpack_u64le_coeffs(
                        UnpackU64LeCoeffsParams {
                            ring: primary_ring.clone(),
                        },
                        UnpackU64LeCoeffsPayload {
                            bytes: black_box(packed_u64le.le_bytes()),
                        },
                    )
                    .expect("unpack"),
            );
            black_box(p)
        });
    });
    pack_group.bench_function("bit_packed_pack_and_unpack", |b| {
        b.iter(|| {
            let bytes = engine
                .pack_bit_packed_polynomial(
                    PackBitPackedPolynomialParams {
                        ring: primary_ring.clone(),
                        bit_width,
                    },
                    PackBitPackedPolynomialPayload {
                        polynomial: black_box(&primary_poly),
                    },
                )
                .expect("pack bits")
                .bytes;
            black_box(
                engine
                    .unpack_bit_packed_polynomial(
                        UnpackBitPackedPolynomialParams {
                            ring: primary_ring.clone(),
                            bit_width,
                        },
                        UnpackBitPackedPolynomialPayload {
                            bytes: black_box(&packed_bits),
                        },
                    )
                    .expect("unpack bits"),
            );
            black_box(bytes)
        });
    });
    pack_group.bench_function("secret_wrapper_pack_and_unpack", |b| {
        b.iter(|| {
            let sw = engine
                .pack_secret_polynomials(
                    PackSecretPolynomialsParams {
                        degree: CyclotomicDegree::Primary256,
                        coefficient_bound: 63,
                        material_kind: SecretMaterialKind::ProtocolWitness,
                    },
                    PackSecretPolynomialsPayload {
                        polynomials: black_box(&secret_vec),
                    },
                )
                .expect("pack secret")
                .secret_wrapper;
            black_box(
                engine
                    .unpack_secret_polynomials(
                        UnpackSecretPolynomialsParams {
                            degree: CyclotomicDegree::Primary256,
                            polynomial_count: 2,
                            coefficient_bound: 63,
                            expected_material_kind: SecretMaterialKind::ProtocolWitness,
                        },
                        UnpackSecretPolynomialsPayload {
                            secret_wrapper: black_box(&secret_wrapper),
                        },
                    )
                    .expect("unpack secret"),
            );
            black_box(sw)
        });
    });
    pack_group.finish();
}

criterion_group!(
    ntt_ring_benches,
    bench_primary256_ntt_and_c12_inner_products,
    bench_subring128_crt_norms_and_packing
);
criterion_main!(ntt_ring_benches);
