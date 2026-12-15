//! Reusable `test-support` builders, `Overrides` structs, and deterministic `SHAKE256`-seeded multi-sample
//! polynomial generators for [`super`] owned value types.

#![allow(clippy::expect_used)]

use tiny_keccak::{Hasher, Shake, Xof};

use super::interface::{
    CompositeCrtRingDescriptor, CompositeCrtRingDescriptorConstructorParams, CrtRingPolynomial,
    CrtRingPolynomialConstructorParams, CyclotomicDegree, E77_SET1_Q, E77_SET2_P, E77_SET2_Q2,
    MAX_SECRET_PACKED_BOUND, NttPolynomial, PrimeRingDescriptor,
    PrimeRingDescriptorConstructorParams, QuadraticSlot, Radix2Pow18Split, RingPolynomial,
    RingPolynomialConstructorParams, SignedPolynomial, SignedPolynomialConstructorParams,
};
use super::interface_ops::{
    DecomposeRadix2Pow18Params, DecomposeRadix2Pow18Payload, LatticeRingEngine,
    LatticeRingEngineConstructorParams, NttForwardParams, NttForwardPayload,
};
use super::interface_packing::ILatticeRingCapability;

/// Default `32`-byte deterministic seed for `SHAKE256`-seeded test-support polynomial generators.
pub const DEFAULT_LATTICE_RING_TEST_SEED: [u8; 32] = [
    0x43, 0x68, 0x61, 0x69, 0x6E, 0x54, 0x6F, 0x72, 0x72, 0x65, 0x6E, 0x74, 0x4C, 0x61, 0x74, 0x74,
    0x69, 0x63, 0x65, 0x52, 0x69, 0x6E, 0x67, 0x53, 0x65, 0x65, 0x64, 0x56, 0x31, 0x00, 0x01, 0x02,
];

/// Optional field overrides for [`build_prime_ring_descriptor_constructor_params`] and [`build_prime_ring_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PrimeRingDescriptorConstructorParamsOverrides {
    /// Optional replacement [`CyclotomicDegree`] (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement prime modulus (`E77_SET1_Q` by default).
    pub modulus: Option<u64>,
}

/// Builds valid [`PrimeRingDescriptorConstructorParams`] (`Primary256`, `E77_SET1_Q` by default).
pub fn build_prime_ring_descriptor_constructor_params(
    overrides: PrimeRingDescriptorConstructorParamsOverrides,
) -> PrimeRingDescriptorConstructorParams {
    PrimeRingDescriptorConstructorParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        modulus: overrides.modulus.unwrap_or(E77_SET1_Q),
    }
}

/// Builds a real validated [`PrimeRingDescriptor`] via [`PrimeRingDescriptor::try_new`].
pub fn build_prime_ring_descriptor(
    overrides: PrimeRingDescriptorConstructorParamsOverrides,
) -> PrimeRingDescriptor {
    PrimeRingDescriptor::try_new(build_prime_ring_descriptor_constructor_params(overrides))
        .expect("built PrimeRingDescriptorConstructorParams satisfy prime modulus invariants")
}

/// Optional field overrides for [`build_composite_crt_ring_descriptor_constructor_params`] and
/// [`build_composite_crt_ring_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompositeCrtRingDescriptorConstructorParamsOverrides {
    /// Optional replacement primary `FiveModEight` factor ring (`E77_SET2_P` by default).
    pub primary_ring: Option<PrimeRingDescriptor>,
    /// Optional replacement auxiliary `FiveModEight` factor ring (`E77_SET2_Q2` by default).
    pub auxiliary_ring: Option<PrimeRingDescriptor>,
}

/// Builds valid [`CompositeCrtRingDescriptorConstructorParams`] (`(E77_SET2_P, E77_SET2_Q2)` by default).
pub fn build_composite_crt_ring_descriptor_constructor_params(
    overrides: CompositeCrtRingDescriptorConstructorParamsOverrides,
) -> CompositeCrtRingDescriptorConstructorParams {
    let degree = overrides
        .primary_ring
        .as_ref()
        .map(PrimeRingDescriptor::degree)
        .or_else(|| {
            overrides
                .auxiliary_ring
                .as_ref()
                .map(PrimeRingDescriptor::degree)
        })
        .unwrap_or(CyclotomicDegree::Primary256);
    let primary_ring = overrides.primary_ring.unwrap_or_else(|| {
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(degree),
            modulus: Some(E77_SET2_P),
        })
    });
    let auxiliary_ring = overrides.auxiliary_ring.unwrap_or_else(|| {
        let default_aux = if primary_ring.modulus() == E77_SET2_Q2 {
            E77_SET2_P
        } else {
            E77_SET2_Q2
        };
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(primary_ring.degree()),
            modulus: Some(default_aux),
        })
    });
    CompositeCrtRingDescriptorConstructorParams {
        primary_ring,
        auxiliary_ring,
    }
}

/// Builds a real validated [`CompositeCrtRingDescriptor`] via [`CompositeCrtRingDescriptor::try_new`].
pub fn build_composite_crt_ring_descriptor(
    overrides: CompositeCrtRingDescriptorConstructorParamsOverrides,
) -> CompositeCrtRingDescriptor {
    CompositeCrtRingDescriptor::try_new(build_composite_crt_ring_descriptor_constructor_params(
        overrides,
    ))
    .expect("built CompositeCrtRingDescriptorConstructorParams satisfy FiveModEight CRT invariants")
}

/// Optional field overrides for [`build_ring_polynomial_constructor_params`] and [`build_ring_polynomial`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RingPolynomialConstructorParamsOverrides {
    /// Optional replacement [`PrimeRingDescriptor`].
    pub ring: Option<PrimeRingDescriptor>,
    /// Optional replacement canonical residue vector.
    pub coefficients: Option<Vec<u64>>,
}

/// Builds valid [`RingPolynomialConstructorParams`] matching `ring.degree()` and `< ring.modulus()`.
pub fn build_ring_polynomial_constructor_params(
    overrides: RingPolynomialConstructorParamsOverrides,
) -> RingPolynomialConstructorParams {
    let ring = overrides.ring.unwrap_or_else(|| {
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
    });
    let coefficients = overrides.coefficients.unwrap_or_else(|| {
        let modulus = ring.modulus();
        (0..ring.degree().degree())
            .map(|idx| {
                u64::try_from(idx.saturating_add(1))
                    .expect("degree fits in u64")
                    .checked_rem(modulus)
                    .expect("modulus >= 5")
            })
            .collect()
    });
    RingPolynomialConstructorParams { ring, coefficients }
}

/// Builds a real validated [`RingPolynomial`] via [`RingPolynomial::try_new`].
pub fn build_ring_polynomial(
    overrides: RingPolynomialConstructorParamsOverrides,
) -> RingPolynomial {
    RingPolynomial::try_new(build_ring_polynomial_constructor_params(overrides))
        .expect("built RingPolynomialConstructorParams satisfy canonical residue bounds")
}

/// Optional field overrides for [`build_signed_polynomial_constructor_params`] and [`build_signed_polynomial`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedPolynomialConstructorParamsOverrides {
    /// Optional replacement [`CyclotomicDegree`] (`Primary256` by default).
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement signed coefficient vector.
    pub coefficients: Option<Vec<i64>>,
}

/// Builds valid [`SignedPolynomialConstructorParams`] bounded away from `i64::MIN`.
pub fn build_signed_polynomial_constructor_params(
    overrides: SignedPolynomialConstructorParamsOverrides,
) -> SignedPolynomialConstructorParams {
    let degree = overrides.degree.unwrap_or(CyclotomicDegree::Primary256);
    let coefficients = overrides.coefficients.unwrap_or_else(|| {
        (0..degree.degree())
            .map(|idx| {
                let rem7 = idx.checked_rem(7).unwrap_or(0);
                let mag =
                    i64::try_from(rem7.saturating_add(1)).expect("bounded magnitude fits in i64");
                if idx.checked_rem(2) == Some(0) {
                    mag
                } else {
                    mag.saturating_neg()
                }
            })
            .collect()
    });
    SignedPolynomialConstructorParams {
        degree,
        coefficients,
    }
}

/// Builds a real validated [`SignedPolynomial`] via [`SignedPolynomial::try_new`].
pub fn build_signed_polynomial(
    overrides: SignedPolynomialConstructorParamsOverrides,
) -> SignedPolynomial {
    SignedPolynomial::try_new(build_signed_polynomial_constructor_params(overrides))
        .expect("built SignedPolynomialConstructorParams exclude i64::MIN")
}

/// Optional field overrides for [`build_quadratic_slot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuadraticSlotOverrides {
    /// Optional replacement `c0`.
    pub c0: Option<u64>,
    /// Optional replacement `c1`.
    pub c1: Option<u64>,
}

/// Builds a valid [`QuadraticSlot`].
pub fn build_quadratic_slot(overrides: QuadraticSlotOverrides) -> QuadraticSlot {
    QuadraticSlot {
        c0: overrides.c0.unwrap_or(1),
        c1: overrides.c1.unwrap_or(2),
    }
}

/// Optional field overrides for [`build_ntt_polynomial`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NttPolynomialOverrides {
    /// Optional replacement [`PrimeRingDescriptor`].
    pub ring: Option<PrimeRingDescriptor>,
    /// Optional replacement source [`RingPolynomial`] transformed through `ntt_forward`.
    pub polynomial: Option<RingPolynomial>,
}

/// Builds a real [`NttPolynomial`] via [`LatticeRingEngine::ntt_forward`].
pub fn build_ntt_polynomial(overrides: NttPolynomialOverrides) -> NttPolynomial {
    let polynomial = match (overrides.ring, overrides.polynomial) {
        (_, Some(poly)) => poly,
        (Some(ring), None) => build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
            ring: Some(ring),
            coefficients: None,
        }),
        (None, None) => build_ring_polynomial(RingPolynomialConstructorParamsOverrides::default()),
    };
    let ring = polynomial.ring().clone();
    let engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    engine
        .ntt_forward(
            NttForwardParams { ring },
            NttForwardPayload {
                polynomial: &polynomial,
            },
        )
        .expect("valid RingPolynomial transforms into NttPolynomial")
        .ntt_polynomial
}

/// Optional field overrides for [`build_crt_ring_polynomial_constructor_params`] and [`build_crt_ring_polynomial`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtRingPolynomialConstructorParamsOverrides {
    /// Optional replacement [`CompositeCrtRingDescriptor`].
    pub crt_ring: Option<CompositeCrtRingDescriptor>,
    /// Optional replacement primary [`RingPolynomial`].
    pub primary: Option<RingPolynomial>,
    /// Optional replacement auxiliary [`RingPolynomial`].
    pub auxiliary: Option<RingPolynomial>,
}

/// Builds valid [`CrtRingPolynomialConstructorParams`] aligned with `crt_ring`.
pub fn build_crt_ring_polynomial_constructor_params(
    overrides: CrtRingPolynomialConstructorParamsOverrides,
) -> CrtRingPolynomialConstructorParams {
    let crt_ring = overrides.crt_ring.unwrap_or_else(|| {
        build_composite_crt_ring_descriptor(
            CompositeCrtRingDescriptorConstructorParamsOverrides::default(),
        )
    });
    let primary = overrides.primary.unwrap_or_else(|| {
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
            ring: Some(crt_ring.primary_ring().clone()),
            coefficients: None,
        })
    });
    let auxiliary = overrides.auxiliary.unwrap_or_else(|| {
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
            ring: Some(crt_ring.auxiliary_ring().clone()),
            coefficients: None,
        })
    });
    CrtRingPolynomialConstructorParams {
        crt_ring,
        primary,
        auxiliary,
    }
}

/// Builds a real validated [`CrtRingPolynomial`] via [`CrtRingPolynomial::try_new`].
pub fn build_crt_ring_polynomial(
    overrides: CrtRingPolynomialConstructorParamsOverrides,
) -> CrtRingPolynomial {
    CrtRingPolynomial::try_new(build_crt_ring_polynomial_constructor_params(overrides))
        .expect("built CrtRingPolynomialConstructorParams align with CompositeCrtRingDescriptor")
}

/// Optional field overrides for [`build_radix_2_pow_18_split`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Radix2Pow18SplitOverrides {
    /// Optional replacement `target_ring` (`Subring128`, `E77_SET1_Q` by default).
    pub target_ring: Option<PrimeRingDescriptor>,
    /// Optional replacement balanced `signed_limbs`.
    pub signed_limbs: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `ring_limbs`.
    pub ring_limbs: Option<Vec<RingPolynomial>>,
}

/// Builds a valid [`Radix2Pow18Split`] via [`LatticeRingEngine::decompose_radix_2_18`] defaults.
pub fn build_radix_2_pow_18_split(overrides: Radix2Pow18SplitOverrides) -> Radix2Pow18Split {
    let target_ring = overrides.target_ring.unwrap_or_else(|| {
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(E77_SET1_Q),
        })
    });
    let source = build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
        degree: Some(target_ring.degree()),
        coefficients: None,
    });
    let engine = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
    let default_split = engine
        .decompose_radix_2_18(
            DecomposeRadix2Pow18Params {
                target_ring: target_ring.clone(),
                limb_count: 3,
            },
            DecomposeRadix2Pow18Payload {
                polynomial: &source,
            },
        )
        .expect("default signed polynomial decomposes across 3 radix-2^18 limbs")
        .split;
    Radix2Pow18Split {
        target_ring,
        signed_limbs: overrides.signed_limbs.unwrap_or(default_split.signed_limbs),
        ring_limbs: overrides.ring_limbs.unwrap_or(default_split.ring_limbs),
    }
}

/// Parameters for [`build_seeded_ring_polynomial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeededRingPolynomialParams {
    /// Target validated [`PrimeRingDescriptor`].
    pub ring: PrimeRingDescriptor,
    /// Deterministic `32`-byte `SHAKE256` seed.
    pub seed: [u8; 32],
    /// Monotonic sample index domain-separating multi-sample draws.
    pub sample_index: u64,
}

/// Optional field overrides for [`build_seeded_ring_polynomial_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeededRingPolynomialParamsOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `sample_index`.
    pub sample_index: Option<u64>,
}

/// Builds valid [`SeededRingPolynomialParams`].
pub fn build_seeded_ring_polynomial_params(
    overrides: SeededRingPolynomialParamsOverrides,
) -> SeededRingPolynomialParams {
    SeededRingPolynomialParams {
        ring: overrides.ring.unwrap_or_else(|| {
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
        }),
        seed: overrides.seed.unwrap_or(DEFAULT_LATTICE_RING_TEST_SEED),
        sample_index: overrides.sample_index.unwrap_or(0),
    }
}

/// Builds a deterministic uniform [`RingPolynomial`] sampled from `tiny_keccak::Shake::v256` via rejection sampling.
pub fn build_seeded_ring_polynomial(params: SeededRingPolynomialParams) -> RingPolynomial {
    let modulus = params.ring.modulus();
    let degree_len = params.ring.degree().degree();
    let mask = if modulus.is_power_of_two() {
        modulus.saturating_sub(1)
    } else {
        let bits = u64::BITS.saturating_sub(modulus.leading_zeros());
        1_u64.wrapping_shl(bits).saturating_sub(1)
    };

    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.ntt_ring.seeded_ring.v1");
    shake.update(params.ring.degree().name().as_bytes());
    shake.update(&modulus.to_le_bytes());
    shake.update(&params.seed);
    shake.update(&params.sample_index.to_le_bytes());

    let mut coefficients = Vec::with_capacity(degree_len);
    let mut word_bytes = [0_u8; 8];
    while coefficients.len() < degree_len {
        shake.squeeze(&mut word_bytes);
        let candidate = u64::from_le_bytes(word_bytes) & mask;
        if candidate < modulus {
            coefficients.push(candidate);
        }
    }
    RingPolynomial::try_new(RingPolynomialConstructorParams {
        ring: params.ring,
        coefficients,
    })
    .expect("rejection-sampled SHAKE256 residues lie strictly below ring.modulus()")
}

/// Parameters for [`build_seeded_signed_polynomial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeededSignedPolynomialParams {
    /// Target [`CyclotomicDegree`].
    pub degree: CyclotomicDegree,
    /// Inclusive magnitude bound `B <= MAX_SECRET_PACKED_BOUND` (`coefficients ∈ [-B, B]`).
    pub coefficient_bound: u64,
    /// Deterministic `32`-byte `SHAKE256` seed.
    pub seed: [u8; 32],
    /// Monotonic sample index domain-separating multi-sample draws.
    pub sample_index: u64,
}

/// Optional field overrides for [`build_seeded_signed_polynomial_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SeededSignedPolynomialParamsOverrides {
    /// Optional replacement `degree`.
    pub degree: Option<CyclotomicDegree>,
    /// Optional replacement `coefficient_bound` (`1024` by default).
    pub coefficient_bound: Option<u64>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `sample_index`.
    pub sample_index: Option<u64>,
}

/// Builds valid [`SeededSignedPolynomialParams`].
pub fn build_seeded_signed_polynomial_params(
    overrides: SeededSignedPolynomialParamsOverrides,
) -> SeededSignedPolynomialParams {
    SeededSignedPolynomialParams {
        degree: overrides.degree.unwrap_or(CyclotomicDegree::Primary256),
        coefficient_bound: overrides.coefficient_bound.unwrap_or(1_024),
        seed: overrides.seed.unwrap_or(DEFAULT_LATTICE_RING_TEST_SEED),
        sample_index: overrides.sample_index.unwrap_or(0),
    }
}

/// Builds a deterministic uniform [`SignedPolynomial`] over `[-B, B]` sampled from `tiny_keccak::Shake::v256`.
pub fn build_seeded_signed_polynomial(params: SeededSignedPolynomialParams) -> SignedPolynomial {
    let bound = params.coefficient_bound.min(MAX_SECRET_PACKED_BOUND);
    let span = bound
        .checked_mul(2)
        .and_then(|v| v.checked_add(1))
        .expect("2 * bound + 1 fits in u64");
    let mask = if span <= 1 {
        0_u64
    } else {
        let bits = u64::BITS.saturating_sub(span.saturating_sub(1).leading_zeros());
        if bits >= u64::BITS {
            u64::MAX
        } else {
            1_u64.wrapping_shl(bits).saturating_sub(1)
        }
    };

    let mut shake = Shake::v256();
    shake.update(b"chaintorrent.lattice_capability.ntt_ring.seeded_signed.v1");
    shake.update(params.degree.name().as_bytes());
    shake.update(&bound.to_le_bytes());
    shake.update(&params.seed);
    shake.update(&params.sample_index.to_le_bytes());

    let degree_len = params.degree.degree();
    let mut coefficients = Vec::with_capacity(degree_len);
    let mut word_bytes = [0_u8; 8];
    while coefficients.len() < degree_len {
        shake.squeeze(&mut word_bytes);
        let candidate = u64::from_le_bytes(word_bytes) & mask;
        if candidate < span {
            let signed_val = i128::from(candidate).wrapping_sub(i128::from(bound));
            coefficients.push(i64::try_from(signed_val).expect("[-B, B] fits in i64"));
        }
    }
    SignedPolynomial::try_new(SignedPolynomialConstructorParams {
        degree: params.degree,
        coefficients,
    })
    .expect("rejection-sampled SHAKE256 signed coefficients exclude i64::MIN")
}
