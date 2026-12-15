//! Reusable four-slot [`super::ILatticeRingCapability`] conformance runner verifying all `13` algebraic, NTT, CRT,
//! subring, radix-`2^{18}`, norm, and public/secret packing laws across persisted regressions and `SHAKE256`-seeded
//! samples.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    C12_CAT3_CS_P, C12_CAT3_STAT_P, C12_CAT5_CS_P, C12_CAT5_STAT_P, CT_MLWE_CAT3_NTT_P,
    CT_MLWE_CAT5_NTT_P, CyclotomicDegree, E77_SET1_Q, E77_SET2_P, E77_SET2_Q2, LatticeRingError,
    PrimeRingDescriptor, RingPolynomial, RingPolynomialConstructorParams, SignedPolynomial,
    SignedPolynomialConstructorParams,
};
use super::interface_packing::ILatticeRingCapability;
use super::mock::{
    DEFAULT_LATTICE_RING_TEST_SEED, PrimeRingDescriptorConstructorParamsOverrides,
    RingPolynomialConstructorParamsOverrides, SeededRingPolynomialParams,
    SeededSignedPolynomialParams, SignedPolynomialConstructorParamsOverrides,
    build_prime_ring_descriptor, build_ring_polynomial, build_seeded_ring_polynomial,
    build_seeded_signed_polynomial, build_signed_polynomial,
};

/// Persisted algebraic regression fixture replayed ahead of `SHAKE256`-seeded samples in [`run_lattice_ring_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatticeRingConformanceRegressionCase {
    /// Validated prime ring descriptor for the regression fixture.
    pub ring: PrimeRingDescriptor,
    /// First `R_p` operand polynomial.
    pub lhs: RingPolynomial,
    /// Second `R_p` operand polynomial.
    pub rhs: RingPolynomial,
    /// Small-norm `SignedPolynomial` matching `ring.degree()`.
    pub signed_sample: SignedPolynomial,
}

/// Collaborator dependency slot for [`run_lattice_ring_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatticeRingConformanceDeps<'a, C> {
    /// Algebraic capability implementation under conformance verification.
    pub capability: &'a C,
}

/// Control parameters slot for [`run_lattice_ring_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LatticeRingConformanceParams {
    /// Number of deterministic `SHAKE256`-seeded samples verified per parameter ring.
    pub sample_count: u32,
    /// `32`-byte deterministic `SHAKE256` seed.
    pub seed: [u8; 32],
}

/// Runtime payload of parameter rings and persisted regression cases for [`run_lattice_ring_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatticeRingConformancePayload {
    /// Parameter-table `FiveModEight` and `IncompleteNttNative` rings across `Primary256` and `Subring128`.
    pub rings: Vec<PrimeRingDescriptor>,
    /// Persisted regression cases replayed ahead of seeded sample generation.
    pub regression_cases: Vec<LatticeRingConformanceRegressionCase>,
}

/// Success return value of [`run_lattice_ring_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LatticeRingConformanceSuccessReturn {
    /// Total number of persisted, boundary, and seeded law checks verified.
    pub cases_verified: usize,
}

/// Closed identifier enumerating all `13` algebraic, NTT, CRT, subring, radix-`2^{18}`, norm, and packing laws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LatticeRingConformanceCheck {
    /// Additive commutativity, zero identity, additive inverse, and `a - b == a + (-b)` in `R_p`.
    AdditiveAbelianGroupIdentities,
    /// Multiplicative commutativity and distributivity `a * (b + c) == a * b + a * c` in `R_p`.
    DistributiveRingMultiplication,
    /// `ntt_inverse(ntt_forward(a)) == a` and NTT convolution isomorphism against `signed_negacyclic_mul`.
    NttRoundTripAndConvolutionIsomorphism,
    /// `ntt_inverse(ntt_inner_product(a_hat, b_hat))` matches `∑_j multiply_polynomials(a_j, b_j)`.
    NttInnerProductEquivalence,
    /// `σ_{-1}(σ_{-1}(a)) == a` and `σ_{-1}(a * b) == σ_{-1}(a) * σ_{-1}(b)`.
    ConjugationAutomorphismInvolution,
    /// `embed_signed(center_lift(a)) == a` and centered bounds `[-(p - 1)/2, (p - 1)/2]`.
    CenterLiftAndSignedEmbeddingRoundTrip,
    /// Composite CRT `(p, q_2)` Garner reconstruction matches exact `signed_negacyclic_mul`.
    CrtGarnerReconstructionExactness,
    /// `Primary256 ↔ Subring128` split/join round trip and exact `‖·‖_∞` and `‖·‖_2^2` isometry.
    SubringIsometricSplitJoin,
    /// Balanced radix-`2^{18}` `[-131_072, 131_071]` bijective split/recombine and non-canonical digit refusal.
    Radix2Pow18BijectiveSplitRecombine,
    /// Exact integer `‖·‖_∞`, `‖·‖_2^2`, threshold acceptance/refusal, and `u128` squared-norm overflow detection.
    NormBoundsAndOverflowDetection,
    /// `BS33` `LittleEndianU64Coeffs` round trip and unaligned/out-of-modulus/count refusals.
    U64LeCanonicalPackingAndRefusals,
    /// Unsigned and signed exact-byte-aligned bit-packing round trips and out-of-range refusals.
    BitPackingRoundTripAndRefusals,
    /// Constant-time zeroizing `SecretWrapper` packing/unpacking round trip and material-kind/bound refusals.
    SecretWrapperPackingZeroizingRoundTrip,
}

impl LatticeRingConformanceCheck {
    /// Complete ordered array of all `13` closed [`LatticeRingConformanceCheck`] variants.
    pub const ALL: [Self; 13] = [
        Self::AdditiveAbelianGroupIdentities,
        Self::DistributiveRingMultiplication,
        Self::NttRoundTripAndConvolutionIsomorphism,
        Self::NttInnerProductEquivalence,
        Self::ConjugationAutomorphismInvolution,
        Self::CenterLiftAndSignedEmbeddingRoundTrip,
        Self::CrtGarnerReconstructionExactness,
        Self::SubringIsometricSplitJoin,
        Self::Radix2Pow18BijectiveSplitRecombine,
        Self::NormBoundsAndOverflowDetection,
        Self::U64LeCanonicalPackingAndRefusals,
        Self::BitPackingRoundTripAndRefusals,
        Self::SecretWrapperPackingZeroizingRoundTrip,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdditiveAbelianGroupIdentities => "additive_abelian_group_identities",
            Self::DistributiveRingMultiplication => "distributive_ring_multiplication",
            Self::NttRoundTripAndConvolutionIsomorphism => {
                "ntt_round_trip_and_convolution_isomorphism"
            }
            Self::NttInnerProductEquivalence => "ntt_inner_product_equivalence",
            Self::ConjugationAutomorphismInvolution => "conjugation_automorphism_involution",
            Self::CenterLiftAndSignedEmbeddingRoundTrip => {
                "center_lift_and_signed_embedding_round_trip"
            }
            Self::CrtGarnerReconstructionExactness => "crt_garner_reconstruction_exactness",
            Self::SubringIsometricSplitJoin => "subring_isometric_split_join",
            Self::Radix2Pow18BijectiveSplitRecombine => "radix_2_pow_18_bijective_split_recombine",
            Self::NormBoundsAndOverflowDetection => "norm_bounds_and_overflow_detection",
            Self::U64LeCanonicalPackingAndRefusals => "u64le_canonical_packing_and_refusals",
            Self::BitPackingRoundTripAndRefusals => "bit_packing_round_trip_and_refusals",
            Self::SecretWrapperPackingZeroizingRoundTrip => {
                "secret_wrapper_packing_zeroizing_round_trip"
            }
        }
    }
}

/// Typed conformance violation returned by [`run_lattice_ring_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LatticeRingConformanceError {
    /// Capability returned an unexpected `Err(LatticeRingError)` on a valid conformance case.
    OperationFailed {
        /// Violated conformance check identifier.
        check: LatticeRingConformanceCheck,
        /// Cyclotomic degree of the failing ring case.
        degree: CyclotomicDegree,
        /// Prime modulus of the failing ring case.
        modulus: u64,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Underlying `LatticeRingError` surfaced by the capability.
        error: LatticeRingError,
    },
    /// Capability output violated the algebraic, norm, or round-trip law under test.
    AlgebraicIdentityMismatch {
        /// Violated conformance check identifier.
        check: LatticeRingConformanceCheck,
        /// Cyclotomic degree of the failing ring case.
        degree: CyclotomicDegree,
        /// Prime modulus of the failing ring case.
        modulus: u64,
        /// Regression or seeded sample index.
        sample_index: u64,
    },
    /// Capability failed to refuse a malformed or out-of-bounds conformance input.
    RefusalContractBroken {
        /// Violated conformance check identifier.
        check: LatticeRingConformanceCheck,
        /// Cyclotomic degree of the failing ring case.
        degree: CyclotomicDegree,
        /// Prime modulus of the failing ring case.
        modulus: u64,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Error returned by the capability, or `None` when it unexpectedly returned `Ok`.
        actual_error: Option<LatticeRingError>,
    },
}

impl Display for LatticeRingConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationFailed {
                check,
                degree,
                modulus,
                sample_index,
                error,
            } => write!(
                f,
                "conformance check {} failed on ({}, modulus {}, sample {}): {}",
                check.name(),
                degree.name(),
                modulus,
                sample_index,
                error
            ),
            Self::AlgebraicIdentityMismatch {
                check,
                degree,
                modulus,
                sample_index,
            } => write!(
                f,
                "conformance check {} identity mismatch on ({}, modulus {}, sample {})",
                check.name(),
                degree.name(),
                modulus,
                sample_index
            ),
            Self::RefusalContractBroken {
                check,
                degree,
                modulus,
                sample_index,
                actual_error,
            } => write!(
                f,
                "conformance check {} refusal broken on ({}, modulus {}, sample {}): {:?}",
                check.name(),
                degree.name(),
                modulus,
                sample_index,
                actual_error
            ),
        }
    }
}

impl Error for LatticeRingConformanceError {}

/// Two-arm return type for [`run_lattice_ring_conformance`].
pub type LatticeRingConformanceReturn =
    Result<LatticeRingConformanceSuccessReturn, LatticeRingConformanceError>;

/// Optional overrides for [`build_lattice_ring_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LatticeRingConformanceRegressionCaseOverrides {
    /// Optional replacement `ring`.
    pub ring: Option<PrimeRingDescriptor>,
    /// Optional replacement `lhs`.
    pub lhs: Option<RingPolynomial>,
    /// Optional replacement `rhs`.
    pub rhs: Option<RingPolynomial>,
    /// Optional replacement `signed_sample`.
    pub signed_sample: Option<SignedPolynomial>,
}

/// Builds [`LatticeRingConformanceRegressionCase`].
pub fn build_lattice_ring_conformance_regression_case(
    overrides: LatticeRingConformanceRegressionCaseOverrides,
) -> LatticeRingConformanceRegressionCase {
    let ring = overrides.ring.unwrap_or_else(|| {
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides::default())
    });
    let degree = ring.degree();
    let lhs = overrides.lhs.unwrap_or_else(|| {
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
            ring: Some(ring.clone()),
            coefficients: None,
        })
    });
    let rhs = overrides.rhs.unwrap_or_else(|| {
        let modulus = ring.modulus();
        let max_res = modulus.saturating_sub(1);
        let coeffs = (0..degree.degree())
            .map(|idx| {
                let rem = u64::try_from(idx)
                    .expect("idx fits u64")
                    .checked_rem(modulus)
                    .unwrap_or(0);
                max_res.saturating_sub(rem)
            })
            .collect();
        build_ring_polynomial(RingPolynomialConstructorParamsOverrides {
            ring: Some(ring.clone()),
            coefficients: Some(coeffs),
        })
    });
    let signed_sample = overrides.signed_sample.unwrap_or_else(|| {
        build_signed_polynomial(SignedPolynomialConstructorParamsOverrides {
            degree: Some(degree),
            coefficients: None,
        })
    });
    LatticeRingConformanceRegressionCase {
        ring,
        lhs,
        rhs,
        signed_sample,
    }
}

/// Optional overrides for [`build_lattice_ring_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LatticeRingConformanceDepsOverrides;

/// Builds [`LatticeRingConformanceDeps`], taking borrowed `capability` ahead of `overrides`.
pub fn build_lattice_ring_conformance_deps<'a, C: ILatticeRingCapability>(
    capability: &'a C,
    _overrides: LatticeRingConformanceDepsOverrides,
) -> LatticeRingConformanceDeps<'a, C> {
    LatticeRingConformanceDeps { capability }
}

/// Optional overrides for [`build_lattice_ring_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LatticeRingConformanceParamsOverrides {
    /// Optional replacement `sample_count` (`2` by default).
    pub sample_count: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`LatticeRingConformanceParams`].
pub fn build_lattice_ring_conformance_params(
    overrides: LatticeRingConformanceParamsOverrides,
) -> LatticeRingConformanceParams {
    LatticeRingConformanceParams {
        sample_count: overrides.sample_count.unwrap_or(2),
        seed: overrides.seed.unwrap_or(DEFAULT_LATTICE_RING_TEST_SEED),
    }
}

fn default_parameter_table_rings() -> Vec<PrimeRingDescriptor> {
    let primes = [
        E77_SET1_Q,
        E77_SET2_P,
        E77_SET2_Q2,
        C12_CAT3_STAT_P,
        C12_CAT3_CS_P,
        C12_CAT5_STAT_P,
        C12_CAT5_CS_P,
        CT_MLWE_CAT3_NTT_P,
        CT_MLWE_CAT5_NTT_P,
    ];
    let mut rings = Vec::with_capacity(primes.len().saturating_mul(2));
    for degree in CyclotomicDegree::ALL {
        for modulus in primes {
            rings.push(build_prime_ring_descriptor(
                PrimeRingDescriptorConstructorParamsOverrides {
                    degree: Some(degree),
                    modulus: Some(modulus),
                },
            ));
        }
    }
    rings
}

fn default_regression_cases() -> Vec<LatticeRingConformanceRegressionCase> {
    let primary_five_mod_eight =
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Primary256),
            modulus: Some(E77_SET1_Q),
        });
    let subring_ntt_native =
        build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
            degree: Some(CyclotomicDegree::Subring128),
            modulus: Some(CT_MLWE_CAT3_NTT_P),
        });
    vec![
        build_lattice_ring_conformance_regression_case(
            LatticeRingConformanceRegressionCaseOverrides {
                ring: Some(primary_five_mod_eight),
                ..Default::default()
            },
        ),
        build_lattice_ring_conformance_regression_case(
            LatticeRingConformanceRegressionCaseOverrides {
                ring: Some(subring_ntt_native),
                ..Default::default()
            },
        ),
    ]
}

/// Optional overrides for [`build_lattice_ring_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LatticeRingConformancePayloadOverrides {
    /// Optional replacement `rings`.
    pub rings: Option<Vec<PrimeRingDescriptor>>,
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<LatticeRingConformanceRegressionCase>>,
}

/// Builds [`LatticeRingConformancePayload`] across all `E77`/`E93`/`E94` parameter primes and degrees.
pub fn build_lattice_ring_conformance_payload(
    overrides: LatticeRingConformancePayloadOverrides,
) -> LatticeRingConformancePayload {
    LatticeRingConformancePayload {
        rings: overrides
            .rings
            .unwrap_or_else(default_parameter_table_rings),
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_regression_cases),
    }
}

/// Optional overrides for [`build_lattice_ring_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LatticeRingConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`LatticeRingConformanceSuccessReturn`].
pub fn build_lattice_ring_conformance_success_return(
    overrides: LatticeRingConformanceSuccessReturnOverrides,
) -> LatticeRingConformanceSuccessReturn {
    LatticeRingConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(13),
    }
}

/// Reusable four-slot conformance runner verifying all `13` [`LatticeRingConformanceCheck`] laws across persisted
/// regression cases, boundary extremes, and deterministic `SHAKE256`-seeded samples.
pub fn run_lattice_ring_conformance<C: ILatticeRingCapability>(
    deps: &LatticeRingConformanceDeps<'_, C>,
    params: LatticeRingConformanceParams,
    payload: LatticeRingConformancePayload,
) -> LatticeRingConformanceReturn {
    let mut cases_verified: usize = 0;

    for (idx, regression) in payload.regression_cases.iter().enumerate() {
        let sample_index = u64::try_from(idx).expect("regression index fits u64");
        super::mock_conformance_laws::verify_ring_sample_laws(
            deps.capability,
            &regression.ring,
            &regression.lhs,
            &regression.rhs,
            &regression.signed_sample,
            sample_index,
        )?;
        cases_verified = cases_verified.saturating_add(1);
    }

    for ring in &payload.rings {
        let degree = ring.degree();
        let modulus = ring.modulus();
        let zero_poly = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: ring.clone(),
            coefficients: vec![0_u64; degree.degree()],
        })
        .expect("zero residues valid");
        let max_poly = RingPolynomial::try_new(RingPolynomialConstructorParams {
            ring: ring.clone(),
            coefficients: vec![modulus.saturating_sub(1); degree.degree()],
        })
        .expect("modulus - 1 residues valid");
        let boundary_signed = SignedPolynomial::try_new(SignedPolynomialConstructorParams {
            degree,
            coefficients: vec![7_i64; degree.degree()],
        })
        .expect("bounded signed valid");
        super::mock_conformance_laws::verify_ring_sample_laws(
            deps.capability,
            ring,
            &zero_poly,
            &max_poly,
            &boundary_signed,
            0,
        )?;
        super::mock_conformance_laws::verify_structural_and_packing_laws(
            deps.capability,
            ring,
            &max_poly,
            &boundary_signed,
            0,
        )?;
        cases_verified = cases_verified.saturating_add(2);

        for sample in 0..params.sample_count {
            let base_idx = u64::from(sample).saturating_mul(2).saturating_add(1);
            let lhs = build_seeded_ring_polynomial(SeededRingPolynomialParams {
                ring: ring.clone(),
                seed: params.seed,
                sample_index: base_idx,
            });
            let rhs = build_seeded_ring_polynomial(SeededRingPolynomialParams {
                ring: ring.clone(),
                seed: params.seed,
                sample_index: base_idx.saturating_add(1),
            });
            let signed_sample = build_seeded_signed_polynomial(SeededSignedPolynomialParams {
                degree,
                coefficient_bound: 63,
                seed: params.seed,
                sample_index: base_idx,
            });
            super::mock_conformance_laws::verify_ring_sample_laws(
                deps.capability,
                ring,
                &lhs,
                &rhs,
                &signed_sample,
                base_idx,
            )?;
            super::mock_conformance_laws::verify_structural_and_packing_laws(
                deps.capability,
                ring,
                &lhs,
                &signed_sample,
                base_idx,
            )?;
            cases_verified = cases_verified.saturating_add(2);
        }
    }

    Ok(LatticeRingConformanceSuccessReturn { cases_verified })
}
