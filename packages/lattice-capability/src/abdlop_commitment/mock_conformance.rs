//! Reusable four-slot [`super::IAbdlopCommitmentCapability`] conformance runner, types, and builders verifying all
//! `7` `ABDLOP` matrix, `CompressingRegimeB`, `StatisticallyBindingRegimeA`, exact binary-decomposition norm gadget,
//! approximate-range/trace-garbage, `E84` `cSHAKE256-512` QROM Fiat–Shamir, and `FieldFrame`/secret-safety laws.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::ntt_ring::{
    CompositeCrtRingDescriptorConstructorParamsOverrides, CyclotomicDegree, E77_SET1_Q, E77_SET2_P,
    PrimeRingDescriptorConstructorParamsOverrides, SignedPolynomial,
    build_composite_crt_ring_descriptor, build_prime_ring_descriptor,
};

use super::interface::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopBindingRegime, AbdlopCommitmentError, AbdlopModulusRing,
    AbdlopModulusRingSource, AbdlopParameterSet, AbdlopRingElement,
};
use super::interface_gadget_fs::IAbdlopCommitmentCapability;
use super::mock::{
    AbdlopModulusRingConstructorParamsOverrides, AbdlopParameterSetConstructorParamsOverrides,
    AbdlopRingElementConstructorParamsOverrides, DEFAULT_ABDLOP_TEST_SEED,
    SeededAbdlopWitnessParams, build_abdlop_modulus_ring, build_abdlop_parameter_set,
    build_abdlop_ring_element, build_seeded_abdlop_witness_vector,
};

/// Persisted regression fixture replayed ahead of `SHAKE256`-seeded samples in [`run_abdlop_commitment_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopCommitmentConformanceRegressionCase {
    /// Governing validated `ABDLOP` parameter set (`CompressingRegimeB` or `StatisticallyBindingRegimeA`).
    pub abdlop: AbdlopParameterSet,
    /// Public `32`-byte matrix expansion seed.
    pub matrix_seed: [u8; ABDLOP_MATRIX_SEED_BYTES],
    /// Zeroize-on-drop `SecretWrapper` sampler seed (`32..=1024` bytes).
    pub sampler_seed: SecretWrapper,
    /// Short Ajtai witness vector `s_1 ∈ R^{m_1}`.
    pub ajtai_witness_s1: Vec<SignedPolynomial>,
    /// BDLOP message vector `m ∈ R_q^ℓ`.
    pub bdlop_message_m: Vec<AbdlopRingElement>,
}

/// Collaborator dependency slot for [`run_abdlop_commitment_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbdlopCommitmentConformanceDeps<'a, C> {
    /// Algebraic capability implementation under conformance verification.
    pub capability: &'a C,
}

/// Control parameters slot for [`run_abdlop_commitment_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AbdlopCommitmentConformanceParams {
    /// Number of deterministic `SHAKE256`-seeded samples verified per parameter set.
    pub sample_count: u32,
    /// `32`-byte deterministic `SHAKE256` seed.
    pub seed: [u8; 32],
}

/// Runtime payload of `ABDLOP` parameter sets and persisted regression cases for [`run_abdlop_commitment_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbdlopCommitmentConformancePayload {
    /// Parameter sets spanning `CompressingRegimeB` and `StatisticallyBindingRegimeA` across `Primary256` and `Subring128` (`SinglePrime` and `CompositeCrt`).
    pub parameter_sets: Vec<AbdlopParameterSet>,
    /// Persisted regression cases replayed ahead of seeded sample generation.
    pub regression_cases: Vec<AbdlopCommitmentConformanceRegressionCase>,
}

/// Success return value of [`run_abdlop_commitment_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AbdlopCommitmentConformanceSuccessReturn {
    /// Total number of persisted, boundary, and seeded law checks verified.
    pub cases_verified: usize,
}

/// Closed identifier enumerating all `7` `ABDLOP`, exact-norm, projection/trace-garbage, QROM Fiat–Shamir, and framing laws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AbdlopCommitmentConformanceCheck {
    /// Deterministic bit-for-bit public matrix replay and domain/seed separation across `(A_1, A'_2, B_1)`.
    PublicMatrixDeterminismAndDomainSeparation,
    /// `CompressingRegimeB` `Power2Round_q`, `Decompose_q`, half-open `(-m/2, m/2]` `MakeGHint_q`/`UseGHint_q`, and opening verification.
    RegimeBCompressedCommitHintAndOpeningRoundTrip,
    /// `StatisticallyBindingRegimeA` tall `d_cut = 0` commitment, `StandardRej1`/`OneTimeSignRej2` opening, and relation verification.
    RegimeAStatisticallyBindingCommitAndOpeningRoundTrip,
    /// Exact (`c_bar = 1, α_slack = 1`) binary-decomposition `L2` slack, `[G(x')]_0 = [I_i(w_i, x_i)]_0 = 0`, and wrap-free refusal (`X29`).
    ExactBinaryNormGadgetZeroSlackAndWrapFreeLifting,
    /// `Bin_1` `BimodalRej0` approximate-range projection and `2`-for-`1` `σ_{-1}`-trace garbage packing/vanishing (`E77` Lemma 4.7).
    ApproximateRangeProjectionAndTraceGarbageLaws,
    /// `E84` `512`-bit `cSHAKE256-512` ordered 4-stage QROM chaining, Lemma 2.15 exact norm, and `execution_count != 1` refusal (`CR-11`, `X31`).
    E84RoundChainedQromFiatShamirAndZeroParallelRepetition,
    /// Canonical `BS33` `FieldFrame` commitment round-trip, parameter-mismatch refusal, and secret-free diagnostic redaction (`CR-09`).
    CommitmentFieldFrameRoundTripAndSecretSafety,
}

impl AbdlopCommitmentConformanceCheck {
    /// Complete ordered array of all `7` closed [`AbdlopCommitmentConformanceCheck`] variants.
    pub const ALL: [Self; 7] = [
        Self::PublicMatrixDeterminismAndDomainSeparation,
        Self::RegimeBCompressedCommitHintAndOpeningRoundTrip,
        Self::RegimeAStatisticallyBindingCommitAndOpeningRoundTrip,
        Self::ExactBinaryNormGadgetZeroSlackAndWrapFreeLifting,
        Self::ApproximateRangeProjectionAndTraceGarbageLaws,
        Self::E84RoundChainedQromFiatShamirAndZeroParallelRepetition,
        Self::CommitmentFieldFrameRoundTripAndSecretSafety,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicMatrixDeterminismAndDomainSeparation => {
                "public_matrix_determinism_and_domain_separation"
            }
            Self::RegimeBCompressedCommitHintAndOpeningRoundTrip => {
                "regime_b_compressed_commit_hint_and_opening_round_trip"
            }
            Self::RegimeAStatisticallyBindingCommitAndOpeningRoundTrip => {
                "regime_a_statistically_binding_commit_and_opening_round_trip"
            }
            Self::ExactBinaryNormGadgetZeroSlackAndWrapFreeLifting => {
                "exact_binary_norm_gadget_zero_slack_and_wrap_free_lifting"
            }
            Self::ApproximateRangeProjectionAndTraceGarbageLaws => {
                "approximate_range_projection_and_trace_garbage_laws"
            }
            Self::E84RoundChainedQromFiatShamirAndZeroParallelRepetition => {
                "e84_round_chained_qrom_fiat_shamir_and_zero_parallel_repetition"
            }
            Self::CommitmentFieldFrameRoundTripAndSecretSafety => {
                "commitment_field_frame_round_trip_and_secret_safety"
            }
        }
    }
}

/// Typed conformance violation returned by [`run_abdlop_commitment_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbdlopCommitmentConformanceError {
    /// Capability returned an unexpected `Err(AbdlopCommitmentError)` on a valid conformance case.
    OperationFailed {
        /// Violated conformance check identifier.
        check: AbdlopCommitmentConformanceCheck,
        /// Binding regime of the failing case.
        regime: AbdlopBindingRegime,
        /// Commitment modulus ring of the failing case.
        modulus_ring: AbdlopModulusRing,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Underlying `AbdlopCommitmentError` surfaced by the capability.
        error: Box<AbdlopCommitmentError>,
    },
    /// Capability output violated the determinism, hint/opening, exact-norm, trace-garbage, QROM, or framing law under test.
    LawViolated {
        /// Violated conformance check identifier.
        check: AbdlopCommitmentConformanceCheck,
        /// Binding regime of the failing case.
        regime: AbdlopBindingRegime,
        /// Commitment modulus ring of the failing case.
        modulus_ring: AbdlopModulusRing,
        /// Regression or seeded sample index.
        sample_index: u64,
    },
    /// Capability failed to refuse an out-of-bounds, tampered, or parallel-repetition input.
    RefusalContractBroken {
        /// Violated conformance check identifier.
        check: AbdlopCommitmentConformanceCheck,
        /// Binding regime of the failing case.
        regime: AbdlopBindingRegime,
        /// Commitment modulus ring of the failing case.
        modulus_ring: AbdlopModulusRing,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Error returned by the capability, or `None` when it unexpectedly returned `Ok`.
        actual_error: Option<Box<AbdlopCommitmentError>>,
    },
}

impl Display for AbdlopCommitmentConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationFailed {
                check,
                regime,
                modulus_ring,
                sample_index,
                error,
            } => write!(
                f,
                "conformance check {} failed on ({}, {}, modulus {}, sample {}): {}",
                check.name(),
                regime.name(),
                modulus_ring.degree().name(),
                modulus_ring.modulus(),
                sample_index,
                error
            ),
            Self::LawViolated {
                check,
                regime,
                modulus_ring,
                sample_index,
            } => write!(
                f,
                "conformance check {} law violated on ({}, {}, modulus {}, sample {})",
                check.name(),
                regime.name(),
                modulus_ring.degree().name(),
                modulus_ring.modulus(),
                sample_index
            ),
            Self::RefusalContractBroken {
                check,
                regime,
                modulus_ring,
                sample_index,
                actual_error,
            } => write!(
                f,
                "conformance check {} refusal broken on ({}, {}, modulus {}, sample {}): {:?}",
                check.name(),
                regime.name(),
                modulus_ring.degree().name(),
                modulus_ring.modulus(),
                sample_index,
                actual_error
            ),
        }
    }
}

impl Error for AbdlopCommitmentConformanceError {}

/// Two-arm return type for [`run_abdlop_commitment_conformance`].
pub type AbdlopCommitmentConformanceReturn =
    Result<AbdlopCommitmentConformanceSuccessReturn, AbdlopCommitmentConformanceError>;

/// Optional field overrides for [`build_abdlop_commitment_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopCommitmentConformanceRegressionCaseOverrides {
    /// Optional replacement [`AbdlopParameterSet`].
    pub abdlop: Option<AbdlopParameterSet>,
    /// Optional replacement `matrix_seed`.
    pub matrix_seed: Option<[u8; ABDLOP_MATRIX_SEED_BYTES]>,
    /// Optional replacement `sampler_seed`.
    pub sampler_seed: Option<SecretWrapper>,
    /// Optional replacement `ajtai_witness_s1`.
    pub ajtai_witness_s1: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `bdlop_message_m`.
    pub bdlop_message_m: Option<Vec<AbdlopRingElement>>,
}

/// Builds a valid [`AbdlopCommitmentConformanceRegressionCase`].
pub fn build_abdlop_commitment_conformance_regression_case(
    overrides: AbdlopCommitmentConformanceRegressionCaseOverrides,
) -> AbdlopCommitmentConformanceRegressionCase {
    let abdlop = overrides.abdlop.unwrap_or_else(|| {
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides::default())
    });
    let degree = abdlop.modulus_ring().degree();
    let matrix_seed = overrides.matrix_seed.unwrap_or(DEFAULT_ABDLOP_TEST_SEED);
    let sampler_seed = overrides.sampler_seed.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            }),
            secret_bytes: Some(DEFAULT_ABDLOP_TEST_SEED.to_vec()),
        })
    });
    let ajtai_witness_s1 = overrides.ajtai_witness_s1.unwrap_or_else(|| {
        build_seeded_abdlop_witness_vector(SeededAbdlopWitnessParams {
            degree,
            polynomial_count: abdlop.ajtai_cols_m1(),
            max_abs_coeff: 1,
            seed: matrix_seed,
            sample_index: 0,
        })
    });
    let bdlop_message_m = overrides.bdlop_message_m.unwrap_or_else(|| {
        (0..abdlop.bdlop_rows_ell())
            .map(|_| {
                build_abdlop_ring_element(AbdlopRingElementConstructorParamsOverrides {
                    modulus_ring: Some(abdlop.modulus_ring().clone()),
                    polynomial: None,
                })
            })
            .collect()
    });
    AbdlopCommitmentConformanceRegressionCase {
        abdlop,
        matrix_seed,
        sampler_seed,
        ajtai_witness_s1,
        bdlop_message_m,
    }
}

/// Optional overrides for [`build_abdlop_commitment_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AbdlopCommitmentConformanceDepsOverrides;

/// Builds [`AbdlopCommitmentConformanceDeps`], handing borrowed generic `capability` ahead of `overrides`.
pub fn build_abdlop_commitment_conformance_deps<'a, C: IAbdlopCommitmentCapability>(
    capability: &'a C,
    _overrides: AbdlopCommitmentConformanceDepsOverrides,
) -> AbdlopCommitmentConformanceDeps<'a, C> {
    AbdlopCommitmentConformanceDeps { capability }
}

/// Optional field overrides for [`build_abdlop_commitment_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AbdlopCommitmentConformanceParamsOverrides {
    /// Optional replacement `sample_count` (`1` by default).
    pub sample_count: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`AbdlopCommitmentConformanceParams`].
pub fn build_abdlop_commitment_conformance_params(
    overrides: AbdlopCommitmentConformanceParamsOverrides,
) -> AbdlopCommitmentConformanceParams {
    AbdlopCommitmentConformanceParams {
        sample_count: overrides.sample_count.unwrap_or(1),
        seed: overrides.seed.unwrap_or(DEFAULT_ABDLOP_TEST_SEED),
    }
}

fn default_conformance_parameter_sets() -> Vec<AbdlopParameterSet> {
    let d256_single = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                modulus: Some(E77_SET1_Q),
            }),
        )),
    });
    let d256_crt = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides::default(),
            ),
        )),
    });
    let d128_single = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET1_Q),
            }),
        )),
    });
    let d128_crt = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides {
                    primary_ring: Some(build_prime_ring_descriptor(
                        PrimeRingDescriptorConstructorParamsOverrides {
                            degree: Some(CyclotomicDegree::Subring128),
                            modulus: Some(E77_SET2_P),
                        },
                    )),
                    auxiliary_ring: None,
                },
            ),
        )),
    });
    vec![
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::CompressingRegimeB),
            modulus_ring: Some(d256_single),
            ..Default::default()
        }),
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            modulus_ring: Some(d256_crt),
            ..Default::default()
        }),
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::CompressingRegimeB),
            modulus_ring: Some(d128_crt),
            ..Default::default()
        }),
        build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
            regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
            modulus_ring: Some(d128_single),
            ..Default::default()
        }),
    ]
}

fn default_conformance_regression_cases() -> Vec<AbdlopCommitmentConformanceRegressionCase> {
    let d128_single = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::SinglePrime(
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET1_Q),
            }),
        )),
    });
    let d128_crt = build_abdlop_modulus_ring(AbdlopModulusRingConstructorParamsOverrides {
        source: Some(AbdlopModulusRingSource::CompositeCrt(
            build_composite_crt_ring_descriptor(
                CompositeCrtRingDescriptorConstructorParamsOverrides {
                    primary_ring: Some(build_prime_ring_descriptor(
                        PrimeRingDescriptorConstructorParamsOverrides {
                            degree: Some(CyclotomicDegree::Subring128),
                            modulus: Some(E77_SET2_P),
                        },
                    )),
                    auxiliary_ring: None,
                },
            ),
        )),
    });
    let reg_b = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::CompressingRegimeB),
        modulus_ring: Some(d128_single),
        ..Default::default()
    });
    let reg_a = build_abdlop_parameter_set(AbdlopParameterSetConstructorParamsOverrides {
        regime: Some(AbdlopBindingRegime::StatisticallyBindingRegimeA),
        modulus_ring: Some(d128_crt),
        ..Default::default()
    });
    vec![
        build_abdlop_commitment_conformance_regression_case(
            AbdlopCommitmentConformanceRegressionCaseOverrides {
                abdlop: Some(reg_b),
                ..Default::default()
            },
        ),
        build_abdlop_commitment_conformance_regression_case(
            AbdlopCommitmentConformanceRegressionCaseOverrides {
                abdlop: Some(reg_a),
                ..Default::default()
            },
        ),
    ]
}

/// Optional field overrides for [`build_abdlop_commitment_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AbdlopCommitmentConformancePayloadOverrides {
    /// Optional replacement `parameter_sets`.
    pub parameter_sets: Option<Vec<AbdlopParameterSet>>,
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<AbdlopCommitmentConformanceRegressionCase>>,
}

/// Builds [`AbdlopCommitmentConformancePayload`] spanning `Primary256`/`Subring128`, `SinglePrime`/`CompositeCrt`, and `RegimeB`/`RegimeA`.
pub fn build_abdlop_commitment_conformance_payload(
    overrides: AbdlopCommitmentConformancePayloadOverrides,
) -> AbdlopCommitmentConformancePayload {
    AbdlopCommitmentConformancePayload {
        parameter_sets: overrides
            .parameter_sets
            .unwrap_or_else(default_conformance_parameter_sets),
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_conformance_regression_cases),
    }
}

/// Optional field overrides for [`build_abdlop_commitment_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AbdlopCommitmentConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` (`1` by default).
    pub cases_verified: Option<usize>,
}

/// Builds [`AbdlopCommitmentConformanceSuccessReturn`].
pub fn build_abdlop_commitment_conformance_success_return(
    overrides: AbdlopCommitmentConformanceSuccessReturnOverrides,
) -> AbdlopCommitmentConformanceSuccessReturn {
    AbdlopCommitmentConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Executes all `7` `ABDLOP`, exact-norm, projection/trace-garbage, `E84` QROM Fiat–Shamir, and `FieldFrame`
/// conformance laws across `payload.regression_cases` and deterministic `SHAKE256`-seeded `payload.parameter_sets`.
pub fn run_abdlop_commitment_conformance<C: IAbdlopCommitmentCapability>(
    deps: &AbdlopCommitmentConformanceDeps<'_, C>,
    params: AbdlopCommitmentConformanceParams,
    payload: AbdlopCommitmentConformancePayload,
) -> AbdlopCommitmentConformanceReturn {
    super::mock_conformance_fs_laws::verify_all_conformance_laws(deps.capability, params, &payload)
}
