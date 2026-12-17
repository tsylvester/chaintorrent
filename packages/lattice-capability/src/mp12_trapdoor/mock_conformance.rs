//! Reusable four-slot [`super::IMp12TrapdoorCapability`] conformance runner verifying all `7` deterministic `A'_bar`
//! and `GenTrap`, `R_Z`-erased and Planted-Bézout `(1 + f g, f)` hint-column, `SampleG`, Schur-complement `SampleD` /
//! `sample_d_extended`, single-use move-recovery, and `SecretWrapper` / `SingleUseWrapper` `T_0` packing laws.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::discrete_gaussian::{
    C12_TRAPDOOR_STD_DENOMINATOR, C12_TRAPDOOR_STD_NUMERATOR, GaussianWidth,
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH, build_gaussian_width,
};
use crate::ntt_ring::{
    C12_CAT3_STAT_P, CT_MLWE_CAT3_NTT_P, CyclotomicDegree, E77_SET2_P,
    PrimeRingDescriptorConstructorParamsOverrides, RingPolynomial, SeededRingPolynomialParams,
    build_prime_ring_descriptor, build_seeded_ring_polynomial,
};

use super::interface::{Mp12GadgetDescriptor, Mp12TrapdoorDistribution, Mp12TrapdoorError};
use super::interface_ops::IMp12TrapdoorCapability;
use super::mock::{
    DEFAULT_MP12_TRAPDOOR_TEST_SEED, Mp12GadgetDescriptorConstructorParamsOverrides,
    build_mp12_gadget_descriptor,
};

/// Persisted regression fixture replayed ahead of `SHAKE256`-seeded samples in [`run_mp12_trapdoor_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12TrapdoorConformanceRegressionCase {
    /// Validated `[MP12]` gadget and ring dimension descriptor.
    pub descriptor: Mp12GadgetDescriptor,
    /// Bounded sub-Gaussian trapdoor distribution for `R_0`.
    pub distribution: Mp12TrapdoorDistribution,
    /// Validated gadget Gaussian width `σ_G` (`σ_G^2 >= b^2 + 1`).
    pub gadget_width: GaussianWidth,
    /// Zeroize-on-drop `SecretWrapper` seed (`32..=1024` bytes).
    pub seed: SecretWrapper,
    /// Target `ν`-element syndrome `u ∈ R_p^ν`.
    pub syndrome: Vec<RingPolynomial>,
}

/// Collaborator dependency slot for [`run_mp12_trapdoor_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mp12TrapdoorConformanceDeps<'a, C> {
    /// Algebraic capability implementation under conformance verification.
    pub capability: &'a C,
}

/// Control parameters slot for [`run_mp12_trapdoor_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Mp12TrapdoorConformanceParams {
    /// Number of deterministic `SHAKE256`-seeded sample syndromes verified per descriptor.
    pub sample_count: u32,
    /// `32`-byte deterministic `SHAKE256` seed.
    pub seed: [u8; 32],
}

/// Runtime payload of gadget descriptors and persisted regression cases for [`run_mp12_trapdoor_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mp12TrapdoorConformancePayload {
    /// Parameter-table `E93` `FiveModEight` and `E94` `IncompleteNttNative` gadget descriptors across `Primary256` and `Subring128`.
    pub descriptors: Vec<Mp12GadgetDescriptor>,
    /// Persisted regression cases replayed ahead of seeded sample generation.
    pub regression_cases: Vec<Mp12TrapdoorConformanceRegressionCase>,
}

/// Success return value of [`run_mp12_trapdoor_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Mp12TrapdoorConformanceSuccessReturn {
    /// Total number of persisted, boundary, and seeded law checks verified.
    pub cases_verified: usize,
}

/// Closed identifier enumerating all `7` `[MP12]` trapdoor, hint-column, sampling, recovery, and packing laws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Mp12TrapdoorConformanceCheck {
    /// Deterministic `A'_bar` expansion, domain separation, and HNF `A_0 * [R_0; I_w] ≡ G (mod p)` identity.
    DeterministicABarExpansionAndGenTrapIdentity,
    /// `R_Z`-erased linear 2-column hint homogeneous kernel identity `A * (z_top, 2, m_2) ≡ 0 (mod p)` and bound enforcement.
    ErasedRzHintKernelIdentityAndZeroization,
    /// Planted-Bézout `(1 + f g, f)` kernel identity `A * d ≡ 0 (mod p)`, self-adjoint `g_d`, and `Q30` spectral positivity.
    PlantedBezoutHintKernelAndSpectralPositivity,
    /// Pure-integer `SampleG` `G * z ≡ u (mod p)` preimage identity and sub-Gaussian `L_∞` / `L_2` norm bounds.
    SampleGPreimageIdentityAndGaussianNormBounds,
    /// Offline/online `sample_perturbation` + `complete_sample_d`, `sample_d`, and `sample_d_extended` preimage identities.
    SampleDPerturbationAndExtendedPreimageLaws,
    /// Pre-effect move recovery of unconsumed `SingleUseWrapper` coins and `Mp12Perturbation` plus `OutputEmission` commit receipts.
    SingleUseCoinPreEffectRecoveryAndCommitConsumption,
    /// `SecretWrapper` and non-consuming `SingleUseWrapper` `T_0` packing round-trips, header validation, and diagnostic redaction.
    TrapdoorSecretPackingRoundTripAndRedactionSafety,
}

impl Mp12TrapdoorConformanceCheck {
    /// Complete ordered array of all `7` closed [`Mp12TrapdoorConformanceCheck`] variants.
    pub const ALL: [Self; 7] = [
        Self::DeterministicABarExpansionAndGenTrapIdentity,
        Self::ErasedRzHintKernelIdentityAndZeroization,
        Self::PlantedBezoutHintKernelAndSpectralPositivity,
        Self::SampleGPreimageIdentityAndGaussianNormBounds,
        Self::SampleDPerturbationAndExtendedPreimageLaws,
        Self::SingleUseCoinPreEffectRecoveryAndCommitConsumption,
        Self::TrapdoorSecretPackingRoundTripAndRedactionSafety,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeterministicABarExpansionAndGenTrapIdentity => {
                "deterministic_a_bar_expansion_and_gen_trap_identity"
            }
            Self::ErasedRzHintKernelIdentityAndZeroization => {
                "erased_rz_hint_kernel_identity_and_zeroization"
            }
            Self::PlantedBezoutHintKernelAndSpectralPositivity => {
                "planted_bezout_hint_kernel_and_spectral_positivity"
            }
            Self::SampleGPreimageIdentityAndGaussianNormBounds => {
                "sample_g_preimage_identity_and_gaussian_norm_bounds"
            }
            Self::SampleDPerturbationAndExtendedPreimageLaws => {
                "sample_d_perturbation_and_extended_preimage_laws"
            }
            Self::SingleUseCoinPreEffectRecoveryAndCommitConsumption => {
                "single_use_coin_pre_effect_recovery_and_commit_consumption"
            }
            Self::TrapdoorSecretPackingRoundTripAndRedactionSafety => {
                "trapdoor_secret_packing_round_trip_and_redaction_safety"
            }
        }
    }
}

/// Typed conformance violation returned by [`run_mp12_trapdoor_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mp12TrapdoorConformanceError {
    /// Capability returned an unexpected `Err(Mp12TrapdoorError)` on a valid conformance case.
    OperationFailed {
        /// Violated conformance check identifier.
        check: Mp12TrapdoorConformanceCheck,
        /// Cyclotomic degree of the failing case.
        degree: CyclotomicDegree,
        /// Prime modulus `p` of the failing case.
        modulus: u64,
        /// Module rank `ν` of the failing case.
        module_rank: usize,
        /// Integer gadget base `b` of the failing case.
        gadget_base: u64,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Underlying [`Mp12TrapdoorError`] surfaced by the capability.
        error: Mp12TrapdoorError,
    },
    /// Capability output violated the determinism, HNF trapdoor, kernel-hint, preimage, recovery, or packing law under test.
    LawViolated {
        /// Violated conformance check identifier.
        check: Mp12TrapdoorConformanceCheck,
        /// Cyclotomic degree of the failing case.
        degree: CyclotomicDegree,
        /// Prime modulus `p` of the failing case.
        modulus: u64,
        /// Module rank `ν` of the failing case.
        module_rank: usize,
        /// Integer gadget base `b` of the failing case.
        gadget_base: u64,
        /// Regression or seeded sample index.
        sample_index: u64,
    },
    /// Capability failed to refuse an invalid input or leaked secret data in diagnostic text.
    RefusalContractBroken {
        /// Violated conformance check identifier.
        check: Mp12TrapdoorConformanceCheck,
        /// Cyclotomic degree of the failing case.
        degree: CyclotomicDegree,
        /// Prime modulus `p` of the failing case.
        modulus: u64,
        /// Module rank `ν` of the failing case.
        module_rank: usize,
        /// Integer gadget base `b` of the failing case.
        gadget_base: u64,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Error returned by the capability, or `None` when it unexpectedly returned `Ok`.
        actual_error: Option<Mp12TrapdoorError>,
    },
}

impl Display for Mp12TrapdoorConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationFailed {
                check,
                degree,
                modulus,
                module_rank,
                gadget_base,
                sample_index,
                error,
            } => write!(
                f,
                "conformance check {} failed on ({}, p={}, rank={}, b={}, sample={}): {}",
                check.name(),
                degree.name(),
                modulus,
                module_rank,
                gadget_base,
                sample_index,
                error
            ),
            Self::LawViolated {
                check,
                degree,
                modulus,
                module_rank,
                gadget_base,
                sample_index,
            } => write!(
                f,
                "conformance check {} law violated on ({}, p={}, rank={}, b={}, sample={})",
                check.name(),
                degree.name(),
                modulus,
                module_rank,
                gadget_base,
                sample_index
            ),
            Self::RefusalContractBroken {
                check,
                degree,
                modulus,
                module_rank,
                gadget_base,
                sample_index,
                actual_error,
            } => write!(
                f,
                "conformance check {} refusal broken on ({}, p={}, rank={}, b={}, sample={}): {:?}",
                check.name(),
                degree.name(),
                modulus,
                module_rank,
                gadget_base,
                sample_index,
                actual_error
            ),
        }
    }
}

impl Error for Mp12TrapdoorConformanceError {}

/// Two-arm return type for [`run_mp12_trapdoor_conformance`].
pub type Mp12TrapdoorConformanceReturn =
    Result<Mp12TrapdoorConformanceSuccessReturn, Mp12TrapdoorConformanceError>;

/// Optional overrides for [`build_mp12_trapdoor_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mp12TrapdoorConformanceRegressionCaseOverrides {
    /// Optional replacement `descriptor`.
    pub descriptor: Option<Mp12GadgetDescriptor>,
    /// Optional replacement `distribution`.
    pub distribution: Option<Mp12TrapdoorDistribution>,
    /// Optional replacement `gadget_width`.
    pub gadget_width: Option<GaussianWidth>,
    /// Optional replacement `seed`.
    pub seed: Option<SecretWrapper>,
    /// Optional replacement `syndrome`.
    pub syndrome: Option<Vec<RingPolynomial>>,
}

/// Builds [`Mp12TrapdoorConformanceRegressionCase`].
pub fn build_mp12_trapdoor_conformance_regression_case(
    overrides: Mp12TrapdoorConformanceRegressionCaseOverrides,
) -> Mp12TrapdoorConformanceRegressionCase {
    let descriptor = overrides.descriptor.unwrap_or_else(|| {
        build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides::default())
    });
    let width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
        numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
        denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
    });
    let distribution = overrides
        .distribution
        .unwrap_or(Mp12TrapdoorDistribution::ZeroCenteredGaussian { width });
    let gadget_width = overrides.gadget_width.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(descriptor.gadget_base().saturating_add(1)),
            denominator: Some(1),
        })
    });
    let seed = overrides.seed.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            }),
            secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
        })
    });
    let syndrome = overrides.syndrome.unwrap_or_else(|| {
        (0..descriptor.module_rank())
            .map(|row| {
                build_seeded_ring_polynomial(SeededRingPolynomialParams {
                    ring: descriptor.ring().clone(),
                    seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
                    sample_index: u64::try_from(row).expect("row fits in u64"),
                })
            })
            .collect()
    });
    Mp12TrapdoorConformanceRegressionCase {
        descriptor,
        distribution,
        gadget_width,
        seed,
        syndrome,
    }
}

/// Optional overrides for [`build_mp12_trapdoor_conformance_deps`].
pub struct Mp12TrapdoorConformanceDepsOverrides<'a, C> {
    /// Optional replacement `capability` reference.
    pub capability: Option<&'a C>,
}

impl<C> Default for Mp12TrapdoorConformanceDepsOverrides<'_, C> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`Mp12TrapdoorConformanceDeps`], taking `capability` ahead of `overrides`.
pub fn build_mp12_trapdoor_conformance_deps<'a, C: IMp12TrapdoorCapability>(
    capability: &'a C,
    overrides: Mp12TrapdoorConformanceDepsOverrides<'a, C>,
) -> Mp12TrapdoorConformanceDeps<'a, C> {
    Mp12TrapdoorConformanceDeps {
        capability: overrides.capability.unwrap_or(capability),
    }
}

/// Optional overrides for [`build_mp12_trapdoor_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Mp12TrapdoorConformanceParamsOverrides {
    /// Optional replacement `sample_count` (`1` by default).
    pub sample_count: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`Mp12TrapdoorConformanceParams`].
pub fn build_mp12_trapdoor_conformance_params(
    overrides: Mp12TrapdoorConformanceParamsOverrides,
) -> Mp12TrapdoorConformanceParams {
    Mp12TrapdoorConformanceParams {
        sample_count: overrides.sample_count.unwrap_or(1),
        seed: overrides.seed.unwrap_or(DEFAULT_MP12_TRAPDOOR_TEST_SEED),
    }
}

/// Optional overrides for [`build_mp12_trapdoor_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mp12TrapdoorConformancePayloadOverrides {
    /// Optional replacement `descriptors`.
    pub descriptors: Option<Vec<Mp12GadgetDescriptor>>,
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<Mp12TrapdoorConformanceRegressionCase>>,
}

/// Builds [`Mp12TrapdoorConformancePayload`] spanning `E93` `FiveModEight` (`b = 64`) and `E94` `IncompleteNttNative` (`b ∈ {512, 609}`) across `Subring128` and `Primary256`.
pub fn build_mp12_trapdoor_conformance_payload(
    overrides: Mp12TrapdoorConformancePayloadOverrides,
) -> Mp12TrapdoorConformancePayload {
    let descriptors = overrides.descriptors.unwrap_or_else(|| {
        let sub_five_ring =
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(E77_SET2_P),
            });
        let prim_five_ring =
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                modulus: Some(C12_CAT3_STAT_P),
            });
        let prim_ntt_ring =
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Primary256),
                modulus: Some(CT_MLWE_CAT3_NTT_P),
            });
        let sub_ntt_ring =
            build_prime_ring_descriptor(PrimeRingDescriptorConstructorParamsOverrides {
                degree: Some(CyclotomicDegree::Subring128),
                modulus: Some(CT_MLWE_CAT3_NTT_P),
            });
        vec![
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
                ring: Some(sub_five_ring),
                module_rank: Some(2),
                gadget_base: Some(64),
            }),
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
                ring: Some(prim_five_ring),
                module_rank: Some(1),
                gadget_base: Some(256),
            }),
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
                ring: Some(prim_ntt_ring),
                module_rank: Some(1),
                gadget_base: Some(512),
            }),
            build_mp12_gadget_descriptor(Mp12GadgetDescriptorConstructorParamsOverrides {
                ring: Some(sub_ntt_ring),
                module_rank: Some(1),
                gadget_base: Some(609),
            }),
        ]
    });
    let regression_cases = overrides.regression_cases.unwrap_or_else(|| {
        vec![build_mp12_trapdoor_conformance_regression_case(
            Mp12TrapdoorConformanceRegressionCaseOverrides::default(),
        )]
    });
    Mp12TrapdoorConformancePayload {
        descriptors,
        regression_cases,
    }
}

/// Optional overrides for [`build_mp12_trapdoor_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Mp12TrapdoorConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` (`7` by default).
    pub cases_verified: Option<usize>,
}

/// Builds [`Mp12TrapdoorConformanceSuccessReturn`].
pub fn build_mp12_trapdoor_conformance_success_return(
    overrides: Mp12TrapdoorConformanceSuccessReturnOverrides,
) -> Mp12TrapdoorConformanceSuccessReturn {
    Mp12TrapdoorConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(7),
    }
}

/// Verifies all `7` [`Mp12TrapdoorConformanceCheck`] laws over `deps.capability` across `payload.regression_cases`
/// and `params.sample_count` `SHAKE256`-seeded samples per descriptor in `payload.descriptors`.
pub fn run_mp12_trapdoor_conformance<C: IMp12TrapdoorCapability>(
    deps: &Mp12TrapdoorConformanceDeps<'_, C>,
    params: Mp12TrapdoorConformanceParams,
    payload: Mp12TrapdoorConformancePayload,
) -> Mp12TrapdoorConformanceReturn {
    let mut cases_verified: usize = 0;

    for (idx, reg) in payload.regression_cases.iter().enumerate() {
        let sample_index = u64::try_from(idx).expect("index fits u64");
        let verified = super::mock_conformance_laws::verify_all_mp12_laws_for_case(
            deps.capability,
            reg,
            &params.seed,
            sample_index,
        )?;
        cases_verified = cases_verified.saturating_add(verified);
    }

    let distributions = [
        Mp12TrapdoorDistribution::ZeroCenteredGaussian {
            width: build_gaussian_width(GaussianWidthConstructorParamsOverrides {
                numerator: Some(C12_TRAPDOOR_STD_NUMERATOR),
                denominator: Some(C12_TRAPDOOR_STD_DENOMINATOR),
            }),
        },
        Mp12TrapdoorDistribution::CenteredBinomialEta2,
        Mp12TrapdoorDistribution::UniformTernary,
    ];

    for (desc_idx, descriptor) in payload.descriptors.iter().enumerate() {
        let gadget_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(descriptor.gadget_base().saturating_add(1)),
            denominator: Some(1),
        });
        for sample_offset in 0..params.sample_count {
            let sample_index = u64::try_from(desc_idx)
                .expect("desc_idx fits u64")
                .saturating_mul(1_000)
                .saturating_add(u64::from(sample_offset));
            let dist = distributions[desc_idx.checked_rem(distributions.len()).unwrap_or(0)];
            let seed_bytes = super::mock_conformance_laws::derive_case_seed_bytes(
                &params.seed,
                b"seeded-case-master",
                sample_index,
            );
            let seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                    declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                }),
                secret_bytes: Some(seed_bytes.to_vec()),
            });
            let nu_u64 =
                u64::try_from(descriptor.module_rank().max(1)).expect("module_rank fits u64");
            let base_idx = sample_index.saturating_mul(nu_u64);
            let syndrome: Vec<RingPolynomial> = (0..descriptor.module_rank())
                .map(|row| {
                    let row_u64 = u64::try_from(row).expect("row fits in u64");
                    build_seeded_ring_polynomial(SeededRingPolynomialParams {
                        ring: descriptor.ring().clone(),
                        seed: params.seed,
                        sample_index: base_idx.saturating_add(row_u64),
                    })
                })
                .collect();
            let seeded_case = Mp12TrapdoorConformanceRegressionCase {
                descriptor: descriptor.clone(),
                distribution: dist,
                gadget_width,
                seed,
                syndrome,
            };
            let verified = super::mock_conformance_laws::verify_all_mp12_laws_for_case(
                deps.capability,
                &seeded_case,
                &params.seed,
                sample_index,
            )?;
            cases_verified = cases_verified.saturating_add(verified);
        }
    }

    Ok(Mp12TrapdoorConformanceSuccessReturn { cases_verified })
}
