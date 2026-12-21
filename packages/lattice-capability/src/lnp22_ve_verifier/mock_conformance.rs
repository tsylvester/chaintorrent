//! Reusable four-slot [`super::ILnp22VeVerifierCapability`] conformance runner, types, and builders verifying all
//! `7` [`Lnp22VeVerifierConformanceCheck`] laws across persisted regression cases and deterministic `SHAKE256`-seeded
//! Category 3 and Category 5 fixtures (`CompressingRegimeB` and `StatisticallyBindingRegimeA`, across `Mint`,
//! `Resale`, `Grant`, `Replacement`, and `Alternative D`).

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::delivery_statements::DeliveryPurpose;

use crate::lnp22_ve_prover::{
    DEFAULT_LNP22_VE_TEST_SEED, Lnp22VeParameterPreset, Lnp22VeSeededDeliveryFixture,
};

use super::interface::Lnp22VeVerifierError;
use super::interface_ops::ILnp22VeVerifierCapability;
use super::mock::cached_default_verifier_cat3_regime_b_fixture;
use super::mock_conformance_laws::verify_all_lnp22_ve_verifier_conformance_laws;

/// Closed identifier enumerating all `7` algebraic, QROM, exact-norm, `Alternative D`, and repeatability laws
/// enforced by [`run_lnp22_ve_verifier_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lnp22VeVerifierConformanceCheck {
    /// `CompressingRegimeB` pure-PQ `1`-step unchained acceptance across `Mint`, `Resale`, `Grant`, and `Replacement` (`CD-03`, `CR-09`).
    RegimeBPurePqAllPurposesAcceptance,
    /// `StatisticallyBindingRegimeA` (`d_cut_bits == 0`, `gamma_cut == 0`) `1`-step unchained acceptance (`CD-03`, `CR-09`).
    RegimeAStatisticallyBindingAcceptance,
    /// `Alternative D` conjunctive `shared_t3_context_digest` acceptance, tamper refusal, and `CD-08` `Grant` refusal.
    AlternativeDSharedT3ConjunctiveAcceptanceAndTamperRefusal,
    /// Statement field and cross-category/wrong-regime mutation refusal (`CD-03`).
    StatementFieldAndCrossCategoryMutationRefusal,
    /// `E84` `4`-round `cSHAKE256-512` chain order, digest/wire mutation, and `execution_count != 1` outer-parallel-repetition refusal (`CR-09`, `X31`).
    E84RoundChainOrderAndChallengeMutationRefusal,
    /// Exact (`c_bar = 1, α_slack = 1`) zero-slack norm, trace-garbage, `d_1`, and `R_p`-linear `E_n` tamper refusal (`X29`).
    ExactZeroSlackNormAndLinearRelationTamperRefusal,
    /// Deterministic pure-integer repeatability producing bit-for-bit identical verification receipts (`CD-03`, `CR-09`).
    DeterministicPureIntegerRepeatability,
}

impl Lnp22VeVerifierConformanceCheck {
    /// Complete ordered array of all `7` closed [`Lnp22VeVerifierConformanceCheck`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 7] = [
        Self::RegimeBPurePqAllPurposesAcceptance,
        Self::RegimeAStatisticallyBindingAcceptance,
        Self::AlternativeDSharedT3ConjunctiveAcceptanceAndTamperRefusal,
        Self::StatementFieldAndCrossCategoryMutationRefusal,
        Self::E84RoundChainOrderAndChallengeMutationRefusal,
        Self::ExactZeroSlackNormAndLinearRelationTamperRefusal,
        Self::DeterministicPureIntegerRepeatability,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RegimeBPurePqAllPurposesAcceptance => "regime_b_pure_pq_all_purposes_acceptance",
            Self::RegimeAStatisticallyBindingAcceptance => {
                "regime_a_statistically_binding_acceptance"
            }
            Self::AlternativeDSharedT3ConjunctiveAcceptanceAndTamperRefusal => {
                "alternative_d_shared_t3_conjunctive_acceptance_and_tamper_refusal"
            }
            Self::StatementFieldAndCrossCategoryMutationRefusal => {
                "statement_field_and_cross_category_mutation_refusal"
            }
            Self::E84RoundChainOrderAndChallengeMutationRefusal => {
                "e84_round_chain_order_and_challenge_mutation_refusal"
            }
            Self::ExactZeroSlackNormAndLinearRelationTamperRefusal => {
                "exact_zero_slack_norm_and_linear_relation_tamper_refusal"
            }
            Self::DeterministicPureIntegerRepeatability => {
                "deterministic_pure_integer_repeatability"
            }
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=7_u8`) in strictly ascending `Ord` order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::RegimeBPurePqAllPurposesAcceptance => 1,
            Self::RegimeAStatisticallyBindingAcceptance => 2,
            Self::AlternativeDSharedT3ConjunctiveAcceptanceAndTamperRefusal => 3,
            Self::StatementFieldAndCrossCategoryMutationRefusal => 4,
            Self::E84RoundChainOrderAndChallengeMutationRefusal => 5,
            Self::ExactZeroSlackNormAndLinearRelationTamperRefusal => 6,
            Self::DeterministicPureIntegerRepeatability => 7,
        }
    }
}

/// Persisted regression fixture replayed ahead of `SHAKE256`-seeded fixtures in [`run_lnp22_ve_verifier_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeVerifierConformanceRegressionCase {
    /// Seeded delivery fixture replayed against the verifier capability under test.
    pub fixture: Lnp22VeSeededDeliveryFixture,
}

/// Collaborator dependency slot for [`run_lnp22_ve_verifier_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lnp22VeVerifierConformanceDeps<'a, C> {
    /// Algebraic verifier capability implementation under conformance verification.
    pub capability: &'a C,
}

/// Control parameters slot for [`run_lnp22_ve_verifier_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Lnp22VeVerifierConformanceParams {
    /// Number of deterministic `SHAKE256`-seeded sample rounds verified per preset.
    pub sample_count: u32,
    /// `32`-byte deterministic `SHAKE256` seed.
    pub seed: [u8; 32],
}

/// Runtime payload of `LNP22` presets and persisted regression cases for [`run_lnp22_ve_verifier_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeVerifierConformancePayload {
    /// Presets spanning Category 3 and Category 5 across `CompressingRegimeB` and `StatisticallyBindingRegimeA`.
    pub presets: Vec<Lnp22VeParameterPreset>,
    /// Persisted regression cases replayed ahead of seeded fixture generation.
    pub regression_cases: Vec<Lnp22VeVerifierConformanceRegressionCase>,
}

/// Success return value of [`run_lnp22_ve_verifier_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Lnp22VeVerifierConformanceSuccessReturn {
    /// Total number of persisted and seeded conformance cases verified across all `7` laws.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`run_lnp22_ve_verifier_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lnp22VeVerifierConformanceError {
    /// Tested capability returned an unexpected error on a valid conformance case.
    OperationFailed {
        /// Offending conformance check.
        check: Lnp22VeVerifierConformanceCheck,
        /// Parameter preset of the failing case.
        preset: Lnp22VeParameterPreset,
        /// Delivery purpose of the failing case.
        purpose: DeliveryPurpose,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Underlying [`Lnp22VeVerifierError`] surfaced by the capability.
        error: Box<Lnp22VeVerifierError>,
    },
    /// Tested capability violated a receipt, determinism, or repeatability law.
    LawViolated {
        /// Offending conformance check.
        check: Lnp22VeVerifierConformanceCheck,
        /// Parameter preset of the failing case.
        preset: Lnp22VeParameterPreset,
        /// Delivery purpose of the failing case.
        purpose: DeliveryPurpose,
        /// Regression or seeded sample index.
        sample_index: u64,
    },
    /// Tested capability failed to refuse a mutated statement, tampered proof, parallel repetition, or disallowed `Grant`.
    RefusalContractBroken {
        /// Offending conformance check.
        check: Lnp22VeVerifierConformanceCheck,
        /// Parameter preset of the failing case.
        preset: Lnp22VeParameterPreset,
        /// Delivery purpose of the failing case.
        purpose: DeliveryPurpose,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Error returned by the capability, or `None` when it unexpectedly returned `Ok`.
        actual_error: Option<Box<Lnp22VeVerifierError>>,
    },
}

impl Display for Lnp22VeVerifierConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationFailed {
                check,
                preset,
                purpose,
                sample_index,
                error,
            } => write!(
                f,
                "LNP22 verifier conformance check {} failed on ({}, {}, sample {}): {}",
                check.name(),
                preset.name(),
                purpose.name(),
                sample_index,
                error
            ),
            Self::LawViolated {
                check,
                preset,
                purpose,
                sample_index,
            } => write!(
                f,
                "LNP22 verifier conformance check {} law violated on ({}, {}, sample {})",
                check.name(),
                preset.name(),
                purpose.name(),
                sample_index
            ),
            Self::RefusalContractBroken {
                check,
                preset,
                purpose,
                sample_index,
                actual_error,
            } => write!(
                f,
                "LNP22 verifier conformance check {} refusal broken on ({}, {}, sample {}): {:?}",
                check.name(),
                preset.name(),
                purpose.name(),
                sample_index,
                actual_error
            ),
        }
    }
}

impl Error for Lnp22VeVerifierConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::OperationFailed { error, .. } => Some(error.as_ref()),
            Self::RefusalContractBroken {
                actual_error: Some(error),
                ..
            } => Some(error.as_ref()),
            Self::LawViolated { .. }
            | Self::RefusalContractBroken {
                actual_error: None, ..
            } => None,
        }
    }
}

/// Two-arm return type for [`run_lnp22_ve_verifier_conformance`].
pub type Lnp22VeVerifierConformanceReturn =
    Result<Lnp22VeVerifierConformanceSuccessReturn, Lnp22VeVerifierConformanceError>;

/// Optional field overrides for [`build_lnp22_ve_verifier_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeVerifierConformanceRegressionCaseOverrides {
    /// Optional replacement [`Lnp22VeSeededDeliveryFixture`].
    pub fixture: Option<Lnp22VeSeededDeliveryFixture>,
}

/// Builds a valid [`Lnp22VeVerifierConformanceRegressionCase`].
pub fn build_lnp22_ve_verifier_conformance_regression_case(
    overrides: Lnp22VeVerifierConformanceRegressionCaseOverrides,
) -> Lnp22VeVerifierConformanceRegressionCase {
    Lnp22VeVerifierConformanceRegressionCase {
        fixture: overrides
            .fixture
            .unwrap_or_else(|| cached_default_verifier_cat3_regime_b_fixture().clone()),
    }
}

/// Optional overrides for [`build_lnp22_ve_verifier_conformance_deps`], implementing [`Default`] without `C: Default`.
pub struct Lnp22VeVerifierConformanceDepsOverrides<'a, C> {
    /// Optional replacement borrowed capability reference.
    pub capability: Option<&'a C>,
}

impl<C> Default for Lnp22VeVerifierConformanceDepsOverrides<'_, C> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`Lnp22VeVerifierConformanceDeps`], handing borrowed `capability` ahead of `overrides`.
pub fn build_lnp22_ve_verifier_conformance_deps<'a, C: ILnp22VeVerifierCapability>(
    capability: &'a C,
    overrides: Lnp22VeVerifierConformanceDepsOverrides<'a, C>,
) -> Lnp22VeVerifierConformanceDeps<'a, C> {
    Lnp22VeVerifierConformanceDeps {
        capability: overrides.capability.unwrap_or(capability),
    }
}

/// Optional field overrides for [`build_lnp22_ve_verifier_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lnp22VeVerifierConformanceParamsOverrides {
    /// Optional replacement `sample_count` (`1` by default).
    pub sample_count: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`Lnp22VeVerifierConformanceParams`].
pub fn build_lnp22_ve_verifier_conformance_params(
    overrides: Lnp22VeVerifierConformanceParamsOverrides,
) -> Lnp22VeVerifierConformanceParams {
    Lnp22VeVerifierConformanceParams {
        sample_count: overrides.sample_count.unwrap_or(1),
        seed: overrides.seed.unwrap_or(DEFAULT_LNP22_VE_TEST_SEED),
    }
}

/// Optional field overrides for [`build_lnp22_ve_verifier_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeVerifierConformancePayloadOverrides {
    /// Optional replacement `presets`.
    pub presets: Option<Vec<Lnp22VeParameterPreset>>,
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<Lnp22VeVerifierConformanceRegressionCase>>,
}

/// Builds valid [`Lnp22VeVerifierConformancePayload`] spanning Category 3 and Category 5 across `CompressingRegimeB`
/// and `StatisticallyBindingRegimeA`.
pub fn build_lnp22_ve_verifier_conformance_payload(
    overrides: Lnp22VeVerifierConformancePayloadOverrides,
) -> Lnp22VeVerifierConformancePayload {
    let presets = overrides.presets.unwrap_or_else(|| {
        vec![
            Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            Lnp22VeParameterPreset::SubgaussianCat3RegimeA,
            Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
            Lnp22VeParameterPreset::SubgaussianCat5RegimeA,
        ]
    });
    let regression_cases = overrides.regression_cases.unwrap_or_else(|| {
        vec![build_lnp22_ve_verifier_conformance_regression_case(
            Lnp22VeVerifierConformanceRegressionCaseOverrides::default(),
        )]
    });
    Lnp22VeVerifierConformancePayload {
        presets,
        regression_cases,
    }
}

/// Optional field overrides for [`build_lnp22_ve_verifier_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lnp22VeVerifierConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` (`1` by default).
    pub cases_verified: Option<usize>,
}

/// Builds valid [`Lnp22VeVerifierConformanceSuccessReturn`].
pub fn build_lnp22_ve_verifier_conformance_success_return(
    overrides: Lnp22VeVerifierConformanceSuccessReturnOverrides,
) -> Lnp22VeVerifierConformanceSuccessReturn {
    Lnp22VeVerifierConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_lnp22_ve_verifier_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeVerifierConformanceErrorOverrides {
    /// Optional replacement [`Lnp22VeVerifierConformanceError`].
    pub error: Option<Lnp22VeVerifierConformanceError>,
}

/// Builds a valid [`Lnp22VeVerifierConformanceError`].
pub fn build_lnp22_ve_verifier_conformance_error(
    overrides: Lnp22VeVerifierConformanceErrorOverrides,
) -> Lnp22VeVerifierConformanceError {
    overrides
        .error
        .unwrap_or(Lnp22VeVerifierConformanceError::LawViolated {
            check: Lnp22VeVerifierConformanceCheck::DeterministicPureIntegerRepeatability,
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
            sample_index: 0,
        })
}

/// Reusable four-slot algebraic conformance runner proving all `7` [`Lnp22VeVerifierConformanceCheck`] laws over
/// any `C: ILnp22VeVerifierCapability`.
pub fn run_lnp22_ve_verifier_conformance<C: ILnp22VeVerifierCapability>(
    deps: &Lnp22VeVerifierConformanceDeps<'_, C>,
    params: Lnp22VeVerifierConformanceParams,
    payload: Lnp22VeVerifierConformancePayload,
) -> Lnp22VeVerifierConformanceReturn {
    verify_all_lnp22_ve_verifier_conformance_laws(deps.capability, params, payload)
}
