//! Reusable four-slot [`super::ILnp22VeProverCapability`] conformance runner, types, and builders verifying all
//! `8` [`Lnp22VeConformanceCheck`] laws across persisted regression cases and deterministic `SHAKE256`-seeded
//! Category 3 and Category 5 samples (`CompressingRegimeB` and `StatisticallyBindingRegimeA`, across `Mint`,
//! `Resale`, `Grant`, `Replacement`, and `Alternative D`).

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;

use super::interface::{Lnp22VeParameterPreset, Lnp22VeProverError};
use super::interface_ops::ILnp22VeProverCapability;
use super::mock::{DEFAULT_LNP22_VE_TEST_SEED, cached_default_cat3_regime_b_fixture};
use super::mock_conformance_laws::verify_all_lnp22_ve_prover_conformance_laws;
use super::mock_seeded::Lnp22VeSeededDeliveryFixture;

/// Closed identifier enumerating all `8` algebraic, QROM, exact-norm, single-use custody, and secret-redaction laws
/// enforced by [`run_lnp22_ve_prover_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lnp22VeConformanceCheck {
    /// Deterministic `prepare_public_parameters` and `prepare_delivery_statement` framing and receipt validation.
    PublicParametersAndStatementDeterminism,
    /// `CompressingRegimeB` `1`-step unchained proving and transcript round-trip completeness across `Mint`, `Resale`, `Grant`, and `Replacement`.
    RegimeBUnchainedAllPurposesCompleteness,
    /// `StatisticallyBindingRegimeA` (`d_cut_bits == 0`, `gamma_cut == 0`) `1`-step unchained proving and transcript round-trip completeness.
    RegimeAStatisticallyBindingCompleteness,
    /// `Alternative D` conjunctive `shared_t3_context_digest` transcript binding and pure-PQ product assembly gating.
    AlternativeDSharedT3TranscriptBinding,
    /// Exact (`c_bar = 1, α_slack = 1`) zero-slack norm bound and ciphertext/syndrome tamper refusals (`X29`).
    ExactZeroSlackNormAndTamperRefusal,
    /// `execution_count != 1` outer-parallel-repetition refusal (`X31`) and `E84` `4`-round stage-order/uniqueness checks.
    ZeroOuterParallelRepetitionAndStageOrder,
    /// `CD-08` `Grant` scope gating and pre-effect single-use move recovery across all `3` move-only inputs (`CD-01`, `CD-02`).
    SingleUsePreEffectMoveRecoveryAndGrantGate,
    /// Secret-free `Debug`/`Display` redaction across `Lnp22VeDeliveryWitness`, `RecoveredLnp22VeProvingInputs`, and `Lnp22VeSingleUseProvingError`.
    SecretRedactionAndZeroization,
}

impl Lnp22VeConformanceCheck {
    /// Complete ordered array of all `8` closed [`Lnp22VeConformanceCheck`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 8] = [
        Self::PublicParametersAndStatementDeterminism,
        Self::RegimeBUnchainedAllPurposesCompleteness,
        Self::RegimeAStatisticallyBindingCompleteness,
        Self::AlternativeDSharedT3TranscriptBinding,
        Self::ExactZeroSlackNormAndTamperRefusal,
        Self::ZeroOuterParallelRepetitionAndStageOrder,
        Self::SingleUsePreEffectMoveRecoveryAndGrantGate,
        Self::SecretRedactionAndZeroization,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicParametersAndStatementDeterminism => {
                "public_parameters_and_statement_determinism"
            }
            Self::RegimeBUnchainedAllPurposesCompleteness => {
                "regime_b_unchained_all_purposes_completeness"
            }
            Self::RegimeAStatisticallyBindingCompleteness => {
                "regime_a_statistically_binding_completeness"
            }
            Self::AlternativeDSharedT3TranscriptBinding => {
                "alternative_d_shared_t3_transcript_binding"
            }
            Self::ExactZeroSlackNormAndTamperRefusal => "exact_zero_slack_norm_and_tamper_refusal",
            Self::ZeroOuterParallelRepetitionAndStageOrder => {
                "zero_outer_parallel_repetition_and_stage_order"
            }
            Self::SingleUsePreEffectMoveRecoveryAndGrantGate => {
                "single_use_pre_effect_move_recovery_and_grant_gate"
            }
            Self::SecretRedactionAndZeroization => "secret_redaction_and_zeroization",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=8_u8`) in strictly ascending `Ord` order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::PublicParametersAndStatementDeterminism => 1,
            Self::RegimeBUnchainedAllPurposesCompleteness => 2,
            Self::RegimeAStatisticallyBindingCompleteness => 3,
            Self::AlternativeDSharedT3TranscriptBinding => 4,
            Self::ExactZeroSlackNormAndTamperRefusal => 5,
            Self::ZeroOuterParallelRepetitionAndStageOrder => 6,
            Self::SingleUsePreEffectMoveRecoveryAndGrantGate => 7,
            Self::SecretRedactionAndZeroization => 8,
        }
    }
}

/// Persisted regression fixture replayed ahead of `SHAKE256`-seeded samples in [`run_lnp22_ve_prover_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeProverConformanceRegressionCase {
    /// Seeded delivery fixture replayed against the capability under test.
    pub fixture: Lnp22VeSeededDeliveryFixture,
    /// Zeroize-on-drop `SecretWrapper` proving seed (`32..=1024` B).
    pub proving_seed: SecretWrapper,
}

/// Collaborator dependency slot for [`run_lnp22_ve_prover_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lnp22VeProverConformanceDeps<'a, C> {
    /// Algebraic capability implementation under conformance verification.
    pub capability: &'a C,
}

/// Control parameters slot for [`run_lnp22_ve_prover_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Lnp22VeProverConformanceParams {
    /// Number of deterministic `SHAKE256`-seeded sample rounds verified per preset.
    pub sample_count: u32,
    /// `32`-byte deterministic `SHAKE256` seed.
    pub seed: [u8; 32],
}

/// Runtime payload of `LNP22` presets and persisted regression cases for [`run_lnp22_ve_prover_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lnp22VeProverConformancePayload {
    /// Presets spanning Category 3 and Category 5 across `CompressingRegimeB` and `StatisticallyBindingRegimeA`.
    pub presets: Vec<Lnp22VeParameterPreset>,
    /// Persisted regression cases replayed ahead of seeded sample generation.
    pub regression_cases: Vec<Lnp22VeProverConformanceRegressionCase>,
}

/// Success return value of [`run_lnp22_ve_prover_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Lnp22VeProverConformanceSuccessReturn {
    /// Total number of persisted and seeded conformance cases verified across all `8` laws.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`run_lnp22_ve_prover_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lnp22VeProverConformanceError {
    /// Tested capability returned an unexpected error on a valid conformance case.
    OperationFailed {
        /// Offending conformance check.
        check: Lnp22VeConformanceCheck,
        /// Parameter preset of the failing case.
        preset: Lnp22VeParameterPreset,
        /// Delivery purpose of the failing case.
        purpose: DeliveryPurpose,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Underlying [`Lnp22VeProverError`] surfaced by the capability.
        error: Box<Lnp22VeProverError>,
    },
    /// Tested capability violated a determinism, round-trip, recovery, or redaction law.
    LawViolated {
        /// Offending conformance check.
        check: Lnp22VeConformanceCheck,
        /// Parameter preset of the failing case.
        preset: Lnp22VeParameterPreset,
        /// Delivery purpose of the failing case.
        purpose: DeliveryPurpose,
        /// Regression or seeded sample index.
        sample_index: u64,
    },
    /// Tested capability failed to refuse a tampered norm, outer parallel repetition, or disallowed `Grant`.
    RefusalContractBroken {
        /// Offending conformance check.
        check: Lnp22VeConformanceCheck,
        /// Parameter preset of the failing case.
        preset: Lnp22VeParameterPreset,
        /// Delivery purpose of the failing case.
        purpose: DeliveryPurpose,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Error returned by the capability, or `None` when it unexpectedly returned `Ok`.
        actual_error: Option<Box<Lnp22VeProverError>>,
    },
}

impl Display for Lnp22VeProverConformanceError {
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
                "LNP22 prover conformance check {} failed on ({}, {}, sample {}): {}",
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
                "LNP22 prover conformance check {} law violated on ({}, {}, sample {})",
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
                "LNP22 prover conformance check {} refusal broken on ({}, {}, sample {}): {:?}",
                check.name(),
                preset.name(),
                purpose.name(),
                sample_index,
                actual_error
            ),
        }
    }
}

impl Error for Lnp22VeProverConformanceError {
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

/// Two-arm return type for [`run_lnp22_ve_prover_conformance`].
pub type Lnp22VeProverConformanceReturn =
    Result<Lnp22VeProverConformanceSuccessReturn, Lnp22VeProverConformanceError>;

/// Optional field overrides for [`build_lnp22_ve_prover_conformance_regression_case`].
#[derive(Clone, Default)]
pub struct Lnp22VeProverConformanceRegressionCaseOverrides {
    /// Optional replacement [`Lnp22VeSeededDeliveryFixture`].
    pub fixture: Option<Lnp22VeSeededDeliveryFixture>,
    /// Optional replacement `proving_seed`.
    pub proving_seed: Option<SecretWrapper>,
}

/// Builds a valid [`Lnp22VeProverConformanceRegressionCase`].
pub fn build_lnp22_ve_prover_conformance_regression_case(
    overrides: Lnp22VeProverConformanceRegressionCaseOverrides,
) -> Lnp22VeProverConformanceRegressionCase {
    Lnp22VeProverConformanceRegressionCase {
        fixture: overrides
            .fixture
            .unwrap_or_else(|| cached_default_cat3_regime_b_fixture().clone()),
        proving_seed: overrides.proving_seed.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
                }),
                secret_bytes: Some(DEFAULT_LNP22_VE_TEST_SEED.to_vec()),
            })
        }),
    }
}

/// Optional overrides for [`build_lnp22_ve_prover_conformance_deps`], implementing [`Default`] without `C: Default`.
pub struct Lnp22VeProverConformanceDepsOverrides<'a, C> {
    /// Optional replacement borrowed capability reference.
    pub capability: Option<&'a C>,
}

impl<C> Default for Lnp22VeProverConformanceDepsOverrides<'_, C> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`Lnp22VeProverConformanceDeps`], handing borrowed `capability` ahead of `overrides`.
pub fn build_lnp22_ve_prover_conformance_deps<'a, C: ILnp22VeProverCapability>(
    capability: &'a C,
    overrides: Lnp22VeProverConformanceDepsOverrides<'a, C>,
) -> Lnp22VeProverConformanceDeps<'a, C> {
    Lnp22VeProverConformanceDeps {
        capability: overrides.capability.unwrap_or(capability),
    }
}

/// Optional field overrides for [`build_lnp22_ve_prover_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lnp22VeProverConformanceParamsOverrides {
    /// Optional replacement `sample_count` (`1` by default).
    pub sample_count: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`Lnp22VeProverConformanceParams`].
pub fn build_lnp22_ve_prover_conformance_params(
    overrides: Lnp22VeProverConformanceParamsOverrides,
) -> Lnp22VeProverConformanceParams {
    Lnp22VeProverConformanceParams {
        sample_count: overrides.sample_count.unwrap_or(1),
        seed: overrides.seed.unwrap_or(DEFAULT_LNP22_VE_TEST_SEED),
    }
}

/// Optional field overrides for [`build_lnp22_ve_prover_conformance_payload`].
#[derive(Clone, Default)]
pub struct Lnp22VeProverConformancePayloadOverrides {
    /// Optional replacement `presets`.
    pub presets: Option<Vec<Lnp22VeParameterPreset>>,
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<Lnp22VeProverConformanceRegressionCase>>,
}

/// Builds valid [`Lnp22VeProverConformancePayload`] spanning Category 3 and Category 5 across `CompressingRegimeB`
/// and `StatisticallyBindingRegimeA`.
pub fn build_lnp22_ve_prover_conformance_payload(
    overrides: Lnp22VeProverConformancePayloadOverrides,
) -> Lnp22VeProverConformancePayload {
    let presets = overrides.presets.unwrap_or_else(|| {
        vec![
            Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            Lnp22VeParameterPreset::SubgaussianCat3RegimeA,
            Lnp22VeParameterPreset::SubgaussianCat5RegimeB,
            Lnp22VeParameterPreset::SubgaussianCat5RegimeA,
        ]
    });
    let regression_cases = overrides.regression_cases.unwrap_or_else(|| {
        vec![build_lnp22_ve_prover_conformance_regression_case(
            Lnp22VeProverConformanceRegressionCaseOverrides::default(),
        )]
    });
    Lnp22VeProverConformancePayload {
        presets,
        regression_cases,
    }
}

/// Optional field overrides for [`build_lnp22_ve_prover_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lnp22VeProverConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` (`5` by default).
    pub cases_verified: Option<usize>,
}

/// Builds valid [`Lnp22VeProverConformanceSuccessReturn`].
pub fn build_lnp22_ve_prover_conformance_success_return(
    overrides: Lnp22VeProverConformanceSuccessReturnOverrides,
) -> Lnp22VeProverConformanceSuccessReturn {
    Lnp22VeProverConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(5),
    }
}

/// Optional field overrides for [`build_lnp22_ve_prover_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lnp22VeProverConformanceErrorOverrides {
    /// Optional replacement [`Lnp22VeProverConformanceError`].
    pub error: Option<Lnp22VeProverConformanceError>,
}

/// Builds valid [`Lnp22VeProverConformanceError`].
pub fn build_lnp22_ve_prover_conformance_error(
    overrides: Lnp22VeProverConformanceErrorOverrides,
) -> Lnp22VeProverConformanceError {
    overrides
        .error
        .unwrap_or(Lnp22VeProverConformanceError::LawViolated {
            check: Lnp22VeConformanceCheck::PublicParametersAndStatementDeterminism,
            preset: Lnp22VeParameterPreset::SubgaussianCat3RegimeB,
            purpose: DeliveryPurpose::Mint,
            sample_index: 0,
        })
}

/// Runs all `8` [`Lnp22VeConformanceCheck`] laws across persisted regression cases and deterministic
/// `SHAKE256`-seeded Category 3 and Category 5 samples (`CompressingRegimeB`, `StatisticallyBindingRegimeA`,
/// `Mint`, `Resale`, `Grant`, `Replacement`, and `Alternative D`).
pub fn run_lnp22_ve_prover_conformance<C: ILnp22VeProverCapability>(
    deps: &Lnp22VeProverConformanceDeps<'_, C>,
    params: Lnp22VeProverConformanceParams,
    payload: Lnp22VeProverConformancePayload,
) -> Lnp22VeProverConformanceReturn {
    verify_all_lnp22_ve_prover_conformance_laws(deps.capability, params, payload)
}
