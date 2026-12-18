//! Reusable four-slot [`super::IMlweEnvelopePopCapability`] conformance runner, types, and builders verifying all
//! `7` recipient keygen, `0x09` `T1` short-key PoP (`CompressingRegimeB` and `StatisticallyBindingRegimeA`),
//! `E81` `I_ν`-omitted stream masking/unmasking, single-use pre-effect move recovery, swap-refusal, and
//! secret-redaction/zeroization laws.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};

use crate::abdlop_commitment::AbdlopBindingRegime;
use crate::discrete_gaussian::MIN_SAMPLER_SEED_BYTE_LENGTH;
use crate::ntt_ring::SignedPolynomial;

use super::interface::{
    MlweEnvelopeParameterSet, MlweEnvelopePopError, MlweParameterPreset,
    MlwePopRegistrationContext, MlweSecurityCategory, POP_BINDING_DIGEST_BYTES,
};
use super::interface_envelope_ops::IMlweEnvelopePopCapability;
use super::mock::{
    DEFAULT_MLWE_PARAMETER_SET_DIGEST, DEFAULT_MLWE_TEST_SEED,
    MlwePopRegistrationContextConstructorParamsOverrides, SeededMlweParameterSetParams,
    build_mlwe_pop_registration_context, build_seeded_e_rest_vector,
    build_seeded_mlwe_parameter_set,
};
use super::mock_conformance_envelope_laws::verify_all_mlwe_conformance_laws;

/// Persisted regression fixture replayed ahead of `SHAKE256`-seeded samples in [`run_mlwe_envelope_pop_conformance`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct MlweEnvelopePopConformanceRegressionCase {
    /// Governing validated `Module-LWE` envelope and `T1` PoP parameter set.
    pub parameters: MlweEnvelopeParameterSet,
    /// Validated `T1` PoP registration context matching `parameters.security_category()`.
    pub registration_context: MlwePopRegistrationContext,
    /// Non-zero `64`-byte deployment `parameter_set_digest`.
    pub parameter_set_digest: [u8; POP_BINDING_DIGEST_BYTES],
    /// Zeroize-on-drop `SecretWrapper` sampler seed (`32..=1024` B).
    pub sampler_seed: SecretWrapper,
    /// `e_rest_len` non-zero `Primary256` credential tail polynomials within `[-payload_abs_bound, payload_abs_bound]`.
    pub e_rest_polynomials: Vec<SignedPolynomial>,
}

/// Collaborator dependency slot for [`run_mlwe_envelope_pop_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlweEnvelopePopConformanceDeps<'a, C> {
    /// Algebraic capability implementation under conformance verification.
    pub capability: &'a C,
}

/// Control parameters slot for [`run_mlwe_envelope_pop_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MlweEnvelopePopConformanceParams {
    /// Number of deterministic `SHAKE256`-seeded samples verified per parameter set.
    pub sample_count: u32,
    /// `32`-byte deterministic `SHAKE256` seed.
    pub seed: [u8; 32],
}

/// Runtime payload of `Module-LWE` parameter sets and persisted regression cases for [`run_mlwe_envelope_pop_conformance`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct MlweEnvelopePopConformancePayload {
    /// Parameter sets spanning Category 3 and Category 5 across `CompressingRegimeB` and `StatisticallyBindingRegimeA`.
    pub parameter_sets: Vec<MlweEnvelopeParameterSet>,
    /// Persisted regression cases replayed ahead of seeded sample generation.
    pub regression_cases: Vec<MlweEnvelopePopConformanceRegressionCase>,
}

/// Success return value of [`run_mlwe_envelope_pop_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MlweEnvelopePopConformanceSuccessReturn {
    /// Total number of persisted and seeded conformance cases verified across all `7` laws.
    pub cases_verified: usize,
}

/// Closed identifier enumerating all `7` `Module-LWE` keygen, `T1` short-key PoP, `E81` stream-envelope, single-use, and redaction laws.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlweEnvelopePopConformanceCheck {
    /// Deterministic `(matrix_seed_b, t_B, s_B)` key generation and bit-packed / `SecretWrapper` key codec round-trips.
    RecipientKeygenDeterminismAndPackingRoundTrip,
    /// `0x09` `ctMlwePopVerify` `T1` short-key PoP completeness and context-binding refusals under `CompressingRegimeB` (`LC-08`).
    T1ShortKeyPopRegimeBCompletenessAndBinding,
    /// `0x09` `ctMlwePopVerify` `T1` short-key PoP completeness and proof-tamper refusals under `StatisticallyBindingRegimeA` (`LC-08`).
    T1ShortKeyPopRegimeACompletenessAndTamperRefusal,
    /// Zero-error balanced base-`3` KEM + `E81` `I_ν`-omitted `8 * e_{rest}` stream mask/unmask exact round-trip (`CR-04`).
    E81StreamMaskUnmaskZeroErrorRoundTrip,
    /// `SingleUseWrapper` wrap-seed pre-commit move recovery and non-consuming `inspect_single_use_wrap_coins` custody (`CR-04`).
    SingleUseSeedAndWrapCoinsPreEffectRecovery,
    /// Constant-time KEM/stream noise-box and algebra/credential-form swap refusals (`CR-04`).
    CrossKeyCoinAndAlgebraSwapRefusal,
    /// Secret-free `Debug`/`Display` redaction across secret containers and move-only recovery errors (`CR-04`).
    SecretRedactionAndZeroizationSafety,
}

impl MlweEnvelopePopConformanceCheck {
    /// Complete ordered array of all `7` closed [`MlweEnvelopePopConformanceCheck`] variants in ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::RecipientKeygenDeterminismAndPackingRoundTrip,
        Self::T1ShortKeyPopRegimeBCompletenessAndBinding,
        Self::T1ShortKeyPopRegimeACompletenessAndTamperRefusal,
        Self::E81StreamMaskUnmaskZeroErrorRoundTrip,
        Self::SingleUseSeedAndWrapCoinsPreEffectRecovery,
        Self::CrossKeyCoinAndAlgebraSwapRefusal,
        Self::SecretRedactionAndZeroizationSafety,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RecipientKeygenDeterminismAndPackingRoundTrip => {
                "recipient_keygen_determinism_and_packing_round_trip"
            }
            Self::T1ShortKeyPopRegimeBCompletenessAndBinding => {
                "t1_short_key_pop_regime_b_completeness_and_binding"
            }
            Self::T1ShortKeyPopRegimeACompletenessAndTamperRefusal => {
                "t1_short_key_pop_regime_a_completeness_and_tamper_refusal"
            }
            Self::E81StreamMaskUnmaskZeroErrorRoundTrip => {
                "e81_stream_mask_unmask_zero_error_round_trip"
            }
            Self::SingleUseSeedAndWrapCoinsPreEffectRecovery => {
                "single_use_seed_and_wrap_coins_pre_effect_recovery"
            }
            Self::CrossKeyCoinAndAlgebraSwapRefusal => "cross_key_coin_and_algebra_swap_refusal",
            Self::SecretRedactionAndZeroizationSafety => "secret_redaction_and_zeroization_safety",
        }
    }
}

/// Typed conformance violation returned by [`run_mlwe_envelope_pop_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MlweEnvelopePopConformanceError {
    /// Capability returned an unexpected error on a valid conformance case.
    OperationFailed {
        /// Violated conformance check identifier.
        check: MlweEnvelopePopConformanceCheck,
        /// Security category of the failing case.
        category: MlweSecurityCategory,
        /// `T1` PoP `ABDLOP` binding regime of the failing case.
        regime: AbdlopBindingRegime,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Underlying [`MlweEnvelopePopError`] surfaced by the capability.
        error: Box<MlweEnvelopePopError>,
    },
    /// Capability output violated a determinism, round-trip, recovery, or redaction law.
    LawViolated {
        /// Violated conformance check identifier.
        check: MlweEnvelopePopConformanceCheck,
        /// Security category of the failing case.
        category: MlweSecurityCategory,
        /// `T1` PoP `ABDLOP` binding regime of the failing case.
        regime: AbdlopBindingRegime,
        /// Regression or seeded sample index.
        sample_index: u64,
    },
    /// Capability failed to refuse a swapped context, tampered ciphertext/proof, or invalid single-use seed.
    RefusalContractBroken {
        /// Violated conformance check identifier.
        check: MlweEnvelopePopConformanceCheck,
        /// Security category of the failing case.
        category: MlweSecurityCategory,
        /// `T1` PoP `ABDLOP` binding regime of the failing case.
        regime: AbdlopBindingRegime,
        /// Regression or seeded sample index.
        sample_index: u64,
        /// Error returned by the capability, or `None` when it unexpectedly returned `Ok`.
        actual_error: Option<Box<MlweEnvelopePopError>>,
    },
}

impl Display for MlweEnvelopePopConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationFailed {
                check,
                category,
                regime,
                sample_index,
                error,
            } => write!(
                f,
                "conformance check {} failed on ({}, {}, sample {}): {}",
                check.name(),
                category.name(),
                regime.name(),
                sample_index,
                error
            ),
            Self::LawViolated {
                check,
                category,
                regime,
                sample_index,
            } => write!(
                f,
                "conformance check {} law violated on ({}, {}, sample {})",
                check.name(),
                category.name(),
                regime.name(),
                sample_index
            ),
            Self::RefusalContractBroken {
                check,
                category,
                regime,
                sample_index,
                actual_error,
            } => write!(
                f,
                "conformance check {} refusal broken on ({}, {}, sample {}): {:?}",
                check.name(),
                category.name(),
                regime.name(),
                sample_index,
                actual_error
            ),
        }
    }
}

impl Error for MlweEnvelopePopConformanceError {}

/// Two-arm return type for [`run_mlwe_envelope_pop_conformance`].
pub type MlweEnvelopePopConformanceReturn =
    Result<MlweEnvelopePopConformanceSuccessReturn, MlweEnvelopePopConformanceError>;

/// Optional field overrides for [`build_mlwe_envelope_pop_conformance_regression_case`].
#[derive(Clone, Default)]
pub struct MlweEnvelopePopConformanceRegressionCaseOverrides {
    /// Optional replacement [`MlweEnvelopeParameterSet`].
    pub parameters: Option<MlweEnvelopeParameterSet>,
    /// Optional replacement [`MlwePopRegistrationContext`].
    pub registration_context: Option<MlwePopRegistrationContext>,
    /// Optional replacement `parameter_set_digest`.
    pub parameter_set_digest: Option<[u8; POP_BINDING_DIGEST_BYTES]>,
    /// Optional replacement `sampler_seed`.
    pub sampler_seed: Option<SecretWrapper>,
    /// Optional replacement `e_rest_polynomials`.
    pub e_rest_polynomials: Option<Vec<SignedPolynomial>>,
}

/// Builds a valid [`MlweEnvelopePopConformanceRegressionCase`].
pub fn build_mlwe_envelope_pop_conformance_regression_case(
    overrides: MlweEnvelopePopConformanceRegressionCaseOverrides,
) -> MlweEnvelopePopConformanceRegressionCase {
    let parameters = overrides.parameters.unwrap_or_else(|| {
        MlweEnvelopeParameterSet::from_preset(MlweParameterPreset::Cat3SubgaussianFo)
            .expect("Cat3SubgaussianFo preset builds cleanly")
    });
    let default_algebra = match parameters.security_category() {
        MlweSecurityCategory::Cat3 => {
            protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier::ModuleLweCat3
        }
        MlweSecurityCategory::Cat5 => {
            protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier::ModuleLweCat5
        }
    };
    let registration_context = overrides.registration_context.unwrap_or_else(|| {
        build_mlwe_pop_registration_context(MlwePopRegistrationContextConstructorParamsOverrides {
            envelope_algebra: Some(default_algebra),
            ..Default::default()
        })
    });
    let parameter_set_digest = overrides
        .parameter_set_digest
        .unwrap_or(DEFAULT_MLWE_PARAMETER_SET_DIGEST);
    let sampler_seed = overrides.sampler_seed.unwrap_or_else(|| {
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
            }),
            secret_bytes: Some(DEFAULT_MLWE_TEST_SEED.to_vec()),
        })
    });
    let e_rest_polynomials = overrides
        .e_rest_polynomials
        .unwrap_or_else(|| build_seeded_e_rest_vector(&parameters, DEFAULT_MLWE_TEST_SEED, 0));
    MlweEnvelopePopConformanceRegressionCase {
        parameters,
        registration_context,
        parameter_set_digest,
        sampler_seed,
        e_rest_polynomials,
    }
}

/// Optional overrides for [`build_mlwe_envelope_pop_conformance_deps`], implementing [`Default`] without `C: Default`.
pub struct MlweEnvelopePopConformanceDepsOverrides<'a, C> {
    /// Optional replacement borrowed capability reference.
    pub capability: Option<&'a C>,
}

impl<C> Default for MlweEnvelopePopConformanceDepsOverrides<'_, C> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`MlweEnvelopePopConformanceDeps`], handing borrowed `capability` ahead of `overrides`.
pub fn build_mlwe_envelope_pop_conformance_deps<'a, C: IMlweEnvelopePopCapability>(
    capability: &'a C,
    overrides: MlweEnvelopePopConformanceDepsOverrides<'a, C>,
) -> MlweEnvelopePopConformanceDeps<'a, C> {
    MlweEnvelopePopConformanceDeps {
        capability: overrides.capability.unwrap_or(capability),
    }
}

/// Optional field overrides for [`build_mlwe_envelope_pop_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlweEnvelopePopConformanceParamsOverrides {
    /// Optional replacement `sample_count` (`1` by default).
    pub sample_count: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`MlweEnvelopePopConformanceParams`].
pub fn build_mlwe_envelope_pop_conformance_params(
    overrides: MlweEnvelopePopConformanceParamsOverrides,
) -> MlweEnvelopePopConformanceParams {
    MlweEnvelopePopConformanceParams {
        sample_count: overrides.sample_count.unwrap_or(1),
        seed: overrides.seed.unwrap_or(DEFAULT_MLWE_TEST_SEED),
    }
}

/// Optional field overrides for [`build_mlwe_envelope_pop_conformance_payload`].
#[derive(Clone, Default)]
pub struct MlweEnvelopePopConformancePayloadOverrides {
    /// Optional replacement `parameter_sets` (`Cat3`/`Cat5` across `CompressingRegimeB` and `StatisticallyBindingRegimeA` by default).
    pub parameter_sets: Option<Vec<MlweEnvelopeParameterSet>>,
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<MlweEnvelopePopConformanceRegressionCase>>,
}

/// Builds valid [`MlweEnvelopePopConformancePayload`] spanning Category 3 and Category 5 across both binding regimes.
pub fn build_mlwe_envelope_pop_conformance_payload(
    overrides: MlweEnvelopePopConformancePayloadOverrides,
) -> MlweEnvelopePopConformancePayload {
    let parameter_sets = overrides.parameter_sets.unwrap_or_else(|| {
        vec![
            build_seeded_mlwe_parameter_set(SeededMlweParameterSetParams {
                security_category: MlweSecurityCategory::Cat3,
                pop_regime: AbdlopBindingRegime::CompressingRegimeB,
            }),
            build_seeded_mlwe_parameter_set(SeededMlweParameterSetParams {
                security_category: MlweSecurityCategory::Cat3,
                pop_regime: AbdlopBindingRegime::StatisticallyBindingRegimeA,
            }),
            build_seeded_mlwe_parameter_set(SeededMlweParameterSetParams {
                security_category: MlweSecurityCategory::Cat5,
                pop_regime: AbdlopBindingRegime::CompressingRegimeB,
            }),
            build_seeded_mlwe_parameter_set(SeededMlweParameterSetParams {
                security_category: MlweSecurityCategory::Cat5,
                pop_regime: AbdlopBindingRegime::StatisticallyBindingRegimeA,
            }),
        ]
    });
    let regression_cases = overrides.regression_cases.unwrap_or_else(|| {
        vec![build_mlwe_envelope_pop_conformance_regression_case(
            MlweEnvelopePopConformanceRegressionCaseOverrides::default(),
        )]
    });
    MlweEnvelopePopConformancePayload {
        parameter_sets,
        regression_cases,
    }
}

/// Optional field overrides for [`build_mlwe_envelope_pop_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MlweEnvelopePopConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` (`5` by default).
    pub cases_verified: Option<usize>,
}

/// Builds valid [`MlweEnvelopePopConformanceSuccessReturn`].
pub fn build_mlwe_envelope_pop_conformance_success_return(
    overrides: MlweEnvelopePopConformanceSuccessReturnOverrides,
) -> MlweEnvelopePopConformanceSuccessReturn {
    MlweEnvelopePopConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(5),
    }
}

/// Optional field overrides for [`build_mlwe_envelope_pop_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweEnvelopePopConformanceErrorOverrides {
    /// Optional replacement [`MlweEnvelopePopConformanceError`].
    pub error: Option<MlweEnvelopePopConformanceError>,
}

/// Builds valid [`MlweEnvelopePopConformanceError`].
pub fn build_mlwe_envelope_pop_conformance_error(
    overrides: MlweEnvelopePopConformanceErrorOverrides,
) -> MlweEnvelopePopConformanceError {
    overrides
        .error
        .unwrap_or(MlweEnvelopePopConformanceError::LawViolated {
            check: MlweEnvelopePopConformanceCheck::RecipientKeygenDeterminismAndPackingRoundTrip,
            category: MlweSecurityCategory::Cat3,
            regime: AbdlopBindingRegime::CompressingRegimeB,
            sample_index: 0,
        })
}

/// Runs all `7` [`MlweEnvelopePopConformanceCheck`] laws across persisted regression cases and deterministic
/// `SHAKE256`-seeded Category 3 and Category 5 samples (`CompressingRegimeB` and `StatisticallyBindingRegimeA`).
pub fn run_mlwe_envelope_pop_conformance<C: IMlweEnvelopePopCapability>(
    deps: &MlweEnvelopePopConformanceDeps<'_, C>,
    params: MlweEnvelopePopConformanceParams,
    payload: MlweEnvelopePopConformancePayload,
) -> MlweEnvelopePopConformanceReturn {
    verify_all_mlwe_conformance_laws(deps.capability, params, &payload)
}
