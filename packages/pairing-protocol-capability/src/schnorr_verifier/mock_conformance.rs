//! [`SchnorrVerifierConformanceCheck`] identifier methods, [`SchnorrVerifierConformanceError`] formatting, `test-support` conformance/parity builders, and production-typed function mocks (`mock_run_schnorr_verifier_conformance`, `mock_run_cross_library_schnorr_verifier_parity`).

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashToScalarAlgorithmId, IHashToScalarCapability,
};
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, IPairingCapability, PairingCurveIdentifier,
};

use super::interface::SchnorrVerifierIdentifierDomain;
use super::interface_error::{
    CrossLibrarySchnorrVerifierParityDeps, CrossLibrarySchnorrVerifierParityParams,
    CrossLibrarySchnorrVerifierParityPayload, CrossLibrarySchnorrVerifierParityReturn,
    CrossLibrarySchnorrVerifierParitySuccessReturn, SchnorrVerifierConformanceCheck,
    SchnorrVerifierConformanceCheckAdmissionReturn, SchnorrVerifierConformanceDeps,
    SchnorrVerifierConformanceError, SchnorrVerifierConformanceParams,
    SchnorrVerifierConformancePayload, SchnorrVerifierConformanceReturn,
    SchnorrVerifierConformanceSuccessReturn, SchnorrVerifierError, SchnorrVerifierRegressionCase,
};
use super::interface_material::SchnorrVerifierCapability;
use super::mock::{
    SchnorrVerifierCapabilityConstructorParamsOverrides, build_schnorr_verifier_capability,
};

const DEFAULT_PROPTEST_CASES: u32 = 6;
const DEFAULT_CONFORMANCE_SEED_BYTE: u8 = 0x6A;
const DEFAULT_REGRESSION_SEED_BYTE: u8 = 0x33;
const DEFAULT_MUTATION_DELTA: u8 = 0x05;

impl SchnorrVerifierConformanceCheck {
    /// Complete ordered array of all eight closed [`SchnorrVerifierConformanceCheck`] variants.
    pub const ALL: [Self; 8] = [
        Self::CollaboratorAndSuiteAdmission,
        Self::ValidMintAndReplacementAcceptance,
        Self::ValidChainedResaleAndAssetGrantAcceptance,
        Self::AlternativeDConjunctivePairingHalfAcceptance,
        Self::EntitlementScopeGrantRefusal,
        Self::StatementAndTranscriptMutationRejection,
        Self::FirstMessageAndResponseMutationRejection,
        Self::ContractStateContradictionRejection,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance obligation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CollaboratorAndSuiteAdmission => "collaborator_and_suite_admission",
            Self::ValidMintAndReplacementAcceptance => "valid_mint_and_replacement_acceptance",
            Self::ValidChainedResaleAndAssetGrantAcceptance => {
                "valid_chained_resale_and_asset_grant_acceptance"
            }
            Self::AlternativeDConjunctivePairingHalfAcceptance => {
                "alternative_d_conjunctive_pairing_half_acceptance"
            }
            Self::EntitlementScopeGrantRefusal => "entitlement_scope_grant_refusal",
            Self::StatementAndTranscriptMutationRejection => {
                "statement_and_transcript_mutation_rejection"
            }
            Self::FirstMessageAndResponseMutationRejection => {
                "first_message_and_response_mutation_rejection"
            }
            Self::ContractStateContradictionRejection => "contract_state_contradiction_rejection",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=8_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::CollaboratorAndSuiteAdmission => 1_u8,
            Self::ValidMintAndReplacementAcceptance => 2_u8,
            Self::ValidChainedResaleAndAssetGrantAcceptance => 3_u8,
            Self::AlternativeDConjunctivePairingHalfAcceptance => 4_u8,
            Self::EntitlementScopeGrantRefusal => 5_u8,
            Self::StatementAndTranscriptMutationRejection => 6_u8,
            Self::FirstMessageAndResponseMutationRejection => 7_u8,
            Self::ContractStateContradictionRejection => 8_u8,
        }
    }

    /// Admits boundary text matching a declared [`SchnorrVerifierConformanceCheck`] spelling.
    pub fn try_from_name(name: &str) -> SchnorrVerifierConformanceCheckAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::ConformanceCheck,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for SchnorrVerifierConformanceCheck {
    type Error = SchnorrVerifierError;

    fn try_from(value: &str) -> SchnorrVerifierConformanceCheckAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Display for SchnorrVerifierConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "schnorr_verifier conformance check {} failed: {}",
            self.failed_check.name(),
            self.detail
        )
    }
}

impl Error for SchnorrVerifierConformanceError {}

/// Optional field overrides for [`build_schnorr_verifier_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchnorrVerifierRegressionCaseOverrides {
    /// Optional replacement `label`.
    pub label: Option<String>,
    /// Optional replacement `seed_byte` (`1..=200`).
    pub seed_byte: Option<u8>,
    /// Optional replacement `use_protocol64_addressing`.
    pub use_protocol64_addressing: Option<bool>,
    /// Optional replacement nonzero `mutation_delta`.
    pub mutation_delta: Option<u8>,
}

/// Builds a valid [`SchnorrVerifierRegressionCase`].
#[must_use]
pub fn build_schnorr_verifier_regression_case(
    overrides: SchnorrVerifierRegressionCaseOverrides,
) -> SchnorrVerifierRegressionCase {
    let raw_seed = overrides.seed_byte.unwrap_or(DEFAULT_REGRESSION_SEED_BYTE);
    let seed_byte = raw_seed.clamp(1_u8, 200_u8);
    let raw_delta = overrides.mutation_delta.unwrap_or(DEFAULT_MUTATION_DELTA);
    let mutation_delta = if raw_delta == 0_u8 { 1_u8 } else { raw_delta };
    SchnorrVerifierRegressionCase {
        label: overrides
            .label
            .unwrap_or_else(|| String::from("default_schnorr_verifier_regression")),
        seed_byte,
        use_protocol64_addressing: overrides.use_protocol64_addressing.unwrap_or(false),
        mutation_delta,
    }
}

/// Generic optional field overrides for [`build_schnorr_verifier_conformance_deps`] without `Default` bounds on `P` or `H`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierConformanceDepsOverrides<P, H> {
    /// Optional replacement [`SchnorrVerifierCapability`].
    pub capability: Option<SchnorrVerifierCapability<P, H>>,
}

impl<P, H> Default for SchnorrVerifierConformanceDepsOverrides<P, H> {
    fn default() -> Self {
        Self { capability: None }
    }
}

/// Builds [`SchnorrVerifierConformanceDeps`] from handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_schnorr_verifier_conformance_deps<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    pairing: P,
    scalar_hash: H,
    overrides: SchnorrVerifierConformanceDepsOverrides<P, H>,
) -> SchnorrVerifierConformanceDeps<P, H> {
    SchnorrVerifierConformanceDeps {
        capability: overrides.capability.unwrap_or_else(|| {
            build_schnorr_verifier_capability(
                pairing,
                scalar_hash,
                SchnorrVerifierCapabilityConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_schnorr_verifier_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrVerifierConformanceParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_scalar_hash_algorithm`.
    pub expected_scalar_hash_algorithm: Option<HashToScalarAlgorithmId>,
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`SchnorrVerifierConformanceParams`].
#[must_use]
pub fn build_schnorr_verifier_conformance_params(
    overrides: SchnorrVerifierConformanceParamsOverrides,
) -> SchnorrVerifierConformanceParams {
    SchnorrVerifierConformanceParams {
        expected_curve: overrides
            .expected_curve
            .unwrap_or(PairingCurveIdentifier::Bn254),
        expected_scalar_hash_algorithm: overrides
            .expected_scalar_hash_algorithm
            .unwrap_or(HashToScalarAlgorithmId::CShake256Wide),
        proptest_cases: overrides.proptest_cases.unwrap_or(DEFAULT_PROPTEST_CASES),
        seed: overrides
            .seed
            .unwrap_or([DEFAULT_CONFORMANCE_SEED_BYTE; 32]),
    }
}

/// Optional field overrides for [`build_schnorr_verifier_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchnorrVerifierConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<SchnorrVerifierRegressionCase>>,
}

/// Builds [`SchnorrVerifierConformancePayload`] with one default persisted regression case.
#[must_use]
pub fn build_schnorr_verifier_conformance_payload(
    overrides: SchnorrVerifierConformancePayloadOverrides,
) -> SchnorrVerifierConformancePayload {
    SchnorrVerifierConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_else(|| {
            vec![build_schnorr_verifier_regression_case(
                SchnorrVerifierRegressionCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_schnorr_verifier_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrVerifierConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`SchnorrVerifierConformanceSuccessReturn`].
#[must_use]
pub fn build_schnorr_verifier_conformance_success_return(
    overrides: SchnorrVerifierConformanceSuccessReturnOverrides,
) -> SchnorrVerifierConformanceSuccessReturn {
    SchnorrVerifierConformanceSuccessReturn {
        cases_verified: overrides
            .cases_verified
            .unwrap_or(SchnorrVerifierConformanceCheck::ALL.len()),
    }
}

/// Optional field overrides for [`build_schnorr_verifier_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchnorrVerifierConformanceErrorOverrides {
    /// Optional replacement `failed_check`.
    pub failed_check: Option<SchnorrVerifierConformanceCheck>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
    /// Optional explicit override for `minimized_regression`.
    pub minimized_regression: Option<Option<Box<SchnorrVerifierRegressionCase>>>,
}

/// Builds [`SchnorrVerifierConformanceError`].
#[must_use]
pub fn build_schnorr_verifier_conformance_error(
    overrides: SchnorrVerifierConformanceErrorOverrides,
) -> SchnorrVerifierConformanceError {
    SchnorrVerifierConformanceError {
        failed_check: overrides
            .failed_check
            .unwrap_or(SchnorrVerifierConformanceCheck::CollaboratorAndSuiteAdmission),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("conformance check failed")),
        minimized_regression: overrides.minimized_regression.unwrap_or(None),
    }
}

/// Production-typed four-slot function mock matching [`super::SchnorrVerifierConformanceFn`].
pub fn mock_run_schnorr_verifier_conformance<
    P: IPairingCapability,
    H: IHashToScalarCapability + 'static,
>(
    _deps: &SchnorrVerifierConformanceDeps<P, H>,
    _params: SchnorrVerifierConformanceParams,
    _payload: SchnorrVerifierConformancePayload,
) -> SchnorrVerifierConformanceReturn {
    Ok(build_schnorr_verifier_conformance_success_return(
        SchnorrVerifierConformanceSuccessReturnOverrides::default(),
    ))
}

/// Generic optional field overrides for [`build_cross_library_schnorr_verifier_parity_deps`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossLibrarySchnorrVerifierParityDepsOverrides<PL, HL, PR, HR> {
    /// Optional replacement `left`.
    pub left: Option<SchnorrVerifierCapability<PL, HL>>,
    /// Optional replacement `right`.
    pub right: Option<SchnorrVerifierCapability<PR, HR>>,
}

impl<PL, HL, PR, HR> Default for CrossLibrarySchnorrVerifierParityDepsOverrides<PL, HL, PR, HR> {
    fn default() -> Self {
        Self {
            left: None,
            right: None,
        }
    }
}

/// Builds [`CrossLibrarySchnorrVerifierParityDeps`] from handed left and right collaborator pairs.
#[must_use]
pub fn build_cross_library_schnorr_verifier_parity_deps<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    left_pairing: PL,
    left_hash: HL,
    right_pairing: PR,
    right_hash: HR,
    overrides: CrossLibrarySchnorrVerifierParityDepsOverrides<PL, HL, PR, HR>,
) -> CrossLibrarySchnorrVerifierParityDeps<PL, HL, PR, HR> {
    let left_curve = left_pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let left_alg = left_hash.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
    let right_curve = right_pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let right_alg = right_hash.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload);
    CrossLibrarySchnorrVerifierParityDeps {
        left: overrides.left.unwrap_or_else(|| {
            build_schnorr_verifier_capability(
                left_pairing,
                left_hash,
                SchnorrVerifierCapabilityConstructorParamsOverrides {
                    expected_curve: Some(left_curve),
                    expected_scalar_hash_algorithm: Some(left_alg),
                },
            )
        }),
        right: overrides.right.unwrap_or_else(|| {
            build_schnorr_verifier_capability(
                right_pairing,
                right_hash,
                SchnorrVerifierCapabilityConstructorParamsOverrides {
                    expected_curve: Some(right_curve),
                    expected_scalar_hash_algorithm: Some(right_alg),
                },
            )
        }),
    }
}

/// Optional field overrides for [`build_cross_library_schnorr_verifier_parity_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibrarySchnorrVerifierParityParamsOverrides {
    /// Optional replacement `expected_curve`.
    pub expected_curve: Option<PairingCurveIdentifier>,
}

/// Builds [`CrossLibrarySchnorrVerifierParityParams`].
#[must_use]
pub fn build_cross_library_schnorr_verifier_parity_params(
    overrides: CrossLibrarySchnorrVerifierParityParamsOverrides,
) -> CrossLibrarySchnorrVerifierParityParams {
    CrossLibrarySchnorrVerifierParityParams {
        expected_curve: overrides
            .expected_curve
            .unwrap_or(PairingCurveIdentifier::Bn254),
    }
}

/// Optional field overrides for [`build_cross_library_schnorr_verifier_parity_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrossLibrarySchnorrVerifierParityPayloadOverrides {
    /// Optional replacement `fixtures`.
    pub fixtures: Option<Vec<SchnorrVerifierRegressionCase>>,
}

/// Builds [`CrossLibrarySchnorrVerifierParityPayload`] with one default parity fixture.
#[must_use]
pub fn build_cross_library_schnorr_verifier_parity_payload(
    overrides: CrossLibrarySchnorrVerifierParityPayloadOverrides,
) -> CrossLibrarySchnorrVerifierParityPayload {
    CrossLibrarySchnorrVerifierParityPayload {
        fixtures: overrides.fixtures.unwrap_or_else(|| {
            vec![build_schnorr_verifier_regression_case(
                SchnorrVerifierRegressionCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_cross_library_schnorr_verifier_parity_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CrossLibrarySchnorrVerifierParitySuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`CrossLibrarySchnorrVerifierParitySuccessReturn`].
#[must_use]
pub fn build_cross_library_schnorr_verifier_parity_success_return(
    overrides: CrossLibrarySchnorrVerifierParitySuccessReturnOverrides,
) -> CrossLibrarySchnorrVerifierParitySuccessReturn {
    CrossLibrarySchnorrVerifierParitySuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(8),
    }
}

/// Production-typed four-slot function mock matching [`super::CrossLibrarySchnorrVerifierParityFn`].
pub fn mock_run_cross_library_schnorr_verifier_parity<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    _deps: &CrossLibrarySchnorrVerifierParityDeps<PL, HL, PR, HR>,
    _params: CrossLibrarySchnorrVerifierParityParams,
    _payload: CrossLibrarySchnorrVerifierParityPayload,
) -> CrossLibrarySchnorrVerifierParityReturn {
    Ok(build_cross_library_schnorr_verifier_parity_success_return(
        CrossLibrarySchnorrVerifierParitySuccessReturnOverrides::default(),
    ))
}
