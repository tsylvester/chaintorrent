//! Test-support `Overrides`, `build_*` builders, and function mock [`mock_run_delivery_statements_conformance`] for four-slot conformance types.

#![allow(clippy::expect_used)]

use super::interface_error::{
    DeliveryStatementsConformanceCheck, DeliveryStatementsConformanceDeps,
    DeliveryStatementsConformanceParams, DeliveryStatementsConformancePayload,
    DeliveryStatementsConformanceReturn, DeliveryStatementsConformanceSuccessReturn,
    DeliveryStatementsError, DeliveryStatementsProductSample, DeliveryStatementsRegressionCase,
};
use super::mock::{DeliveryStatementConstructorParamsOverrides, build_delivery_statement_product};
use super::mock_proofs::{
    DeliveryProofConstructorParamsOverrides, RelatedDeliveryStatementProofPairOverrides,
    build_delivery_proof_product, build_related_delivery_statement_proof_pair,
};

/// Optional field overrides for [`build_delivery_statements_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatementsConformanceDepsOverrides;

/// Builds [`DeliveryStatementsConformanceDeps`].
pub fn build_delivery_statements_conformance_deps(
    _overrides: DeliveryStatementsConformanceDepsOverrides,
) -> DeliveryStatementsConformanceDeps {
    DeliveryStatementsConformanceDeps
}

/// Optional field overrides for [`build_delivery_statements_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatementsConformanceParamsOverrides {
    /// Optional replacement `proptest_cases` count (`4` by default).
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`DeliveryStatementsConformanceParams`].
pub fn build_delivery_statements_conformance_params(
    overrides: DeliveryStatementsConformanceParamsOverrides,
) -> DeliveryStatementsConformanceParams {
    DeliveryStatementsConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(4),
        seed: overrides.seed.unwrap_or([0x4D_u8; 32]),
    }
}

/// Optional field overrides for [`build_delivery_statements_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatementsRegressionCaseOverrides {
    /// Optional replacement [`DeliveryStatementsConformanceCheck`].
    pub check: Option<DeliveryStatementsConformanceCheck>,
    /// Optional replacement [`DeliveryStatementsProductSample`].
    pub sample: Option<DeliveryStatementsProductSample>,
}

/// Builds a valid [`DeliveryStatementsRegressionCase`].
pub fn build_delivery_statements_regression_case(
    overrides: DeliveryStatementsRegressionCaseOverrides,
) -> DeliveryStatementsRegressionCase {
    let check = overrides
        .check
        .unwrap_or(DeliveryStatementsConformanceCheck::DeliveryStatementValidRoundTrip);
    let sample = overrides.sample.unwrap_or_else(|| match check {
        DeliveryStatementsConformanceCheck::DeliveryStatementValidRoundTrip
        | DeliveryStatementsConformanceCheck::DeliveryStatementMalformedRefusal
        | DeliveryStatementsConformanceCheck::EntitlementScopeGrantRefusal => {
            DeliveryStatementsProductSample::DeliveryStatement(build_delivery_statement_product(
                DeliveryStatementConstructorParamsOverrides::default(),
            ))
        }
        DeliveryStatementsConformanceCheck::DeliveryProofValidRoundTrip
        | DeliveryStatementsConformanceCheck::DeliveryProofMalformedRefusal => {
            DeliveryStatementsProductSample::DeliveryProof(build_delivery_proof_product(
                DeliveryProofConstructorParamsOverrides::default(),
            ))
        }
        DeliveryStatementsConformanceCheck::RelatedStatementProofPairValid
        | DeliveryStatementsConformanceCheck::MismatchedStatementProofPairRefusal => {
            DeliveryStatementsProductSample::StatementProofPair(
                build_related_delivery_statement_proof_pair(
                    RelatedDeliveryStatementProofPairOverrides::default(),
                ),
            )
        }
    });
    DeliveryStatementsRegressionCase { check, sample }
}

/// Optional field overrides for [`build_delivery_statements_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatementsConformancePayloadOverrides {
    /// Optional replacement `regression_cases` vector.
    pub regression_cases: Option<Vec<DeliveryStatementsRegressionCase>>,
}

/// Builds [`DeliveryStatementsConformancePayload`].
pub fn build_delivery_statements_conformance_payload(
    overrides: DeliveryStatementsConformancePayloadOverrides,
) -> DeliveryStatementsConformancePayload {
    DeliveryStatementsConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_delivery_statements_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatementsConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` count.
    pub cases_verified: Option<usize>,
}

/// Builds [`DeliveryStatementsConformanceSuccessReturn`].
pub fn build_delivery_statements_conformance_success_return(
    overrides: DeliveryStatementsConformanceSuccessReturnOverrides,
) -> DeliveryStatementsConformanceSuccessReturn {
    DeliveryStatementsConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

pub(super) fn is_holder_assisted_grant_refusal<T>(
    outcome: Result<T, DeliveryStatementsError>,
) -> bool {
    match outcome {
        Err(error) => match error {
            DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope { .. } => true,
            DeliveryStatementsError::CanonicalCodec(_)
            | DeliveryStatementsError::SecretWrapper(_)
            | DeliveryStatementsError::DeploymentIdentity(_)
            | DeliveryStatementsError::MerkleCommitment(_)
            | DeliveryStatementsError::KeyCommitment(_)
            | DeliveryStatementsError::CredentialForms(_)
            | DeliveryStatementsError::EnvelopeForms(_)
            | DeliveryStatementsError::EmptyProductEncoding
            | DeliveryStatementsError::UnsupportedEncodingVersion { .. }
            | DeliveryStatementsError::UnknownIdentifierName { .. }
            | DeliveryStatementsError::UnknownU8WireCode { .. }
            | DeliveryStatementsError::UnknownU16WireCode { .. }
            | DeliveryStatementsError::DigestContextExceedsMaximum { .. }
            | DeliveryStatementsError::DigestTranscriptLengthOverflow { .. }
            | DeliveryStatementsError::IncompatibleCredentialFormForVerifier { .. }
            | DeliveryStatementsError::PurposeDisallowedForForm { .. }
            | DeliveryStatementsError::DeliveryStatementFormMismatch { .. }
            | DeliveryStatementsError::DeliveryProofFormMismatch { .. }
            | DeliveryStatementsError::DeliveryStatementVersionMismatch { .. }
            | DeliveryStatementsError::VerifierFormMismatch { .. }
            | DeliveryStatementsError::CredentialFormMismatch { .. }
            | DeliveryStatementsError::IdentityScopeMismatch { .. }
            | DeliveryStatementsError::ZeroChainId
            | DeliveryStatementsError::ZeroSettlementExpiry
            | DeliveryStatementsError::PrincipalFormMismatch { .. }
            | DeliveryStatementsError::InvalidPrincipalByteWidth { .. }
            | DeliveryStatementsError::EntitlementFormMismatch { .. }
            | DeliveryStatementsError::IncompatiblePrincipalAndEntitlementWidths { .. }
            | DeliveryStatementsError::InvalidEntitlementByteWidth { .. }
            | DeliveryStatementsError::NonInitialPqAnchorForm { .. }
            | DeliveryStatementsError::EntitlementRelationViolation { .. }
            | DeliveryStatementsError::IntervalTransitionViolation { .. }
            | DeliveryStatementsError::SelfTransferPrincipalRefused { .. }
            | DeliveryStatementsError::ZeroSharedT3ContextDigest
            | DeliveryStatementsError::ZeroPreviousEnvelopeDigest
            | DeliveryStatementsError::PublicKeySuiteMismatch
            | DeliveryStatementsError::EnvelopeParameterSetDigestMismatch
            | DeliveryStatementsError::UnchangedChainedEnvelope
            | DeliveryStatementsError::NonCanonicalEmbeddedSubframe
            | DeliveryStatementsError::ZeroSchnorrScalar
            | DeliveryStatementsError::NonCanonicalSchnorrScalarModulus { .. }
            | DeliveryStatementsError::ZeroBn254G2FirstMessage
            | DeliveryStatementsError::NonCanonicalBn254G2Coordinate
            | DeliveryStatementsError::ZeroLnp22RoundChallengeDigest { .. }
            | DeliveryStatementsError::DuplicateLnp22RoundChallengeDigest { .. }
            | DeliveryStatementsError::ZeroLnp22CommitmentAndOpeningBytes
            | DeliveryStatementsError::StatementProofRelationMismatch => false,
        },
        Ok(_) => false,
    }
}

/// Production-typed standalone function mock for [`super::run_delivery_statements_conformance`].
pub fn mock_run_delivery_statements_conformance(
    _deps: &DeliveryStatementsConformanceDeps,
    _params: DeliveryStatementsConformanceParams,
    _payload: DeliveryStatementsConformancePayload,
) -> DeliveryStatementsConformanceReturn {
    Ok(build_delivery_statements_conformance_success_return(
        DeliveryStatementsConformanceSuccessReturnOverrides::default(),
    ))
}
