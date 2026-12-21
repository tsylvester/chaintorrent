//! `IdentityDeclarationConformanceCheck` and `IdentityDeclarationConformanceError` trait implementations, conformance builders, and mock conformance runner for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor,
    PublisherAuthorityBindingFormDescriptor,
};
use super::interface_conformance::{
    IdentityDeclarationConformanceCheck, IdentityDeclarationConformanceDeps,
    IdentityDeclarationConformanceError, IdentityDeclarationConformanceParams,
    IdentityDeclarationConformancePayload, IdentityDeclarationConformanceReturn,
    IdentityDeclarationConformanceSuccessReturn, IdentityDeclarationProductSample,
    IdentityDeclarationRegressionCase,
};
use super::interface_products::{
    DidAnchorRecordProduct, EscrowIdentityCommitmentProduct, PublisherAuthorityBindingProduct,
};
use super::mock::{
    DidAnchorRecordConstructorParamsOverrides, EscrowIdentityCommitmentConstructorParamsOverrides,
    PublisherAuthorityBindingConstructorParamsOverrides, build_did_anchor_record_product,
    build_escrow_identity_commitment_product, build_publisher_authority_binding_product,
};

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x42_u8; 32];
const DEFAULT_PROPTEST_CASES: u32 = 8;

impl IdentityDeclarationConformanceCheck {
    /// Complete ordered array of all seven closed [`IdentityDeclarationConformanceCheck`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::PublisherBindingValidRoundTrip,
        Self::PublisherBindingMalformedRefusal,
        Self::EscrowCommitmentValidRoundTrip,
        Self::EscrowCommitmentMalformedRefusal,
        Self::DidAnchorRecordValidRoundTrip,
        Self::DidAnchorRecordMalformedRefusal,
        Self::EmptyOrUnsupportedVersionRefused,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublisherBindingValidRoundTrip => "publisher_binding_valid_round_trip",
            Self::PublisherBindingMalformedRefusal => "publisher_binding_malformed_refusal",
            Self::EscrowCommitmentValidRoundTrip => "escrow_commitment_valid_round_trip",
            Self::EscrowCommitmentMalformedRefusal => "escrow_commitment_malformed_refusal",
            Self::DidAnchorRecordValidRoundTrip => "did_anchor_record_valid_round_trip",
            Self::DidAnchorRecordMalformedRefusal => "did_anchor_record_malformed_refusal",
            Self::EmptyOrUnsupportedVersionRefused => "empty_or_unsupported_version_refused",
        }
    }
}

impl Display for IdentityDeclarationConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed {
                check,
                minimized_regression: _,
                error,
            } => write!(
                f,
                "identity declaration conformance check {} failed valid sample decode or re-encode: {error}",
                check.name()
            ),
            Self::NonDeterministicReencode {
                check,
                minimized_regression: _,
                first_byte_length,
                second_byte_length,
            } => write!(
                f,
                "identity declaration conformance check {} observed non-deterministic re-encoding ({first_byte_length} bytes vs {second_byte_length} bytes)",
                check.name()
            ),
            Self::EmptyOrUnsupportedVersionAccepted {
                check,
                minimized_regression: _,
            } => write!(
                f,
                "identity declaration conformance check {} unexpectedly accepted an empty or unsupported-version encoding",
                check.name()
            ),
            Self::MalformedSampleAccepted {
                check,
                minimized_regression: _,
            } => write!(
                f,
                "identity declaration conformance check {} unexpectedly accepted a malformed product encoding",
                check.name()
            ),
        }
    }
}

impl Error for IdentityDeclarationConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleDecodeFailed { error, .. } => Some(error),
            Self::NonDeterministicReencode { .. }
            | Self::EmptyOrUnsupportedVersionAccepted { .. }
            | Self::MalformedSampleAccepted { .. } => None,
        }
    }
}

pub(super) fn default_persisted_regression_cases() -> Vec<IdentityDeclarationRegressionCase> {
    vec![
        IdentityDeclarationRegressionCase {
            check: IdentityDeclarationConformanceCheck::PublisherBindingValidRoundTrip,
            sample: IdentityDeclarationProductSample::PublisherBinding(
                build_publisher_authority_binding_product(
                    PublisherAuthorityBindingConstructorParamsOverrides {
                        form_descriptor: Some(
                            PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                        ),
                        view: None,
                    },
                ),
            ),
        },
        IdentityDeclarationRegressionCase {
            check: IdentityDeclarationConformanceCheck::EscrowCommitmentValidRoundTrip,
            sample: IdentityDeclarationProductSample::EscrowCommitment(
                build_escrow_identity_commitment_product(
                    EscrowIdentityCommitmentConstructorParamsOverrides {
                        form_descriptor: Some(
                            EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
                        ),
                        view: None,
                    },
                ),
            ),
        },
        IdentityDeclarationRegressionCase {
            check: IdentityDeclarationConformanceCheck::DidAnchorRecordValidRoundTrip,
            sample: IdentityDeclarationProductSample::DidAnchorRecord(
                build_did_anchor_record_product(DidAnchorRecordConstructorParamsOverrides {
                    form_descriptor: Some(DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp),
                    view: None,
                }),
            ),
        },
        IdentityDeclarationRegressionCase {
            check: IdentityDeclarationConformanceCheck::EmptyOrUnsupportedVersionRefused,
            sample: IdentityDeclarationProductSample::PublisherBinding(
                PublisherAuthorityBindingProduct {
                    form_descriptor:
                        PublisherAuthorityBindingFormDescriptor::BaseEvmIdentityBinding,
                    encoding: Vec::new(),
                },
            ),
        },
        IdentityDeclarationRegressionCase {
            check: IdentityDeclarationConformanceCheck::EmptyOrUnsupportedVersionRefused,
            sample: IdentityDeclarationProductSample::EscrowCommitment(
                EscrowIdentityCommitmentProduct {
                    form_descriptor: EscrowIdentityCommitmentFormDescriptor::InitialAssetEscrow,
                    encoding: vec![0_u8; 4],
                },
            ),
        },
        IdentityDeclarationRegressionCase {
            check: IdentityDeclarationConformanceCheck::EmptyOrUnsupportedVersionRefused,
            sample: IdentityDeclarationProductSample::DidAnchorRecord(DidAnchorRecordProduct {
                form_descriptor: DidAnchorRecordFormDescriptor::BaseEvmOnChainDigest,
                encoding: vec![2_u8; 4],
            }),
        },
    ]
}

/// Optional field overrides for [`build_identity_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationRegressionCaseOverrides {
    /// Optional replacement [`IdentityDeclarationConformanceCheck`].
    pub check: Option<IdentityDeclarationConformanceCheck>,
    /// Optional replacement [`IdentityDeclarationProductSample`].
    pub sample: Option<IdentityDeclarationProductSample>,
}

/// Builds a valid [`IdentityDeclarationRegressionCase`].
pub fn build_identity_declaration_regression_case(
    overrides: IdentityDeclarationRegressionCaseOverrides,
) -> IdentityDeclarationRegressionCase {
    IdentityDeclarationRegressionCase {
        check: overrides
            .check
            .unwrap_or(IdentityDeclarationConformanceCheck::PublisherBindingValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            IdentityDeclarationProductSample::PublisherBinding(
                build_publisher_authority_binding_product(
                    PublisherAuthorityBindingConstructorParamsOverrides::default(),
                ),
            )
        }),
    }
}

/// Optional field overrides for [`build_identity_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationConformanceDepsOverrides;

/// Builds [`IdentityDeclarationConformanceDeps`].
pub fn build_identity_declaration_conformance_deps(
    _overrides: IdentityDeclarationConformanceDepsOverrides,
) -> IdentityDeclarationConformanceDeps {
    IdentityDeclarationConformanceDeps
}

/// Optional field overrides for [`build_identity_declaration_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationConformanceParamsOverrides {
    /// Optional replacement per-strategy `proptest` case count.
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`IdentityDeclarationConformanceParams`].
pub fn build_identity_declaration_conformance_params(
    overrides: IdentityDeclarationConformanceParamsOverrides,
) -> IdentityDeclarationConformanceParams {
    IdentityDeclarationConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(DEFAULT_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Optional field overrides for [`build_identity_declaration_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationConformancePayloadOverrides {
    /// Optional replacement persisted regression fixture list.
    pub regression_cases: Option<Vec<IdentityDeclarationRegressionCase>>,
}

/// Builds [`IdentityDeclarationConformancePayload`] populated with default persisted regression fixtures.
pub fn build_identity_declaration_conformance_payload(
    overrides: IdentityDeclarationConformancePayloadOverrides,
) -> IdentityDeclarationConformancePayload {
    IdentityDeclarationConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_persisted_regression_cases),
    }
}

/// Optional field overrides for [`build_identity_declaration_conformance_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IdentityDeclarationConformanceSuccessReturnOverrides {
    /// Optional replacement set of verified checks.
    pub verified_checks: Option<BTreeSet<IdentityDeclarationConformanceCheck>>,
    /// Optional replacement verified regression case count.
    pub regression_cases_verified: Option<usize>,
    /// Optional replacement total verified sample count.
    pub samples_verified: Option<usize>,
}

/// Builds [`IdentityDeclarationConformanceSuccessReturn`].
pub fn build_identity_declaration_conformance_success_return(
    overrides: IdentityDeclarationConformanceSuccessReturnOverrides,
) -> IdentityDeclarationConformanceSuccessReturn {
    IdentityDeclarationConformanceSuccessReturn {
        verified_checks: overrides
            .verified_checks
            .unwrap_or_else(|| BTreeSet::from(IdentityDeclarationConformanceCheck::ALL)),
        regression_cases_verified: overrides.regression_cases_verified.unwrap_or(6),
        samples_verified: overrides.samples_verified.unwrap_or(64),
    }
}

/// Deterministic mock double for [`super::run_identity_declaration_conformance`] matching [`super::IdentityDeclarationConformanceFn`].
pub fn mock_run_identity_declaration_conformance(
    _deps: &IdentityDeclarationConformanceDeps,
    _params: IdentityDeclarationConformanceParams,
    payload: IdentityDeclarationConformancePayload,
) -> IdentityDeclarationConformanceReturn {
    Ok(build_identity_declaration_conformance_success_return(
        IdentityDeclarationConformanceSuccessReturnOverrides {
            regression_cases_verified: Some(payload.regression_cases.len()),
            ..Default::default()
        },
    ))
}
