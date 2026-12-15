//! Reusable four-slot product-form conformance runner `run_deployment_identity_form_conformance` with persisted regression replay.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};

use super::interface::{
    CompatibilitySuiteId, ContentTermsProduct, DeploymentId, DeploymentIdFormDescriptor,
    DeploymentIdentityError, EntitlementId, IntervalIndex, ParameterSetDigest, PaymentAssetId,
    PrincipalId, SingleUseDeploymentId, SingleUseDeploymentIdTryNewReturn,
};

/// Closed identifier naming every valid round-trip, deterministic re-encoding, and malformed-refusal conformance check across [`super`]'s nine boundary products.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentIdentityConformanceCheck {
    /// Valid product `decode_receipt` round-trip and single-use `commit` conformance check.
    ValidRoundTrip,
    /// Deterministic canonical re-encoding byte-equality check.
    DeterministicReencode,
    /// Malformed product `decode_receipt` refusal check.
    MalformedRejected,
}

impl DeploymentIdentityConformanceCheck {
    /// Complete ordered array of all three closed [`DeploymentIdentityConformanceCheck`] variants.
    pub const ALL: [Self; 3] = [
        Self::ValidRoundTrip,
        Self::DeterministicReencode,
        Self::MalformedRejected,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidRoundTrip => "valid_round_trip",
            Self::DeterministicReencode => "deterministic_reencode",
            Self::MalformedRejected => "malformed_rejected",
        }
    }
}

/// Closed boundary-product sample carried inside a [`DeploymentIdentityRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentIdentityProductSample {
    /// Owned [`DeploymentId`] fixture.
    DeploymentId(DeploymentId),
    /// Reconstructible move-only [`SingleUseDeploymentId`] fixture replayed across each pass.
    SingleUseDeploymentId {
        /// Product form descriptor carried on [`SingleUseDeploymentId`].
        form_descriptor: DeploymentIdFormDescriptor,
        /// Underlying [`SingleUseFormDescriptor`] carried on the inner [`SingleUseWrapper`].
        single_use_form_descriptor: SingleUseFormDescriptor,
        /// Wrapped versioned canonical byte payload reconstructed into `!Clone` [`SingleUseDeploymentId`] custody.
        encoding: Vec<u8>,
    },
    /// Owned [`CompatibilitySuiteId`] fixture.
    CompatibilitySuiteId(CompatibilitySuiteId),
    /// Owned [`ParameterSetDigest`] fixture.
    ParameterSetDigest(ParameterSetDigest),
    /// Owned [`PrincipalId`] fixture.
    PrincipalId(PrincipalId),
    /// Owned [`EntitlementId`] fixture.
    EntitlementId(EntitlementId),
    /// Owned [`IntervalIndex`] fixture.
    IntervalIndex(IntervalIndex),
    /// Owned [`PaymentAssetId`] fixture.
    PaymentAssetId(PaymentAssetId),
    /// Owned [`ContentTermsProduct`] fixture.
    ContentTerms(ContentTermsProduct),
}

impl DeploymentIdentityProductSample {
    pub(super) fn from_single_use_deployment_id(product: SingleUseDeploymentId) -> Self {
        Self::SingleUseDeploymentId {
            form_descriptor: product.form_descriptor,
            single_use_form_descriptor: product.wrapper.form_descriptor(),
            encoding: product.wrapper.expose_secret_bytes().to_vec(),
        }
    }
}

pub(super) fn reconstruct_single_use_deployment_id(
    form_descriptor: DeploymentIdFormDescriptor,
    single_use_form_descriptor: SingleUseFormDescriptor,
    encoding: &[u8],
) -> SingleUseDeploymentIdTryNewReturn {
    let material = match single_use_form_descriptor {
        SingleUseFormDescriptor::PublicUnscoped { .. } => {
            SingleUseMaterial::Public(encoding.to_vec())
        }
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: encoding.to_vec(),
            })
            .map_err(DeploymentIdentityError::SecretWrapper)?;
            SingleUseMaterial::Secret(secret)
        }
    };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form_descriptor,
        material,
    })
    .map_err(DeploymentIdentityError::SingleUseWrapper)?;
    Ok(SingleUseDeploymentId {
        form_descriptor,
        wrapper,
    })
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation in [`super::run_deployment_identity_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeploymentIdentityRegressionCase {
    /// Target [`DeploymentIdentityConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: DeploymentIdentityConformanceCheck,
    /// Product wrapper instance replayed against `check`.
    pub sample: DeploymentIdentityProductSample,
}

/// Stateless collaborator dependencies slot for [`super::run_deployment_identity_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceDeps;

/// Seed and sample-count control parameters for [`super::run_deployment_identity_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload for [`super::run_deployment_identity_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentIdentityConformancePayload {
    /// In-package persisted regression fixtures replayed before `proptest` generation.
    pub regression_cases: Vec<DeploymentIdentityRegressionCase>,
}

/// Success return value of [`super::run_deployment_identity_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeploymentIdentityConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and `proptest` samples verified.
    pub cases_verified: usize,
}

/// Typed conformance violation returned by [`super::run_deployment_identity_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeploymentIdentityConformanceError {
    /// A valid-form sample failed `decode_receipt` or `try_new` re-encoding.
    ValidSampleDecodeFailed {
        /// Violated [`DeploymentIdentityConformanceCheck`].
        check: DeploymentIdentityConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: DeploymentIdentityRegressionCase,
        /// Underlying [`DeploymentIdentityError`] returned by `decode_receipt` or `try_new`.
        error: DeploymentIdentityError,
    },
    /// Re-encoding the decoded typed view produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated [`DeploymentIdentityConformanceCheck`].
        check: DeploymentIdentityConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: DeploymentIdentityRegressionCase,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A malformed-encoding sample unexpectedly succeeded under `decode_receipt` (or mismatched check vs sample variant).
    MalformedSampleAccepted {
        /// Violated [`DeploymentIdentityConformanceCheck`].
        check: DeploymentIdentityConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: DeploymentIdentityRegressionCase,
    },
}

impl Display for DeploymentIdentityConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => {
                write!(
                    f,
                    "conformance check {} failed decode: {error}",
                    check.name()
                )
            }
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::MalformedSampleAccepted { check, .. } => {
                write!(
                    f,
                    "conformance check {} accepted malformed or mismatched sample",
                    check.name()
                )
            }
        }
    }
}

impl Error for DeploymentIdentityConformanceError {}

/// Two-arm return type for [`super::run_deployment_identity_form_conformance`].
pub type DeploymentIdentityConformanceReturn =
    Result<DeploymentIdentityConformanceSuccessReturn, DeploymentIdentityConformanceError>;
