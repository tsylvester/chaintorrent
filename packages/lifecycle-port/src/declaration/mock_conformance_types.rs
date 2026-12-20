//! Four-slot conformance runner types, regression-case types, error display/source, and builders for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::LifecycleAuthorizationFormDescriptor;
use super::interface_products::{LifecycleCommandProduct, LifecycleOutcomeProduct};
use super::mock_products::{
    LifecycleCommandProductConstructorParamsOverrides, build_lifecycle_command_product,
};

/// Closed identifier naming each conformance check executed by [`super::run_lifecycle_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleFormConformanceCheck {
    /// Valid command receipt decode check (`"command_valid_round_trip"`).
    CommandValidRoundTrip,
    /// Deterministic command re-encoding check (`"command_deterministic_reencode"`).
    CommandDeterministicReencode,
    /// Malformed command refusal check (`"command_malformed_rejected"`).
    CommandMalformedRejected,
    /// Valid single-use authorization receipt decode check (`"authorization_valid_round_trip"`).
    AuthorizationValidRoundTrip,
    /// Valid single-use authorization commit round-trip check (`"authorization_commit_round_trip"`).
    AuthorizationCommitRoundTrip,
    /// Malformed single-use authorization refusal check (`"authorization_malformed_rejected"`).
    AuthorizationMalformedRejected,
    /// Valid related command/authorization pair check (`"related_pair_valid_round_trip"`).
    RelatedPairValidRoundTrip,
    /// Mismatched related command/authorization refusal check (`"related_pair_mismatch_rejected"`).
    RelatedPairMismatchRejected,
    /// Valid outcome receipt decode check (`"outcome_valid_round_trip"`).
    OutcomeValidRoundTrip,
    /// Deterministic outcome re-encoding check (`"outcome_deterministic_reencode"`).
    OutcomeDeterministicReencode,
    /// Durable `SettledOutputSlot` outcome round-trip check (`"outcome_settled_slot_round_trip"`).
    OutcomeSettledSlotRoundTrip,
    /// Malformed outcome refusal check (`"outcome_malformed_rejected"`).
    OutcomeMalformedRejected,
}

impl LifecycleFormConformanceCheck {
    /// All closed [`LifecycleFormConformanceCheck`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 12] = [
        Self::CommandValidRoundTrip,
        Self::CommandDeterministicReencode,
        Self::CommandMalformedRejected,
        Self::AuthorizationValidRoundTrip,
        Self::AuthorizationCommitRoundTrip,
        Self::AuthorizationMalformedRejected,
        Self::RelatedPairValidRoundTrip,
        Self::RelatedPairMismatchRejected,
        Self::OutcomeValidRoundTrip,
        Self::OutcomeDeterministicReencode,
        Self::OutcomeSettledSlotRoundTrip,
        Self::OutcomeMalformedRejected,
    ];

    /// Returns the total lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CommandValidRoundTrip => "command_valid_round_trip",
            Self::CommandDeterministicReencode => "command_deterministic_reencode",
            Self::CommandMalformedRejected => "command_malformed_rejected",
            Self::AuthorizationValidRoundTrip => "authorization_valid_round_trip",
            Self::AuthorizationCommitRoundTrip => "authorization_commit_round_trip",
            Self::AuthorizationMalformedRejected => "authorization_malformed_rejected",
            Self::RelatedPairValidRoundTrip => "related_pair_valid_round_trip",
            Self::RelatedPairMismatchRejected => "related_pair_mismatch_rejected",
            Self::OutcomeValidRoundTrip => "outcome_valid_round_trip",
            Self::OutcomeDeterministicReencode => "outcome_deterministic_reencode",
            Self::OutcomeSettledSlotRoundTrip => "outcome_settled_slot_round_trip",
            Self::OutcomeMalformedRejected => "outcome_malformed_rejected",
        }
    }
}

/// Cloneable product sample carried inside [`LifecycleDeclarationRegressionCase`], reconstructing `!Clone` authorizations on each pass.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum LifecycleProductSample {
    /// Command product fixture.
    Command(LifecycleCommandProduct),
    /// Authorization fixture stored as `(form_descriptor, raw_bytes)` so `!Clone` wrappers reconstruct per replay pass.
    Authorization {
        /// Closed authorization form descriptor.
        form_descriptor: LifecycleAuthorizationFormDescriptor,
        /// Raw candidate encoding bytes reconstructed into [`super::SingleUseLifecycleAuthorizationProduct`].
        encoding: Vec<u8>,
    },
    /// Related command and authorization fixture reconstructing the `!Clone` authorization per replay pass.
    RelatedPair {
        /// Companion lifecycle command product.
        command: LifecycleCommandProduct,
        /// Closed authorization form descriptor.
        authorization_form: LifecycleAuthorizationFormDescriptor,
        /// Raw authorization encoding bytes reconstructed per replay pass.
        authorization_encoding: Vec<u8>,
    },
    /// Outcome product fixture.
    Outcome(LifecycleOutcomeProduct),
}

/// Persisted product-form regression fixture replayed ahead of seeded `proptest` generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleDeclarationRegressionCase {
    /// Target [`LifecycleFormConformanceCheck`] governing expected round-trip vs refusal behavior.
    pub check: LifecycleFormConformanceCheck,
    /// Product sample replayed against `check`.
    pub sample: LifecycleProductSample,
}

/// Optional field overrides for [`build_lifecycle_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleDeclarationRegressionCaseOverrides {
    /// Optional replacement conformance check.
    pub check: Option<LifecycleFormConformanceCheck>,
    /// Optional replacement product sample.
    pub sample: Option<LifecycleProductSample>,
}

/// Builds a valid [`LifecycleDeclarationRegressionCase`].
#[must_use]
pub fn build_lifecycle_declaration_regression_case(
    overrides: LifecycleDeclarationRegressionCaseOverrides,
) -> LifecycleDeclarationRegressionCase {
    LifecycleDeclarationRegressionCase {
        check: overrides
            .check
            .unwrap_or(LifecycleFormConformanceCheck::CommandValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            LifecycleProductSample::Command(build_lifecycle_command_product(
                LifecycleCommandProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Stateless collaborator slot for [`super::run_lifecycle_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleFormConformanceDeps;

/// Unit overrides struct for [`build_lifecycle_form_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleFormConformanceDepsOverrides;

/// Builds [`LifecycleFormConformanceDeps`].
#[must_use]
pub fn build_lifecycle_form_conformance_deps(
    _overrides: LifecycleFormConformanceDepsOverrides,
) -> LifecycleFormConformanceDeps {
    LifecycleFormConformanceDeps
}

/// Seed and sample-count control parameters for [`super::run_lifecycle_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleFormConformanceParams {
    /// Number of seeded `proptest` samples per closed form descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_lifecycle_form_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleFormConformanceParamsOverrides {
    /// Optional replacement `proptest_cases` (`4` by default).
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`LifecycleFormConformanceParams`].
#[must_use]
pub fn build_lifecycle_form_conformance_params(
    overrides: LifecycleFormConformanceParamsOverrides,
) -> LifecycleFormConformanceParams {
    LifecycleFormConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(4),
        seed: overrides.seed.unwrap_or([0x5A_u8; 32]),
    }
}

/// Persisted regression-replay payload for [`super::run_lifecycle_declaration_form_conformance`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleFormConformancePayload {
    /// Caller-supplied persisted regression fixtures replayed ahead of seeded `proptest` runs.
    pub regression_cases: Vec<LifecycleDeclarationRegressionCase>,
}

/// Optional field overrides for [`build_lifecycle_form_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleFormConformancePayloadOverrides {
    /// Optional replacement `regression_cases` vector.
    pub regression_cases: Option<Vec<LifecycleDeclarationRegressionCase>>,
}

/// Builds a [`LifecycleFormConformancePayload`].
#[must_use]
pub fn build_lifecycle_form_conformance_payload(
    overrides: LifecycleFormConformancePayloadOverrides,
) -> LifecycleFormConformancePayload {
    LifecycleFormConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Success return value of [`super::run_lifecycle_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleFormConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary fixtures, and seeded `proptest` samples verified.
    pub cases_verified: usize,
}

/// Optional field overrides for [`build_lifecycle_form_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleFormConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` count (`1` by default).
    pub cases_verified: Option<usize>,
}

/// Builds a [`LifecycleFormConformanceSuccessReturn`].
#[must_use]
pub fn build_lifecycle_form_conformance_success_return(
    overrides: LifecycleFormConformanceSuccessReturnOverrides,
) -> LifecycleFormConformanceSuccessReturn {
    LifecycleFormConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Typed conformance violation returned by [`super::run_lifecycle_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleFormConformanceError {
    /// A valid-form sample failed `decode_receipt`, `try_new` re-encoding, `commit`, or durable outcome-slot restoration.
    ValidSampleFailed {
        /// Violated conformance check.
        check: LifecycleFormConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<LifecycleDeclarationRegressionCase>,
        /// Underlying [`LifecycleDeclarationError`].
        error: Box<LifecycleDeclarationError>,
    },
    /// Re-encoding or durable slot round-trip produced different canonical bytes.
    NonDeterministicReencode {
        /// Violated conformance check.
        check: LifecycleFormConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<LifecycleDeclarationRegressionCase>,
        /// Original encoded byte length.
        first_byte_length: usize,
        /// Re-encoded byte length.
        second_byte_length: usize,
    },
    /// A malformed-encoding or mismatched-relation sample unexpectedly passed `decode_receipt`.
    MalformedSampleAccepted {
        /// Violated conformance check.
        check: LifecycleFormConformanceCheck,
        /// Shrunk or replayed failing regression fixture.
        minimized_regression: Box<LifecycleDeclarationRegressionCase>,
    },
    /// Regression case sample variant did not match the requested check.
    IncompatibleRegressionSample {
        /// Requested conformance check.
        check: LifecycleFormConformanceCheck,
        /// Incompatible regression fixture.
        minimized_regression: Box<LifecycleDeclarationRegressionCase>,
    },
}

impl LifecycleFormConformanceError {
    pub(super) fn valid_sample_failed(
        check: LifecycleFormConformanceCheck,
        minimized_regression: LifecycleDeclarationRegressionCase,
        error: LifecycleDeclarationError,
    ) -> Self {
        Self::ValidSampleFailed {
            check,
            minimized_regression: Box::new(minimized_regression),
            error: Box::new(error),
        }
    }

    pub(super) fn non_deterministic(
        check: LifecycleFormConformanceCheck,
        minimized_regression: LifecycleDeclarationRegressionCase,
        first_byte_length: usize,
        second_byte_length: usize,
    ) -> Self {
        Self::NonDeterministicReencode {
            check,
            minimized_regression: Box::new(minimized_regression),
            first_byte_length,
            second_byte_length,
        }
    }

    pub(super) fn malformed_accepted(
        check: LifecycleFormConformanceCheck,
        minimized_regression: LifecycleDeclarationRegressionCase,
    ) -> Self {
        Self::MalformedSampleAccepted {
            check,
            minimized_regression: Box::new(minimized_regression),
        }
    }

    pub(super) fn incompatible_sample(
        check: LifecycleFormConformanceCheck,
        minimized_regression: LifecycleDeclarationRegressionCase,
    ) -> Self {
        Self::IncompatibleRegressionSample {
            check,
            minimized_regression: Box::new(minimized_regression),
        }
    }
}

impl Display for LifecycleFormConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleFailed { check, error, .. } => {
                write!(f, "conformance check {} failed: {error}", check.name())
            }
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "conformance check {} produced non-deterministic encoding ({first_byte_length} vs {second_byte_length} bytes)",
                check.name()
            ),
            Self::MalformedSampleAccepted { check, .. } => {
                write!(
                    f,
                    "conformance check {} unexpectedly accepted a malformed or mismatched sample",
                    check.name()
                )
            }
            Self::IncompatibleRegressionSample { check, .. } => {
                write!(
                    f,
                    "conformance check {} received an incompatible regression sample variant",
                    check.name()
                )
            }
        }
    }
}

impl Error for LifecycleFormConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleFailed { error, .. } => Some(error.as_ref()),
            Self::NonDeterministicReencode { .. }
            | Self::MalformedSampleAccepted { .. }
            | Self::IncompatibleRegressionSample { .. } => None,
        }
    }
}

/// Two-arm conformance suite return type for [`super::run_lifecycle_declaration_form_conformance`].
pub type LifecycleFormConformanceReturn =
    Result<LifecycleFormConformanceSuccessReturn, LifecycleFormConformanceError>;
