//! Four-slot product-form conformance types, `Overrides`, `build_*` builders, and function mock for
//! [`super::run_storage_declaration_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::StorageDeclarationError;
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTransactionForm,
    StorageTransactionResultForm,
};
use super::interface_products::{
    StorageCheckpointRequestProduct, StorageCheckpointResponseProduct,
    StorageTransactionRequestProduct, StorageTransactionResponseProduct,
};
use super::mock::DEFAULT_TRANSACTION_FORM;
use super::mock_conformance_checks::default_persisted_regression_cases;
use super::mock_products::{
    StorageTransactionRequestConstructorParamsOverrides, build_storage_transaction_request_product,
};

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x7C_u8; 32];

pub(super) type InternalConformanceStepReturn = Result<(), StorageFormConformanceError>;
pub(super) type InternalConformanceCountReturn = Result<usize, StorageFormConformanceError>;

/// Closed identifier naming every product-form conformance check across [`super`]'s five boundary product wrappers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageFormConformanceCheck {
    /// Valid product `decode_receipt` round-trip (and `SingleUseStorageCheckpointTicket::commit`) check.
    ValidRoundTrip,
    /// Canonical `V1`-prefixed re-encoding byte-equality check after `decode_receipt`.
    DeterministicReencode,
    /// Empty `0`-byte canonical encoding value-refusal check (`EmptyCanonicalEncoding`).
    EmptyEncodingRefused,
    /// Unrecognized or zero `StorageEncodingVersion` wire-byte value-refusal check (`UnsupportedEncodingVersion`).
    UnsupportedVersionRefused,
    /// Shrinking malformed wire or domain encoding refusal check.
    MalformedRejected,
}

impl StorageFormConformanceCheck {
    /// Complete ordered array of all five closed [`StorageFormConformanceCheck`] variants.
    pub const ALL: [Self; 5] = [
        Self::ValidRoundTrip,
        Self::DeterministicReencode,
        Self::EmptyEncodingRefused,
        Self::UnsupportedVersionRefused,
        Self::MalformedRejected,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidRoundTrip => "valid_round_trip",
            Self::DeterministicReencode => "deterministic_reencode",
            Self::EmptyEncodingRefused => "empty_encoding_refused",
            Self::UnsupportedVersionRefused => "unsupported_version_refused",
            Self::MalformedRejected => "malformed_rejected",
        }
    }
}

/// Closed boundary-product subject carried inside a [`StorageFormConformanceRegressionCase`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageFormConformanceSubject {
    /// [`StorageTransactionRequestProduct`] replayed against `accepted_form`.
    TransactionRequest {
        /// Expected closed form descriptor passed to `decode_receipt`.
        accepted_form: StorageTransactionForm,
        /// Candidate transaction-request product wrapper.
        product: StorageTransactionRequestProduct,
    },
    /// [`StorageTransactionResponseProduct`] replayed against `accepted_form` and optional `expected_request_form`.
    TransactionResponse {
        /// Expected closed form descriptor passed to `decode_receipt`.
        accepted_form: StorageTransactionResultForm,
        /// Optional originating request form checked for output-form inheritance.
        expected_request_form: Option<StorageTransactionForm>,
        /// Candidate transaction-response product wrapper.
        product: StorageTransactionResponseProduct,
    },
    /// Reconstructible move-only [`super::SingleUseStorageCheckpointTicket`] replayed per pass without `Clone`.
    SingleUseCheckpointTicket {
        /// Expected migration [`StorageCheckpointForm`] passed to `decode_receipt`.
        accepted_form: StorageCheckpointForm,
        /// [`StorageCheckpointForm`] carried on the reconstructed ticket wrapper.
        ticket_checkpoint_form: StorageCheckpointForm,
        /// Underlying [`SingleUseFormDescriptor`] carried on the inner `SingleUseWrapper`.
        single_use_form_descriptor: SingleUseFormDescriptor,
        /// Raw versioned byte payload reconstructed into move-only `SingleUseWrapper` custody on each replay.
        raw_payload_bytes: Vec<u8>,
    },
    /// [`StorageCheckpointRequestProduct`] replayed against `accepted_form`.
    CheckpointRequest {
        /// Expected closed form descriptor passed to `decode_receipt`.
        accepted_form: StorageCheckpointForm,
        /// Candidate checkpoint-request product wrapper.
        product: StorageCheckpointRequestProduct,
    },
    /// [`StorageCheckpointResponseProduct`] replayed against `accepted_form` and optional `expected_request_form`.
    CheckpointResponse {
        /// Expected closed form descriptor passed to `decode_receipt`.
        accepted_form: StorageCheckpointResultForm,
        /// Optional originating checkpoint-request form checked for output-form inheritance.
        expected_request_form: Option<StorageCheckpointForm>,
        /// Candidate checkpoint-response product wrapper.
        product: StorageCheckpointResponseProduct,
    },
}

/// Persisted regression fixture replayed ahead of seeded `proptest` samples in [`super::run_storage_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageFormConformanceRegressionCase {
    /// Diagnostic label identifying this regression fixture.
    pub case_label: String,
    /// `true` when `subject` must pass `decode_receipt` round-trip; `false` when `subject` must be refused.
    pub expect_valid: bool,
    /// Closed boundary-product subject under test.
    pub subject: StorageFormConformanceSubject,
}

/// Optional field overrides for [`build_storage_form_conformance_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageFormConformanceRegressionCaseOverrides {
    /// Optional replacement `case_label`.
    pub case_label: Option<String>,
    /// Optional replacement `expect_valid`.
    pub expect_valid: Option<bool>,
    /// Optional replacement `subject`.
    pub subject: Option<StorageFormConformanceSubject>,
}

/// Builds a valid [`StorageFormConformanceRegressionCase`].
pub fn build_storage_form_conformance_regression_case(
    overrides: StorageFormConformanceRegressionCaseOverrides,
) -> StorageFormConformanceRegressionCase {
    StorageFormConformanceRegressionCase {
        case_label: overrides
            .case_label
            .unwrap_or_else(|| String::from("default_storage_tx_request_valid_regression")),
        expect_valid: overrides.expect_valid.unwrap_or(true),
        subject: overrides.subject.unwrap_or_else(|| {
            StorageFormConformanceSubject::TransactionRequest {
                accepted_form: DEFAULT_TRANSACTION_FORM,
                product: build_storage_transaction_request_product(
                    StorageTransactionRequestConstructorParamsOverrides::default(),
                ),
            }
        }),
    }
}

/// Collaborator dependencies slot for [`super::run_storage_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageFormConformanceDeps;

/// Optional field overrides for [`build_storage_form_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageFormConformanceDepsOverrides;

/// Builds [`StorageFormConformanceDeps`].
pub fn build_storage_form_conformance_deps(
    _overrides: StorageFormConformanceDepsOverrides,
) -> StorageFormConformanceDeps {
    StorageFormConformanceDeps
}

/// Seed and sample-count control parameters for [`super::run_storage_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageFormConformanceParams {
    /// Number of seeded `proptest` cases executed per closed form-descriptor strategy.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_storage_form_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageFormConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`StorageFormConformanceParams`] with documented deterministic defaults (`1` seeded case per form).
pub fn build_storage_form_conformance_params(
    overrides: StorageFormConformanceParamsOverrides,
) -> StorageFormConformanceParams {
    StorageFormConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(1),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Runtime payload slot for [`super::run_storage_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageFormConformancePayload {
    /// Persisted regression fixtures replayed ahead of new seeded `proptest` samples.
    pub regression_cases: Vec<StorageFormConformanceRegressionCase>,
}

/// Optional field overrides for [`build_storage_form_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageFormConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<StorageFormConformanceRegressionCase>>,
}

/// Builds [`StorageFormConformancePayload`] populated with persisted valid and malformed regression fixtures across all five products.
pub fn build_storage_form_conformance_payload(
    overrides: StorageFormConformancePayloadOverrides,
) -> StorageFormConformancePayload {
    StorageFormConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_persisted_regression_cases),
    }
}

/// Success return value of [`super::run_storage_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageFormConformanceSuccessReturn {
    /// Total count of regression fixtures, explicit version checks, boundary samples, and seeded `proptest` cases verified.
    pub cases_verified: usize,
}

/// Optional field overrides for [`build_storage_form_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageFormConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`StorageFormConformanceSuccessReturn`] with documented defaults.
pub fn build_storage_form_conformance_success_return(
    overrides: StorageFormConformanceSuccessReturnOverrides,
) -> StorageFormConformanceSuccessReturn {
    StorageFormConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Secret-free typed conformance failure returned by [`super::run_storage_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageFormConformanceError {
    /// Closed conformance check that failed.
    pub check: StorageFormConformanceCheck,
    /// Secret-free diagnostic summary naming the case or form descriptor that violated conformance.
    pub detail: String,
    /// Underlying [`StorageDeclarationError`] when an expected-valid sample failed `decode_receipt` or re-encoding.
    pub decode_error: Option<StorageDeclarationError>,
}

impl Display for StorageFormConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.decode_error {
            Some(err) => write!(
                f,
                "storage declaration conformance check {} failed ({}): {err}",
                self.check.name(),
                self.detail
            ),
            None => write!(
                f,
                "storage declaration conformance check {} failed ({})",
                self.check.name(),
                self.detail
            ),
        }
    }
}

impl Error for StorageFormConformanceError {}

/// Optional field overrides for [`build_storage_form_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageFormConformanceErrorOverrides {
    /// Optional replacement `check`.
    pub check: Option<StorageFormConformanceCheck>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
    /// Optional replacement `decode_error`.
    pub decode_error: Option<Option<StorageDeclarationError>>,
}

/// Builds [`StorageFormConformanceError`] with documented defaults.
pub fn build_storage_form_conformance_error(
    overrides: StorageFormConformanceErrorOverrides,
) -> StorageFormConformanceError {
    StorageFormConformanceError {
        check: overrides
            .check
            .unwrap_or(StorageFormConformanceCheck::ValidRoundTrip),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("storage_declaration_conformance_violation")),
        decode_error: overrides
            .decode_error
            .unwrap_or(Some(StorageDeclarationError::FormDescriptorMismatch)),
    }
}

/// Two-arm outcome returned by [`super::run_storage_declaration_form_conformance`].
pub type StorageFormConformanceReturn =
    Result<StorageFormConformanceSuccessReturn, StorageFormConformanceError>;

/// Four-slot standalone function type for [`super::run_storage_declaration_form_conformance`].
pub type StorageFormConformanceFn = fn(
    &StorageFormConformanceDeps,
    StorageFormConformanceParams,
    StorageFormConformancePayload,
) -> StorageFormConformanceReturn;

/// Production-typed four-slot function mock for [`StorageFormConformanceFn`].
pub fn mock_run_storage_declaration_form_conformance(
    _deps: &StorageFormConformanceDeps,
    _params: StorageFormConformanceParams,
    _payload: StorageFormConformancePayload,
) -> StorageFormConformanceReturn {
    Ok(build_storage_form_conformance_success_return(
        StorageFormConformanceSuccessReturnOverrides::default(),
    ))
}
