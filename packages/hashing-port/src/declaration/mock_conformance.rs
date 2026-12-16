//! Four-slot product-form conformance types, builders, function mock, and persisted regression fixtures for
//! [`super::run_hashing_declaration_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputRole, HashingBytes64DigestForm,
    HashingBytes64DigestProduct, HashingCustodyAuditOutcomeForm, HashingCustodyAuditOutcomeProduct,
    HashingDeclarationError, HashingEncodingVersion, HashingSecretInputForm,
    HashingSecretInputProduct, HashingSecretXofOutputForm, HashingSecretXofOutputProduct,
    HashingSingleUseInputForm, HashingSingleUseInputProduct, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingXofOutputForm, HashingXofOutputProduct,
};
use super::mock::{
    HashingByteInputProductConstructorParamsOverrides, build_hashing_byte_input_form,
    build_hashing_byte_input_product, build_hashing_secret_input_form,
    build_hashing_secret_input_product, build_hashing_single_use_input_form,
    build_hashing_single_use_input_product, build_hashing_slice_range_form,
    build_hashing_slice_range_product, build_single_use_wrapper_for_form,
};
use super::mock_outputs::{
    build_hashing_bytes64_digest_form, build_hashing_bytes64_digest_product,
    build_hashing_custody_audit_outcome_form, build_hashing_custody_audit_outcome_product,
    build_hashing_secret_xof_output_form, build_hashing_secret_xof_output_product,
    build_hashing_verified_bytes_form, build_hashing_verified_bytes_product,
    build_hashing_xof_output_form, build_hashing_xof_output_product,
};

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x68_u8; 32];

/// Closed check identifier naming each product-form conformance obligation with zero shared prefix or suffix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashingFormConformanceCheck {
    /// Valid product-form round-trip decode and deterministic re-encoding equality check.
    ValidFormRoundTrip,
    /// Empty `0`-byte canonical encoding refusal check across the seven `Vec<u8>`-framed wrappers.
    EmptyEncodingRefused,
    /// Zero or unrecognized [`HashingEncodingVersion`] wire-tag refusal check across all nine wrappers.
    UnsupportedVersionRejected,
    /// Shrinking malformed wire and domain encoding refusal check across all nine wrappers.
    MalformedPayloadDenied,
    /// Unconsumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] recovery preservation check on refusal.
    SingleUseRecoveryPreserved,
}

impl HashingFormConformanceCheck {
    /// Complete ordered list of all five closed [`HashingFormConformanceCheck`] variants.
    pub const ALL: [Self; 5] = [
        Self::ValidFormRoundTrip,
        Self::EmptyEncodingRefused,
        Self::UnsupportedVersionRejected,
        Self::MalformedPayloadDenied,
        Self::SingleUseRecoveryPreserved,
    ];

    /// Returns the total canonical snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValidFormRoundTrip => "valid_form_round_trip",
            Self::EmptyEncodingRefused => "empty_encoding_refused",
            Self::UnsupportedVersionRejected => "unsupported_version_rejected",
            Self::MalformedPayloadDenied => "malformed_payload_denied",
            Self::SingleUseRecoveryPreserved => "single_use_recovery_preserved",
        }
    }
}

/// Closed subject carried inside a [`HashingFormConformanceRegressionCase`], covering all nine single-family product
/// wrappers.
#[derive(Debug, PartialEq, Eq)]
pub enum HashingFormConformanceCaseSubject {
    /// [`HashingByteInputProduct`] replayed against `accepted_form`.
    ByteInput {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingByteInputForm,
        /// Candidate product wrapper.
        product: HashingByteInputProduct,
    },
    /// [`HashingSecretInputProduct`] replayed against `accepted_form`.
    SecretInput {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingSecretInputForm,
        /// Candidate product wrapper.
        product: HashingSecretInputProduct,
    },
    /// Move-only [`HashingSingleUseInputProduct`] replayed against `accepted_form`.
    SingleUseInput {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingSingleUseInputForm,
        /// Candidate move-only product wrapper.
        product: HashingSingleUseInputProduct,
    },
    /// [`HashingSliceRangeProduct`] replayed against `accepted_form`.
    SliceRange {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingSliceRangeForm,
        /// Candidate product wrapper.
        product: HashingSliceRangeProduct,
    },
    /// [`HashingVerifiedBytesProduct`] replayed against `accepted_form`.
    VerifiedBytes {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingVerifiedBytesForm,
        /// Candidate product wrapper.
        product: HashingVerifiedBytesProduct,
    },
    /// [`HashingCustodyAuditOutcomeProduct`] replayed against `accepted_form`.
    CustodyAuditOutcome {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingCustodyAuditOutcomeForm,
        /// Candidate product wrapper.
        product: HashingCustodyAuditOutcomeProduct,
    },
    /// [`HashingBytes64DigestProduct`] replayed against `accepted_form`.
    Bytes64Digest {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingBytes64DigestForm,
        /// Candidate product wrapper.
        product: HashingBytes64DigestProduct,
    },
    /// [`HashingXofOutputProduct`] replayed against `accepted_form`.
    XofOutput {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingXofOutputForm,
        /// Candidate product wrapper.
        product: HashingXofOutputProduct,
    },
    /// [`HashingSecretXofOutputProduct`] replayed against `accepted_form`.
    SecretXofOutput {
        /// Form descriptor passed to `decode_receipt`.
        accepted_form: HashingSecretXofOutputForm,
        /// Candidate product wrapper.
        product: HashingSecretXofOutputProduct,
    },
}

/// Persisted regression fixture replayed ahead of seeded `proptest` samples in
/// [`super::run_hashing_declaration_form_conformance`].
#[derive(Debug, PartialEq, Eq)]
pub struct HashingFormConformanceRegressionCase {
    /// Diagnostic label identifying this regression fixture.
    pub case_label: String,
    /// `true` when `subject` must pass `decode_receipt` round-trip; `false` when `subject` must be refused.
    pub expect_valid: bool,
    /// Product wrapper under test.
    pub subject: HashingFormConformanceCaseSubject,
}

/// Optional field overrides for [`build_hashing_form_conformance_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HashingFormConformanceRegressionCaseOverrides {
    /// Optional replacement `case_label`.
    pub case_label: Option<String>,
    /// Optional replacement `expect_valid`.
    pub expect_valid: Option<bool>,
    /// Optional replacement `subject`.
    pub subject: Option<HashingFormConformanceCaseSubject>,
}

/// Builds a valid [`HashingFormConformanceRegressionCase`] with documented defaults.
pub fn build_hashing_form_conformance_regression_case(
    overrides: HashingFormConformanceRegressionCaseOverrides,
) -> HashingFormConformanceRegressionCase {
    let default_form = build_hashing_byte_input_form(Default::default());
    HashingFormConformanceRegressionCase {
        case_label: overrides
            .case_label
            .unwrap_or_else(|| String::from("default_byte_input_valid_regression")),
        expect_valid: overrides.expect_valid.unwrap_or(true),
        subject: overrides.subject.unwrap_or_else(|| {
            HashingFormConformanceCaseSubject::ByteInput {
                accepted_form: default_form,
                product: build_hashing_byte_input_product(
                    HashingByteInputProductConstructorParamsOverrides {
                        form: Some(default_form),
                        view: None,
                    },
                ),
            }
        }),
    }
}

/// Collaborator dependencies slot for [`super::run_hashing_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingFormConformanceDeps;

/// Optional field overrides for [`build_hashing_form_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingFormConformanceDepsOverrides;

/// Builds [`HashingFormConformanceDeps`].
pub fn build_hashing_form_conformance_deps(
    _overrides: HashingFormConformanceDepsOverrides,
) -> HashingFormConformanceDeps {
    HashingFormConformanceDeps
}

/// Control parameters slot for [`super::run_hashing_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingFormConformanceParams {
    /// Number of seeded `proptest` samples executed per closed form variant check.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_hashing_form_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingFormConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`HashingFormConformanceParams`] with documented defaults (`2` seeded cases per form check).
pub fn build_hashing_form_conformance_params(
    overrides: HashingFormConformanceParamsOverrides,
) -> HashingFormConformanceParams {
    HashingFormConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(2),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Runtime payload slot for [`super::run_hashing_declaration_form_conformance`].
#[derive(Debug, PartialEq, Eq)]
pub struct HashingFormConformancePayload {
    /// Persisted regression fixtures replayed ahead of new seeded `proptest` samples.
    pub regression_cases: Vec<HashingFormConformanceRegressionCase>,
}

/// Optional field overrides for [`build_hashing_form_conformance_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HashingFormConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<HashingFormConformanceRegressionCase>>,
}

/// Builds [`HashingFormConformancePayload`] populated with persisted valid and malformed regression fixtures across all
/// nine single-family boundary product wrappers.
pub fn build_hashing_form_conformance_payload(
    overrides: HashingFormConformancePayloadOverrides,
) -> HashingFormConformancePayload {
    HashingFormConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(default_persisted_regression_cases),
    }
}

/// Success return value of [`super::run_hashing_declaration_form_conformance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HashingFormConformanceSuccessReturn {
    /// Total count of regression fixtures, boundary samples, and seeded `proptest` cases verified.
    pub cases_verified: usize,
}

/// Optional field overrides for [`build_hashing_form_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HashingFormConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`HashingFormConformanceSuccessReturn`] with documented defaults.
pub fn build_hashing_form_conformance_success_return(
    overrides: HashingFormConformanceSuccessReturnOverrides,
) -> HashingFormConformanceSuccessReturn {
    HashingFormConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Secret-free typed conformance failure returned by [`super::run_hashing_declaration_form_conformance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashingFormConformanceError {
    /// Closed conformance check that failed.
    pub failed_check: HashingFormConformanceCheck,
    /// Secret-free diagnostic summary naming the case or form descriptor that violated conformance.
    pub detail: String,
}

impl Display for HashingFormConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "hashing form conformance check {} failed ({})",
            self.failed_check.name(),
            self.detail
        )
    }
}

impl Error for HashingFormConformanceError {}

/// Optional field overrides for [`build_hashing_form_conformance_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashingFormConformanceErrorOverrides {
    /// Optional replacement `failed_check`.
    pub failed_check: Option<HashingFormConformanceCheck>,
    /// Optional replacement `detail`.
    pub detail: Option<String>,
}

/// Builds [`HashingFormConformanceError`] with documented defaults.
pub fn build_hashing_form_conformance_error(
    overrides: HashingFormConformanceErrorOverrides,
) -> HashingFormConformanceError {
    HashingFormConformanceError {
        failed_check: overrides
            .failed_check
            .unwrap_or(HashingFormConformanceCheck::ValidFormRoundTrip),
        detail: overrides
            .detail
            .unwrap_or_else(|| String::from("conformance_violation")),
    }
}

/// Two-arm outcome returned by [`super::run_hashing_declaration_form_conformance`].
pub type HashingFormConformanceReturn =
    Result<HashingFormConformanceSuccessReturn, HashingFormConformanceError>;

/// Four-slot standalone function type for [`super::run_hashing_declaration_form_conformance`].
pub type HashingFormConformanceFn = fn(
    &HashingFormConformanceDeps,
    HashingFormConformanceParams,
    HashingFormConformancePayload,
) -> HashingFormConformanceReturn;

/// Production-typed four-slot function mock for [`HashingFormConformanceFn`].
pub fn mock_run_hashing_declaration_form_conformance(
    _deps: &HashingFormConformanceDeps,
    _params: HashingFormConformanceParams,
    _payload: HashingFormConformancePayload,
) -> HashingFormConformanceReturn {
    Ok(build_hashing_form_conformance_success_return(
        Default::default(),
    ))
}

pub(super) fn classify_refusal_check(raw_bytes: &[u8]) -> HashingFormConformanceCheck {
    match raw_bytes.first().copied() {
        None => HashingFormConformanceCheck::EmptyEncodingRefused,
        Some(tag) if HashingEncodingVersion::try_from_wire_tag(tag).is_err() => {
            HashingFormConformanceCheck::UnsupportedVersionRejected
        }
        Some(_) => HashingFormConformanceCheck::MalformedPayloadDenied,
    }
}

pub(super) fn verify_product_round_trip<P, V>(
    product: &P,
    expect_valid: bool,
    malformed_check: HashingFormConformanceCheck,
    label: &str,
    decode: impl FnOnce() -> Result<V, HashingDeclarationError>,
    reencode: impl FnOnce(V) -> Result<P, HashingDeclarationError>,
) -> Result<(), HashingFormConformanceError>
where
    P: PartialEq,
{
    match (expect_valid, decode()) {
        (true, Ok(view)) => {
            let reencoded = reencode(view).map_err(|err| HashingFormConformanceError {
                failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
                detail: format!("{label}: re-encode failed: {err}"),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(HashingFormConformanceError {
                    failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
                    detail: format!("{label}: re-encoded product mismatch"),
                })
            }
        }
        (true, Err(err)) => Err(HashingFormConformanceError {
            failed_check: HashingFormConformanceCheck::ValidFormRoundTrip,
            detail: format!("{label}: expected valid decode, got {err}"),
        }),
        (false, Err(_)) => Ok(()),
        (false, Ok(_)) => Err(HashingFormConformanceError {
            failed_check: malformed_check,
            detail: format!("{label}: expected refusal, got Ok"),
        }),
    }
}

pub(super) fn verify_expected_refusal<V>(
    failed_check: HashingFormConformanceCheck,
    expected: HashingDeclarationError,
    label: &str,
    outcome: Result<V, HashingDeclarationError>,
) -> Result<(), HashingFormConformanceError> {
    match outcome {
        Err(err) if err == expected => Ok(()),
        Err(err) => Err(HashingFormConformanceError {
            failed_check,
            detail: format!("{label}: unexpected refusal {err} (expected {expected})"),
        }),
        Ok(_) => Err(HashingFormConformanceError {
            failed_check,
            detail: format!("{label}: expected refusal {expected}, got Ok"),
        }),
    }
}

fn default_persisted_regression_cases() -> Vec<HashingFormConformanceRegressionCase> {
    let byte_form = build_hashing_byte_input_form(Default::default());
    let wrong_byte_form = HashingByteInputForm {
        input_role: HashingByteInputRole::EncryptedPayload,
        max_payload_bytes: byte_form.max_payload_bytes,
    };
    let secret_form = build_hashing_secret_input_form(Default::default());
    let single_use_form = build_hashing_single_use_input_form(Default::default());
    let slice_form = build_hashing_slice_range_form(Default::default());
    let verified_form = build_hashing_verified_bytes_form(Default::default());
    let custody_form = build_hashing_custody_audit_outcome_form(Default::default());
    let digest_form = build_hashing_bytes64_digest_form(Default::default());
    let xof_form = build_hashing_xof_output_form(Default::default());
    let secret_xof_form = build_hashing_secret_xof_output_form(Default::default());

    vec![
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_byte_input_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::ByteInput {
                accepted_form: byte_form,
                product: build_hashing_byte_input_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_byte_input_form_mismatch_refusal"),
            expect_valid: false,
            subject: HashingFormConformanceCaseSubject::ByteInput {
                accepted_form: wrong_byte_form,
                product: build_hashing_byte_input_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_byte_input_empty_refusal"),
            expect_valid: false,
            subject: HashingFormConformanceCaseSubject::ByteInput {
                accepted_form: byte_form,
                product: HashingByteInputProduct {
                    form: byte_form,
                    canonical_bytes: Vec::new(),
                },
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_byte_input_unsupported_version_refusal"),
            expect_valid: false,
            subject: HashingFormConformanceCaseSubject::ByteInput {
                accepted_form: byte_form,
                product: HashingByteInputProduct {
                    form: byte_form,
                    canonical_bytes: vec![0_u8, 0xAA_u8],
                },
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_secret_input_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::SecretInput {
                accepted_form: secret_form,
                product: build_hashing_secret_input_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_single_use_input_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::SingleUseInput {
                accepted_form: single_use_form,
                product: build_hashing_single_use_input_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_single_use_empty_header_recovery"),
            expect_valid: false,
            subject: HashingFormConformanceCaseSubject::SingleUseInput {
                accepted_form: single_use_form,
                product: HashingSingleUseInputProduct {
                    form: single_use_form,
                    header_bytes: Vec::new(),
                    custodied_wrapper: build_single_use_wrapper_for_form(
                        single_use_form.single_use_form,
                    ),
                },
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_slice_range_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::SliceRange {
                accepted_form: slice_form,
                product: build_hashing_slice_range_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_verified_bytes_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::VerifiedBytes {
                accepted_form: verified_form,
                product: build_hashing_verified_bytes_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_custody_outcome_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::CustodyAuditOutcome {
                accepted_form: custody_form,
                product: build_hashing_custody_audit_outcome_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_bytes64_digest_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::Bytes64Digest {
                accepted_form: digest_form,
                product: build_hashing_bytes64_digest_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_xof_output_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::XofOutput {
                accepted_form: xof_form,
                product: build_hashing_xof_output_product(Default::default()),
            },
        },
        HashingFormConformanceRegressionCase {
            case_label: String::from("persisted_secret_xof_output_valid"),
            expect_valid: true,
            subject: HashingFormConformanceCaseSubject::SecretXofOutput {
                accepted_form: secret_xof_form,
                product: build_hashing_secret_xof_output_product(Default::default()),
            },
        },
    ]
}
