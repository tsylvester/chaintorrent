//! Conformance and regression builders, check/error trait implementations, and standalone function mock `mock_run_signature_declaration_form_conformance` for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_descriptors::VerifyingKeyFormDescriptor;
use super::interface_error::{
    SignatureDeclarationConformanceCheck, SignatureDeclarationConformanceDeps,
    SignatureDeclarationConformanceError, SignatureDeclarationConformanceParams,
    SignatureDeclarationConformancePayload, SignatureDeclarationConformanceReturn,
    SignatureDeclarationConformanceSuccessReturn, SignatureDeclarationFuzzRegressionCase,
    SignatureDeclarationProductSample, SignatureDeclarationRegressionCase,
};
use super::interface_products::VerifyingKeyProduct;
use super::mock::{
    SigningKeyConstructorParamsOverrides, VerifyingKeyConstructorParamsOverrides,
    build_signing_key_product, build_verifying_key_product,
};
use super::mock_products_and_plan::{
    DigitalSignatureConstructorParamsOverrides, SignatureMessageConstructorParamsOverrides,
    SignatureVerificationConstructorParamsOverrides, build_digital_signature_product,
    build_signature_message_product, build_signature_verification_product,
};

const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x5B_u8; 32];
const DEFAULT_PROPTEST_CASES: u32 = 8;

impl SignatureDeclarationConformanceCheck {
    /// Complete ordered array of all three closed [`SignatureDeclarationConformanceCheck`] variants.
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

impl Display for SignatureDeclarationConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => write!(
                f,
                "signature declaration conformance check {} failed decode: {error}",
                check.name()
            ),
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "signature declaration conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::MalformedSampleAccepted { check, .. } => write!(
                f,
                "signature declaration conformance check {} accepted malformed sample",
                check.name()
            ),
        }
    }
}

impl Error for SignatureDeclarationConformanceError {}

/// Optional field overrides for [`build_signature_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureDeclarationRegressionCaseOverrides {
    /// Optional replacement [`SignatureDeclarationConformanceCheck`].
    pub check: Option<SignatureDeclarationConformanceCheck>,
    /// Optional replacement [`SignatureDeclarationProductSample`].
    pub sample: Option<SignatureDeclarationProductSample>,
}

/// Builds a valid [`SignatureDeclarationRegressionCase`].
pub fn build_signature_declaration_regression_case(
    overrides: SignatureDeclarationRegressionCaseOverrides,
) -> SignatureDeclarationRegressionCase {
    SignatureDeclarationRegressionCase {
        check: overrides
            .check
            .unwrap_or(SignatureDeclarationConformanceCheck::ValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            SignatureDeclarationProductSample::SigningKey(build_signing_key_product(
                SigningKeyConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_signature_declaration_fuzz_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureDeclarationFuzzRegressionCaseOverrides {
    /// Optional replacement reduced raw fuzz input bytes.
    pub raw_input: Option<Vec<u8>>,
}

/// Builds a persisted [`SignatureDeclarationFuzzRegressionCase`] fixture defaulting to a malformed `secp256k1`-on-rotation wire sample.
pub fn build_signature_declaration_fuzz_regression_case(
    overrides: SignatureDeclarationFuzzRegressionCaseOverrides,
) -> SignatureDeclarationFuzzRegressionCase {
    SignatureDeclarationFuzzRegressionCase {
        raw_input: overrides
            .raw_input
            .unwrap_or_else(|| vec![0x00, 0xFF, 0x06, 0x07, 0x00]),
    }
}

/// Unit overrides struct for [`build_signature_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureDeclarationConformanceDepsOverrides;

/// Builds [`SignatureDeclarationConformanceDeps`].
pub fn build_signature_declaration_conformance_deps(
    _overrides: SignatureDeclarationConformanceDepsOverrides,
) -> SignatureDeclarationConformanceDeps {
    SignatureDeclarationConformanceDeps
}

/// Optional field overrides for [`build_signature_declaration_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureDeclarationConformanceParamsOverrides {
    /// Optional replacement per-form `proptest` case count.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte deterministic ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`SignatureDeclarationConformanceParams`].
pub fn build_signature_declaration_conformance_params(
    overrides: SignatureDeclarationConformanceParamsOverrides,
) -> SignatureDeclarationConformanceParams {
    SignatureDeclarationConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(DEFAULT_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
    }
}

/// Optional field overrides for [`build_signature_declaration_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureDeclarationConformancePayloadOverrides {
    /// Optional replacement persisted regression fixture list.
    pub regression_cases: Option<Vec<SignatureDeclarationRegressionCase>>,
}

/// Builds [`SignatureDeclarationConformancePayload`] populated with persisted valid and malformed regression cases across [`super`].
pub fn build_signature_declaration_conformance_payload(
    overrides: SignatureDeclarationConformancePayloadOverrides,
) -> SignatureDeclarationConformancePayload {
    SignatureDeclarationConformancePayload {
        regression_cases: overrides
            .regression_cases
            .unwrap_or_else(persisted_regression_cases),
    }
}

/// Optional field overrides for [`build_signature_declaration_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureDeclarationConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified` count.
    pub cases_verified: Option<usize>,
}

/// Builds [`SignatureDeclarationConformanceSuccessReturn`].
pub fn build_signature_declaration_conformance_success_return(
    overrides: SignatureDeclarationConformanceSuccessReturnOverrides,
) -> SignatureDeclarationConformanceSuccessReturn {
    SignatureDeclarationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Standalone function mock for [`super::SignatureDeclarationConformanceFn`].
pub fn mock_run_signature_declaration_form_conformance(
    _deps: &SignatureDeclarationConformanceDeps,
    _params: SignatureDeclarationConformanceParams,
    _payload: SignatureDeclarationConformancePayload,
) -> SignatureDeclarationConformanceReturn {
    Ok(build_signature_declaration_conformance_success_return(
        SignatureDeclarationConformanceSuccessReturnOverrides::default(),
    ))
}

fn persisted_regression_cases() -> Vec<SignatureDeclarationRegressionCase> {
    let valid_sk = build_signing_key_product(SigningKeyConstructorParamsOverrides::default());
    let valid_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides::default());
    let valid_msg =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides::default());
    let valid_sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides::default());
    let valid_ver = build_signature_verification_product(
        SignatureVerificationConstructorParamsOverrides::default(),
    );
    let malformed_vk = VerifyingKeyProduct {
        form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
        encoding: Vec::new(),
    };
    vec![
        SignatureDeclarationRegressionCase {
            check: SignatureDeclarationConformanceCheck::ValidRoundTrip,
            sample: SignatureDeclarationProductSample::SigningKey(valid_sk),
        },
        SignatureDeclarationRegressionCase {
            check: SignatureDeclarationConformanceCheck::ValidRoundTrip,
            sample: SignatureDeclarationProductSample::VerifyingKey(valid_vk),
        },
        SignatureDeclarationRegressionCase {
            check: SignatureDeclarationConformanceCheck::ValidRoundTrip,
            sample: SignatureDeclarationProductSample::SignatureMessage(valid_msg),
        },
        SignatureDeclarationRegressionCase {
            check: SignatureDeclarationConformanceCheck::ValidRoundTrip,
            sample: SignatureDeclarationProductSample::DigitalSignature(valid_sig),
        },
        SignatureDeclarationRegressionCase {
            check: SignatureDeclarationConformanceCheck::ValidRoundTrip,
            sample: SignatureDeclarationProductSample::SignatureVerification(valid_ver),
        },
        SignatureDeclarationRegressionCase {
            check: SignatureDeclarationConformanceCheck::MalformedRejected,
            sample: SignatureDeclarationProductSample::VerifyingKey(malformed_vk),
        },
    ]
}
