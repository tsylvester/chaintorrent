//! Closed check-phase spellings, regression `check_kind` projections, secret-free keypair-fixture `Debug`, and secret-free `Display` and `std::error::Error` chaining for [`super::SignatureContractViolation`] (`CR-03`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::acceptance::SignatureEmittedOutputForm;
use crate::declaration::SigningKeyFormDescriptor;

use super::interface_contract::{
    SignatureConsumerRegressionSample, SignatureContractCheckKind, SignatureContractKeypairFixture,
    SignatureContractRegressionCase, SignatureContractViolation, SignatureProducerRegressionSample,
};

impl SignatureContractCheckKind {
    /// Complete ordered array of all six closed [`SignatureContractCheckKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::ProducerSignOutputConformance,
        Self::ProducerVerifyReceiptConformance,
        Self::ConsumerAcceptedFormsAndBounds,
        Self::ConsumerUnacceptedFormDescriptors,
        Self::ConsumerOutsideDeclaredBounds,
        Self::ConsumerMalformedEncodingsAndInvalidValues,
    ];

    /// Total canonical lowercase snake-case spelling for this contract check phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerSignOutputConformance => "producer_sign_output_conformance",
            Self::ProducerVerifyReceiptConformance => "producer_verify_receipt_conformance",
            Self::ConsumerAcceptedFormsAndBounds => "consumer_accepted_forms_and_bounds",
            Self::ConsumerUnacceptedFormDescriptors => "consumer_unaccepted_form_descriptors",
            Self::ConsumerOutsideDeclaredBounds => "consumer_outside_declared_bounds",
            Self::ConsumerMalformedEncodingsAndInvalidValues => {
                "consumer_malformed_encodings_and_invalid_values"
            }
        }
    }
}

impl SignatureProducerRegressionSample {
    /// Projects the owning [`SignatureContractCheckKind`] of this producer regression sample.
    #[must_use]
    pub const fn check_kind(&self) -> SignatureContractCheckKind {
        match self {
            Self::Sign { .. } => SignatureContractCheckKind::ProducerSignOutputConformance,
            Self::Verify { .. } => SignatureContractCheckKind::ProducerVerifyReceiptConformance,
        }
    }
}

impl SignatureConsumerRegressionSample {
    /// Projects the owning [`SignatureContractCheckKind`] of this consumer regression sample.
    #[must_use]
    pub const fn check_kind(&self) -> SignatureContractCheckKind {
        match self {
            Self::AcceptedSign { .. } | Self::AcceptedVerify { .. } => {
                SignatureContractCheckKind::ConsumerAcceptedFormsAndBounds
            }
            Self::OutsideBoundsSign { .. } | Self::OutsideBoundsVerify { .. } => {
                SignatureContractCheckKind::ConsumerOutsideDeclaredBounds
            }
            Self::MalformedSigningKey { .. }
            | Self::MalformedVerifyingKey { .. }
            | Self::MalformedMessageOnSign { .. }
            | Self::MalformedMessageOnVerify { .. }
            | Self::MalformedOrInvalidSignature { .. } => {
                SignatureContractCheckKind::ConsumerMalformedEncodingsAndInvalidValues
            }
        }
    }
}

impl SignatureContractRegressionCase {
    /// Projects the owning [`SignatureContractCheckKind`] of this producer or consumer regression case.
    #[must_use]
    pub const fn check_kind(&self) -> SignatureContractCheckKind {
        match self {
            Self::Producer(case) => case.sample.check_kind(),
            Self::Consumer(case) => case.sample.check_kind(),
        }
    }
}

impl Debug for SignatureContractKeypairFixture {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureContractKeypairFixture")
            .field("signing_key_form", &self.signing_key_params.form_descriptor)
            .field("verifying_key", &self.verifying_key)
            .finish()
    }
}

const fn emitted_form_name(emitted: SignatureEmittedOutputForm) -> &'static str {
    match emitted {
        SignatureEmittedOutputForm::DigitalSignature(form) => form.name(),
        SignatureEmittedOutputForm::VerificationReceipt(form) => form.name(),
    }
}

fn format_key_form_set(forms: &std::collections::BTreeSet<SigningKeyFormDescriptor>) -> String {
    let names: Vec<&'static str> = forms
        .iter()
        .copied()
        .map(SigningKeyFormDescriptor::name)
        .collect();
    names.join(", ")
}

impl Display for SignatureContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidProptestCasesPerForm {
                requested_cases,
                max_cases,
            } => write!(
                f,
                "invalid proptest_cases_per_form {requested_cases} (must be in 1..={max_cases})"
            ),
            Self::UnregisteredTargetMember { identifier } => write!(
                f,
                "target signature-port member {} is not registered in SignatureCallDeps",
                identifier.name()
            ),
            Self::KeypairFixtureSetMismatch {
                expected_forms,
                supplied_forms,
            } => write!(
                f,
                "keypair_fixtures keys [{}] disagree with accepted_signing_key_forms [{}]",
                format_key_form_set(supplied_forms),
                format_key_form_set(expected_forms)
            ),
            Self::InvalidKeypairFixture {
                signing_key_form,
                reason,
            } => match reason {
                Some(err) => write!(
                    f,
                    "invalid keypair fixture for {}: {err}",
                    signing_key_form.name()
                ),
                None => write!(
                    f,
                    "invalid keypair fixture for {}: cross-product scheme, isolation, or key/component commitment mismatch",
                    signing_key_form.name()
                ),
            },
            Self::UnexpectedAcceptanceRefusal {
                check_kind,
                refusal,
            } => write!(
                f,
                "unexpected accept_signature_forms refusal in {}: {refusal}",
                check_kind.name()
            ),
            Self::ExpectedAcceptanceRefusalSucceeded {
                check_kind,
                accepted,
            } => write!(
                f,
                "expected accept_signature_forms refusal in {} unexpectedly accepted {} ({})",
                check_kind.name(),
                accepted.member_identifier.name(),
                emitted_form_name(accepted.emitted_form)
            ),
            Self::UnexpectedCallFailure {
                check_kind,
                error,
                shrunk_regression,
            } => write!(
                f,
                "unexpected call_signature failure in {} (shrunk_regression={}): {error}",
                check_kind.name(),
                shrunk_regression.is_some()
            ),
            Self::EmittedOutputConformanceFailed {
                check_kind,
                expected_form,
                actual_form,
                reason,
                shrunk_regression,
            } => match reason {
                Some(err) => write!(
                    f,
                    "emitted output conformance failed in {} (expected={}, actual={}, shrunk_regression={}): {err}",
                    check_kind.name(),
                    emitted_form_name(*expected_form),
                    emitted_form_name(*actual_form),
                    shrunk_regression.is_some()
                ),
                None => write!(
                    f,
                    "emitted output conformance failed in {} (expected={}, actual={}, shrunk_regression={})",
                    check_kind.name(),
                    emitted_form_name(*expected_form),
                    emitted_form_name(*actual_form),
                    shrunk_regression.is_some()
                ),
            },
            Self::ExpectedRefusalSucceeded {
                check_kind,
                operation,
                emitted_form,
                shrunk_regression,
            } => write!(
                f,
                "expected call_signature refusal in {} on {} unexpectedly emitted {} (shrunk_regression={})",
                check_kind.name(),
                operation.name(),
                emitted_form_name(*emitted_form),
                shrunk_regression.is_some()
            ),
            Self::RefusalContractMismatch {
                check_kind,
                expected_disposition,
                expected_refusal_detail,
                expected_single_use_recovery,
                single_use_recovered,
                actual_error,
                shrunk_regression,
            } => {
                let expected_refusal_name = expected_refusal_detail
                    .as_ref()
                    .map_or("any", |detail| detail.kind().name());
                write!(
                    f,
                    "refusal contract mismatch in {} (expected_disposition={}, expected_refusal={}, expected_single_use_recovery={}, single_use_recovered={}, shrunk_regression={}): {actual_error}",
                    check_kind.name(),
                    expected_disposition.name(),
                    expected_refusal_name,
                    expected_single_use_recovery,
                    single_use_recovered,
                    shrunk_regression.is_some()
                )
            }
        }
    }
}

impl Error for SignatureContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidKeypairFixture {
                reason: Some(reason),
                ..
            } => Some(reason),
            Self::UnexpectedAcceptanceRefusal { refusal, .. } => Some(refusal),
            Self::UnexpectedCallFailure { error, .. } => Some(error.as_ref()),
            Self::EmittedOutputConformanceFailed {
                reason: Some(reason),
                ..
            } => Some(reason),
            Self::RefusalContractMismatch { actual_error, .. } => Some(actual_error.as_ref()),
            Self::InvalidProptestCasesPerForm { .. }
            | Self::UnregisteredTargetMember { .. }
            | Self::KeypairFixtureSetMismatch { .. }
            | Self::InvalidKeypairFixture { reason: None, .. }
            | Self::ExpectedAcceptanceRefusalSucceeded { .. }
            | Self::EmittedOutputConformanceFailed { reason: None, .. }
            | Self::ExpectedRefusalSucceeded { .. } => None,
        }
    }
}
