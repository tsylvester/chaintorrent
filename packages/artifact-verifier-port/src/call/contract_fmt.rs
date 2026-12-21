//! Closed identifier `ALL` / `name` tables and secret-free `Display` / `std::error::Error` implementations for `test-support` contract errors in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseFormDescriptor};

use super::interface_contract::{
    ArtifactVerifierAttestationViolation, ArtifactVerifierConsumerCaseGroup,
    ArtifactVerifierConsumerContractError, ArtifactVerifierInputDecodeFailure,
    ArtifactVerifierProducerContractError,
};

impl ArtifactVerifierAttestationViolation {
    /// Complete closed list of attestation-view violations in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::VerifierIdentity,
        Self::TargetMatrix,
        Self::ReleaseVersion,
        Self::ArtifactDigestOrLength,
        Self::SignerBinding,
        Self::SignerLifecycle,
        Self::CompatibilitySuite,
    ];

    /// Total canonical lowercase snake-case spelling for this closed violation variant.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifierIdentity => "verifier_identity",
            Self::TargetMatrix => "target_matrix",
            Self::ReleaseVersion => "release_version",
            Self::ArtifactDigestOrLength => "artifact_digest_or_length",
            Self::SignerBinding => "signer_binding",
            Self::SignerLifecycle => "signer_lifecycle",
            Self::CompatibilitySuite => "compatibility_suite",
        }
    }
}

impl ArtifactVerifierConsumerCaseGroup {
    /// Complete closed list of mandatory consumer-contract obligation groups in strictly ascending `Ord` order.
    pub const ALL: [Self; 4] = [
        Self::Accepted,
        Self::UnacceptedForm,
        Self::BoundaryRefusal,
        Self::MalformedOrInvalidValue,
    ];

    /// Total canonical lowercase snake-case spelling for this closed obligation group.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::UnacceptedForm => "unaccepted_form",
            Self::BoundaryRefusal => "boundary_refusal",
            Self::MalformedOrInvalidValue => "malformed_or_invalid_value",
        }
    }
}

fn fmt_optional_ticket_form(
    f: &mut Formatter<'_>,
    form: Option<SingleUseFormDescriptor>,
) -> fmt::Result {
    match form {
        Some(descriptor) => write!(f, "{descriptor}"),
        None => f.write_str("none"),
    }
}

fn fmt_optional_commit_receipt(
    f: &mut Formatter<'_>,
    receipt: Option<SingleUseCommitReceipt>,
) -> fmt::Result {
    match receipt {
        Some(r) => write!(f, "{}({})", r.form_descriptor, r.commit_mode.name()),
        None => f.write_str("none"),
    }
}

impl Display for ArtifactVerifierInputDecodeFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignedBundle(err) => {
                write!(f, "signed_bundle receipt inspection failed: {err}")
            }
            Self::ProvenanceBundle(err) => {
                write!(f, "provenance_bundle receipt inspection failed: {err}")
            }
            Self::CompatibilitySuite(err) => {
                write!(f, "compatibility_suite receipt inspection failed: {err}")
            }
            Self::SignerKeyCommitment(err) => {
                write!(f, "signer_key_commitment receipt inspection failed: {err}")
            }
            Self::RotationAnchor(err) => {
                write!(f, "rotation_anchor receipt inspection failed: {err}")
            }
            Self::SingleUseTicket(err) => {
                write!(f, "single_use_ticket receipt inspection failed: {err}")
            }
        }
    }
}

impl Error for ArtifactVerifierInputDecodeFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SignedBundle(err) | Self::ProvenanceBundle(err) => Some(err),
            Self::CompatibilitySuite(err) => Some(err),
            Self::SignerKeyCommitment(err) | Self::RotationAnchor(err) => Some(err),
            Self::SingleUseTicket(err) => Some(err),
        }
    }
}

impl Display for ArtifactVerifierProducerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCaseList => {
                f.write_str("producer contract received an empty accepted case list")
            }
            Self::UnregisteredVerifier { verifier } => write!(
                f,
                "producer contract target verifier {} is not registered",
                verifier.name()
            ),
            Self::CaseRejectedByAcceptance {
                case_index,
                refusal,
            } => write!(
                f,
                "producer contract accepted case {case_index} was rejected by pre-call acceptance: {refusal}"
            ),
            Self::InvalidAcceptedInput { case_index, detail } => write!(
                f,
                "producer contract accepted case {case_index} failed input receipt inspection: {detail}"
            ),
            Self::UnexpectedCallFailure { case_index, error } => write!(
                f,
                "producer contract accepted case {case_index} failed unexpectedly during call: {error}"
            ),
            Self::OutputFormMismatch {
                case_index,
                expected_forms,
                actual_forms,
            } => write!(
                f,
                "producer contract case {case_index} emitted attestation form {} instead of expected {}",
                actual_forms.attestation_form.name(),
                expected_forms.attestation_form.name()
            ),
            Self::OutputAttestationDecode { case_index, source } => write!(
                f,
                "producer contract case {case_index} emitted an undecodable verified attestation: {source}"
            ),
            Self::AttestationViewViolation {
                case_index,
                violation,
            } => write!(
                f,
                "producer contract case {case_index} violated verified attestation property {}",
                violation.name()
            ),
            Self::SingleUseCommitMismatch {
                case_index,
                expected_ticket_form,
                actual_receipt,
            } => {
                write!(
                    f,
                    "producer contract case {case_index} single-use commit mismatch: expected "
                )?;
                fmt_optional_ticket_form(f, *expected_ticket_form)?;
                f.write_str(", got ")?;
                fmt_optional_commit_receipt(f, *actual_receipt)
            }
            Self::CaseCounterOverflow => {
                f.write_str("producer contract case or ticket counter overflow")
            }
        }
    }
}

impl Error for ArtifactVerifierProducerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CaseRejectedByAcceptance { refusal, .. } => Some(refusal),
            Self::InvalidAcceptedInput { detail, .. } => Some(detail),
            Self::UnexpectedCallFailure { error, .. } => Some(error),
            Self::OutputAttestationDecode { source, .. } => Some(source),
            Self::EmptyCaseList
            | Self::UnregisteredVerifier { .. }
            | Self::OutputFormMismatch { .. }
            | Self::AttestationViewViolation { .. }
            | Self::SingleUseCommitMismatch { .. }
            | Self::CaseCounterOverflow => None,
        }
    }
}

impl Display for ArtifactVerifierConsumerContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCaseGroup { group } => write!(
                f,
                "consumer contract received an empty mandatory case group {}",
                group.name()
            ),
            Self::ProducerObligation(err) => {
                write!(
                    f,
                    "consumer contract accepted-case obligation failed: {err}"
                )
            }
            Self::UnacceptedFormUnexpectedlySucceeded { case_index, output } => write!(
                f,
                "consumer contract unaccepted-form case {case_index} unexpectedly succeeded emitting {}",
                output.output_forms().attestation_form.name()
            ),
            Self::UnacceptedFormWrongError {
                case_index,
                expected_slot,
                error,
            } => {
                let slot_name = expected_slot.map_or("stage_policy", |slot| slot.name());
                write!(
                    f,
                    "consumer contract unaccepted-form case {case_index} expected refusal for {slot_name}, got: {error}"
                )
            }
            Self::RefusalCaseUnexpectedlySucceeded {
                group,
                case_index,
                output,
            } => write!(
                f,
                "consumer contract {} case {case_index} unexpectedly succeeded emitting {}",
                group.name(),
                output.output_forms().attestation_form.name()
            ),
            Self::RefusalCaseWrongDisposition {
                group,
                case_index,
                error,
            } => write!(
                f,
                "consumer contract {} case {case_index} returned wrong disposition: {error}",
                group.name()
            ),
            Self::SingleUseRecoveryViolation {
                group,
                case_index,
                expected_ticket_form,
                recovered_ticket_form,
            } => {
                write!(
                    f,
                    "consumer contract {} case {case_index} failed single-use ticket recovery: expected ",
                    group.name()
                )?;
                fmt_optional_ticket_form(f, *expected_ticket_form)?;
                f.write_str(", recovered ")?;
                fmt_optional_ticket_form(f, *recovered_ticket_form)
            }
            Self::CounterOverflow => {
                f.write_str("consumer contract case or recovered-ticket counter overflow")
            }
        }
    }
}

impl Error for ArtifactVerifierConsumerContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProducerObligation(err) => Some(err),
            Self::UnacceptedFormWrongError { error, .. }
            | Self::RefusalCaseWrongDisposition { error, .. } => Some(error),
            Self::EmptyCaseGroup { .. }
            | Self::UnacceptedFormUnexpectedlySucceeded { .. }
            | Self::RefusalCaseUnexpectedlySucceeded { .. }
            | Self::SingleUseRecoveryViolation { .. }
            | Self::CounterOverflow => None,
        }
    }
}
