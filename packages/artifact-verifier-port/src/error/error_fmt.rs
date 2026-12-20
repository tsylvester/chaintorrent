//! Outer `PartialEq`/`Eq`, secret-free `Debug` and `Display` formatting, and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface::{
    ArtifactVerifierError, ArtifactVerifierErrorAdmissionError, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructionError, ArtifactVerifierRefusalDetail,
    ArtifactVerifierSingleUseGuardReason, ArtifactVerifierSlotForm,
    RecoverableArtifactVerifierRefusalDetail,
};

fn tickets_equal(left: &Option<SingleUseWrapper>, right: &Option<SingleUseWrapper>) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    {
        left == right
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        left.as_ref().map(SingleUseWrapper::form_descriptor)
            == right.as_ref().map(SingleUseWrapper::form_descriptor)
    }
}

impl Display for ArtifactVerifierSlotForm {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let slot_name = self.slot().name();
        match self {
            Self::SignedBundle { received_form } => {
                write!(f, "{slot_name}({})", received_form.name())
            }
            Self::ProvenanceBundle { received_form } => {
                write!(f, "{slot_name}({})", received_form.name())
            }
            Self::CompatibilitySuite { received_form } => {
                write!(f, "{slot_name}({})", received_form.name())
            }
            Self::SignerKeyCommitment { received_form } => {
                write!(f, "{slot_name}({})", received_form.name())
            }
            Self::RotationAnchor { received_form } => match received_form {
                Some(form) => write!(f, "{slot_name}({})", form.name()),
                None => write!(f, "{slot_name}(none)"),
            },
            Self::SingleUseTicket { received_form } => match received_form {
                Some(form) => write!(f, "{slot_name}({form})"),
                None => write!(f, "{slot_name}(none)"),
            },
        }
    }
}

impl Display for ArtifactVerifierRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let kind_name = self.kind().name();
        match self {
            Self::ReceiptFormRefusal {
                verifier,
                slot_form,
            } => match verifier {
                Some(member) => write!(
                    f,
                    "{kind_name}(verifier={}, slot_form={slot_form})",
                    member.name()
                ),
                None => write!(f, "{kind_name}(verifier=none, slot_form={slot_form})"),
            },
            Self::UnselectedIdentifier { identifier } => {
                write!(f, "{kind_name}(identifier={})", identifier.name())
            }
            Self::ReplayedFailure { outcome } => write!(
                f,
                "{kind_name}(version={}, fencing_token={}, fact_kind={}, observed_at_unix_millis={}, settled_at_unix_millis={})",
                outcome.record_version().name(),
                outcome.fencing_token(),
                outcome.observation().fact_kind().name(),
                outcome.observation().observed_at_unix_millis(),
                outcome.settled_at_unix_millis(),
            ),
            Self::LiveLeaseConflict
            | Self::KeyPayloadMismatch
            | Self::AlreadyClaimedSingleUseOutput => write!(f, "{kind_name}"),
        }
    }
}

impl Display for RecoverableArtifactVerifierRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&self.into_refusal_detail(), f)
    }
}

impl Display for ArtifactVerifierSingleUseGuardReason {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostOrInFlightDisposition { disposition } => write!(
                f,
                "post_or_in_flight_disposition({}) forbids attaching an unconsumed single-use ticket",
                disposition.name()
            ),
            Self::NonRecoverableRefusalDetail { detail_kind } => write!(
                f,
                "non_recoverable_refusal_detail({}) forbids attaching an unconsumed single-use ticket",
                detail_kind.name()
            ),
        }
    }
}

impl Display for ArtifactVerifierErrorAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized artifact-verifier-port/error {} identifier spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::InvalidWireCode { domain, wire_code } => write!(
                f,
                "invalid artifact-verifier-port/error {} u8 wire code {wire_code}",
                domain.name()
            ),
        }
    }
}

impl Error for ArtifactVerifierErrorAdmissionError {}

impl Debug for ArtifactVerifierErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let ticket_form = self.unconsumed_ticket_form().to_string();
        f.debug_struct("ArtifactVerifierErrorConstructionError")
            .field("reason", &self.reason)
            .field("unconsumed_ticket_form", &ticket_form)
            .finish()
    }
}

impl Display for ArtifactVerifierErrorConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "artifact-verifier-port error construction refused (ticket_form={}): {}",
            self.unconsumed_ticket_form(),
            self.reason
        )
    }
}

impl Error for ArtifactVerifierErrorConstructionError {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ArtifactVerifierErrorConstructionError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.unconsumed_single_use_ticket == other.unconsumed_single_use_ticket
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ArtifactVerifierErrorConstructionError {}

impl PartialEq for ArtifactVerifierError {
    fn eq(&self, other: &Self) -> bool {
        let cause_matches = match (&self.cause, &other.cause) {
            (
                ArtifactVerifierErrorCause::MemberSource {
                    verifier: left_verifier,
                    ..
                },
                ArtifactVerifierErrorCause::MemberSource {
                    verifier: right_verifier,
                    ..
                },
            ) => left_verifier == right_verifier,
            (
                ArtifactVerifierErrorCause::RefusalDetail(left_detail),
                ArtifactVerifierErrorCause::RefusalDetail(right_detail),
            ) => left_detail == right_detail,
            (
                ArtifactVerifierErrorCause::MemberSource { .. },
                ArtifactVerifierErrorCause::RefusalDetail(_),
            )
            | (
                ArtifactVerifierErrorCause::RefusalDetail(_),
                ArtifactVerifierErrorCause::MemberSource { .. },
            ) => false,
        };
        self.disposition == other.disposition
            && cause_matches
            && tickets_equal(
                &self.unconsumed_single_use_ticket,
                &other.unconsumed_single_use_ticket,
            )
    }
}

impl Eq for ArtifactVerifierError {}

impl Debug for ArtifactVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("ArtifactVerifierError");
        builder
            .field("package", &"artifact-verifier-port")
            .field("verifier", &self.verifier().map(|v| v.name()))
            .field("disposition", &self.disposition.name());
        match &self.cause {
            ArtifactVerifierErrorCause::MemberSource { verifier, source } => {
                builder
                    .field("cause_kind", &"member_source")
                    .field("member_verifier", &verifier.name())
                    .field("member_source", source);
            }
            ArtifactVerifierErrorCause::RefusalDetail(detail) => {
                let detail_text = detail.to_string();
                builder
                    .field("cause_kind", &"refusal_detail")
                    .field("refusal_detail_kind", &detail.kind().name())
                    .field("refusal_detail", &detail_text);
            }
        }
        let ticket_form = self
            .unconsumed_single_use_ticket_form()
            .map(|form| form.to_string());
        builder
            .field("unconsumed_single_use_ticket_form", &ticket_form)
            .field("recovery_action", &self.recovery_action().name())
            .finish()
    }
}

impl Display for ArtifactVerifierError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "artifact-verifier-port {}", self.disposition.name())?;
        if let Some(verifier) = self.verifier() {
            write!(f, " on {}", verifier.name())?;
        }
        match self.unconsumed_single_use_ticket_form() {
            Some(ticket_form) => write!(f, " (ticket_form={ticket_form}): ")?,
            None => write!(f, " (ticket_form=none): ")?,
        }
        match &self.cause {
            ArtifactVerifierErrorCause::MemberSource { source, .. } => {
                write!(f, "member_source: {source}")?;
            }
            ArtifactVerifierErrorCause::RefusalDetail(detail) => {
                write!(f, "refusal_detail: {detail}")?;
            }
        }
        write!(f, " [recovery={}]", self.recovery_action().name())
    }
}

impl Error for ArtifactVerifierError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            ArtifactVerifierErrorCause::MemberSource { source, .. } => Some(source.as_ref()),
            ArtifactVerifierErrorCause::RefusalDetail(_) => None,
        }
    }
}
