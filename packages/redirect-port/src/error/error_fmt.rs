//! Secret-free, form-descriptor-only [`Debug`], [`Display`], and [`Error`] implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    RedirectError, RedirectErrorAdmissionError, RedirectErrorCause, RedirectErrorValidationError,
    RedirectLiveRefusalDetail, RedirectRefusalDetail,
};

impl Display for RedirectErrorAdmissionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnrecognizedIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized redirect error {} identifier name {unrecognized_name:?}",
                domain.name()
            ),
            Self::OutOfRangeIdentifierTag { domain, tag } => write!(
                f,
                "out-of-range redirect error {} identifier tag {tag}",
                domain.name()
            ),
        }
    }
}

impl Error for RedirectErrorAdmissionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}

impl Display for RedirectLiveRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal {
                expected_slot,
                declaration_error: Some(decl_err),
            } => write!(
                f,
                "{}(expected_slot={}, declaration_error={decl_err})",
                self.kind().name(),
                expected_slot.name(),
            ),
            Self::ReceiptFormRefusal {
                expected_slot,
                declaration_error: None,
            } => write!(
                f,
                "{}(expected_slot={})",
                self.kind().name(),
                expected_slot.name(),
            ),
            Self::UnselectedIdentifier { identifier } => write!(
                f,
                "{}(identifier={})",
                self.kind().name(),
                identifier.name(),
            ),
            Self::LiveLeaseConflict => f.write_str(self.kind().name()),
            Self::KeyPayloadMismatch => f.write_str(self.kind().name()),
            Self::AlreadyClaimedSingleUseOutput => f.write_str(self.kind().name()),
        }
    }
}

impl Display for RedirectRefusalDetail {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptFormRefusal {
                expected_slot,
                declaration_error: Some(decl_err),
            } => write!(
                f,
                "{}(expected_slot={}, declaration_error={decl_err})",
                self.kind().name(),
                expected_slot.name(),
            ),
            Self::ReceiptFormRefusal {
                expected_slot,
                declaration_error: None,
            } => write!(
                f,
                "{}(expected_slot={})",
                self.kind().name(),
                expected_slot.name(),
            ),
            Self::UnselectedIdentifier { identifier } => write!(
                f,
                "{}(identifier={})",
                self.kind().name(),
                identifier.name(),
            ),
            Self::ReplayedFailure { outcome } => {
                let observation = outcome.observation();
                write!(
                    f,
                    "{}(version={}, fencing_token={}, settled_at_unix_millis={}, fact_kind={}, observed_at_unix_millis={}, fact_bytes={})",
                    self.kind().name(),
                    outcome.record_version().name(),
                    outcome.fencing_token().sequence(),
                    outcome.settled_at_unix_millis(),
                    observation.fact_kind().name(),
                    observation.observed_at_unix_millis(),
                    observation.observed_fact_bytes().len(),
                )
            }
            Self::LiveLeaseConflict => f.write_str(self.kind().name()),
            Self::KeyPayloadMismatch => f.write_str(self.kind().name()),
            Self::AlreadyClaimedSingleUseOutput => f.write_str(self.kind().name()),
        }
    }
}

impl Display for RedirectErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberSource(source) => write!(f, "{}: {source}", self.cause_kind().name()),
            Self::RefusalDetail(detail) => write!(f, "{}: {detail}", self.cause_kind().name()),
        }
    }
}

impl Debug for RedirectError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectError")
            .field("disposition", &self.disposition().name())
            .field("cause_kind", &self.cause_kind().name())
            .field("cause", self.cause())
            .field(
                "unconsumed_single_use_form",
                &self.unconsumed_single_use_form(),
            )
            .finish()
    }
}

impl Display for RedirectError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "redirect_port error [disposition={}, cause_kind={}, unconsumed_single_use=",
            self.disposition().name(),
            self.cause_kind().name(),
        )?;
        match self.unconsumed_single_use_form() {
            Some(form) => write!(f, "{form}")?,
            None => f.write_str("none")?,
        }
        write!(f, "]: {}", self.cause())
    }
}

impl Debug for RedirectErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostCustodyCarriesSingleUse {
                disposition,
                unconsumed_single_use,
            } => f
                .debug_struct("PostCustodyCarriesSingleUse")
                .field("disposition", &disposition.name())
                .field(
                    "unconsumed_single_use_form",
                    &unconsumed_single_use.form_descriptor(),
                )
                .finish(),
            Self::ReplayedFailureCarriesSingleUse {
                unconsumed_single_use,
            } => f
                .debug_struct("ReplayedFailureCarriesSingleUse")
                .field(
                    "unconsumed_single_use_form",
                    &unconsumed_single_use.form_descriptor(),
                )
                .finish(),
            Self::InvalidReplayedFailureDisposition { disposition } => f
                .debug_struct("InvalidReplayedFailureDisposition")
                .field("disposition", &disposition.name())
                .finish(),
        }
    }
}

impl Display for RedirectErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PostCustodyCarriesSingleUse {
                disposition,
                unconsumed_single_use,
            } => write!(
                f,
                "post-custody disposition {} cannot carry unconsumed single-use wrapper {}",
                disposition.name(),
                unconsumed_single_use.form_descriptor(),
            ),
            Self::ReplayedFailureCarriesSingleUse {
                unconsumed_single_use,
            } => write!(
                f,
                "replayed_failure cannot carry unconsumed single-use wrapper {}",
                unconsumed_single_use.form_descriptor(),
            ),
            Self::InvalidReplayedFailureDisposition { disposition } => write!(
                f,
                "replayed_failure requires a settled disposition, not {}",
                disposition.name(),
            ),
        }
    }
}

impl Error for RedirectErrorValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
