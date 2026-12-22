//! Closed section ordering/spellings/wire codes and secret-free `Display`/`std::error::Error` implementations for [`ClaimStageContractSection`] and [`ClaimStageContractViolation`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use super::interface_contract::{ClaimStageContractSection, ClaimStageContractViolation};

impl ClaimStageContractSection {
    /// All four closed contract-section identifiers in strictly ascending [`Ord`] and nonzero `wire_code` order (`1_u8..=4_u8`, `0_u8` reserved outside `ALL`).
    pub const ALL: [Self; 4] = [
        Self::Producer,
        Self::AcceptedConsumer,
        Self::FormAndBoundRefusal,
        Self::MalformedValueRefusal,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Producer => "producer",
            Self::AcceptedConsumer => "accepted_consumer",
            Self::FormAndBoundRefusal => "form_and_bound_refusal",
            Self::MalformedValueRefusal => "malformed_value_refusal",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Producer => 1_u8,
            Self::AcceptedConsumer => 2_u8,
            Self::FormAndBoundRefusal => 3_u8,
            Self::MalformedValueRefusal => 4_u8,
        }
    }
}

impl Display for ClaimStageContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCaseList { section } => write!(
                f,
                "claim-stage contract section {} must contain at least one case",
                section.name()
            ),
            Self::CaseCountExceedsBound {
                section,
                actual_count,
                max_count,
            } => write!(
                f,
                "claim-stage contract section {} case count {actual_count} exceeds maximum {max_count}",
                section.name()
            ),
            Self::FreshAcceptancePrecheckFailed {
                case_label,
                refusal,
            } => write!(
                f,
                "claim-stage contract case '{case_label}' failed fresh acceptance precheck: {refusal}"
            ),
            Self::UnexpectedError {
                case_label,
                disposition,
                failed_capability,
                refusal_detail,
            } => write!(
                f,
                "claim-stage contract case '{case_label}' returned unexpected error (disposition={}, failed_capability={}, refusal_detail={})",
                disposition.name(),
                failed_capability.name(),
                refusal_detail
                    .as_ref()
                    .map_or("<opaque_member_source>", |detail| detail.kind().name())
            ),
            Self::OutputOperationMismatch {
                case_label,
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "claim-stage contract case '{case_label}' emitted operation {} instead of expected {}",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::OutputSlotFormsMismatch {
                case_label,
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "claim-stage contract case '{case_label}' output slot forms {:?} disagreed with expected {:?}",
                actual_slots, expected_slots
            ),
            Self::UndeclaredResumeOutput {
                case_label,
                operation,
                actual_slots,
            } => write!(
                f,
                "claim-stage contract case '{case_label}' resumed operation {} with undeclared output slot forms {:?}",
                operation.name(),
                actual_slots
            ),
            Self::ResumeReturnedUnconsumedInputs {
                case_label,
                disposition,
                actual_form,
            } => write!(
                f,
                "claim-stage contract case '{case_label}' resume refusal ({}) unexpectedly returned unconsumed inputs {:?}",
                disposition.name(),
                actual_form
            ),
            Self::UnexpectedSuccess {
                case_label,
                operation,
            } => write!(
                f,
                "claim-stage consumer refusal case '{case_label}' unexpectedly succeeded for operation {}",
                operation.name()
            ),
            Self::WrongRefusalDisposition {
                case_label,
                expected_disposition,
                actual_disposition,
            } => write!(
                f,
                "claim-stage consumer refusal case '{case_label}' returned disposition {} instead of expected {}",
                actual_disposition.name(),
                expected_disposition.name()
            ),
            Self::WrongRefusalDetail {
                case_label,
                expected_detail,
                actual_detail,
            } => write!(
                f,
                "claim-stage consumer refusal case '{case_label}' returned refusal detail {} instead of expected {}",
                actual_detail
                    .as_ref()
                    .map_or("<opaque_member_source>", |detail| detail.kind().name()),
                expected_detail.kind().name()
            ),
            Self::UnconsumedInputsMismatch {
                case_label,
                expected_form,
                actual_form,
            } => write!(
                f,
                "claim-stage consumer refusal case '{case_label}' returned unconsumed input form {:?} instead of expected {:?}",
                actual_form, expected_form
            ),
        }
    }
}

impl Error for ClaimStageContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
