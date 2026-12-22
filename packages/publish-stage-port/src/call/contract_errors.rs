//! Closed `PublishStageConsumerContractCaseKind` `ALL`/`name` projections and secret-free `Display`/`std::error::Error` implementations for contract error types in [`super`].

use std::error::Error;
use std::fmt;

use super::interface_contract::{
    PublishStageConsumerContractCaseKind, PublishStageConsumerContractErrorReturn,
    PublishStageProducerContractErrorReturn,
};

impl PublishStageConsumerContractCaseKind {
    /// Complete closed set of consumer-contract section identifiers in strictly ascending derived `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::AcceptedForm,
        Self::UnacceptedForm,
        Self::AtDeclaredBound,
        Self::OutsideDeclaredBound,
        Self::MalformedEncoding,
    ];

    /// Projects this closed section identifier onto its canonical lowercase snake-case `&'static str` spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedForm => "accepted_form",
            Self::UnacceptedForm => "unaccepted_form",
            Self::AtDeclaredBound => "at_declared_bound",
            Self::OutsideDeclaredBound => "outside_declared_bound",
            Self::MalformedEncoding => "malformed_encoding",
        }
    }
}

impl fmt::Display for PublishStageProducerContractErrorReturn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCaseList => {
                f.write_str("publish-stage producer contract requires at least one case")
            }
            Self::MemberNotRegistered { identifier } => {
                write!(
                    f,
                    "publish-stage producer contract target member '{}' is not registered",
                    identifier.name()
                )
            }
            Self::CaseAdmissionRefused {
                case_index,
                refusal,
            } => {
                write!(
                    f,
                    "publish-stage producer contract case {case_index} refused admission: {refusal}"
                )
            }
            Self::InvocationFailed {
                case_index,
                operation,
                disposition,
                refusal_detail,
                has_member_source,
            } => match refusal_detail {
                Some(detail) => write!(
                    f,
                    "publish-stage producer contract case {case_index} failed during '{}' with disposition '{}', detail '{detail}', has_member_source={has_member_source}",
                    operation.name(),
                    disposition.name()
                ),
                None => write!(
                    f,
                    "publish-stage producer contract case {case_index} failed during '{}' with disposition '{}', has_member_source={has_member_source}",
                    operation.name(),
                    disposition.name()
                ),
            },
            Self::OutputOperationMismatch {
                case_index,
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "publish-stage producer contract case {case_index} output operation mismatch: expected '{}', got '{}'",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::OutputReceiptConformanceFailed {
                case_index,
                slot,
                detail,
            } => write!(
                f,
                "publish-stage producer contract case {case_index} receipt conformance failed on slot '{}': {detail}",
                slot.name()
            ),
        }
    }
}

impl Error for PublishStageProducerContractErrorReturn {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CaseAdmissionRefused { refusal, .. } => Some(refusal),
            Self::EmptyCaseList
            | Self::MemberNotRegistered { .. }
            | Self::InvocationFailed { .. }
            | Self::OutputOperationMismatch { .. }
            | Self::OutputReceiptConformanceFailed { .. } => None,
        }
    }
}

impl fmt::Display for PublishStageConsumerContractErrorReturn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCaseSection { section } => write!(
                f,
                "publish-stage consumer contract section '{}' must be non-empty",
                section.name()
            ),
            Self::MemberNotRegistered { identifier } => write!(
                f,
                "publish-stage consumer contract target member '{}' is not registered",
                identifier.name()
            ),
            Self::AcceptedCaseFailed {
                section,
                case_index,
                operation,
                disposition,
                refusal_detail,
                has_member_source,
            } => match refusal_detail {
                Some(detail) => write!(
                    f,
                    "publish-stage consumer contract section '{}' case {case_index} failed during '{}' with disposition '{}', detail '{detail}', has_member_source={has_member_source}",
                    section.name(),
                    operation.name(),
                    disposition.name()
                ),
                None => write!(
                    f,
                    "publish-stage consumer contract section '{}' case {case_index} failed during '{}' with disposition '{}', has_member_source={has_member_source}",
                    section.name(),
                    operation.name(),
                    disposition.name()
                ),
            },
            Self::AcceptedCaseOutputOperationMismatch {
                section,
                case_index,
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "publish-stage consumer contract section '{}' case {case_index} output operation mismatch: expected '{}', got '{}'",
                section.name(),
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::ExpectedRefusalSucceeded {
                section,
                case_index,
                actual_operation,
            } => write!(
                f,
                "publish-stage consumer contract section '{}' case {case_index} expected ValueRefusal but succeeded with operation '{}'",
                section.name(),
                actual_operation.name()
            ),
            Self::UnexpectedRefusalDisposition {
                section,
                case_index,
                actual_disposition,
            } => write!(
                f,
                "publish-stage consumer contract section '{}' case {case_index} expected disposition 'value_refusal', got '{}'",
                section.name(),
                actual_disposition.name()
            ),
            Self::UnconsumedSingleUseFormsMismatch {
                section,
                case_index,
                expected_forms,
                actual_forms,
            } => write!(
                f,
                "publish-stage consumer contract section '{}' case {case_index} unconsumed single-use forms mismatch: expected {expected_forms:?}, got {actual_forms:?}",
                section.name()
            ),
            Self::UnconsumedSingleUseContentMismatch {
                section,
                case_index,
                slot_index,
                expected_form,
            } => write!(
                f,
                "publish-stage consumer contract section '{}' case {case_index} unconsumed single-use wrapper content mismatch at slot {slot_index} for form {expected_form:?}",
                section.name()
            ),
        }
    }
}

impl Error for PublishStageConsumerContractErrorReturn {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
