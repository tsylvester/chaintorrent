//! Secret-free `Display` and `std::error::Error` implementations for [`InstallStageContractViolation`] in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::declaration::{InstallStageInputSlot, InstallStageOutputSlot};

use super::interface_contract::InstallStageContractViolation;

fn write_output_slot_set(
    f: &mut Formatter<'_>,
    slots: &BTreeSet<InstallStageOutputSlot>,
) -> fmt::Result {
    f.write_str("[")?;
    let mut first = true;
    for slot in slots {
        if !first {
            f.write_str(", ")?;
        }
        f.write_str(slot.name())?;
        first = false;
    }
    f.write_str("]")
}

fn write_single_use_form_map(
    f: &mut Formatter<'_>,
    forms: &BTreeMap<InstallStageInputSlot, SingleUseFormDescriptor>,
) -> fmt::Result {
    f.write_str("{")?;
    let mut first = true;
    for (slot, form) in forms {
        if !first {
            f.write_str(", ")?;
        }
        write!(f, "{}: {form:?}", slot.name())?;
        first = false;
    }
    f.write_str("}")
}

impl Display for InstallStageContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAcceptedCases => {
                f.write_str("install-stage contract suite requires at least one accepted case")
            }
            Self::EmptyRefusalCases => f.write_str(
                "install-stage consumer contract suite requires at least one refusal case",
            ),
            Self::UnregisteredMember { identifier } => write!(
                f,
                "install-stage member {} is not registered in call deps",
                identifier.name()
            ),
            Self::NonFreshEnvelope { case_index } => write!(
                f,
                "producer contract case {case_index} requires a fresh invocation envelope"
            ),
            Self::UnadmittedProducerCase {
                case_index,
                refusal,
            } => write!(
                f,
                "producer contract case {case_index} was refused by receipt acceptance: {refusal}"
            ),
            Self::AcceptedInvocationFailed {
                case_index,
                operation,
                disposition,
                refusal_detail,
            } => {
                write!(
                    f,
                    "accepted contract case {case_index} for operation {} failed with disposition {}",
                    operation.name(),
                    disposition.name()
                )?;
                if let Some(detail) = refusal_detail {
                    write!(f, " (refusal_detail={detail})")?;
                }
                Ok(())
            }
            Self::OutputSlotSetMismatch {
                case_index,
                expected_slots,
                actual_slots,
            } => {
                write!(
                    f,
                    "producer contract case {case_index} output slot set diverged: expected="
                )?;
                write_output_slot_set(f, expected_slots)?;
                f.write_str(", actual=")?;
                write_output_slot_set(f, actual_slots)
            }
            Self::OutputSlotConformanceBreach { case_index, slot } => write!(
                f,
                "producer contract case {case_index} breached conformance on output slot {}",
                slot.name()
            ),
            Self::RefusalCaseSucceeded {
                case_index,
                operation,
            } => write!(
                f,
                "consumer refusal case {case_index} for operation {} unexpectedly succeeded",
                operation.name()
            ),
            Self::UnexpectedRefusalDisposition {
                case_index,
                actual_disposition,
            } => write!(
                f,
                "consumer refusal case {case_index} returned disposition {} instead of value_refusal",
                actual_disposition.name()
            ),
            Self::RefusalDetailDivergence {
                case_index,
                expected_detail,
                actual_detail,
            } => {
                write!(
                    f,
                    "consumer refusal case {case_index} refusal detail diverged: expected="
                )?;
                match expected_detail {
                    Some(detail) => Display::fmt(detail, f)?,
                    None => f.write_str("opaque_member_source")?,
                }
                f.write_str(", actual=")?;
                match actual_detail {
                    Some(detail) => Display::fmt(detail, f),
                    None => f.write_str("none"),
                }
            }
            Self::UnconsumedInputsRecoveryDivergence {
                case_index,
                expected_forms,
                actual_forms,
            } => {
                write!(
                    f,
                    "consumer refusal case {case_index} unconsumed single-use inputs diverged: expected="
                )?;
                write_single_use_form_map(f, expected_forms)?;
                f.write_str(", actual=")?;
                write_single_use_form_map(f, actual_forms)
            }
        }
    }
}

impl Error for InstallStageContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnadmittedProducerCase { refusal, .. } => Some(refusal),
            Self::EmptyAcceptedCases
            | Self::EmptyRefusalCases
            | Self::UnregisteredMember { .. }
            | Self::NonFreshEnvelope { .. }
            | Self::AcceptedInvocationFailed { .. }
            | Self::OutputSlotSetMismatch { .. }
            | Self::OutputSlotConformanceBreach { .. }
            | Self::RefusalCaseSucceeded { .. }
            | Self::UnexpectedRefusalDisposition { .. }
            | Self::RefusalDetailDivergence { .. }
            | Self::UnconsumedInputsRecoveryDivergence { .. } => None,
        }
    }
}
