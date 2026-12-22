//! Secret-free, concrete-independent, form-descriptor-only `Debug` and `Display` formatting implementations and `Error` impl for validation errors in [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use crate::declaration::ConsumptionDecryptSingleUseInputs;

use super::interface::{
    ConsumptionStageError, ConsumptionStageErrorBuildError, ConsumptionStageErrorBuildErrorParts,
    ConsumptionStageErrorCause, ConsumptionStageErrorValidationError,
    ConsumptionStageMemberErrorParams, ConsumptionStageRefusalErrorParams,
};

struct SingleUseFormList<'a>(&'a [ConsumptionDecryptSingleUseInputs]);

impl Display for SingleUseFormList<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("[")?;
        for (index, item) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}", item.form_descriptor())?;
        }
        f.write_str("]")
    }
}

impl Debug for SingleUseFormList<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for item in self.0 {
            list.entry(&item.form_descriptor());
        }
        list.finish()
    }
}

impl Debug for ConsumptionStageRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumptionStageRefusalErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .field("detail", &self.detail)
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl Display for ConsumptionStageRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ConsumptionStageRefusalErrorParams(disposition={}, operation={}, failed_capability={}, recovery_action={}, detail={}, unconsumed_single_use_input_forms={}, guidance={})",
            self.disposition.name(),
            self.operation.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.detail,
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.recovery_action.guidance_message()
        )
    }
}

impl Debug for ConsumptionStageMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumptionStageMemberErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .field("source_summary", &format_args!("{}", self.source))
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl Display for ConsumptionStageMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ConsumptionStageMemberErrorParams(disposition={}, operation={}, failed_capability={}, recovery_action={}, member_source={}, unconsumed_single_use_input_forms={}, guidance={})",
            self.disposition.name(),
            self.operation.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.source,
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.recovery_action.guidance_message()
        )
    }
}

impl Debug for ConsumptionStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("ConsumptionStageError");
        builder
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message());
        match &self.cause {
            ConsumptionStageErrorCause::Refusal(detail) => {
                builder.field("cause", detail);
            }
            ConsumptionStageErrorCause::MemberSource(source) => {
                builder.field("cause", &format_args!("MemberSource({source})"));
            }
        }
        builder
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl Display for ConsumptionStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "consumption-stage error [disposition={}, operation={}, failed_capability={}, recovery_action={}]: ",
            self.disposition.name(),
            self.operation.name(),
            self.failed_capability.name(),
            self.recovery_action.name()
        )?;
        match &self.cause {
            ConsumptionStageErrorCause::Refusal(detail) => write!(f, "refusal={detail}")?,
            ConsumptionStageErrorCause::MemberSource(source) => {
                write!(f, "member_source={source}")?;
            }
        }
        write!(
            f,
            " (unconsumed_single_use_input_forms={}, guidance={})",
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.recovery_action.guidance_message()
        )
    }
}

impl Display for ConsumptionStageErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{}' for domain {}",
                unrecognized_name,
                domain.name()
            ),
            Self::AdmittedQuorumOutcomeNotARejection => f.write_str(
                "admitted QuorumAgreementOutcome::QuorumAgreed cannot be narrowed to a QuorumRejectionReason",
            ),
            Self::AdmittedDeviceStatusNotARejection => f.write_str(
                "admitted DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow cannot be narrowed to a DeviceRejectionReason",
            ),
            Self::ContinueActionNotAnIntervalStop => f.write_str(
                "IntervalZeroizationAction::ContinueAttempts cannot be narrowed to an IntervalStopReason",
            ),
            Self::RetryAttemptsOutOfBounds {
                attempts_made,
                max_attempts,
                min_attempts,
                ceiling_attempts,
            } => write!(
                f,
                "pending-settlement retry attempts out of bounds: attempts_made={attempts_made}, max_attempts={max_attempts}, allowed=[{min_attempts}..={ceiling_attempts}]"
            ),
            Self::BackoffCeilingOutOfBounds {
                max_delay_millis,
                total_deadline_millis,
            } => write!(
                f,
                "pending-settlement backoff ceiling out of bounds: max_delay_millis={max_delay_millis}, total_deadline_millis={total_deadline_millis}"
            ),
            Self::IncompatibleDispositionForRefusalDetail {
                disposition,
                detail_kind,
            } => write!(
                f,
                "disposition {} is incompatible with refusal detail kind {}",
                disposition.name(),
                detail_kind.name()
            ),
            Self::SingleUseInputsForbiddenForDispositionOrDetail {
                disposition,
                detail_kind,
            } => match detail_kind {
                Some(kind) => write!(
                    f,
                    "unconsumed single-use decrypt inputs are forbidden for disposition {} with refusal detail kind {}",
                    disposition.name(),
                    kind.name()
                ),
                None => write!(
                    f,
                    "unconsumed single-use decrypt inputs are forbidden for member-source disposition {}",
                    disposition.name()
                ),
            },
            Self::SingleUseInputCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "unconsumed single-use decrypt input count {actual_count} exceeds maximum {max_count}"
            ),
        }
    }
}

impl Error for ConsumptionStageErrorValidationError {}

impl Debug for ConsumptionStageErrorBuildErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumptionStageErrorBuildErrorParts")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .field("has_returned_source", &self.returned_source.is_some())
            .finish()
    }
}

impl Display for ConsumptionStageErrorBuildErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ConsumptionStageErrorBuildErrorParts(reason={}, unconsumed_single_use_input_forms={}, has_returned_source={})",
            self.reason,
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.returned_source.is_some()
        )
    }
}

impl Debug for ConsumptionStageErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumptionStageErrorBuildError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .field("has_returned_source", &self.returned_source.is_some())
            .finish()
    }
}

impl Display for ConsumptionStageErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "consumption-stage error construction refused ({}): unconsumed_single_use_input_forms={}, has_returned_source={}",
            self.reason,
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.returned_source.is_some()
        )
    }
}
