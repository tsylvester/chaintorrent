//! Secret-free, concrete-independent, form-descriptor-only `Debug` and `Display` formatting implementations and `Error` implementation for validation errors in [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{
    AmbiguousLiveLeaseConflictErrorParams, PostEffectMemberErrorParams, PreEffectMemberErrorParams,
    PreEffectRefusalErrorParams, PublishStageError, PublishStageErrorBuildError,
    PublishStageErrorBuildErrorParts, PublishStageErrorCause, PublishStageErrorConstructorParams,
    PublishStageErrorValidationError, PublishStageSingleUseInput, SettledRefusalErrorParams,
};

struct SingleUseFormList<'a>(&'a [PublishStageSingleUseInput]);

impl Display for SingleUseFormList<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("[")?;
        for (index, item) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{}", item.input_form())?;
        }
        f.write_str("]")
    }
}

impl Debug for SingleUseFormList<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for item in self.0 {
            list.entry(&format_args!("{}", item.input_form()));
        }
        list.finish()
    }
}

impl Debug for PublishStageSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageSingleUseInput")
            .field("input_form", &format_args!("{}", self.input_form()))
            .field("slot_role", &self.slot_role().name())
            .finish()
    }
}

impl Display for PublishStageSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Display::fmt(&self.input_form(), f)
    }
}

impl Debug for PublishStageErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refusal(detail) => f.debug_tuple("Refusal").field(detail).finish(),
            Self::MemberSource(source) => f
                .debug_tuple("MemberSource")
                .field(&format_args!("{source}"))
                .finish(),
        }
    }
}

impl Display for PublishStageErrorCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refusal(detail) => write!(f, "refusal={detail}"),
            Self::MemberSource(source) => write!(f, "member_source={source}"),
        }
    }
}

impl Debug for PreEffectRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreEffectRefusalErrorParams")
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

impl Display for PreEffectRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PreEffectRefusalErrorParams(disposition={}, operation={}, failed_capability={}, recovery_action={}, detail={}, unconsumed_single_use_input_forms={}, guidance={})",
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

impl Debug for SettledRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettledRefusalErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .field("detail", &self.detail)
            .finish()
    }
}

impl Display for SettledRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SettledRefusalErrorParams(disposition={}, operation={}, failed_capability={}, recovery_action={}, detail={}, guidance={})",
            self.disposition.name(),
            self.operation.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.detail,
            self.recovery_action.guidance_message()
        )
    }
}

impl Debug for AmbiguousLiveLeaseConflictErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AmbiguousLiveLeaseConflictErrorParams")
            .field("operation", &self.operation.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .finish()
    }
}

impl Display for AmbiguousLiveLeaseConflictErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AmbiguousLiveLeaseConflictErrorParams(operation={}, failed_capability={}, recovery_action={}, guidance={})",
            self.operation.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.recovery_action.guidance_message()
        )
    }
}

impl Debug for PreEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreEffectMemberErrorParams")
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

impl Display for PreEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PreEffectMemberErrorParams(disposition={}, operation={}, failed_capability={}, recovery_action={}, member_source={}, unconsumed_single_use_input_forms={}, guidance={})",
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

impl Debug for PostEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostEffectMemberErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .field("source_summary", &format_args!("{}", self.source))
            .finish()
    }
}

impl Display for PostEffectMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PostEffectMemberErrorParams(disposition={}, operation={}, failed_capability={}, recovery_action={}, member_source={}, guidance={})",
            self.disposition.name(),
            self.operation.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.source,
            self.recovery_action.guidance_message()
        )
    }
}

impl Debug for PublishStageErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageErrorConstructorParams")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .field("cause", &self.cause)
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl Display for PublishStageErrorConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublishStageErrorConstructorParams(disposition={}, operation={}, failed_capability={}, recovery_action={}, cause={}, unconsumed_single_use_input_forms={}, guidance={})",
            self.disposition.name(),
            self.operation.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.cause,
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.recovery_action.guidance_message()
        )
    }
}

impl Debug for PublishStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageError")
            .field("disposition", &self.disposition.name())
            .field("operation", &self.operation.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .field("cause", &self.cause)
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .finish()
    }
}

impl Display for PublishStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "publish-stage error [disposition={}, operation={}, failed_capability={}, recovery_action={}]: {} (unconsumed_single_use_input_forms={}, guidance={})",
            self.disposition.name(),
            self.operation.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.cause,
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.recovery_action.guidance_message()
        )
    }
}

impl Display for PublishStageErrorValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier name '{unrecognized_name}' for domain {}",
                domain.name()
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
                    "unconsumed single-use publisher inputs are forbidden for disposition {} with refusal detail kind {}",
                    disposition.name(),
                    kind.name()
                ),
                None => write!(
                    f,
                    "unconsumed single-use publisher inputs are forbidden for member-source disposition {}",
                    disposition.name()
                ),
            },
        }
    }
}

impl Error for PublishStageErrorValidationError {}

impl Debug for PublishStageErrorBuildErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageErrorBuildErrorParts")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .field("has_returned_source", &self.returned_source.is_some())
            .finish()
    }
}

impl Display for PublishStageErrorBuildErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublishStageErrorBuildErrorParts(reason={}, unconsumed_single_use_input_forms={}, has_returned_source={})",
            self.reason,
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.returned_source.is_some()
        )
    }
}

impl Debug for PublishStageErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishStageErrorBuildError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_input_forms",
                &SingleUseFormList(&self.unconsumed_single_use_inputs),
            )
            .field("has_returned_source", &self.returned_source.is_some())
            .finish()
    }
}

impl Display for PublishStageErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "publish-stage error build refused: {} (unconsumed_single_use_input_forms={}, has_returned_source={})",
            self.reason,
            SingleUseFormList(&self.unconsumed_single_use_inputs),
            self.returned_source.is_some()
        )
    }
}
