//! Secret-free, concrete-independent, form-descriptor-only `Debug` and `Display` formatting implementations and `Error` impl for validation errors in [`super`].

use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

use super::interface::{
    ResolutionStageError, ResolutionStageErrorBuildError, ResolutionStageErrorBuildErrorParts,
    ResolutionStageErrorCause, ResolutionStageErrorValidationError,
    ResolutionStageMemberErrorParams, ResolutionStageRefusalErrorParams,
};

impl Debug for ResolutionStageRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolutionStageRefusalErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operating_mode", &self.operating_mode.name())
            .field("operation_kind", &self.operation_kind.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .field("detail", &self.detail)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl Display for ResolutionStageRefusalErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ResolutionStageRefusalErrorParams(disposition={}, operating_mode={}, operation_kind={}, failed_capability={}, recovery_action={}, detail={}, unconsumed_single_use_inputs={}, guidance={})",
            self.disposition.name(),
            self.operating_mode.name(),
            self.operation_kind.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.detail,
            self.unconsumed_single_use_inputs,
            self.recovery_action.guidance_message()
        )
    }
}

impl Debug for ResolutionStageMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolutionStageMemberErrorParams")
            .field("disposition", &self.disposition.name())
            .field("operating_mode", &self.operating_mode.name())
            .field("operation_kind", &self.operation_kind.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message())
            .field("source_summary", &format_args!("{}", self.source))
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl Display for ResolutionStageMemberErrorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ResolutionStageMemberErrorParams(disposition={}, operating_mode={}, operation_kind={}, failed_capability={}, recovery_action={}, member_source={}, unconsumed_single_use_inputs={}, guidance={})",
            self.disposition.name(),
            self.operating_mode.name(),
            self.operation_kind.name(),
            self.failed_capability.name(),
            self.recovery_action.name(),
            self.source,
            self.unconsumed_single_use_inputs,
            self.recovery_action.guidance_message()
        )
    }
}

impl Debug for ResolutionStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut builder = f.debug_struct("ResolutionStageError");
        builder
            .field("disposition", &self.disposition.name())
            .field("operating_mode", &self.operating_mode.name())
            .field("operation_kind", &self.operation_kind.name())
            .field("failed_capability", &self.failed_capability.name())
            .field("recovery_action", &self.recovery_action.name())
            .field("guidance", &self.recovery_action.guidance_message());
        match &self.cause {
            ResolutionStageErrorCause::Refusal(detail) => {
                builder.field("cause", detail);
            }
            ResolutionStageErrorCause::MemberSource(source) => {
                builder.field("cause", &format_args!("MemberSource({source})"));
            }
        }
        builder
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl Display for ResolutionStageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "resolution-stage error [disposition={}, operating_mode={}, operation_kind={}, failed_capability={}, recovery_action={}]: ",
            self.disposition.name(),
            self.operating_mode.name(),
            self.operation_kind.name(),
            self.failed_capability.name(),
            self.recovery_action.name()
        )?;
        match &self.cause {
            ResolutionStageErrorCause::Refusal(detail) => write!(f, "refusal={detail}")?,
            ResolutionStageErrorCause::MemberSource(source) => {
                write!(f, "member_source={source}")?;
            }
        }
        write!(
            f,
            " (unconsumed_single_use_inputs={}, guidance={})",
            self.unconsumed_single_use_inputs,
            self.recovery_action.guidance_message()
        )
    }
}

impl Display for ResolutionStageErrorValidationError {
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
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {} for domain {}",
                wire_code,
                domain.name()
            ),
            Self::NonCiphertextSourceStage { stage } => write!(
                f,
                "non-ciphertext source stage {} cannot be narrowed to CiphertextSourceStage",
                stage.name()
            ),
            Self::OperationAdmittedInCacheOnly { operation_kind } => write!(
                f,
                "cache-only-admitted operation {} cannot be narrowed to DefaultHedgedOnlyOperation",
                operation_kind.name()
            ),
            Self::EligibleGrantAssetNotRefused => f.write_str(
                "eligible free grant asset disposition cannot be narrowed to GrantRequestRefusalReason",
            ),
            Self::ReadyProbeStatusNotAFailure => f.write_str(
                "ReadyActiveProbePassed cannot be narrowed to UnreadyHealthProbeStatus",
            ),
            Self::HedgeDelayOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "hedge delay {actual_millis}ms out of declared bounds [{min_millis}ms..={max_millis}ms]"
            ),
            Self::GrantWaitBudgetOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "grant wait budget {actual_millis}ms out of declared bounds [{min_millis}ms..={max_millis}ms]"
            ),
            Self::InvalidSourceExhaustionState { operating_mode } => write!(
                f,
                "source exhaustion state violated mode invariants for {}",
                operating_mode.name()
            ),
            Self::CompetingRootsCountOutOfBounds {
                actual_count,
                min_count,
                max_count,
            } => write!(
                f,
                "competing alias roots count {actual_count} out of bounds [{min_count}..={max_count}]"
            ),
            Self::DuplicateCompetingRoot => {
                f.write_str("competing alias roots list contains a duplicate CtMerkle512Root")
            }
            Self::IdenticalParameterSetsNotAMismatch => f.write_str(
                "held and granted parameter set digests are identical and do not constitute a SET_MATCH mismatch",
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
                    "unconsumed single-use inputs are forbidden for disposition {} with refusal detail kind {}",
                    disposition.name(),
                    kind.name()
                ),
                None => write!(
                    f,
                    "unconsumed single-use inputs are forbidden for member-source disposition {}",
                    disposition.name()
                ),
            },
            Self::SingleUseInputCountExceedsMaximum {
                actual_signed_intent_count,
                actual_extra_single_use_count,
                max_count,
            } => write!(
                f,
                "unconsumed single-use input counts (signed_intents={actual_signed_intent_count}, extra_single_use={actual_extra_single_use_count}) exceed maximum {max_count}"
            ),
        }
    }
}

impl Error for ResolutionStageErrorValidationError {}

impl Debug for ResolutionStageErrorBuildErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolutionStageErrorBuildErrorParts")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .field("has_returned_source", &self.returned_source.is_some())
            .finish()
    }
}

impl Display for ResolutionStageErrorBuildErrorParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ResolutionStageErrorBuildErrorParts(reason={}, unconsumed_single_use_inputs={}, has_returned_source={})",
            self.reason,
            self.unconsumed_single_use_inputs,
            self.returned_source.is_some()
        )
    }
}

impl Debug for ResolutionStageErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolutionStageErrorBuildError")
            .field("reason", &self.reason)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .field("has_returned_source", &self.returned_source.is_some())
            .finish()
    }
}

impl Display for ResolutionStageErrorBuildError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "resolution-stage error construction refused ({}): unconsumed_single_use_inputs={}, has_returned_source={}",
            self.reason,
            self.unconsumed_single_use_inputs,
            self.returned_source.is_some()
        )
    }
}
