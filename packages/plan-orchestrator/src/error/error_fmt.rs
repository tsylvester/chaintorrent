//! Secret-free `Debug` and `Display` formatting across [`super`] validation, pre-run refusal, and runtime error types.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use super::interface::ErrorPrimitiveValidationError;
use super::interface_refusals::{
    CompositionRefusal, CompositionRefusalDetail, ConfigurationRefusal, ConfigurationRefusalDetail,
    DocumentByteCeilingExceedance, ServiceDeclarationRefusal,
};
use super::interface_runtime::{
    CompensationStageFailure, OrchestratorError, RecoveredSingleUseInput,
};

impl Display for ErrorPrimitiveValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyStageId => f.write_str("stage identifier must not be empty"),
            Self::StageIdExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "stage identifier byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::InvalidStageIdByte { byte_index, byte } => write!(
                f,
                "stage identifier contains disallowed byte 0x{byte:02x} at offset {byte_index}"
            ),
            Self::EmptySlotName => f.write_str("slot name must not be empty"),
            Self::SlotNameExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "slot name byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::InvalidSlotNameByte { byte_index, byte } => write!(
                f,
                "slot name contains disallowed byte 0x{byte:02x} at offset {byte_index}"
            ),
            Self::UnknownFamilySpelling { actual_byte_length } => write!(
                f,
                "unrecognized family identifier spelling ({actual_byte_length} bytes)"
            ),
            Self::ZeroMaxByteLength => {
                f.write_str("document maximum byte length ceiling must not be zero")
            }
            Self::ActualByteLengthNotExceedingMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "document actual byte length {actual_byte_length} does not exceed maximum {max_byte_length}"
            ),
            Self::MemberSettingsSourceRequired => f.write_str(
                "member settings configuration refusal requires an opaque member settings source",
            ),
            Self::EmptyCyclePath => f.write_str("cycle path must not be empty"),
            Self::CyclePathExceedsMaximum {
                actual_length,
                max_length,
            } => write!(
                f,
                "cycle path length {actual_length} exceeds maximum {max_length}"
            ),
            Self::AcceptanceSourceRequired => f.write_str(
                "family acceptance composition refusal requires an opaque acceptance source",
            ),
            Self::InvalidRunIdempotencyScopeKind { actual_scope_kind } => write!(
                f,
                "run idempotency key requires saga_run scope, got {}",
                actual_scope_kind.name()
            ),
            Self::InvalidCompensationIdempotencyScopeKind { actual_scope_kind } => write!(
                f,
                "compensation idempotency key requires saga_compensation scope, got {}",
                actual_scope_kind.name()
            ),
            Self::CompensationFailuresExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "compensation failure count {actual_count} exceeds maximum {max_count}"
            ),
            Self::RecoveredInputsExceedMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "recovered single-use input count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ReplayedFailureForbidsRecoveredInputs => f.write_str(
                "disposition replayed_failure forbids carrying recovered single-use inputs",
            ),
            Self::ObservedOutcomeRequiredForReplayedFailure => {
                f.write_str("disposition replayed_failure requires an observed settlement outcome")
            }
            Self::ObservedOutcomeForbiddenForDisposition { disposition } => write!(
                f,
                "disposition {} forbids attaching an observed settlement outcome",
                disposition.name()
            ),
            Self::TriggeringStageRecoveryForbidden { disposition } => write!(
                f,
                "disposition {} forbids recovering triggering-stage single-use inputs",
                disposition.name()
            ),
        }
    }
}

impl Error for ErrorPrimitiveValidationError {}

impl Display for DocumentByteCeilingExceedance {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "plan document length {} bytes exceeds ceiling {} bytes",
            self.actual_byte_length,
            self.max_byte_length.get()
        )
    }
}

impl Error for DocumentByteCeilingExceedance {}

impl Debug for ConfigurationRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigurationRefusal")
            .field("detail", &self.detail)
            .field("recovery_action", &self.recovery_action())
            .field(
                "has_member_settings_source",
                &self.member_settings_source.is_some(),
            )
            .field("member_settings_source", &self.member_settings_source)
            .finish()
    }
}

impl Display for ConfigurationRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let action = self.recovery_action().name();
        match &self.detail {
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "configuration refusal: plan document length {actual_byte_length} bytes exceeds ceiling {max_byte_length} bytes (recovery: {action})"
            ),
            ConfigurationRefusalDetail::JsonSyntax { line, column } => write!(
                f,
                "configuration refusal: plan document JSON syntax error at line {line}, column {column} (recovery: {action})"
            ),
            ConfigurationRefusalDetail::MissingSchemaVersion => write!(
                f,
                "configuration refusal: plan document omitted required schema_version (recovery: {action})"
            ),
            ConfigurationRefusalDetail::UnsupportedSchemaVersion {
                declared_version_byte_length,
            } => write!(
                f,
                "configuration refusal: unsupported schema_version ({declared_version_byte_length} bytes) (recovery: {action})"
            ),
            ConfigurationRefusalDetail::MalformedStructure { section, stage_id } => {
                match stage_id {
                    Some(stage) => write!(
                        f,
                        "configuration refusal: malformed section {} on stage {stage} (recovery: {action})",
                        section.name()
                    ),
                    None => write!(
                        f,
                        "configuration refusal: malformed section {} (recovery: {action})",
                        section.name()
                    ),
                }
            }
            ConfigurationRefusalDetail::DuplicateStage { stage_id } => write!(
                f,
                "configuration refusal: duplicate stage identifier {stage_id} (recovery: {action})"
            ),
            ConfigurationRefusalDetail::UnknownFamily {
                stage_id,
                spelling_byte_length,
            } => match stage_id {
                Some(stage) => write!(
                    f,
                    "configuration refusal: unknown family spelling ({spelling_byte_length} bytes) on stage {stage} (recovery: {action})"
                ),
                None => write!(
                    f,
                    "configuration refusal: unknown family spelling ({spelling_byte_length} bytes) (recovery: {action})"
                ),
            },
            ConfigurationRefusalDetail::UnknownMember {
                stage_id,
                family,
                spelling_byte_length,
            } => write!(
                f,
                "configuration refusal: unknown member spelling ({spelling_byte_length} bytes) for family {} on stage {stage_id} (recovery: {action})",
                family.name()
            ),
            ConfigurationRefusalDetail::MemberSettings { stage_id, family } => match stage_id {
                Some(stage) => write!(
                    f,
                    "configuration refusal: member settings rejected for family {} on stage {stage} (recovery: {action})",
                    family.name()
                ),
                None => write!(
                    f,
                    "configuration refusal: member settings rejected for family {} (recovery: {action})",
                    family.name()
                ),
            },
        }
    }
}

impl Debug for ServiceDeclarationRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceDeclarationRefusal")
            .field("family", &self.family)
            .field("stage_id", &self.stage_id)
            .field("kind", &self.kind)
            .field("recovery_action", &self.recovery_action())
            .field("source", &self.source)
            .finish()
    }
}

impl Display for ServiceDeclarationRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let action = self.recovery_action().name();
        match &self.stage_id {
            Some(stage) => write!(
                f,
                "service declaration refusal: family {} on stage {stage} failed with {} (recovery: {action})",
                self.family.name(),
                self.kind.name()
            ),
            None => write!(
                f,
                "service declaration refusal: family {} failed with {} (recovery: {action})",
                self.family.name(),
                self.kind.name()
            ),
        }
    }
}

impl Debug for CompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositionRefusal")
            .field("detail", &self.state.detail)
            .field("recovery_action", &self.recovery_action())
            .field("acceptance_source", &self.state.acceptance_source)
            .finish()
    }
}

impl Display for CompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let action = self.recovery_action().name();
        match &self.state.detail {
            CompositionRefusalDetail::DeclarationGraphCycle { family_cycle } => write!(
                f,
                "composition refusal: declaration graph cycle across {} families (recovery: {action})",
                family_cycle.len()
            ),
            CompositionRefusalDetail::PlanDagCycle { stage_cycle } => write!(
                f,
                "composition refusal: plan DAG cycle across {} stages (recovery: {action})",
                stage_cycle.len()
            ),
            CompositionRefusalDetail::MissingStageDependency {
                stage_id,
                missing_upstream_stage,
            } => write!(
                f,
                "composition refusal: stage {stage_id} depends on missing upstream stage {missing_upstream_stage} (recovery: {action})"
            ),
            CompositionRefusalDetail::MissingMemberDeclaration { stage_id, family } => write!(
                f,
                "composition refusal: missing member declaration for family {} on stage {stage_id} (recovery: {action})",
                family.name()
            ),
            CompositionRefusalDetail::FamilyAcceptance { stage_id, family } => write!(
                f,
                "composition refusal: family {} acceptance rejected stage {stage_id} (recovery: {action})",
                family.name()
            ),
            CompositionRefusalDetail::InnerServiceExpectationMismatch {
                stage_id,
                family,
                inner_family,
            } => write!(
                f,
                "composition refusal: family {} on stage {stage_id} disagreed with inner family {} declaration (recovery: {action})",
                family.name(),
                inner_family.name()
            ),
            CompositionRefusalDetail::CompatibilitySuiteMismatch { stage_id, family } => write!(
                f,
                "composition refusal: family {} on stage {stage_id} failed compatibility-suite alignment (recovery: {action})",
                family.name()
            ),
            CompositionRefusalDetail::SingleUseMultipleConsumers {
                producer_stage,
                output_slot,
                existing_consumer_stage,
                conflicting_consumer_stage,
                form_descriptor,
            } => write!(
                f,
                "composition refusal: single-use output {producer_stage}.{output_slot} ({form_descriptor}) claimed by both {existing_consumer_stage} and {conflicting_consumer_stage} (recovery: {action})"
            ),
            CompositionRefusalDetail::SecretFormMismatch {
                stage_id,
                family,
                expected_form,
                actual_form,
            } => write!(
                f,
                "composition refusal: secret form mismatch for family {} on stage {stage_id} (expected {expected_form}, actual {actual_form}) (recovery: {action})",
                family.name()
            ),
            CompositionRefusalDetail::UnadmittedCrashRepetition { stage_id, family } => write!(
                f,
                "composition refusal: family {} on stage {stage_id} lacks crash-repetition admission (recovery: {action})",
                family.name()
            ),
            CompositionRefusalDetail::FinalityOrderingViolation {
                refusal_stage,
                conflicting_stage,
                conflicting_family,
                conflicting_finality,
            } => write!(
                f,
                "composition refusal: finality ordering violation at stage {refusal_stage} conflicting with stage {conflicting_stage} (family {}, finality {}) (recovery: {action})",
                conflicting_family.name(),
                conflicting_finality.name()
            ),
            CompositionRefusalDetail::UnwiredCompensableHandler {
                stage_id,
                family,
                missing_handler,
            } => write!(
                f,
                "composition refusal: compensable stage {stage_id} (family {}) missing {} handler (recovery: {action})",
                family.name(),
                missing_handler.name()
            ),
        }
    }
}

impl Debug for CompensationStageFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompensationStageFailure")
            .field("stage_id", &self.stage_id)
            .field("family", &self.family)
            .field("stage_idempotency_key", &self.stage_idempotency_key)
            .field("source", &self.source)
            .finish()
    }
}

impl Display for CompensationStageFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.stage_idempotency_key {
            Some(key) => write!(
                f,
                "compensation failure on stage {} (family {}, scope {}): {}",
                self.stage_id,
                self.family.name(),
                key.scope_kind().name(),
                self.source
            ),
            None => write!(
                f,
                "compensation failure on stage {} (family {}): {}",
                self.stage_id,
                self.family.name(),
                self.source
            ),
        }
    }
}

impl Debug for RecoveredSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveredSingleUseInput")
            .field("stage_id", &self.stage_id)
            .field("slot_name", &self.slot_name)
            .field("origin", &self.origin)
            .field("form_descriptor", &self.wrapper.form_descriptor())
            .finish()
    }
}

impl Display for RecoveredSingleUseInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "recovered single-use input {}.{} (origin {}, form {})",
            self.stage_id,
            self.slot_name,
            self.origin.name(),
            self.wrapper.form_descriptor()
        )
    }
}

impl Debug for OrchestratorError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchestratorError")
            .field("trigger_stage", &self.state.trigger_stage)
            .field("run_idempotency_key", &self.state.run_idempotency_key)
            .field("disposition", &self.state.disposition)
            .field("observed_settlement", &self.state.observed_settlement)
            .field("compensation_failures", &self.state.compensation_failures)
            .field(
                "recovered_single_use_inputs",
                &self.state.recovered_single_use_inputs,
            )
            .field("recovery_action", &self.recovery_action())
            .field("trigger_source", &self.state.trigger_source)
            .finish()
    }
}

impl Display for OrchestratorError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "orchestrator error at stage {} (family {}, disposition {}, compensation_failures={}, recovered_single_use_inputs={}, recovery: {})",
            self.state.trigger_stage.stage_id,
            self.state.trigger_stage.family.name(),
            self.state.disposition.name(),
            self.state.compensation_failures.len(),
            self.state.recovered_single_use_inputs.len(),
            self.recovery_action().name()
        )
    }
}
