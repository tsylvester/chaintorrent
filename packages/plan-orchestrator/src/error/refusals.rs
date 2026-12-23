//! Constructors, attribution accessors, recovery actions, opaque-source downcasting, equality, and `Error` implementations for `ConfigurationRefusal`, `ServiceDeclarationRefusal`, and `CompositionRefusal`.

use std::error::Error;

use super::interface::{
    ErrorPrimitiveValidationError, MAX_CYCLE_PATH_LENGTH, OrchestratorFamilyIdentifier,
    OrchestratorRecoveryAction, ServiceDeclarationRefusalKind, StageId,
};
use super::interface_refusals::{
    CompositionRefusal, CompositionRefusalDetail, CompositionRefusalReturn, ConfigurationRefusal,
    ConfigurationRefusalDetail, ConfigurationRefusalReturn, FamilyAcceptanceRefusalParams,
    FoldCompositionRefusalParams, IntakeConfigurationRefusalParams, MemberSettingsRefusalParams,
    ServiceDeclarationRefusal, ServiceDeclarationRefusalParams,
};

impl ConfigurationRefusal {
    /// Validates and constructs an intake-only [`ConfigurationRefusal`] without an opaque settings-admission source.
    pub fn try_from_intake(params: IntakeConfigurationRefusalParams) -> ConfigurationRefusalReturn {
        match &params.detail {
            ConfigurationRefusalDetail::MemberSettings { .. } => {
                Err(ErrorPrimitiveValidationError::MemberSettingsSourceRequired)
            }
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
                max_byte_length: 0, ..
            } => Err(ErrorPrimitiveValidationError::ZeroMaxByteLength),
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded {
                actual_byte_length,
                max_byte_length,
            } if actual_byte_length <= max_byte_length => Err(
                ErrorPrimitiveValidationError::ActualByteLengthNotExceedingMaximum {
                    actual_byte_length: *actual_byte_length,
                    max_byte_length: *max_byte_length,
                },
            ),
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded { .. }
            | ConfigurationRefusalDetail::JsonSyntax { .. }
            | ConfigurationRefusalDetail::MissingSchemaVersion
            | ConfigurationRefusalDetail::UnsupportedSchemaVersion { .. }
            | ConfigurationRefusalDetail::MalformedStructure { .. }
            | ConfigurationRefusalDetail::DuplicateStage { .. }
            | ConfigurationRefusalDetail::UnknownFamily { .. }
            | ConfigurationRefusalDetail::UnknownMember { .. } => Ok(Self {
                detail: params.detail,
                member_settings_source: None,
            }),
        }
    }

    /// Constructs a member-settings [`ConfigurationRefusal`] preserving the opaque settings-admission error unchanged.
    #[must_use]
    pub fn from_member_settings(params: MemberSettingsRefusalParams) -> Self {
        Self {
            detail: ConfigurationRefusalDetail::MemberSettings {
                stage_id: params.stage_id,
                family: params.family,
            },
            member_settings_source: Some(params.source),
        }
    }

    /// Borrows the structured [`ConfigurationRefusalDetail`].
    #[must_use]
    pub fn detail(&self) -> &ConfigurationRefusalDetail {
        &self.detail
    }

    /// Returns the attributed [`OrchestratorFamilyIdentifier`] when this refusal targets a single family.
    #[must_use]
    pub fn failed_family(&self) -> Option<OrchestratorFamilyIdentifier> {
        match &self.detail {
            ConfigurationRefusalDetail::UnknownMember { family, .. }
            | ConfigurationRefusalDetail::MemberSettings { family, .. } => Some(*family),
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded { .. }
            | ConfigurationRefusalDetail::JsonSyntax { .. }
            | ConfigurationRefusalDetail::MissingSchemaVersion
            | ConfigurationRefusalDetail::UnsupportedSchemaVersion { .. }
            | ConfigurationRefusalDetail::MalformedStructure { .. }
            | ConfigurationRefusalDetail::DuplicateStage { .. }
            | ConfigurationRefusalDetail::UnknownFamily { .. } => None,
        }
    }

    /// Borrows the attributed [`StageId`] when this refusal targets a specific stage.
    #[must_use]
    pub fn failed_stage(&self) -> Option<&StageId> {
        match &self.detail {
            ConfigurationRefusalDetail::DuplicateStage { stage_id }
            | ConfigurationRefusalDetail::UnknownMember { stage_id, .. } => Some(stage_id),
            ConfigurationRefusalDetail::MalformedStructure { stage_id, .. }
            | ConfigurationRefusalDetail::UnknownFamily { stage_id, .. }
            | ConfigurationRefusalDetail::MemberSettings { stage_id, .. } => stage_id.as_ref(),
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded { .. }
            | ConfigurationRefusalDetail::JsonSyntax { .. }
            | ConfigurationRefusalDetail::MissingSchemaVersion
            | ConfigurationRefusalDetail::UnsupportedSchemaVersion { .. } => None,
        }
    }

    /// Returns the safe non-bypass [`OrchestratorRecoveryAction`] for this configuration refusal.
    #[must_use]
    pub fn recovery_action(&self) -> OrchestratorRecoveryAction {
        match &self.detail {
            ConfigurationRefusalDetail::MemberSettings { .. } => {
                OrchestratorRecoveryAction::CorrectMemberSettingsAndRetry
            }
            ConfigurationRefusalDetail::DocumentByteCeilingExceeded { .. }
            | ConfigurationRefusalDetail::JsonSyntax { .. }
            | ConfigurationRefusalDetail::MissingSchemaVersion
            | ConfigurationRefusalDetail::UnsupportedSchemaVersion { .. }
            | ConfigurationRefusalDetail::MalformedStructure { .. }
            | ConfigurationRefusalDetail::DuplicateStage { .. }
            | ConfigurationRefusalDetail::UnknownFamily { .. }
            | ConfigurationRefusalDetail::UnknownMember { .. } => {
                OrchestratorRecoveryAction::FixPlanDocumentAndRetry
            }
        }
    }

    /// Recovers the preserved opaque member settings-admission error by reference when its concrete type is `E`.
    #[must_use]
    pub fn downcast_settings_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.member_settings_source
            .as_deref()
            .and_then(|source| source.downcast_ref::<E>())
    }
}

impl PartialEq for ConfigurationRefusal {
    fn eq(&self, other: &Self) -> bool {
        self.detail == other.detail
            && self.member_settings_source.is_some() == other.member_settings_source.is_some()
    }
}

impl Eq for ConfigurationRefusal {}

impl Error for ConfigurationRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self.member_settings_source.as_deref() {
            Some(source) => {
                let err: &(dyn Error + 'static) = source;
                Some(err)
            }
            None => None,
        }
    }
}

impl ServiceDeclarationRefusal {
    /// Constructs a pre-fold [`ServiceDeclarationRefusal`] preserving attribution and optional opaque read source unchanged.
    #[must_use]
    pub fn new(params: ServiceDeclarationRefusalParams) -> Self {
        Self {
            family: params.family,
            stage_id: params.stage_id,
            kind: params.kind,
            source: params.source,
        }
    }

    /// Returns the attributed [`OrchestratorFamilyIdentifier`].
    #[must_use]
    pub fn family(&self) -> OrchestratorFamilyIdentifier {
        self.family
    }

    /// Borrows the optional attributed [`StageId`].
    #[must_use]
    pub fn stage_id(&self) -> Option<&StageId> {
        self.stage_id.as_ref()
    }

    /// Returns the [`ServiceDeclarationRefusalKind`] classification.
    #[must_use]
    pub fn kind(&self) -> ServiceDeclarationRefusalKind {
        self.kind
    }

    /// Returns the safe non-bypass [`OrchestratorRecoveryAction::RestoreServiceReachabilityAndRetry`].
    #[must_use]
    pub fn recovery_action(&self) -> OrchestratorRecoveryAction {
        OrchestratorRecoveryAction::RestoreServiceReachabilityAndRetry
    }

    /// Recovers the preserved opaque pre-fold service read error by reference when its concrete type is `E`.
    #[must_use]
    pub fn downcast_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.source
            .as_deref()
            .and_then(|source| source.downcast_ref::<E>())
    }
}

impl PartialEq for ServiceDeclarationRefusal {
    fn eq(&self, other: &Self) -> bool {
        self.family == other.family
            && self.stage_id == other.stage_id
            && self.kind == other.kind
            && self.source.is_some() == other.source.is_some()
    }
}

impl Eq for ServiceDeclarationRefusal {}

impl Error for ServiceDeclarationRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self.source.as_deref() {
            Some(source) => {
                let err: &(dyn Error + 'static) = source;
                Some(err)
            }
            None => None,
        }
    }
}

impl CompositionRefusal {
    /// Validates and constructs a fold-only [`CompositionRefusal`] without an opaque family acceptance source.
    pub fn try_from_fold_violation(
        params: FoldCompositionRefusalParams,
    ) -> CompositionRefusalReturn {
        match &params.detail {
            CompositionRefusalDetail::FamilyAcceptance { .. } => {
                Err(ErrorPrimitiveValidationError::AcceptanceSourceRequired)
            }
            CompositionRefusalDetail::DeclarationGraphCycle { family_cycle }
                if family_cycle.is_empty() =>
            {
                Err(ErrorPrimitiveValidationError::EmptyCyclePath)
            }
            CompositionRefusalDetail::DeclarationGraphCycle { family_cycle }
                if family_cycle.len() > MAX_CYCLE_PATH_LENGTH =>
            {
                Err(ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
                    actual_length: family_cycle.len(),
                    max_length: MAX_CYCLE_PATH_LENGTH,
                })
            }
            CompositionRefusalDetail::PlanDagCycle { stage_cycle } if stage_cycle.is_empty() => {
                Err(ErrorPrimitiveValidationError::EmptyCyclePath)
            }
            CompositionRefusalDetail::PlanDagCycle { stage_cycle }
                if stage_cycle.len() > MAX_CYCLE_PATH_LENGTH =>
            {
                Err(ErrorPrimitiveValidationError::CyclePathExceedsMaximum {
                    actual_length: stage_cycle.len(),
                    max_length: MAX_CYCLE_PATH_LENGTH,
                })
            }
            CompositionRefusalDetail::DeclarationGraphCycle { .. }
            | CompositionRefusalDetail::PlanDagCycle { .. }
            | CompositionRefusalDetail::MissingStageDependency { .. }
            | CompositionRefusalDetail::MissingMemberDeclaration { .. }
            | CompositionRefusalDetail::InnerServiceExpectationMismatch { .. }
            | CompositionRefusalDetail::CompatibilitySuiteMismatch { .. }
            | CompositionRefusalDetail::SingleUseMultipleConsumers { .. }
            | CompositionRefusalDetail::SecretFormMismatch { .. }
            | CompositionRefusalDetail::UnadmittedCrashRepetition { .. }
            | CompositionRefusalDetail::FinalityOrderingViolation { .. }
            | CompositionRefusalDetail::UnwiredCompensableHandler { .. } => Ok(Self {
                detail: params.detail,
                acceptance_source: None,
            }),
        }
    }

    /// Constructs a family-acceptance [`CompositionRefusal`] preserving the opaque family acceptance error unchanged.
    #[must_use]
    pub fn from_family_acceptance(params: FamilyAcceptanceRefusalParams) -> Self {
        Self {
            detail: CompositionRefusalDetail::FamilyAcceptance {
                stage_id: params.stage_id,
                family: params.family,
            },
            acceptance_source: Some(params.acceptance_source),
        }
    }

    /// Borrows the structured [`CompositionRefusalDetail`].
    #[must_use]
    pub fn detail(&self) -> &CompositionRefusalDetail {
        &self.detail
    }

    /// Returns the attributed [`OrchestratorFamilyIdentifier`] when this refusal attributes a family.
    #[must_use]
    pub fn failed_family(&self) -> Option<OrchestratorFamilyIdentifier> {
        match &self.detail {
            CompositionRefusalDetail::MissingMemberDeclaration { family, .. }
            | CompositionRefusalDetail::FamilyAcceptance { family, .. }
            | CompositionRefusalDetail::InnerServiceExpectationMismatch { family, .. }
            | CompositionRefusalDetail::CompatibilitySuiteMismatch { family, .. }
            | CompositionRefusalDetail::UnadmittedCrashRepetition { family, .. }
            | CompositionRefusalDetail::UnwiredCompensableHandler { family, .. }
            | CompositionRefusalDetail::SecretFormMismatch { family, .. } => Some(*family),
            CompositionRefusalDetail::FinalityOrderingViolation {
                conflicting_family, ..
            } => Some(*conflicting_family),
            CompositionRefusalDetail::DeclarationGraphCycle { family_cycle } => {
                family_cycle.first().copied()
            }
            CompositionRefusalDetail::PlanDagCycle { .. }
            | CompositionRefusalDetail::MissingStageDependency { .. }
            | CompositionRefusalDetail::SingleUseMultipleConsumers { .. } => None,
        }
    }

    /// Borrows the attributed [`StageId`] when this refusal attributes a DAG stage.
    #[must_use]
    pub fn failed_stage(&self) -> Option<&StageId> {
        match &self.detail {
            CompositionRefusalDetail::MissingStageDependency { stage_id, .. }
            | CompositionRefusalDetail::MissingMemberDeclaration { stage_id, .. }
            | CompositionRefusalDetail::FamilyAcceptance { stage_id, .. }
            | CompositionRefusalDetail::InnerServiceExpectationMismatch { stage_id, .. }
            | CompositionRefusalDetail::CompatibilitySuiteMismatch { stage_id, .. }
            | CompositionRefusalDetail::UnadmittedCrashRepetition { stage_id, .. }
            | CompositionRefusalDetail::UnwiredCompensableHandler { stage_id, .. }
            | CompositionRefusalDetail::SecretFormMismatch { stage_id, .. } => Some(stage_id),
            CompositionRefusalDetail::SingleUseMultipleConsumers { producer_stage, .. } => {
                Some(producer_stage)
            }
            CompositionRefusalDetail::FinalityOrderingViolation { refusal_stage, .. } => {
                Some(refusal_stage)
            }
            CompositionRefusalDetail::PlanDagCycle { stage_cycle } => stage_cycle.first(),
            CompositionRefusalDetail::DeclarationGraphCycle { .. } => None,
        }
    }

    /// Returns the safe non-bypass [`OrchestratorRecoveryAction::ResolveIncompatibleCompositionAndRetry`].
    #[must_use]
    pub fn recovery_action(&self) -> OrchestratorRecoveryAction {
        OrchestratorRecoveryAction::ResolveIncompatibleCompositionAndRetry
    }

    /// Recovers the preserved opaque family acceptance refusal by reference when its concrete type is `E`.
    #[must_use]
    pub fn downcast_acceptance_source_ref<E: Error + 'static>(&self) -> Option<&E> {
        self.acceptance_source
            .as_deref()
            .and_then(|source| source.downcast_ref::<E>())
    }
}

impl PartialEq for CompositionRefusal {
    fn eq(&self, other: &Self) -> bool {
        self.detail == other.detail
            && self.acceptance_source.is_some() == other.acceptance_source.is_some()
    }
}

impl Eq for CompositionRefusal {}

impl Error for CompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self.acceptance_source.as_deref() {
            Some(source) => {
                let err: &(dyn Error + 'static) = source;
                Some(err)
            }
            None => None,
        }
    }
}
