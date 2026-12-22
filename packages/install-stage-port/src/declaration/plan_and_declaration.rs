//! Validated constructors and read-only accessors for [`InstallStagePlanParams`] and [`InstallStageMemberDeclaration`] in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};

use super::interface::{
    IdentityOnboardingMode, InstallCheckpointKind, InstallControlSurface, InstallOperatingMode,
    InstallOperationKind, InstallStageCrashRepetitionBehavior,
    InstallStageDeclarationEncodingVersion, InstallStageDeclarationError, InstallStageFinalityMode,
    InstallStageIdentifier, InstallStageInnerFamilyKind, InstallStageInputSlot,
    InstallStageMemberDeclaration, InstallStageMemberDeclarationConstructorParams,
    InstallStageMemberDeclarationReturn, InstallStageOutputInheritance, InstallStageOutputSlot,
    InstallStagePlanParams, InstallStagePlanParamsConstructorParams, InstallStagePlanParamsReturn,
    InstallStageSlotRelation, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS, OnboardingEntrySurface,
    SwarmClientProvisioningMode,
};

impl InstallStagePlanParams {
    /// Validates operating-mode/identity coherence, operation finality requirements, and probe/lease duration bounds (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
    pub fn try_new(
        params: InstallStagePlanParamsConstructorParams,
    ) -> InstallStagePlanParamsReturn {
        match (params.operating_mode, params.identity_onboarding) {
            (InstallOperatingMode::CacheOnly, IdentityOnboardingMode::DisabledCacheOnly)
            | (
                InstallOperatingMode::FullNetworked,
                IdentityOnboardingMode::CreateNewIdentity
                | IdentityOnboardingMode::ImportExistingIdentity,
            ) => {}
            (
                InstallOperatingMode::CacheOnly,
                IdentityOnboardingMode::CreateNewIdentity
                | IdentityOnboardingMode::ImportExistingIdentity,
            ) => {
                return Err(
                    InstallStageDeclarationError::CacheOnlyForbidsIdentityOnboarding {
                        identity_onboarding: params.identity_onboarding,
                    },
                );
            }
            (InstallOperatingMode::FullNetworked, IdentityOnboardingMode::DisabledCacheOnly) => {
                return Err(InstallStageDeclarationError::FullNetworkedRequiresIdentityOnboarding);
            }
        }
        if params.operation.requires_compensable_finality()
            && params.finality_mode != InstallStageFinalityMode::Compensable
        {
            return Err(
                InstallStageDeclarationError::OperationRequiresCompensableFinality {
                    operation: params.operation,
                    finality_mode: params.finality_mode,
                },
            );
        }
        if params.active_probe_timeout_millis < MIN_ACTIVE_PROBE_TIMEOUT_MILLIS
            || params.active_probe_timeout_millis > MAX_ACTIVE_PROBE_TIMEOUT_MILLIS
        {
            return Err(
                InstallStageDeclarationError::ActiveProbeTimeoutOutOfBounds {
                    actual_millis: params.active_probe_timeout_millis,
                    min_millis: MIN_ACTIVE_PROBE_TIMEOUT_MILLIS,
                    max_millis: MAX_ACTIVE_PROBE_TIMEOUT_MILLIS,
                },
            );
        }
        if params.checkpoint_lease_ttl_millis < MIN_CHECKPOINT_LEASE_TTL_MILLIS
            || params.checkpoint_lease_ttl_millis > MAX_CHECKPOINT_LEASE_TTL_MILLIS
        {
            return Err(
                InstallStageDeclarationError::CheckpointLeaseTtlOutOfBounds {
                    actual_millis: params.checkpoint_lease_ttl_millis,
                    min_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS,
                    max_millis: MAX_CHECKPOINT_LEASE_TTL_MILLIS,
                },
            );
        }
        Ok(Self {
            entry_surface: params.entry_surface,
            control_surface: params.control_surface,
            operation: params.operation,
            operating_mode: params.operating_mode,
            swarm_provisioning: params.swarm_provisioning,
            identity_onboarding: params.identity_onboarding,
            finality_mode: params.finality_mode,
            outcome_record_version: params.outcome_record_version,
            idempotency_scope: params.idempotency_scope,
            active_probe_timeout_millis: params.active_probe_timeout_millis,
            checkpoint_lease_ttl_millis: params.checkpoint_lease_ttl_millis,
        })
    }

    /// Returns the validated onboarding entry surface.
    #[must_use]
    pub const fn entry_surface(&self) -> OnboardingEntrySurface {
        self.entry_surface
    }

    /// Returns the validated control surface.
    #[must_use]
    pub const fn control_surface(&self) -> InstallControlSurface {
        self.control_surface
    }

    /// Returns the validated installation lifecycle operation kind.
    #[must_use]
    pub const fn operation(&self) -> InstallOperationKind {
        self.operation
    }

    /// Returns the validated operating mode.
    #[must_use]
    pub const fn operating_mode(&self) -> InstallOperatingMode {
        self.operating_mode
    }

    /// Returns the validated swarm client provisioning mode.
    #[must_use]
    pub const fn swarm_provisioning(&self) -> SwarmClientProvisioningMode {
        self.swarm_provisioning
    }

    /// Returns the validated identity onboarding mode.
    #[must_use]
    pub const fn identity_onboarding(&self) -> IdentityOnboardingMode {
        self.identity_onboarding
    }

    /// Returns the validated stage finality mode.
    #[must_use]
    pub const fn finality_mode(&self) -> InstallStageFinalityMode {
        self.finality_mode
    }

    /// Returns the validated additive settlement outcome record version.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Returns the validated execution idempotency scope kind.
    #[must_use]
    pub const fn idempotency_scope(&self) -> ExecutionIdempotencyScopeKind {
        self.idempotency_scope
    }

    /// Returns the validated active end-to-end probe timeout in milliseconds.
    #[must_use]
    pub const fn active_probe_timeout_millis(&self) -> u64 {
        self.active_probe_timeout_millis
    }

    /// Returns the validated durable checkpoint lease TTL in milliseconds.
    #[must_use]
    pub const fn checkpoint_lease_ttl_millis(&self) -> u64 {
        self.checkpoint_lease_ttl_millis
    }
}

fn validate_member_collections(
    params: &InstallStageMemberDeclarationConstructorParams,
) -> Result<(), InstallStageDeclarationError> {
    if params.accepted_input_slots.is_empty() {
        return Err(InstallStageDeclarationError::EmptyAcceptedInputSlots);
    }
    if params.emitted_output_slots.is_empty() {
        return Err(InstallStageDeclarationError::EmptyEmittedOutputSlots);
    }
    if params.inner_families.is_empty() {
        return Err(InstallStageDeclarationError::EmptyInnerFamilySet);
    }
    if params.cross_slot_relations.is_empty() {
        return Err(InstallStageDeclarationError::EmptySlotRelationSet);
    }
    if params.admitted_operations.is_empty() {
        return Err(InstallStageDeclarationError::EmptyOperationSet);
    }
    if params.admitted_checkpoints.is_empty() {
        return Err(InstallStageDeclarationError::EmptyCheckpointSet);
    }
    Ok(())
}

impl InstallStageMemberDeclaration {
    /// Validates write-path irreversibility, refusal-capability and finality coherence, non-empty slot/family/relation/operation/checkpoint sets, mandatory custody inner families, and closed output-inheritance links.
    pub fn try_new(
        params: InstallStageMemberDeclarationConstructorParams,
    ) -> InstallStageMemberDeclarationReturn {
        if !params.performs_irreversible_effect {
            return Err(InstallStageDeclarationError::NonIrreversibleStageDeclarationRefused);
        }
        if params.refusal_can_follow_own_effect && !params.can_refuse_after_admission {
            return Err(InstallStageDeclarationError::PostEffectRefusalWithoutRefusalCapability);
        }
        if params.refusal_can_follow_own_effect
            && params.finality_mode != InstallStageFinalityMode::Compensable
        {
            return Err(
                InstallStageDeclarationError::PostEffectRefusalRequiresCompensableDeclaration {
                    finality_mode: params.finality_mode,
                },
            );
        }
        if params.finality_mode.requires_compensation_and_finalizer()
            && (!params.declares_idempotent_compensation || !params.declares_idempotent_finalizer)
        {
            return Err(
                InstallStageDeclarationError::CompensableMissingCompensationOrFinalizer {
                    declares_compensation: params.declares_idempotent_compensation,
                    declares_finalizer: params.declares_idempotent_finalizer,
                },
            );
        }
        validate_member_collections(&params)?;
        for &operation in &params.admitted_operations {
            if operation.requires_compensable_finality()
                && params.finality_mode != InstallStageFinalityMode::Compensable
            {
                return Err(
                    InstallStageDeclarationError::OperationRequiresCompensableFinality {
                        operation,
                        finality_mode: params.finality_mode,
                    },
                );
            }
        }
        if !params
            .inner_families
            .contains(&InstallStageInnerFamilyKind::IdempotencyStore)
        {
            return Err(InstallStageDeclarationError::MissingRequiredInnerFamily {
                missing_family: InstallStageInnerFamilyKind::IdempotencyStore,
            });
        }
        if params
            .accepted_input_slots
            .contains(&InstallStageInputSlot::OnboardingSecret)
            && !params
                .inner_families
                .contains(&InstallStageInnerFamilyKind::AtRestCipher)
        {
            return Err(InstallStageDeclarationError::MissingRequiredInnerFamily {
                missing_family: InstallStageInnerFamilyKind::AtRestCipher,
            });
        }
        for &entry in &params.output_inheritance {
            if !params.emitted_output_slots.contains(&entry.output_slot)
                || !params
                    .accepted_input_slots
                    .contains(&entry.inherited_from_input_slot)
            {
                return Err(
                    InstallStageDeclarationError::UndeclaredOutputInheritanceSlot {
                        output_slot: entry.output_slot,
                        input_slot: entry.inherited_from_input_slot,
                    },
                );
            }
        }
        Ok(Self {
            member_id: params.member_id,
            encoding_version: params.encoding_version,
            accepted_input_slots: params.accepted_input_slots,
            emitted_output_slots: params.emitted_output_slots,
            output_inheritance: params.output_inheritance,
            cross_slot_relations: params.cross_slot_relations,
            inner_families: params.inner_families,
            admitted_operations: params.admitted_operations,
            admitted_checkpoints: params.admitted_checkpoints,
            performs_irreversible_effect: params.performs_irreversible_effect,
            finality_mode: params.finality_mode,
            declares_idempotent_compensation: params.declares_idempotent_compensation,
            declares_idempotent_finalizer: params.declares_idempotent_finalizer,
            crash_repetition: params.crash_repetition,
            can_refuse_after_admission: params.can_refuse_after_admission,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Returns the declared selectable member identifier.
    #[must_use]
    pub const fn member_id(&self) -> InstallStageIdentifier {
        self.member_id
    }

    /// Returns the additive declaration encoding version.
    #[must_use]
    pub const fn encoding_version(&self) -> InstallStageDeclarationEncodingVersion {
        self.encoding_version
    }

    /// Borrows the declared accepted input slots.
    #[must_use]
    pub const fn accepted_input_slots(&self) -> &BTreeSet<InstallStageInputSlot> {
        &self.accepted_input_slots
    }

    /// Borrows the declared emitted output slots.
    #[must_use]
    pub const fn emitted_output_slots(&self) -> &BTreeSet<InstallStageOutputSlot> {
        &self.emitted_output_slots
    }

    /// Borrows the declared output-inheritance mappings.
    #[must_use]
    pub const fn output_inheritance(&self) -> &BTreeSet<InstallStageOutputInheritance> {
        &self.output_inheritance
    }

    /// Borrows the declared cross-slot invariants.
    #[must_use]
    pub const fn cross_slot_relations(&self) -> &BTreeSet<InstallStageSlotRelation> {
        &self.cross_slot_relations
    }

    /// Borrows the declared inner family dependencies.
    #[must_use]
    pub const fn inner_families(&self) -> &BTreeSet<InstallStageInnerFamilyKind> {
        &self.inner_families
    }

    /// Borrows the declared admitted lifecycle operations.
    #[must_use]
    pub const fn admitted_operations(&self) -> &BTreeSet<InstallOperationKind> {
        &self.admitted_operations
    }

    /// Borrows the declared admitted durable checkpoints.
    #[must_use]
    pub const fn admitted_checkpoints(&self) -> &BTreeSet<InstallCheckpointKind> {
        &self.admitted_checkpoints
    }

    /// Returns `true` (irreversible write-path stage).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.performs_irreversible_effect
    }

    /// Returns the declared saga finality mode.
    #[must_use]
    pub const fn finality_mode(&self) -> InstallStageFinalityMode {
        self.finality_mode
    }

    /// Returns whether an idempotent compensation handler is declared.
    #[must_use]
    pub const fn declares_idempotent_compensation(&self) -> bool {
        self.declares_idempotent_compensation
    }

    /// Returns whether an idempotent finalizer handler is declared.
    #[must_use]
    pub const fn declares_idempotent_finalizer(&self) -> bool {
        self.declares_idempotent_finalizer
    }

    /// Returns the declared crash-repetition recovery classification.
    #[must_use]
    pub const fn crash_repetition(&self) -> InstallStageCrashRepetitionBehavior {
        self.crash_repetition
    }

    /// Returns whether the member can refuse after plan admission.
    #[must_use]
    pub const fn can_refuse_after_admission(&self) -> bool {
        self.can_refuse_after_admission
    }

    /// Returns whether a post-admission refusal can follow the member's own effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}
