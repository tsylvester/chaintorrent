//! Narrowed operation subset, non-empty admission subset, declared-set field, and compensable refusal spec methods for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use super::interface::{
    LifecycleInspectionOperation, LifecycleOperationKind, LifecyclePrimaryMutationOperation,
    LifecycleSagaCompletionOperation, LifecycleTargetKind,
};
use super::interface_specs::{
    LifecycleCompensableRefusalSpec, LifecycleDeclaredSetField, LifecycleLockScopeAdmission,
    LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScopeAdmission,
};

impl LifecycleInspectionOperation {
    /// All closed read-only inspection operations in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::InspectLock, Self::InspectService];

    /// Returns the canonical lowercase snake-case spelling for this inspection operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_operation_kind().name()
    }

    /// Returns the target resource kind for this inspection operation.
    #[must_use]
    pub const fn target_kind(self) -> LifecycleTargetKind {
        self.into_operation_kind().target_kind()
    }

    /// Widens this narrowed inspection operation infallibly into [`LifecycleOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> LifecycleOperationKind {
        match self {
            Self::InspectLock => LifecycleOperationKind::InspectLock,
            Self::InspectService => LifecycleOperationKind::InspectService,
        }
    }
}

impl LifecyclePrimaryMutationOperation {
    /// All closed primary mutating operations in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::AcquireLock,
        Self::ReleaseLock,
        Self::InstallService,
        Self::StartService,
        Self::StopService,
        Self::RestartService,
        Self::EnableService,
        Self::RemoveService,
    ];

    /// Returns the canonical lowercase snake-case spelling for this primary mutation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_operation_kind().name()
    }

    /// Returns the target resource kind for this primary mutation.
    #[must_use]
    pub const fn target_kind(self) -> LifecycleTargetKind {
        self.into_operation_kind().target_kind()
    }

    /// Widens this narrowed primary mutation infallibly into [`LifecycleOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> LifecycleOperationKind {
        match self {
            Self::AcquireLock => LifecycleOperationKind::AcquireLock,
            Self::ReleaseLock => LifecycleOperationKind::ReleaseLock,
            Self::InstallService => LifecycleOperationKind::InstallService,
            Self::StartService => LifecycleOperationKind::StartService,
            Self::StopService => LifecycleOperationKind::StopService,
            Self::RestartService => LifecycleOperationKind::RestartService,
            Self::EnableService => LifecycleOperationKind::EnableService,
            Self::RemoveService => LifecycleOperationKind::RemoveService,
        }
    }
}

impl LifecycleSagaCompletionOperation {
    /// All closed saga completion operations in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::FinalizeService, Self::CompensateService];

    /// Returns the canonical lowercase snake-case spelling for this saga completion operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.into_operation_kind().name()
    }

    /// Returns the target resource kind for this saga completion operation.
    #[must_use]
    pub const fn target_kind(self) -> LifecycleTargetKind {
        self.into_operation_kind().target_kind()
    }

    /// Returns the mandatory idempotency execution scope for this saga completion operation.
    #[must_use]
    pub const fn required_execution_scope(self) -> ExecutionIdempotencyScopeKind {
        match self {
            Self::FinalizeService => ExecutionIdempotencyScopeKind::SagaFinalizer,
            Self::CompensateService => ExecutionIdempotencyScopeKind::SagaCompensation,
        }
    }

    /// Widens this narrowed saga completion operation infallibly into [`LifecycleOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> LifecycleOperationKind {
        match self {
            Self::FinalizeService => LifecycleOperationKind::FinalizeService,
            Self::CompensateService => LifecycleOperationKind::CompensateService,
        }
    }
}

impl LifecyclePrivilegeScopeAdmission {
    /// All closed non-empty privilege-scope admission subsets in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::SystemElevatedOnly,
        Self::UserPersistentOnly,
        Self::SystemElevatedAndUserPersistent,
    ];

    /// Returns the canonical lowercase snake-case spelling for this subset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SystemElevatedOnly => "system_elevated_only",
            Self::UserPersistentOnly => "user_persistent_only",
            Self::SystemElevatedAndUserPersistent => "system_elevated_and_user_persistent",
        }
    }
}

impl LifecycleLockScopeAdmission {
    /// All closed non-empty lock-scope admission subsets in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::MachineSingleInstanceOnly,
        Self::UserPrincipalSingleInstanceOnly,
        Self::MachineAndUserPrincipalSingleInstance,
    ];

    /// Returns the canonical lowercase snake-case spelling for this subset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MachineSingleInstanceOnly => "machine_single_instance_only",
            Self::UserPrincipalSingleInstanceOnly => "user_principal_single_instance_only",
            Self::MachineAndUserPrincipalSingleInstance => {
                "machine_and_user_principal_single_instance"
            }
        }
    }
}

impl LifecyclePrincipalWidthAdmission {
    /// All closed non-empty principal-width admission subsets in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::EvmBytes20Only,
        Self::ProtocolBytes64Only,
        Self::EvmBytes20AndProtocolBytes64,
    ];

    /// Returns the canonical lowercase snake-case spelling for this subset.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmBytes20Only => "evm_bytes20_only",
            Self::ProtocolBytes64Only => "protocol_bytes64_only",
            Self::EvmBytes20AndProtocolBytes64 => "evm_bytes20_and_protocol_bytes64",
        }
    }
}

impl LifecycleDeclaredSetField {
    /// All closed required declared-set field identifiers in strictly ascending `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::AcceptedPrivilegeScopes,
        Self::AcceptedLockScopes,
        Self::AcceptedPrincipalIdForms,
        Self::AcceptedSuiteIdForms,
        Self::AcceptedBinaryRootCodecs,
        Self::AcceptedOperations,
        Self::AcceptedCommandForms,
        Self::AcceptedAuthorizationSlots,
        Self::EmittedOutcomeForms,
        Self::AcceptedFinalityModes,
    ];

    /// Returns the canonical lowercase snake-case spelling for this declared-set field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AcceptedPrivilegeScopes => "accepted_privilege_scopes",
            Self::AcceptedLockScopes => "accepted_lock_scopes",
            Self::AcceptedPrincipalIdForms => "accepted_principal_id_forms",
            Self::AcceptedSuiteIdForms => "accepted_suite_id_forms",
            Self::AcceptedBinaryRootCodecs => "accepted_binary_root_codecs",
            Self::AcceptedOperations => "accepted_operations",
            Self::AcceptedCommandForms => "accepted_command_forms",
            Self::AcceptedAuthorizationSlots => "accepted_authorization_slots",
            Self::EmittedOutcomeForms => "emitted_outcome_forms",
            Self::AcceptedFinalityModes => "accepted_finality_modes",
        }
    }
}

impl LifecycleCompensableRefusalSpec {
    /// All closed compensable refusal specifications in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::NeverAfterAdmission,
        Self::PreEffectOnlyAfterAdmission,
        Self::MayFollowOwnEffectAfterAdmission,
    ];

    /// Returns the canonical lowercase snake-case spelling for this refusal specification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NeverAfterAdmission => "never_after_admission",
            Self::PreEffectOnlyAfterAdmission => "pre_effect_only_after_admission",
            Self::MayFollowOwnEffectAfterAdmission => "may_follow_own_effect_after_admission",
        }
    }
}
