//! Closed-set `ALL`, `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `TryFrom`, operation projections, narrowing, and finality wiring implementations for [`super`].

use super::interface::{
    LifecycleAuthorizationKind, LifecycleAuthorizationKindAdmissionReturn,
    LifecycleCrashRepetitionBehavior, LifecycleCrashRepetitionBehaviorAdmissionReturn,
    LifecycleDeclarationDomain, LifecycleDeclarationDomainAdmissionReturn,
    LifecycleEncodingVersion, LifecycleEncodingVersionAdmissionReturn, LifecycleFinalityMode,
    LifecycleFinalityModeAdmissionReturn, LifecycleHostPlatform,
    LifecycleHostPlatformAdmissionReturn, LifecycleIdentifier, LifecycleIdentifierAdmissionReturn,
    LifecycleInheritedProperty, LifecycleInheritedPropertyAdmissionReturn, LifecycleInputSlot,
    LifecycleInputSlotAdmissionReturn, LifecycleInspectionOperation, LifecycleLockScope,
    LifecycleLockScopeAdmissionReturn, LifecycleLockStatus, LifecycleLockStatusAdmissionReturn,
    LifecycleOperationKind, LifecycleOperationKindAdmissionReturn, LifecycleOperationNarrowing,
    LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
    LifecyclePrivilegeScopeAdmissionReturn, LifecycleRefusalPosture,
    LifecycleRefusalPostureAdmissionReturn, LifecycleRestartPolicy,
    LifecycleRestartPolicyAdmissionReturn, LifecycleSagaCompletionOperation,
    LifecycleServiceRegistrationState, LifecycleServiceRegistrationStateAdmissionReturn,
    LifecycleServiceRuntimeState, LifecycleServiceRuntimeStateAdmissionReturn,
    LifecycleSlotRelation, LifecycleSlotRelationAdmissionReturn, LifecycleTargetKind,
    LifecycleTargetKindAdmissionReturn,
};
use super::interface_error::LifecycleDeclarationError;

macro_rules! impl_wire_coded_identifier {
    (
        $ty:ty,
        $ret:ty,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns the canonical lowercase snake-case spelling for this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Admits a boundary text spelling into its closed variant or fails closed.
            pub fn try_from_name(name: &str) -> $ret {
                for variant in Self::ALL {
                    if variant.name() == name {
                        return Ok(variant);
                    }
                }
                Err(LifecycleDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Returns the distinct nonzero `u8` wire code for this variant.
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Admits a boundary nonzero `u8` wire code into its closed variant or fails closed.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                for variant in Self::ALL {
                    if variant.wire_code() == wire_code {
                        return Ok(variant);
                    }
                }
                Err(LifecycleDeclarationError::UnknownWireCode {
                    domain: $domain,
                    wire_code,
                })
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = LifecycleDeclarationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = LifecycleDeclarationError;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_wire_coded_identifier!(
    LifecycleDeclarationDomain,
    LifecycleDeclarationDomainAdmissionReturn,
    LifecycleDeclarationDomain::Domain,
    19,
    [
        (Domain, "domain", 1_u8),
        (EncodingVersion, "encoding_version", 2_u8),
        (Identifier, "identifier", 3_u8),
        (HostPlatform, "host_platform", 4_u8),
        (PrivilegeScope, "privilege_scope", 5_u8),
        (LockScope, "lock_scope", 6_u8),
        (TargetKind, "target_kind", 7_u8),
        (OperationKind, "operation_kind", 8_u8),
        (FinalityMode, "finality_mode", 9_u8),
        (RefusalPosture, "refusal_posture", 10_u8),
        (CrashRepetitionBehavior, "crash_repetition_behavior", 11_u8),
        (RestartPolicy, "restart_policy", 12_u8),
        (AuthorizationKind, "authorization_kind", 13_u8),
        (LockStatus, "lock_status", 14_u8),
        (
            ServiceRegistrationState,
            "service_registration_state",
            15_u8
        ),
        (ServiceRuntimeState, "service_runtime_state", 16_u8),
        (InputSlot, "input_slot", 17_u8),
        (InheritedProperty, "inherited_property", 18_u8),
        (SlotRelation, "slot_relation", 19_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleEncodingVersion,
    LifecycleEncodingVersionAdmissionReturn,
    LifecycleDeclarationDomain::EncodingVersion,
    1,
    [(V1, "v1", 1_u8)]
);

impl_wire_coded_identifier!(
    LifecycleIdentifier,
    LifecycleIdentifierAdmissionReturn,
    LifecycleDeclarationDomain::Identifier,
    4,
    [
        (Systemd, "systemd", 1_u8),
        (Launchd, "launchd", 2_u8),
        (WindowsService, "windows_service", 3_u8),
        (ScheduledTask, "scheduled_task", 4_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleHostPlatform,
    LifecycleHostPlatformAdmissionReturn,
    LifecycleDeclarationDomain::HostPlatform,
    3,
    [
        (Linux, "linux", 1_u8),
        (MacOs, "macos", 2_u8),
        (Windows, "windows", 3_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecyclePrivilegeScope,
    LifecyclePrivilegeScopeAdmissionReturn,
    LifecycleDeclarationDomain::PrivilegeScope,
    2,
    [
        (SystemElevated, "system_elevated", 1_u8),
        (UserPersistent, "user_persistent", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleLockScope,
    LifecycleLockScopeAdmissionReturn,
    LifecycleDeclarationDomain::LockScope,
    2,
    [
        (MachineSingleInstance, "machine_single_instance", 1_u8),
        (
            UserPrincipalSingleInstance,
            "user_principal_single_instance",
            2_u8
        ),
    ]
);

impl_wire_coded_identifier!(
    LifecycleTargetKind,
    LifecycleTargetKindAdmissionReturn,
    LifecycleDeclarationDomain::TargetKind,
    2,
    [
        (SingleInstanceLock, "single_instance_lock", 1_u8),
        (DaemonService, "daemon_service", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleOperationKind,
    LifecycleOperationKindAdmissionReturn,
    LifecycleDeclarationDomain::OperationKind,
    12,
    [
        (AcquireLock, "acquire_lock", 1_u8),
        (ReleaseLock, "release_lock", 2_u8),
        (InspectLock, "inspect_lock", 3_u8),
        (InstallService, "install_service", 4_u8),
        (StartService, "start_service", 5_u8),
        (StopService, "stop_service", 6_u8),
        (RestartService, "restart_service", 7_u8),
        (EnableService, "enable_service", 8_u8),
        (InspectService, "inspect_service", 9_u8),
        (RemoveService, "remove_service", 10_u8),
        (FinalizeService, "finalize_service", 11_u8),
        (CompensateService, "compensate_service", 12_u8),
    ]
);

impl LifecycleOperationKind {
    /// Classifies whether this operation targets a single-instance lock or a daemon service.
    #[must_use]
    pub const fn target_kind(self) -> LifecycleTargetKind {
        match self {
            Self::AcquireLock | Self::ReleaseLock | Self::InspectLock => {
                LifecycleTargetKind::SingleInstanceLock
            }
            Self::InstallService
            | Self::StartService
            | Self::StopService
            | Self::RestartService
            | Self::EnableService
            | Self::InspectService
            | Self::RemoveService
            | Self::FinalizeService
            | Self::CompensateService => LifecycleTargetKind::DaemonService,
        }
    }

    /// Returns `true` for mutating operations and `false` for read-only inspection operations.
    #[must_use]
    pub const fn is_irreversible_mutation(self) -> bool {
        match self {
            Self::InspectLock | Self::InspectService => false,
            Self::AcquireLock
            | Self::ReleaseLock
            | Self::InstallService
            | Self::StartService
            | Self::StopService
            | Self::RestartService
            | Self::EnableService
            | Self::RemoveService
            | Self::FinalizeService
            | Self::CompensateService => true,
        }
    }

    /// Consumes this operation into its closed narrowed subset without runtime re-checks.
    #[must_use]
    pub const fn into_narrowing(self) -> LifecycleOperationNarrowing {
        match self {
            Self::InspectLock => {
                LifecycleOperationNarrowing::Inspection(LifecycleInspectionOperation::InspectLock)
            }
            Self::InspectService => LifecycleOperationNarrowing::Inspection(
                LifecycleInspectionOperation::InspectService,
            ),
            Self::AcquireLock => LifecycleOperationNarrowing::PrimaryMutation(
                LifecyclePrimaryMutationOperation::AcquireLock,
            ),
            Self::ReleaseLock => LifecycleOperationNarrowing::PrimaryMutation(
                LifecyclePrimaryMutationOperation::ReleaseLock,
            ),
            Self::InstallService => LifecycleOperationNarrowing::PrimaryMutation(
                LifecyclePrimaryMutationOperation::InstallService,
            ),
            Self::StartService => LifecycleOperationNarrowing::PrimaryMutation(
                LifecyclePrimaryMutationOperation::StartService,
            ),
            Self::StopService => LifecycleOperationNarrowing::PrimaryMutation(
                LifecyclePrimaryMutationOperation::StopService,
            ),
            Self::RestartService => LifecycleOperationNarrowing::PrimaryMutation(
                LifecyclePrimaryMutationOperation::RestartService,
            ),
            Self::EnableService => LifecycleOperationNarrowing::PrimaryMutation(
                LifecyclePrimaryMutationOperation::EnableService,
            ),
            Self::RemoveService => LifecycleOperationNarrowing::PrimaryMutation(
                LifecyclePrimaryMutationOperation::RemoveService,
            ),
            Self::FinalizeService => LifecycleOperationNarrowing::SagaCompletion(
                LifecycleSagaCompletionOperation::FinalizeService,
            ),
            Self::CompensateService => LifecycleOperationNarrowing::SagaCompletion(
                LifecycleSagaCompletionOperation::CompensateService,
            ),
        }
    }
}

impl_wire_coded_identifier!(
    LifecycleFinalityMode,
    LifecycleFinalityModeAdmissionReturn,
    LifecycleDeclarationDomain::FinalityMode,
    2,
    [
        (Compensable, "compensable", 1_u8),
        (Resumable, "resumable", 2_u8)
    ]
);

impl LifecycleFinalityMode {
    /// Returns `true` when provisional stages require idempotent finalizer and compensation wiring.
    #[must_use]
    pub const fn requires_compensation_and_finalizer(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Resumable => false,
        }
    }
}

impl_wire_coded_identifier!(
    LifecycleRefusalPosture,
    LifecycleRefusalPostureAdmissionReturn,
    LifecycleDeclarationDomain::RefusalPosture,
    2,
    [
        (PreEffectOnly, "pre_effect_only", 1_u8),
        (MayFollowOwnEffect, "may_follow_own_effect", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleCrashRepetitionBehavior,
    LifecycleCrashRepetitionBehaviorAdmissionReturn,
    LifecycleDeclarationDomain::CrashRepetitionBehavior,
    2,
    [
        (
            DeduplicatedByServiceState,
            "deduplicated_by_service_state",
            1_u8
        ),
        (MayRepeatAfterCrash, "may_repeat_after_crash", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleRestartPolicy,
    LifecycleRestartPolicyAdmissionReturn,
    LifecycleDeclarationDomain::RestartPolicy,
    3,
    [
        (OnFailure, "on_failure", 1_u8),
        (Always, "always", 2_u8),
        (Never, "never", 3_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleAuthorizationKind,
    LifecycleAuthorizationKindAdmissionReturn,
    LifecycleDeclarationDomain::AuthorizationKind,
    2,
    [
        (
            PresenceConfirmedMutation,
            "presence_confirmed_mutation",
            1_u8
        ),
        (LockLeaseRelease, "lock_lease_release", 2_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleLockStatus,
    LifecycleLockStatusAdmissionReturn,
    LifecycleDeclarationDomain::LockStatus,
    3,
    [
        (HeldByCaller, "held_by_caller", 1_u8),
        (Unlocked, "unlocked", 2_u8),
        (HeldByOtherInstance, "held_by_other_instance", 3_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleServiceRegistrationState,
    LifecycleServiceRegistrationStateAdmissionReturn,
    LifecycleDeclarationDomain::ServiceRegistrationState,
    4,
    [
        (NotInstalled, "not_installed", 1_u8),
        (InstalledDisabled, "installed_disabled", 2_u8),
        (InstalledEnabled, "installed_enabled", 3_u8),
        (
            ProvisionalPendingFinalize,
            "provisional_pending_finalize",
            4_u8
        ),
    ]
);

impl_wire_coded_identifier!(
    LifecycleServiceRuntimeState,
    LifecycleServiceRuntimeStateAdmissionReturn,
    LifecycleDeclarationDomain::ServiceRuntimeState,
    5,
    [
        (Stopped, "stopped", 1_u8),
        (Starting, "starting", 2_u8),
        (Running, "running", 3_u8),
        (Stopping, "stopping", 4_u8),
        (Failed, "failed", 5_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleInputSlot,
    LifecycleInputSlotAdmissionReturn,
    LifecycleDeclarationDomain::InputSlot,
    2,
    [
        (Command, "command", 1_u8),
        (Authorization, "authorization", 2_u8)
    ]
);

impl_wire_coded_identifier!(
    LifecycleInheritedProperty,
    LifecycleInheritedPropertyAdmissionReturn,
    LifecycleDeclarationDomain::InheritedProperty,
    6,
    [
        (HostPlatform, "host_platform", 1_u8),
        (PrivilegeScope, "privilege_scope", 2_u8),
        (LockScope, "lock_scope", 3_u8),
        (PrincipalIdForm, "principal_id_form", 4_u8),
        (SuiteIdForm, "suite_id_form", 5_u8),
        (BinaryRootCodec, "binary_root_codec", 6_u8),
    ]
);

impl_wire_coded_identifier!(
    LifecycleSlotRelation,
    LifecycleSlotRelationAdmissionReturn,
    LifecycleDeclarationDomain::SlotRelation,
    1,
    [(
        MatchingPrincipalUnitAndFencingFloor,
        "matching_principal_unit_and_fencing_floor",
        1_u8
    )]
);
