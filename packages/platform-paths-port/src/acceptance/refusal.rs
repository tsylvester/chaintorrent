//! Attribution accessors (`member`, `failed_slot`, `violated_relation`), canonical secret-free `std::fmt::Display`, and `std::error::Error` implementations for [`super::PlatformPathsCompositionRefusal`].

use std::error::Error;
use std::fmt;

use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsInputSlot, PlatformPathsSlot, PlatformPathsSlotRelation,
};

use super::interface::PlatformPathsCompositionRefusal;

impl PlatformPathsCompositionRefusal {
    /// Returns the refusing [`PlatformPathsIdentifier`] carried by this composition refusal.
    #[must_use]
    pub const fn member(&self) -> PlatformPathsIdentifier {
        match *self {
            Self::UnadmittedExecutionScope { member, .. }
            | Self::UnsupportedHolderPrincipalForm { member, .. }
            | Self::PlanPathSyntaxMismatch { member, .. }
            | Self::HostTargetPathSyntaxMismatch { member, .. }
            | Self::UnsupportedPlanArchitecture { member, .. }
            | Self::UnsupportedHostTargetArchitecture { member, .. }
            | Self::HostTargetArchitectureMismatch { member, .. }
            | Self::UnsupportedPlanPermissionScope { member, .. }
            | Self::UnsupportedHostTargetPermissionScope { member, .. }
            | Self::HostTargetPermissionScopeMismatch { member, .. }
            | Self::PathByteLimitExceedsMemberMaximum { member, .. } => member,
        }
    }

    /// Attributes input-slot composition refusals to `HolderPrincipal` or `HostTarget` for pre-decode receipt-form refusal mapping, returning `None` for stage/plan-parameter refusals.
    #[must_use]
    pub const fn failed_slot(&self) -> Option<PlatformPathsSlot> {
        match *self {
            Self::UnsupportedHolderPrincipalForm { .. } => Some(PlatformPathsSlot::Input(
                PlatformPathsInputSlot::HolderPrincipal,
            )),
            Self::HostTargetPathSyntaxMismatch { .. }
            | Self::UnsupportedHostTargetArchitecture { .. }
            | Self::HostTargetArchitectureMismatch { .. }
            | Self::UnsupportedHostTargetPermissionScope { .. }
            | Self::HostTargetPermissionScopeMismatch { .. } => {
                Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget))
            }
            Self::UnadmittedExecutionScope { .. }
            | Self::PlanPathSyntaxMismatch { .. }
            | Self::UnsupportedPlanArchitecture { .. }
            | Self::UnsupportedPlanPermissionScope { .. }
            | Self::PathByteLimitExceedsMemberMaximum { .. } => None,
        }
    }

    /// Attributes cross-slot composition refusals to their violated [`PlatformPathsSlotRelation`], returning `None` for execution-scope, single-slot holder-principal, and path-byte-ceiling refusals.
    #[must_use]
    pub const fn violated_relation(&self) -> Option<PlatformPathsSlotRelation> {
        match *self {
            Self::PlanPathSyntaxMismatch { .. } | Self::HostTargetPathSyntaxMismatch { .. } => {
                Some(PlatformPathsSlotRelation::HostTargetPathSyntaxMatchesMember)
            }
            Self::UnsupportedPlanArchitecture { .. }
            | Self::UnsupportedHostTargetArchitecture { .. }
            | Self::HostTargetArchitectureMismatch { .. } => {
                Some(PlatformPathsSlotRelation::HostArchitectureSupportedByMember)
            }
            Self::UnsupportedPlanPermissionScope { .. }
            | Self::UnsupportedHostTargetPermissionScope { .. }
            | Self::HostTargetPermissionScopeMismatch { .. } => {
                Some(PlatformPathsSlotRelation::PermissionScopeEnforcedAcrossAllSixRoots)
            }
            Self::UnadmittedExecutionScope { .. }
            | Self::UnsupportedHolderPrincipalForm { .. }
            | Self::PathByteLimitExceedsMemberMaximum { .. } => None,
        }
    }
}

impl fmt::Display for PlatformPathsCompositionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnadmittedExecutionScope {
                member,
                execution_scope,
            } => write!(
                f,
                "platform-paths member {} does not admit execution scope {}",
                member.name(),
                execution_scope.name(),
            ),
            Self::UnsupportedHolderPrincipalForm {
                member,
                principal_form,
            } => write!(
                f,
                "platform-paths member {} does not accept holder principal form {}",
                member.name(),
                principal_form.name(),
            ),
            Self::PlanPathSyntaxMismatch {
                member,
                declared_path_syntax,
                planned_path_syntax,
            } => write!(
                f,
                "platform-paths member {} declares path syntax {} but stage plan requests {}",
                member.name(),
                declared_path_syntax.name(),
                planned_path_syntax.name(),
            ),
            Self::HostTargetPathSyntaxMismatch {
                member,
                expected_path_syntax,
                received_path_syntax,
            } => write!(
                f,
                "platform-paths member {} expects host target path syntax {} but received {}",
                member.name(),
                expected_path_syntax.name(),
                received_path_syntax.name(),
            ),
            Self::UnsupportedPlanArchitecture {
                member,
                planned_architecture,
            } => write!(
                f,
                "platform-paths member {} does not support planned host architecture {}",
                member.name(),
                planned_architecture.name(),
            ),
            Self::UnsupportedHostTargetArchitecture {
                member,
                received_architecture,
            } => write!(
                f,
                "platform-paths member {} does not support received host target architecture {}",
                member.name(),
                received_architecture.name(),
            ),
            Self::HostTargetArchitectureMismatch {
                member,
                planned_architecture,
                received_architecture,
            } => write!(
                f,
                "platform-paths member {} stage plan fixes architecture {} but host target received {}",
                member.name(),
                planned_architecture.name(),
                received_architecture.name(),
            ),
            Self::UnsupportedPlanPermissionScope {
                member,
                planned_permission_scope,
            } => write!(
                f,
                "platform-paths member {} does not support planned permission scope {}",
                member.name(),
                planned_permission_scope.name(),
            ),
            Self::UnsupportedHostTargetPermissionScope {
                member,
                received_permission_scope,
            } => write!(
                f,
                "platform-paths member {} does not support received host target permission scope {}",
                member.name(),
                received_permission_scope.name(),
            ),
            Self::HostTargetPermissionScopeMismatch {
                member,
                planned_permission_scope,
                received_permission_scope,
            } => write!(
                f,
                "platform-paths member {} stage plan fixes permission scope {} but host target received {}",
                member.name(),
                planned_permission_scope.name(),
                received_permission_scope.name(),
            ),
            Self::PathByteLimitExceedsMemberMaximum {
                member,
                requested_limit,
                member_max_limit,
            } => write!(
                f,
                "platform-paths member {} supports at most {} path bytes but stage plan requests {}",
                member.name(),
                member_max_limit.as_u16(),
                requested_limit.as_u16(),
            ),
        }
    }
}

impl Error for PlatformPathsCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
