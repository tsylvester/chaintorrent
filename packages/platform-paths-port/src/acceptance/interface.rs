//! Public four-slot acceptance input structs, distinct composition-refusal error, and direct return and function-pointer aliases for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsInputForms,
    PlatformPathsMemberDeclaration, PlatformPathsOutputForms, PlatformPathsPlanParameters,
    PrincipalPermissionScope, StoreRootPathByteLimit,
};

/// Fieldless collaborator struct supplying the mandatory `deps` slot for [`super::accept_platform_paths`] with zero external port or inner-family handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsAcceptanceDeps {}

/// Trusted stage-configuration input for [`super::accept_platform_paths`] pairing the selected member's validated [`PlatformPathsMemberDeclaration`] with [`PlatformPathsPlanParameters`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsAcceptanceParams {
    /// Static member declaration published by the selected operating-system platform-paths adapter.
    pub declaration: PlatformPathsMemberDeclaration,
    /// Stage plan parameters fixing target path syntax, host architecture, permission scope, and path-byte ceiling.
    pub plan_parameters: PlatformPathsPlanParameters,
}

/// Trusted descriptor input for [`super::accept_platform_paths`] pairing stage [`ExecutionIdempotencyScopeKind`] with [`PlatformPathsInputForms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsAcceptancePayload {
    /// Non-`SagaRun` stage execution idempotency scope admitted against `declaration.admitted_execution_scopes()`.
    pub execution_scope: ExecutionIdempotencyScopeKind,
    /// Input-slot form bundle pairing `holder_principal` (`SI-05`) and `host_target` (`SI-03`, `SI-05`).
    pub input_forms: PlatformPathsInputForms,
}

/// Distinct, secret-free, heap-free, thread-safe pre-run and pre-decode composition refusal returned by [`super::accept_platform_paths`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-03, BRANCH-ACCEPT-HOST-TARGET-PATH-SYNTAX-MISMATCH, BRANCH-REFUSAL-MEMBER, BRANCH-REFUSAL-FAILED-SLOT-HOST-TARGET, BRANCH-REFUSAL-RELATION-PATH-SYNTAX, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: accept_platform_paths refuses a HostTarget path-syntax mismatch with HostTargetPathSyntaxMismatch carrying member, HostTarget failed slot, HostTargetPathSyntaxMatchesMember relation, canonical Display, and None Error::source.
/// // Arrange: a Linux PosixAbsolute declaration and plan paired with a WindowsAbsolute HostTarget input descriptor.
/// // Act: call accept_platform_paths and inspect member(), failed_slot(), violated_relation(), Display, and Error::source().
/// // Assert: returns Err(HostTargetPathSyntaxMismatch) attributed to Linux, Input(HostTarget), HostTargetPathSyntaxMatchesMember, canonical names in Display, and None source.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use platform_paths_port::acceptance::{
///     PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
///     PlatformPathsCompositionRefusal, accept_platform_paths,
/// };
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, PathSyntaxKind,
///     PlatformPathsIdentifier, PlatformPathsInputForms, PlatformPathsInputSlot,
///     PlatformPathsMemberDeclaration, PlatformPathsPlanParameters,
///     PlatformPathsPlanParametersConstructorParams, PlatformPathsSlot,
///     PlatformPathsSlotRelation, PrincipalPermissionScope, StoreRootPathByteLimit,
///     ValidatedPlatformPathsMemberDeclarationParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let declaration = PlatformPathsMemberDeclaration::from_validated(
///     ValidatedPlatformPathsMemberDeclarationParams {
///         member: PlatformPathsIdentifier::Linux,
///         path_syntax: PathSyntaxKind::PosixAbsolute,
///         primary_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         additional_principal_forms: BTreeSet::new(),
///         primary_architecture: HostArchitectureIdentifier::X86_64,
///         additional_architectures: BTreeSet::new(),
///         primary_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///         additional_permission_scopes: BTreeSet::new(),
///         max_supported_path_bytes: StoreRootPathByteLimit::max_limit(),
///         primary_execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         additional_execution_scopes: BTreeSet::new(),
///         retryable_transient_failures: BTreeSet::new(),
///     },
/// );
/// let plan_parameters = PlatformPathsPlanParameters::try_new(
///     PlatformPathsPlanParametersConstructorParams {
///         target_path_syntax: PathSyntaxKind::PosixAbsolute,
///         target_architecture: HostArchitectureIdentifier::X86_64,
///         permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///         max_path_bytes: 512,
///     },
/// )
/// .unwrap();
/// let deps = PlatformPathsAcceptanceDeps {};
///
/// // Act
/// let refusal = accept_platform_paths(
///     &deps,
///     PlatformPathsAcceptanceParams {
///         declaration,
///         plan_parameters,
///     },
///     PlatformPathsAcceptancePayload {
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         input_forms: PlatformPathsInputForms {
///             holder_principal: PrincipalIdFormDescriptor::EvmBytes20,
///             host_target: HostTargetFormDescriptor::WindowsAbsolute(HostTargetSpec {
///                 architecture: HostArchitectureIdentifier::X86_64,
///                 permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///             }),
///         },
///     },
/// )
/// .unwrap_err();
/// let rendered = refusal.to_string();
///
/// // Assert
/// assert_eq!(
///     refusal,
///     PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch {
///         member: PlatformPathsIdentifier::Linux,
///         expected_path_syntax: PathSyntaxKind::PosixAbsolute,
///         received_path_syntax: PathSyntaxKind::WindowsAbsolute,
///     }
/// );
/// assert_eq!(refusal.member(), PlatformPathsIdentifier::Linux);
/// assert_eq!(
///     refusal.failed_slot(),
///     Some(PlatformPathsSlot::Input(PlatformPathsInputSlot::HostTarget))
/// );
/// assert_eq!(
///     refusal.violated_relation(),
///     Some(PlatformPathsSlotRelation::HostTargetPathSyntaxMatchesMember)
/// );
/// assert!(rendered.contains("linux"));
/// assert!(rendered.contains("posix_absolute"));
/// assert!(rendered.contains("windows_absolute"));
/// assert!(Error::source(&refusal).is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformPathsCompositionRefusal {
    /// Stage execution scope is not admitted by the selected member's static declaration (`IC-05`).
    UnadmittedExecutionScope {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Unadmitted non-`SagaRun` execution scope presented for the stage.
        execution_scope: ExecutionIdempotencyScopeKind,
    },
    /// Holder-principal input slot form is not accepted by the selected member's static declaration (`IC-05`, `SI-05`).
    UnsupportedHolderPrincipalForm {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Unaccepted holder-principal form descriptor on the `HolderPrincipal` input slot.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Planned target path syntax disagrees with the selected member's declared path syntax (`IC-05`, `SI-03`).
    PlanPathSyntaxMismatch {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Path syntax declared by the member.
        declared_path_syntax: PathSyntaxKind,
        /// Conflicting path syntax requested by the stage plan parameters.
        planned_path_syntax: PathSyntaxKind,
    },
    /// `HostTarget` input slot path syntax disagrees with the selected member's declared path syntax (`IC-05`, `SI-03`).
    HostTargetPathSyntaxMismatch {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Path syntax expected by the selected member declaration.
        expected_path_syntax: PathSyntaxKind,
        /// Conflicting path syntax received on the `HostTarget` input slot.
        received_path_syntax: PathSyntaxKind,
    },
    /// Planned target host CPU architecture is unsupported by the selected member declaration (`IC-05`, `SI-03`).
    UnsupportedPlanArchitecture {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Unsupported host CPU architecture requested by the stage plan parameters.
        planned_architecture: HostArchitectureIdentifier,
    },
    /// `HostTarget` input slot CPU architecture is unsupported by the selected member declaration (`IC-05`, `SI-03`).
    UnsupportedHostTargetArchitecture {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Unsupported host CPU architecture received on the `HostTarget` input slot.
        received_architecture: HostArchitectureIdentifier,
    },
    /// `HostTarget` input slot CPU architecture disagrees with the stage plan's target architecture (`IC-05`, `SI-03`).
    HostTargetArchitectureMismatch {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Host CPU architecture fixed by the stage plan parameters.
        planned_architecture: HostArchitectureIdentifier,
        /// Conflicting host CPU architecture received on the `HostTarget` input slot.
        received_architecture: HostArchitectureIdentifier,
    },
    /// Planned principal-exclusive permission scope is unsupported by the selected member declaration (`IC-05`, `SI-05`).
    UnsupportedPlanPermissionScope {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Unsupported permission scope requested by the stage plan parameters.
        planned_permission_scope: PrincipalPermissionScope,
    },
    /// `HostTarget` input slot permission scope is unsupported by the selected member declaration (`IC-05`, `SI-05`).
    UnsupportedHostTargetPermissionScope {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Unsupported permission scope received on the `HostTarget` input slot.
        received_permission_scope: PrincipalPermissionScope,
    },
    /// `HostTarget` input slot permission scope disagrees with the stage plan's permission scope (`IC-05`, `SI-05`).
    HostTargetPermissionScopeMismatch {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Permission scope fixed by the stage plan parameters.
        planned_permission_scope: PrincipalPermissionScope,
        /// Conflicting permission scope received on the `HostTarget` input slot.
        received_permission_scope: PrincipalPermissionScope,
    },
    /// Planned store-root path-byte ceiling exceeds the selected member's declared maximum (`IC-05`, `ST-02`).
    PathByteLimitExceedsMemberMaximum {
        /// Selected platform-paths family member identifier.
        member: PlatformPathsIdentifier,
        /// Validated path-byte ceiling requested by the stage plan parameters.
        requested_limit: StoreRootPathByteLimit,
        /// Validated maximum path-byte ceiling supported by the member declaration.
        member_max_limit: StoreRootPathByteLimit,
    },
}

/// Direct two-arm acceptance return alias for [`super::accept_platform_paths`] with zero per-function return wrapper structs.
pub type PlatformPathsAcceptanceReturn =
    Result<PlatformPathsOutputForms, PlatformPathsCompositionRefusal>;

/// Trusted four-slot standalone acceptance function-pointer alias matching [`super::accept_platform_paths`].
pub type PlatformPathsAcceptanceFn = fn(
    &PlatformPathsAcceptanceDeps,
    PlatformPathsAcceptanceParams,
    PlatformPathsAcceptancePayload,
) -> PlatformPathsAcceptanceReturn;
