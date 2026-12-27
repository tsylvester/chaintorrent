//! Public interface surface for [`super`]: static Windows member-declaration constants and four-slot declaration-builder types.

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier,
    PlatformPathsIrreversibilityMode, PlatformPathsMemberDeclaration, PlatformPathsSlotRelation,
    PrincipalPermissionScope,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::WindowsPlatformPathsSettings;

/// Fixed `platform-paths-port` family member identifier for the Windows adapter (`SI-03`).
pub const WINDOWS_PLATFORM_PATHS_MEMBER: PlatformPathsIdentifier = PlatformPathsIdentifier::Windows;

/// Fixed Windows drive-letter absolute path syntax produced by this adapter (`SI-03`, `ST-02`).
pub const WINDOWS_PLATFORM_PATHS_PATH_SYNTAX: PathSyntaxKind = PathSyntaxKind::WindowsAbsolute;

/// Read-only non-irreversible posture with zero `reconcile` surface (`SI-03`).
pub const WINDOWS_PLATFORM_PATHS_IRREVERSIBILITY_MODE: PlatformPathsIrreversibilityMode =
    PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly;

/// Leaf read-only discovery is safe under crash repetition (`SI-03`, `SI-05`, `ST-02`).
pub const WINDOWS_PLATFORM_PATHS_CRASH_REPETITION_SAFE: bool = true;

/// Host Win32 lookup or path-byte ceiling failures may refuse after plan admission (`SI-03`, `SI-05`, `ST-02`).
pub const WINDOWS_PLATFORM_PATHS_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true;

/// Read-only host discovery never mutates external state or refuses after its own effect (`SI-03`, `SI-05`, `ST-02`).
pub const WINDOWS_PLATFORM_PATHS_CAN_REFUSE_AFTER_OWN_EFFECT: bool = false;

/// Leaf OS-boundary adapter declares zero inner family selections (`SI-03`, `SI-05`, `ST-02`).
pub const WINDOWS_PLATFORM_PATHS_HAS_INNER_FAMILY_SELECTIONS: bool = false;

/// Accepted holder principal identifier forms (`EvmBytes20` and `ProtocolBytes64`) (`SI-05`).
pub const WINDOWS_PLATFORM_PATHS_ACCEPTED_PRINCIPAL_FORMS: [PrincipalIdFormDescriptor; 2] =
    PrincipalIdFormDescriptor::ALL;

/// Supported 64-bit Windows host CPU architectures (`X86_64` and `Aarch64`) (`SI-03`).
pub const WINDOWS_PLATFORM_PATHS_SUPPORTED_ARCHITECTURES: [HostArchitectureIdentifier; 2] =
    HostArchitectureIdentifier::ALL;

/// Supported principal-exclusive Windows permission scopes (`HolderUserExclusive` and `ServicePrincipalExclusive`) (`SI-05`).
pub const WINDOWS_PLATFORM_PATHS_SUPPORTED_PERMISSION_SCOPES: [PrincipalPermissionScope; 2] =
    PrincipalPermissionScope::ALL;

/// Required cross-slot invariants enforced across all six `ST-02` repointable store roots (`SI-03`, `SI-05`, `ST-02`).
pub const WINDOWS_PLATFORM_PATHS_REQUIRED_SLOT_RELATIONS: [PlatformPathsSlotRelation; 4] =
    PlatformPathsSlotRelation::ALL;

/// Admitted non-`SagaRun` execution idempotency scopes (`SI-03`).
pub const WINDOWS_PLATFORM_PATHS_ADMITTED_EXECUTION_SCOPES: [ExecutionIdempotencyScopeKind; 4] =
    ExecutionIdempotencyScopeKind::ALL;

/// Fieldless collaborator handle for [`super::windows_platform_paths_member_declaration`]; static declaration assembly invokes zero runtime or OS ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsPlatformPathsDeclarationDeps {}

/// Fieldless trusted parameter slot for [`super::windows_platform_paths_member_declaration`]; all static Windows declaration properties are fixed constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsPlatformPathsDeclarationParams {}

/// Payload slot for [`super::windows_platform_paths_member_declaration`] carrying admitted [`WindowsPlatformPathsSettings`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowsPlatformPathsDeclarationPayload {
    /// Admitted Windows settings supplying `path_byte_limit` and `call_bounds().retryable_transient_failures()`.
    pub settings: WindowsPlatformPathsSettings,
}

/// Infallible validated return type for [`super::windows_platform_paths_member_declaration`].
pub type WindowsPlatformPathsDeclarationReturn = PlatformPathsMemberDeclaration;

/// Four-slot standalone function signature for [`super::windows_platform_paths_member_declaration`].
pub type WindowsPlatformPathsDeclarationFn = fn(
    &WindowsPlatformPathsDeclarationDeps,
    WindowsPlatformPathsDeclarationParams,
    WindowsPlatformPathsDeclarationPayload,
) -> WindowsPlatformPathsDeclarationReturn;
