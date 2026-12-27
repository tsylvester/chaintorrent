//! Public constants, four-slot declaration parameter/payload types, and return/function aliases for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier,
    PlatformPathsMemberDeclaration, PrincipalPermissionScope,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::MacosPlatformPathsSettings;

/// Closed family-member identifier for the macOS Application Support, Caches, and Logs adapter (`SI-03`).
pub const MACOS_PLATFORM_PATHS_MEMBER: PlatformPathsIdentifier = PlatformPathsIdentifier::Macos;

/// POSIX absolute path syntax enforced across all six `ST-02` store roots on Darwin hosts (`SI-03`, `ST-02`).
pub const MACOS_PLATFORM_PATHS_SYNTAX: PathSyntaxKind = PathSyntaxKind::PosixAbsolute;

/// Closed holder-principal forms accepted by the macOS adapter across both `Base` EVM and post-quantum `Chain_PQ` principals (`SI-05`).
pub const MACOS_ACCEPTED_PRINCIPAL_FORMS: [PrincipalIdFormDescriptor; 2] = [
    PrincipalIdFormDescriptor::EvmBytes20,
    PrincipalIdFormDescriptor::ProtocolBytes64,
];

/// Supported macOS host CPU architectures covering both Intel (`x86_64`) and Apple Silicon (`aarch64`) targets (`SI-03`).
pub const MACOS_SUPPORTED_ARCHITECTURES: [HostArchitectureIdentifier; 2] = [
    HostArchitectureIdentifier::X86_64,
    HostArchitectureIdentifier::Aarch64,
];

/// Exclusive principal permission scopes supported by the macOS adapter covering ordinary-user and local-service installations (`SI-05`).
pub const MACOS_SUPPORTED_PERMISSION_SCOPES: [PrincipalPermissionScope; 2] = [
    PrincipalPermissionScope::HolderUserExclusive,
    PrincipalPermissionScope::ServicePrincipalExclusive,
];

/// All four non-`SagaRun` execution scopes admitted for read-only macOS platform-paths discovery.
pub const MACOS_ADMITTED_EXECUTION_SCOPES: [ExecutionIdempotencyScopeKind; 4] =
    ExecutionIdempotencyScopeKind::ALL;

/// Fieldless collaborator dependencies for [`super::declare_macos_platform_paths_member`] (static declaration construction invokes no injected port collaborator).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMacosPlatformPathsMemberDeps {}

/// Fieldless parameter slot for [`super::declare_macos_platform_paths_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMacosPlatformPathsMemberParams {}

/// Payload carrying admitted macOS platform-paths settings for [`super::declare_macos_platform_paths_member`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareMacosPlatformPathsMemberPayload {
    /// Pre-validated macOS platform-paths settings from [`crate::settings`].
    pub settings: MacosPlatformPathsSettings,
}

/// Infallible return alias for [`super::declare_macos_platform_paths_member`].
pub type DeclareMacosPlatformPathsMemberReturn = PlatformPathsMemberDeclaration;

/// Function pointer alias for [`super::declare_macos_platform_paths_member`].
pub type DeclareMacosPlatformPathsMemberFn = fn(
    &DeclareMacosPlatformPathsMemberDeps,
    DeclareMacosPlatformPathsMemberParams,
    DeclareMacosPlatformPathsMemberPayload,
) -> DeclareMacosPlatformPathsMemberReturn;
