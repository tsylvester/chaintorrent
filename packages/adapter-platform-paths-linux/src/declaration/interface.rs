//! Public interface surface for [`super`] defining static Linux platform-paths capability constants, four-slot declaration parameter structs, and function signature aliases.

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier,
    PlatformPathsIrreversibilityMode, PlatformPathsMemberDeclaration, PlatformPathsSlotRelation,
    PrincipalPermissionScope,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::LinuxPlatformPathsSettings;

/// Fixed [`PlatformPathsIdentifier`] for the Linux platform-paths adapter (`"linux"`, wire code `1_u8`, `SI-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-CLOSED-SET-ORDER
/// // Contract: Every static Linux closed-set capability slice matches BTreeSet iteration order alongside the fixed scalar Linux declaration constants.
/// // Arrange: all five static Linux closed-set slices collected into BTreeSet values alongside the seven scalar Linux declaration constants.
/// // Act: drain each BTreeSet into a Vec in derived Ord order.
/// // Assert: every scalar constant equals its declared Linux value and every BTreeSet iteration matches its static slice identically.
/// use std::collections::BTreeSet;
///
/// use adapter_platform_paths_linux::declaration::{
///     LINUX_ACCEPTED_PRINCIPAL_FORMS, LINUX_ADMITTED_EXECUTION_SCOPES,
///     LINUX_CAN_RAISE_POST_ADMISSION_REFUSAL, LINUX_CAN_REFUSE_AFTER_OWN_EFFECT,
///     LINUX_CRASH_REPETITION_SAFE, LINUX_HAS_INNER_FAMILY_SELECTIONS,
///     LINUX_IRREVERSIBILITY_MODE, LINUX_PATH_SYNTAX, LINUX_PLATFORM_PATHS_IDENTIFIER,
///     LINUX_REQUIRED_SLOT_RELATIONS, LINUX_SUPPORTED_ARCHITECTURES,
///     LINUX_SUPPORTED_PERMISSION_SCOPES,
/// };
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsIrreversibilityMode,
/// };
///
/// // Arrange
/// let principal_set: BTreeSet<_> = LINUX_ACCEPTED_PRINCIPAL_FORMS.into_iter().collect();
/// let arch_set: BTreeSet<_> = LINUX_SUPPORTED_ARCHITECTURES.into_iter().collect();
/// let scope_set: BTreeSet<_> = LINUX_SUPPORTED_PERMISSION_SCOPES.into_iter().collect();
/// let relation_set: BTreeSet<_> = LINUX_REQUIRED_SLOT_RELATIONS.into_iter().collect();
/// let exec_set: BTreeSet<_> = LINUX_ADMITTED_EXECUTION_SCOPES.into_iter().collect();
///
/// // Act
/// let principal_vec: Vec<_> = principal_set.into_iter().collect();
/// let arch_vec: Vec<_> = arch_set.into_iter().collect();
/// let scope_vec: Vec<_> = scope_set.into_iter().collect();
/// let relation_vec: Vec<_> = relation_set.into_iter().collect();
/// let exec_vec: Vec<_> = exec_set.into_iter().collect();
///
/// // Assert
/// assert_eq!(LINUX_PLATFORM_PATHS_IDENTIFIER, PlatformPathsIdentifier::Linux);
/// assert_eq!(LINUX_PATH_SYNTAX, PathSyntaxKind::PosixAbsolute);
/// assert_eq!(
///     LINUX_IRREVERSIBILITY_MODE,
///     PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
/// );
/// assert!(LINUX_CRASH_REPETITION_SAFE);
/// assert!(LINUX_CAN_RAISE_POST_ADMISSION_REFUSAL);
/// assert!(!LINUX_CAN_REFUSE_AFTER_OWN_EFFECT);
/// assert!(!LINUX_HAS_INNER_FAMILY_SELECTIONS);
/// assert_eq!(principal_vec.as_slice(), &LINUX_ACCEPTED_PRINCIPAL_FORMS);
/// assert_eq!(arch_vec.as_slice(), &LINUX_SUPPORTED_ARCHITECTURES);
/// assert_eq!(scope_vec.as_slice(), &LINUX_SUPPORTED_PERMISSION_SCOPES);
/// assert_eq!(relation_vec.as_slice(), &LINUX_REQUIRED_SLOT_RELATIONS);
/// assert_eq!(exec_vec.as_slice(), &LINUX_ADMITTED_EXECUTION_SCOPES);
/// ```
pub const LINUX_PLATFORM_PATHS_IDENTIFIER: PlatformPathsIdentifier = PlatformPathsIdentifier::Linux;

/// Fixed [`PathSyntaxKind`] enforcing canonical POSIX absolute store roots on Linux (`SI-03`, `ST-02`).
pub const LINUX_PATH_SYNTAX: PathSyntaxKind = PathSyntaxKind::PosixAbsolute;

/// Fixed [`PlatformPathsIrreversibilityMode`] for the read-only Linux platform-paths adapter.
pub const LINUX_IRREVERSIBILITY_MODE: PlatformPathsIrreversibilityMode =
    PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly;

/// Fixed read-only crash-repetition safety invariant (`true`).
pub const LINUX_CRASH_REPETITION_SAFE: bool = true;

/// Fixed post-admission refusal capability invariant (`true`).
pub const LINUX_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true;

/// Fixed post-effect refusal impossibility invariant (`false`; read-only adapter).
pub const LINUX_CAN_REFUSE_AFTER_OWN_EFFECT: bool = false;

/// Fixed leaf-adapter inner-family selection absence invariant (`false`).
pub const LINUX_HAS_INNER_FAMILY_SELECTIONS: bool = false;

/// Fixed closed set of principal identity forms accepted by the Linux adapter in strictly ascending `Ord` and `wire_code` order (`SI-05`).
pub const LINUX_ACCEPTED_PRINCIPAL_FORMS: [PrincipalIdFormDescriptor; 2] =
    PrincipalIdFormDescriptor::ALL;

/// Fixed closed set of host CPU architectures supported by the Linux adapter in strictly ascending `Ord` and `wire_code` order (`SI-03`).
pub const LINUX_SUPPORTED_ARCHITECTURES: [HostArchitectureIdentifier; 2] =
    HostArchitectureIdentifier::ALL;

/// Fixed closed set of principal-exclusive permission scopes enforced by the Linux adapter in strictly ascending `Ord` and `wire_code` order (`SI-05`).
pub const LINUX_SUPPORTED_PERMISSION_SCOPES: [PrincipalPermissionScope; 2] =
    PrincipalPermissionScope::ALL;

/// Fixed closed set of cross-slot invariants enforced by the Linux adapter in strictly ascending `Ord` and `wire_code` order (`SI-03`, `SI-05`, `ST-02`).
pub const LINUX_REQUIRED_SLOT_RELATIONS: [PlatformPathsSlotRelation; 4] =
    PlatformPathsSlotRelation::ALL;

/// Fixed closed set of non-`SagaRun` execution scopes admitted by the Linux adapter in strictly ascending `Ord` order.
pub const LINUX_ADMITTED_EXECUTION_SCOPES: [ExecutionIdempotencyScopeKind; 4] =
    ExecutionIdempotencyScopeKind::ALL;

/// Dependency slot for [`super::declare_linux_platform_paths_member`] (fieldless; pure pre-fold projection calls zero external or OS ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsDeclarationDeps {}

/// Parameter slot for [`super::declare_linux_platform_paths_member`] (fieldless; static Linux capability constants are fixed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsDeclarationParams {}

/// Payload slot for [`super::declare_linux_platform_paths_member`] borrowing already-validated pre-fold settings from [`crate::settings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinuxPlatformPathsDeclarationPayload<'a> {
    /// Already-admitted Linux platform-paths settings supplying path-byte ceiling and retryable transient failure classes.
    pub settings: &'a LinuxPlatformPathsSettings,
}

/// Direct infallible return type for [`super::declare_linux_platform_paths_member`].
pub type LinuxPlatformPathsDeclarationReturn = PlatformPathsMemberDeclaration;

/// Four-slot standalone pre-fold member declaration function signature for [`super::declare_linux_platform_paths_member`].
pub type DeclareLinuxPlatformPathsMemberFn = fn(
    &LinuxPlatformPathsDeclarationDeps,
    LinuxPlatformPathsDeclarationParams,
    LinuxPlatformPathsDeclarationPayload<'_>,
) -> LinuxPlatformPathsDeclarationReturn;
