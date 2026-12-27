//! Static Windows `PlatformPathsMemberDeclaration` (`PlatformPathsIdentifier::Windows`, `PathSyntaxKind::WindowsAbsolute`, `has_inner_family_selections == false`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`platform_paths_port::declaration`].
//!
//! This folder sits directly above [`crate::settings`] with zero Win32 handles, filesystem I/O, runtime tasks, or sibling adapter dependencies and produces the pre-fold static `PlatformPathsMemberDeclaration` for `adapter-platform-paths-windows`.
//! Separating static declaration assembly from `adapter-platform-paths-windows/adapter` lets composition roots collect declarations and run the pre-run DAG fold before querying Windows KnownFolders, while ensuring the declared path-byte ceiling and retryable transient failure classes match the admitted `WindowsPlatformPathsSettings` verbatim (`SI-03`, `SI-05`, `ST-02`).
//! Because `WindowsPlatformPathsSettings` already validates `StoreRootPathByteLimit` and `PlatformPathsCallBounds` during pre-fold settings admission and `platform-paths-port` declares zero inner family selections (`has_inner_family_selections == false`), declaration assembly delegates infallibly to `PlatformPathsMemberDeclaration::from_validated` with zero error type (rationale: avoids declaring an unreachable failure path).
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//!
//! Architectural surface and owned types (zero production `Default` implementations, deterministic `BTreeSet` collections, and zero OS, Win32, runtime, or vendor types on the public surface):
//! - Static Windows member-declaration constants over [`platform_paths_port::declaration`], [`boundary_wrappers::idempotency_primitives`], and [`protocol_products::deployment_identity`]:
//!   - `WINDOWS_PLATFORM_PATHS_MEMBER: PlatformPathsIdentifier = PlatformPathsIdentifier::Windows` — fixed `platform-paths-port` family member identifier (`SI-03`).
//!   - `WINDOWS_PLATFORM_PATHS_PATH_SYNTAX: PathSyntaxKind = PathSyntaxKind::WindowsAbsolute` — fixed Windows drive-letter absolute path syntax (`SI-03`, `ST-02`).
//!   - `WINDOWS_PLATFORM_PATHS_IRREVERSIBILITY_MODE: PlatformPathsIrreversibilityMode = PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly` — read-only non-irreversible posture with zero `reconcile` surface (`SI-03`).
//!   - `WINDOWS_PLATFORM_PATHS_CRASH_REPETITION_SAFE: bool = true`, `WINDOWS_PLATFORM_PATHS_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true`, `WINDOWS_PLATFORM_PATHS_CAN_REFUSE_AFTER_OWN_EFFECT: bool = false`, and `WINDOWS_PLATFORM_PATHS_HAS_INNER_FAMILY_SELECTIONS: bool = false` — leaf OS-boundary read-only discovery posture that can refuse after plan admission on host Win32 lookup or ceiling failures without ever mutating external state or invoking inner families (`SI-03`, `SI-05`, `ST-02`).
//!   - `WINDOWS_PLATFORM_PATHS_ACCEPTED_PRINCIPAL_FORMS: [PrincipalIdFormDescriptor; 2] = PrincipalIdFormDescriptor::ALL` — admits both `PrincipalIdFormDescriptor::EvmBytes20` (`Base` EVM) and `PrincipalIdFormDescriptor::ProtocolBytes64` (first-party `Chain_PQ`) from [`protocol_products::deployment_identity`] (`SI-05`).
//!   - `WINDOWS_PLATFORM_PATHS_SUPPORTED_ARCHITECTURES: [HostArchitectureIdentifier; 2] = HostArchitectureIdentifier::ALL` — supports both `HostArchitectureIdentifier::X86_64` and `HostArchitectureIdentifier::Aarch64` Windows hosts (`SI-03`; rationale: Windows KnownFolders resolution is architecture-neutral across supported 64-bit Windows targets).
//!   - `WINDOWS_PLATFORM_PATHS_SUPPORTED_PERMISSION_SCOPES: [PrincipalPermissionScope; 2] = PrincipalPermissionScope::ALL` — supports both `PrincipalPermissionScope::HolderUserExclusive` (`LocalAppData`) and `PrincipalPermissionScope::ServicePrincipalExclusive` (`ProgramData`) while keeping shared or world-readable scopes unrepresentable (`SI-05`).
//!   - `WINDOWS_PLATFORM_PATHS_REQUIRED_SLOT_RELATIONS: [PlatformPathsSlotRelation; 4] = PlatformPathsSlotRelation::ALL` — requires all four cross-slot invariants (`HostTargetPathSyntaxMatchesMember`, `HostArchitectureSupportedByMember`, `PermissionScopeEnforcedAcrossAllSixRoots`, `AllSixStoreRootsDistinctAndNonCoincident`) across all `ST02_STORE_ROOT_COUNT` (`6`) repointable store roots (`SI-03`, `SI-05`, `ST-02`).
//!   - `WINDOWS_PLATFORM_PATHS_ADMITTED_EXECUTION_SCOPES: [ExecutionIdempotencyScopeKind; 4] = ExecutionIdempotencyScopeKind::ALL` — admits all four non-`SagaRun` execution scopes (`StageExecution`, `InnerFamilyCall`, `SagaCompensation`, `SagaFinalizer`) from [`boundary_wrappers::idempotency_primitives`] (`SI-03`).
//! - Standalone four-slot declaration-builder function surface (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default`):
//!   - `WindowsPlatformPathsDeclarationDeps {}` (`Copy`) — fieldless collaborator handle; pre-fold static declaration assembly invokes zero runtime or OS ports.
//!   - `WindowsPlatformPathsDeclarationParams {}` (`Copy`) — fieldless parameter struct; all static member identity, syntax, architecture, permission-scope, slot-relation, execution-scope, and read-only posture declarations are fixed constants.
//!   - `WindowsPlatformPathsDeclarationPayload { pub settings: WindowsPlatformPathsSettings }` — carries the admitted [`crate::settings`] value supplying `path_byte_limit` and `call_bounds().retryable_transient_failures()`.
//!   - `WindowsPlatformPathsDeclarationReturn = PlatformPathsMemberDeclaration` — infallible validated `PlatformPathsMemberDeclaration` from [`platform_paths_port::declaration`].
//!   - `WindowsPlatformPathsDeclarationFn = fn(&WindowsPlatformPathsDeclarationDeps, WindowsPlatformPathsDeclarationParams, WindowsPlatformPathsDeclarationPayload) -> WindowsPlatformPathsDeclarationReturn`.
//!   - `pub fn windows_platform_paths_member_declaration(deps: &WindowsPlatformPathsDeclarationDeps, params: WindowsPlatformPathsDeclarationParams, payload: WindowsPlatformPathsDeclarationPayload) -> WindowsPlatformPathsDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Fieldless slot builders `build_windows_platform_paths_declaration_deps` and `build_windows_platform_paths_declaration_params`, owned-object `#[derive(Default)]` `WindowsPlatformPathsDeclarationPayloadOverrides` and `build_windows_platform_paths_declaration_payload`, and `build_windows_platform_paths_member_declaration` constructing a validated default Windows `PlatformPathsMemberDeclaration` from default admitted `WindowsPlatformPathsSettings`.
//!   - `mock_windows_platform_paths_member_declaration` conforming to `WindowsPlatformPathsDeclarationFn` without configuration wrappers or call recording.
//!
//! Branches (`windows_platform_paths_member_declaration(deps: &WindowsPlatformPathsDeclarationDeps, params: WindowsPlatformPathsDeclarationParams, payload: WindowsPlatformPathsDeclarationPayload) -> WindowsPlatformPathsDeclarationReturn`):
//! - `BRANCH-WINDOWS-DECL-NO-RETRIES`: Condition: `payload.settings.call_bounds().max_retry_attempts() == 0` (so `payload.settings.call_bounds().retryable_transient_failures()` is empty).
//!   Decision: copies `payload.settings.path_byte_limit()` and the empty `retryable_transient_failures` set alongside `WINDOWS_PLATFORM_PATHS_MEMBER`, `WINDOWS_PLATFORM_PATHS_PATH_SYNTAX`, `WINDOWS_PLATFORM_PATHS_ACCEPTED_PRINCIPAL_FORMS`, `WINDOWS_PLATFORM_PATHS_SUPPORTED_ARCHITECTURES`, `WINDOWS_PLATFORM_PATHS_SUPPORTED_PERMISSION_SCOPES`, and `WINDOWS_PLATFORM_PATHS_ADMITTED_EXECUTION_SCOPES` into `ValidatedPlatformPathsMemberDeclarationParams` and delegates infallibly to `PlatformPathsMemberDeclaration::from_validated` (which populates `PlatformPathsSlotRelation::ALL`, `NonIrreversibleReadOnly`, `crash_repetition_safe = true`, `can_raise_post_admission_refusal = true`, `can_refuse_after_own_effect = false`, and `has_inner_family_selections = false`) (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `WindowsPlatformPathsSettings::path_byte_limit`, `WindowsPlatformPathsSettings::call_bounds`, `PlatformPathsCallBounds::retryable_transient_failures`, and `PlatformPathsMemberDeclaration::from_validated`.
//!   Outcome: returns `PlatformPathsMemberDeclaration` for `PlatformPathsIdentifier::Windows` with `PathSyntaxKind::WindowsAbsolute`, `max_supported_path_bytes() == payload.settings.path_byte_limit()`, `has_inner_family_selections() == false`, and empty `retryable_transient_failures()`.
//! - `BRANCH-WINDOWS-DECL-WITH-RETRIES`: Condition: `payload.settings.call_bounds().max_retry_attempts() >= 1` (so `payload.settings.call_bounds().retryable_transient_failures()` is a non-empty subset of `PlatformPathsTransientFailureClass::ALL`).
//!   Decision: copies `payload.settings.path_byte_limit()` and `payload.settings.call_bounds().retryable_transient_failures()` verbatim alongside the fixed Windows member-declaration constants into `ValidatedPlatformPathsMemberDeclarationParams` and delegates infallibly to `PlatformPathsMemberDeclaration::from_validated` (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `WindowsPlatformPathsSettings::path_byte_limit`, `WindowsPlatformPathsSettings::call_bounds`, `PlatformPathsCallBounds::retryable_transient_failures`, and `PlatformPathsMemberDeclaration::from_validated`.
//!   Outcome: returns `PlatformPathsMemberDeclaration` for `PlatformPathsIdentifier::Windows` with `PathSyntaxKind::WindowsAbsolute`, `max_supported_path_bytes() == payload.settings.path_byte_limit()`, `has_inner_family_selections() == false`, and `retryable_transient_failures()` equal to `payload.settings.call_bounds().retryable_transient_failures()`.

mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use platform_paths_port::declaration::{
    PlatformPathsMemberDeclaration, ValidatedPlatformPathsMemberDeclarationParams,
};

/// Assembles the static Windows [`PlatformPathsMemberDeclaration`] infallibly from admitted [`crate::settings::WindowsPlatformPathsSettings`] (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-WINDOWS-DECL-NO-RETRIES
/// // Contract: zero-retry admitted WindowsPlatformPathsSettings produces a WindowsAbsolute PlatformPathsMemberDeclaration with matching path_byte_limit, empty retryable_transient_failures, and has_inner_family_selections == false.
/// // Arrange: admitted WindowsPlatformPathsSettings with max_path_bytes = 260 and max_retry_attempts = 0.
/// // Act: call windows_platform_paths_member_declaration.
/// // Assert: member is Windows, path_syntax is WindowsAbsolute, max_supported_path_bytes_u16 is 260, retryable_transient_failures is empty, and has_inner_family_selections is false.
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use adapter_platform_paths_windows::declaration::{
///     WindowsPlatformPathsDeclarationDeps, WindowsPlatformPathsDeclarationParams,
///     WindowsPlatformPathsDeclarationPayload, windows_platform_paths_member_declaration,
/// };
/// use adapter_platform_paths_windows::settings::{
///     WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsPlatformPathsSettings,
///     WindowsPlatformPathsSettingsConstructorParams, WindowsPlatformPathsSettingsError,
/// };
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier,
/// };
///
/// // Arrange
/// let settings = WindowsPlatformPathsSettings::try_new(
///     WindowsPlatformPathsSettingsConstructorParams {
///         schema_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
///         max_path_bytes: 260,
///         call_bounds: PlatformPathsCallBoundsConstructorParams {
///             deadline_millis: 1_000,
///             max_retry_attempts: 0,
///             retry_base_backoff_millis: 0,
///             retryable_transient_failures: BTreeSet::new(),
///         },
///         store_root_overrides: BTreeMap::new(),
///     },
/// )?;
/// let deps = WindowsPlatformPathsDeclarationDeps {};
/// let params = WindowsPlatformPathsDeclarationParams {};
/// let payload = WindowsPlatformPathsDeclarationPayload { settings };
///
/// // Act
/// let declaration = windows_platform_paths_member_declaration(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.member(), PlatformPathsIdentifier::Windows);
/// assert_eq!(declaration.path_syntax(), PathSyntaxKind::WindowsAbsolute);
/// assert_eq!(declaration.max_supported_path_bytes_u16(), 260);
/// assert!(declaration.retryable_transient_failures().is_empty());
/// assert!(!declaration.has_inner_family_selections());
/// Ok::<(), WindowsPlatformPathsSettingsError>(())
/// ```
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-WINDOWS-DECL-WITH-RETRIES
/// // Contract: retry-enabled admitted WindowsPlatformPathsSettings produces a WindowsAbsolute PlatformPathsMemberDeclaration preserving path_byte_limit and retryable_transient_failures verbatim.
/// // Arrange: admitted WindowsPlatformPathsSettings with max_path_bytes = 1_024, max_retry_attempts = 2, and retryable_transient_failures = {OsEnvironmentLookupBusy}.
/// // Act: call windows_platform_paths_member_declaration.
/// // Assert: member is Windows, path_syntax is WindowsAbsolute, max_supported_path_bytes_u16 is 1_024, retryable_transient_failures equals {OsEnvironmentLookupBusy}, and has_inner_family_selections is false.
/// use std::collections::{BTreeMap, BTreeSet};
///
/// use adapter_platform_paths_windows::declaration::{
///     WindowsPlatformPathsDeclarationDeps, WindowsPlatformPathsDeclarationParams,
///     WindowsPlatformPathsDeclarationPayload, windows_platform_paths_member_declaration,
/// };
/// use adapter_platform_paths_windows::settings::{
///     WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION, WindowsPlatformPathsSettings,
///     WindowsPlatformPathsSettingsConstructorParams, WindowsPlatformPathsSettingsError,
/// };
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsCallBoundsConstructorParams, PlatformPathsIdentifier,
///     PlatformPathsTransientFailureClass,
/// };
///
/// // Arrange
/// let expected_failures =
///     BTreeSet::from([PlatformPathsTransientFailureClass::OsEnvironmentLookupBusy]);
/// let settings = WindowsPlatformPathsSettings::try_new(
///     WindowsPlatformPathsSettingsConstructorParams {
///         schema_version: WINDOWS_PLATFORM_PATHS_SETTINGS_SCHEMA_VERSION,
///         max_path_bytes: 1_024,
///         call_bounds: PlatformPathsCallBoundsConstructorParams {
///             deadline_millis: 2_000,
///             max_retry_attempts: 2,
///             retry_base_backoff_millis: 50,
///             retryable_transient_failures: expected_failures.clone(),
///         },
///         store_root_overrides: BTreeMap::new(),
///     },
/// )?;
/// let deps = WindowsPlatformPathsDeclarationDeps {};
/// let params = WindowsPlatformPathsDeclarationParams {};
/// let payload = WindowsPlatformPathsDeclarationPayload { settings };
///
/// // Act
/// let declaration = windows_platform_paths_member_declaration(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.member(), PlatformPathsIdentifier::Windows);
/// assert_eq!(declaration.path_syntax(), PathSyntaxKind::WindowsAbsolute);
/// assert_eq!(declaration.max_supported_path_bytes_u16(), 1_024);
/// assert_eq!(declaration.retryable_transient_failures(), &expected_failures);
/// assert!(!declaration.has_inner_family_selections());
/// Ok::<(), WindowsPlatformPathsSettingsError>(())
/// ```
#[must_use]
pub fn windows_platform_paths_member_declaration(
    deps: &WindowsPlatformPathsDeclarationDeps,
    params: WindowsPlatformPathsDeclarationParams,
    payload: WindowsPlatformPathsDeclarationPayload,
) -> WindowsPlatformPathsDeclarationReturn {
    let _ = (deps, params);
    let [primary_principal_form, rest_principal_forms @ ..] =
        WINDOWS_PLATFORM_PATHS_ACCEPTED_PRINCIPAL_FORMS;
    let [primary_architecture, rest_architectures @ ..] =
        WINDOWS_PLATFORM_PATHS_SUPPORTED_ARCHITECTURES;
    let [primary_permission_scope, rest_permission_scopes @ ..] =
        WINDOWS_PLATFORM_PATHS_SUPPORTED_PERMISSION_SCOPES;
    let [primary_execution_scope, rest_execution_scopes @ ..] =
        WINDOWS_PLATFORM_PATHS_ADMITTED_EXECUTION_SCOPES;

    PlatformPathsMemberDeclaration::from_validated(ValidatedPlatformPathsMemberDeclarationParams {
        member: WINDOWS_PLATFORM_PATHS_MEMBER,
        path_syntax: WINDOWS_PLATFORM_PATHS_PATH_SYNTAX,
        primary_principal_form,
        additional_principal_forms: rest_principal_forms.into_iter().collect(),
        primary_architecture,
        additional_architectures: rest_architectures.into_iter().collect(),
        primary_permission_scope,
        additional_permission_scopes: rest_permission_scopes.into_iter().collect(),
        max_supported_path_bytes: payload.settings.path_byte_limit(),
        primary_execution_scope,
        additional_execution_scopes: rest_execution_scopes.into_iter().collect(),
        retryable_transient_failures: payload
            .settings
            .call_bounds()
            .retryable_transient_failures()
            .clone(),
    })
}
