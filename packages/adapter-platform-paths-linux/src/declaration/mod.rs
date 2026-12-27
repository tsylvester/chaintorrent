//! Static `PlatformPathsMemberDeclaration` builder for `adapter-platform-paths-linux` (`PlatformPathsIdentifier::Linux`, `PathSyntaxKind::PosixAbsolute`, `PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly`, and `has_inner_family_selections == false`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`platform_paths_port::declaration`].
//!
//! This pre-fold adapter folder sits directly above [`crate::settings`] with zero OS environment lookups, zero filesystem or runtime dependencies, zero production `Default` implementations, and zero edges to sibling concretes, sibling adapters, or inner family ports.
//! It projects an already-admitted [`crate::settings`] `LinuxPlatformPathsSettings` value into a validated `PlatformPathsMemberDeclaration` from [`platform_paths_port::declaration`] ahead of the composition-root DAG fold (`SI-03`, `SI-05`, `ST-02`).
//! The resulting declaration binds `PlatformPathsIdentifier::Linux`, `PathSyntaxKind::PosixAbsolute`, all supported host architectures (`X86_64`, `Aarch64`), both principal-exclusive permission scopes (`HolderUserExclusive`, `ServicePrincipalExclusive`), both principal identity forms (`EvmBytes20`, `ProtocolBytes64`) from [`protocol_products::deployment_identity`], all non-`SagaRun` execution scopes (`ExecutionIdempotencyScopeKind::ALL`) from [`boundary_wrappers::idempotency_primitives`], all four `PlatformPathsSlotRelation::ALL` invariants, and the admitted `StoreRootPathByteLimit` and `retryable_transient_failures` from `LinuxPlatformPathsSettings`.
//!
//! Cross-references:
//! - [`crate::settings`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`protocol_products::deployment_identity`]
//! - [`platform_paths_port::declaration`]
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, deterministic `BTreeSet` collections, and zero OS or vendor types on the public surface):
//! - Fixed Linux platform-paths member-declaration constants aligned with [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`platform_paths_port::declaration`]:
//!   - `LINUX_PLATFORM_PATHS_IDENTIFIER: PlatformPathsIdentifier = PlatformPathsIdentifier::Linux` (`"linux"`, wire code `1_u8`, `SI-03`).
//!   - `LINUX_PATH_SYNTAX: PathSyntaxKind = PathSyntaxKind::PosixAbsolute` (`"posix_absolute"`, wire code `1_u8`, enforcing canonical POSIX absolute store roots on Linux, `SI-03`, `ST-02`).
//!   - `LINUX_IRREVERSIBILITY_MODE: PlatformPathsIrreversibilityMode = PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly` (`"non_irreversible_read_only"`, wire code `1_u8`), paired with `LINUX_CRASH_REPETITION_SAFE: bool = true`, `LINUX_CAN_RAISE_POST_ADMISSION_REFUSAL: bool = true`, `LINUX_CAN_REFUSE_AFTER_OWN_EFFECT: bool = false`, and `LINUX_HAS_INNER_FAMILY_SELECTIONS: bool = false` (leaf read-only host-boundary adapter with zero `reconcile` surface and zero inner family calls).
//!   - `LINUX_ACCEPTED_PRINCIPAL_FORMS: [PrincipalIdFormDescriptor; 2] = PrincipalIdFormDescriptor::ALL` (`EvmBytes20`, `ProtocolBytes64` in strictly ascending `Ord` and `wire_code` order `1_u8..=2_u8` from [`protocol_products::deployment_identity`], `SI-05`).
//!   - `LINUX_SUPPORTED_ARCHITECTURES: [HostArchitectureIdentifier; 2] = HostArchitectureIdentifier::ALL` (`X86_64`, `Aarch64` in strictly ascending `Ord` and `wire_code` order `1_u8..=2_u8`, `SI-03`).
//!   - `LINUX_SUPPORTED_PERMISSION_SCOPES: [PrincipalPermissionScope; 2] = PrincipalPermissionScope::ALL` (`HolderUserExclusive`, `ServicePrincipalExclusive` in strictly ascending `Ord` and `wire_code` order `1_u8..=2_u8`, restricting every Linux store root to exclusive principal ownership, `SI-05`).
//!   - `LINUX_REQUIRED_SLOT_RELATIONS: [PlatformPathsSlotRelation; 4] = PlatformPathsSlotRelation::ALL` (`HostTargetPathSyntaxMatchesMember`, `HostArchitectureSupportedByMember`, `PermissionScopeEnforcedAcrossAllSixRoots`, `AllSixStoreRootsDistinctAndNonCoincident` in strictly ascending `Ord` and `wire_code` order `1_u8..=4_u8`, enforcing cross-slot syntax, architecture, permission-scope, and six-root non-coincidence invariants across `SI-03`, `SI-05`, and `ST-02`).
//!   - `LINUX_ADMITTED_EXECUTION_SCOPES: [ExecutionIdempotencyScopeKind; 4] = ExecutionIdempotencyScopeKind::ALL` (`StageExecution`, `InnerFamilyCall`, `SagaCompensation`, `SagaFinalizer` in strictly ascending derived `Ord` order from [`boundary_wrappers::idempotency_primitives`]).
//! - Standalone four-slot pre-fold member declaration function and slot structs (zero production `Default` implementations):
//!   - `LinuxPlatformPathsDeclarationDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless because static member declaration is pure pre-fold projection with zero external or OS ports).
//!   - `LinuxPlatformPathsDeclarationParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; fieldless because every static Linux capability constant is fixed and the admitted path-byte ceiling and retryable transient failure classes arrive in the validated `LinuxPlatformPathsSettings` payload).
//!   - `LinuxPlatformPathsDeclarationPayload<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub settings: &'a LinuxPlatformPathsSettings`) borrowing the validated pre-fold settings from [`crate::settings`].
//!   - `LinuxPlatformPathsDeclarationReturn = PlatformPathsMemberDeclaration` and `DeclareLinuxPlatformPathsMemberFn = fn(&LinuxPlatformPathsDeclarationDeps, LinuxPlatformPathsDeclarationParams, LinuxPlatformPathsDeclarationPayload<'_>) -> LinuxPlatformPathsDeclarationReturn`.
//!   - `declare_linux_platform_paths_member(deps: &LinuxPlatformPathsDeclarationDeps, params: LinuxPlatformPathsDeclarationParams, payload: LinuxPlatformPathsDeclarationPayload<'_>) -> LinuxPlatformPathsDeclarationReturn`:
//!     - Projects `payload.settings` infallibly through `PlatformPathsMemberDeclaration::from_validated(ValidatedPlatformPathsMemberDeclarationParams { ... })` from [`platform_paths_port::declaration`].
//!     - Rationale for infallible `PlatformPathsMemberDeclaration::from_validated` returning `PlatformPathsMemberDeclaration` directly: [`crate::settings`] already validates `StoreRootPathByteLimit` and `PlatformPathsCallBounds` ahead of declaration assembly, `ValidatedPlatformPathsMemberDeclarationParams` requires primary items for every non-empty capability set and populates `PlatformPathsSlotRelation::ALL`, `NonIrreversibleReadOnly`, and leaf-adapter boolean invariants by construction, and `has_inner_family_selections == false` admits zero inner family declarations, leaving zero reachable refusal paths and zero panics.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for `LinuxPlatformPathsDeclarationDeps` (`LinuxPlatformPathsDeclarationDepsOverrides`, `build_linux_platform_paths_declaration_deps`), `LinuxPlatformPathsDeclarationParams` (`LinuxPlatformPathsDeclarationParamsOverrides`, `build_linux_platform_paths_declaration_params`), `LinuxPlatformPathsDeclarationPayload` (`LinuxPlatformPathsDeclarationPayloadOverrides`, `build_linux_platform_paths_declaration_payload` taking handed borrow `settings: &'a LinuxPlatformPathsSettings` ahead of `overrides`), and `build_linux_platform_paths_member_declaration` (constructing a valid `PlatformPathsMemberDeclaration` from `build_linux_platform_paths_settings` in [`crate::settings`]).
//!   - Standalone function mock `mock_declare_linux_platform_paths_member` conforming to `DeclareLinuxPlatformPathsMemberFn` without configuration wrappers or call recording.
//!
//! Branches (closed-set static slice ordering):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `LINUX_ACCEPTED_PRINCIPAL_FORMS`, `LINUX_SUPPORTED_ARCHITECTURES`, `LINUX_SUPPORTED_PERMISSION_SCOPES`, `LINUX_REQUIRED_SLOT_RELATIONS`, and `LINUX_ADMITTED_EXECUTION_SCOPES` are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: every static slice is ordered strictly ascending under derived `Ord`, matching ascending nonzero `wire_code` on wire-coded identifiers (`LINUX_ACCEPTED_PRINCIPAL_FORMS`, `LINUX_SUPPORTED_ARCHITECTURES`, `LINUX_SUPPORTED_PERMISSION_SCOPES`, `LINUX_REQUIRED_SLOT_RELATIONS`) and ascending widened `IdempotencyScopeKind::tag` on `LINUX_ADMITTED_EXECUTION_SCOPES`.
//!   Dependency: `Ord::cmp`, `<Identifier>::wire_code`, and `ExecutionIdempotencyScopeKind::into_scope_kind`.
//!   Outcome: slice iteration and `BTreeSet` iteration orders match identically.
//!
//! Branches (`declare_linux_platform_paths_member`):
//! - `BRANCH-LINUX-DECLARATION-NO-RETRIES`: Condition: `payload.settings.call_bounds().max_retry_attempts() == 0` (so `payload.settings.call_bounds().retryable_transient_failures().is_empty()`).
//!   Decision: populates `ValidatedPlatformPathsMemberDeclarationParams` with `LINUX_PLATFORM_PATHS_IDENTIFIER` (`Linux`), `LINUX_PATH_SYNTAX` (`PosixAbsolute`), `PrincipalIdFormDescriptor::EvmBytes20` plus `{ProtocolBytes64}`, `HostArchitectureIdentifier::X86_64` plus `{Aarch64}`, `PrincipalPermissionScope::HolderUserExclusive` plus `{ServicePrincipalExclusive}`, `payload.settings.path_byte_limit()`, `ExecutionIdempotencyScopeKind::StageExecution` plus `{InnerFamilyCall, SagaCompensation, SagaFinalizer}`, and the empty `retryable_transient_failures` set cloned from `payload.settings.call_bounds()`, delegating to `PlatformPathsMemberDeclaration::from_validated` (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `LinuxPlatformPathsSettings::path_byte_limit`, `LinuxPlatformPathsSettings::call_bounds`, `PlatformPathsCallBounds::retryable_transient_failures`, and `PlatformPathsMemberDeclaration::from_validated`.
//!   Outcome: returns `PlatformPathsMemberDeclaration` with `member() == PlatformPathsIdentifier::Linux`, `path_syntax() == PathSyntaxKind::PosixAbsolute`, `max_supported_path_bytes() == payload.settings.path_byte_limit()`, empty `retryable_transient_failures()`, complete `PrincipalIdFormDescriptor::ALL`, `HostArchitectureIdentifier::ALL`, `PrincipalPermissionScope::ALL`, `PlatformPathsSlotRelation::ALL`, and `ExecutionIdempotencyScopeKind::ALL`, `irreversibility_mode() == PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly`, `crash_repetition_safe() == true`, `can_raise_post_admission_refusal() == true`, `can_refuse_after_own_effect() == false`, and `has_inner_family_selections() == false`.
//! - `BRANCH-LINUX-DECLARATION-WITH-RETRIES`: Condition: `payload.settings.call_bounds().max_retry_attempts() >= 1` (so `payload.settings.call_bounds().retryable_transient_failures()` is a non-empty subset of `PlatformPathsTransientFailureClass::ALL`).
//!   Decision: populates `ValidatedPlatformPathsMemberDeclarationParams` with `LINUX_PLATFORM_PATHS_IDENTIFIER` (`Linux`), `LINUX_PATH_SYNTAX` (`PosixAbsolute`), all static Linux capability sets (`LINUX_ACCEPTED_PRINCIPAL_FORMS`, `LINUX_SUPPORTED_ARCHITECTURES`, `LINUX_SUPPORTED_PERMISSION_SCOPES`, `LINUX_ADMITTED_EXECUTION_SCOPES`), `payload.settings.path_byte_limit()`, and the admitted non-empty `retryable_transient_failures` set cloned from `payload.settings.call_bounds()`, delegating to `PlatformPathsMemberDeclaration::from_validated` (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `LinuxPlatformPathsSettings::path_byte_limit`, `LinuxPlatformPathsSettings::call_bounds`, `PlatformPathsCallBounds::retryable_transient_failures`, and `PlatformPathsMemberDeclaration::from_validated`.
//!   Outcome: returns `PlatformPathsMemberDeclaration` with `member() == PlatformPathsIdentifier::Linux`, `path_syntax() == PathSyntaxKind::PosixAbsolute`, `max_supported_path_bytes() == payload.settings.path_byte_limit()`, `retryable_transient_failures()` equal to `payload.settings.call_bounds().retryable_transient_failures()`, complete `PrincipalIdFormDescriptor::ALL`, `HostArchitectureIdentifier::ALL`, `PrincipalPermissionScope::ALL`, `PlatformPathsSlotRelation::ALL`, and `ExecutionIdempotencyScopeKind::ALL`, `irreversibility_mode() == PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly`, `crash_repetition_safe() == true`, `can_raise_post_admission_refusal() == true`, `can_refuse_after_own_effect() == false`, and `has_inner_family_selections() == false`.

mod interface;

pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PlatformPathsMemberDeclaration, PrincipalPermissionScope,
    ValidatedPlatformPathsMemberDeclarationParams,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

/// Projects an already-admitted [`crate::settings::LinuxPlatformPathsSettings`] value into a validated [`PlatformPathsMemberDeclaration`] for `PlatformPathsIdentifier::Linux` ahead of composition-root DAG fold (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-LINUX-DECLARATION-WITH-RETRIES
/// // Contract: declare_linux_platform_paths_member projects admitted LinuxPlatformPathsSettings into a validated Linux PosixAbsolute PlatformPathsMemberDeclaration carrying the admitted path_byte_limit and retryable_transient_failures.
/// // Arrange: default LinuxPlatformPathsSettings admitted from minimal JSON bytes plus fieldless declaration deps, params, and borrowed payload.
/// // Act: call declare_linux_platform_paths_member.
/// // Assert: returned declaration binds Linux, PosixAbsolute, DEFAULT_LINUX_MAX_PATH_BYTES, all PlatformPathsTransientFailureClass members, NonIrreversibleReadOnly, and has_inner_family_selections == false.
/// use adapter_platform_paths_linux::declaration::{
///     LinuxPlatformPathsDeclarationDeps, LinuxPlatformPathsDeclarationParams,
///     LinuxPlatformPathsDeclarationPayload, declare_linux_platform_paths_member,
/// };
/// use adapter_platform_paths_linux::settings::{
///     AdmitLinuxPlatformPathsSettingsBytesDeps, AdmitLinuxPlatformPathsSettingsBytesParams,
///     DEFAULT_LINUX_MAX_PATH_BYTES, LinuxPlatformPathsSettingsError,
///     admit_linux_platform_paths_settings_bytes,
/// };
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsIdentifier, PlatformPathsIrreversibilityMode,
///     PlatformPathsTransientFailureClass,
/// };
///
/// // Arrange
/// let settings = admit_linux_platform_paths_settings_bytes(
///     &AdmitLinuxPlatformPathsSettingsBytesDeps {},
///     AdmitLinuxPlatformPathsSettingsBytesParams {},
///     br#"{"schema_version":1}"#,
/// )?;
/// let deps = LinuxPlatformPathsDeclarationDeps {};
/// let params = LinuxPlatformPathsDeclarationParams {};
/// let payload = LinuxPlatformPathsDeclarationPayload {
///     settings: &settings,
/// };
///
/// // Act
/// let declaration = declare_linux_platform_paths_member(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.member(), PlatformPathsIdentifier::Linux);
/// assert_eq!(declaration.path_syntax(), PathSyntaxKind::PosixAbsolute);
/// assert_eq!(
///     declaration.max_supported_path_bytes_u16(),
///     DEFAULT_LINUX_MAX_PATH_BYTES
/// );
/// assert_eq!(
///     declaration.retryable_transient_failures(),
///     &PlatformPathsTransientFailureClass::ALL.into_iter().collect()
/// );
/// assert_eq!(
///     declaration.irreversibility_mode(),
///     PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
/// );
/// assert!(!declaration.has_inner_family_selections());
/// Ok::<(), LinuxPlatformPathsSettingsError>(())
/// ```
#[must_use]
pub fn declare_linux_platform_paths_member(
    deps: &LinuxPlatformPathsDeclarationDeps,
    params: LinuxPlatformPathsDeclarationParams,
    payload: LinuxPlatformPathsDeclarationPayload<'_>,
) -> LinuxPlatformPathsDeclarationReturn {
    let _ = (deps, params);
    PlatformPathsMemberDeclaration::from_validated(ValidatedPlatformPathsMemberDeclarationParams {
        member: LINUX_PLATFORM_PATHS_IDENTIFIER,
        path_syntax: LINUX_PATH_SYNTAX,
        primary_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        additional_principal_forms: [PrincipalIdFormDescriptor::ProtocolBytes64]
            .into_iter()
            .collect(),
        primary_architecture: HostArchitectureIdentifier::X86_64,
        additional_architectures: [HostArchitectureIdentifier::Aarch64].into_iter().collect(),
        primary_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        additional_permission_scopes: [PrincipalPermissionScope::ServicePrincipalExclusive]
            .into_iter()
            .collect(),
        max_supported_path_bytes: payload.settings.path_byte_limit(),
        primary_execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
        additional_execution_scopes: [
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ]
        .into_iter()
        .collect(),
        retryable_transient_failures: payload
            .settings
            .call_bounds()
            .retryable_transient_failures()
            .clone(),
    })
}
