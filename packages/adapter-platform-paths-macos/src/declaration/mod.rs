//! Static macOS platform-paths member declaration over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`platform_paths_port::declaration`].
//!
//! This adapter declaration folder owns the pre-fold static [`platform_paths_port::declaration`] member declaration for `PlatformPathsIdentifier::Macos` (`SI-03`, `SI-05`, `ST-02`), projecting admitted `MacosPlatformPathsSettings` from [`crate::settings`] into a validated `PlatformPathsMemberDeclaration` with zero process-boundary dependencies, zero production `Default` implementations, zero `Arc`/`Rc` handles, zero `tracing` calls, zero `unsafe`, and zero unreachable error paths.
//! Because `MacosPlatformPathsSettings` has already admitted `StoreRootPathByteLimit` and `PlatformPathsCallBounds` during settings intake, member-declaration construction delegates infallibly to `PlatformPathsMemberDeclaration::from_validated` with zero redundant runtime validation and no error return arm.
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//!
//! Architectural surface and owned types:
//! - Declared macOS static capability constants:
//!   - `MACOS_PLATFORM_PATHS_MEMBER: PlatformPathsIdentifier = PlatformPathsIdentifier::Macos` — closed family-member identifier for the macOS Application Support, Caches, and Logs adapter (`SI-03`).
//!   - `MACOS_PLATFORM_PATHS_SYNTAX: PathSyntaxKind = PathSyntaxKind::PosixAbsolute` — POSIX absolute path syntax enforced across all six `ST-02` store roots on Darwin hosts (`SI-03`, `ST-02`).
//!   - `MACOS_ACCEPTED_PRINCIPAL_FORMS: [PrincipalIdFormDescriptor; 2] = [PrincipalIdFormDescriptor::EvmBytes20, PrincipalIdFormDescriptor::ProtocolBytes64]` — all closed holder-principal forms from [`protocol_products::deployment_identity`] so macOS store-root isolation serves both `Base` EVM and post-quantum `Chain_PQ` principals (`SI-05`).
//!   - `MACOS_SUPPORTED_ARCHITECTURES: [HostArchitectureIdentifier; 2] = [HostArchitectureIdentifier::X86_64, HostArchitectureIdentifier::Aarch64]` — supported macOS host architectures covering both Intel (`x86_64`) and Apple Silicon (`aarch64`) targets (`SI-03`).
//!   - `MACOS_SUPPORTED_PERMISSION_SCOPES: [PrincipalPermissionScope; 2] = [PrincipalPermissionScope::HolderUserExclusive, PrincipalPermissionScope::ServicePrincipalExclusive]` — exclusive principal permission scopes covering ordinary-user and local-service macOS installations without permitting shared or world-readable roots (`SI-05`).
//!   - `MACOS_ADMITTED_EXECUTION_SCOPES: [ExecutionIdempotencyScopeKind; 4] = ExecutionIdempotencyScopeKind::ALL` — all four non-`SagaRun` execution scopes from [`boundary_wrappers::idempotency_primitives`] (`StageExecution`, `InnerFamilyCall`, `SagaCompensation`, `SagaFinalizer`) admitted for read-only platform-paths discovery.
//! - Primary standalone four-slot declaration constructor (`deps`, `params`, `payload`, `*Fn` alias; zero production `Default` on all production types):
//!   - `DeclareMacosPlatformPathsMemberDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) — fieldless collaborator struct because static macOS declaration construction invokes no injected port collaborator.
//!   - `DeclareMacosPlatformPathsMemberParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) — fieldless parameter struct supplying the standalone parameter slot.
//!   - `DeclareMacosPlatformPathsMemberPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub settings: MacosPlatformPathsSettings` from [`crate::settings`].
//!   - `DeclareMacosPlatformPathsMemberReturn = PlatformPathsMemberDeclaration` — infallible return alias carrying the constructed `PlatformPathsMemberDeclaration` from [`platform_paths_port::declaration`] (rationale: every bounded setting—`path_byte_limit` and `call_bounds.retryable_transient_failures`—is already validated by `MacosPlatformPathsSettings`, and every static capability set is non-empty by construction, so no failure can occur).
//!   - `DeclareMacosPlatformPathsMemberFn = fn(&DeclareMacosPlatformPathsMemberDeps, DeclareMacosPlatformPathsMemberParams, DeclareMacosPlatformPathsMemberPayload) -> DeclareMacosPlatformPathsMemberReturn`.
//!   - `declare_macos_platform_paths_member(deps: &DeclareMacosPlatformPathsMemberDeps, params: DeclareMacosPlatformPathsMemberParams, payload: DeclareMacosPlatformPathsMemberPayload) -> DeclareMacosPlatformPathsMemberReturn` projecting `MACOS_PLATFORM_PATHS_MEMBER`, `MACOS_PLATFORM_PATHS_SYNTAX`, `MACOS_ACCEPTED_PRINCIPAL_FORMS`, `MACOS_SUPPORTED_ARCHITECTURES`, `MACOS_SUPPORTED_PERMISSION_SCOPES`, `payload.settings.path_byte_limit()`, `MACOS_ADMITTED_EXECUTION_SCOPES`, and `payload.settings.call_bounds().retryable_transient_failures().clone()` into `ValidatedPlatformPathsMemberDeclarationParams` and delegating infallibly to `PlatformPathsMemberDeclaration::from_validated`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders (with `#[derive(Default)]` `*Overrides` structs and zero enum builders):
//!   - `DeclareMacosPlatformPathsMemberDepsOverrides` and `build_declare_macos_platform_paths_member_deps`.
//!   - `DeclareMacosPlatformPathsMemberParamsOverrides` and `build_declare_macos_platform_paths_member_params`.
//!   - `DeclareMacosPlatformPathsMemberPayloadOverrides` and `build_declare_macos_platform_paths_member_payload`.
//!   - `build_macos_platform_paths_member_declaration` constructing a real `PlatformPathsMemberDeclaration` through `declare_macos_platform_paths_member`.
//!
//! Branches (`declare_macos_platform_paths_member`):
//! - `BRANCH-MACOS-DECLARATION-NO-RETRIES`: Condition: `payload.settings` carries zero-retry call bounds (`payload.settings.call_bounds().max_retry_attempts() == 0` and `payload.settings.call_bounds().retryable_transient_failures().is_empty()`) paired with any admitted `StoreRootPathByteLimit` and any admitted macOS store-root overrides.
//!   Decision: assembles `ValidatedPlatformPathsMemberDeclarationParams` with `PlatformPathsIdentifier::Macos`, `PathSyntaxKind::PosixAbsolute`, `PrincipalIdFormDescriptor::EvmBytes20` plus `{ ProtocolBytes64 }`, `HostArchitectureIdentifier::X86_64` plus `{ Aarch64 }`, `PrincipalPermissionScope::HolderUserExclusive` plus `{ ServicePrincipalExclusive }`, `payload.settings.path_byte_limit()`, `ExecutionIdempotencyScopeKind::StageExecution` plus `{ InnerFamilyCall, SagaCompensation, SagaFinalizer }`, and empty `retryable_transient_failures`, and delegates infallibly to `PlatformPathsMemberDeclaration::from_validated`.
//!   Dependency: `MacosPlatformPathsSettings::path_byte_limit`, `MacosPlatformPathsSettings::call_bounds`, `PlatformPathsCallBounds::retryable_transient_failures`, and `PlatformPathsMemberDeclaration::from_validated`.
//!   Outcome: returns `PlatformPathsMemberDeclaration` with `member() == PlatformPathsIdentifier::Macos`, `path_syntax() == PathSyntaxKind::PosixAbsolute`, all `PrincipalIdFormDescriptor::ALL`, all `HostArchitectureIdentifier::ALL`, all `PrincipalPermissionScope::ALL`, `max_supported_path_bytes() == payload.settings.path_byte_limit()`, all `PlatformPathsSlotRelation::ALL`, all `ExecutionIdempotencyScopeKind::ALL`, empty `retryable_transient_failures()`, `irreversibility_mode() == PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly`, `crash_repetition_safe() == true`, `can_raise_post_admission_refusal() == true`, `can_refuse_after_own_effect() == false`, and `has_inner_family_selections() == false`.
//! - `BRANCH-MACOS-DECLARATION-WITH-RETRIES`: Condition: `payload.settings` carries retry-enabled call bounds (`payload.settings.call_bounds().max_retry_attempts() >= 1` and `!payload.settings.call_bounds().retryable_transient_failures().is_empty()`) paired with any admitted `StoreRootPathByteLimit` and any admitted macOS store-root overrides.
//!   Decision: assembles `ValidatedPlatformPathsMemberDeclarationParams` with `PlatformPathsIdentifier::Macos`, `PathSyntaxKind::PosixAbsolute`, `PrincipalIdFormDescriptor::EvmBytes20` plus `{ ProtocolBytes64 }`, `HostArchitectureIdentifier::X86_64` plus `{ Aarch64 }`, `PrincipalPermissionScope::HolderUserExclusive` plus `{ ServicePrincipalExclusive }`, `payload.settings.path_byte_limit()`, `ExecutionIdempotencyScopeKind::StageExecution` plus `{ InnerFamilyCall, SagaCompensation, SagaFinalizer }`, and cloned `payload.settings.call_bounds().retryable_transient_failures()`, and delegates infallibly to `PlatformPathsMemberDeclaration::from_validated`.
//!   Dependency: `MacosPlatformPathsSettings::path_byte_limit`, `MacosPlatformPathsSettings::call_bounds`, `PlatformPathsCallBounds::retryable_transient_failures`, and `PlatformPathsMemberDeclaration::from_validated`.
//!   Outcome: returns `PlatformPathsMemberDeclaration` with `member() == PlatformPathsIdentifier::Macos`, `path_syntax() == PathSyntaxKind::PosixAbsolute`, all `PrincipalIdFormDescriptor::ALL`, all `HostArchitectureIdentifier::ALL`, all `PrincipalPermissionScope::ALL`, `max_supported_path_bytes() == payload.settings.path_byte_limit()`, all `PlatformPathsSlotRelation::ALL`, all `ExecutionIdempotencyScopeKind::ALL`, `retryable_transient_failures()` equal to `payload.settings.call_bounds().retryable_transient_failures()`, `irreversibility_mode() == PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly`, `crash_repetition_safe() == true`, `can_raise_post_admission_refusal() == true`, `can_refuse_after_own_effect() == false`, and `has_inner_family_selections() == false`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::collections::BTreeSet;

use platform_paths_port::declaration::{
    PlatformPathsMemberDeclaration, ValidatedPlatformPathsMemberDeclarationParams,
};

/// Projects admitted macOS platform-paths settings into a validated static [`PlatformPathsMemberDeclaration`] for [`PlatformPathsIdentifier::Macos`](platform_paths_port::declaration::PlatformPathsIdentifier::Macos) (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-MACOS-DECLARATION-NO-RETRIES
/// // Contract: declare_macos_platform_paths_member projects zero-retry macOS settings into PlatformPathsMemberDeclaration with Macos, PosixAbsolute, all static capabilities, admitted path-byte limit, and empty retryable_transient_failures.
/// // Arrange: MacosPlatformPathsSettings with zero-retry PlatformPathsCallBounds and StoreRootPathByteLimit::min_limit().
/// // Act: invoke declare_macos_platform_paths_member with fieldless deps, fieldless params, and payload.
/// // Assert: returned declaration carries Macos, PosixAbsolute, min_limit byte ceiling, empty retryable_transient_failures, NonIrreversibleReadOnly, and read-only leaf-adapter flags.
/// use std::collections::BTreeSet;
///
/// use adapter_platform_paths_macos::declaration::{
///     DeclareMacosPlatformPathsMemberDeps, DeclareMacosPlatformPathsMemberParams,
///     DeclareMacosPlatformPathsMemberPayload, declare_macos_platform_paths_member,
/// };
/// use adapter_platform_paths_macos::settings::{
///     DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, MacosPlatformPathsSettings,
///     ValidatedMacosPlatformPathsSettingsNoOverridesParams,
/// };
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
///     PlatformPathsIdentifier, PlatformPathsIrreversibilityMode, StoreRootPathByteLimit,
/// };
///
/// // Arrange
/// let call_bounds = PlatformPathsCallBounds::try_new(PlatformPathsCallBoundsConstructorParams {
///     deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
///     max_retry_attempts: 0,
///     retry_base_backoff_millis: 0,
///     retryable_transient_failures: BTreeSet::new(),
/// })?;
/// let settings = MacosPlatformPathsSettings::from_validated_no_overrides(
///     ValidatedMacosPlatformPathsSettingsNoOverridesParams {
///         path_byte_limit: StoreRootPathByteLimit::min_limit(),
///         call_bounds,
///     },
/// );
/// let deps = DeclareMacosPlatformPathsMemberDeps {};
/// let params = DeclareMacosPlatformPathsMemberParams {};
/// let payload = DeclareMacosPlatformPathsMemberPayload { settings };
///
/// // Act
/// let declaration = declare_macos_platform_paths_member(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.member(), PlatformPathsIdentifier::Macos);
/// assert_eq!(declaration.path_syntax(), PathSyntaxKind::PosixAbsolute);
/// assert_eq!(
///     declaration.max_supported_path_bytes(),
///     StoreRootPathByteLimit::min_limit()
/// );
/// assert!(declaration.retryable_transient_failures().is_empty());
/// assert_eq!(
///     declaration.irreversibility_mode(),
///     PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly
/// );
/// assert!(declaration.crash_repetition_safe());
/// assert!(declaration.can_raise_post_admission_refusal());
/// assert!(!declaration.can_refuse_after_own_effect());
/// assert!(!declaration.has_inner_family_selections());
/// # Ok::<(), platform_paths_port::declaration::PlatformPathsDeclarationError>(())
/// ```
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-MACOS-DECLARATION-WITH-RETRIES
/// // Contract: declare_macos_platform_paths_member projects retry-enabled macOS settings into PlatformPathsMemberDeclaration preserving the admitted retryable_transient_failures set and path-byte limit.
/// // Arrange: MacosPlatformPathsSettings with retry-enabled PlatformPathsCallBounds and StoreRootPathByteLimit::max_limit().
/// // Act: invoke declare_macos_platform_paths_member with fieldless deps, fieldless params, and payload.
/// // Assert: returned declaration carries Macos, PosixAbsolute, max_limit byte ceiling, and exact admitted retryable_transient_failures.
/// use std::collections::BTreeSet;
///
/// use adapter_platform_paths_macos::declaration::{
///     DeclareMacosPlatformPathsMemberDeps, DeclareMacosPlatformPathsMemberParams,
///     DeclareMacosPlatformPathsMemberPayload, declare_macos_platform_paths_member,
/// };
/// use adapter_platform_paths_macos::settings::{
///     DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS, DEFAULT_MACOS_MAX_RETRY_ATTEMPTS,
///     DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS, MacosPlatformPathsSettings,
///     ValidatedMacosPlatformPathsSettingsNoOverridesParams,
/// };
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
///     PlatformPathsIdentifier, PlatformPathsTransientFailureClass, StoreRootPathByteLimit,
/// };
///
/// // Arrange
/// let retryable: BTreeSet<PlatformPathsTransientFailureClass> =
///     PlatformPathsTransientFailureClass::ALL.into_iter().collect();
/// let call_bounds = PlatformPathsCallBounds::try_new(PlatformPathsCallBoundsConstructorParams {
///     deadline_millis: DEFAULT_MACOS_DISCOVERY_DEADLINE_MILLIS,
///     max_retry_attempts: DEFAULT_MACOS_MAX_RETRY_ATTEMPTS,
///     retry_base_backoff_millis: DEFAULT_MACOS_RETRY_BASE_BACKOFF_MILLIS,
///     retryable_transient_failures: retryable.clone(),
/// })?;
/// let settings = MacosPlatformPathsSettings::from_validated_no_overrides(
///     ValidatedMacosPlatformPathsSettingsNoOverridesParams {
///         path_byte_limit: StoreRootPathByteLimit::max_limit(),
///         call_bounds,
///     },
/// );
/// let deps = DeclareMacosPlatformPathsMemberDeps {};
/// let params = DeclareMacosPlatformPathsMemberParams {};
/// let payload = DeclareMacosPlatformPathsMemberPayload { settings };
///
/// // Act
/// let declaration = declare_macos_platform_paths_member(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.member(), PlatformPathsIdentifier::Macos);
/// assert_eq!(declaration.path_syntax(), PathSyntaxKind::PosixAbsolute);
/// assert_eq!(
///     declaration.max_supported_path_bytes(),
///     StoreRootPathByteLimit::max_limit()
/// );
/// assert_eq!(declaration.retryable_transient_failures(), &retryable);
/// # Ok::<(), platform_paths_port::declaration::PlatformPathsDeclarationError>(())
/// ```
#[must_use]
pub fn declare_macos_platform_paths_member(
    _deps: &DeclareMacosPlatformPathsMemberDeps,
    _params: DeclareMacosPlatformPathsMemberParams,
    payload: DeclareMacosPlatformPathsMemberPayload,
) -> DeclareMacosPlatformPathsMemberReturn {
    let [primary_principal_form, additional_principal_form] = MACOS_ACCEPTED_PRINCIPAL_FORMS;
    let [primary_architecture, additional_architecture] = MACOS_SUPPORTED_ARCHITECTURES;
    let [primary_permission_scope, additional_permission_scope] = MACOS_SUPPORTED_PERMISSION_SCOPES;
    let [
        primary_execution_scope,
        second_execution_scope,
        third_execution_scope,
        fourth_execution_scope,
    ] = MACOS_ADMITTED_EXECUTION_SCOPES;

    PlatformPathsMemberDeclaration::from_validated(ValidatedPlatformPathsMemberDeclarationParams {
        member: MACOS_PLATFORM_PATHS_MEMBER,
        path_syntax: MACOS_PLATFORM_PATHS_SYNTAX,
        primary_principal_form,
        additional_principal_forms: BTreeSet::from([additional_principal_form]),
        primary_architecture,
        additional_architectures: BTreeSet::from([additional_architecture]),
        primary_permission_scope,
        additional_permission_scopes: BTreeSet::from([additional_permission_scope]),
        max_supported_path_bytes: payload.settings.path_byte_limit(),
        primary_execution_scope,
        additional_execution_scopes: BTreeSet::from([
            second_execution_scope,
            third_execution_scope,
            fourth_execution_scope,
        ]),
        retryable_transient_failures: payload
            .settings
            .call_bounds()
            .retryable_transient_failures()
            .clone(),
    })
}
