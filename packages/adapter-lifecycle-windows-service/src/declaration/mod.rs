//! Static `LifecycleMemberDeclaration` for `LifecycleIdentifier::WindowsService` (`LifecycleHostPlatform::Windows`, `LifecyclePrivilegeScope::SystemElevated`, compensable and resumable finality, zero inner family selections) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`lifecycle_port::declaration`].
//!
//! This folder sits directly above [`crate::settings`] inside `adapter-lifecycle-windows-service` with zero Win32 Service Control Manager (SCM) handles, `sc.exe` child processes, filesystem handles, or runtime I/O dependencies, and produces the static `LifecycleMemberDeclaration` consumed by the composition root ahead of the pre-run DAG fold.
//! Every emitted declaration binds strictly to `WINDOWS_SERVICE_LIFECYCLE_MEMBER_IDENTIFIER` (`LifecycleIdentifier::WindowsService`), `WINDOWS_SERVICE_LIFECYCLE_HOST_PLATFORM` (`LifecycleHostPlatform::Windows`), and `WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_SCOPE` (`LifecyclePrivilegeScope::SystemElevated`) from [`crate::settings`] as non-configurable constants, preserving the fixed non-widening Windows SCM hardening invariants (`WINDOWS_SERVICE_FORBID_INTERACTIVE_DESKTOP`, `WINDOWS_SERVICE_REQUIRE_QUOTED_BINARY_PATH`, and `WINDOWS_SERVICE_FORBID_SHELL_EXECUTION`) alongside exact admitted lock scopes narrowed from `WindowsServiceLifecycleSettings`.
//! Across the family boundary, admitted command and outcome forms bind `PrincipalIdFormDescriptor::EvmBytes20` and `PrincipalIdFormDescriptor::ProtocolBytes64` plus `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`], and `MerkleRootForm::PlaintextPublic` over both `MerkleCodecKind::FieldFrame` and `MerkleCodecKind::EvmAbi` from [`protocol_products::merkle_commitment`].
//! Lease-fenced execution and single-use authorizations bind `FencingToken`, `ExecutionIdempotencyScopeKind` (`SagaFinalizer`, `SagaCompensation`), and `OutputSlotCustodyMode::PublicMultiUse` from [`boundary_wrappers::idempotency_primitives`], `SingleUseFormDescriptor::PublicUnscoped` (`PublicSingleUseMaterialKind::PresenceConfirmationNonce`, `SingleUseCommitMode::DurableStoreCustody`) from [`boundary_wrappers::single_use_wrapper`], and `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types (zero production `Default` impls across all declaration slot types):
//! - Fixed non-configurable Windows SCM declaration constants (`SI-06@v2`, `IC-03@v2`):
//!   - `WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_ADMISSION: LifecyclePrivilegeScopeAdmission = LifecyclePrivilegeScopeAdmission::SystemElevatedOnly` — restricts admitted privilege scopes exclusively to `LifecyclePrivilegeScope::SystemElevated` from [`lifecycle_port::declaration`].
//!     Rationale: `adapter-lifecycle-windows-service` targets elevated Windows Service Control Manager services exclusively (elevation-free Windows `UserPersistent` execution belongs to `adapter-lifecycle-scheduled-task`), so fixing `SystemElevatedOnly` prevents configuration or plan parameters from widening privilege scope.
//!   - `WINDOWS_SERVICE_LIFECYCLE_PRINCIPAL_ADMISSION: LifecyclePrincipalWidthAdmission = LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64` — admits both Stage-1 `Base` (`PrincipalIdFormDescriptor::EvmBytes20`) and Stage-2 `Chain_PQ` (`PrincipalIdFormDescriptor::ProtocolBytes64`) from [`protocol_products::deployment_identity`].
//!     Rationale: Windows SCM host lifecycle management is identical across `Base` and `Chain_PQ` principals, so admitting both widths avoids host-adapter churn across chain stages.
//!   - `WINDOWS_SERVICE_LIFECYCLE_FINALITY_PROFILE: LifecycleMemberFinalityProfile = LifecycleMemberFinalityProfile::CompensableAndResumable { primary_finality: LifecycleFinalitySpec::Compensable { refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission, default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState } }` — declares both `Compensable` and `Resumable` finality modes with `Compensable` primary finality, automatically admitting `FinalizeService` and `CompensateService` saga completion operations (`ExecutionIdempotencyScopeKind::SagaFinalizer` and `ExecutionIdempotencyScopeKind::SagaCompensation` from [`boundary_wrappers::idempotency_primitives`]).
//!     Rationale: Windows SCM service registration or start can mutate SCM registry state and then fail or time out before reaching `SERVICE_RUNNING`, requiring `MayFollowOwnEffectAfterAdmission` under `Compensable` finality so provisional mutations wire explicit compensation and finalizer stages while `DeduplicatedByServiceState` governs state-checked operations.
//!   - `WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS: [LifecyclePrimaryMutationOperation; 3] = [LifecyclePrimaryMutationOperation::StartService, LifecyclePrimaryMutationOperation::StopService, LifecyclePrimaryMutationOperation::RestartService]` — strictly ascending `Ord` set of primary mutations classified as `LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash`.
//!     Rationale: SCM process-control transitions (`StartService`, `StopService`, `RestartService`) can be re-issued after a crash occurring between SCM RPC dispatch and idempotency-store outcome settlement, whereas `AcquireLock`, `ReleaseLock`, `InstallService`, `EnableService`, and `RemoveService` deduplicate against lease-fenced lock files and SCM registration state (`DeduplicatedByServiceState`).
//!   - `WINDOWS_SERVICE_HAS_INNER_FAMILY_SELECTIONS: bool = false` — matches `LifecycleMemberDeclaration::has_inner_family_selections`, reflecting that the composition root injects holder-scoped `filesystem-port` and `idempotency-store-port` collaborators directly rather than selecting inner stage families.
//! - Strict four-slot standalone declaration signature with fieldless `Deps` / `Params` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero production `Default` impls, each providing `pub const fn empty() -> Self`):
//!   - `WindowsServiceLifecycleDeclarationDeps {}` with `pub const fn empty() -> Self`.
//!   - `WindowsServiceLifecycleDeclarationParams {}` with `pub const fn empty() -> Self`.
//!   - `WindowsServiceLifecycleDeclarationReturn = LifecycleMemberDeclaration` (infallible projection over validated `WindowsServiceLifecycleSettings` from [`crate::settings`]).
//!   - `WindowsServiceLifecycleDeclarationFn = fn(&WindowsServiceLifecycleDeclarationDeps, WindowsServiceLifecycleDeclarationParams, &WindowsServiceLifecycleSettings) -> WindowsServiceLifecycleDeclarationReturn`.
//!   - `pub fn windows_service_lifecycle_declaration(deps: &WindowsServiceLifecycleDeclarationDeps, params: WindowsServiceLifecycleDeclarationParams, payload: &WindowsServiceLifecycleSettings) -> WindowsServiceLifecycleDeclarationReturn`.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders (`src/declaration/mock.rs`, zero `Default` bounds):
//!   - `WindowsServiceLifecycleDeclarationDepsOverrides {}` + `build_windows_service_lifecycle_declaration_deps`.
//!   - `WindowsServiceLifecycleDeclarationParamsOverrides {}` + `build_windows_service_lifecycle_declaration_params`.
//!   - `build_windows_service_lifecycle_declaration` (deriving a real `LifecycleMemberDeclaration` via `windows_service_lifecycle_declaration` over a built `WindowsServiceLifecycleSettings` from [`crate::settings`]).
//! - Implementation files for this unit include `src/declaration/interface.rs`, `src/declaration/mock.rs`, `src/declaration/test.rs`, and `src/declaration/mod.rs`.
//!
//! Branches (`WindowsServiceLifecycleDeclarationDeps::empty` and `WindowsServiceLifecycleDeclarationParams::empty`):
//! - `BRANCH-DECLARATION-SLOT-CONSTRUCTORS`:
//!   Condition: `WindowsServiceLifecycleDeclarationDeps::empty()` or `WindowsServiceLifecycleDeclarationParams::empty()` is invoked to construct a fieldless four-slot argument without a production `Default` implementation.
//!   Decision: constructs the zero-field `Copy` slot struct directly.
//!   Dependency: none.
//!   Outcome: returns `WindowsServiceLifecycleDeclarationDeps {}` or `WindowsServiceLifecycleDeclarationParams {}`.
//!
//! Branches (`windows_service_lifecycle_declaration(deps: &WindowsServiceLifecycleDeclarationDeps, params: WindowsServiceLifecycleDeclarationParams, payload: &WindowsServiceLifecycleSettings) -> WindowsServiceLifecycleDeclarationReturn`):
//! - `BRANCH-DECLARATION-MACHINE-LOCK-SCOPE-ONLY`:
//!   Condition: `payload.allowed_lock_scopes()` contains `LifecycleLockScope::MachineSingleInstance` and omits `LifecycleLockScope::UserPrincipalSingleInstance` (the fail-closed default settings profile from [`crate::settings`]).
//!   Decision: narrows `payload.allowed_lock_scopes()` to `LifecycleLockScopeAdmission::MachineSingleInstanceOnly` and constructs `LifecycleMemberDeclarationParams` with `WINDOWS_SERVICE_LIFECYCLE_MEMBER_IDENTIFIER`, `WINDOWS_SERVICE_LIFECYCLE_HOST_PLATFORM`, `WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_ADMISSION`, `WINDOWS_SERVICE_LIFECYCLE_PRINCIPAL_ADMISSION`, `WINDOWS_SERVICE_LIFECYCLE_FINALITY_PROFILE`, and `BTreeSet::from(WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS)`.
//!   Dependency: `WindowsServiceLifecycleSettings::allowed_lock_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LifecycleMemberDeclaration` with `identifier() == LifecycleIdentifier::WindowsService`, `host_platform() == LifecycleHostPlatform::Windows`, `accepted_privilege_scopes() == {SystemElevated}`, `accepted_lock_scopes() == {MachineSingleInstance}`, `accepted_principal_id_forms() == {EvmBytes20, ProtocolBytes64}`, `accepted_suite_id_forms() == {CanonicalBytes64}`, `accepted_binary_root_codecs() == {FieldFrame, EvmAbi}`, all twelve `LifecycleOperationKind` variants (including `FinalizeService` and `CompensateService`), `accepted_finality_modes() == {Compensable, Resumable}`, `crash_repeating_operations() == {StartService, StopService, RestartService}`, and `has_inner_family_selections() == false`.
//! - `BRANCH-DECLARATION-USER-PRINCIPAL-LOCK-SCOPE-ONLY`:
//!   Condition: `payload.allowed_lock_scopes()` contains `LifecycleLockScope::UserPrincipalSingleInstance` and omits `LifecycleLockScope::MachineSingleInstance`.
//!   Decision: narrows `payload.allowed_lock_scopes()` to `LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly` and constructs `LifecycleMemberDeclarationParams` with the fixed Windows SCM member, platform, privilege, principal-width, finality, and crash-repetition bindings.
//!   Dependency: `WindowsServiceLifecycleSettings::allowed_lock_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LifecycleMemberDeclaration` with `accepted_lock_scopes() == {UserPrincipalSingleInstance}` and all fixed Windows SCM capability, form, finality, and crash-repetition invariants (`has_inner_family_selections() == false`).
//! - `BRANCH-DECLARATION-BOTH-LOCK-SCOPES`:
//!   Condition: `payload.allowed_lock_scopes()` contains both `LifecycleLockScope::MachineSingleInstance` and `LifecycleLockScope::UserPrincipalSingleInstance`.
//!   Decision: narrows `payload.allowed_lock_scopes()` to `LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance` and constructs `LifecycleMemberDeclarationParams` with the fixed Windows SCM member, platform, privilege, principal-width, finality, and crash-repetition bindings.
//!   Dependency: `WindowsServiceLifecycleSettings::allowed_lock_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LifecycleMemberDeclaration` with `accepted_lock_scopes() == {MachineSingleInstance, UserPrincipalSingleInstance}` and all fixed Windows SCM capability, form, finality, and crash-repetition invariants (`has_inner_family_selections() == false`).

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleLockScope, LifecycleLockScopeAdmission, LifecycleMemberDeclaration,
    LifecycleMemberDeclarationParams,
};

use crate::settings::{
    WINDOWS_SERVICE_LIFECYCLE_HOST_PLATFORM, WINDOWS_SERVICE_LIFECYCLE_MEMBER_IDENTIFIER,
    WindowsServiceLifecycleSettings,
};

impl WindowsServiceLifecycleDeclarationDeps {
    /// Constructs the fieldless collaborator slot without a production `Default` implementation (`SI-06@v2`, `IC-03@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-SLOT-CONSTRUCTORS
    /// // Contract: WindowsServiceLifecycleDeclarationDeps::empty constructs the fieldless Copy collaborator slot directly.
    /// // Arrange: WindowsServiceLifecycleDeclarationDeps::empty constructor.
    /// // Act: construct deps via empty().
    /// // Assert: equals WindowsServiceLifecycleDeclarationDeps {}.
    /// use adapter_lifecycle_windows_service::declaration::WindowsServiceLifecycleDeclarationDeps;
    ///
    /// // Arrange
    /// let expected = WindowsServiceLifecycleDeclarationDeps {};
    ///
    /// // Act
    /// let deps = WindowsServiceLifecycleDeclarationDeps::empty();
    ///
    /// // Assert
    /// assert_eq!(deps, expected);
    /// ```
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

impl WindowsServiceLifecycleDeclarationParams {
    /// Constructs the fieldless parameter slot without a production `Default` implementation (`SI-06@v2`, `IC-03@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-SLOT-CONSTRUCTORS
    /// // Contract: WindowsServiceLifecycleDeclarationParams::empty constructs the fieldless Copy parameter slot directly.
    /// // Arrange: WindowsServiceLifecycleDeclarationParams::empty constructor.
    /// // Act: construct params via empty().
    /// // Assert: equals WindowsServiceLifecycleDeclarationParams {}.
    /// use adapter_lifecycle_windows_service::declaration::WindowsServiceLifecycleDeclarationParams;
    ///
    /// // Arrange
    /// let expected = WindowsServiceLifecycleDeclarationParams {};
    ///
    /// // Act
    /// let params = WindowsServiceLifecycleDeclarationParams::empty();
    ///
    /// // Assert
    /// assert_eq!(params, expected);
    /// ```
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

/// Projects validated [`WindowsServiceLifecycleSettings`] into the static pre-fold [`LifecycleMemberDeclaration`] for `LifecycleIdentifier::WindowsService` (`SI-06@v2`, `IC-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-SLOT-CONSTRUCTORS, BRANCH-DECLARATION-MACHINE-LOCK-SCOPE-ONLY, BRANCH-DECLARATION-USER-PRINCIPAL-LOCK-SCOPE-ONLY, BRANCH-DECLARATION-BOTH-LOCK-SCOPES
/// // Contract: windows_service_lifecycle_declaration projects validated Windows SCM settings into LifecycleMemberDeclaration with exact lock-scope narrowing and fixed Windows/SystemElevated invariants.
/// // Arrange: three validated v1 WindowsServiceLifecycleSettings covering MachineSingleInstance-only, UserPrincipalSingleInstance-only, and both lock scopes.
/// // Act: invoke windows_service_lifecycle_declaration over each validated settings record.
/// // Assert: each declaration binds WindowsService, Windows, SystemElevated, exact narrowed lock scopes, and has_inner_family_selections() == false.
/// use std::collections::BTreeSet;
/// use adapter_lifecycle_windows_service::declaration::{
///     WindowsServiceLifecycleDeclarationDeps, WindowsServiceLifecycleDeclarationParams,
///     windows_service_lifecycle_declaration,
/// };
/// use adapter_lifecycle_windows_service::settings::{
///     AdmitWindowsServiceLifecycleSettingsBytesDeps,
///     AdmitWindowsServiceLifecycleSettingsBytesParams, WindowsServiceLifecycleSettingsError,
///     admit_windows_service_lifecycle_settings_bytes,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecyclePrivilegeScope,
/// };
///
/// // Arrange
/// let deps = WindowsServiceLifecycleDeclarationDeps::empty();
/// let params = WindowsServiceLifecycleDeclarationParams::empty();
/// let machine_only_settings = admit_windows_service_lifecycle_settings_bytes(
///     &AdmitWindowsServiceLifecycleSettingsBytesDeps {},
///     AdmitWindowsServiceLifecycleSettingsBytesParams {},
///     br#"{"schema_version":"v1"}"#,
/// )?;
/// let user_only_settings = admit_windows_service_lifecycle_settings_bytes(
///     &AdmitWindowsServiceLifecycleSettingsBytesDeps {},
///     AdmitWindowsServiceLifecycleSettingsBytesParams {},
///     br#"{"schema_version":"v1","allowed_lock_scopes":["user_principal_single_instance"]}"#,
/// )?;
/// let both_settings = admit_windows_service_lifecycle_settings_bytes(
///     &AdmitWindowsServiceLifecycleSettingsBytesDeps {},
///     AdmitWindowsServiceLifecycleSettingsBytesParams {},
///     br#"{"schema_version":"v1","allowed_lock_scopes":["machine_single_instance","user_principal_single_instance"]}"#,
/// )?;
///
/// // Act
/// let machine_decl = windows_service_lifecycle_declaration(&deps, params, &machine_only_settings);
/// let user_decl = windows_service_lifecycle_declaration(&deps, params, &user_only_settings);
/// let both_decl = windows_service_lifecycle_declaration(&deps, params, &both_settings);
///
/// // Assert
/// assert_eq!(machine_decl.identifier(), LifecycleIdentifier::WindowsService);
/// assert_eq!(machine_decl.host_platform(), LifecycleHostPlatform::Windows);
/// assert_eq!(
///     machine_decl.accepted_privilege_scopes(),
///     &BTreeSet::from([LifecyclePrivilegeScope::SystemElevated])
/// );
/// assert_eq!(
///     machine_decl.accepted_lock_scopes(),
///     &BTreeSet::from([LifecycleLockScope::MachineSingleInstance])
/// );
/// assert_eq!(
///     user_decl.accepted_lock_scopes(),
///     &BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])
/// );
/// assert_eq!(
///     both_decl.accepted_lock_scopes(),
///     &BTreeSet::from([
///         LifecycleLockScope::MachineSingleInstance,
///         LifecycleLockScope::UserPrincipalSingleInstance,
///     ])
/// );
/// assert!(!machine_decl.has_inner_family_selections());
/// # Ok::<(), WindowsServiceLifecycleSettingsError>(())
/// ```
#[must_use]
pub fn windows_service_lifecycle_declaration(
    _deps: &WindowsServiceLifecycleDeclarationDeps,
    _params: WindowsServiceLifecycleDeclarationParams,
    payload: &WindowsServiceLifecycleSettings,
) -> WindowsServiceLifecycleDeclarationReturn {
    let has_machine = payload
        .allowed_lock_scopes()
        .contains(&LifecycleLockScope::MachineSingleInstance);
    let has_user_principal = payload
        .allowed_lock_scopes()
        .contains(&LifecycleLockScope::UserPrincipalSingleInstance);
    let lock_admission = if has_machine && has_user_principal {
        LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance
    } else if has_machine {
        LifecycleLockScopeAdmission::MachineSingleInstanceOnly
    } else {
        LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
    };

    LifecycleMemberDeclaration::new(LifecycleMemberDeclarationParams {
        identifier: WINDOWS_SERVICE_LIFECYCLE_MEMBER_IDENTIFIER,
        host_platform: WINDOWS_SERVICE_LIFECYCLE_HOST_PLATFORM,
        privilege_admission: WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_ADMISSION,
        lock_admission,
        principal_admission: WINDOWS_SERVICE_LIFECYCLE_PRINCIPAL_ADMISSION,
        finality_profile: WINDOWS_SERVICE_LIFECYCLE_FINALITY_PROFILE,
        crash_repeating_primary_mutations: BTreeSet::from(
            WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS,
        ),
    })
}
