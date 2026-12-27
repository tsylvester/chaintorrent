//! Static and settings-narrowed `LifecycleMemberDeclaration` for `LifecycleIdentifier::Launchd` (`MacOs`, `SystemElevated` and `UserPersistent`, compensable and resumable finality) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`lifecycle_port::declaration`].
//!
//! This adapter-declaration folder constructs the macOS `launchd` member declaration consumed by `lifecycle-port` acceptance, composition-root DAG fold admission, and sibling `adapter-lifecycle-launchd` folders (`error` and `adapter`) before any `launchd` property-list write, `launchctl` invocation, or filesystem side effect occurs.
//! Because `LaunchdLifecycleSettings` arrives already validated from [`crate::settings`] with fixed `LAUNCHD_MEMBER_IDENTIFIER` (`LifecycleIdentifier::Launchd`) and `LAUNCHD_HOST_PLATFORM` (`LifecycleHostPlatform::MacOs`), and `LifecycleMemberDeclaration::new` in [`lifecycle_port::declaration`] constructs member declarations infallibly over closed non-empty admission sums, every entrypoint in this folder is total and infallible with zero error type and zero unreachable error paths.
//! All production types omit `Default`, hold zero `Arc` or `Rc` handles, emit zero `tracing` calls, and contain zero `unsafe` code.
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types:
//! - Static capability and finality constants anchored to [`crate::settings`] and [`lifecycle_port::declaration`]:
//!   - `LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION: LifecyclePrivilegeScopeAdmission = LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent` (declaring full macOS `launchd` support for both elevated system `LaunchDaemon` and elevation-free `UserPersistent` `LaunchAgent` persistence per `SI-06@v2`).
//!   - `LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION: LifecycleLockScopeAdmission = LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance` (matching both machine-wide `LaunchDaemon` and per-user-principal `LaunchAgent` single-instance lock custody).
//!   - `LAUNCHD_PRINCIPAL_WIDTH_ADMISSION: LifecyclePrincipalWidthAdmission = LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64` (admitting both `PrincipalIdFormDescriptor::EvmBytes20` for Stage-1 `Base` and `PrincipalIdFormDescriptor::ProtocolBytes64` for Stage-2 `Chain_PQ` alongside `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`], while `LifecycleMemberDeclaration::new` binds `MerkleCodecKind` `FieldFrame` and `EvmAbi` `PlaintextPublic` daemon binary commitments from [`protocol_products::merkle_commitment`]).
//!   - `LAUNCHD_PRIMARY_FINALITY_SPEC: LifecycleFinalitySpec = LifecycleFinalitySpec::Compensable { refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission, default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState }` (reflecting that provisional `launchd` plist and lock mutations can fail after an initial OS write and require compensation, while `launchd` unit state and lease-fenced `FencingToken` custody from [`boundary_wrappers::idempotency_primitives`] deduplicate non-restart operations on crash recovery).
//!   - `LAUNCHD_MEMBER_FINALITY_PROFILE: LifecycleMemberFinalityProfile = LifecycleMemberFinalityProfile::CompensableAndResumable { primary_finality: LAUNCHD_PRIMARY_FINALITY_SPEC }` (admitting both `Compensable` install/update sagas with `FinalizeService` (`SagaFinalizer`) and `CompensateService` (`SagaCompensation`) from [`boundary_wrappers::idempotency_primitives`] and `Resumable` operations, with `SingleUseFormDescriptor::PublicUnscoped` authorizations from [`boundary_wrappers::single_use_wrapper`] and keyed-digest fingerprinting posture from [`boundary_wrappers::secret_wrapper`]).
//!   - `LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS: [LifecyclePrimaryMutationOperation; 1] = [LifecyclePrimaryMutationOperation::RestartService]` (explicitly declaring `RestartService` as `MayRepeatAfterCrash` because a crash between `launchctl kickstart -k` and settlement recording causes recovery to issue a second restart, while all other operations remain `DeduplicatedByServiceState`).
//! - Least-authority lock-scope projection:
//!   - `pub const fn launchd_lock_scope_admission(domain_target: LaunchdDomainTarget) -> LifecycleLockScopeAdmission`: maps `LaunchdDomainTarget::SystemDaemon` to `MachineSingleInstanceOnly`, `LaunchdDomainTarget::UserAgent` to `UserPrincipalSingleInstanceOnly`, and `LaunchdDomainTarget::SystemDaemonAndUserAgent` to `MachineAndUserPrincipalSingleInstance`, preventing an unprivileged `UserAgent` from claiming a machine-wide lock scope.
//! - Owned declaration value object `LaunchdLifecycleDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; private fields; zero production `Default` impl):
//!   - Infallible constructors:
//!     - `pub fn from_validated(settings: &LaunchdLifecycleSettings) -> Self`: derives `LifecycleMemberDeclaration` infallibly via `LifecycleMemberDeclaration::new` from `settings.member_identifier()`, `settings.host_platform()`, `settings.privilege_scope_admission()`, `launchd_lock_scope_admission(settings.domain_target())`, `LAUNCHD_PRINCIPAL_WIDTH_ADMISSION`, `LAUNCHD_MEMBER_FINALITY_PROFILE`, and `LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS`.
//!     - `pub fn static_capability() -> Self`: builds the full static macOS `launchd` capability declaration over `LAUNCHD_MEMBER_IDENTIFIER`, `LAUNCHD_HOST_PLATFORM`, `LaunchdDomainTarget::SystemDaemonAndUserAgent`, `LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION`, `LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION`, `LAUNCHD_PRINCIPAL_WIDTH_ADMISSION`, `LAUNCHD_MEMBER_FINALITY_PROFILE`, and `LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS`.
//!   - Read-only projections and consuming extractor:
//!     - `pub const fn domain_target(&self) -> LaunchdDomainTarget`, `pub const fn privilege_scope_admission(&self) -> LifecyclePrivilegeScopeAdmission`, `pub const fn lock_scope_admission(&self) -> LifecycleLockScopeAdmission`, `pub const fn member_declaration(&self) -> &LifecycleMemberDeclaration`, and `pub fn into_member_declaration(self) -> LifecycleMemberDeclaration`.
//! - Strict four-slot trusted standalone function (`deps`, fieldless `params`, trusted `payload`, `*Fn` alias, infallible direct return):
//!   - `DeclareLaunchdLifecycleDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default`).
//!   - `DeclareLaunchdLifecycleParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default`).
//!   - `DeclareLaunchdLifecyclePayload<'a> { pub settings: &'a LaunchdLifecycleSettings }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; zero production `Default`).
//!   - `pub type DeclareLaunchdLifecycleReturn = LifecycleMemberDeclaration`.
//!   - `pub type DeclareLaunchdLifecycleFn = for<'a> fn(&DeclareLaunchdLifecycleDeps, DeclareLaunchdLifecycleParams, DeclareLaunchdLifecyclePayload<'a>) -> DeclareLaunchdLifecycleReturn`.
//!   - `pub fn declare_launchd_lifecycle(deps: &DeclareLaunchdLifecycleDeps, params: DeclareLaunchdLifecycleParams, payload: DeclareLaunchdLifecyclePayload<'_>) -> DeclareLaunchdLifecycleReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` structs and `build_*` builders: `DeclareLaunchdLifecycleDepsOverrides`, `build_declare_launchd_lifecycle_deps`, `DeclareLaunchdLifecycleParamsOverrides`, `build_declare_launchd_lifecycle_params`, `DeclareLaunchdLifecyclePayloadOverrides`, `build_declare_launchd_lifecycle_payload` (taking handed `&'a LaunchdLifecycleSettings` ahead of `overrides`), `LaunchdLifecycleDeclarationOverrides`, and `build_launchd_lifecycle_declaration` (defaulting via `build_launchd_lifecycle_settings` from [`crate::settings`]).
//!
//! Branches (`launchd_lock_scope_admission`):
//! - `BRANCH-LOCK-SCOPE-SYSTEM-DAEMON`:
//!   Condition: `domain_target == LaunchdDomainTarget::SystemDaemon`.
//!   Decision: exhaustive `match` binds system-domain `LaunchDaemon` scope exclusively to machine-wide single-instance lock custody.
//!   Dependency: none.
//!   Outcome: returns `LifecycleLockScopeAdmission::MachineSingleInstanceOnly`.
//! - `BRANCH-LOCK-SCOPE-USER-AGENT`:
//!   Condition: `domain_target == LaunchdDomainTarget::UserAgent`.
//!   Decision: exhaustive `match` binds elevation-free `LaunchAgent` scope exclusively to per-user-principal single-instance lock custody.
//!   Dependency: none.
//!   Outcome: returns `LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly`.
//! - `BRANCH-LOCK-SCOPE-SYSTEM-AND-USER`:
//!   Condition: `domain_target == LaunchdDomainTarget::SystemDaemonAndUserAgent`.
//!   Decision: exhaustive `match` admits both machine-wide and per-user-principal single-instance lock custody when both `LaunchDaemon` and `LaunchAgent` domains are enabled.
//!   Dependency: none.
//!   Outcome: returns `LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance`.
//!
//! Branches (`LaunchdLifecycleDeclaration::from_validated`, `LaunchdLifecycleDeclaration::static_capability`, and projections):
//! - `BRANCH-DECLARATION-FROM-VALIDATED-SYSTEM-DAEMON`:
//!   Condition: `LaunchdLifecycleDeclaration::from_validated(settings)` is called with a validated `LaunchdLifecycleSettings` whose `domain_target()` is `LaunchdDomainTarget::SystemDaemon`.
//!   Decision: projects `settings.member_identifier()`, `settings.host_platform()`, `settings.privilege_scope_admission()` (`SystemElevatedOnly`), and `launchd_lock_scope_admission(SystemDaemon)` (`MachineSingleInstanceOnly`) into `LifecycleMemberDeclaration::new` alongside `LAUNCHD_PRINCIPAL_WIDTH_ADMISSION`, `LAUNCHD_MEMBER_FINALITY_PROFILE`, and `LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS`.
//!   Dependency: `LaunchdLifecycleSettings::member_identifier`, `LaunchdLifecycleSettings::host_platform`, `LaunchdLifecycleSettings::domain_target`, `LaunchdLifecycleSettings::privilege_scope_admission` from [`crate::settings`], `launchd_lock_scope_admission`, and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LaunchdLifecycleDeclaration` exposing `domain_target() == SystemDaemon`, `privilege_scope_admission() == SystemElevatedOnly`, `lock_scope_admission() == MachineSingleInstanceOnly`, and a `member_declaration()` admitting `LifecycleIdentifier::Launchd`, `LifecycleHostPlatform::MacOs`, `{SystemElevated}`, `{MachineSingleInstance}`, `{EvmBytes20, ProtocolBytes64}`, `{Compensable, Resumable}`, `RestartService` as `MayRepeatAfterCrash`, all other operations as `DeduplicatedByServiceState`, and `has_inner_family_selections() == false`.
//! - `BRANCH-DECLARATION-FROM-VALIDATED-USER-AGENT`:
//!   Condition: `LaunchdLifecycleDeclaration::from_validated(settings)` is called with a validated `LaunchdLifecycleSettings` whose `domain_target()` is `LaunchdDomainTarget::UserAgent`.
//!   Decision: projects `settings.member_identifier()`, `settings.host_platform()`, `settings.privilege_scope_admission()` (`UserPersistentOnly`), and `launchd_lock_scope_admission(UserAgent)` (`UserPrincipalSingleInstanceOnly`) into `LifecycleMemberDeclaration::new` alongside `LAUNCHD_PRINCIPAL_WIDTH_ADMISSION`, `LAUNCHD_MEMBER_FINALITY_PROFILE`, and `LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS`.
//!   Dependency: `LaunchdLifecycleSettings::member_identifier`, `LaunchdLifecycleSettings::host_platform`, `LaunchdLifecycleSettings::domain_target`, `LaunchdLifecycleSettings::privilege_scope_admission` from [`crate::settings`], `launchd_lock_scope_admission`, and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LaunchdLifecycleDeclaration` exposing `domain_target() == UserAgent`, `privilege_scope_admission() == UserPersistentOnly`, `lock_scope_admission() == UserPrincipalSingleInstanceOnly`, and a `member_declaration()` admitting `LifecycleIdentifier::Launchd`, `LifecycleHostPlatform::MacOs`, `{UserPersistent}`, `{UserPrincipalSingleInstance}`, `{EvmBytes20, ProtocolBytes64}`, `{Compensable, Resumable}`, `RestartService` as `MayRepeatAfterCrash`, all other operations as `DeduplicatedByServiceState`, and `has_inner_family_selections() == false`.
//! - `BRANCH-DECLARATION-FROM-VALIDATED-SYSTEM-AND-USER`:
//!   Condition: `LaunchdLifecycleDeclaration::from_validated(settings)` is called with a validated `LaunchdLifecycleSettings` whose `domain_target()` is `LaunchdDomainTarget::SystemDaemonAndUserAgent`.
//!   Decision: projects `settings.member_identifier()`, `settings.host_platform()`, `settings.privilege_scope_admission()` (`SystemElevatedAndUserPersistent`), and `launchd_lock_scope_admission(SystemDaemonAndUserAgent)` (`MachineAndUserPrincipalSingleInstance`) into `LifecycleMemberDeclaration::new` alongside `LAUNCHD_PRINCIPAL_WIDTH_ADMISSION`, `LAUNCHD_MEMBER_FINALITY_PROFILE`, and `LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS`.
//!   Dependency: `LaunchdLifecycleSettings::member_identifier`, `LaunchdLifecycleSettings::host_platform`, `LaunchdLifecycleSettings::domain_target`, `LaunchdLifecycleSettings::privilege_scope_admission` from [`crate::settings`], `launchd_lock_scope_admission`, and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LaunchdLifecycleDeclaration` exposing `domain_target() == SystemDaemonAndUserAgent`, `privilege_scope_admission() == SystemElevatedAndUserPersistent`, `lock_scope_admission() == MachineAndUserPrincipalSingleInstance`, and a `member_declaration()` admitting `LifecycleIdentifier::Launchd`, `LifecycleHostPlatform::MacOs`, `{SystemElevated, UserPersistent}`, `{MachineSingleInstance, UserPrincipalSingleInstance}`, `{EvmBytes20, ProtocolBytes64}`, `{Compensable, Resumable}`, `RestartService` as `MayRepeatAfterCrash`, all other operations as `DeduplicatedByServiceState`, and `has_inner_family_selections() == false`.
//! - `BRANCH-DECLARATION-STATIC-CAPABILITY`:
//!   Condition: `LaunchdLifecycleDeclaration::static_capability()` is called without runtime settings.
//!   Decision: constructs the full static macOS `launchd` capability declaration infallibly via `LifecycleMemberDeclaration::new` over `LAUNCHD_MEMBER_IDENTIFIER`, `LAUNCHD_HOST_PLATFORM`, `LaunchdDomainTarget::SystemDaemonAndUserAgent`, `LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION`, `LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION`, `LAUNCHD_PRINCIPAL_WIDTH_ADMISSION`, `LAUNCHD_MEMBER_FINALITY_PROFILE`, and `LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS`.
//!   Dependency: `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LaunchdLifecycleDeclaration` equal to `LaunchdLifecycleDeclaration::from_validated` under `LaunchdDomainTarget::SystemDaemonAndUserAgent`, with exact `domain_target`, `privilege_scope_admission`, `lock_scope_admission`, `member_declaration`, and `into_member_declaration` projections.
//!
//! Branches (`declare_launchd_lifecycle`):
//! - `BRANCH-DECLARE-LAUNCHD-LIFECYCLE`:
//!   Condition: standalone four-slot entrypoint `declare_launchd_lifecycle(deps, params, payload)` is invoked with fieldless `deps` and `params` and a validated `&LaunchdLifecycleSettings` in `payload.settings`.
//!   Decision: delegates infallibly to `LaunchdLifecycleDeclaration::from_validated(payload.settings)` and extracts the owned `LifecycleMemberDeclaration` via `into_member_declaration`.
//!   Dependency: `LaunchdLifecycleDeclaration::from_validated` and `LaunchdLifecycleDeclaration::into_member_declaration`.
//!   Outcome: returns `LifecycleMemberDeclaration` for `lifecycle-port` acceptance and composition-root DAG fold admission.

mod interface;

pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleLockScopeAdmission, LifecycleMemberDeclaration, LifecycleMemberDeclarationParams,
    LifecyclePrivilegeScopeAdmission,
};

use crate::settings::{
    LAUNCHD_HOST_PLATFORM, LAUNCHD_MEMBER_IDENTIFIER, LaunchdDomainTarget, LaunchdLifecycleSettings,
};

/// Projects a validated [`LaunchdDomainTarget`] onto its least-authority [`LifecycleLockScopeAdmission`].
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-LOCK-SCOPE-SYSTEM-DAEMON, BRANCH-LOCK-SCOPE-USER-AGENT, BRANCH-LOCK-SCOPE-SYSTEM-AND-USER
/// // Contract: launchd_lock_scope_admission maps SystemDaemon, UserAgent, and SystemDaemonAndUserAgent to their exact lock-scope admissions.
/// // Arrange: all three LaunchdDomainTarget variants.
/// // Act: call launchd_lock_scope_admission on each variant.
/// // Assert: UserAgent maps to UserPrincipalSingleInstanceOnly, SystemDaemon to MachineSingleInstanceOnly, and SystemDaemonAndUserAgent to MachineAndUserPrincipalSingleInstance.
/// use adapter_lifecycle_launchd::declaration::launchd_lock_scope_admission;
/// use adapter_lifecycle_launchd::settings::LaunchdDomainTarget;
/// use lifecycle_port::declaration::LifecycleLockScopeAdmission;
///
/// // Arrange
/// let system = LaunchdDomainTarget::SystemDaemon;
/// let user = LaunchdDomainTarget::UserAgent;
/// let both = LaunchdDomainTarget::SystemDaemonAndUserAgent;
///
/// // Act
/// let system_lock = launchd_lock_scope_admission(system);
/// let user_lock = launchd_lock_scope_admission(user);
/// let both_lock = launchd_lock_scope_admission(both);
///
/// // Assert
/// assert_eq!(
///     system_lock,
///     LifecycleLockScopeAdmission::MachineSingleInstanceOnly
/// );
/// assert_eq!(
///     user_lock,
///     LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
/// );
/// assert_eq!(
///     both_lock,
///     LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance
/// );
/// ```
#[must_use]
pub const fn launchd_lock_scope_admission(
    domain_target: LaunchdDomainTarget,
) -> LifecycleLockScopeAdmission {
    match domain_target {
        LaunchdDomainTarget::SystemDaemon => LifecycleLockScopeAdmission::MachineSingleInstanceOnly,
        LaunchdDomainTarget::UserAgent => {
            LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
        }
        LaunchdDomainTarget::SystemDaemonAndUserAgent => {
            LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance
        }
    }
}

impl LaunchdLifecycleDeclaration {
    /// Derives a settings-narrowed macOS `launchd` declaration infallibly from validated [`LaunchdLifecycleSettings`].
    #[must_use]
    pub fn from_validated(settings: &LaunchdLifecycleSettings) -> Self {
        let domain_target = settings.domain_target();
        let privilege_scope_admission = settings.privilege_scope_admission();
        let lock_scope_admission = launchd_lock_scope_admission(domain_target);
        let member_declaration =
            LifecycleMemberDeclaration::new(LifecycleMemberDeclarationParams {
                identifier: settings.member_identifier(),
                host_platform: settings.host_platform(),
                privilege_admission: privilege_scope_admission,
                lock_admission: lock_scope_admission,
                principal_admission: LAUNCHD_PRINCIPAL_WIDTH_ADMISSION,
                finality_profile: LAUNCHD_MEMBER_FINALITY_PROFILE,
                crash_repeating_primary_mutations: BTreeSet::from(
                    LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS,
                ),
            });
        Self {
            domain_target,
            privilege_scope_admission,
            lock_scope_admission,
            member_declaration,
        }
    }

    /// Constructs the full static macOS `launchd` capability declaration without runtime settings.
    #[must_use]
    pub fn static_capability() -> Self {
        let domain_target = LaunchdDomainTarget::SystemDaemonAndUserAgent;
        let privilege_scope_admission = LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION;
        let lock_scope_admission = LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION;
        let member_declaration =
            LifecycleMemberDeclaration::new(LifecycleMemberDeclarationParams {
                identifier: LAUNCHD_MEMBER_IDENTIFIER,
                host_platform: LAUNCHD_HOST_PLATFORM,
                privilege_admission: privilege_scope_admission,
                lock_admission: lock_scope_admission,
                principal_admission: LAUNCHD_PRINCIPAL_WIDTH_ADMISSION,
                finality_profile: LAUNCHD_MEMBER_FINALITY_PROFILE,
                crash_repeating_primary_mutations: BTreeSet::from(
                    LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS,
                ),
            });
        Self {
            domain_target,
            privilege_scope_admission,
            lock_scope_admission,
            member_declaration,
        }
    }

    /// Returns the admitted macOS `launchd` domain target.
    #[must_use]
    pub const fn domain_target(&self) -> LaunchdDomainTarget {
        self.domain_target
    }

    /// Returns the admitted `lifecycle-port` privilege-scope subset.
    #[must_use]
    pub const fn privilege_scope_admission(&self) -> LifecyclePrivilegeScopeAdmission {
        self.privilege_scope_admission
    }

    /// Returns the admitted `lifecycle-port` single-instance lock-scope subset.
    #[must_use]
    pub const fn lock_scope_admission(&self) -> LifecycleLockScopeAdmission {
        self.lock_scope_admission
    }

    /// Borrows the underlying `lifecycle-port` [`LifecycleMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &LifecycleMemberDeclaration {
        &self.member_declaration
    }

    /// Consumes this wrapper and returns the owned [`LifecycleMemberDeclaration`].
    #[must_use]
    pub fn into_member_declaration(self) -> LifecycleMemberDeclaration {
        self.member_declaration
    }
}

/// Strict four-slot trusted standalone entrypoint deriving a [`LifecycleMemberDeclaration`] for macOS `launchd`.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-FROM-VALIDATED-USER-AGENT, BRANCH-DECLARE-LAUNCHD-LIFECYCLE
/// // Contract: declare_launchd_lifecycle derives an infallible LifecycleMemberDeclaration narrowed to validated settings.
/// // Arrange: validated default LaunchdLifecycleSettings (UserAgent) and fieldless deps/params.
/// // Act: call declare_launchd_lifecycle(&deps, params, DeclareLaunchdLifecyclePayload { settings: &settings }).
/// // Assert: returns a LifecycleMemberDeclaration for Launchd on MacOs narrowed to UserPersistent and UserPrincipalSingleInstance.
/// use std::collections::BTreeSet;
///
/// use adapter_lifecycle_launchd::declaration::{
///     DeclareLaunchdLifecycleDeps, DeclareLaunchdLifecycleFn, DeclareLaunchdLifecycleParams,
///     DeclareLaunchdLifecyclePayload, declare_launchd_lifecycle,
/// };
/// use adapter_lifecycle_launchd::settings::{
///     AdmitLaunchdSettingsBytesDeps, AdmitLaunchdSettingsBytesParams, LaunchdSettingsError,
///     admit_launchd_settings_bytes,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecyclePrivilegeScope,
/// };
///
/// // Arrange
/// let settings = admit_launchd_settings_bytes(
///     &AdmitLaunchdSettingsBytesDeps {},
///     AdmitLaunchdSettingsBytesParams {},
///     b"{}",
/// )?;
/// let entrypoint: DeclareLaunchdLifecycleFn = declare_launchd_lifecycle;
/// let deps = DeclareLaunchdLifecycleDeps {};
/// let params = DeclareLaunchdLifecycleParams {};
/// let payload = DeclareLaunchdLifecyclePayload {
///     settings: &settings,
/// };
///
/// // Act
/// let member_declaration = entrypoint(&deps, params, payload);
///
/// // Assert
/// assert_eq!(member_declaration.identifier(), LifecycleIdentifier::Launchd);
/// assert_eq!(member_declaration.host_platform(), LifecycleHostPlatform::MacOs);
/// assert_eq!(
///     member_declaration.accepted_privilege_scopes(),
///     &BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])
/// );
/// assert_eq!(
///     member_declaration.accepted_lock_scopes(),
///     &BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])
/// );
/// # Ok::<(), LaunchdSettingsError>(())
/// ```
#[must_use]
pub fn declare_launchd_lifecycle(
    _deps: &DeclareLaunchdLifecycleDeps,
    _params: DeclareLaunchdLifecycleParams,
    payload: DeclareLaunchdLifecyclePayload<'_>,
) -> DeclareLaunchdLifecycleReturn {
    LaunchdLifecycleDeclaration::from_validated(payload.settings).into_member_declaration()
}
