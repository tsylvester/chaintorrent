//! Static and settings-narrowed `LifecycleMemberDeclaration` for `LifecycleIdentifier::Systemd` (`LifecycleHostPlatform::Linux`, `SystemElevated` and `UserPersistent`, compensable and resumable finality) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`lifecycle_port::declaration`].
//!
//! This folder sits immediately above [`crate::settings`] inside `adapter-lifecycle-systemd` with zero Linux `systemd` D-Bus handles, `systemctl` child processes, runtime I/O, or `tracing` dependencies and constructs the pre-fold `LifecycleMemberDeclaration` advertised by `adapter-lifecycle-systemd` to `lifecycle-port` acceptance and the composition-root DAG fold.
//! Both the full static capability declaration and the holder-configured settings-narrowed declaration bind infallibly to `LifecycleIdentifier::Systemd`, `LifecycleHostPlatform::Linux`, both `PrincipalIdFormDescriptor::EvmBytes20` and `PrincipalIdFormDescriptor::ProtocolBytes64` from [`protocol_products::deployment_identity`], and `has_inner_family_selections() == false`.
//! Admitted forms cover universal `MerkleRootForm::PlaintextPublic` (`CtMerkle512_4kV1`) binary commitments across `MerkleCodecKind::FieldFrame` and `MerkleCodecKind::EvmAbi` from [`protocol_products::merkle_commitment`], `SingleUseFormDescriptor::PublicUnscoped` (`PresenceConfirmationNonce`, zero `SecretCustodyClass::MemoryOnly` custody from [`boundary_wrappers::secret_wrapper`]) single-use authorizations from [`boundary_wrappers::single_use_wrapper`], and `ExecutionIdempotencyScopeKind` saga-completion scopes with `OutputSlotCustodyMode::PublicMultiUse` settled-outcome replay from [`boundary_wrappers::idempotency_primitives`].
//! Because [`crate::settings`] already validates that `SystemdLifecycleSettings::allowed_privilege_scopes` and `SystemdLifecycleSettings::allowed_lock_scopes` are non-empty subsets of their respective two-variant closed enums, narrowing from `&SystemdLifecycleSettings` into `LifecycleMemberDeclaration` via `SystemdLifecycleDeclaration::from_validated` is total and infallible with zero unreachable error paths.
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types (zero production `Default`, `Arc`, `Rc`, `tracing`, or `unsafe`):
//! - Fixed Linux `systemd` member-declaration constants (`SI-06@v2`, `IC-03@v2`):
//!   - `SYSTEMD_DECLARATION_IDENTIFIER: LifecycleIdentifier = SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER` (`LifecycleIdentifier::Systemd`) and `SYSTEMD_DECLARATION_HOST_PLATFORM: LifecycleHostPlatform = SYSTEMD_LIFECYCLE_HOST_PLATFORM` (`LifecycleHostPlatform::Linux`) re-exporting the non-configurable member and platform constants from [`crate::settings`] and [`lifecycle_port::declaration`].
//!   - `SYSTEMD_DECLARATION_PRIVILEGE_ADMISSION: LifecyclePrivilegeScopeAdmission = LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent` — full static capability covering both privileged Linux system units (`SystemElevated`) and elevation-free persistent user units (`UserPersistent`, `SI-06@v2`).
//!   - `SYSTEMD_DECLARATION_LOCK_ADMISSION: LifecycleLockScopeAdmission = LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance` — full static capability covering both machine-wide and per-user-principal single-instance daemon locks (`IC-03@v2`).
//!   - `SYSTEMD_DECLARATION_PRINCIPAL_ADMISSION: LifecyclePrincipalWidthAdmission = LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64` — admits both `Base` EVM `bytes20` and first-party `Chain_PQ` `bytes64` holder principals from [`protocol_products::deployment_identity`].
//!   - `SYSTEMD_DECLARATION_FINALITY_PROFILE: LifecycleMemberFinalityProfile = LifecycleMemberFinalityProfile::CompensableAndResumable { primary_finality: LifecycleFinalitySpec::Compensable { refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission, default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState } }`.
//!     Rationale: Linux `systemd` installation and update sagas run provisionally under `Compensable` finality (automatically admitting `FinalizeService` under `ExecutionIdempotencyScopeKind::SagaFinalizer` and `CompensateService` under `ExecutionIdempotencyScopeKind::SagaCompensation` from [`boundary_wrappers::idempotency_primitives`]), while operational lifecycle transitions run idempotently under `Resumable` finality; post-admission value refusals occur strictly pre-effect before mutating `systemd` units or locks, and post-effect failures surface as `SettledPostEffectFailure` or `AmbiguousInFlightFailure` rather than `ValueRefusal`.
//!   - `SYSTEMD_CRASH_REPEATING_PRIMARY_MUTATIONS: [LifecyclePrimaryMutationOperation; 1] = [LifecyclePrimaryMutationOperation::RestartService]`.
//!     Rationale: lock acquisition/release and unit install/start/stop/enable/remove are observable and deduplicated by `systemd` unit and lock state (`DeduplicatedByServiceState`), whereas a crash between dispatching `systemctl restart` on an already-running unit and recording settlement leaves the unit `Running` and allows retry under the same idempotency key to repeat the restart (`MayRepeatAfterCrash`, `IC-03@v2`).
//!   - `SYSTEMD_INNER_FAMILY_SELECTIONS: bool = false` — matches `LifecycleMemberDeclaration::has_inner_family_selections() == false` because `adapter-lifecycle-systemd` receives holder-scoped `IFilesystemPort` and `IIdempotencyStorePort` collaborators directly from the composition root rather than selecting inner stage families.
//! - Owned declaration wrapper `SystemdLifecycleDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Send + Sync + 'static`, zero `Default`, private fields):
//!   - Holds private `privilege_admission: LifecyclePrivilegeScopeAdmission`, `lock_admission: LifecycleLockScopeAdmission`, and `member_declaration: LifecycleMemberDeclaration` constructed infallibly via `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   - Infallible constructors:
//!     - `pub fn static_declaration() -> Self` — constructs the full static Linux `systemd` member declaration across both privilege scopes and both lock scopes.
//!     - `pub fn from_validated(settings: &SystemdLifecycleSettings) -> Self` — narrows `privilege_admission` from `settings.allowed_privilege_scopes()` and `lock_admission` from `settings.allowed_lock_scopes()` infallibly without re-validating non-emptiness already proven by [`crate::settings`], and seals the narrowed `LifecycleMemberDeclaration`.
//!   - Read-only projections: `member_declaration(&self) -> &LifecycleMemberDeclaration`, `into_member_declaration(self) -> LifecycleMemberDeclaration`, `identifier(&self) -> LifecycleIdentifier`, `host_platform(&self) -> LifecycleHostPlatform`, `privilege_admission(&self) -> LifecyclePrivilegeScopeAdmission`, `lock_admission(&self) -> LifecycleLockScopeAdmission`, `principal_admission(&self) -> LifecyclePrincipalWidthAdmission`, `finality_profile(&self) -> LifecycleMemberFinalityProfile`, `has_inner_family_selections(&self) -> bool`, and `crash_repetition_for_operation(&self, operation: LifecycleOperationKind) -> LifecycleCrashRepetitionBehavior`.
//! - Primary four-slot standalone declaration entrypoint (trusted infallible form with fieldless `Deps` and `Params`, zero `Default` impls, zero unreachable `Result` error arm):
//!   - `DeclareSystemdLifecycleDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `DeclareSystemdLifecycleParams {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `DeclareSystemdLifecyclePayload<'a> { pub settings: Option<&'a SystemdLifecycleSettings> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`).
//!   - `SystemdLifecycleDeclarationReturn = SystemdLifecycleDeclaration` and `DeclareSystemdLifecycleFn = for<'a> fn(&DeclareSystemdLifecycleDeps, DeclareSystemdLifecycleParams, DeclareSystemdLifecyclePayload<'a>) -> SystemdLifecycleDeclarationReturn`.
//!   - `pub fn declare_systemd_lifecycle(deps: &DeclareSystemdLifecycleDeps, params: DeclareSystemdLifecycleParams, payload: DeclareSystemdLifecyclePayload<'_>) -> SystemdLifecycleDeclarationReturn`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders (zero `Default` bounds, zero enum builders on closed sets):
//!   - `DeclareSystemdLifecyclePayloadOverrides<'a> { pub settings: Option<Option<&'a SystemdLifecycleSettings>> }` and `build_declare_systemd_lifecycle_payload<'a>(overrides: DeclareSystemdLifecyclePayloadOverrides<'a>) -> DeclareSystemdLifecyclePayload<'a>` (defaulting `settings` to `None`).
//!   - `build_systemd_lifecycle_declaration(settings: Option<&SystemdLifecycleSettings>) -> SystemdLifecycleDeclaration` delegating to `declare_systemd_lifecycle`.
//!   - Implementation files for this unit include `src/declaration/interface.rs`, `src/declaration/mock.rs`, `src/declaration/test.rs`, and `src/declaration/mod.rs`.
//!
//! Branches (`SystemdLifecycleDeclaration::static_declaration`):
//! - `BRANCH-STATIC-DECLARATION-FULL-CAPABILITY`: Condition: `SystemdLifecycleDeclaration::static_declaration()` is called.
//!   Decision: constructs `LifecycleMemberDeclarationParams` with `SYSTEMD_DECLARATION_IDENTIFIER`, `SYSTEMD_DECLARATION_HOST_PLATFORM`, `SYSTEMD_DECLARATION_PRIVILEGE_ADMISSION`, `SYSTEMD_DECLARATION_LOCK_ADMISSION`, `SYSTEMD_DECLARATION_PRINCIPAL_ADMISSION`, `SYSTEMD_DECLARATION_FINALITY_PROFILE`, and `BTreeSet::from(SYSTEMD_CRASH_REPEATING_PRIMARY_MUTATIONS)` and delegates infallibly to `LifecycleMemberDeclaration::new` (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `SystemdLifecycleDeclaration` admitting `{SystemElevated, UserPersistent}`, `{MachineSingleInstance, UserPrincipalSingleInstance}`, `{EvmBytes20, ProtocolBytes64}`, `{Compensable, Resumable}` (with `FinalizeService` and `CompensateService`), `RestartService` as `MayRepeatAfterCrash`, and `has_inner_family_selections() == false`.
//!
//! Branches (`SystemdLifecycleDeclaration::from_validated(settings: &SystemdLifecycleSettings) -> SystemdLifecycleDeclaration`):
//! - `BRANCH-FROM-VALIDATED-PRIVILEGE-SYSTEM-ONLY`: Condition: `settings.allowed_privilege_scopes()` contains `LifecyclePrivilegeScope::SystemElevated` and excludes `LifecyclePrivilegeScope::UserPersistent`.
//!   Decision: maps the validated non-empty privilege-scope set infallibly to `LifecyclePrivilegeScopeAdmission::SystemElevatedOnly` (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: `SystemdLifecycleSettings::allowed_privilege_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `SystemdLifecycleDeclaration` with `privilege_admission() == SystemElevatedOnly` and `member_declaration().accepted_privilege_scopes()` containing `{SystemElevated}` alone.
//! - `BRANCH-FROM-VALIDATED-PRIVILEGE-USER-ONLY`: Condition: `settings.allowed_privilege_scopes()` contains `LifecyclePrivilegeScope::UserPersistent` and excludes `LifecyclePrivilegeScope::SystemElevated`.
//!   Decision: maps the validated non-empty privilege-scope set infallibly to `LifecyclePrivilegeScopeAdmission::UserPersistentOnly` (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: `SystemdLifecycleSettings::allowed_privilege_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `SystemdLifecycleDeclaration` with `privilege_admission() == UserPersistentOnly` and `member_declaration().accepted_privilege_scopes()` containing `{UserPersistent}` alone.
//! - `BRANCH-FROM-VALIDATED-PRIVILEGE-BOTH`: Condition: `settings.allowed_privilege_scopes()` contains both `LifecyclePrivilegeScope::SystemElevated` and `LifecyclePrivilegeScope::UserPersistent`.
//!   Decision: maps the validated privilege-scope set infallibly to `LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent` (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: `SystemdLifecycleSettings::allowed_privilege_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `SystemdLifecycleDeclaration` with `privilege_admission() == SystemElevatedAndUserPersistent` and `member_declaration().accepted_privilege_scopes()` containing `{SystemElevated, UserPersistent}`.
//! - `BRANCH-FROM-VALIDATED-LOCK-MACHINE-ONLY`: Condition: `settings.allowed_lock_scopes()` contains `LifecycleLockScope::MachineSingleInstance` and excludes `LifecycleLockScope::UserPrincipalSingleInstance`.
//!   Decision: maps the validated non-empty lock-scope set infallibly to `LifecycleLockScopeAdmission::MachineSingleInstanceOnly` (`IC-03@v2`).
//!   Dependency: `SystemdLifecycleSettings::allowed_lock_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `SystemdLifecycleDeclaration` with `lock_admission() == MachineSingleInstanceOnly` and `member_declaration().accepted_lock_scopes()` containing `{MachineSingleInstance}` alone.
//! - `BRANCH-FROM-VALIDATED-LOCK-USER-PRINCIPAL-ONLY`: Condition: `settings.allowed_lock_scopes()` contains `LifecycleLockScope::UserPrincipalSingleInstance` and excludes `LifecycleLockScope::MachineSingleInstance`.
//!   Decision: maps the validated non-empty lock-scope set infallibly to `LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly` (`IC-03@v2`).
//!   Dependency: `SystemdLifecycleSettings::allowed_lock_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `SystemdLifecycleDeclaration` with `lock_admission() == UserPrincipalSingleInstanceOnly` and `member_declaration().accepted_lock_scopes()` containing `{UserPrincipalSingleInstance}` alone.
//! - `BRANCH-FROM-VALIDATED-LOCK-BOTH`: Condition: `settings.allowed_lock_scopes()` contains both `LifecycleLockScope::MachineSingleInstance` and `LifecycleLockScope::UserPrincipalSingleInstance`.
//!   Decision: maps the validated lock-scope set infallibly to `LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance` (`IC-03@v2`).
//!   Dependency: `SystemdLifecycleSettings::allowed_lock_scopes` from [`crate::settings`] and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `SystemdLifecycleDeclaration` with `lock_admission() == MachineAndUserPrincipalSingleInstance` and `member_declaration().accepted_lock_scopes()` containing `{MachineSingleInstance, UserPrincipalSingleInstance}`.
//!
//! Branches (`SystemdLifecycleDeclaration` read-only accessors, `into_member_declaration`, and `crash_repetition_for_operation`):
//! - `BRANCH-DECLARATION-ACCESSORS-AND-PROJECTIONS`: Condition: any `SystemdLifecycleDeclaration` is queried via `member_declaration`, `into_member_declaration`, `identifier`, `host_platform`, `privilege_admission`, `lock_admission`, `principal_admission`, `finality_profile`, or `has_inner_family_selections`.
//!   Decision: returns the stored `LifecycleMemberDeclaration` reference or owned value, fixed `LifecycleIdentifier::Systemd`, `LifecycleHostPlatform::Linux`, `EvmBytes20AndProtocolBytes64`, `CompensableAndResumable` finality profile, narrowed scope admissions, and `false` on `has_inner_family_selections`.
//!   Dependency: `LifecycleMemberDeclaration::has_inner_family_selections` from [`lifecycle_port::declaration`].
//!   Outcome: returns the exact sealed declaration projections with zero mutation and zero fallible checks.
//! - `BRANCH-DECLARATION-CRASH-REPETITION-RESTART`: Condition: `self.crash_repetition_for_operation(operation)` is called with `LifecycleOperationKind::RestartService`.
//!   Decision: delegates to `self.member_declaration.crash_repetition_for_operation(operation)`, resolving `RestartService` from `crash_repeating_operations` (`IC-03@v2`).
//!   Dependency: `LifecycleMemberDeclaration::crash_repetition_for_operation` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash`.
//! - `BRANCH-DECLARATION-CRASH-REPETITION-DEDUPLICATED`: Condition: `self.crash_repetition_for_operation(operation)` is called with any `LifecycleOperationKind` other than `RestartService`.
//!   Decision: delegates to `self.member_declaration.crash_repetition_for_operation(operation)`, classifying inspections, state-observable primary mutations, and saga completions under `DeduplicatedByServiceState` (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: `LifecycleMemberDeclaration::crash_repetition_for_operation` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState`.
//!
//! Branches (`declare_systemd_lifecycle(deps: &DeclareSystemdLifecycleDeps, params: DeclareSystemdLifecycleParams, payload: DeclareSystemdLifecyclePayload<'_>) -> SystemdLifecycleDeclarationReturn`):
//! - `BRANCH-DECLARE-STATIC-WHEN-SETTINGS-ABSENT`: Condition: `payload.settings` is `None`.
//!   Decision: delegates infallibly to `SystemdLifecycleDeclaration::static_declaration()` (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: `SystemdLifecycleDeclaration::static_declaration`.
//!   Outcome: returns the full static Linux `systemd` `SystemdLifecycleDeclaration`.
//! - `BRANCH-DECLARE-NARROWED-FROM-VALIDATED-SETTINGS`: Condition: `payload.settings` is `Some(settings)`.
//!   Decision: delegates infallibly to `SystemdLifecycleDeclaration::from_validated(settings)` (`SI-06@v2`, `IC-03@v2`).
//!   Dependency: `SystemdLifecycleDeclaration::from_validated`.
//!   Outcome: returns the settings-narrowed Linux `systemd` `SystemdLifecycleDeclaration`.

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
    LifecycleCrashRepetitionBehavior, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleLockScope, LifecycleLockScopeAdmission, LifecycleMemberDeclaration,
    LifecycleMemberDeclarationParams, LifecycleMemberFinalityProfile, LifecycleOperationKind,
    LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission,
};

use crate::settings::SystemdLifecycleSettings;

fn build_member_declaration(
    privilege_admission: LifecyclePrivilegeScopeAdmission,
    lock_admission: LifecycleLockScopeAdmission,
) -> LifecycleMemberDeclaration {
    LifecycleMemberDeclaration::new(LifecycleMemberDeclarationParams {
        identifier: SYSTEMD_DECLARATION_IDENTIFIER,
        host_platform: SYSTEMD_DECLARATION_HOST_PLATFORM,
        privilege_admission,
        lock_admission,
        principal_admission: SYSTEMD_DECLARATION_PRINCIPAL_ADMISSION,
        finality_profile: SYSTEMD_DECLARATION_FINALITY_PROFILE,
        crash_repeating_primary_mutations: BTreeSet::from(
            SYSTEMD_CRASH_REPEATING_PRIMARY_MUTATIONS,
        ),
    })
}

impl SystemdLifecycleDeclaration {
    /// Constructs the full static Linux `systemd` member declaration across both privilege scopes and both lock scopes (`SI-06@v2`, `IC-03@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, BRANCH-STATIC-DECLARATION-FULL-CAPABILITY, BRANCH-DECLARATION-CRASH-REPETITION-RESTART, BRANCH-DECLARATION-CRASH-REPETITION-DEDUPLICATED
    /// // Contract: SystemdLifecycleDeclaration::static_declaration admits full Linux systemd capabilities with RestartService as the sole crash-repeating mutation.
    /// // Arrange: static_declaration entrypoint.
    /// // Act: construct static_declaration and query identifier, host_platform, inner-family flag, and crash repetition.
    /// // Assert: Linux/Systemd invariants hold, RestartService returns MayRepeatAfterCrash, and StartService returns DeduplicatedByServiceState.
    /// use adapter_lifecycle_systemd::declaration::SystemdLifecycleDeclaration;
    /// use lifecycle_port::declaration::{
    ///     LifecycleCrashRepetitionBehavior, LifecycleHostPlatform, LifecycleIdentifier,
    ///     LifecycleOperationKind,
    /// };
    ///
    /// // Arrange
    /// let declaration = SystemdLifecycleDeclaration::static_declaration();
    ///
    /// // Act
    /// let restart_behavior =
    ///     declaration.crash_repetition_for_operation(LifecycleOperationKind::RestartService);
    /// let start_behavior =
    ///     declaration.crash_repetition_for_operation(LifecycleOperationKind::StartService);
    ///
    /// // Assert
    /// assert_eq!(declaration.identifier(), LifecycleIdentifier::Systemd);
    /// assert_eq!(declaration.host_platform(), LifecycleHostPlatform::Linux);
    /// assert!(!declaration.has_inner_family_selections());
    /// assert_eq!(
    ///     restart_behavior,
    ///     LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
    /// );
    /// assert_eq!(
    ///     start_behavior,
    ///     LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
    /// );
    /// ```
    #[must_use]
    pub fn static_declaration() -> Self {
        let privilege_admission = SYSTEMD_DECLARATION_PRIVILEGE_ADMISSION;
        let lock_admission = SYSTEMD_DECLARATION_LOCK_ADMISSION;
        let member_declaration = build_member_declaration(privilege_admission, lock_admission);
        Self {
            privilege_admission,
            lock_admission,
            member_declaration,
        }
    }

    /// Narrows the Linux `systemd` member declaration infallibly from validated [`SystemdLifecycleSettings`] (`SI-06@v2`, `IC-03@v2`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, BRANCH-FROM-VALIDATED-PRIVILEGE-USER-ONLY, BRANCH-FROM-VALIDATED-LOCK-USER-PRINCIPAL-ONLY
    /// // Contract: SystemdLifecycleDeclaration::from_validated narrows privilege and lock admissions to the validated settings subsets.
    /// // Arrange: default v1 SystemdLifecycleSettings admitted via admit_systemd_lifecycle_settings_bytes.
    /// // Act: construct SystemdLifecycleDeclaration::from_validated(&settings).
    /// // Assert: privilege_admission is UserPersistentOnly and lock_admission is UserPrincipalSingleInstanceOnly.
    /// use adapter_lifecycle_systemd::declaration::SystemdLifecycleDeclaration;
    /// use adapter_lifecycle_systemd::settings::{
    ///     AdmitSystemdLifecycleSettingsBytesDeps, AdmitSystemdLifecycleSettingsBytesParams,
    ///     SystemdLifecycleSettingsError, admit_systemd_lifecycle_settings_bytes,
    /// };
    /// use lifecycle_port::declaration::{
    ///     LifecycleLockScopeAdmission, LifecyclePrivilegeScopeAdmission,
    /// };
    ///
    /// // Arrange
    /// let settings = admit_systemd_lifecycle_settings_bytes(
    ///     &AdmitSystemdLifecycleSettingsBytesDeps {},
    ///     AdmitSystemdLifecycleSettingsBytesParams {},
    ///     br#"{"schema_version":"v1"}"#,
    /// )?;
    ///
    /// // Act
    /// let declaration = SystemdLifecycleDeclaration::from_validated(&settings);
    ///
    /// // Assert
    /// assert_eq!(
    ///     declaration.privilege_admission(),
    ///     LifecyclePrivilegeScopeAdmission::UserPersistentOnly
    /// );
    /// assert_eq!(
    ///     declaration.lock_admission(),
    ///     LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
    /// );
    /// # Ok::<(), SystemdLifecycleSettingsError>(())
    /// ```
    #[must_use]
    pub fn from_validated(settings: &SystemdLifecycleSettings) -> Self {
        let has_system = settings
            .allowed_privilege_scopes()
            .contains(&LifecyclePrivilegeScope::SystemElevated);
        let has_user = settings
            .allowed_privilege_scopes()
            .contains(&LifecyclePrivilegeScope::UserPersistent);
        let privilege_admission = if has_system && has_user {
            LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent
        } else if has_system {
            LifecyclePrivilegeScopeAdmission::SystemElevatedOnly
        } else {
            LifecyclePrivilegeScopeAdmission::UserPersistentOnly
        };

        let has_machine = settings
            .allowed_lock_scopes()
            .contains(&LifecycleLockScope::MachineSingleInstance);
        let has_user_principal = settings
            .allowed_lock_scopes()
            .contains(&LifecycleLockScope::UserPrincipalSingleInstance);
        let lock_admission = if has_machine && has_user_principal {
            LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance
        } else if has_machine {
            LifecycleLockScopeAdmission::MachineSingleInstanceOnly
        } else {
            LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
        };

        let member_declaration = build_member_declaration(privilege_admission, lock_admission);
        Self {
            privilege_admission,
            lock_admission,
            member_declaration,
        }
    }

    /// Borrows the sealed [`LifecycleMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &LifecycleMemberDeclaration {
        &self.member_declaration
    }

    /// Consumes this wrapper and returns the owned [`LifecycleMemberDeclaration`].
    #[must_use]
    pub fn into_member_declaration(self) -> LifecycleMemberDeclaration {
        self.member_declaration
    }

    /// Returns the fixed member identifier (`LifecycleIdentifier::Systemd`).
    #[must_use]
    pub const fn identifier(&self) -> LifecycleIdentifier {
        self.member_declaration.identifier()
    }

    /// Returns the fixed host platform (`LifecycleHostPlatform::Linux`).
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        self.member_declaration.host_platform()
    }

    /// Returns the sealed privilege-scope admission subset.
    #[must_use]
    pub const fn privilege_admission(&self) -> LifecyclePrivilegeScopeAdmission {
        self.privilege_admission
    }

    /// Returns the sealed single-instance lock-scope admission subset.
    #[must_use]
    pub const fn lock_admission(&self) -> LifecycleLockScopeAdmission {
        self.lock_admission
    }

    /// Returns the fixed principal-width admission (`EvmBytes20AndProtocolBytes64`).
    #[must_use]
    pub const fn principal_admission(&self) -> LifecyclePrincipalWidthAdmission {
        SYSTEMD_DECLARATION_PRINCIPAL_ADMISSION
    }

    /// Returns the fixed member finality profile (`CompensableAndResumable`).
    #[must_use]
    pub const fn finality_profile(&self) -> LifecycleMemberFinalityProfile {
        SYSTEMD_DECLARATION_FINALITY_PROFILE
    }

    /// Returns whether this adapter selects inner stage families (`false`).
    #[must_use]
    pub const fn has_inner_family_selections(&self) -> bool {
        self.member_declaration.has_inner_family_selections()
    }

    /// Returns the crash-repetition classification for `operation` (`MayRepeatAfterCrash` for `RestartService`, `DeduplicatedByServiceState` otherwise).
    #[must_use]
    pub fn crash_repetition_for_operation(
        &self,
        operation: LifecycleOperationKind,
    ) -> LifecycleCrashRepetitionBehavior {
        self.member_declaration
            .crash_repetition_for_operation(operation)
    }
}

/// Constructs either the full static or settings-narrowed Linux `systemd` [`SystemdLifecycleDeclaration`] (`SI-06@v2`, `IC-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARE-STATIC-WHEN-SETTINGS-ABSENT, BRANCH-DECLARE-NARROWED-FROM-VALIDATED-SETTINGS, BRANCH-DECLARATION-ACCESSORS-AND-PROJECTIONS
/// // Contract: declare_systemd_lifecycle returns the full static declaration when settings is None and the narrowed declaration when settings is Some.
/// // Arrange: fieldless deps/params, None payload, and Some(&settings) payload admitted from minimal v1 JSON.
/// // Act: invoke declare_systemd_lifecycle with both payloads.
/// // Assert: None yields SystemElevatedAndUserPersistent and Some yields UserPersistentOnly matching from_validated.
/// use adapter_lifecycle_systemd::declaration::{
///     DeclareSystemdLifecycleDeps, DeclareSystemdLifecycleParams, DeclareSystemdLifecyclePayload,
///     SystemdLifecycleDeclaration, declare_systemd_lifecycle,
/// };
/// use adapter_lifecycle_systemd::settings::{
///     AdmitSystemdLifecycleSettingsBytesDeps, AdmitSystemdLifecycleSettingsBytesParams,
///     SystemdLifecycleSettingsError, admit_systemd_lifecycle_settings_bytes,
/// };
/// use lifecycle_port::declaration::LifecyclePrivilegeScopeAdmission;
///
/// // Arrange
/// let deps = DeclareSystemdLifecycleDeps {};
/// let params = DeclareSystemdLifecycleParams {};
/// let settings = admit_systemd_lifecycle_settings_bytes(
///     &AdmitSystemdLifecycleSettingsBytesDeps {},
///     AdmitSystemdLifecycleSettingsBytesParams {},
///     br#"{"schema_version":"v1"}"#,
/// )?;
///
/// // Act
/// let full = declare_systemd_lifecycle(&deps, params, DeclareSystemdLifecyclePayload { settings: None });
/// let narrowed = declare_systemd_lifecycle(
///     &deps,
///     params,
///     DeclareSystemdLifecyclePayload {
///         settings: Some(&settings),
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     full.privilege_admission(),
///     LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent
/// );
/// assert_eq!(
///     narrowed.privilege_admission(),
///     LifecyclePrivilegeScopeAdmission::UserPersistentOnly
/// );
/// assert_eq!(
///     narrowed.into_member_declaration(),
///     SystemdLifecycleDeclaration::from_validated(&settings).into_member_declaration()
/// );
/// # Ok::<(), SystemdLifecycleSettingsError>(())
/// ```
#[must_use]
pub fn declare_systemd_lifecycle(
    _deps: &DeclareSystemdLifecycleDeps,
    _params: DeclareSystemdLifecycleParams,
    payload: DeclareSystemdLifecyclePayload<'_>,
) -> SystemdLifecycleDeclarationReturn {
    match payload.settings {
        None => SystemdLifecycleDeclaration::static_declaration(),
        Some(settings) => SystemdLifecycleDeclaration::from_validated(settings),
    }
}
