//! Static `LifecycleMemberDeclaration` for `LifecycleIdentifier::ScheduledTask` (`LifecycleHostPlatform::Windows`, `LifecyclePrivilegeScope::UserPersistent`, `LifecycleLockScope::UserPrincipalSingleInstance`, compensable and resumable finality modes) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`lifecycle_port::declaration`].
//!
//! This plan-only adapter declaration folder produces the static pre-fold `LifecycleMemberDeclaration` for `adapter-lifecycle-scheduled-task` with zero `Default`, `Arc`, `Rc`, `tracing`, or `unsafe` obligations, zero `bench.rs`, and zero process-boundary I/O.
//! Platform (`LifecycleHostPlatform::Windows`), privilege scope (`LifecyclePrivilegeScope::UserPersistent`), single-instance lock scope (`LifecycleLockScope::UserPrincipalSingleInstance`), principal-width admission (`EvmBytes20` and `ProtocolBytes64`), finality profile (`Compensable` and `Resumable`), and crash-repetition classification are fixed non-configurable Windows Task Scheduler constants rather than runtime settings, so admitted `ScheduledTaskLifecycleSettings` values from [`crate::settings`] cannot widen host platform, elevation scope, or lock authority.
//!
//! Requirements:
//! - `SI-06@v2`
//! - `IC-03@v2`
//!
//! Architectural surface and owned types:
//! - Non-configurable Windows Task Scheduler declaration constants (pairing with `SCHEDULED_TASK_LIFECYCLE_IDENTIFIER`, `SCHEDULED_TASK_HOST_PLATFORM`, `SCHEDULED_TASK_PRIVILEGE_SCOPE`, and `SCHEDULED_TASK_LOCK_SCOPE` from [`crate::settings`]):
//!   - `SCHEDULED_TASK_PRIVILEGE_ADMISSION: LifecyclePrivilegeScopeAdmission = LifecyclePrivilegeScopeAdmission::UserPersistentOnly` (confining Task Scheduler persistence to elevation-free user sessions under `LifecyclePrivilegeScope::UserPersistent` without UAC or Windows SCM administrator privileges).
//!   - `SCHEDULED_TASK_LOCK_ADMISSION: LifecycleLockScopeAdmission = LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly` (confining single-instance lock custody to the owning user principal under `LifecycleLockScope::UserPrincipalSingleInstance`).
//!   - `SCHEDULED_TASK_PRINCIPAL_ADMISSION: LifecyclePrincipalWidthAdmission = LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64` (admitting both `PrincipalIdFormDescriptor::EvmBytes20` and `PrincipalIdFormDescriptor::ProtocolBytes64` from [`protocol_products::deployment_identity`] alongside `CompatibilitySuiteIdFormDescriptor::CanonicalBytes64` and `MerkleCodecKind::{FieldFrame, EvmAbi}` from [`protocol_products::merkle_commitment`]).
//!   - `SCHEDULED_TASK_FINALITY_PROFILE: LifecycleMemberFinalityProfile = LifecycleMemberFinalityProfile::CompensableAndResumable { primary_finality: LifecycleFinalitySpec::Compensable { refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission, default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState } }` (admitting both provisional `Compensable` install/update sagas with `FinalizeService`/`CompensateService` completion and idempotent `Resumable` retry-to-completion, while forbidding post-effect refusals).
//!   - `SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS: [LifecyclePrimaryMutationOperation; 3] = [LifecyclePrimaryMutationOperation::StartService, LifecyclePrimaryMutationOperation::StopService, LifecyclePrimaryMutationOperation::RestartService]` (strictly ascending `Ord` order; imperative Windows Task Scheduler runtime transitions may re-dispatch if a crash occurs between issuing the supervisor signal and recording settlement, whereas `AcquireLock`, `ReleaseLock`, `InstallService`, `EnableService`, and `RemoveService` remain `LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState`).
//!   - `SCHEDULED_TASK_HAS_INNER_FAMILY_SELECTIONS: bool = false` (matching `LifecycleMemberDeclaration::has_inner_family_selections`; `adapter-lifecycle-scheduled-task` receives holder-scoped `filesystem-port` and `idempotency-store-port` handles directly from the composition root rather than selecting inner stage families).
//! - Strict four-slot standalone declaration signature (infallible direct return, zero `Default`, zero per-function return wrapper):
//!   - `ScheduledTaskDeclarationDeps {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default`, zero port collaborators), exposing `pub const fn empty() -> Self`.
//!   - `ScheduledTaskDeclarationParams {}` (fieldless, `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, zero `Default`; all platform, privilege, lock, principal, and finality policies are compile-time constants), exposing `pub const fn empty() -> Self`.
//!   - `ScheduledTaskDeclarationPayload { pub settings: ScheduledTaskLifecycleSettings }` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero `Default`) carrying the pre-fold admitted `ScheduledTaskLifecycleSettings` from [`crate::settings`].
//!   - `ScheduledTaskDeclarationReturn = LifecycleMemberDeclaration` (direct infallible return from [`lifecycle_port::declaration`], because `LifecycleMemberDeclaration::new` is infallible over closed invariant-preserving sums and `ScheduledTaskLifecycleSettings` is already validated).
//!   - `ScheduledTaskDeclarationFn = fn(&ScheduledTaskDeclarationDeps, ScheduledTaskDeclarationParams, ScheduledTaskDeclarationPayload) -> ScheduledTaskDeclarationReturn`.
//!   - Primary function `pub fn declare_scheduled_task_lifecycle(deps: &ScheduledTaskDeclarationDeps, params: ScheduledTaskDeclarationParams, payload: ScheduledTaskDeclarationPayload) -> ScheduledTaskDeclarationReturn`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for `ScheduledTaskDeclarationDeps` (`ScheduledTaskDeclarationDepsOverrides`, `build_scheduled_task_declaration_deps`), `ScheduledTaskDeclarationParams` (`ScheduledTaskDeclarationParamsOverrides`, `build_scheduled_task_declaration_params`), and `ScheduledTaskDeclarationPayload` (`ScheduledTaskDeclarationPayloadOverrides`, `build_scheduled_task_declaration_payload`, delegating default `settings` to `build_scheduled_task_lifecycle_settings` from [`crate::settings`]).
//!   - Function mock `mock_declare_scheduled_task_lifecycle` matching `ScheduledTaskDeclarationFn`, returning the static `LifecycleMemberDeclaration` without external I/O.
//!   - Convenience builder `build_scheduled_task_member_declaration() -> LifecycleMemberDeclaration` delegating to `declare_scheduled_task_lifecycle` over `build_scheduled_task_declaration_deps`, `build_scheduled_task_declaration_params`, and `build_scheduled_task_declaration_payload`.
//!
//! Branches (`ScheduledTaskDeclarationDeps::empty` and `ScheduledTaskDeclarationParams::empty`):
//! - `BRANCH-EMPTY-CONSTRUCTORS`:
//!   Condition: caller constructs `ScheduledTaskDeclarationDeps::empty()` or `ScheduledTaskDeclarationParams::empty()`.
//!   Decision: returns the fieldless zero-collaborator deps or zero-parameter params value without `Default` derivation.
//!   Dependency: none.
//!   Outcome: returns `ScheduledTaskDeclarationDeps {}` or `ScheduledTaskDeclarationParams {}`.
//!
//! Branches (`declare_scheduled_task_lifecycle`):
//! - `BRANCH-DECLARE-STATIC-MEMBER-DECLARATION`:
//!   Condition: `declare_scheduled_task_lifecycle(deps, params, payload)` is invoked with any admitted `ScheduledTaskLifecycleSettings` inside `payload.settings` (defaulted or explicitly overridden in [`crate::settings`]).
//!   Decision: reads fixed non-configurable `identifier` (`LifecycleIdentifier::ScheduledTask`) and `host_platform` (`LifecycleHostPlatform::Windows`) from `payload.settings`, pairs them with `SCHEDULED_TASK_PRIVILEGE_ADMISSION`, `SCHEDULED_TASK_LOCK_ADMISSION`, `SCHEDULED_TASK_PRINCIPAL_ADMISSION`, `SCHEDULED_TASK_FINALITY_PROFILE`, and `BTreeSet::from(SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS)`, and constructs the static member declaration via infallible `LifecycleMemberDeclaration::new`.
//!   Dependency: `ScheduledTaskLifecycleSettings::lifecycle_identifier` and `ScheduledTaskLifecycleSettings::host_platform` from [`crate::settings`], and `LifecycleMemberDeclaration::new` from [`lifecycle_port::declaration`].
//!   Outcome: returns `LifecycleMemberDeclaration` with `identifier() == LifecycleIdentifier::ScheduledTask`, `host_platform() == LifecycleHostPlatform::Windows`, `has_inner_family_selections() == false`, `accepted_privilege_scopes()` equal to `{LifecyclePrivilegeScope::UserPersistent}` (matching `payload.settings.privilege_scope()`), `accepted_lock_scopes()` equal to `{LifecycleLockScope::UserPrincipalSingleInstance}` (matching `payload.settings.lock_scope()`), `accepted_principal_id_forms()` equal to `{EvmBytes20, ProtocolBytes64}` from [`protocol_products::deployment_identity`], `accepted_suite_id_forms()` equal to `{CanonicalBytes64}`, and `accepted_binary_root_codecs()` equal to `{FieldFrame, EvmAbi}` from [`protocol_products::merkle_commitment`].
//!   Its `accepted_operations()` contains all twelve `LifecycleOperationKind` variants (including `FinalizeService` and `CompensateService` aligned with `ExecutionIdempotencyScopeKind` from [`boundary_wrappers::idempotency_primitives`]), `accepted_finality_modes()` equals `{Compensable, Resumable}`, `finality_declaration()` reports `Compensable` with `PreEffectOnly`, `DeduplicatedByServiceState`, `can_refuse_after_admission() == true`, and `refusal_can_follow_own_effect() == false`, and `crash_repeating_operations()` equals `{StartService, StopService, RestartService}` (`MayRepeatAfterCrash` on `crash_repetition_for_operation`, with all other operations reporting `DeduplicatedByServiceState`).
//!   Its `accepted_command_forms()`, `accepted_authorization_slots()` (backed by `SingleUseFormDescriptor::PublicUnscoped` from [`boundary_wrappers::single_use_wrapper`] and secret-free `KeyedDigest` compatibility from [`boundary_wrappers::secret_wrapper`]), and `emitted_outcome_forms()` are scoped strictly to `Windows`, `UserPersistent`, and `UserPrincipalSingleInstance` across both principal widths and both Merkle codecs, invariant across all admitted `ScheduledTaskLifecycleSettings` values.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::collections::BTreeSet;

use lifecycle_port::declaration::{LifecycleMemberDeclaration, LifecycleMemberDeclarationParams};

impl ScheduledTaskDeclarationDeps {
    /// Constructs the fieldless zero-collaborator dependency bag without `Default` derivation.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, BRANCH-EMPTY-CONSTRUCTORS
    /// // Contract: ScheduledTaskDeclarationDeps::empty constructs the fieldless Copy deps value.
    /// // Arrange: const empty() constructor.
    /// // Act: invoke ScheduledTaskDeclarationDeps::empty().
    /// // Assert: equals ScheduledTaskDeclarationDeps {}.
    /// use adapter_lifecycle_scheduled_task::declaration::ScheduledTaskDeclarationDeps;
    ///
    /// // Arrange
    /// const DEPS: ScheduledTaskDeclarationDeps = ScheduledTaskDeclarationDeps::empty();
    ///
    /// // Act
    /// let runtime_deps = ScheduledTaskDeclarationDeps::empty();
    ///
    /// // Assert
    /// assert_eq!(DEPS, ScheduledTaskDeclarationDeps {});
    /// assert_eq!(runtime_deps, DEPS);
    /// ```
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

impl ScheduledTaskDeclarationParams {
    /// Constructs the fieldless zero-parameter bag without `Default` derivation.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: SI-06@v2, IC-03@v2, BRANCH-EMPTY-CONSTRUCTORS
    /// // Contract: ScheduledTaskDeclarationParams::empty constructs the fieldless Copy params value.
    /// // Arrange: const empty() constructor.
    /// // Act: invoke ScheduledTaskDeclarationParams::empty().
    /// // Assert: equals ScheduledTaskDeclarationParams {}.
    /// use adapter_lifecycle_scheduled_task::declaration::ScheduledTaskDeclarationParams;
    ///
    /// // Arrange
    /// const PARAMS: ScheduledTaskDeclarationParams = ScheduledTaskDeclarationParams::empty();
    ///
    /// // Act
    /// let runtime_params = ScheduledTaskDeclarationParams::empty();
    ///
    /// // Assert
    /// assert_eq!(PARAMS, ScheduledTaskDeclarationParams {});
    /// assert_eq!(runtime_params, PARAMS);
    /// ```
    #[must_use]
    pub const fn empty() -> Self {
        Self {}
    }
}

/// Produces the static pre-fold [`LifecycleMemberDeclaration`] for `LifecycleIdentifier::ScheduledTask` (`SI-06@v2`, `IC-03@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-EMPTY-CONSTRUCTORS, BRANCH-DECLARE-STATIC-MEMBER-DECLARATION
/// // Contract: declare_scheduled_task_lifecycle emits the static Windows UserPersistent UserPrincipalSingleInstance LifecycleMemberDeclaration over admitted ScheduledTaskLifecycleSettings.
/// // Arrange: admitted ScheduledTaskLifecycleSettings from minimal v1 JSON and fieldless deps/params.
/// // Act: invoke declare_scheduled_task_lifecycle(&deps, params, payload).
/// // Assert: identifier is ScheduledTask, host_platform is Windows, privilege/lock scopes are UserPersistent and UserPrincipalSingleInstance, and crash_repetition_for_operation classifies StartService as MayRepeatAfterCrash and InstallService as DeduplicatedByServiceState.
/// use std::collections::BTreeSet;
///
/// use adapter_lifecycle_scheduled_task::declaration::{
///     ScheduledTaskDeclarationDeps, ScheduledTaskDeclarationParams,
///     ScheduledTaskDeclarationPayload, declare_scheduled_task_lifecycle,
/// };
/// use adapter_lifecycle_scheduled_task::settings::{
///     ScheduledTaskSettingsAdmissionDeps, ScheduledTaskSettingsAdmissionParams,
///     ScheduledTaskSettingsError, admit_scheduled_task_settings,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleCrashRepetitionBehavior, LifecycleHostPlatform, LifecycleIdentifier,
///     LifecycleLockScope, LifecycleOperationKind, LifecyclePrivilegeScope,
/// };
/// use serde_json::json;
///
/// // Arrange
/// let settings = admit_scheduled_task_settings(
///     &ScheduledTaskSettingsAdmissionDeps {},
///     ScheduledTaskSettingsAdmissionParams {},
///     json!({
///         "schema_version": "v1",
///         "lock_root": "C:\\Users\\holder\\ChainTorrent\\locks"
///     }),
/// )?;
/// let deps = ScheduledTaskDeclarationDeps::empty();
/// let params = ScheduledTaskDeclarationParams::empty();
/// let payload = ScheduledTaskDeclarationPayload { settings };
///
/// // Act
/// let declaration = declare_scheduled_task_lifecycle(&deps, params, payload);
///
/// // Assert
/// assert_eq!(declaration.identifier(), LifecycleIdentifier::ScheduledTask);
/// assert_eq!(declaration.host_platform(), LifecycleHostPlatform::Windows);
/// assert!(!declaration.has_inner_family_selections());
/// assert_eq!(
///     declaration.accepted_privilege_scopes(),
///     &BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])
/// );
/// assert_eq!(
///     declaration.accepted_lock_scopes(),
///     &BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])
/// );
/// assert_eq!(
///     declaration.crash_repetition_for_operation(LifecycleOperationKind::StartService),
///     LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
/// );
/// assert_eq!(
///     declaration.crash_repetition_for_operation(LifecycleOperationKind::InstallService),
///     LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
/// );
/// # Ok::<(), ScheduledTaskSettingsError>(())
/// ```
#[must_use]
pub fn declare_scheduled_task_lifecycle(
    _deps: &ScheduledTaskDeclarationDeps,
    _params: ScheduledTaskDeclarationParams,
    payload: ScheduledTaskDeclarationPayload,
) -> ScheduledTaskDeclarationReturn {
    LifecycleMemberDeclaration::new(LifecycleMemberDeclarationParams {
        identifier: payload.settings.lifecycle_identifier(),
        host_platform: payload.settings.host_platform(),
        privilege_admission: SCHEDULED_TASK_PRIVILEGE_ADMISSION,
        lock_admission: SCHEDULED_TASK_LOCK_ADMISSION,
        principal_admission: SCHEDULED_TASK_PRINCIPAL_ADMISSION,
        finality_profile: SCHEDULED_TASK_FINALITY_PROFILE,
        crash_repeating_primary_mutations: BTreeSet::from(SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS),
    })
}
