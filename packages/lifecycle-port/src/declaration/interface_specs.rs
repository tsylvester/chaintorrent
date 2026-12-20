//! Closed non-empty admission subsets, declared-set field identifiers, and invariant-preserving finality specifications for [`super`].

use super::interface::LifecycleCrashRepetitionBehavior;

/// Closed non-empty privilege-scope admission subset for infallible member declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecyclePrivilegeScopeAdmission {
    /// Admits only [`super::LifecyclePrivilegeScope::SystemElevated`].
    SystemElevatedOnly,
    /// Admits only [`super::LifecyclePrivilegeScope::UserPersistent`].
    UserPersistentOnly,
    /// Admits both [`super::LifecyclePrivilegeScope::SystemElevated`] and [`super::LifecyclePrivilegeScope::UserPersistent`].
    SystemElevatedAndUserPersistent,
}

/// Closed non-empty lock-scope admission subset for infallible member declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleLockScopeAdmission {
    /// Admits only [`super::LifecycleLockScope::MachineSingleInstance`].
    MachineSingleInstanceOnly,
    /// Admits only [`super::LifecycleLockScope::UserPrincipalSingleInstance`].
    UserPrincipalSingleInstanceOnly,
    /// Admits both lock scopes.
    MachineAndUserPrincipalSingleInstance,
}

/// Closed non-empty principal-width admission subset for infallible member declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecyclePrincipalWidthAdmission {
    /// Admits only `EvmBytes20` principals.
    EvmBytes20Only,
    /// Admits only `ProtocolBytes64` principals.
    ProtocolBytes64Only,
    /// Admits both `EvmBytes20` and `ProtocolBytes64` principals.
    EvmBytes20AndProtocolBytes64,
}

/// Closed field identifier naming each required non-empty set on [`super::LifecycleMemberDeclarationBoundaryParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleDeclaredSetField {
    /// `accepted_privilege_scopes`.
    AcceptedPrivilegeScopes,
    /// `accepted_lock_scopes`.
    AcceptedLockScopes,
    /// `accepted_principal_id_forms`.
    AcceptedPrincipalIdForms,
    /// `accepted_suite_id_forms`.
    AcceptedSuiteIdForms,
    /// `accepted_binary_root_codecs`.
    AcceptedBinaryRootCodecs,
    /// `accepted_operations`.
    AcceptedOperations,
    /// `accepted_command_forms`.
    AcceptedCommandForms,
    /// `accepted_authorization_slots`.
    AcceptedAuthorizationSlots,
    /// `emitted_outcome_forms`.
    EmittedOutcomeForms,
    /// `accepted_finality_modes`.
    AcceptedFinalityModes,
}

/// Closed invariant-preserving refusal specification for `Compensable` finality declarations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleCompensableRefusalSpec {
    /// No refusals after admission (`PreEffectOnly`, `can_refuse_after_admission = false`).
    NeverAfterAdmission,
    /// Post-admission refusals occur strictly pre-effect (`PreEffectOnly`, `can_refuse_after_admission = true`).
    PreEffectOnlyAfterAdmission,
    /// Post-admission refusals may follow own provisional effect (`MayFollowOwnEffect`, `can_refuse_after_admission = true`).
    MayFollowOwnEffectAfterAdmission,
}

/// Closed invariant-preserving finality specification used by [`super::LifecycleFinalityDeclaration::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleFinalitySpec {
    /// Provisional compensable finality specification.
    Compensable {
        /// Valid refusal posture and post-admission refusal pairing.
        refusal_spec: LifecycleCompensableRefusalSpec,
        /// Default crash-repetition behavior for mutating operations.
        default_crash_repetition: LifecycleCrashRepetitionBehavior,
    },
    /// Idempotent resumable finality specification (always `PreEffectOnly`).
    Resumable {
        /// Whether pre-effect refusals remain possible after admission.
        admits_pre_effect_refusal_after_admission: bool,
        /// Default crash-repetition behavior for mutating operations.
        default_crash_repetition: LifecycleCrashRepetitionBehavior,
    },
}

/// Closed invariant-preserving member finality profile used by [`super::LifecycleMemberDeclaration::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleMemberFinalityProfile {
    /// Member supports only `Compensable` finality.
    CompensableOnly {
        /// Valid refusal posture and post-admission refusal pairing.
        refusal_spec: LifecycleCompensableRefusalSpec,
        /// Default crash-repetition behavior for mutating operations.
        default_crash_repetition: LifecycleCrashRepetitionBehavior,
    },
    /// Member supports only `Resumable` finality.
    ResumableOnly {
        /// Whether pre-effect refusals remain possible after admission.
        admits_pre_effect_refusal_after_admission: bool,
        /// Default crash-repetition behavior for mutating operations.
        default_crash_repetition: LifecycleCrashRepetitionBehavior,
    },
    /// Member supports both `Compensable` and `Resumable` finality modes.
    CompensableAndResumable {
        /// Primary member finality declaration specification.
        primary_finality: LifecycleFinalitySpec,
    },
}
