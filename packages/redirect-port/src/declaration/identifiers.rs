//! Closed-set unit identifier tables, spellings, nonzero tags, boundary admissions, and scope/operation/finality rules for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use super::interface::{
    RedirectBackupBaselineState, RedirectBackupBaselineStateReturn, RedirectBackupPolicy,
    RedirectBackupPolicyReturn, RedirectCrashRepetitionMode, RedirectCrashRepetitionModeReturn,
    RedirectCrossSlotRelation, RedirectCrossSlotRelationReturn, RedirectDeclarationDomain,
    RedirectDeclarationDomainReturn, RedirectDeclarationError, RedirectFinalityMode,
    RedirectFinalityModeReturn, RedirectIdentifier, RedirectIdentifierReturn,
    RedirectInnerSelectionPosture, RedirectInnerSelectionPostureReturn, RedirectInputSlot,
    RedirectInputSlotReturn, RedirectOperationKind, RedirectOperationKindReturn, RedirectScope,
    RedirectScopeReturn, RedirectSnapshotInheritedField, RedirectSnapshotInheritedFieldReturn,
    RedirectSnapshotLifecycleState, RedirectSnapshotLifecycleStateReturn,
    RedirectTargetBindingKind, RedirectTargetBindingKindReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: RedirectDeclarationDomain,
    name: &str,
) -> Result<T, RedirectDeclarationError> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(RedirectDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_tag<T: Copy>(
    all: &[T],
    tag_fn: fn(T) -> u8,
    domain: RedirectDeclarationDomain,
    tag: u8,
) -> Result<T, RedirectDeclarationError> {
    for &candidate in all {
        if tag_fn(candidate) == tag {
            return Ok(candidate);
        }
    }
    Err(RedirectDeclarationError::UnknownIdentifierTag { domain, tag })
}

macro_rules! impl_closed_unit_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $spelling:literal, $tag:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered list of all closed variants in strictly ascending derived `Ord` and nonzero `u8` `tag` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Returns this variant's distinct canonical static spelling.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $spelling ),+
                }
            }

            /// Admits canonical boundary text into its owning variant.
            pub fn from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Returns this variant's distinct nonzero `u8` framing tag (`1_u8..=N_u8`).
            #[must_use]
            pub const fn tag(self) -> u8 {
                match self {
                    $( Self::$variant => $tag ),+
                }
            }

            /// Admits a boundary nonzero `u8` tag into its owning variant.
            pub fn from_tag(tag: u8) -> $ret {
                admit_by_tag(&Self::ALL, Self::tag, $domain, tag)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = RedirectDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = RedirectDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::from_tag(value)
            }
        }
    };
}

impl_closed_unit_identifier!(
    RedirectDeclarationDomain,
    RedirectDeclarationDomainReturn,
    RedirectDeclarationDomain::Domain,
    17,
    [
        (Domain, "domain", 1_u8),
        (MemberIdentifier, "member_identifier", 2_u8),
        (RedirectScope, "redirect_scope", 3_u8),
        (BackupPolicy, "backup_policy", 4_u8),
        (BackupBaselineState, "backup_baseline_state", 5_u8),
        (SnapshotLifecycleState, "snapshot_lifecycle_state", 6_u8),
        (OperationKind, "operation_kind", 7_u8),
        (FinalityMode, "finality_mode", 8_u8),
        (CrashRepetitionMode, "crash_repetition_mode", 9_u8),
        (TargetBindingKind, "target_binding_kind", 10_u8),
        (InputSlot, "input_slot", 11_u8),
        (SnapshotInheritedField, "snapshot_inherited_field", 12_u8),
        (CrossSlotRelation, "cross_slot_relation", 13_u8),
        (InnerSelectionPosture, "inner_selection_posture", 14_u8),
        (PrincipalForm, "principal_form", 15_u8),
        (CommitmentScheme, "commitment_scheme", 16_u8),
        (MerkleCodec, "merkle_codec", 17_u8),
    ]
);

impl_closed_unit_identifier!(
    RedirectIdentifier,
    RedirectIdentifierReturn,
    RedirectDeclarationDomain::MemberIdentifier,
    1,
    [(Npm, "npm", 1_u8)]
);

impl_closed_unit_identifier!(
    RedirectScope,
    RedirectScopeReturn,
    RedirectDeclarationDomain::RedirectScope,
    5,
    [
        (User, "user", 1_u8),
        (Project, "project", 2_u8),
        (Workspace, "workspace", 3_u8),
        (Proxy, "proxy", 4_u8),
        (CustomRegistry, "custom-registry", 5_u8),
    ]
);

impl RedirectScope {
    /// Returns `true` when this scope requires a committed directory root (`Project`, `Workspace`).
    #[must_use]
    pub const fn requires_directory_root(self) -> bool {
        match self {
            Self::Project | Self::Workspace => true,
            Self::User | Self::Proxy | Self::CustomRegistry => false,
        }
    }

    /// Returns `true` when `self` admits the supplied [`RedirectTargetBindingKind`].
    #[must_use]
    pub const fn admits_target_binding_kind(self, kind: RedirectTargetBindingKind) -> bool {
        match (self, kind) {
            (Self::User, RedirectTargetBindingKind::UserConfig)
            | (
                Self::Project | Self::Workspace,
                RedirectTargetBindingKind::DirectoryRootCommitted,
            )
            | (
                Self::Proxy | Self::CustomRegistry,
                RedirectTargetBindingKind::UserConfig
                | RedirectTargetBindingKind::DirectoryRootCommitted,
            ) => true,
            (Self::User, RedirectTargetBindingKind::DirectoryRootCommitted)
            | (Self::Project | Self::Workspace, RedirectTargetBindingKind::UserConfig) => false,
        }
    }
}

impl_closed_unit_identifier!(
    RedirectBackupPolicy,
    RedirectBackupPolicyReturn,
    RedirectDeclarationDomain::BackupPolicy,
    2,
    [
        (FailClosedOnConfigDrift, "fail_closed_on_config_drift", 1_u8),
        (
            ForceRestoreFromSnapshotOnDrift,
            "force_restore_from_snapshot_on_drift",
            2_u8
        ),
    ]
);

impl_closed_unit_identifier!(
    RedirectBackupBaselineState,
    RedirectBackupBaselineStateReturn,
    RedirectDeclarationDomain::BackupBaselineState,
    2,
    [
        (PriorAbsent, "prior_absent", 1_u8),
        (PriorPresent, "prior_present", 2_u8),
    ]
);

impl_closed_unit_identifier!(
    RedirectSnapshotLifecycleState,
    RedirectSnapshotLifecycleStateReturn,
    RedirectDeclarationDomain::SnapshotLifecycleState,
    3,
    [
        (ProvisionalApplied, "provisional_applied", 1_u8),
        (CompensatedRestored, "compensated_restored", 2_u8),
        (FinalizedActive, "finalized_active", 3_u8),
    ]
);

impl_closed_unit_identifier!(
    RedirectOperationKind,
    RedirectOperationKindReturn,
    RedirectDeclarationDomain::OperationKind,
    3,
    [
        (BackupAndApply, "backup_and_apply", 1_u8),
        (CompensateRestore, "compensate_restore", 2_u8),
        (FinalizeRedirect, "finalize_redirect", 3_u8),
    ]
);

impl RedirectOperationKind {
    /// Returns `true` when `scope_kind` is a valid execution idempotency scope for this redirect operation.
    #[must_use]
    pub const fn admits_execution_scope(self, scope_kind: ExecutionIdempotencyScopeKind) -> bool {
        match (self, scope_kind) {
            (
                Self::BackupAndApply,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall,
            )
            | (
                Self::CompensateRestore,
                ExecutionIdempotencyScopeKind::SagaCompensation
                | ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall,
            )
            | (
                Self::FinalizeRedirect,
                ExecutionIdempotencyScopeKind::SagaFinalizer
                | ExecutionIdempotencyScopeKind::InnerFamilyCall,
            ) => true,
            (
                Self::BackupAndApply,
                ExecutionIdempotencyScopeKind::SagaCompensation
                | ExecutionIdempotencyScopeKind::SagaFinalizer,
            )
            | (Self::CompensateRestore, ExecutionIdempotencyScopeKind::SagaFinalizer)
            | (
                Self::FinalizeRedirect,
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::SagaCompensation,
            ) => false,
        }
    }

    /// Maps this redirect operation to the [`RedirectSnapshotLifecycleState`] emitted on completion.
    #[must_use]
    pub const fn emitted_lifecycle_state(self) -> RedirectSnapshotLifecycleState {
        match self {
            Self::BackupAndApply => RedirectSnapshotLifecycleState::ProvisionalApplied,
            Self::CompensateRestore => RedirectSnapshotLifecycleState::CompensatedRestored,
            Self::FinalizeRedirect => RedirectSnapshotLifecycleState::FinalizedActive,
        }
    }
}

impl_closed_unit_identifier!(
    RedirectFinalityMode,
    RedirectFinalityModeReturn,
    RedirectDeclarationDomain::FinalityMode,
    3,
    [
        (Compensable, "compensable", 1_u8),
        (Resumable, "resumable", 2_u8),
        (Terminal, "terminal", 3_u8),
    ]
);

impl RedirectFinalityMode {
    /// Returns `true` only on [`Self::Compensable`], requiring both compensation and finalizer wiring.
    #[must_use]
    pub const fn requires_compensation_and_finalizer(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Resumable | Self::Terminal => false,
        }
    }
}

impl_closed_unit_identifier!(
    RedirectCrashRepetitionMode,
    RedirectCrashRepetitionModeReturn,
    RedirectDeclarationDomain::CrashRepetitionMode,
    2,
    [
        (
            IdempotentByRecordedIdentity,
            "idempotent_by_recorded_identity",
            1_u8
        ),
        (MayRepeatAfterCrash, "may_repeat_after_crash", 2_u8),
    ]
);

impl_closed_unit_identifier!(
    RedirectTargetBindingKind,
    RedirectTargetBindingKindReturn,
    RedirectDeclarationDomain::TargetBindingKind,
    2,
    [
        (UserConfig, "user_config", 1_u8),
        (DirectoryRootCommitted, "directory_root_committed", 2_u8),
    ]
);

impl_closed_unit_identifier!(
    RedirectInputSlot,
    RedirectInputSlotReturn,
    RedirectDeclarationDomain::InputSlot,
    3,
    [
        (ScopeTarget, "scope_target", 1_u8),
        (ConsentNonce, "consent_nonce", 2_u8),
        (PriorSnapshot, "prior_snapshot", 3_u8),
    ]
);

impl_closed_unit_identifier!(
    RedirectSnapshotInheritedField,
    RedirectSnapshotInheritedFieldReturn,
    RedirectDeclarationDomain::SnapshotInheritedField,
    6,
    [
        (Member, "member", 1_u8),
        (Scope, "scope", 2_u8),
        (TargetBinding, "target_binding", 3_u8),
        (BackupPolicy, "backup_policy", 4_u8),
        (PrincipalForm, "principal_form", 5_u8),
        (ConfigRootForm, "config_root_form", 6_u8),
    ]
);

impl_closed_unit_identifier!(
    RedirectCrossSlotRelation,
    RedirectCrossSlotRelationReturn,
    RedirectDeclarationDomain::CrossSlotRelation,
    3,
    [
        (
            ScopeTargetMatchesPlanParams,
            "scope_target_matches_plan_params",
            1_u8
        ),
        (
            ConsentSlotMatchesOperation,
            "consent_slot_matches_operation",
            2_u8
        ),
        (
            PriorSnapshotMatchesScopeTarget,
            "prior_snapshot_matches_scope_target",
            3_u8
        ),
    ]
);

impl_closed_unit_identifier!(
    RedirectInnerSelectionPosture,
    RedirectInnerSelectionPostureReturn,
    RedirectDeclarationDomain::InnerSelectionPosture,
    1,
    [(None, "none", 1_u8)]
);
