//! Reusable `test-support` collaborator/input `Overrides` structs, `build_*` builders, and re-exports of outcome builders and [`mock_reconcile_lifecycle`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParamsOverrides, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyConstructorParamsOverrides, build_derived_table_plan_params,
    build_retention_and_lease_policy, build_retention_and_lease_policy_constructor_params,
};
use idempotency_store_port::port::LapsedRecordFilter;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::declaration::{
    LifecycleCommandProduct, LifecycleCommandProductConstructorParamsOverrides,
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalitySpec,
    LifecycleIdentifier, LifecycleMemberDeclaration, LifecycleMemberDeclarationParamsOverrides,
    LifecycleMemberFinalityProfile, LifecycleStagePlanParams,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_command_product,
    build_lifecycle_member_declaration, build_lifecycle_stage_plan_params,
};

use super::interface::{
    DEFAULT_RECONCILE_SCAN_BATCH_LIMIT, LifecycleFingerprintCheck, LifecycleInspectTarget,
    LifecycleReconcileDeps, LifecycleReconcileMember, LifecycleReconcileMemberMap,
    LifecycleReconcileParams, LifecycleReconcilePayload, LifecycleReconcileTarget,
    SharedLifecyclePort,
};

pub use super::mock_outcomes::{
    LifecycleReconcileSuccessReturnOverrides, ReconcileEscalationNoticeOverrides,
    ReconciledConflictSettlementOverrides, ReconciledHostObservationOverrides,
    ReconciledPortExecutionOverrides, ReconciledSettledReplayOverrides,
    build_lifecycle_reconcile_success_return, build_reconcile_escalation_notice,
    build_reconciled_conflict_settlement, build_reconciled_host_observation,
    build_reconciled_port_execution, build_reconciled_settled_replay, mock_reconcile_lifecycle,
};

const DEFAULT_FINGERPRINT_KEY_BYTES: usize = 32;
const DEFAULT_FINGERPRINT_SECRET_FILL: u8 = 0x3C_u8;
const DEFAULT_FINGERPRINT_KEY_FILL: u8 = 0x7E_u8;
const DEFAULT_OBSERVED_OFFSET_MILLIS: u64 = 10_000_u64;
const DEFAULT_STORE_LEASE_DURATION_MILLIS: u64 = 5_000_u64;
const DEFAULT_STORE_RETENTION_DURATION_MILLIS: u64 = 60_000_u64;

/// Optional field overrides for [`build_lifecycle_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleReconcileMemberOverrides {
    /// Optional replacement static [`LifecycleMemberDeclaration`].
    pub declaration: Option<LifecycleMemberDeclaration>,
}

/// Builds a valid [`LifecycleReconcileMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_lifecycle_reconcile_member(
    port: SharedLifecyclePort,
    overrides: LifecycleReconcileMemberOverrides,
) -> LifecycleReconcileMember {
    LifecycleReconcileMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
                finality_profile: Some(LifecycleMemberFinalityProfile::CompensableAndResumable {
                    primary_finality: LifecycleFinalitySpec::Compensable {
                        refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
                        default_crash_repetition:
                            LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
                    },
                }),
                ..Default::default()
            })
        }),
        port,
    }
}

/// Optional field overrides for [`build_lifecycle_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct LifecycleReconcileDepsOverrides {
    /// Optional replacement `idempotency-store-port` collaborator deps.
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement registered OS lifecycle member map.
    pub lifecycle_members: Option<LifecycleReconcileMemberMap>,
}

/// Builds valid [`LifecycleReconcileDeps`] defaulting `idempotency_store` to a stateful `Redb` substitute.
#[must_use]
pub fn build_lifecycle_reconcile_deps(
    overrides: LifecycleReconcileDepsOverrides,
) -> LifecycleReconcileDeps {
    let idempotency_store = overrides.idempotency_store.unwrap_or_else(|| {
        let substitute = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
        );
        let registered = build_idempotency_store_registered_member(
            Arc::new(substitute),
            IdempotencyStoreRegisteredMemberOverrides::default(),
        );
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                registered,
            )])),
        })
    });
    LifecycleReconcileDeps {
        idempotency_store,
        lifecycle_members: overrides.lifecycle_members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_lifecycle_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleReconcileParamsOverrides {
    /// Optional replacement holder-scoped `idempotency-store-port` call parameters.
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement selected [`LifecycleIdentifier`].
    pub lifecycle_member: Option<LifecycleIdentifier>,
    /// Optional replacement [`LifecycleStagePlanParams`].
    pub stage_plan_params: Option<LifecycleStagePlanParams>,
}

/// Builds valid [`LifecycleReconcileParams`].
#[must_use]
pub fn build_lifecycle_reconcile_params(
    overrides: LifecycleReconcileParamsOverrides,
) -> LifecycleReconcileParams {
    LifecycleReconcileParams {
        store_call_params: overrides.store_call_params.unwrap_or_else(|| {
            let timing_policy = RetentionAndLeasePolicy::try_new(
                build_retention_and_lease_policy_constructor_params(
                    RetentionAndLeasePolicyConstructorParamsOverrides {
                        lease_duration_millis: Some(DEFAULT_STORE_LEASE_DURATION_MILLIS),
                        retention_duration_millis: Some(DEFAULT_STORE_RETENTION_DURATION_MILLIS),
                    },
                ),
            )
            .unwrap_or_else(|_| build_retention_and_lease_policy(Default::default()));
            let plan_params = IdempotencyStorePlanParams::from_operations(
                build_derived_table_plan_params(DerivedTablePlanParamsOverrides {
                    timing_policy: Some(timing_policy),
                    primary_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
                    additional_tables: Some(BTreeSet::new()),
                    primary_operation: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    additional_operations: Some(BTreeSet::from([
                        IdempotencyStoreOperationKind::ResumeStageByKey,
                        IdempotencyStoreOperationKind::SettleStageOutcome,
                        IdempotencyStoreOperationKind::ListLapsedRecords,
                    ])),
                    ..Default::default()
                }),
            );
            build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
                identifier: Some(IdempotencyStoreIdentifier::Redb),
                plan_params: Some(plan_params),
            })
        }),
        lifecycle_member: overrides
            .lifecycle_member
            .unwrap_or(LifecycleIdentifier::Systemd),
        stage_plan_params: overrides.stage_plan_params.unwrap_or_else(|| {
            build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_fingerprint_check`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleFingerprintCheckOverrides {
    /// Optional replacement secret wrapper passed to `LifecycleCommandProduct::input_fingerprint`.
    pub secret: Option<SecretWrapper>,
    /// Optional replacement `KMAC256` PRF key wrapper.
    pub digest_key: Option<SecretWrapper>,
    /// Optional replacement public transcript context bytes.
    pub context: Option<Vec<u8>>,
}

/// Builds a valid [`LifecycleFingerprintCheck`] over zeroize-on-drop [`SecretWrapper`] fixtures.
#[must_use]
pub fn build_lifecycle_fingerprint_check(
    overrides: LifecycleFingerprintCheckOverrides,
) -> LifecycleFingerprintCheck {
    LifecycleFingerprintCheck {
        secret: overrides.secret.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: DEFAULT_FINGERPRINT_KEY_BYTES,
                }),
                secret_bytes: Some(vec![
                    DEFAULT_FINGERPRINT_SECRET_FILL;
                    DEFAULT_FINGERPRINT_KEY_BYTES
                ]),
            })
        }),
        digest_key: overrides.digest_key.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: DEFAULT_FINGERPRINT_KEY_BYTES,
                }),
                secret_bytes: Some(vec![
                    DEFAULT_FINGERPRINT_KEY_FILL;
                    DEFAULT_FINGERPRINT_KEY_BYTES
                ]),
            })
        }),
        context: overrides
            .context
            .unwrap_or_else(|| b"lifecycle-reconcile-context".to_vec()),
    }
}

/// Optional field overrides for [`build_lifecycle_inspect_target`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleInspectTargetOverrides {
    /// Optional replacement target [`LifecycleCommandProduct`].
    pub target_command: Option<LifecycleCommandProduct>,
    /// Optional explicit `Option<LifecycleFingerprintCheck>` (`Some(None)` clears fingerprint check).
    pub fingerprint_check: Option<Option<LifecycleFingerprintCheck>>,
}

/// Builds a valid [`LifecycleInspectTarget`].
#[must_use]
pub fn build_lifecycle_inspect_target(
    overrides: LifecycleInspectTargetOverrides,
) -> LifecycleInspectTarget {
    LifecycleInspectTarget {
        target_command: overrides.target_command.unwrap_or_else(|| {
            build_lifecycle_command_product(
                LifecycleCommandProductConstructorParamsOverrides::default(),
            )
        }),
        fingerprint_check: overrides.fingerprint_check.unwrap_or(None),
    }
}

/// Optional field overrides for closed-union [`build_lifecycle_reconcile_target`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleReconcileTargetOverrides {
    /// Optional explicit [`LifecycleReconcileTarget`] variant.
    pub target: Option<LifecycleReconcileTarget>,
}

/// Builds a valid [`LifecycleReconcileTarget`] defaulting to `InspectWithCommand`.
#[must_use]
pub fn build_lifecycle_reconcile_target(
    overrides: LifecycleReconcileTargetOverrides,
) -> LifecycleReconcileTarget {
    overrides.target.unwrap_or_else(|| {
        LifecycleReconcileTarget::InspectWithCommand(Box::new(build_lifecycle_inspect_target(
            LifecycleInspectTargetOverrides::default(),
        )))
    })
}

/// Optional field overrides for [`build_lifecycle_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleReconcilePayloadOverrides {
    /// Optional replacement enclosing run [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement non-`SagaRun` [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement bounded `ListLapsedRecords` batch limit.
    pub scan_batch_limit: Option<u16>,
    /// Optional explicit `Option<LapsedRecordFilter>`.
    pub lapsed_filter: Option<Option<LapsedRecordFilter>>,
    /// Optional explicit `Option<InputFingerprint>`.
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement [`LifecycleReconcileTarget`].
    pub target: Option<LifecycleReconcileTarget>,
}

/// Builds a valid [`LifecycleReconcilePayload`].
#[must_use]
pub fn build_lifecycle_reconcile_payload(
    overrides: LifecycleReconcilePayloadOverrides,
) -> LifecycleReconcilePayload {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        })
    });
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                ..Default::default()
            },
        )
    });
    let observed_at_unix_millis = overrides.observed_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_OBSERVED_OFFSET_MILLIS)
    });
    LifecycleReconcilePayload {
        run_key,
        stage_key,
        observed_at_unix_millis,
        scan_batch_limit: overrides
            .scan_batch_limit
            .unwrap_or(DEFAULT_RECONCILE_SCAN_BATCH_LIMIT),
        lapsed_filter: overrides.lapsed_filter.unwrap_or(None),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        target: overrides.target.unwrap_or_else(|| {
            build_lifecycle_reconcile_target(LifecycleReconcileTargetOverrides::default())
        }),
    }
}
