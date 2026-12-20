//! Reusable `test-support` builders for [`super`] collaborator, parameter, execution-context, digest-witness, request, and payload types.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprint, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams, build_idempotency_namespace,
    build_idempotency_store_declaration, build_retention_and_lease_policy,
};
use idempotency_store_port::port::LapsedRecordFilter;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};

use crate::acceptance::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    EscalationUpstreamDescriptorBindings,
};
use crate::declaration::{
    DegradedDependencyKind, OperatorEscalationAlertProduct, OperatorEscalationIdentifier,
    OperatorEscalationMemberDeclaration, OperatorEscalationPlanParams,
    OperatorEscalationPlanParamsOverrides, OperatorRecoveryAction,
    build_operator_escalation_plan_params,
};

use super::interface::{
    EscalationDigestKeyMaterial, EscalationReconcileExecutionContext,
    LapsedEscalationBatchReconcileRequest, OperatorEscalationAbsentSinkPolicy,
    OperatorEscalationReconcileDeps, OperatorEscalationReconcileMember,
    OperatorEscalationReconcileMemberMap, OperatorEscalationReconcileParams,
    OperatorEscalationReconcilePayload, OperatorEscalationReconcileRequest,
    SharedOperatorEscalationPort, SingleEscalationReconcileRequest,
};

pub use super::mock_outcomes::{
    CommittedEscalationReceiptRecordOverrides, LapsedEscalationBatchReconcileReportOverrides,
    NoEffectEscalationSettledRecordOverrides, PendingEscalationRetryRecordOverrides,
    SettledEscalationReplayRecordOverrides, build_committed_escalation_receipt_record,
    build_escalation_record_reconcile_outcome, build_lapsed_escalation_batch_reconcile_report,
    build_no_effect_escalation_settled_record, build_operator_escalation_reconcile_error_return,
    build_operator_escalation_reconcile_protocol_error,
    build_operator_escalation_reconcile_success_return, build_pending_escalation_retry_record,
    build_settled_escalation_replay_record, mock_reconcile_operator_escalation,
};

const DEFAULT_RECONCILE_STARTED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000_u64;
const DEFAULT_BATCH_LIMIT: u16 = 16_u16;
const DEFAULT_DIGEST_SECRET_BYTES: usize = 32;
const DEFAULT_DIGEST_SECRET_FILL: u8 = 0x6B_u8;
const DEFAULT_DIGEST_KEY: &[u8] = b"operator-escalation-reconcile-digest-key";
const DEFAULT_TRANSCRIPT_CONTEXT: &[u8] = b"operator-escalation-reconcile-context-v1";

/// Optional field overrides for [`build_operator_escalation_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationReconcileMemberOverrides {
    /// Optional replacement validated `Resumable` [`OperatorEscalationMemberDeclaration`].
    pub declaration: Option<OperatorEscalationMemberDeclaration>,
}

/// Builds a valid [`OperatorEscalationReconcileMember`] taking handed `port` ahead of `overrides` and defaulting `declaration` to `OperatorEscalationIdentifier::Ipc.canonical_declaration()`.
#[must_use]
pub fn build_operator_escalation_reconcile_member(
    port: SharedOperatorEscalationPort,
    overrides: OperatorEscalationReconcileMemberOverrides,
) -> OperatorEscalationReconcileMember {
    OperatorEscalationReconcileMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| OperatorEscalationIdentifier::Ipc.canonical_declaration()),
        port,
    }
}

/// Optional field overrides for [`build_operator_escalation_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct OperatorEscalationReconcileDepsOverrides {
    /// Optional replacement [`IdempotencyStoreCallDeps`] (default wires a stateful [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`]).
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`OperatorEscalationReconcileMemberMap`] (empty by default).
    pub escalation_members: Option<OperatorEscalationReconcileMemberMap>,
}

/// Builds a valid [`OperatorEscalationReconcileDeps`] wiring a default stateful `IdempotencyStorePortSubstitute` under [`IdempotencyStoreIdentifier::Redb`].
#[must_use]
pub fn build_operator_escalation_reconcile_deps(
    overrides: OperatorEscalationReconcileDepsOverrides,
) -> OperatorEscalationReconcileDeps {
    let idempotency_store = overrides.idempotency_store.unwrap_or_else(|| {
        let store_declaration = build_idempotency_store_declaration(Default::default());
        let substitute = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                declaration: Some(store_declaration.clone()),
                ..Default::default()
            },
        );
        let registered = build_idempotency_store_registered_member(
            Arc::new(substitute),
            IdempotencyStoreRegisteredMemberOverrides {
                declaration: Some(store_declaration),
            },
        );
        build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                registered,
            )])),
        })
    });
    OperatorEscalationReconcileDeps {
        idempotency_store,
        escalation_members: overrides.escalation_members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_operator_escalation_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperatorEscalationReconcileParamsOverrides {
    /// Optional replacement [`OperatorEscalationIdentifier`] (`Ipc` by default).
    pub escalation_identifier: Option<OperatorEscalationIdentifier>,
    /// Optional replacement [`OperatorEscalationPlanParams`].
    pub escalation_plan_params: Option<OperatorEscalationPlanParams>,
    /// Optional replacement [`EscalationFinalityOrderContext`] (`StrictlyDownstream` by default).
    pub finality_order_context: Option<EscalationFinalityOrderContext>,
    /// Optional replacement [`EscalationStageRepetitionPolicy`] (`KeyDeduplicatedOnly` by default).
    pub repetition_policy: Option<EscalationStageRepetitionPolicy>,
    /// Optional replacement [`OperatorEscalationAbsentSinkPolicy`] (`AwaitRetry` by default).
    pub absent_sink_policy: Option<OperatorEscalationAbsentSinkPolicy>,
    /// Optional replacement [`DegradedDependencyKind`] (`LocalIpcChannel` by default).
    pub degraded_dependency: Option<DegradedDependencyKind>,
    /// Optional replacement [`OperatorRecoveryAction`] (`RunGuidedRepair` by default).
    pub recovery_action: Option<OperatorRecoveryAction>,
    /// Optional replacement [`IdempotencyStoreIdentifier`] (`Redb` by default).
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
}

/// Builds valid [`OperatorEscalationReconcileParams`] admitting `StageLeasesAndOutcomes` reconciliation operations (`ResumeStageByKey`, `SettleStageOutcome`, `ListLapsedRecords`, and `AcquireStageLease`).
#[must_use]
pub fn build_operator_escalation_reconcile_params(
    overrides: OperatorEscalationReconcileParamsOverrides,
) -> OperatorEscalationReconcileParams {
    let store_plan_params = overrides.store_plan_params.unwrap_or_else(|| {
        IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: build_idempotency_namespace(Default::default()),
            timing_policy: build_retention_and_lease_policy(Default::default()),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::AcquireStageLease,
                IdempotencyStoreOperationKind::SettleStageOutcome,
                IdempotencyStoreOperationKind::ListLapsedRecords,
            ]),
        })
    });
    OperatorEscalationReconcileParams {
        escalation_identifier: overrides
            .escalation_identifier
            .unwrap_or(OperatorEscalationIdentifier::Ipc),
        escalation_plan_params: overrides.escalation_plan_params.unwrap_or_else(|| {
            build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides::default())
        }),
        finality_order_context: overrides
            .finality_order_context
            .unwrap_or(EscalationFinalityOrderContext::StrictlyDownstream),
        repetition_policy: overrides
            .repetition_policy
            .unwrap_or(EscalationStageRepetitionPolicy::KeyDeduplicatedOnly),
        absent_sink_policy: overrides
            .absent_sink_policy
            .unwrap_or(OperatorEscalationAbsentSinkPolicy::AwaitRetry),
        degraded_dependency: overrides
            .degraded_dependency
            .unwrap_or(DegradedDependencyKind::LocalIpcChannel),
        recovery_action: overrides
            .recovery_action
            .unwrap_or(OperatorRecoveryAction::RunGuidedRepair),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params,
    }
}

/// Optional field overrides for [`build_escalation_reconcile_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationReconcileExecutionContextOverrides {
    /// Optional replacement `run_key` (`SagaRun` scope by default).
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement `reconcile_started_at_unix_millis`.
    pub reconcile_started_at_unix_millis: Option<u64>,
}

/// Builds a valid [`EscalationReconcileExecutionContext`] with nonzero `reconcile_started_at_unix_millis`.
#[must_use]
pub fn build_escalation_reconcile_execution_context(
    overrides: EscalationReconcileExecutionContextOverrides,
) -> EscalationReconcileExecutionContext {
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        })
    });
    let reconcile_started_at_unix_millis = overrides
        .reconcile_started_at_unix_millis
        .unwrap_or_else(|| {
            run_key
                .issued_at_unix_millis()
                .max(DEFAULT_RECONCILE_STARTED_AT_UNIX_MILLIS)
        });
    EscalationReconcileExecutionContext {
        run_key,
        reconcile_started_at_unix_millis,
    }
}

/// Optional field overrides for [`build_escalation_digest_key_material`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EscalationDigestKeyMaterialOverrides {
    /// Optional replacement `32`-byte `WrappingKey` [`SecretWrapper`].
    pub key_secret: Option<SecretWrapper>,
    /// Optional replacement `digest_key` bytes.
    pub digest_key: Option<Vec<u8>>,
    /// Optional replacement `transcript_context` bytes.
    pub transcript_context: Option<Vec<u8>>,
}

/// Builds a valid [`EscalationDigestKeyMaterial`] pairing a `32`-byte `WrappingKey` secret with deterministic `digest_key` and `transcript_context`.
#[must_use]
pub fn build_escalation_digest_key_material(
    overrides: EscalationDigestKeyMaterialOverrides,
) -> EscalationDigestKeyMaterial {
    EscalationDigestKeyMaterial {
        key_secret: overrides.key_secret.unwrap_or_else(|| {
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: DEFAULT_DIGEST_SECRET_BYTES,
                }),
                secret_bytes: Some(vec![
                    DEFAULT_DIGEST_SECRET_FILL;
                    DEFAULT_DIGEST_SECRET_BYTES
                ]),
            })
        }),
        digest_key: overrides
            .digest_key
            .unwrap_or_else(|| DEFAULT_DIGEST_KEY.to_vec()),
        transcript_context: overrides
            .transcript_context
            .unwrap_or_else(|| DEFAULT_TRANSCRIPT_CONTEXT.to_vec()),
    }
}

/// Optional field overrides for [`build_single_escalation_reconcile_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SingleEscalationReconcileRequestOverrides {
    /// Optional replacement `stage_key` (`StageExecution` default).
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `expected_fingerprint` (`None` by default).
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement `retry_alert` (`None` by default).
    pub retry_alert: Option<Option<OperatorEscalationAlertProduct>>,
}

/// Builds a valid [`SingleEscalationReconcileRequest`] defaulting to a `StageExecution` key with `expected_fingerprint: None` and `retry_alert: None`.
#[must_use]
pub fn build_single_escalation_reconcile_request(
    overrides: SingleEscalationReconcileRequestOverrides,
) -> SingleEscalationReconcileRequest {
    SingleEscalationReconcileRequest {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
        retry_alert: overrides.retry_alert.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_lapsed_escalation_batch_reconcile_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedEscalationBatchReconcileRequestOverrides {
    /// Optional replacement `batch_limit` (`16` by default).
    pub batch_limit: Option<u16>,
    /// Optional replacement `resume_after_key` (`None` by default).
    pub resume_after_key: Option<Option<StageIdempotencyKey>>,
    /// Optional replacement `filter` (`None` by default).
    pub filter: Option<Option<LapsedRecordFilter>>,
    /// Optional replacement `retry_alerts_by_key` (empty `BTreeMap` by default).
    pub retry_alerts_by_key: Option<BTreeMap<StageIdempotencyKey, OperatorEscalationAlertProduct>>,
}

/// Builds a valid [`LapsedEscalationBatchReconcileRequest`] with bounded `batch_limit: 16` and empty overrides.
#[must_use]
pub fn build_lapsed_escalation_batch_reconcile_request(
    overrides: LapsedEscalationBatchReconcileRequestOverrides,
) -> LapsedEscalationBatchReconcileRequest {
    LapsedEscalationBatchReconcileRequest {
        batch_limit: overrides.batch_limit.unwrap_or(DEFAULT_BATCH_LIMIT),
        resume_after_key: overrides.resume_after_key.unwrap_or(None),
        filter: overrides.filter.unwrap_or(None),
        retry_alerts_by_key: overrides.retry_alerts_by_key.unwrap_or_default(),
    }
}

/// Builds a valid [`OperatorEscalationReconcileRequest`] defaulting to `SingleKey(build_single_escalation_reconcile_request(Default::default()))`.
#[must_use]
pub fn build_operator_escalation_reconcile_request(
    override_value: Option<OperatorEscalationReconcileRequest>,
) -> OperatorEscalationReconcileRequest {
    override_value.unwrap_or_else(|| {
        OperatorEscalationReconcileRequest::SingleKey(build_single_escalation_reconcile_request(
            SingleEscalationReconcileRequestOverrides::default(),
        ))
    })
}

/// Optional field overrides for [`build_operator_escalation_reconcile_payload`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OperatorEscalationReconcilePayloadOverrides {
    /// Optional replacement `execution_context`.
    pub execution_context: Option<EscalationReconcileExecutionContext>,
    /// Optional replacement `request`.
    pub request: Option<OperatorEscalationReconcileRequest>,
    /// Optional replacement `upstream_descriptors` (`None` by default).
    pub upstream_descriptors: Option<Option<EscalationUpstreamDescriptorBindings>>,
    /// Optional replacement `digest_witness` (`None` by default).
    pub digest_witness: Option<Option<EscalationDigestKeyMaterial>>,
}

/// Builds a valid [`OperatorEscalationReconcilePayload`].
#[must_use]
pub fn build_operator_escalation_reconcile_payload(
    overrides: OperatorEscalationReconcilePayloadOverrides,
) -> OperatorEscalationReconcilePayload {
    OperatorEscalationReconcilePayload {
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_escalation_reconcile_execution_context(
                EscalationReconcileExecutionContextOverrides::default(),
            )
        }),
        request: overrides
            .request
            .unwrap_or_else(|| build_operator_escalation_reconcile_request(None)),
        upstream_descriptors: overrides.upstream_descriptors.unwrap_or(None),
        digest_witness: overrides.digest_witness.unwrap_or(None),
    }
}
