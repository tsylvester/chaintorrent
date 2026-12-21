//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and production-typed function mock [`mock_reconcile_seed_host`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_call_execution_context,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeArmForm, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordFormConstructorParamsOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    OutcomeOutputSlotDeclarationOverrides, build_idempotency_namespace,
    build_idempotency_outcome_record_form, build_idempotency_store_declaration,
    build_outcome_output_slot_declaration, build_retention_and_lease_policy,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreRefusalKind, RecoveredSingleUseSlotSummary,
};
use idempotency_store_port::port::{
    SettledStageReplay, SettledStageReplayOverrides, build_settled_stage_replay,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES, build_idempotency_store_port_substitute,
};

use crate::declaration::{
    SeedHostDeclaration, SeedHostDeclarationOverrides, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationIdentityOverrides, SeedHostIdentifier, SeedHostInputForm,
    SeedHostInputFormOverrides, SeedHostOperationKind, SeedHostOutput, SeedHostOutputForm,
    SeedHostOutputFormOverrides, SeedHostOutputOverrides, SeedHostOutputSlot, SeedHostPlanParams,
    SeedHostPlanParamsOverrides, build_seed_host_declaration,
    build_seed_host_deduplication_identity, build_seed_host_input_form, build_seed_host_output,
    build_seed_host_output_form, build_seed_host_plan_params,
};
use crate::error::{SeedHostBoundaryError, SeedHostDisposition};
use crate::port::{
    SeedHostLeaseContext, SeedHostLeaseContextOverrides, build_seed_host_lease_context,
};

use super::interface::{
    SeedHostReconcileDeps, SeedHostReconcileErrorInstrumentationView, SeedHostReconcileErrorKind,
    SeedHostReconcileFailureDisposition, SeedHostReconcileFuture, SeedHostReconcileMemberMap,
    SeedHostReconcileOutputViolation, SeedHostReconcileOutputViolationKind,
    SeedHostReconcileParams, SeedHostReconcilePayload, SeedHostReconcileRegisteredMember,
    SeedHostReconcileSuccessReturn, SeedHostReconciledInFlightRecord, SeedHostSettledReplayRecord,
    SeedHostStoreRecordIntegrityError, SeedHostStoreRecordIntegrityKind, SharedSeedHostPort,
};

const DEFAULT_RECLAIMED_LEASE_GRANTED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000_u64;
const DEFAULT_RECLAIMED_LEASE_DURATION_MILLIS: u64 = 30_000_u64;
const DEFAULT_WRAPPING_KEY_FILL_BYTE: u8 = 0x6B_u8;

fn build_default_public_multi_use_outcome_form() -> IdempotencyOutcomeRecordForm {
    let slot = build_outcome_output_slot_declaration(OutcomeOutputSlotDeclarationOverrides {
        slot_index: Some(0_u16),
        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
        single_use_custody_form: Some(None),
    });
    build_idempotency_outcome_record_form(IdempotencyOutcomeRecordFormConstructorParamsOverrides {
        minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
        arm_form: Some(IdempotencyOutcomeArmForm::OutputProducts {
            output_slots: vec![slot],
        }),
    })
}

fn build_default_reconcile_store_plan_params() -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

/// Optional field overrides for [`build_seed_host_reconcile_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostReconcileRegisteredMemberOverrides {
    /// Optional replacement [`SeedHostDeclaration`].
    pub declaration: Option<SeedHostDeclaration>,
}

/// Builds a valid [`SeedHostReconcileRegisteredMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_seed_host_reconcile_registered_member(
    port: SharedSeedHostPort,
    overrides: SeedHostReconcileRegisteredMemberOverrides,
) -> SeedHostReconcileRegisteredMember {
    SeedHostReconcileRegisteredMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
        port,
    }
}

/// Optional field overrides for [`build_seed_host_reconcile_deps`].
#[derive(Clone, Default)]
pub struct SeedHostReconcileDepsOverrides {
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
    /// Optional replacement [`SeedHostReconcileMemberMap`].
    pub seed_hosts: Option<SeedHostReconcileMemberMap>,
}

/// Builds valid [`SeedHostReconcileDeps`] wiring a default stateful `IdempotencyStorePortSubstitute` over `build_secret_wrapper` and an empty `seed_hosts` map.
#[must_use]
pub fn build_seed_host_reconcile_deps(
    overrides: SeedHostReconcileDepsOverrides,
) -> SeedHostReconcileDeps {
    let idempotency_store = overrides.idempotency_store.unwrap_or_else(|| {
        let wrapping_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
            }),
            secret_bytes: Some(vec![
                DEFAULT_WRAPPING_KEY_FILL_BYTE;
                SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES
            ]),
        });
        let store_declaration = build_idempotency_store_declaration(Default::default());
        let substitute = build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                declaration: Some(store_declaration.clone()),
                wrapping_key: Some(wrapping_key),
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
    SeedHostReconcileDeps {
        idempotency_store,
        seed_hosts: overrides.seed_hosts.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_seed_host_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostReconcileParamsOverrides {
    /// Optional replacement [`SeedHostIdentifier`].
    pub seed_host_identifier: Option<SeedHostIdentifier>,
    /// Optional replacement [`SeedHostPlanParams`].
    pub seed_host_plan_params: Option<SeedHostPlanParams>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
    /// Optional replacement [`IdempotencyOutcomeRecordForm`].
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
}

/// Builds valid [`SeedHostReconcileParams`] admitting `PinCustody` reconciliation and public multi-use `OutputProducts` outcomes.
#[must_use]
pub fn build_seed_host_reconcile_params(
    overrides: SeedHostReconcileParamsOverrides,
) -> SeedHostReconcileParams {
    SeedHostReconcileParams {
        seed_host_identifier: overrides
            .seed_host_identifier
            .unwrap_or(SeedHostIdentifier::Owned),
        seed_host_plan_params: overrides
            .seed_host_plan_params
            .unwrap_or_else(|| build_seed_host_plan_params(SeedHostPlanParamsOverrides::default())),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(build_default_reconcile_store_plan_params),
        expected_outcome_form: overrides
            .expected_outcome_form
            .unwrap_or_else(build_default_public_multi_use_outcome_form),
    }
}

/// Optional field overrides for [`build_seed_host_reconcile_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedHostReconcilePayloadOverrides {
    /// Optional replacement [`IdempotencyCallExecutionContext`].
    pub execution_context: Option<IdempotencyCallExecutionContext>,
    /// Optional replacement target [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`SeedHostInputForm`].
    pub seed_host_input_form: Option<SeedHostInputForm>,
    /// Optional explicit `Option<InputFingerprint>` override (`None` defaults to key-only `None`).
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
}

/// Builds a valid key-only [`SeedHostReconcilePayload`].
#[must_use]
pub fn build_seed_host_reconcile_payload(
    overrides: SeedHostReconcilePayloadOverrides,
) -> SeedHostReconcilePayload {
    SeedHostReconcilePayload {
        execution_context: overrides
            .execution_context
            .unwrap_or_else(|| build_idempotency_call_execution_context(Default::default())),
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            })
        }),
        seed_host_input_form: overrides
            .seed_host_input_form
            .unwrap_or_else(|| build_seed_host_input_form(SeedHostInputFormOverrides::default())),
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_host_reconciled_in_flight_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostReconciledInFlightRecordOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`SeedHostIdentifier`].
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement reclaimed [`FencingToken`].
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement superseded [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `lease_granted_at_unix_millis`.
    pub lease_granted_at_unix_millis: Option<u64>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement [`SeedHostDeduplicationIdentity`].
    pub deduplication_identity: Option<SeedHostDeduplicationIdentity>,
    /// Optional replacement recorded [`InputFingerprint`].
    pub recorded_fingerprint: Option<InputFingerprint>,
    /// Optional replacement [`SeedHostOutputForm`].
    pub accepted_output_form: Option<SeedHostOutputForm>,
    /// Optional replacement [`SeedHostOutput`].
    pub seed_host_output: Option<SeedHostOutput>,
}

/// Builds a valid [`SeedHostReconciledInFlightRecord`] with strictly advancing fencing tokens and aligned output form.
#[must_use]
pub fn build_seed_host_reconciled_in_flight_record(
    overrides: SeedHostReconciledInFlightRecordOverrides,
) -> SeedHostReconciledInFlightRecord {
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let reclaimed_fencing_token = overrides.reclaimed_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous_lapsed_token.sequence().saturating_add(1_u64)),
        })
    });
    let lease_granted_at_unix_millis = overrides
        .lease_granted_at_unix_millis
        .unwrap_or(DEFAULT_RECLAIMED_LEASE_GRANTED_AT_UNIX_MILLIS);
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            lease_granted_at_unix_millis.saturating_add(DEFAULT_RECLAIMED_LEASE_DURATION_MILLIS)
        });
    SeedHostReconciledInFlightRecord {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            })
        }),
        member_id: overrides.member_id.unwrap_or(SeedHostIdentifier::Owned),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        reclaimed_fencing_token,
        previous_lapsed_token,
        lease_granted_at_unix_millis,
        lease_expires_at_unix_millis,
        deduplication_identity:
            overrides.deduplication_identity.unwrap_or_else(|| {
                build_seed_host_deduplication_identity(
                    SeedHostDeduplicationIdentityOverrides::default(),
                )
            }),
        recorded_fingerprint: overrides
            .recorded_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        accepted_output_form: overrides
            .accepted_output_form
            .unwrap_or_else(|| build_seed_host_output_form(SeedHostOutputFormOverrides::default())),
        seed_host_output: overrides
            .seed_host_output
            .unwrap_or_else(|| build_seed_host_output(SeedHostOutputOverrides::default())),
    }
}

/// Optional field overrides for [`build_seed_host_settled_replay_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostSettledReplayRecordOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`SeedHostIdentifier`].
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`SeedHostOutputForm`].
    pub accepted_output_form: Option<SeedHostOutputForm>,
    /// Optional replacement [`SettledStageReplay`].
    pub settled_replay: Option<SettledStageReplay>,
}

/// Builds a valid [`SeedHostSettledReplayRecord`] aligned across `stage_key` and `settled_replay`.
#[must_use]
pub fn build_seed_host_settled_replay_record(
    overrides: SeedHostSettledReplayRecordOverrides,
) -> SeedHostSettledReplayRecord {
    let settled_replay = overrides
        .settled_replay
        .unwrap_or_else(|| build_settled_stage_replay(SettledStageReplayOverrides::default()));
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| settled_replay.outcome_record.stage_key());
    SeedHostSettledReplayRecord {
        stage_key,
        member_id: overrides.member_id.unwrap_or(SeedHostIdentifier::Owned),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        accepted_output_form: overrides
            .accepted_output_form
            .unwrap_or_else(|| build_seed_host_output_form(SeedHostOutputFormOverrides::default())),
        settled_replay,
    }
}

/// Optional field overrides for [`build_seed_host_store_record_integrity_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostStoreRecordIntegrityErrorOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional explicit `Option<FencingToken>`.
    pub active_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement [`SeedHostStoreRecordIntegrityKind`].
    pub integrity_kind: Option<SeedHostStoreRecordIntegrityKind>,
    /// Optional replacement custody slot summaries.
    pub custodied_slot_summaries: Option<Vec<RecoveredSingleUseSlotSummary>>,
    /// Optional explicit `Option<SeedHostBoundaryError>`.
    pub boundary_source: Option<Option<SeedHostBoundaryError>>,
}

/// Builds a valid [`SeedHostStoreRecordIntegrityError`].
#[must_use]
pub fn build_seed_host_store_record_integrity_error(
    overrides: SeedHostStoreRecordIntegrityErrorOverrides,
) -> SeedHostStoreRecordIntegrityError {
    SeedHostStoreRecordIntegrityError {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            })
        }),
        active_fencing_token: overrides.active_fencing_token.unwrap_or(None),
        integrity_kind: overrides
            .integrity_kind
            .unwrap_or(SeedHostStoreRecordIntegrityKind::StageKeyMismatch),
        custodied_slot_summaries: overrides.custodied_slot_summaries.unwrap_or_default(),
        boundary_source: overrides.boundary_source.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_host_reconcile_output_violation`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostReconcileOutputViolationOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`SeedHostIdentifier`].
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement [`SeedHostLeaseContext`].
    pub lease_context: Option<SeedHostLeaseContext>,
    /// Optional replacement [`SeedHostOutputForm`].
    pub expected_output_form: Option<SeedHostOutputForm>,
    /// Optional replacement [`SeedHostReconcileOutputViolationKind`].
    pub violation_kind: Option<SeedHostReconcileOutputViolationKind>,
    /// Optional explicit `Option<SeedHostOutputSlot>`.
    pub slot: Option<Option<SeedHostOutputSlot>>,
    /// Optional explicit `Option<SeedHostBoundaryError>`.
    pub boundary_source: Option<Option<SeedHostBoundaryError>>,
}

/// Builds a valid [`SeedHostReconcileOutputViolation`].
#[must_use]
pub fn build_seed_host_reconcile_output_violation(
    overrides: SeedHostReconcileOutputViolationOverrides,
) -> SeedHostReconcileOutputViolation {
    SeedHostReconcileOutputViolation {
        stage_key: overrides.stage_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::StageExecution),
                ..Default::default()
            })
        }),
        member_id: overrides.member_id.unwrap_or(SeedHostIdentifier::Owned),
        lease_context: overrides.lease_context.unwrap_or_else(|| {
            build_seed_host_lease_context(SeedHostLeaseContextOverrides::default())
        }),
        expected_output_form: overrides
            .expected_output_form
            .unwrap_or_else(|| build_seed_host_output_form(SeedHostOutputFormOverrides::default())),
        violation_kind: overrides
            .violation_kind
            .unwrap_or(SeedHostReconcileOutputViolationKind::OperationMismatch),
        slot: overrides.slot.unwrap_or(None),
        boundary_source: overrides.boundary_source.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_seed_host_reconcile_error_instrumentation_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostReconcileErrorInstrumentationViewOverrides {
    /// Optional replacement [`SeedHostReconcileFailureDisposition`].
    pub failure_disposition: Option<SeedHostReconcileFailureDisposition>,
    /// Optional replacement [`SeedHostReconcileErrorKind`].
    pub error_kind: Option<SeedHostReconcileErrorKind>,
    /// Optional replacement `requires_operator_escalation` flag.
    pub requires_operator_escalation: Option<bool>,
    /// Optional explicit `Option<SeedHostIdentifier>`.
    pub seed_host_member: Option<Option<SeedHostIdentifier>>,
    /// Optional explicit `Option<SeedHostOperationKind>`.
    pub seed_host_operation: Option<Option<SeedHostOperationKind>>,
    /// Optional explicit `Option<SeedHostDisposition>`.
    pub seed_host_disposition: Option<Option<SeedHostDisposition>>,
    /// Optional explicit `Option<IdempotencyStoreIdentifier>`.
    pub store_member: Option<Option<IdempotencyStoreIdentifier>>,
    /// Optional explicit `Option<IdempotencyStoreDisposition>`.
    pub store_disposition: Option<Option<IdempotencyStoreDisposition>>,
    /// Optional explicit `Option<IdempotencyStoreRefusalKind>`.
    pub store_refusal_kind: Option<Option<IdempotencyStoreRefusalKind>>,
    /// Optional explicit `Option<SeedHostStoreRecordIntegrityKind>`.
    pub integrity_kind: Option<Option<SeedHostStoreRecordIntegrityKind>>,
    /// Optional explicit `Option<SeedHostReconcileOutputViolationKind>`.
    pub output_violation_kind: Option<Option<SeedHostReconcileOutputViolationKind>>,
    /// Optional explicit `Option<SeedHostOutputSlot>`.
    pub rejected_output_slot: Option<Option<SeedHostOutputSlot>>,
}

/// Builds a valid [`SeedHostReconcileErrorInstrumentationView`] with `requires_operator_escalation` aligned to `failure_disposition` by default.
#[must_use]
pub fn build_seed_host_reconcile_error_instrumentation_view(
    overrides: SeedHostReconcileErrorInstrumentationViewOverrides,
) -> SeedHostReconcileErrorInstrumentationView {
    let failure_disposition = overrides
        .failure_disposition
        .unwrap_or(SeedHostReconcileFailureDisposition::CallerOrPlanRefusal);
    let default_escalation = matches!(
        failure_disposition,
        SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired
    );
    SeedHostReconcileErrorInstrumentationView {
        failure_disposition,
        error_kind: overrides
            .error_kind
            .unwrap_or(SeedHostReconcileErrorKind::UnselectedMember),
        requires_operator_escalation: overrides
            .requires_operator_escalation
            .unwrap_or(default_escalation),
        seed_host_member: overrides
            .seed_host_member
            .unwrap_or(Some(SeedHostIdentifier::Owned)),
        seed_host_operation: overrides.seed_host_operation.unwrap_or(None),
        seed_host_disposition: overrides.seed_host_disposition.unwrap_or(None),
        store_member: overrides.store_member.unwrap_or(None),
        store_disposition: overrides.store_disposition.unwrap_or(None),
        store_refusal_kind: overrides.store_refusal_kind.unwrap_or(None),
        integrity_kind: overrides.integrity_kind.unwrap_or(None),
        output_violation_kind: overrides.output_violation_kind.unwrap_or(None),
        rejected_output_slot: overrides.rejected_output_slot.unwrap_or(None),
    }
}

/// Production-typed function mock implementing [`super::ReconcileSeedHostFn`] with zero extra parameters and zero call-recording state.
#[must_use]
pub fn mock_reconcile_seed_host<'a>(
    _deps: &'a SeedHostReconcileDeps,
    params: SeedHostReconcileParams,
    payload: SeedHostReconcilePayload,
) -> SeedHostReconcileFuture<'a> {
    let accepted_output_form = payload
        .seed_host_input_form
        .compute_output_form(&params.seed_host_plan_params)
        .unwrap_or_else(|_| {
            build_seed_host_output_form(SeedHostOutputFormOverrides {
                operation: Some(params.seed_host_plan_params.operation()),
                ..Default::default()
            })
        });
    let record =
        build_seed_host_reconciled_in_flight_record(SeedHostReconciledInFlightRecordOverrides {
            stage_key: Some(payload.stage_key),
            member_id: Some(params.seed_host_identifier),
            store_identifier: Some(params.store_identifier),
            recorded_fingerprint: payload.expected_fingerprint,
            accepted_output_form: Some(accepted_output_form),
            ..Default::default()
        });
    Box::pin(ready(Ok(
        SeedHostReconcileSuccessReturn::ReconciledInFlight(Box::new(record)),
    )))
}
