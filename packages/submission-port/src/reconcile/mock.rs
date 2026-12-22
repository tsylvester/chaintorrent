//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock [`mock_reconcile_submission_lapsed_lease`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedServiceSettlement,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    SettlementOutcomeRecordVersion, build_execution_stage_idempotency_key,
    build_observed_service_settlement,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallParamsOverrides, build_idempotency_call_execution_context,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyRecordTableKind,
    IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    RetentionAndLeasePolicyConstructorParamsOverrides, build_idempotency_namespace,
    build_retention_and_lease_policy,
};
use idempotency_store_port::port::{
    SettledOutputSlotClaimEntry, build_settled_output_slot_claim_entry,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::key_commitment::{TlsProfileDescriptor, build_tls_profile_descriptor};

use crate::declaration::{
    QuotaAllowance, SponsorshipEnvelope, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionIdentifier, SubmissionMemberDeclaration, SubmissionOutcomePayload,
    SubmissionOutcomeRecord, SubmissionOutcomeRecordConstructorParams, SubmissionPlanParameters,
    SubmissionReceipt, SubmissionReceiptConstructorParams, SubmissionReceiptFormDescriptor,
    SubmissionReceiptView, SubmissionSettlementStatus, build_submission_deduplication_key,
    build_submission_member_declaration, build_submission_outcome_record,
    build_submission_plan_parameters, build_submission_receipt,
};
use crate::port::{SubmissionPendingStatus, build_submission_pending_status};

use super::interface::{
    SharedSubmissionPort, SubmissionReconcileAbsencePolicy,
    SubmissionReconcileAlreadySettledReceipt, SubmissionReconcileAlreadySettledRefusal,
    SubmissionReconcileDeps, SubmissionReconcileFuture, SubmissionReconcileMemberMap,
    SubmissionReconcileOutcome, SubmissionReconcileParams, SubmissionReconcilePayload,
    SubmissionReconcilePending, SubmissionReconcileRegisteredMember,
    SubmissionReconcileSettledReceipt, SubmissionReconcileSettledRefusal,
};

const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_020_000;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_080_000;
const DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_025_000;
const DEFAULT_MOCK_LEASE_DURATION_MILLIS: u64 = 5_000;
const DEFAULT_MOCK_RETENTION_DURATION_MILLIS: u64 = 60_000;

fn default_reconcile_store_plan_params() -> IdempotencyStorePlanParams {
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("submission.reconcile".to_owned()),
    });
    let timing_policy =
        build_retention_and_lease_policy(RetentionAndLeasePolicyConstructorParamsOverrides {
            lease_duration_millis: Some(DEFAULT_MOCK_LEASE_DURATION_MILLIS),
            retention_duration_millis: Some(DEFAULT_MOCK_RETENTION_DURATION_MILLIS),
        });
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace,
        timing_policy,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    })
}

fn default_advanced_fencing_token() -> FencingToken {
    FencingToken::initial()
        .advance()
        .expect("initial fencing token advances")
}

/// Optional field overrides for [`build_submission_reconcile_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionReconcileRegisteredMemberOverrides {
    /// Optional replacement [`SubmissionMemberDeclaration`].
    pub declaration: Option<SubmissionMemberDeclaration>,
}

/// Builds a valid [`SubmissionReconcileRegisteredMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_submission_reconcile_registered_member(
    port: SharedSubmissionPort,
    overrides: SubmissionReconcileRegisteredMemberOverrides,
) -> SubmissionReconcileRegisteredMember {
    SubmissionReconcileRegisteredMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_submission_member_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_submission_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct SubmissionReconcileDepsOverrides {
    /// Optional replacement [`SubmissionReconcileMemberMap`].
    pub submission_members: Option<SubmissionReconcileMemberMap>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store_deps: Option<IdempotencyStoreCallDeps>,
}

/// Builds valid [`SubmissionReconcileDeps`] defaulting to empty member maps.
#[must_use]
pub fn build_submission_reconcile_deps(
    overrides: SubmissionReconcileDepsOverrides,
) -> SubmissionReconcileDeps {
    SubmissionReconcileDeps {
        submission_members: overrides.submission_members.unwrap_or_default(),
        idempotency_store_deps: overrides
            .idempotency_store_deps
            .unwrap_or_else(|| build_idempotency_store_call_deps(Default::default())),
    }
}

/// Optional field overrides for [`build_submission_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionReconcileParamsOverrides {
    /// Optional replacement [`SubmissionIdentifier`].
    pub identifier: Option<SubmissionIdentifier>,
    /// Optional replacement [`SubmissionPlanParameters`].
    pub submission_plan_params: Option<SubmissionPlanParameters>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub store_call_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement [`SubmissionReconcileAbsencePolicy`].
    pub absence_policy: Option<SubmissionReconcileAbsencePolicy>,
}

/// Builds valid [`SubmissionReconcileParams`] defaulting to `SelfFunded`, `Base` `Terminal` `SubmitIntent`, holder authority over `StageLeasesAndOutcomes` (`AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`), `V1`, and `RerunUnderDeduplicationKey`.
#[must_use]
pub fn build_submission_reconcile_params(
    overrides: SubmissionReconcileParamsOverrides,
) -> SubmissionReconcileParams {
    SubmissionReconcileParams {
        identifier: overrides
            .identifier
            .unwrap_or(SubmissionIdentifier::SelfFunded),
        submission_plan_params: overrides
            .submission_plan_params
            .unwrap_or_else(|| build_submission_plan_parameters(Default::default())),
        store_call_params: overrides.store_call_params.unwrap_or_else(|| {
            build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(default_reconcile_store_plan_params()),
            })
        }),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        absence_policy: overrides
            .absence_policy
            .unwrap_or(SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey),
    }
}

/// Optional field overrides for [`build_submission_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionReconcilePayloadOverrides {
    /// Optional replacement [`IdempotencyCallExecutionContext`].
    pub execution_context: Option<IdempotencyCallExecutionContext>,
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`SubmissionDeduplicationKey`].
    pub deduplication_key: Option<SubmissionDeduplicationKey>,
    /// Optional replacement optional [`InputFingerprint`] (`Some(None)` clears it).
    pub expected_input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement [`TlsProfileDescriptor`].
    pub tls_profile: Option<TlsProfileDescriptor>,
    /// Optional replacement optional [`SponsorshipEnvelope`] (`Some(None)` clears it).
    pub sponsorship_envelope: Option<Option<SponsorshipEnvelope>>,
    /// Optional replacement optional [`QuotaAllowance`] (`Some(None)` clears it).
    pub quota_allowance: Option<Option<QuotaAllowance>>,
}

/// Builds valid [`SubmissionReconcilePayload`] aligned with default [`build_submission_reconcile_params`].
#[must_use]
pub fn build_submission_reconcile_payload(
    overrides: SubmissionReconcilePayloadOverrides,
) -> SubmissionReconcilePayload {
    SubmissionReconcilePayload {
        execution_context: overrides
            .execution_context
            .unwrap_or_else(|| build_idempotency_call_execution_context(Default::default())),
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        deduplication_key: overrides
            .deduplication_key
            .unwrap_or_else(|| build_submission_deduplication_key(Default::default())),
        expected_input_fingerprint: overrides.expected_input_fingerprint.unwrap_or(None),
        tls_profile: overrides
            .tls_profile
            .unwrap_or_else(|| build_tls_profile_descriptor(Default::default())),
        sponsorship_envelope: overrides.sponsorship_envelope.unwrap_or(None),
        quota_allowance: overrides.quota_allowance.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_submission_reconcile_already_settled_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionReconcileAlreadySettledReceiptOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`SubmissionOutcomeRecord`].
    pub outcome_record: Option<SubmissionOutcomeRecord>,
    /// Optional replacement [`SubmissionReceipt`].
    pub receipt: Option<SubmissionReceipt>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `output_slot_statuses`.
    pub output_slot_statuses: Option<Vec<SettledOutputSlotClaimEntry>>,
}

/// Builds a valid [`SubmissionReconcileAlreadySettledReceipt`].
#[must_use]
pub fn build_submission_reconcile_already_settled_receipt(
    overrides: SubmissionReconcileAlreadySettledReceiptOverrides,
) -> SubmissionReconcileAlreadySettledReceipt {
    let receipt = overrides
        .receipt
        .unwrap_or_else(|| build_submission_receipt(Default::default()));
    let outcome_record = overrides
        .outcome_record
        .unwrap_or_else(|| build_submission_outcome_record(Default::default()));
    SubmissionReconcileAlreadySettledReceipt {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        outcome_record,
        receipt,
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        output_slot_statuses: overrides
            .output_slot_statuses
            .unwrap_or_else(|| vec![build_settled_output_slot_claim_entry(Default::default())]),
    }
}

/// Optional field overrides for [`build_submission_reconcile_already_settled_refusal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionReconcileAlreadySettledRefusalOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`SubmissionOutcomeRecord`].
    pub outcome_record: Option<SubmissionOutcomeRecord>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement [`ObservedServiceSettlement`].
    pub observation: Option<ObservedServiceSettlement>,
}

/// Builds a valid [`SubmissionReconcileAlreadySettledRefusal`].
#[must_use]
pub fn build_submission_reconcile_already_settled_refusal(
    overrides: SubmissionReconcileAlreadySettledRefusalOverrides,
) -> SubmissionReconcileAlreadySettledRefusal {
    let fencing_token = overrides
        .fencing_token
        .unwrap_or_else(FencingToken::initial);
    let settled_at_unix_millis = overrides
        .settled_at_unix_millis
        .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS);
    let observation = overrides
        .observation
        .unwrap_or_else(|| build_observed_service_settlement(Default::default()));
    let outcome_record = overrides.outcome_record.unwrap_or_else(|| {
        let observed =
            ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token,
                settled_at_unix_millis,
                observation: observation.clone(),
            })
            .expect("valid default observed settlement outcome");
        SubmissionOutcomeRecord::try_new(SubmissionOutcomeRecordConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            identifier: SubmissionIdentifier::SelfFunded,
            deduplication_key: build_submission_deduplication_key(Default::default()),
            payload: SubmissionOutcomePayload::ObservedSettlement(observed),
        })
        .expect("valid default observed submission outcome record")
    });
    SubmissionReconcileAlreadySettledRefusal {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        outcome_record,
        fencing_token,
        settled_at_unix_millis,
        observation,
    }
}

/// Optional field overrides for [`build_submission_reconcile_settled_receipt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionReconcileSettledReceiptOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement [`SubmissionOutcomeRecord`].
    pub outcome_record: Option<SubmissionOutcomeRecord>,
    /// Optional replacement [`SubmissionReceipt`].
    pub receipt: Option<SubmissionReceipt>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`SubmissionReconcileSettledReceipt`].
#[must_use]
pub fn build_submission_reconcile_settled_receipt(
    overrides: SubmissionReconcileSettledReceiptOverrides,
) -> SubmissionReconcileSettledReceipt {
    let receipt = overrides
        .receipt
        .unwrap_or_else(|| build_submission_receipt(Default::default()));
    let outcome_record = overrides
        .outcome_record
        .unwrap_or_else(|| build_submission_outcome_record(Default::default()));
    SubmissionReconcileSettledReceipt {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(default_advanced_fencing_token),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        outcome_record,
        receipt,
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_submission_reconcile_settled_refusal`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SubmissionReconcileSettledRefusalOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement [`SubmissionOutcomeRecord`].
    pub outcome_record: Option<SubmissionOutcomeRecord>,
    /// Optional replacement [`ObservedServiceSettlement`].
    pub observation: Option<ObservedServiceSettlement>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement optional move-only [`SignedIntentProduct`] (`Some(None)` clears it).
    pub released_unconsumed_signed_intent: Option<Option<SignedIntentProduct>>,
}

/// Builds a valid move-only [`SubmissionReconcileSettledRefusal`].
#[must_use]
pub fn build_submission_reconcile_settled_refusal(
    overrides: SubmissionReconcileSettledRefusalOverrides,
) -> SubmissionReconcileSettledRefusal {
    let active_fencing_token = overrides
        .active_fencing_token
        .unwrap_or_else(default_advanced_fencing_token);
    let settled_at_unix_millis = overrides
        .settled_at_unix_millis
        .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS);
    let observation = overrides
        .observation
        .unwrap_or_else(|| build_observed_service_settlement(Default::default()));
    let outcome_record = overrides.outcome_record.unwrap_or_else(|| {
        let observed =
            ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
                record_version: SettlementOutcomeRecordVersion::V1,
                fencing_token: active_fencing_token,
                settled_at_unix_millis,
                observation: observation.clone(),
            })
            .expect("valid default observed settlement outcome");
        SubmissionOutcomeRecord::try_new(SubmissionOutcomeRecordConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            identifier: SubmissionIdentifier::SelfFunded,
            deduplication_key: build_submission_deduplication_key(Default::default()),
            payload: SubmissionOutcomePayload::ObservedSettlement(observed),
        })
        .expect("valid default observed submission outcome record")
    });
    SubmissionReconcileSettledRefusal {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        active_fencing_token,
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        outcome_record,
        observation,
        settled_at_unix_millis,
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        released_unconsumed_signed_intent: overrides
            .released_unconsumed_signed_intent
            .unwrap_or(None),
    }
}

/// Optional field overrides for [`build_submission_reconcile_pending`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubmissionReconcilePendingOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `active_fencing_token`.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement [`SubmissionPendingStatus`].
    pub pending_status: Option<SubmissionPendingStatus>,
}

/// Builds a valid [`SubmissionReconcilePending`].
#[must_use]
pub fn build_submission_reconcile_pending(
    overrides: SubmissionReconcilePendingOverrides,
) -> SubmissionReconcilePending {
    SubmissionReconcilePending {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default())),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(default_advanced_fencing_token),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS),
        pending_status: overrides
            .pending_status
            .unwrap_or_else(|| build_submission_pending_status(Default::default())),
    }
}

/// Stateless production-typed function mock implementing [`super::ReconcileSubmissionLapsedLeaseFn`] returning a valid `SettledFromQueryReceipt` aligned with `params` and `payload`.
pub fn mock_reconcile_submission_lapsed_lease<'a>(
    _deps: &'a SubmissionReconcileDeps,
    params: SubmissionReconcileParams,
    payload: SubmissionReconcilePayload,
) -> SubmissionReconcileFuture<'a> {
    let finality_mode = params.submission_plan_params.finality_mode();
    let (form_descriptor, settlement_status) = match finality_mode {
        SubmissionFinalityMode::Compensable => (
            SubmissionReceiptFormDescriptor::ProvisionalReservation,
            SubmissionSettlementStatus::ProvisionalReserved,
        ),
        SubmissionFinalityMode::Terminal => (
            SubmissionReceiptFormDescriptor::OnChainCommit,
            SubmissionSettlementStatus::ConfirmedAtTier,
        ),
        SubmissionFinalityMode::Resumable => (
            SubmissionReceiptFormDescriptor::ConfirmedSettlement,
            SubmissionSettlementStatus::ConfirmedAtTier,
        ),
    };
    let settled_at_unix_millis = payload
        .stage_key
        .issued_at_unix_millis()
        .max(payload.execution_context.call_started_at_unix_millis)
        .saturating_add(1_000);
    let retention_expires_at_unix_millis = settled_at_unix_millis.saturating_add(
        params
            .store_call_params
            .plan_params
            .timing_policy()
            .retention_duration_millis(),
    );
    let receipt = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
        form_descriptor,
        view: SubmissionReceiptView {
            identifier: params.identifier,
            funding_mode: params.submission_plan_params.funding_mode(),
            finality_mode,
            settlement_status,
            settlement_tier: params.submission_plan_params.minimum_confirmation_tier(),
            deduplication_key: payload.deduplication_key.clone(),
            tx_or_operation_id: [0x6C_u8; BYTES64_IDENTIFIER_BYTES],
            settled_at_unix_millis,
            sponsorship_units_consumed: 0,
        },
    })
    .expect("mock_reconcile_submission_lapsed_lease constructs valid SubmissionReceipt");
    let outcome_record =
        SubmissionOutcomeRecord::try_new(SubmissionOutcomeRecordConstructorParams {
            record_version: params.outcome_record_version,
            identifier: params.identifier,
            deduplication_key: payload.deduplication_key,
            payload: SubmissionOutcomePayload::SettledReceipt(receipt.clone()),
        })
        .expect("mock_reconcile_submission_lapsed_lease constructs valid SubmissionOutcomeRecord");
    let settled = SubmissionReconcileSettledReceipt {
        stage_key: payload.stage_key,
        active_fencing_token: default_advanced_fencing_token(),
        previous_lapsed_token: FencingToken::initial(),
        outcome_record,
        receipt,
        settled_at_unix_millis,
        retention_expires_at_unix_millis,
    };
    Box::pin(std::future::ready(Ok(
        SubmissionReconcileOutcome::SettledFromQueryReceipt(Box::new(settled)),
    )))
}
