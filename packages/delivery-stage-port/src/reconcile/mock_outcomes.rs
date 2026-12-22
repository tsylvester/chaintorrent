//! Reusable `test-support` `<Type>Overrides` and `build_<type>` owned-object builders for reconciliation outcome structs in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken, InputFingerprint,
    ObservedServiceSettlement, ObservedSettlementFactKind, SettlementOutcomeKind,
    build_execution_stage_idempotency_key, build_input_fingerprint,
    build_observed_service_settlement,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, build_keyed_digest};
use idempotency_store_port::declaration::{
    ObservedSettlementOutcomeRecord, build_observed_settlement_outcome_record,
};
use idempotency_store_port::port::{
    SettledStageReplay, StageOutcomeSettledResponse, StageOutcomeSettledResponseOverrides,
    build_settled_stage_replay, build_stage_outcome_settled_response,
};
use protocol_products::deployment_identity::{
    IntervalIndex, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    SettlementTierIdentifier, build_interval_index,
};

use crate::declaration::DeliveryStageOperationKind;

use super::interface::{
    DeliveryStageEscalationReason, DeliveryStageReconcileEscalation, ReconciledAbsentRecord,
    ReconciledExternalSettlement, ReconciledLiveLease, ReconciledObservedRefusalReplay,
    ReconciledObservedRefusalSettlement, ReconciledPendingSettlement, ReconciledRerunSettlement,
    ReconciledSettledReplay,
};

const DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_010_000_u64;
const DEFAULT_OBSERVED_AT_UNIX_MILLIS: NonZeroU64 = match NonZeroU64::new(1_700_000_005_000_u64) {
    Some(ts) => ts,
    None => NonZeroU64::MIN,
};

pub(super) fn default_stage_key() -> ExecutionStageIdempotencyKey {
    build_execution_stage_idempotency_key(ExecutionStageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
        ..Default::default()
    })
}

fn default_reclaimed_fencing_token() -> FencingToken {
    FencingToken::initial()
        .advance()
        .unwrap_or_else(|_| FencingToken::initial())
}

/// Optional field overrides for [`build_reconciled_settled_replay`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconciledSettledReplayOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement settled `OutputProducts` replay record.
    pub settled_replay: Option<SettledStageReplay>,
}

/// Builds a valid [`ReconciledSettledReplay`].
#[must_use]
pub fn build_reconciled_settled_replay(
    overrides: ReconciledSettledReplayOverrides,
) -> ReconciledSettledReplay {
    ReconciledSettledReplay {
        stage_key: overrides.stage_key.unwrap_or_else(default_stage_key),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        settled_replay: overrides
            .settled_replay
            .unwrap_or_else(|| build_settled_stage_replay(Default::default())),
    }
}

/// Optional field overrides for [`build_reconciled_observed_refusal_replay`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconciledObservedRefusalReplayOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement data-only observed settlement outcome record.
    pub observed_outcome: Option<ObservedSettlementOutcomeRecord>,
}

/// Builds a valid [`ReconciledObservedRefusalReplay`].
#[must_use]
pub fn build_reconciled_observed_refusal_replay(
    overrides: ReconciledObservedRefusalReplayOverrides,
) -> ReconciledObservedRefusalReplay {
    ReconciledObservedRefusalReplay {
        stage_key: overrides.stage_key.unwrap_or_else(default_stage_key),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        observed_outcome: overrides
            .observed_outcome
            .unwrap_or_else(|| build_observed_settlement_outcome_record(Default::default())),
    }
}

/// Optional field overrides for [`build_reconciled_live_lease`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconciledLiveLeaseOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement active fencing token.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`ReconciledLiveLease`].
#[must_use]
pub fn build_reconciled_live_lease(overrides: ReconciledLiveLeaseOverrides) -> ReconciledLiveLease {
    ReconciledLiveLease {
        stage_key: overrides.stage_key.unwrap_or_else(default_stage_key),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(FencingToken::initial),
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_reconciled_absent_record`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconciledAbsentRecordOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
}

/// Builds a valid [`ReconciledAbsentRecord`].
#[must_use]
pub fn build_reconciled_absent_record(
    overrides: ReconciledAbsentRecordOverrides,
) -> ReconciledAbsentRecord {
    ReconciledAbsentRecord {
        stage_key: overrides.stage_key.unwrap_or_else(default_stage_key),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
    }
}

/// Optional field overrides for [`build_reconciled_external_settlement`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconciledExternalSettlementOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement reclaimed authoritative fencing token.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement superseded lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement observed settlement finality tier.
    pub observed_tier: Option<SettlementTierIdentifier>,
    /// Optional explicit settled interval (`Some(None)` clears default).
    pub settled_interval: Option<Option<IntervalIndex>>,
    /// Optional replacement secret-safe `64`-byte outcome digest.
    pub outcome_digest: Option<KeyedDigest>,
    /// Optional replacement move-only durable settlement confirmation.
    pub settled_response: Option<StageOutcomeSettledResponse>,
}

/// Builds a valid move-only [`ReconciledExternalSettlement`].
#[must_use]
pub fn build_reconciled_external_settlement(
    overrides: ReconciledExternalSettlementOverrides,
) -> ReconciledExternalSettlement {
    let stage_key = overrides.stage_key.unwrap_or_else(default_stage_key);
    let settled_fencing_token = overrides
        .settled_fencing_token
        .unwrap_or_else(default_reclaimed_fencing_token);
    ReconciledExternalSettlement {
        stage_key,
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        settled_fencing_token,
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        settled_interval: overrides.settled_interval.unwrap_or_else(|| {
            Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                    view: None,
                },
            ))
        }),
        outcome_digest: overrides
            .outcome_digest
            .unwrap_or_else(|| build_keyed_digest(Default::default())),
        settled_response: overrides.settled_response.unwrap_or_else(|| {
            build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
                stage_key: Some(stage_key.into_stage_idempotency_key()),
                settled_fencing_token: Some(settled_fencing_token),
                outcome_kind: Some(SettlementOutcomeKind::OutputProducts),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_reconciled_rerun_settlement`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconciledRerunSettlementOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement reclaimed authoritative fencing token.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement superseded lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional explicit observed settlement finality tier (`Some(None)` clears default).
    pub observed_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement move-only durable settlement confirmation.
    pub settled_response: Option<StageOutcomeSettledResponse>,
}

/// Builds a valid move-only [`ReconciledRerunSettlement`].
#[must_use]
pub fn build_reconciled_rerun_settlement(
    overrides: ReconciledRerunSettlementOverrides,
) -> ReconciledRerunSettlement {
    let stage_key = overrides.stage_key.unwrap_or_else(default_stage_key);
    let settled_fencing_token = overrides
        .settled_fencing_token
        .unwrap_or_else(default_reclaimed_fencing_token);
    ReconciledRerunSettlement {
        stage_key,
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        settled_fencing_token,
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(Some(SettlementTierIdentifier::Hard)),
        settled_response: overrides.settled_response.unwrap_or_else(|| {
            build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
                stage_key: Some(stage_key.into_stage_idempotency_key()),
                settled_fencing_token: Some(settled_fencing_token),
                outcome_kind: Some(SettlementOutcomeKind::OutputProducts),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_reconciled_observed_refusal_settlement`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconciledObservedRefusalSettlementOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement reclaimed authoritative fencing token.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement superseded lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement data-only observed service settlement fact.
    pub observation: Option<ObservedServiceSettlement>,
    /// Optional replacement move-only durable settlement confirmation.
    pub settled_response: Option<StageOutcomeSettledResponse>,
}

/// Builds a valid move-only [`ReconciledObservedRefusalSettlement`].
#[must_use]
pub fn build_reconciled_observed_refusal_settlement(
    overrides: ReconciledObservedRefusalSettlementOverrides,
) -> ReconciledObservedRefusalSettlement {
    let stage_key = overrides.stage_key.unwrap_or_else(default_stage_key);
    let settled_fencing_token = overrides
        .settled_fencing_token
        .unwrap_or_else(default_reclaimed_fencing_token);
    let observation = overrides
        .observation
        .unwrap_or_else(|| build_observed_service_settlement(Default::default()));
    let fact_kind: ObservedSettlementFactKind = observation.fact_kind();
    ReconciledObservedRefusalSettlement {
        stage_key,
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        settled_fencing_token,
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        observation,
        settled_response: overrides.settled_response.unwrap_or_else(|| {
            build_stage_outcome_settled_response(StageOutcomeSettledResponseOverrides {
                stage_key: Some(stage_key.into_stage_idempotency_key()),
                settled_fencing_token: Some(settled_fencing_token),
                outcome_kind: Some(SettlementOutcomeKind::ObservedServiceSettlement),
                observed_fact_kind: Some(Some(fact_kind)),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_reconciled_pending_settlement`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconciledPendingSettlementOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement reclaimed authoritative fencing token.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement superseded lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional explicit tentatively observed tier (`Some(None)` clears default).
    pub observed_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement nonzero Unix observation timestamp in milliseconds.
    pub observed_at_unix_millis: Option<NonZeroU64>,
    /// Optional replacement extended lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`ReconciledPendingSettlement`].
#[must_use]
pub fn build_reconciled_pending_settlement(
    overrides: ReconciledPendingSettlementOverrides,
) -> ReconciledPendingSettlement {
    ReconciledPendingSettlement {
        stage_key: overrides.stage_key.unwrap_or_else(default_stage_key),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(default_reclaimed_fencing_token),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        observed_tier: overrides
            .observed_tier
            .unwrap_or(Some(SettlementTierIdentifier::Soft)),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_delivery_stage_reconcile_escalation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryStageReconcileEscalationOverrides {
    /// Optional replacement execution stage idempotency key.
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement delivery operation kind.
    pub operation_kind: Option<DeliveryStageOperationKind>,
    /// Optional replacement reclaimed authoritative fencing token.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement superseded lapsed fencing token.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement persisted composite `KMAC256` input fingerprint.
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement closed operator escalation reason.
    pub reason: Option<DeliveryStageEscalationReason>,
    /// Optional explicit observed settlement finality tier (`Some(None)` clears default).
    pub observed_tier: Option<Option<SettlementTierIdentifier>>,
}

/// Builds a valid [`DeliveryStageReconcileEscalation`].
#[must_use]
pub fn build_delivery_stage_reconcile_escalation(
    overrides: DeliveryStageReconcileEscalationOverrides,
) -> DeliveryStageReconcileEscalation {
    DeliveryStageReconcileEscalation {
        stage_key: overrides.stage_key.unwrap_or_else(default_stage_key),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(DeliveryStageOperationKind::Mint),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(default_reclaimed_fencing_token),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        lease_expires_at_unix_millis: overrides
            .lease_expires_at_unix_millis
            .unwrap_or(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS),
        input_fingerprint: overrides
            .input_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        reason: overrides
            .reason
            .unwrap_or(DeliveryStageEscalationReason::MissingDeduplicationIdentity),
        observed_tier: overrides.observed_tier.unwrap_or(None),
    }
}
