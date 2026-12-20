//! Reusable `test-support` builders for [`super`] outcome records, batch reports, error returns, and production-typed function mock [`mock_reconcile_operator_escalation`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementFactKind, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};

use crate::declaration::{
    EscalationCrashRepetition, EscalationRecordDisposition,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
    OperatorEscalationReceiptProductConstructorParamsOverrides, OperatorEscalationReceiptView,
    OperatorEscalationReceiptViewOverrides, build_operator_escalation_receipt_product,
    build_operator_escalation_receipt_view,
};

use super::interface::{
    CommittedEscalationReceiptRecord, EscalationRecordReconcileOutcome,
    LapsedEscalationBatchReconcileReport, NoEffectEscalationSettledRecord,
    OperatorEscalationReconcileDeps, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileFuture, OperatorEscalationReconcileParams,
    OperatorEscalationReconcilePayload, OperatorEscalationReconcileProtocolError,
    OperatorEscalationReconcileSuccessReturn, PendingEscalationRetryRecord,
    SettledEscalationReplayRecord,
};

const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_012_000_u64;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_072_000_u64;
const DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_015_000_u64;
const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_011_000_u64;

/// Optional field overrides for [`build_settled_escalation_replay_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettledEscalationReplayRecordOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `acknowledgement_receipt`.
    pub acknowledgement_receipt: Option<OperatorEscalationReceiptProduct>,
    /// Optional replacement `receipt_view`.
    pub receipt_view: Option<OperatorEscalationReceiptView>,
}

/// Builds a valid [`SettledEscalationReplayRecord`] with `DeduplicatedReplay` receipt defaults.
#[must_use]
pub fn build_settled_escalation_replay_record(
    overrides: SettledEscalationReplayRecordOverrides,
) -> SettledEscalationReplayRecord {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    });
    let settled_fencing_token = overrides
        .settled_fencing_token
        .unwrap_or_else(|| build_fencing_token(FencingTokenConstructorParamsOverrides::default()));
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .max(DEFAULT_SETTLED_AT_UNIX_MILLIS)
    });
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or_else(|| settled_at_unix_millis.max(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS));
    let receipt_view = overrides.receipt_view.unwrap_or_else(|| {
        build_operator_escalation_receipt_view(OperatorEscalationReceiptViewOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(settled_fencing_token),
            record_disposition: Some(EscalationRecordDisposition::DeduplicatedReplay),
            recorded_at_unix_millis: Some(settled_at_unix_millis),
            ..OperatorEscalationReceiptViewOverrides::default()
        })
    });
    let acknowledgement_receipt = overrides.acknowledgement_receipt.unwrap_or_else(|| {
        build_operator_escalation_receipt_product(
            OperatorEscalationReceiptProductConstructorParamsOverrides {
                form_descriptor: Some(
                    OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
                ),
                view: Some(receipt_view),
            },
        )
    });
    SettledEscalationReplayRecord {
        stage_key,
        settled_fencing_token,
        settled_at_unix_millis,
        retention_expires_at_unix_millis,
        acknowledgement_receipt,
        receipt_view,
    }
}

/// Optional field overrides for [`build_committed_escalation_receipt_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommittedEscalationReceiptRecordOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `active_fencing_token` (`sequence: 2` by default).
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token` (`sequence: 1` by default).
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `acknowledgement_receipt`.
    pub acknowledgement_receipt: Option<OperatorEscalationReceiptProduct>,
    /// Optional replacement `receipt_view`.
    pub receipt_view: Option<OperatorEscalationReceiptView>,
}

/// Builds a valid [`CommittedEscalationReceiptRecord`] with monotonically advanced fencing tokens.
#[must_use]
pub fn build_committed_escalation_receipt_record(
    overrides: CommittedEscalationReceiptRecordOverrides,
) -> CommittedEscalationReceiptRecord {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    });
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let active_fencing_token = overrides.active_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(2_u64),
        })
    });
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .max(DEFAULT_SETTLED_AT_UNIX_MILLIS)
    });
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or_else(|| settled_at_unix_millis.max(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS));
    let receipt_view = overrides.receipt_view.unwrap_or_else(|| {
        build_operator_escalation_receipt_view(OperatorEscalationReceiptViewOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(active_fencing_token),
            record_disposition: Some(EscalationRecordDisposition::NewlyRecorded),
            recorded_at_unix_millis: Some(settled_at_unix_millis),
            ..OperatorEscalationReceiptViewOverrides::default()
        })
    });
    let acknowledgement_receipt = overrides.acknowledgement_receipt.unwrap_or_else(|| {
        build_operator_escalation_receipt_product(
            OperatorEscalationReceiptProductConstructorParamsOverrides {
                form_descriptor: Some(
                    OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
                ),
                view: Some(receipt_view),
            },
        )
    });
    CommittedEscalationReceiptRecord {
        stage_key,
        active_fencing_token,
        previous_lapsed_token,
        settled_at_unix_millis,
        retention_expires_at_unix_millis,
        acknowledgement_receipt,
        receipt_view,
    }
}

/// Optional field overrides for [`build_no_effect_escalation_settled_record`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoEffectEscalationSettledRecordOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `active_fencing_token` (`sequence: 2` by default).
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token` (`sequence: 1` by default).
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `observed_fact` (`NoEffectObserved` by default).
    pub observed_fact: Option<ObservedSettlementFactKind>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`NoEffectEscalationSettledRecord`].
#[must_use]
pub fn build_no_effect_escalation_settled_record(
    overrides: NoEffectEscalationSettledRecordOverrides,
) -> NoEffectEscalationSettledRecord {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    });
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let active_fencing_token = overrides.active_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(2_u64),
        })
    });
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or_else(|| {
        stage_key
            .issued_at_unix_millis()
            .max(DEFAULT_SETTLED_AT_UNIX_MILLIS)
    });
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or_else(|| settled_at_unix_millis.max(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS));
    NoEffectEscalationSettledRecord {
        stage_key,
        active_fencing_token,
        previous_lapsed_token,
        observed_fact: overrides
            .observed_fact
            .unwrap_or(ObservedSettlementFactKind::NoEffectObserved),
        settled_at_unix_millis,
        retention_expires_at_unix_millis,
    }
}

/// Optional field overrides for [`build_pending_escalation_retry_record`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingEscalationRetryRecordOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `active_fencing_token` (`sequence: 2` by default).
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token` (`sequence: 1` by default).
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `expected_alert_fingerprint`.
    pub expected_alert_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `crash_repetition` (`KeyDeduplicated` by default).
    pub crash_repetition: Option<EscalationCrashRepetition>,
}

/// Builds a valid [`PendingEscalationRetryRecord`].
#[must_use]
pub fn build_pending_escalation_retry_record(
    overrides: PendingEscalationRetryRecordOverrides,
) -> PendingEscalationRetryRecord {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
    });
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(FencingToken::initial);
    let active_fencing_token = overrides.active_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(2_u64),
        })
    });
    let lease_expires_at_unix_millis =
        overrides.lease_expires_at_unix_millis.unwrap_or_else(|| {
            stage_key
                .issued_at_unix_millis()
                .max(DEFAULT_LEASE_EXPIRES_AT_UNIX_MILLIS)
        });
    let expected_alert_fingerprint = overrides.expected_alert_fingerprint.unwrap_or_else(|| {
        build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
    });
    PendingEscalationRetryRecord {
        stage_key,
        active_fencing_token,
        previous_lapsed_token,
        lease_expires_at_unix_millis,
        expected_alert_fingerprint,
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(EscalationCrashRepetition::KeyDeduplicated),
    }
}

/// Builds a valid [`EscalationRecordReconcileOutcome`] defaulting to `RetryPending(build_pending_escalation_retry_record(Default::default()))`.
#[must_use]
pub fn build_escalation_record_reconcile_outcome(
    override_value: Option<EscalationRecordReconcileOutcome>,
) -> EscalationRecordReconcileOutcome {
    override_value.unwrap_or_else(|| {
        EscalationRecordReconcileOutcome::RetryPending(build_pending_escalation_retry_record(
            PendingEscalationRetryRecordOverrides::default(),
        ))
    })
}

/// Optional field overrides for [`build_lapsed_escalation_batch_reconcile_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LapsedEscalationBatchReconcileReportOverrides {
    /// Optional replacement `observed_at_unix_millis`.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement `reconciled_records` (empty `Vec` by default).
    pub reconciled_records: Option<Vec<EscalationRecordReconcileOutcome>>,
    /// Optional replacement `next_cursor` (`None` by default).
    pub next_cursor: Option<Option<StageIdempotencyKey>>,
}

/// Builds a valid [`LapsedEscalationBatchReconcileReport`].
#[must_use]
pub fn build_lapsed_escalation_batch_reconcile_report(
    overrides: LapsedEscalationBatchReconcileReportOverrides,
) -> LapsedEscalationBatchReconcileReport {
    LapsedEscalationBatchReconcileReport {
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        reconciled_records: overrides.reconciled_records.unwrap_or_default(),
        next_cursor: overrides.next_cursor.unwrap_or(None),
    }
}

/// Builds a valid [`OperatorEscalationReconcileSuccessReturn`] defaulting to `SingleKey(Box::new(build_escalation_record_reconcile_outcome(None)))`.
#[must_use]
pub fn build_operator_escalation_reconcile_success_return(
    override_value: Option<OperatorEscalationReconcileSuccessReturn>,
) -> OperatorEscalationReconcileSuccessReturn {
    override_value.unwrap_or_else(|| {
        OperatorEscalationReconcileSuccessReturn::SingleKey(Box::new(
            build_escalation_record_reconcile_outcome(None),
        ))
    })
}

/// Builds a valid [`OperatorEscalationReconcileProtocolError`] defaulting to [`OperatorEscalationReconcileProtocolError::ZeroStartTimestamp`].
#[must_use]
pub fn build_operator_escalation_reconcile_protocol_error(
    override_value: Option<OperatorEscalationReconcileProtocolError>,
) -> OperatorEscalationReconcileProtocolError {
    override_value.unwrap_or(OperatorEscalationReconcileProtocolError::ZeroStartTimestamp)
}

/// Builds a valid [`OperatorEscalationReconcileErrorReturn`] defaulting to `Protocol(build_operator_escalation_reconcile_protocol_error(None))`.
#[must_use]
pub fn build_operator_escalation_reconcile_error_return(
    override_value: Option<OperatorEscalationReconcileErrorReturn>,
) -> OperatorEscalationReconcileErrorReturn {
    override_value.unwrap_or_else(|| {
        OperatorEscalationReconcileErrorReturn::Protocol(
            build_operator_escalation_reconcile_protocol_error(None),
        )
    })
}

/// Production-typed function mock implementing [`super::ReconcileOperatorEscalationFn`] with zero extra parameters and zero call-recording state.
pub fn mock_reconcile_operator_escalation<'a>(
    _deps: &'a OperatorEscalationReconcileDeps,
    _params: OperatorEscalationReconcileParams,
    _payload: OperatorEscalationReconcilePayload,
) -> OperatorEscalationReconcileFuture<'a> {
    let outcome = build_operator_escalation_reconcile_success_return(None);
    Box::pin(async move { Ok(outcome) })
}
