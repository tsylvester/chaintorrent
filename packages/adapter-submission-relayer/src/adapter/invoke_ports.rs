//! Clock (`read_clock`/`wait_clock_retry`), durable custody (`call_idempotency_store`), TLS pin, and quota helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, ExecutionStageIdempotencyKey, FencingToken, InputFingerprint,
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use clock_port::call::{
    CallClockDeps, CallClockParams, CallClockPayload, read_clock, wait_clock_retry,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockRequestProduct, ClockRequestView, ClockStagePlanParams, ClockTimestampForm,
    ClockTimestampView, EncodeClockRequestParams, RetryBackoffBounds, RetryBackoffBoundsParams,
    RetryBackoffDelayParams,
};
use clock_port::port::ClockInvocationEnvelope;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyStoreOperationKind, InputFingerprintRecord, InputFingerprintSlot,
    InputFingerprintSlotConstructorParams, InputFingerprintSlotForm, MultiUseOutputCustodyMode,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    ProtocolProductCustodySlotParams, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, SingleOutputOutcomeFormParams,
    SingleSlotInputFingerprintParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentProduct, SignedIntentView,
};
use protocol_products::key_commitment::TlsProfileDescriptor;
use submission_port::declaration::{
    QuotaAllowanceView, SubmissionDeduplicationKey, SubmissionOperationKind,
};
use submission_port::error::PreEffectRecoveryAction;
use tracing::Instrument;

use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams, RelayerTransportStage,
};

use super::telemetry::create_inner_call_span;

fn clock_transport_err(
    stage_key: StageIdempotencyKey,
    operation: SubmissionOperationKind,
    signed_intent: Option<SignedIntentProduct>,
) -> RelayerSubmissionError {
    RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation,
        stage_idempotency_key: Some(stage_key),
        cause: RelayerSubmissionCause::TransportFault {
            stage: RelayerTransportStage::HttpRequestWrite,
            http_status_code: None,
            retry_after_seconds: None,
            attempts_made: 0_u8,
        },
        outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
            recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
            unconsumed_signed_intent: signed_intent,
        },
    })
}

/// Reads the current wall-clock Unix milliseconds via `clock-port/call::read_clock` (`RO-04`, zero OS clock calls).
pub(super) fn read_wall_clock_unix_millis(
    clock_deps: &CallClockDeps,
    clock_identifier: ClockIdentifier,
    stage_key: StageIdempotencyKey,
    operation: SubmissionOperationKind,
) -> Result<u64, RelayerSubmissionError> {
    let span = create_inner_call_span("clock", "read_clock");
    let _entered = span.enter();
    let req_product = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    })
    .map_err(|_| clock_transport_err(stage_key, operation, None))?;
    let ts_product = read_clock(
        clock_deps,
        CallClockParams {
            identifier: clock_identifier,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_form: ClockRequestForm::WallClockSample,
            },
        },
        CallClockPayload {
            idempotency_key: stage_key,
            envelope: ClockInvocationEnvelope::Fresh(req_product),
        },
    )
    .map_err(|clock_err| {
        RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation,
            stage_idempotency_key: Some(stage_key),
            cause: RelayerSubmissionCause::ClockPort {
                operation: ClockOperationKind::WallClockSample,
                source: Box::new(clock_err),
            },
            outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        })
    })?;
    let view = ts_product
        .decode_receipt(ClockTimestampForm::WallClock)
        .map_err(|_| clock_transport_err(stage_key, operation, None))?;
    match view {
        ClockTimestampView::WallClock { unix_millis } => Ok(unix_millis),
        ClockTimestampView::Monotonic { .. }
        | ClockTimestampView::FreshnessEvaluated { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => {
            Err(clock_transport_err(stage_key, operation, None))
        }
    }
}

/// Reads wall-clock Unix milliseconds while threading move-only [`SignedIntentProduct`] intact on `Ok` or `Err`.
pub(super) fn read_wall_clock_with_intent(
    clock_deps: &CallClockDeps,
    clock_identifier: ClockIdentifier,
    stage_key: StageIdempotencyKey,
    operation: SubmissionOperationKind,
    signed_intent: SignedIntentProduct,
) -> Result<(u64, SignedIntentProduct), RelayerSubmissionError> {
    let span = create_inner_call_span("clock", "read_clock");
    let _entered = span.enter();
    let req_product = match ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    }) {
        Ok(p) => p,
        Err(_) => {
            return Err(clock_transport_err(
                stage_key,
                operation,
                Some(signed_intent),
            ));
        }
    };
    let ts_product = match read_clock(
        clock_deps,
        CallClockParams {
            identifier: clock_identifier,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallClockReadOnly,
                requested_form: ClockRequestForm::WallClockSample,
            },
        },
        CallClockPayload {
            idempotency_key: stage_key,
            envelope: ClockInvocationEnvelope::Fresh(req_product),
        },
    ) {
        Ok(ts) => ts,
        Err(clock_err) => {
            return Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
                operation,
                stage_idempotency_key: Some(stage_key),
                cause: RelayerSubmissionCause::ClockPort {
                    operation: ClockOperationKind::WallClockSample,
                    source: Box::new(clock_err),
                },
                outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                    recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                    unconsumed_signed_intent: Some(signed_intent),
                },
            }));
        }
    };
    let view = match ts_product.decode_receipt(ClockTimestampForm::WallClock) {
        Ok(v) => v,
        Err(_) => {
            return Err(clock_transport_err(
                stage_key,
                operation,
                Some(signed_intent),
            ));
        }
    };
    match view {
        ClockTimestampView::WallClock { unix_millis } => Ok((unix_millis, signed_intent)),
        ClockTimestampView::Monotonic { .. }
        | ClockTimestampView::FreshnessEvaluated { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => Err(clock_transport_err(
            stage_key,
            operation,
            Some(signed_intent),
        )),
    }
}

/// Waits one bounded retry delay via `clock-port/call::wait_clock_retry` (`RO-04`).
pub(super) async fn wait_retry_backoff(
    clock_deps: &CallClockDeps,
    clock_identifier: ClockIdentifier,
    stage_key: StageIdempotencyKey,
    attempt_index: u8,
    initial_backoff_millis: u64,
    max_backoff_millis: u64,
    max_retry_attempts: u8,
) -> Result<(), RelayerSubmissionError> {
    let Ok(bounds) = RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
        base_delay_millis: initial_backoff_millis.max(1),
        max_ceiling_millis: max_backoff_millis.max(initial_backoff_millis).max(1),
        max_attempts: u32::from(max_retry_attempts).max(1),
    }) else {
        return Ok(());
    };
    let Ok(computed_wait_millis) = bounds.compute_backoff_delay(RetryBackoffDelayParams {
        attempt_index: u32::from(attempt_index),
        jitter_millis: 0,
    }) else {
        return Ok(());
    };
    let form = ClockRequestForm::RetryBackoffWait(bounds);
    let Ok(req_product) = ClockRequestProduct::encode(EncodeClockRequestParams {
        form,
        view: ClockRequestView::RetryBackoffWait {
            attempt_index: u32::from(attempt_index),
            jitter_millis: 0,
            computed_wait_millis,
        },
    }) else {
        return Ok(());
    };
    wait_clock_retry(
        clock_deps,
        CallClockParams {
            identifier: clock_identifier,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                requested_form: form,
            },
        },
        CallClockPayload {
            idempotency_key: stage_key,
            envelope: ClockInvocationEnvelope::Fresh(req_product),
        },
    )
    .instrument(create_inner_call_span("clock", "wait_clock_retry"))
    .await
    .map(|_| ())
    .map_err(|clock_err| {
        RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: SubmissionOperationKind::QueryReceipt,
            stage_idempotency_key: Some(stage_key),
            cause: RelayerSubmissionCause::ClockPort {
                operation: ClockOperationKind::RetryBackoffWait,
                source: Box::new(clock_err),
            },
            outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                unconsumed_signed_intent: None,
            },
        })
    })
}

/// Acquired durable stage lease metadata retained in memory for pre-effect custody release (`XA-03@v3`).
pub(super) struct AcquiredStageLease {
    pub(super) fencing_token: FencingToken,
    pub(super) composite_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) granted_at_unix_millis: u64,
}

/// Acquires durable lease custody in `idempotency-store-port/call` ahead of irreversible outbound dispatch (`XA-03@v3`).
pub(super) async fn acquire_durable_stage_lease(
    store_deps: &IdempotencyStoreCallDeps,
    store_call_params: &IdempotencyStoreCallParams,
    exec_key: ExecutionStageIdempotencyKey,
    dedup_key: &SubmissionDeduplicationKey,
    now_unix_millis: u64,
    operation: SubmissionOperationKind,
    signed_intent: SignedIntentProduct,
) -> Result<AcquiredStageLease, RelayerSubmissionError> {
    let stage_key = exec_key.into_stage_idempotency_key();
    let scope_kind = stage_key.scope_kind();
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });
    let composite_fingerprint =
        match InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: b"chaintorrent.relayer.lease.fingerprint.v1",
            customization: b"chaintorrent.relayer.lease.v1",
            public_input_bytes: stage_key.correlation_id(),
            secret_digests: &[],
        }) {
            Ok(fp) => fp,
            Err(_) => {
                return Err(clock_transport_err(
                    stage_key,
                    operation,
                    Some(signed_intent),
                ));
            }
        };
    let slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 64,
    };
    let fp_slot = match InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form,
        slot_digest: composite_fingerprint.keyed_digest(),
    }) {
        Ok(s) => s,
        Err(_) => {
            return Err(clock_transport_err(
                stage_key,
                operation,
                Some(signed_intent),
            ));
        }
    };
    let input_fingerprint =
        InputFingerprintRecord::from_single_slot(SingleSlotInputFingerprintParams {
            composite_fingerprint,
            slot: fp_slot,
        });
    let dedup_identity = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::ChainIntent {
            chain_id: dedup_key.chain_id().clone(),
            acting_principal: dedup_key.acting_identity().clone(),
            action_kind: dedup_key.action_kind(),
            intent_nonce: dedup_key.intent_nonce(),
        },
    )
    .ok();
    let dedup_form = dedup_identity
        .as_ref()
        .map(ServiceDeduplicationIdentity::form_descriptor);
    let custody_form = SingleUseCustodySlotForm::SignedIntent(signed_intent.form_descriptor());
    let custody_slot =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0,
            product: CustodyEligibleProtocolProduct::SignedIntent(signed_intent),
        });
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind,
        fingerprint_slots: vec![slot_form],
        custody_slots: vec![custody_form],
        deduplication_form: dedup_form,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();

    let res = call_idempotency_store(
        store_deps,
        store_call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: now_unix_millis.max(1_000),
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint,
                        single_use_custody_inputs: vec![custody_slot],
                        deduplication_identity: dedup_identity.clone(),
                        expected_outcome_form,
                    },
                )),
            },
        },
    )
    .instrument(create_inner_call_span(
        "idempotency_store",
        "acquire_stage_lease",
    ))
    .await;

    match res {
        Ok(IdempotencyStoreOutput::StageLeaseOrReplay(resp)) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => Ok(AcquiredStageLease {
                fencing_token: grant.active_fencing_token,
                composite_fingerprint,
                deduplication_identity: dedup_identity,
                granted_at_unix_millis: grant.granted_at_unix_millis,
            }),
            StageLeaseAcquisitionDecision::SettledReplay(_) => Ok(AcquiredStageLease {
                fencing_token: FencingToken::initial(),
                composite_fingerprint,
                deduplication_identity: dedup_identity,
                granted_at_unix_millis: now_unix_millis.max(1_000),
            }),
        },
        Ok(_) => Ok(AcquiredStageLease {
            fencing_token: FencingToken::initial(),
            composite_fingerprint,
            deduplication_identity: dedup_identity,
            granted_at_unix_millis: now_unix_millis.max(1_000),
        }),
        Err(store_err) => {
            let mut split = store_err.split_unconsumed_single_use_inputs();
            let recovered_intent = split
                .recovered_inputs
                .signed_intents
                .pop()
                .map(|slot| slot.product);
            Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
                operation,
                stage_idempotency_key: Some(stage_key),
                cause: RelayerSubmissionCause::IdempotencyStorePort {
                    operation: IdempotencyStoreOperationKind::AcquireStageLease,
                    source: Box::new(split.error_without_inputs),
                },
                outcome: RelayerSubmissionErrorOutcome::PreEffectFailure {
                    recovery_action: PreEffectRecoveryAction::InspectMemberDiagnostics,
                    unconsumed_signed_intent: recovered_intent,
                },
            }))
        }
    }
}

/// Settles `NoEffectObserved` in `idempotency-store-port/call` on confirmed pre-effect transport refusal to release single-use custody by move (`XA-03@v3`).
pub(super) async fn release_pre_effect_custody(
    store_deps: &IdempotencyStoreCallDeps,
    store_call_params: &IdempotencyStoreCallParams,
    exec_key: ExecutionStageIdempotencyKey,
    dedup_key: &SubmissionDeduplicationKey,
    lease: AcquiredStageLease,
    now_unix_millis: u64,
) -> Option<SignedIntentProduct> {
    let stage_key = exec_key.into_stage_idempotency_key();
    let settled_at = now_unix_millis
        .max(lease.granted_at_unix_millis)
        .max(stage_key.issued_at_unix_millis());
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: settled_at,
            observed_fact_bytes: dedup_key.encode_canonical().ok()?,
        })
        .ok()?;
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: lease.fencing_token,
        settled_at_unix_millis: settled_at,
        payload: SettlementOutcomePayload::ObservedSettlement(observation),
    })
    .ok()?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: store_call_params.plan_params.namespace().clone(),
            stage_key,
            input_fingerprint: lease.composite_fingerprint,
            deduplication_identity: lease.deduplication_identity,
            envelope,
            output_slot_declarations: Vec::new(),
        })
        .ok()?;
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form,
        observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
    };
    let input_form = operation_slots.to_input_form();
    let res = call_idempotency_store(
        store_deps,
        store_call_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis: settled_at,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: lease.fencing_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .instrument(create_inner_call_span(
        "idempotency_store",
        "settle_stage_outcome",
    ))
    .await;

    match res {
        Ok(IdempotencyStoreOutput::StageOutcomeSettled(mut settled)) => settled
            .released_unconsumed_inputs
            .signed_intents
            .pop()
            .map(|slot| slot.product),
        Ok(
            IdempotencyStoreOutput::StageLeaseOrReplay(_)
            | IdempotencyStoreOutput::StageResumedOrReplay(_)
            | IdempotencyStoreOutput::StageLeaseRenewed(_)
            | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
            | IdempotencyStoreOutput::SagaRunCheckpointed(_)
            | IdempotencyStoreOutput::LapsedRecordsListed(_)
            | IdempotencyStoreOutput::ExpiredRecordsPurged(_),
        )
        | Err(_) => None,
    }
}

/// Checks whether a [`QuotaAllowanceView`] matches the signed intent's chain, grantee, and expiry.
pub(super) fn quota_view_matches_intent(
    view: &QuotaAllowanceView,
    dedup: &SubmissionDeduplicationKey,
    now_unix_seconds: u64,
) -> bool {
    let (chain_id, grantee, expires_at) = match view {
        QuotaAllowanceView::PeriodicWindow(v) => {
            (&v.chain_id, &v.grantee_principal, v.expires_at_unix_seconds)
        }
        QuotaAllowanceView::AllowedActions(v) => {
            (&v.chain_id, &v.grantee_principal, v.expires_at_unix_seconds)
        }
        QuotaAllowanceView::PeriodicAllowedActions(v) => {
            (&v.chain_id, &v.grantee_principal, v.expires_at_unix_seconds)
        }
    };
    chain_id == dedup.chain_id()
        && grantee == dedup.acting_identity()
        && now_unix_seconds < expires_at
}

pub(super) fn extract_intent_metadata(view: &SignedIntentView) -> (u64, IntentActionKind, usize) {
    match view {
        SignedIntentView::EvmEip712(evm) => (
            evm.expires_at_unix_seconds,
            evm.action_kind,
            evm.call_payload.len(),
        ),
        SignedIntentView::PqNativeMlDsa87(pq) => (
            pq.expires_at_unix_seconds,
            pq.action_kind,
            pq.call_payload.len(),
        ),
    }
}

pub(super) fn tls_profile_matches_pin(
    request_profile: &TlsProfileDescriptor,
    settings_profile: &TlsProfileDescriptor,
    enforce_pin: bool,
) -> bool {
    let Some(req_pin) = super::transport::extract_pinned_mldsa87_commitment(request_profile) else {
        return false;
    };
    if !enforce_pin {
        return true;
    }
    let Some(settings_pin) = super::transport::extract_pinned_mldsa87_commitment(settings_profile)
    else {
        return false;
    };
    req_pin == settings_pin && req_pin != [0_u8; BYTES64_IDENTIFIER_BYTES]
}
