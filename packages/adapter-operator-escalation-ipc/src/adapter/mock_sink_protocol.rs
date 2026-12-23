//! Wire-frame parser, deterministic state-machine processor, and scripted test-fault responder for [`super::mock_sink`] (`XA-03`, `XA-04`, `RO-05`).

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenComparison,
    FencingTokenConstructorParams, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, ObservedSettlementFactKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigest};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationRecordDisposition,
    OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationEncodingVersion, OperatorEscalationIncidentKind,
    OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptView, OperatorRecoveryAction,
};
use operator_escalation_port::port_substitute::OperatorEscalationSubstituteState;

use super::interface::{
    ESCALATION_IPC_FRAME_PREFIX_BYTES, IPC_ESCALATION_WIRE_VERSION_V1,
    IPC_REQUEST_HEADER_PAYLOAD_BYTES, IPC_RESPONSE_STATUS_PAYLOAD_BYTES,
};

pub(super) const OP_ESCALATE_FRESH: u8 = 1_u8;
pub(super) const OP_RECONCILE_PROBE: u8 = 2_u8;

pub(super) const STATUS_RECEIPT_RECORDED: u8 = 1_u8;
const STATUS_POST_SETTLEMENT_NOTIFICATION_FAILED: u8 = 2_u8;
pub(super) const STATUS_ABSENT_ON_PROBE: u8 = 3_u8;
const STATUS_SINK_POLICY_REJECTED: u8 = 4_u8;
const STATUS_KEY_PAYLOAD_MISMATCH: u8 = 5_u8;
pub(super) const STATUS_SUPERSEDED_RECONCILE_TOKEN: u8 = 6_u8;
const STATUS_OBSERVED_REJECTION_SETTLED: u8 = 7_u8;
pub(super) const STATUS_REPLAYED_OBSERVED_REJECTION: u8 = 8_u8;

#[derive(Clone)]
pub(super) struct SinkRecordedReceipt {
    pub(super) receipt_form: OperatorEscalationReceiptFormDescriptor,
    pub(super) fencing_token: FencingToken,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) receipt_view: OperatorEscalationReceiptView,
}

#[derive(Clone)]
pub(super) struct SinkObservedRejection {
    pub(super) fencing_token: FencingToken,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) fact_kind: ObservedSettlementFactKind,
    pub(super) observed_at_unix_millis: u64,
}

#[derive(Clone)]
pub(super) enum SinkStoredEntry {
    Recorded(SinkRecordedReceipt),
    ObservedRejection(SinkObservedRejection),
}

pub(super) struct ParsedRequestHeader {
    pub(super) operation: u8,
    pub(super) alert_form: OperatorEscalationAlertFormDescriptor,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) alert_fingerprint: InputFingerprint,
    pub(super) has_alert_fingerprint: bool,
    pub(super) dispatched_at_unix_millis: u64,
    pub(super) has_alert_frame: bool,
}

pub(super) struct ParsedAlertSummary {
    pub(super) alert_key: StageIdempotencyKey,
    pub(super) escalated_at_unix_millis: u64,
    pub(super) failed_capability: EscalatedCapabilityKind,
    pub(super) degraded_dependency: DegradedDependencyKind,
    pub(super) compatibility_status: EscalationCompatibilityStatus,
    pub(super) durable_job_state: EscalatedDurableJobState,
    pub(super) recovery_action: OperatorRecoveryAction,
}

pub(super) enum SinkPreparedReply {
    DropConnection,
    #[cfg(test)]
    HoldOpenUntilClientCloses,
    SendBytes(Vec<u8>),
}

pub(super) fn parse_request_header(
    buf: &[u8; IPC_REQUEST_HEADER_PAYLOAD_BYTES],
) -> Option<ParsedRequestHeader> {
    if buf[0] != IPC_ESCALATION_WIRE_VERSION_V1 {
        return None;
    }
    let operation = buf[1];
    let alert_form = OperatorEscalationAlertFormDescriptor::try_from_wire_code(buf[2]).ok()?;
    let idempotency_key = decode_stage_key(&buf[3..108])?;
    let fencing_seq = u64::from_le_bytes(buf[108..116].try_into().ok()?);
    let fencing_token = FencingToken::try_new(FencingTokenConstructorParams {
        sequence: fencing_seq,
    })
    .ok()?;
    let fp_bytes: [u8; KEYED_DIGEST_BYTE_LENGTH] = buf[116..180].try_into().ok()?;
    let has_alert_fingerprint = fp_bytes.iter().any(|&b| b != 0_u8);
    let alert_fingerprint = if has_alert_fingerprint {
        InputFingerprint::try_new(InputFingerprintConstructorParams {
            digest: KeyedDigest { bytes: fp_bytes },
        })
        .ok()?
    } else {
        InputFingerprint::try_new(InputFingerprintConstructorParams {
            digest: KeyedDigest {
                bytes: [0x01_u8; KEYED_DIGEST_BYTE_LENGTH],
            },
        })
        .ok()?
    };
    let dispatched_at_unix_millis = u64::from_le_bytes(buf[180..188].try_into().ok()?);
    let has_alert_frame = match buf[188] {
        0_u8 => false,
        1_u8 => true,
        2_u8..=u8::MAX => return None,
    };
    Some(ParsedRequestHeader {
        operation,
        alert_form,
        idempotency_key,
        fencing_token,
        alert_fingerprint,
        has_alert_fingerprint,
        dispatched_at_unix_millis,
        has_alert_frame,
    })
}

pub(super) fn parse_alert_summary(buf: &[u8]) -> Option<ParsedAlertSummary> {
    if buf.len() < 120_usize || buf[0] != OperatorEscalationEncodingVersion::V1.wire_code() {
        return None;
    }
    let alert_key = decode_stage_key(buf.get(2..107)?)?;
    let escalated_at_unix_millis = u64::from_le_bytes(buf.get(107..115)?.try_into().ok()?);
    let failed_capability = EscalatedCapabilityKind::try_from_wire_code(*buf.get(115)?).ok()?;
    let degraded_dependency = DegradedDependencyKind::try_from_wire_code(*buf.get(116)?).ok()?;
    let compatibility_status =
        EscalationCompatibilityStatus::try_from_wire_code(*buf.get(117)?).ok()?;
    let durable_job_state = EscalatedDurableJobState::try_from_wire_code(*buf.get(118)?).ok()?;
    let recovery_action = OperatorRecoveryAction::try_from_wire_code(*buf.get(119)?).ok()?;
    Some(ParsedAlertSummary {
        alert_key,
        escalated_at_unix_millis,
        failed_capability,
        degraded_dependency,
        compatibility_status,
        durable_job_state,
        recovery_action,
    })
}

fn decode_stage_key(slice: &[u8]) -> Option<StageIdempotencyKey> {
    if slice.len() != 105_usize {
        return None;
    }
    let scope_kind = IdempotencyScopeKind::from_tag(*slice.first()?).ok()?;
    let correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH] = slice.get(1..33)?.try_into().ok()?;
    let stage_identity_digest: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] =
        slice.get(33..97)?.try_into().ok()?;
    let issued_at_unix_millis = u64::from_le_bytes(slice.get(97..105)?.try_into().ok()?);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis,
    })
    .ok()
}

pub(super) fn encode_status_frame(version: u8, status: u8, detail: u8, aux: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        ESCALATION_IPC_FRAME_PREFIX_BYTES.saturating_add(IPC_RESPONSE_STATUS_PAYLOAD_BYTES),
    );
    let payload_len = u32::try_from(IPC_RESPONSE_STATUS_PAYLOAD_BYTES).unwrap_or(11_u32);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.push(version);
    out.push(status);
    out.push(detail);
    out.extend_from_slice(&aux.to_le_bytes());
    out
}

pub(super) fn encode_receipt_v1(
    form: OperatorEscalationReceiptFormDescriptor,
    view: &OperatorEscalationReceiptView,
) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES);
    encoded.push(OperatorEscalationEncodingVersion::V1.wire_code());
    encoded.push(form.wire_code());
    encoded.push(view.idempotency_key.scope_kind().tag());
    encoded.extend_from_slice(view.idempotency_key.correlation_id());
    encoded.extend_from_slice(view.idempotency_key.stage_identity_digest());
    encoded.extend_from_slice(&view.idempotency_key.issued_at_unix_millis().to_le_bytes());
    encoded.extend_from_slice(&view.fencing_token.sequence().to_le_bytes());
    encoded.extend_from_slice(view.alert_fingerprint.as_bytes());
    encoded.push(view.failed_capability.wire_code());
    encoded.push(view.degraded_dependency.wire_code());
    encoded.push(view.compatibility_status.wire_code());
    encoded.push(view.durable_job_state.wire_code());
    encoded.push(view.recovery_action.wire_code());
    encoded.push(view.record_disposition.wire_code());
    encoded.extend_from_slice(&view.recorded_at_unix_millis.to_le_bytes());
    encoded
}

pub(super) fn append_receipt_frame(buf: &mut Vec<u8>, receipt_bytes: &[u8]) {
    let len = u32::try_from(receipt_bytes.len()).unwrap_or(0_u32);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(receipt_bytes);
}

pub(super) fn build_receipt_view(
    header: &ParsedRequestHeader,
    alert_summary: Option<&ParsedAlertSummary>,
    receipt_form: OperatorEscalationReceiptFormDescriptor,
    disposition: EscalationRecordDisposition,
    current_unix_millis: u64,
) -> OperatorEscalationReceiptView {
    let receipt_key = if receipt_form
        .incident_kind()
        .admits_idempotency_scope(header.idempotency_key.scope_kind())
    {
        header.idempotency_key
    } else if let Some(summary) = alert_summary {
        summary.alert_key
    } else {
        header.idempotency_key
    };
    let (
        failed_capability,
        degraded_dependency,
        compatibility_status,
        durable_job_state,
        recovery_action,
        escalated_at,
    ) = match alert_summary {
        Some(summary) => (
            summary.failed_capability,
            summary.degraded_dependency,
            summary.compatibility_status,
            summary.durable_job_state,
            summary.recovery_action,
            summary.escalated_at_unix_millis,
        ),
        None => {
            let job_state = match receipt_form.incident_kind() {
                OperatorEscalationIncidentKind::UnresolvableLease => {
                    EscalatedDurableJobState::LapsedInFlightUnresolvable
                }
                OperatorEscalationIncidentKind::CompensationFailure => {
                    EscalatedDurableJobState::CompensationHalted
                }
            };
            (
                EscalatedCapabilityKind::IdempotencyCustody,
                DegradedDependencyKind::LocalIpcChannel,
                EscalationCompatibilityStatus::SuiteAdmitted,
                job_state,
                OperatorRecoveryAction::RunGuidedRepair,
                header.dispatched_at_unix_millis,
            )
        }
    };
    let recorded_at_unix_millis = current_unix_millis
        .max(header.dispatched_at_unix_millis)
        .max(receipt_key.issued_at_unix_millis())
        .max(escalated_at);
    OperatorEscalationReceiptView {
        idempotency_key: receipt_key,
        fencing_token: header.fencing_token,
        alert_fingerprint: header.alert_fingerprint,
        failed_capability,
        degraded_dependency,
        compatibility_status,
        durable_job_state,
        recovery_action,
        record_disposition: disposition,
        recorded_at_unix_millis,
    }
}

pub(super) fn evaluate_state_machine_reply(
    active_state: OperatorEscalationSubstituteState,
    current_ts: u64,
    records: &mut BTreeMap<StageIdempotencyKey, SinkStoredEntry>,
    header: &ParsedRequestHeader,
    alert_summary: Option<&ParsedAlertSummary>,
) -> SinkPreparedReply {
    match active_state {
        OperatorEscalationSubstituteState::SinkPolicyValueRejected => {
            return SinkPreparedReply::SendBytes(encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_SINK_POLICY_REJECTED,
                0_u8,
                0_u64,
            ));
        }
        OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord => {
            return SinkPreparedReply::DropConnection;
        }
        OperatorEscalationSubstituteState::Healthy
        | OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect
        | OperatorEscalationSubstituteState::ResponseLostAfterSinkCommit
        | OperatorEscalationSubstituteState::PostSettlementNotificationFailed
        | OperatorEscalationSubstituteState::ObservedServiceRejectionSettled => {}
    }

    if let Some(existing) = records.get(&header.idempotency_key) {
        let (existing_token, existing_fp) = match existing {
            SinkStoredEntry::Recorded(rec) => (rec.fencing_token, rec.alert_fingerprint),
            SinkStoredEntry::ObservedRejection(obs) => (obs.fencing_token, obs.alert_fingerprint),
        };
        if header.operation != OP_ESCALATE_FRESH
            && header.fencing_token.compare_to_grant(existing_token)
                == FencingTokenComparison::Superseded
        {
            return SinkPreparedReply::SendBytes(encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_SUPERSEDED_RECONCILE_TOKEN,
                0_u8,
                existing_token.sequence(),
            ));
        }
        if header.has_alert_fingerprint && existing_fp != header.alert_fingerprint {
            return SinkPreparedReply::SendBytes(encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_KEY_PAYLOAD_MISMATCH,
                0_u8,
                0_u64,
            ));
        }
        match existing {
            SinkStoredEntry::Recorded(rec) => {
                let replay_view = OperatorEscalationReceiptView {
                    record_disposition: EscalationRecordDisposition::DeduplicatedReplay,
                    ..rec.receipt_view
                };
                let mut out = encode_status_frame(
                    IPC_ESCALATION_WIRE_VERSION_V1,
                    STATUS_RECEIPT_RECORDED,
                    0_u8,
                    0_u64,
                );
                append_receipt_frame(&mut out, &encode_receipt_v1(rec.receipt_form, &replay_view));
                return SinkPreparedReply::SendBytes(out);
            }
            SinkStoredEntry::ObservedRejection(obs) => {
                return SinkPreparedReply::SendBytes(encode_status_frame(
                    IPC_ESCALATION_WIRE_VERSION_V1,
                    STATUS_REPLAYED_OBSERVED_REJECTION,
                    obs.fact_kind.tag(),
                    obs.observed_at_unix_millis,
                ));
            }
        }
    }

    if header.operation == OP_RECONCILE_PROBE {
        return SinkPreparedReply::SendBytes(encode_status_frame(
            IPC_ESCALATION_WIRE_VERSION_V1,
            STATUS_ABSENT_ON_PROBE,
            0_u8,
            0_u64,
        ));
    }

    if active_state == OperatorEscalationSubstituteState::ObservedServiceRejectionSettled {
        let fact_kind = ObservedSettlementFactKind::CounterpartyStateOccupied;
        let observed_at_unix_millis = current_ts
            .max(header.dispatched_at_unix_millis)
            .max(header.idempotency_key.issued_at_unix_millis());
        let _ = records.insert(
            header.idempotency_key,
            SinkStoredEntry::ObservedRejection(SinkObservedRejection {
                fencing_token: header.fencing_token,
                alert_fingerprint: header.alert_fingerprint,
                fact_kind,
                observed_at_unix_millis,
            }),
        );
        return SinkPreparedReply::SendBytes(encode_status_frame(
            IPC_ESCALATION_WIRE_VERSION_V1,
            STATUS_OBSERVED_REJECTION_SETTLED,
            fact_kind.tag(),
            observed_at_unix_millis,
        ));
    }

    let receipt_form = OperatorEscalationReceiptFormDescriptor::from_alert_form(header.alert_form);
    let receipt_view = build_receipt_view(
        header,
        alert_summary,
        receipt_form,
        EscalationRecordDisposition::NewlyRecorded,
        current_ts,
    );
    let _ = records.insert(
        header.idempotency_key,
        SinkStoredEntry::Recorded(SinkRecordedReceipt {
            receipt_form,
            fencing_token: header.fencing_token,
            alert_fingerprint: header.alert_fingerprint,
            receipt_view,
        }),
    );

    match active_state {
        OperatorEscalationSubstituteState::ResponseLostAfterSinkCommit => {
            SinkPreparedReply::DropConnection
        }
        OperatorEscalationSubstituteState::PostSettlementNotificationFailed => {
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_POST_SETTLEMENT_NOTIFICATION_FAILED,
                0_u8,
                0_u64,
            );
            append_receipt_frame(&mut out, &encode_receipt_v1(receipt_form, &receipt_view));
            SinkPreparedReply::SendBytes(out)
        }
        OperatorEscalationSubstituteState::Healthy
        | OperatorEscalationSubstituteState::ChannelUnavailableBeforeEffect
        | OperatorEscalationSubstituteState::SinkPolicyValueRejected
        | OperatorEscalationSubstituteState::InterruptedInFlightBeforeRecord
        | OperatorEscalationSubstituteState::ObservedServiceRejectionSettled => {
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_RECEIPT_RECORDED,
                0_u8,
                0_u64,
            );
            append_receipt_frame(&mut out, &encode_receipt_v1(receipt_form, &receipt_view));
            SinkPreparedReply::SendBytes(out)
        }
    }
}
