//! Local IPC request/response wire encoding, canonical alert payload framing, and deterministic `SagaRun` stage-lease child-key derivation for [`super`] (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, FencingToken, IdempotencyScopeKind, InputFingerprint,
    StageIdempotencyKey, StageIdempotencyKeyNarrowing,
};
use boundary_wrappers::secret_wrapper::KEYED_DIGEST_BYTE_LENGTH;
use operator_escalation_port::declaration::{
    OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertView,
    OperatorEscalationDeclarationError, OperatorEscalationEncodingVersion,
};

use crate::error::{IpcEscalationCallPhase, IpcOperatorEscalationErrorCause};

use super::interface::{
    IPC_ESCALATION_WIRE_VERSION_V1, IPC_REQUEST_HEADER_PAYLOAD_BYTES,
    IPC_RESPONSE_STATUS_PAYLOAD_BYTES, InternalWireReturn, IpcWireOperation, IpcWireResponseStatus,
    SAGA_RUN_STAGE_LEASE_DERIVATION_LABEL,
};

pub(super) struct IpcRequestHeaderParams {
    pub(super) operation: IpcWireOperation,
    pub(super) alert_form: OperatorEscalationAlertFormDescriptor,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) fencing_token: FencingToken,
    pub(super) alert_fingerprint: Option<InputFingerprint>,
    pub(super) dispatched_at_unix_millis: u64,
    pub(super) has_alert_frame: bool,
}

impl IpcWireOperation {
    pub(super) const fn wire_code(self) -> u8 {
        match self {
            Self::EscalateFresh => 1_u8,
            Self::ReconcileProbe => 2_u8,
            Self::ReconcileRetry => 3_u8,
        }
    }
}

impl IpcWireResponseStatus {
    pub(super) const fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            1_u8 => Some(Self::ReceiptRecorded),
            2_u8 => Some(Self::PostSettlementNotificationFailed),
            3_u8 => Some(Self::AbsentOnProbe),
            4_u8 => Some(Self::SinkPolicyRejected),
            5_u8 => Some(Self::KeyPayloadMismatch),
            6_u8 => Some(Self::SupersededReconcileToken),
            7_u8 => Some(Self::ObservedRejectionSettled),
            8_u8 => Some(Self::ReplayedObservedRejection),
            0_u8 | 9_u8..=u8::MAX => None,
        }
    }

    pub(super) const fn carries_receipt_frame(self) -> bool {
        match self {
            Self::ReceiptRecorded | Self::PostSettlementNotificationFailed => true,
            Self::AbsentOnProbe
            | Self::SinkPolicyRejected
            | Self::KeyPayloadMismatch
            | Self::SupersededReconcileToken
            | Self::ObservedRejectionSettled
            | Self::ReplayedObservedRejection => false,
        }
    }
}

pub(super) fn encode_request_header(
    params: &IpcRequestHeaderParams,
) -> [u8; IPC_REQUEST_HEADER_PAYLOAD_BYTES] {
    let mut out = Vec::with_capacity(IPC_REQUEST_HEADER_PAYLOAD_BYTES);
    out.push(IPC_ESCALATION_WIRE_VERSION_V1);
    out.push(params.operation.wire_code());
    out.push(params.alert_form.wire_code());
    out.push(params.idempotency_key.scope_kind().tag());
    out.extend_from_slice(params.idempotency_key.correlation_id());
    out.extend_from_slice(params.idempotency_key.stage_identity_digest());
    out.extend_from_slice(&params.idempotency_key.issued_at_unix_millis().to_le_bytes());
    out.extend_from_slice(&params.fencing_token.sequence().to_le_bytes());
    match params.alert_fingerprint {
        Some(fp) => out.extend_from_slice(fp.as_bytes()),
        None => out.extend_from_slice(&[0_u8; KEYED_DIGEST_BYTE_LENGTH]),
    }
    out.extend_from_slice(&params.dispatched_at_unix_millis.to_le_bytes());
    out.push(u8::from(params.has_alert_frame));
    let mut fixed = [0_u8; IPC_REQUEST_HEADER_PAYLOAD_BYTES];
    fixed.copy_from_slice(&out);
    fixed
}

pub(super) fn encode_wire_alert_bytes(
    alert_form: OperatorEscalationAlertFormDescriptor,
    view: &OperatorEscalationAlertView,
) -> Vec<u8> {
    let diag = view.diagnostic();
    let mut out = Vec::with_capacity(256_usize);
    // Fixed 120-byte summary prefix parsed by local IPC sinks
    out.push(OperatorEscalationEncodingVersion::V1.wire_code());
    out.push(alert_form.wire_code());
    out.push(diag.idempotency_key.scope_kind().tag());
    out.extend_from_slice(diag.idempotency_key.correlation_id());
    out.extend_from_slice(diag.idempotency_key.stage_identity_digest());
    out.extend_from_slice(&diag.idempotency_key.issued_at_unix_millis().to_le_bytes());
    out.extend_from_slice(&diag.escalated_at_unix_millis.to_le_bytes());
    out.push(diag.failed_capability.wire_code());
    out.push(diag.degraded_dependency.wire_code());
    out.push(diag.compatibility_status.wire_code());
    out.push(diag.durable_job_state.wire_code());
    out.push(diag.recovery_action.wire_code());
    // Trailing canonical diagnostic metadata
    out.extend_from_slice(&diag.fencing_token.sequence().to_le_bytes());
    out.extend_from_slice(diag.input_fingerprint.as_bytes());
    out.extend_from_slice(&diag.attempt_count.to_le_bytes());
    match diag.observed_settlement_fact {
        Some(fact) => {
            out.push(1_u8);
            out.push(fact.tag());
        }
        None => out.push(0_u8),
    }
    match view {
        OperatorEscalationAlertView::HostProcessUnresolvableLease(_) => {}
        OperatorEscalationAlertView::EvmProtocolUnresolvableLease(v)
        | OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(v) => {
            let caip2_bytes = v.protocol_anchor.caip2_chain_id.as_caip2_text().as_bytes();
            let caip2_len = u32::try_from(caip2_bytes.len()).unwrap_or(0_u32);
            out.extend_from_slice(&caip2_len.to_le_bytes());
            out.extend_from_slice(caip2_bytes);
        }
        OperatorEscalationAlertView::HostProcessCompensationAlert(v) => {
            let step_count = u32::try_from(v.compensation_steps.len()).unwrap_or(0_u32);
            out.extend_from_slice(&step_count.to_le_bytes());
            for step in &v.compensation_steps {
                out.push(step.step_key.scope_kind().tag());
                out.extend_from_slice(step.step_key.correlation_id());
                out.extend_from_slice(&step.fencing_token.sequence().to_le_bytes());
                out.push(step.failed_capability.wire_code());
            }
        }
        OperatorEscalationAlertView::EvmProtocolCompensationAlert(v)
        | OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(v) => {
            let caip2_bytes = v.protocol_anchor.caip2_chain_id.as_caip2_text().as_bytes();
            let caip2_len = u32::try_from(caip2_bytes.len()).unwrap_or(0_u32);
            out.extend_from_slice(&caip2_len.to_le_bytes());
            out.extend_from_slice(caip2_bytes);
            let step_count = u32::try_from(v.compensation_steps.len()).unwrap_or(0_u32);
            out.extend_from_slice(&step_count.to_le_bytes());
            for step in &v.compensation_steps {
                out.push(step.step_key.scope_kind().tag());
                out.extend_from_slice(step.step_key.correlation_id());
                out.extend_from_slice(&step.fencing_token.sequence().to_le_bytes());
                out.push(step.failed_capability.wire_code());
            }
        }
    }
    out
}

pub(super) struct DecodedStatusFrame {
    pub(super) status: IpcWireResponseStatus,
    pub(super) detail_code: u8,
    pub(super) auxiliary_u64: u64,
}

pub(super) fn decode_response_status(
    buf: &[u8; IPC_RESPONSE_STATUS_PAYLOAD_BYTES],
) -> InternalWireReturn<DecodedStatusFrame> {
    let version = buf[0];
    if version != IPC_ESCALATION_WIRE_VERSION_V1 {
        return Err(IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::InFlightDispatch,
            source: Box::new(
                OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                    wire_code: version,
                },
            ),
        });
    }
    let Some(status) = IpcWireResponseStatus::from_wire_code(buf[1]) else {
        return Err(IpcOperatorEscalationErrorCause::ProductCodec {
            phase: IpcEscalationCallPhase::InFlightDispatch,
            source: Box::new(
                OperatorEscalationDeclarationError::UnsupportedEncodingVersion {
                    wire_code: buf[1],
                },
            ),
        });
    };
    let detail_code = buf[2];
    let mut aux_bytes = [0_u8; 8];
    aux_bytes.copy_from_slice(&buf[3..11]);
    let auxiliary_u64 = u64::from_le_bytes(aux_bytes);
    Ok(DecodedStatusFrame {
        status,
        detail_code,
        auxiliary_u64,
    })
}

pub(super) fn derive_store_stage_key(
    idempotency_key: StageIdempotencyKey,
) -> InternalWireReturn<StageIdempotencyKey> {
    match idempotency_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(exec_key) => {
            Ok(exec_key.into_stage_idempotency_key())
        }
        StageIdempotencyKeyNarrowing::SagaRun(run_key) => run_key
            .derive_child(ChildIdempotencyKeyParams {
                child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                child_identity_label: SAGA_RUN_STAGE_LEASE_DERIVATION_LABEL,
                issued_at_unix_millis: run_key.issued_at_unix_millis(),
            })
            .map_err(|err| IpcOperatorEscalationErrorCause::ProductCodec {
                phase: IpcEscalationCallPhase::PreDispatch,
                source: Box::new(OperatorEscalationDeclarationError::IdempotencyPrimitive(
                    err,
                )),
            }),
    }
}
