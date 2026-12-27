//! Scripted adversarial local IPC sink response faults for `#[cfg(test)]` unit tests of [`super`] (`XA-03`, `XA-04`, `RO-05`).

use std::future::{Future, poll_fn};
use std::sync::{Mutex, PoisonError};
use std::task::{Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, InputFingerprint,
    InputFingerprintConstructorParams, ObservedSettlementFactKind, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use operator_escalation_port::declaration::{
    EscalationRecordDisposition, OperatorEscalationReceiptFormDescriptor,
};

use super::interface::IPC_ESCALATION_WIRE_VERSION_V1;
use super::mock_sink_protocol::{
    ParsedAlertSummary, ParsedRequestHeader, STATUS_ABSENT_ON_PROBE, STATUS_RECEIPT_RECORDED,
    STATUS_REPLAYED_OBSERVED_REJECTION, STATUS_SUPERSEDED_RECONCILE_TOKEN, SinkPreparedReply,
    append_receipt_frame, build_receipt_view, encode_receipt_v1, encode_status_frame,
};

/// One-shot synchronization signal raised by the sink thread once a request enters `HoldOpenUntilClientCloses`.
pub(super) struct HoldEnteredSignal {
    state: Mutex<(bool, Option<Waker>)>,
}

impl HoldEnteredSignal {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new((false, None)),
        }
    }

    pub(super) fn mark_entered(&self) {
        let waker = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.0 = true;
            guard.1.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(super) fn wait(&self) -> impl Future<Output = ()> + '_ {
        poll_fn(|cx| {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.0 {
                Poll::Ready(())
            } else {
                guard.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        })
    }
}

/// Scripted low-level wire-response fault used by unit tests to exercise malformed and adversarial sink responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum ScriptedSinkFault {
    UnsupportedWireVersion,
    UnsupportedStatusTag,
    OversizedReceiptFramePrefix { announced_receipt_len: u32 },
    TruncatedReceiptBody,
    MismatchedReceiptForm,
    MismatchedReceiptKey,
    MismatchedReceiptFencingToken,
    MismatchedReceiptFingerprint,
    InvalidSupersededToken { active_sequence: u64 },
    UnexpectedAbsentOnRetry,
    UnexpectedNewlyRecordedOnProbe,
    HoldOpenUntilClientCloses,
    ReplayedObservedRejection(ObservedSettlementFactKind),
    DropBeforeReply,
}

pub(super) fn apply_scripted_fault(
    fault: ScriptedSinkFault,
    header: &ParsedRequestHeader,
    alert_summary: Option<&ParsedAlertSummary>,
    current_unix_millis: u64,
) -> SinkPreparedReply {
    let expected_receipt_form =
        OperatorEscalationReceiptFormDescriptor::from_alert_form(header.alert_form);
    match fault {
        ScriptedSinkFault::UnsupportedWireVersion => SinkPreparedReply::SendBytes(
            encode_status_frame(99_u8, STATUS_ABSENT_ON_PROBE, 0_u8, 0_u64),
        ),
        ScriptedSinkFault::UnsupportedStatusTag => SinkPreparedReply::SendBytes(
            encode_status_frame(IPC_ESCALATION_WIRE_VERSION_V1, 99_u8, 0_u8, 0_u64),
        ),
        ScriptedSinkFault::OversizedReceiptFramePrefix {
            announced_receipt_len,
        } => {
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_RECEIPT_RECORDED,
                0_u8,
                0_u64,
            );
            out.extend_from_slice(&announced_receipt_len.to_le_bytes());
            SinkPreparedReply::SendBytes(out)
        }
        ScriptedSinkFault::TruncatedReceiptBody => {
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_RECEIPT_RECORDED,
                0_u8,
                0_u64,
            );
            append_receipt_frame(&mut out, &[1_u8, 1_u8, 2_u8]);
            SinkPreparedReply::SendBytes(out)
        }
        ScriptedSinkFault::MismatchedReceiptForm => {
            let alt_form = match expected_receipt_form {
                OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded => {
                    OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded
                }
                OperatorEscalationReceiptFormDescriptor::EvmUnresolvableLeaseRecorded
                | OperatorEscalationReceiptFormDescriptor::ChainPqUnresolvableLeaseRecorded
                | OperatorEscalationReceiptFormDescriptor::HostCompensationAlertDispatched
                | OperatorEscalationReceiptFormDescriptor::EvmCompensationAlertDispatched
                | OperatorEscalationReceiptFormDescriptor::ChainPqCompensationAlertDispatched => {
                    OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
                }
            };
            let view = build_receipt_view(
                header,
                alert_summary,
                alt_form,
                EscalationRecordDisposition::NewlyRecorded,
                current_unix_millis,
            );
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_RECEIPT_RECORDED,
                0_u8,
                0_u64,
            );
            append_receipt_frame(&mut out, &encode_receipt_v1(alt_form, &view));
            SinkPreparedReply::SendBytes(out)
        }
        ScriptedSinkFault::MismatchedReceiptKey => {
            let mut view = build_receipt_view(
                header,
                alert_summary,
                expected_receipt_form,
                EscalationRecordDisposition::NewlyRecorded,
                current_unix_millis,
            );
            let mut alt_corr = *view.idempotency_key.correlation_id();
            alt_corr[0] = alt_corr[0].wrapping_add(1_u8).max(1_u8);
            if let Ok(other_key) =
                StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
                    scope_kind: view.idempotency_key.scope_kind(),
                    correlation_id: alt_corr,
                    stage_identity_digest: *view.idempotency_key.stage_identity_digest(),
                    issued_at_unix_millis: view.idempotency_key.issued_at_unix_millis(),
                })
            {
                view.idempotency_key = other_key;
            }
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_RECEIPT_RECORDED,
                0_u8,
                0_u64,
            );
            append_receipt_frame(&mut out, &encode_receipt_v1(expected_receipt_form, &view));
            SinkPreparedReply::SendBytes(out)
        }
        ScriptedSinkFault::MismatchedReceiptFencingToken => {
            let mut view = build_receipt_view(
                header,
                alert_summary,
                expected_receipt_form,
                EscalationRecordDisposition::NewlyRecorded,
                current_unix_millis,
            );
            if let Ok(other_token) = FencingToken::try_new(FencingTokenConstructorParams {
                sequence: header.fencing_token.sequence().saturating_add(7_u64),
            }) {
                view.fencing_token = other_token;
            }
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_RECEIPT_RECORDED,
                0_u8,
                0_u64,
            );
            append_receipt_frame(&mut out, &encode_receipt_v1(expected_receipt_form, &view));
            SinkPreparedReply::SendBytes(out)
        }
        ScriptedSinkFault::MismatchedReceiptFingerprint => {
            let mut view = build_receipt_view(
                header,
                alert_summary,
                expected_receipt_form,
                EscalationRecordDisposition::NewlyRecorded,
                current_unix_millis,
            );
            let mut alt_fp = *view.alert_fingerprint.as_bytes();
            alt_fp[0] ^= 0xFF_u8;
            if let Ok(other_fp) = InputFingerprint::try_new(InputFingerprintConstructorParams {
                digest: KeyedDigest { bytes: alt_fp },
            }) {
                view.alert_fingerprint = other_fp;
            }
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_RECEIPT_RECORDED,
                0_u8,
                0_u64,
            );
            append_receipt_frame(&mut out, &encode_receipt_v1(expected_receipt_form, &view));
            SinkPreparedReply::SendBytes(out)
        }
        ScriptedSinkFault::InvalidSupersededToken { active_sequence } => {
            SinkPreparedReply::SendBytes(encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_SUPERSEDED_RECONCILE_TOKEN,
                0_u8,
                active_sequence,
            ))
        }
        ScriptedSinkFault::UnexpectedAbsentOnRetry => {
            SinkPreparedReply::SendBytes(encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_ABSENT_ON_PROBE,
                0_u8,
                0_u64,
            ))
        }
        ScriptedSinkFault::UnexpectedNewlyRecordedOnProbe => {
            let view = build_receipt_view(
                header,
                alert_summary,
                expected_receipt_form,
                EscalationRecordDisposition::NewlyRecorded,
                current_unix_millis,
            );
            let mut out = encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_RECEIPT_RECORDED,
                0_u8,
                0_u64,
            );
            append_receipt_frame(&mut out, &encode_receipt_v1(expected_receipt_form, &view));
            SinkPreparedReply::SendBytes(out)
        }
        ScriptedSinkFault::HoldOpenUntilClientCloses => {
            SinkPreparedReply::HoldOpenUntilClientCloses
        }
        ScriptedSinkFault::ReplayedObservedRejection(fact_kind) => {
            let ts = current_unix_millis.max(header.idempotency_key.issued_at_unix_millis());
            SinkPreparedReply::SendBytes(encode_status_frame(
                IPC_ESCALATION_WIRE_VERSION_V1,
                STATUS_REPLAYED_OBSERVED_REJECTION,
                fact_kind.tag(),
                ts,
            ))
        }
        ScriptedSinkFault::DropBeforeReply => SinkPreparedReply::DropConnection,
    }
}
