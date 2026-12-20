//! Direct workspace `tracing` `"concrete_hashing_ct_merkle.invoke"` span builder and secret-free structured
//! `tracing::info!` / `tracing::warn!` outcome event emitters for [`super::CtMerkleHashingConcrete`].

use std::fmt::Write;

use hashing_port::declaration::HashingOutput;
use hashing_port::error::{HashingError, HashingErrorCause, HashingRefusalDetail, HashingSlotForm};
use hashing_port::port::{HashingPortParams, HashingPortPayload};

use crate::error::CtMerkleError;
use crate::settings::CT_MERKLE_MEMBER_IDENTIFIER;

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub(super) fn build_concrete_invoke_span(
    params: &HashingPortParams,
    payload: &HashingPortPayload,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(payload.idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(payload.idempotency_key.stage_identity_digest());
    let stage_id = format!(
        "{}:{stage_digest_hex}",
        payload.idempotency_key.scope_kind().name()
    );
    tracing::info_span!(
        "concrete_hashing_ct_merkle.invoke",
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = CT_MERKLE_MEMBER_IDENTIFIER.name(),
        operation_kind = params.operation_kind().name(),
        invocation_kind = payload.kind().name(),
    )
}

const fn error_cause_kind_name(cause: &HashingErrorCause) -> &'static str {
    match cause {
        HashingErrorCause::MemberSource { .. } => "member_source",
        HashingErrorCause::RefusalDetail(_) => "refusal_detail",
    }
}

pub(super) fn emit_concrete_ok_event(output: &HashingOutput) {
    let output_form = output.form();
    let stage_output_slot_form = HashingSlotForm::StageOutput(output_form);
    tracing::info!(
        outcome = "ok",
        operation_kind = output_form.operation_kind().name(),
        output_form_kind = stage_output_slot_form.kind_name(),
    );
}

pub(super) fn emit_concrete_err_event(error: &HashingError) {
    let disposition = error.disposition().name();
    let cause_kind = error_cause_kind_name(error.cause());
    let unconsumed_single_use_count = error.unconsumed_single_use_inputs().len();
    let member_failure_category = error
        .downcast_member_source::<CtMerkleError>()
        .map(|ct_err| ct_err.category().name());

    let (refusal_slot_kind, refusal_slot_target, received_form_kind) = match error.refusal_detail()
    {
        Some(HashingRefusalDetail::ReceiptFormRefusal {
            slot,
            received_form,
            ..
        }) => (
            Some(slot.kind_name()),
            Some(slot.target_name()),
            Some(received_form.kind_name()),
        ),
        Some(
            HashingRefusalDetail::UnselectedIdentifier { .. }
            | HashingRefusalDetail::ReplayedFailure { .. }
            | HashingRefusalDetail::LiveLeaseConflict
            | HashingRefusalDetail::KeyPayloadMismatch
            | HashingRefusalDetail::AlreadyClaimedSingleUseOutput,
        )
        | None => (None, None, None),
    };

    tracing::warn!(
        outcome = "err",
        disposition = disposition,
        cause_kind = cause_kind,
        unconsumed_single_use_count = unconsumed_single_use_count,
        failure_category = member_failure_category,
        refusal_slot_kind = refusal_slot_kind,
        refusal_slot_target = refusal_slot_target,
        received_form_kind = received_form_kind,
    );
}
