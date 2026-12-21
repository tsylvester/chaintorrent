//! Secret-free direct workspace `tracing` spans, monotonic write-only duration timers, structured outcome events, and pre-decode refusal slot classification for [`super`].

use std::fmt::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use kem_port::acceptance::KemCompositionRefusal;
use kem_port::declaration::{KemIdentifier, KemInputSlot, KemOperation, KemStagePlanParams};
use kem_port::error::KemError;

use crate::error::C12MpCat5Error;

use super::interface::{C12_MP_CAT5_OP_SPAN_NAME, C12MpCat5ParameterProfile};

pub(super) struct TelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: Instant,
}

impl TelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            u64::try_from(self.started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u64
        }
    }
}

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub(super) fn build_op_span(
    idempotency_key: &StageIdempotencyKey,
    member: KemIdentifier,
    profile: C12MpCat5ParameterProfile,
    operation: KemOperation,
    plan_params: KemStagePlanParams,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(idempotency_key.correlation_id());
    let stage_digest = encode_lowercase_hex(idempotency_key.stage_identity_digest());
    let stage_id = format!("{}:{stage_digest}", idempotency_key.scope_kind().name());
    let delivery_purpose = plan_params
        .delivery_purpose
        .map_or("none", |purpose| purpose.name());
    tracing::info_span!(
        C12_MP_CAT5_OP_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member.name(),
        parameter_profile = profile.name(),
        operation = operation.name(),
        planned_operation = plan_params.operation.name(),
        identity_scope = plan_params.identity_scope.name(),
        delivery_purpose = delivery_purpose,
    )
}

pub(super) fn emit_ok_event(
    member: KemIdentifier,
    profile: C12MpCat5ParameterProfile,
    operation: KemOperation,
    emitted_form: &'static str,
    duration_micros: u64,
) {
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        member_id = member.name(),
        parameter_profile = profile.name(),
        operation = operation.name(),
        emitted_form = emitted_form,
        "c12_mp_cat5 operation completed",
    );
}

pub(super) fn emit_err_event(
    member: KemIdentifier,
    profile: C12MpCat5ParameterProfile,
    operation: KemOperation,
    error: &KemError,
    duration_micros: u64,
) {
    let detail_kind = C12MpCat5Error::recover_from_kem_error(error).map_or_else(
        || {
            error
                .refusal_detail()
                .map_or("member_source", |detail| detail.kind().name())
        },
        |member_err| member_err.kind().name(),
    );
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        member_id = member.name(),
        parameter_profile = profile.name(),
        operation = operation.name(),
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        detail_kind = detail_kind,
        has_unconsumed_single_use = error.has_unconsumed_single_use(),
        "c12_mp_cat5 operation refused or failed",
    );
}

pub(super) const fn classify_composition_refusal_slot(
    refusal: &KemCompositionRefusal,
) -> Option<KemInputSlot> {
    match refusal {
        KemCompositionRefusal::InvalidOperationDeliveryPurpose { .. }
        | KemCompositionRefusal::OperationInputSlotsDisagreement { .. }
        | KemCompositionRefusal::Declaration(_)
        | KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope { .. }
        | KemCompositionRefusal::SuiteKemConstructionMismatch { .. }
        | KemCompositionRefusal::CompatibilityStatementFormMismatch { .. }
        | KemCompositionRefusal::CollaboratorSetMismatch { .. }
        | KemCompositionRefusal::CollaboratorProfileMismatch { .. }
        | KemCompositionRefusal::UnsupportedSuiteKdf { .. }
        | KemCompositionRefusal::UnsupportedSidecarWrapSuite { .. }
        | KemCompositionRefusal::UnsupportedChainForms { .. }
        | KemCompositionRefusal::UnsupportedVerifierForm { .. }
        | KemCompositionRefusal::UnexpectedSingleUseInputForOperation { .. } => None,
        KemCompositionRefusal::ParameterSetSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::IssuanceSecretSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CredentialSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CapsuleSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::SourceSingleUseScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingCapabilityMismatch { slot, .. }
        | KemCompositionRefusal::EntitlementIdChainFormsMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputPayloadKindMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputScopeMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputSecretMaterialMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds { slot, .. } => Some(*slot),
    }
}
