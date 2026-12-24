//! Secret-free `tracing` span/event helpers and WASM-safe monotonic elapsed microsecond timer for [`super`] (`CR-03`, `X33`).

use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureContextPolicy, SignatureLayerRole,
    SignatureReplayBindingKind, SignatureVerificationFormDescriptor, SigningKeyFormDescriptor,
};
use signature_port::error::{SignatureError, SignatureRefusalDetail};

use crate::declaration::{SECP256K1_KEY_USAGE_ISOLATION, SECP256K1_SCHEME_ID};

use super::interface::SECP256K1_TRACING_TARGET;

const HEX_LOWER_ALPHABET: [u8; 16] = *b"0123456789abcdef";

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte.wrapping_shr(4));
        let lo = usize::from(byte & 0x0F_u8);
        if let Some(&hi_ch) = HEX_LOWER_ALPHABET.get(hi) {
            out.push(char::from(hi_ch));
        }
        if let Some(&lo_ch) = HEX_LOWER_ALPHABET.get(lo) {
            out.push(char::from(lo_ch));
        }
    }
    out
}

pub(super) struct ConcreteElapsedTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl ConcreteElapsedTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_micros(&self) -> u128 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started_at.elapsed().as_micros()
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u128
        }
    }
}

pub(super) fn emit_error_event(err: &SignatureError, duration_micros: u128) {
    let disposition = err.disposition().name();
    let cause_kind = err.cause_kind().name();
    let safe_recovery_action = err.safe_recovery_action().name();
    let unconsumed_signing_key_form = err
        .unconsumed_signing_key_form()
        .map_or("none", SigningKeyFormDescriptor::name);

    let (refusal_kind, expected_slot) = match err.refusal_detail() {
        None => ("none", "none"),
        Some(detail) => {
            let kind_name = detail.kind().name();
            match detail {
                SignatureRefusalDetail::ReceiptFormRefusal { expected_slot } => {
                    (kind_name, expected_slot.name())
                }
                SignatureRefusalDetail::UnselectedIdentifier { .. }
                | SignatureRefusalDetail::ReplayedFailure { .. }
                | SignatureRefusalDetail::LiveLeaseConflict
                | SignatureRefusalDetail::KeyPayloadMismatch
                | SignatureRefusalDetail::AlreadyClaimedSingleUseOutput => (kind_name, "none"),
            }
        }
    };

    tracing::warn!(
        target: SECP256K1_TRACING_TARGET,
        duration_micros = duration_micros,
        outcome = "err",
        disposition = disposition,
        cause_kind = cause_kind,
        refusal_kind = refusal_kind,
        expected_slot = expected_slot,
        safe_recovery_action = safe_recovery_action,
        unconsumed_signing_key_form = unconsumed_signing_key_form,
        "secp256k1 signature operation failed"
    );
}

pub(super) fn emit_sign_success_event(
    emitted_form: DigitalSignatureFormDescriptor,
    layer_role: SignatureLayerRole,
    context_policy: SignatureContextPolicy,
    duration_micros: u128,
) {
    tracing::info!(
        target: SECP256K1_TRACING_TARGET,
        duration_micros = duration_micros,
        outcome = "ok",
        emitted_form = emitted_form.name(),
        scheme_id = SECP256K1_SCHEME_ID.name(),
        usage_isolation = SECP256K1_KEY_USAGE_ISOLATION.name(),
        layer_role = layer_role.name(),
        context_policy = context_policy.name(),
        "secp256k1 sign succeeded"
    );
}

pub(super) fn emit_verify_success_event(
    emitted_form: SignatureVerificationFormDescriptor,
    layer_role: SignatureLayerRole,
    context_policy: SignatureContextPolicy,
    replay_binding_kind: SignatureReplayBindingKind,
    duration_micros: u128,
) {
    tracing::info!(
        target: SECP256K1_TRACING_TARGET,
        duration_micros = duration_micros,
        outcome = "ok",
        emitted_form = emitted_form.name(),
        scheme_id = SECP256K1_SCHEME_ID.name(),
        layer_role = layer_role.name(),
        context_policy = context_policy.name(),
        replay_binding_kind = replay_binding_kind.name(),
        "secp256k1 verify succeeded"
    );
}
