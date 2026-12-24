//! Direct workspace `tracing` telemetry formatting, duration measurement, and secret-free
//! outcome event helpers for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use kdf_port::error::{KdfError, KdfRefusalKind};

use crate::error::Blake3KeyedKdfError;

use super::interface::DeriveSuccessTelemetry;

const HEX_NIBBLES: [u8; 16] = *b"0123456789abcdef";

fn push_hex_byte(target: &mut String, byte: u8) {
    let high_idx = usize::from(byte.wrapping_shr(4_u32));
    let low_idx = usize::from(byte & 0x0F_u8);
    if let Some(&high_ascii) = HEX_NIBBLES.get(high_idx) {
        target.push(char::from(high_ascii));
    }
    if let Some(&low_ascii) = HEX_NIBBLES.get(low_idx) {
        target.push(char::from(low_ascii));
    }
}

/// Encodes a `32`-byte correlation identifier as a `64`-character lowercase hexadecimal string
/// with zero `as` casts and zero bare integer operators.
pub(super) fn encode_run_key_hex(bytes: &[u8; CORRELATION_ID_BYTE_LENGTH]) -> String {
    let mut out = String::with_capacity(64_usize);
    for &byte in bytes {
        push_hex_byte(&mut out, byte);
    }
    out
}

/// Encodes a `64`-byte stage identity digest as a `128`-character lowercase hexadecimal string
/// with zero `as` casts and zero bare integer operators.
pub(super) fn encode_stage_id_hex(bytes: &[u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]) -> String {
    let mut out = String::with_capacity(128_usize);
    for &byte in bytes {
        push_hex_byte(&mut out, byte);
    }
    out
}

/// Monotonic elapsed-duration capture carrier for write-only telemetry (zero influence on branch
/// decisions or `KdfPortReturn`).
pub(super) struct TelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl TelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
        }
    }

    pub(super) fn elapsed_nanos(&self) -> u128 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.started_at.elapsed().as_nanos()
        }
        #[cfg(target_arch = "wasm32")]
        {
            0_u128
        }
    }
}

/// Emits a structured secret-free success outcome event inside the active `derive` span.
pub(super) fn emit_derived_event(duration_nanos: u128, info: &DeriveSuccessTelemetry) {
    tracing::info!(
        duration_nanos = duration_nanos,
        outcome = "derived",
        output_kind = info.output_kind.name(),
        output_form = %info.output_form,
        output_bytes = info.output_bytes,
        "classical BLAKE3 keyed derivation succeeded"
    );
}

/// Emits a structured secret-free refusal outcome event inside the active `derive` span.
pub(super) fn emit_refused_event(duration_nanos: u128, error: &KdfError) {
    let refusal_kind = error.refusal_kind().map(KdfRefusalKind::name);
    let refusal_detail = if let Some(detail) = error.refusal_detail() {
        detail.to_string()
    } else if let Some(member_error) = error.downcast_member_source::<Blake3KeyedKdfError>() {
        member_error.kind().name().to_owned()
    } else {
        error.cause_kind().name().to_owned()
    };
    tracing::warn!(
        duration_nanos = duration_nanos,
        outcome = "refused",
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        refusal_kind = refusal_kind,
        refusal_detail = %refusal_detail,
        unconsumed_single_use_count = error.unconsumed_inputs().count(),
        "classical BLAKE3 keyed derivation refused"
    );
}
