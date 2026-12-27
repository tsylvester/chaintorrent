//! Secret-free direct `tracing` span construction and synchronous `Span::in_scope` structured
//! event emission for [`super`] with zero measured durations (`RO-04`, `RO-05@v2`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use seed_host_port::declaration::{
    SeedHostIdentifier, SeedHostInvocationEnvelope, SeedHostOperationKind,
};
use seed_host_port::error::{SeedHostError, SeedHostErrorCauseKind};
use tracing::Span;

use crate::error::{OwnedPauseReason, OwnedSeedHostError};
use crate::settings::{
    BandwidthLimitMode, IdleCpuLimitMode, OwnedSeedHostSettings, OwnedSeedHostSettingsField,
};

use super::interface::{
    OWNED_SEED_HOST_INNER_CALL_SPAN_NAME, OWNED_SEED_HOST_INVOKE_SPAN_NAME,
    OWNED_SEED_HOST_TELEMETRY_TARGET,
};

const LOWERCASE_HEX: [u8; 16] = *b"0123456789abcdef";

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let capacity = bytes.len().saturating_mul(2);
    let mut out = String::with_capacity(capacity);
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F_u8);
        out.push(char::from(LOWERCASE_HEX[hi]));
        out.push(char::from(LOWERCASE_HEX[lo]));
    }
    out
}

pub(super) fn envelope_kind_name(envelope: &SeedHostInvocationEnvelope) -> &'static str {
    match envelope {
        SeedHostInvocationEnvelope::Fresh(_) => "fresh",
        SeedHostInvocationEnvelope::ResumeByKey => "resume_by_key",
    }
}

pub(super) fn create_invoke_span(
    idempotency_key: StageIdempotencyKey,
    operation: SeedHostOperationKind,
    envelope_kind: &'static str,
    has_lease_context: bool,
) -> Span {
    let run_key = encode_lower_hex(idempotency_key.correlation_id());
    let stage_id = encode_lower_hex(idempotency_key.stage_identity_digest());
    let idempotency_scope = idempotency_key.scope_kind().name();
    let member_id = SeedHostIdentifier::Owned.name();
    let operation_name = operation.name();
    tracing::info_span!(
        target: OWNED_SEED_HOST_TELEMETRY_TARGET,
        OWNED_SEED_HOST_INVOKE_SPAN_NAME,
        run_key = %run_key,
        stage_id = %stage_id,
        idempotency_scope = idempotency_scope,
        member_id = member_id,
        operation = operation_name,
        envelope_kind = envelope_kind,
        has_lease_context = has_lease_context,
    )
}

pub(super) fn create_inner_call_span(
    parent: &Span,
    inner_family: &'static str,
    inner_operation: &'static str,
) -> Span {
    let member_id = SeedHostIdentifier::Owned.name();
    tracing::info_span!(
        target: OWNED_SEED_HOST_TELEMETRY_TARGET,
        parent: parent,
        OWNED_SEED_HOST_INNER_CALL_SPAN_NAME,
        member_id = member_id,
        inner_family = inner_family,
        inner_operation = inner_operation,
    )
}

pub(super) fn emit_inner_call_outcome(
    inner_span: &Span,
    inner_family: &'static str,
    inner_operation: &'static str,
    succeeded: bool,
) {
    let outcome = if succeeded { "ok" } else { "err" };
    inner_span.in_scope(|| {
        if succeeded {
            tracing::info!(
                target: OWNED_SEED_HOST_TELEMETRY_TARGET,
                outcome = outcome,
                inner_family = inner_family,
                inner_operation = inner_operation,
                "owned seed-host inner port call completed",
            );
        } else {
            tracing::warn!(
                target: OWNED_SEED_HOST_TELEMETRY_TARGET,
                outcome = outcome,
                inner_family = inner_family,
                inner_operation = inner_operation,
                "owned seed-host inner port call failed",
            );
        }
    });
}

pub(super) fn emit_outcome_ok(
    span: &Span,
    operation: SeedHostOperationKind,
    obligated_object_count: u64,
    voluntary_object_count: u64,
    total_held_bytes: u64,
) {
    span.in_scope(|| {
        tracing::info!(
            target: OWNED_SEED_HOST_TELEMETRY_TARGET,
            outcome = "ok",
            operation = operation.name(),
            obligated_object_count = obligated_object_count,
            voluntary_object_count = voluntary_object_count,
            total_held_bytes = total_held_bytes,
            "owned seed-host invocation completed",
        );
    });
}

pub(super) fn emit_outcome_err(span: &Span, error: &SeedHostError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let refusal_detail = match error.refusal_detail() {
        Some(seed_host_port::error::SeedHostRefusalDetail::ReceiptFormRefusal { .. }) => {
            "receipt_form_refusal"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::BoundaryValidation { .. }) => {
            "boundary_validation"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::AuthorityScopeDenied { .. }) => {
            "authority_scope_denied"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::UnselectedIdentifier { .. }) => {
            "unselected_identifier"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::KeyPayloadMismatch { .. }) => {
            "key_payload_mismatch"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::LiveLeaseConflict { .. }) => {
            "live_lease_conflict"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::SupersededLeaseToken { .. }) => {
            "superseded_lease_token"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::ResumeCustodyNotFound { .. }) => {
            "resume_custody_not_found"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput {
            ..
        }) => "already_claimed_single_use_output",
        Some(seed_host_port::error::SeedHostRefusalDetail::ReplayedFailure { .. }) => {
            "replayed_failure"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::HoldingStateConflict(_)) => {
            "holding_state_conflict"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::CapacityQuotaExceeded { .. }) => {
            "capacity_quota_exceeded"
        }
        Some(seed_host_port::error::SeedHostRefusalDetail::CustodyChallengeFailed(_)) => {
            "custody_challenge_failed"
        }
        None => "none",
    };
    let (error_kind, recovery_action) = match error.cause_kind() {
        SeedHostErrorCauseKind::MemberSource => {
            match error.downcast_member_source::<OwnedSeedHostError>() {
                Some(member_err) => (
                    member_err.kind().name(),
                    member_err.recovery_action().name(),
                ),
                None => ("member_source", "check_declaration_or_authority_scope"),
            }
        }
        SeedHostErrorCauseKind::RefusalDetail => {
            ("refusal_detail", "check_declaration_or_authority_scope")
        }
    };
    span.in_scope(|| {
        tracing::warn!(
            target: OWNED_SEED_HOST_TELEMETRY_TARGET,
            outcome = "err",
            disposition = disposition,
            cause_kind = cause_kind,
            refusal_detail = refusal_detail,
            error_kind = error_kind,
            recovery_action = recovery_action,
            "owned seed-host invocation failed",
        );
    });
}

pub(super) fn emit_deadline_expired(span: &Span, deadline_millis: u64) {
    let setting = OwnedSeedHostSettingsField::CallDeadlineMillis.name();
    span.in_scope(|| {
        tracing::warn!(
            target: OWNED_SEED_HOST_TELEMETRY_TARGET,
            setting = setting,
            deadline_millis = deadline_millis,
            "owned seed-host call deadline expired",
        );
    });
}

pub(super) fn emit_pause_refused(span: &Span, reason: OwnedPauseReason) {
    let setting = match reason {
        OwnedPauseReason::OnBatteryPower => OwnedSeedHostSettingsField::PauseOnBattery.name(),
        OwnedPauseReason::MeteredNetworkActive => {
            OwnedSeedHostSettingsField::PauseOnMeteredConnection.name()
        }
        OwnedPauseReason::OutsideScheduleWindow => {
            OwnedSeedHostSettingsField::ScheduleWindows.name()
        }
    };
    span.in_scope(|| {
        tracing::warn!(
            target: OWNED_SEED_HOST_TELEMETRY_TARGET,
            setting = setting,
            pause_reason = reason.name(),
            "owned seed-host paused by schedule or host environment gate",
        );
    });
}

pub(super) fn emit_quota_or_eviction_event(
    span: &Span,
    field: OwnedSeedHostSettingsField,
    reclaimed_count: usize,
) {
    let setting = field.name();
    span.in_scope(|| {
        tracing::info!(
            target: OWNED_SEED_HOST_TELEMETRY_TARGET,
            setting = setting,
            reclaimed_count = reclaimed_count,
            "owned seed-host quota or eviction policy applied",
        );
    });
}

pub(super) fn emit_active_throttles(span: &Span, settings: &OwnedSeedHostSettings) {
    if settings.upload_bandwidth_limit().mode() == BandwidthLimitMode::BoundedBytesPerSec {
        let setting = OwnedSeedHostSettingsField::UploadBandwidthLimit.name();
        let limit_bps = settings
            .upload_bandwidth_limit()
            .bytes_per_sec()
            .unwrap_or(0);
        span.in_scope(|| {
            tracing::info!(
                target: OWNED_SEED_HOST_TELEMETRY_TARGET,
                setting = setting,
                limit_bytes_per_sec = limit_bps,
                "owned seed-host upload bandwidth limit active",
            );
        });
    }
    if settings.download_bandwidth_limit().mode() == BandwidthLimitMode::BoundedBytesPerSec {
        let setting = OwnedSeedHostSettingsField::DownloadBandwidthLimit.name();
        let limit_bps = settings
            .download_bandwidth_limit()
            .bytes_per_sec()
            .unwrap_or(0);
        span.in_scope(|| {
            tracing::info!(
                target: OWNED_SEED_HOST_TELEMETRY_TARGET,
                setting = setting,
                limit_bytes_per_sec = limit_bps,
                "owned seed-host download bandwidth limit active",
            );
        });
    }
    if settings.idle_cpu_limit().mode() == IdleCpuLimitMode::BoundedPercent {
        let setting = OwnedSeedHostSettingsField::IdleCpuLimit.name();
        let max_percent = settings.idle_cpu_limit().max_percent().unwrap_or(100);
        span.in_scope(|| {
            tracing::info!(
                target: OWNED_SEED_HOST_TELEMETRY_TARGET,
                setting = setting,
                max_percent = max_percent,
                "owned seed-host idle cpu limit active",
            );
        });
    }
}

pub(super) fn emit_retry_wait(span: &Span, inner_family: &'static str, wait_millis: u64) {
    span.in_scope(|| {
        tracing::info!(
            target: OWNED_SEED_HOST_TELEMETRY_TARGET,
            inner_family = inner_family,
            wait_millis = wait_millis,
            "owned seed-host retry wait scheduled",
        );
    });
}

pub(super) fn emit_lease_conflict(span: &Span, detail: &'static str) {
    span.in_scope(|| {
        tracing::warn!(
            target: OWNED_SEED_HOST_TELEMETRY_TARGET,
            lease_event = detail,
            "owned seed-host idempotency lease conflict or boundary event",
        );
    });
}
