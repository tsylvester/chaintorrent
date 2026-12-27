//! Secret-free direct `tracing` span construction and synchronous `Span::in_scope` structured
//! event emission for [`super`] with zero measured durations (`RO-04`, `RO-05@v2`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_port::ledger_views::ChainIdentifier;
use discovery_port::error::{DiscoveryError, DiscoveryErrorCauseKind};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use tracing::Span;

use crate::declaration::SEEDER_MAP_DISCOVERY_IDENTIFIER;
use crate::error::SeederMapDiscoveryError;
use crate::settings::SeederMapDiscoverySettingField;

use super::interface::{SEEDER_MAP_INVOKE_SPAN_NAME, SEEDER_MAP_TELEMETRY_TARGET};

const LOWERCASE_HEX: [u8; 16] = *b"0123456789abcdef";

fn encode_lower_hex(bytes: &[u8]) -> String {
    let capacity = bytes.len().saturating_mul(2);
    let mut out = String::with_capacity(capacity);
    for &byte in bytes {
        let hi = usize::from(byte.wrapping_shr(4));
        let lo = usize::from(byte & 0x0F_u8);
        out.push(char::from(LOWERCASE_HEX[hi]));
        out.push(char::from(LOWERCASE_HEX[lo]));
    }
    out
}

pub(super) fn create_invoke_span(
    idempotency_key: StageIdempotencyKey,
    chain_identifier: ChainIdentifier,
) -> Span {
    let run_key = encode_lower_hex(idempotency_key.correlation_id());
    let stage_id = encode_lower_hex(idempotency_key.stage_identity_digest());
    let idempotency_scope = idempotency_key.scope_kind().name();
    let member_id = SEEDER_MAP_DISCOVERY_IDENTIFIER.name();
    let chain_id = chain_identifier.name();
    tracing::info_span!(
        target: SEEDER_MAP_TELEMETRY_TARGET,
        SEEDER_MAP_INVOKE_SPAN_NAME,
        run_key = %run_key,
        stage_id = %stage_id,
        idempotency_scope = idempotency_scope,
        member_id = member_id,
        chain_id = chain_id,
    )
}

pub(super) fn emit_outcome_ok(
    span: &Span,
    candidate_count: usize,
    locators_evaluated: usize,
    attempts_completed: u32,
) {
    span.in_scope(|| {
        tracing::info!(
            target: SEEDER_MAP_TELEMETRY_TARGET,
            outcome = "ok",
            candidate_count = candidate_count,
            locators_evaluated = locators_evaluated,
            attempts_completed = attempts_completed,
            "seeder_map discovery completed",
        );
    });
}

pub(super) fn emit_outcome_error(span: &Span, error: &DiscoveryError) {
    let disposition = error.disposition().name();
    let cause_kind = error.cause_kind().name();
    let refusal_detail = error
        .refusal_detail()
        .map(|detail| detail.kind().name())
        .unwrap_or("none");
    let (error_kind, recovery_action) = match error.cause_kind() {
        DiscoveryErrorCauseKind::OpaqueMemberSource => {
            match error.downcast_member_source::<SeederMapDiscoveryError>() {
                Some(member_err) => (
                    member_err.kind().name(),
                    member_err.recovery_action().name(),
                ),
                None => ("opaque_member_source", "inspect_query_and_declaration"),
            }
        }
        DiscoveryErrorCauseKind::FamilyRefusalDetail
        | DiscoveryErrorCauseKind::ExhaustedNonAuthoritativeSources => {
            ("family_refusal", "inspect_query_and_declaration")
        }
    };
    span.in_scope(|| {
        tracing::warn!(
            target: SEEDER_MAP_TELEMETRY_TARGET,
            outcome = "error",
            disposition = disposition,
            cause_kind = cause_kind,
            refusal_detail = refusal_detail,
            error_kind = error_kind,
            recovery_action = recovery_action,
            "seeder_map discovery failed",
        );
    });
}

pub(super) fn emit_deadline_expired(span: &Span, deadline_millis: u64) {
    let setting = SeederMapDiscoverySettingField::CallDeadlineMillis.name();
    span.in_scope(|| {
        tracing::warn!(
            target: SEEDER_MAP_TELEMETRY_TARGET,
            setting = setting,
            deadline_millis = deadline_millis,
            "seeder_map call deadline expired",
        );
    });
}

pub(super) fn emit_retry_wait(span: &Span, attempt_index: u32, wait_millis: u64) {
    let setting_initial_backoff = SeederMapDiscoverySettingField::RetryInitialBackoffMillis.name();
    let setting_backoff_ceiling = SeederMapDiscoverySettingField::RetryBackoffCeilingMillis.name();
    let setting_max_retry_attempts = SeederMapDiscoverySettingField::MaxRetryAttempts.name();
    span.in_scope(|| {
        tracing::info!(
            target: SEEDER_MAP_TELEMETRY_TARGET,
            setting_initial_backoff = setting_initial_backoff,
            setting_backoff_ceiling = setting_backoff_ceiling,
            setting_max_retry_attempts = setting_max_retry_attempts,
            attempt_index = attempt_index,
            wait_millis = wait_millis,
            "seeder_map retry backoff wait scheduled",
        );
    });
}

pub(super) fn emit_settlement_tier_refused(
    span: &Span,
    required_tier: SettlementTierIdentifier,
    observed_tier: SettlementTierIdentifier,
) {
    let setting = SeederMapDiscoverySettingField::MinimumSettlementTier.name();
    span.in_scope(|| {
        tracing::warn!(
            target: SEEDER_MAP_TELEMETRY_TARGET,
            setting = setting,
            required_tier = required_tier.name(),
            observed_tier = observed_tier.name(),
            "seeder_map settlement tier floor refused",
        );
    });
}

pub(super) fn emit_bound_reached(
    span: &Span,
    field: SeederMapDiscoverySettingField,
    limit: usize,
    observed_count: usize,
) {
    let setting = field.name();
    span.in_scope(|| {
        tracing::info!(
            target: SEEDER_MAP_TELEMETRY_TARGET,
            event = "bound_reached",
            setting = setting,
            limit = limit,
            observed_count = observed_count,
            "seeder_map operational bound reached",
        );
    });
}
