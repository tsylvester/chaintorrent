//! Secret-free direct `tracing` spans and structured events with zero measured durations for [`super`] (`RO-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use custody_port::declaration::{CustodyOperationKind, DeviceRole};
use custody_port::error::{
    CustodyDisposition, CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusalDetailKind,
};
use tracing::Span;

use crate::declaration::KEYRING_CUSTODY_IDENTIFIER;
use crate::error::{
    KeyringCustodyFailureCategory, KeyringCustodyInnerPortFamily, KeyringDeadlineTarget,
};
use crate::settings::KeyringCustodySettingsField;

pub(super) const ADAPTER_TRACING_TARGET: &str = "adapter_custody_keyring::adapter";

pub(super) fn invoke_span(
    operation_kind: CustodyOperationKind,
    device_role: DeviceRole,
    is_resume_by_key: bool,
    idempotency_key_scope: IdempotencyScopeKind,
) -> Span {
    let envelope_mode = if is_resume_by_key {
        "resume_by_key"
    } else {
        "fresh"
    };
    tracing::info_span!(
        target: ADAPTER_TRACING_TARGET,
        "custody_keyring_invoke",
        member_identifier = KEYRING_CUSTODY_IDENTIFIER.name(),
        operation_kind = operation_kind.name(),
        device_role = device_role.name(),
        envelope_mode = envelope_mode,
        idempotency_key_scope = idempotency_key_scope.name(),
    )
}

pub(super) fn inner_port_span(
    inner_port_family: KeyringCustodyInnerPortFamily,
    operation_kind: CustodyOperationKind,
) -> Span {
    tracing::info_span!(
        target: ADAPTER_TRACING_TARGET,
        "custody_keyring_inner_port",
        inner_port_family = inner_port_family.name(),
        operation_kind = operation_kind.name(),
    )
}

pub(super) fn emit_success_event(operation_kind: CustodyOperationKind, device_role: DeviceRole) {
    tracing::info!(
        target: ADAPTER_TRACING_TARGET,
        member_identifier = KEYRING_CUSTODY_IDENTIFIER.name(),
        operation_kind = operation_kind.name(),
        device_role = device_role.name(),
        outcome = "ok",
        "custody_keyring_outcome",
    );
}

pub(super) struct ErrorTelemetryFields {
    pub(super) operation_kind: CustodyOperationKind,
    pub(super) disposition: CustodyDisposition,
    pub(super) failed_capability: CustodyFailedCapability,
    pub(super) recovery_action: CustodyRecoveryAction,
    pub(super) failure_category: Option<KeyringCustodyFailureCategory>,
    pub(super) refusal_kind: Option<CustodyRefusalDetailKind>,
    pub(super) reason: &'static str,
}

pub(super) fn emit_error_event(fields: ErrorTelemetryFields) {
    let category_name = fields
        .failure_category
        .map_or("family_refusal", KeyringCustodyFailureCategory::name);
    let refusal_name = fields
        .refusal_kind
        .map_or("member_source", CustodyRefusalDetailKind::name);
    tracing::warn!(
        target: ADAPTER_TRACING_TARGET,
        member_identifier = KEYRING_CUSTODY_IDENTIFIER.name(),
        operation_kind = fields.operation_kind.name(),
        disposition = fields.disposition.name(),
        failed_capability = fields.failed_capability.name(),
        recovery_action = fields.recovery_action.name(),
        failure_category = category_name,
        refusal_kind = refusal_name,
        reason = fields.reason,
        outcome = "err",
        "custody_keyring_outcome",
    );
}

pub(super) const fn deadline_target_setting_field(
    target: KeyringDeadlineTarget,
) -> KeyringCustodySettingsField {
    match target {
        KeyringDeadlineTarget::CredentialStore => {
            KeyringCustodySettingsField::CredentialStoreCallDeadlineMillis
        }
        KeyringDeadlineTarget::Filesystem => {
            KeyringCustodySettingsField::FilesystemCallDeadlineMillis
        }
        KeyringDeadlineTarget::IdempotencyStore => {
            KeyringCustodySettingsField::IdempotencyStoreCallDeadlineMillis
        }
        KeyringDeadlineTarget::AtRestCipher => {
            KeyringCustodySettingsField::AtRestCipherCallDeadlineMillis
        }
        KeyringDeadlineTarget::ChainRead => {
            KeyringCustodySettingsField::ChainReadCallDeadlineMillis
        }
        KeyringDeadlineTarget::UserPresencePrompt => {
            KeyringCustodySettingsField::UserPresencePromptDeadlineMillis
        }
    }
}

pub(super) fn emit_deadline_expired_event(
    operation_kind: CustodyOperationKind,
    target: KeyringDeadlineTarget,
    configured_limit_millis: u64,
) {
    let setting_field = deadline_target_setting_field(target);
    tracing::warn!(
        target: ADAPTER_TRACING_TARGET,
        member_identifier = KEYRING_CUSTODY_IDENTIFIER.name(),
        operation_kind = operation_kind.name(),
        deadline_target = target.name(),
        setting_name = setting_field.name(),
        configured_limit = configured_limit_millis,
        "custody_keyring_deadline_expired",
    );
}

pub(super) fn emit_ceiling_reached_event(
    operation_kind: CustodyOperationKind,
    setting_field: KeyringCustodySettingsField,
    configured_limit: usize,
) {
    tracing::warn!(
        target: ADAPTER_TRACING_TARGET,
        member_identifier = KEYRING_CUSTODY_IDENTIFIER.name(),
        operation_kind = operation_kind.name(),
        setting_name = setting_field.name(),
        configured_limit = configured_limit,
        "custody_keyring_ceiling_reached",
    );
}

pub(super) fn emit_lapsed_lease_reclaimed_event(
    operation_kind: CustodyOperationKind,
    configured_lease_ttl_millis: u64,
) {
    tracing::info!(
        target: ADAPTER_TRACING_TARGET,
        member_identifier = KEYRING_CUSTODY_IDENTIFIER.name(),
        operation_kind = operation_kind.name(),
        setting_name = KeyringCustodySettingsField::LeaseTtlMillis.name(),
        configured_limit = configured_lease_ttl_millis,
        "custody_keyring_lapsed_lease_reclaimed",
    );
}
