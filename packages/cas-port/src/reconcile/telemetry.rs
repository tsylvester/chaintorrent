//! Secret-free structured `tracing` outcome and setting-named event emitters for [`super`].

use idempotency_store_port::error::IdempotencyStoreDisposition;

use crate::error::{CasDisposition, CasError, CasRefusalDetail};

use super::interface::{
    CasReconcileError, CasReconcileExecutionPath, CasReconcileParams, CasReconcileSuccessKind,
};

pub(super) fn emit_success_event(
    success_kind: CasReconcileSuccessKind,
    duration_millis: u64,
    params: &CasReconcileParams,
    execution_path: Option<CasReconcileExecutionPath>,
) {
    tracing::info!(
        outcome = "ok",
        success_kind = success_kind.name(),
        duration_millis = duration_millis,
        cas_member = params.cas_identifier.name(),
        cas_operation = params.cas_plan_params.operation.name(),
        store_member = params.store_identifier.name(),
        quota_mode = params.cas_plan_params.quota_form.mode().name(),
        eviction_form = params.cas_plan_params.eviction_form.name(),
        execution_path = execution_path.map(CasReconcileExecutionPath::name),
        "cas reconciliation succeeded"
    );
}

pub(super) fn emit_error_event(
    error: &CasReconcileError,
    duration_millis: u64,
    params: &CasReconcileParams,
) {
    let cas_disposition = error.cas_error().map(CasError::disposition);
    let store_disposition = error
        .store_error()
        .map(idempotency_store_port::error::IdempotencyStoreError::disposition);
    tracing::warn!(
        outcome = "error",
        failure_kind = error.kind().name(),
        duration_millis = duration_millis,
        cas_member = params.cas_identifier.name(),
        cas_operation = params.cas_plan_params.operation.name(),
        store_member = params.store_identifier.name(),
        quota_mode = params.cas_plan_params.quota_form.mode().name(),
        eviction_form = params.cas_plan_params.eviction_form.name(),
        cas_disposition = cas_disposition.map(CasDisposition::name),
        store_disposition = store_disposition.map(IdempotencyStoreDisposition::name),
        requires_operator_escalation = error.requires_operator_escalation(),
        recovery_action = error.recovery_action().name(),
        "cas reconciliation failed"
    );
}

pub(super) fn emit_cas_refusal_setting_events(params: &CasReconcileParams, cas_error: &CasError) {
    if let Some(detail) = cas_error.refusal_detail() {
        match detail {
            CasRefusalDetail::TarballByteLengthExceedsLimit {
                actual_bytes,
                max_tarball_bytes,
            } => {
                tracing::warn!(
                    setting = "plan_params.declared_tarball_byte_ceiling",
                    actual_bytes = *actual_bytes,
                    max_tarball_bytes = max_tarball_bytes.get(),
                    declared_tarball_byte_ceiling =
                        params.cas_plan_params.declared_tarball_byte_ceiling,
                    "plan_params.declared_tarball_byte_ceiling"
                );
            }
            CasRefusalDetail::QuotaExceeded {
                quota_ceiling,
                pinned_bytes,
                required_bytes,
                available_evictable_bytes,
            } => {
                tracing::warn!(
                    setting = "plan_params.quota_form",
                    quota_mode = params.cas_plan_params.quota_form.mode().name(),
                    quota_ceiling_bytes = quota_ceiling.get(),
                    pinned_bytes = *pinned_bytes,
                    required_bytes = *required_bytes,
                    available_evictable_bytes = *available_evictable_bytes,
                    "plan_params.quota_form"
                );
            }
            CasRefusalDetail::UnselectedIdentifier { .. }
            | CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation
            | CasRefusalDetail::LiveLeaseConflict
            | CasRefusalDetail::ReplayedFailure { .. }
            | CasRefusalDetail::AlreadyClaimedSingleUseOutput
            | CasRefusalDetail::UnknownResumeKey { .. }
            | CasRefusalDetail::ReceiptFormRefusal { .. }
            | CasRefusalDetail::KeyPayloadMismatch
            | CasRefusalDetail::InvalidIdempotencyScope { .. }
            | CasRefusalDetail::MerkleRootMismatch { .. }
            | CasRefusalDetail::NonPlaintextPublicRootRejected { .. }
            | CasRefusalDetail::IncompleteArtifactStream { .. }
            | CasRefusalDetail::SymlinkEntryRejected
            | CasRefusalDetail::SecretMaterialForbiddenInPlaintextCas { .. }
            | CasRefusalDetail::DeploymentProvenanceRefusal { .. }
            | CasRefusalDetail::NonReauthorizableEvictionRefused { .. }
            | CasRefusalDetail::LiveProjectPinConflict { .. }
            | CasRefusalDetail::PolicyViolation { .. }
            | CasRefusalDetail::ArtifactNotFound { .. } => {}
        }
    }
}
