//! Direct `tracing` span construction, secret-free structured outcome event helpers, and exhaustive acceptance-refusal classification for [`super::call_platform_paths`].

use std::fmt::Write;
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::PlatformPathsCompositionRefusal;
use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsOutputForms, ST02_STORE_ROOT_COUNT, StoreRootKind,
};
use crate::error::{
    PlatformPathsError, PlatformPathsFailedCapability, PlatformPathsRecoveryAction,
    PlatformPathsRefusalDetail,
};

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

pub(super) fn build_call_span(
    execution_key: &ExecutionStageIdempotencyKey,
    identifier: PlatformPathsIdentifier,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(execution_key.correlation_id());
    let stage_digest = encode_lowercase_hex(execution_key.stage_identity_digest());
    let stage_id = format!(
        "{}:{stage_digest}",
        execution_key.execution_scope_kind().name()
    );
    let member_id = identifier.name();
    tracing::info_span!(
        "platform_paths_port.call",
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_id,
    )
}

fn elapsed_duration_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn format_single_use_forms(forms: &[SingleUseFormDescriptor]) -> String {
    let mut rendered = String::new();
    for (idx, form) in forms.iter().enumerate() {
        if idx > 0_usize {
            rendered.push(',');
        }
        let _ = write!(rendered, "{form}");
    }
    rendered
}

fn format_secret_forms(forms: &[SecretFormDescriptor]) -> String {
    let mut rendered = String::new();
    for (idx, form) in forms.iter().enumerate() {
        if idx > 0_usize {
            rendered.push(',');
        }
        let _ = write!(rendered, "{form}");
    }
    rendered
}

pub(super) fn emit_call_ok_event(started_at: Instant, output_forms: &PlatformPathsOutputForms) {
    let duration_micros = elapsed_duration_micros(started_at);
    let holder_principal_form = output_forms.holder_principal().name();
    let slot_spec = output_forms.slot_spec();
    let path_syntax = slot_spec.path_syntax().name();
    let permission_scope = slot_spec.permission_scope().name();
    let max_path_bytes = u64::from(slot_spec.max_path_bytes());
    let store_root_count = u64::try_from(ST02_STORE_ROOT_COUNT).unwrap_or(u64::MAX);
    tracing::info!(
        outcome = "ok",
        duration_micros,
        holder_principal_form,
        path_syntax,
        permission_scope,
        max_path_bytes,
        store_root_count,
        "platform_paths_port.call succeeded"
    );
}

pub(super) fn emit_call_error_event(started_at: Instant, error: &PlatformPathsError) {
    let duration_micros = elapsed_duration_micros(started_at);
    let disposition = error.disposition().name();
    let failed_capability = error.context().failed_capability.name();
    let recovery_action = error.context().recovery_action.name();
    let principal_form = error
        .context()
        .principal_form
        .map_or("none", PrincipalIdFormDescriptor::name);
    let store_root = error
        .context()
        .store_root
        .map_or("none", StoreRootKind::name);
    let (refusal_kind, refusal_slot, refusal_identifier) = match error.refusal_detail() {
        Some(PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }) => {
            ("receipt_form_refusal", expected_slot.name(), "none")
        }
        Some(PlatformPathsRefusalDetail::UnselectedIdentifier { identifier }) => {
            ("unselected_identifier", "none", identifier.name())
        }
        Some(PlatformPathsRefusalDetail::ReplayedFailure { outcome }) => (
            "replayed_failure",
            outcome.observation().fact_kind().name(),
            "none",
        ),
        Some(PlatformPathsRefusalDetail::LiveLeaseConflict) => {
            ("live_lease_conflict", "none", "none")
        }
        Some(PlatformPathsRefusalDetail::KeyPayloadMismatch) => {
            ("key_payload_mismatch", "none", "none")
        }
        Some(PlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput) => {
            ("already_claimed_single_use_output", "none", "none")
        }
        None => ("member_source", "none", "none"),
    };
    let single_use_forms = format_single_use_forms(&error.unconsumed_single_use_forms());
    let secret_forms = format_secret_forms(&error.unconsumed_secret_forms());
    tracing::warn!(
        outcome = "err",
        duration_micros,
        disposition,
        failed_capability,
        recovery_action,
        principal_form,
        store_root,
        refusal_kind,
        refusal_slot,
        refusal_identifier,
        unconsumed_single_use_forms = single_use_forms.as_str(),
        unconsumed_secret_forms = secret_forms.as_str(),
        "platform_paths_port.call failed"
    );
}

pub(super) const fn classify_composition_refusal(
    refusal: PlatformPathsCompositionRefusal,
) -> (PlatformPathsFailedCapability, PlatformPathsRecoveryAction) {
    match refusal {
        PlatformPathsCompositionRefusal::UnadmittedExecutionScope { .. } => (
            PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
            PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
        ),
        PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm { .. }
        | PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope { .. }
        | PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope { .. }
        | PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch { .. } => (
            PlatformPathsFailedCapability::HolderPrincipalScope,
            PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
        ),
        PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch { .. }
        | PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch { .. }
        | PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture { .. }
        | PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture { .. }
        | PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch { .. } => (
            PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
        ),
        PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { .. } => (
            PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
        ),
    }
}
