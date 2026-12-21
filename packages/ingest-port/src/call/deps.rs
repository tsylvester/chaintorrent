//! Secret-free `Debug` implementations for registered member and deps containers alongside `tracing` span/event telemetry helpers for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Debug, Formatter, Write};

use crate::acceptance::IngestCompositionRefusal;
use crate::declaration::IngestIdentifier;
use crate::error::{IngestError, IngestRefusalDetail};
use crate::port::IngestOutput;

use super::interface::{
    IngestCallDeps, IngestCallParams, IngestCallPayload, IngestRegisteredMember,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{IngestConsumerContractDeps, IngestProducerContractDeps};

struct DebugMembersMap<'a>(&'a BTreeMap<IngestIdentifier, IngestRegisteredMember>);

impl Debug for DebugMembersMap<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (identifier, member) in self.0 {
            map.entry(&identifier.name(), member);
        }
        map.finish()
    }
}

impl Debug for IngestRegisteredMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestRegisteredMember")
            .field("identifier", &self.declaration.identifier().name())
            .field("declaration", &self.declaration)
            .field("port", &"<dyn IIngestPort>")
            .finish()
    }
}

impl Debug for IngestCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestCallDeps")
            .field("members", &DebugMembersMap(&self.members))
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IngestProducerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestProducerContractDeps")
            .field("member", &"<dyn IIngestPort>")
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Debug for IngestConsumerContractDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestConsumerContractDeps")
            .field("member", &"<dyn IIngestPort>")
            .finish()
    }
}

pub(super) struct CallTelemetryTimer {
    #[cfg(not(target_arch = "wasm32"))]
    started_at: std::time::Instant,
}

impl CallTelemetryTimer {
    pub(super) fn start() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            started_at: std::time::Instant::now(),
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

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(super) struct CallTelemetryContext {
    pub(super) span: tracing::Span,
    pub(super) run_key: String,
    pub(super) stage_id: String,
    pub(super) member_id: &'static str,
    pub(super) operation_kind: &'static str,
}

pub(super) fn build_call_telemetry(
    params: IngestCallParams,
    payload: &IngestCallPayload,
) -> CallTelemetryContext {
    let run_key = encode_lower_hex(payload.stage_idempotency_key.correlation_id());
    let stage_id = encode_lower_hex(payload.stage_idempotency_key.stage_identity_digest());
    let member_id = params.identifier.name();
    let operation_kind = params.plan_params.operation_kind.name();
    let execution_scope = payload.stage_idempotency_key.scope_kind().name();
    let issued_at_unix_millis = payload.stage_idempotency_key.issued_at_unix_millis();
    let span = tracing::info_span!(
        "ingest_family_call",
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_id,
        operation_kind = operation_kind,
        execution_scope = execution_scope,
        issued_at_unix_millis = issued_at_unix_millis,
    );
    CallTelemetryContext {
        span,
        run_key,
        stage_id,
        member_id,
        operation_kind,
    }
}

const fn refusal_detail_name(detail: Option<&IngestRefusalDetail>) -> &'static str {
    match detail {
        None => "member_source",
        Some(IngestRefusalDetail::ReceiptFormRefusal { .. }) => "receipt_form_refusal",
        Some(IngestRefusalDetail::DeclarationOrProductValidation { .. }) => {
            "declaration_or_product_validation"
        }
        Some(IngestRefusalDetail::UnselectedIdentifier { .. }) => "unselected_identifier",
        Some(IngestRefusalDetail::DisallowedIdempotencyScope { .. }) => {
            "disallowed_idempotency_scope"
        }
        Some(IngestRefusalDetail::ReplayedFailure { .. }) => "replayed_failure",
        Some(IngestRefusalDetail::LiveLeaseConflict { .. }) => "live_lease_conflict",
        Some(IngestRefusalDetail::KeyPayloadMismatch { .. }) => "key_payload_mismatch",
        Some(IngestRefusalDetail::AlreadyClaimedSingleUseOutput) => {
            "already_claimed_single_use_output"
        }
        Some(IngestRefusalDetail::UpstreamPackageNotFound { .. }) => "upstream_package_not_found",
        Some(IngestRefusalDetail::TransientUpstreamExhausted { .. }) => {
            "transient_upstream_exhausted"
        }
        Some(IngestRefusalDetail::DisallowedTlsProfile { .. }) => "disallowed_tls_profile",
        Some(IngestRefusalDetail::MutableUpstreamResponse { .. }) => "mutable_upstream_response",
        Some(IngestRefusalDetail::TarballByteBoundViolation { .. }) => {
            "tarball_byte_bound_violation"
        }
        Some(IngestRefusalDetail::TarballCommitmentMismatch { .. }) => {
            "tarball_commitment_mismatch"
        }
        Some(IngestRefusalDetail::DisallowedAttestationScheme { .. }) => {
            "disallowed_attestation_scheme"
        }
        Some(IngestRefusalDetail::UntrustedOrInactiveSourceKey { .. }) => {
            "untrusted_or_inactive_source_key"
        }
        Some(IngestRefusalDetail::InvalidReleaseAttestationSignature { .. }) => {
            "invalid_release_attestation_signature"
        }
        Some(IngestRefusalDetail::EscrowDeadRootConflict { .. }) => "escrow_dead_root_conflict",
        Some(IngestRefusalDetail::EscrowIdentityFormMismatch { .. }) => {
            "escrow_identity_form_mismatch"
        }
    }
}

pub(super) fn emit_unselected_member_event(
    ctx: &CallTelemetryContext,
    duration_micros: u64,
    error: &IngestError,
) {
    let refusal_detail = refusal_detail_name(error.refusal_detail());
    ctx.span.in_scope(|| {
        tracing::error!(
            run_key = ctx.run_key.as_str(),
            stage_id = ctx.stage_id.as_str(),
            member_id = ctx.member_id,
            operation_kind = ctx.operation_kind,
            duration_micros = duration_micros,
            disposition = error.disposition().name(),
            failed_capability = error.failed_capability().name(),
            recovery_action = error.recovery_action().name(),
            refusal_detail = refusal_detail,
            "ingest family call refused unselected member identifier"
        );
    });
}

pub(super) fn emit_composition_refusal_event(
    ctx: &CallTelemetryContext,
    duration_micros: u64,
    refusal: &IngestCompositionRefusal,
    error: &IngestError,
) {
    let refusal_detail = refusal_detail_name(error.refusal_detail());
    ctx.span.in_scope(|| match refusal {
        IngestCompositionRefusal::TarballCeilingOutsideDeclaration {
            requested_ceiling,
            min_declared,
            max_declared,
        } => {
            tracing::warn!(
                run_key = ctx.run_key.as_str(),
                stage_id = ctx.stage_id.as_str(),
                member_id = ctx.member_id,
                operation_kind = ctx.operation_kind,
                duration_micros = duration_micros,
                disposition = error.disposition().name(),
                refusal_detail = refusal_detail,
                setting = "tarball_ceiling",
                requested_bytes = requested_ceiling.max_bytes(),
                min_bytes = min_declared.max_bytes(),
                max_bytes = max_declared.max_bytes(),
                "ingest family call refused tarball ceiling outside member declaration"
            );
        }
        IngestCompositionRefusal::DeadlineOutsideDeclaration {
            requested_deadline_millis,
            min_declared_millis,
            max_declared_millis,
        } => {
            tracing::warn!(
                run_key = ctx.run_key.as_str(),
                stage_id = ctx.stage_id.as_str(),
                member_id = ctx.member_id,
                operation_kind = ctx.operation_kind,
                duration_micros = duration_micros,
                disposition = error.disposition().name(),
                refusal_detail = refusal_detail,
                setting = "deadline_millis",
                requested_deadline_millis = requested_deadline_millis,
                min_declared_millis = min_declared_millis,
                max_declared_millis = max_declared_millis,
                "ingest family call refused deadline outside member declaration"
            );
        }
        IngestCompositionRefusal::RetryBudgetOutsideDeclaration {
            requested_attempts,
            max_declared_attempts,
            base_backoff_millis,
            deadline_millis,
        } => {
            tracing::warn!(
                run_key = ctx.run_key.as_str(),
                stage_id = ctx.stage_id.as_str(),
                member_id = ctx.member_id,
                operation_kind = ctx.operation_kind,
                duration_micros = duration_micros,
                disposition = error.disposition().name(),
                refusal_detail = refusal_detail,
                setting = "retry_budget",
                requested_attempts = requested_attempts,
                max_declared_attempts = max_declared_attempts,
                base_backoff_millis = base_backoff_millis,
                deadline_millis = deadline_millis,
                "ingest family call refused retry budget outside member declaration"
            );
        }
        IngestCompositionRefusal::MemberAndNamespaceAlignment { .. }
        | IngestCompositionRefusal::MissingDeclaredSingleUseSlot { .. }
        | IngestCompositionRefusal::SingleUseCustodyForbidden { .. }
        | IngestCompositionRefusal::SecretMaterialForbidden { .. }
        | IngestCompositionRefusal::DisallowedIdempotencyScope { .. }
        | IngestCompositionRefusal::UnsupportedAttestationSchemePolicy { .. }
        | IngestCompositionRefusal::DisallowedAttestationSignatureScheme { .. }
        | IngestCompositionRefusal::InvalidUpstreamTlsProfileForm { .. }
        | IngestCompositionRefusal::NonPublicPlaintextDisclosureMode { .. }
        | IngestCompositionRefusal::NonCtMerkle512PlaintextScheme { .. }
        | IngestCompositionRefusal::MissingRequiredCrossSlotRelation { .. }
        | IngestCompositionRefusal::MissingRequiredInnerSelection { .. }
        | IngestCompositionRefusal::InvalidOutputInheritance { .. }
        | IngestCompositionRefusal::OperationSlotMismatch { .. }
        | IngestCompositionRefusal::UnexpectedOutputFormOnInputSlot { .. }
        | IngestCompositionRefusal::InputSlotTarballCeilingMismatch { .. }
        | IngestCompositionRefusal::InputSlotCallBudgetMismatch { .. }
        | IngestCompositionRefusal::CrossSlotSchemePolicyMismatch { .. }
        | IngestCompositionRefusal::CrossSlotDescriptorFieldMismatch { .. } => {
            tracing::warn!(
                run_key = ctx.run_key.as_str(),
                stage_id = ctx.stage_id.as_str(),
                member_id = ctx.member_id,
                operation_kind = ctx.operation_kind,
                duration_micros = duration_micros,
                disposition = error.disposition().name(),
                refusal_detail = refusal_detail,
                failed_capability = error.failed_capability().name(),
                recovery_action = error.recovery_action().name(),
                "ingest family call refused pre-dispatch composition or receipt check"
            );
        }
    });
}

pub(super) fn emit_error_event(
    ctx: &CallTelemetryContext,
    duration_micros: u64,
    error: &IngestError,
) {
    let refusal_detail = refusal_detail_name(error.refusal_detail());
    ctx.span.in_scope(|| {
        tracing::warn!(
            run_key = ctx.run_key.as_str(),
            stage_id = ctx.stage_id.as_str(),
            member_id = ctx.member_id,
            operation_kind = ctx.operation_kind,
            duration_micros = duration_micros,
            disposition = error.disposition().name(),
            refusal_detail = refusal_detail,
            failed_capability = error.failed_capability().name(),
            recovery_action = error.recovery_action().name(),
            unconsumed_single_use_count = error.unconsumed_single_use_slot_count(),
            "ingest family call completed with error"
        );
        match error.refusal_detail() {
            Some(IngestRefusalDetail::TransientUpstreamExhausted {
                last_failure,
                attempts_made,
                budget,
            }) => {
                tracing::warn!(
                    run_key = ctx.run_key.as_str(),
                    stage_id = ctx.stage_id.as_str(),
                    member_id = ctx.member_id,
                    operation_kind = ctx.operation_kind,
                    setting = "retry_budget",
                    last_failure = last_failure.name(),
                    attempts_made = attempts_made,
                    max_attempts = budget.max_attempts(),
                    deadline_millis = budget.deadline_millis(),
                    "ingest family call exhausted declared retry and deadline budget"
                );
            }
            Some(IngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes,
                declared_content_length,
                ceiling,
            }) => {
                tracing::warn!(
                    run_key = ctx.run_key.as_str(),
                    stage_id = ctx.stage_id.as_str(),
                    member_id = ctx.member_id,
                    operation_kind = ctx.operation_kind,
                    setting = "tarball_ceiling",
                    actual_bytes = actual_bytes,
                    declared_content_length = declared_content_length,
                    ceiling_bytes = ceiling.max_bytes(),
                    "ingest family call refused upstream tarball exceeding declared byte bound"
                );
            }
            Some(
                IngestRefusalDetail::ReceiptFormRefusal { .. }
                | IngestRefusalDetail::DeclarationOrProductValidation { .. }
                | IngestRefusalDetail::UnselectedIdentifier { .. }
                | IngestRefusalDetail::DisallowedIdempotencyScope { .. }
                | IngestRefusalDetail::ReplayedFailure { .. }
                | IngestRefusalDetail::LiveLeaseConflict { .. }
                | IngestRefusalDetail::KeyPayloadMismatch { .. }
                | IngestRefusalDetail::AlreadyClaimedSingleUseOutput
                | IngestRefusalDetail::UpstreamPackageNotFound { .. }
                | IngestRefusalDetail::DisallowedTlsProfile { .. }
                | IngestRefusalDetail::MutableUpstreamResponse { .. }
                | IngestRefusalDetail::TarballCommitmentMismatch { .. }
                | IngestRefusalDetail::DisallowedAttestationScheme { .. }
                | IngestRefusalDetail::UntrustedOrInactiveSourceKey { .. }
                | IngestRefusalDetail::InvalidReleaseAttestationSignature { .. }
                | IngestRefusalDetail::EscrowDeadRootConflict { .. }
                | IngestRefusalDetail::EscrowIdentityFormMismatch { .. },
            )
            | None => {}
        }
    });
}

pub(super) fn emit_success_event(
    ctx: &CallTelemetryContext,
    duration_micros: u64,
    output: &IngestOutput,
) {
    let output_slot = output.output_slot().name();
    let output_form_kind = match output.form_descriptor() {
        crate::port::IngestOutputFormDescriptor::VerifiedTarball(_) => "verified_tarball",
        crate::port::IngestOutputFormDescriptor::ValidatedAttestation(_) => "validated_attestation",
        crate::port::IngestOutputFormDescriptor::EscrowRecord(_) => "escrow_record",
    };
    ctx.span.in_scope(|| {
        tracing::info!(
            run_key = ctx.run_key.as_str(),
            stage_id = ctx.stage_id.as_str(),
            member_id = ctx.member_id,
            operation_kind = ctx.operation_kind,
            duration_micros = duration_micros,
            output_slot = output_slot,
            output_form = output_form_kind,
            "ingest family call verified and completed"
        );
    });
}
