//! Closed-enum `ALL` and `name()` implementations, union projections, metadata-only `Debug` implementations, and secret-free `Display` / `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::error::OPERATOR_ESCALATION_CAPABILITY_NAME;

use super::interface::{
    EscalationDescriptorConflictField, EscalationDigestKeyMaterial,
    EscalationReconcileResolutionKind, EscalationRecordReconcileOutcome,
    OperatorEscalationAbsentSinkPolicy, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileMember, OperatorEscalationReconcileMode,
    OperatorEscalationReconcilePayload, OperatorEscalationReconcileProtocolError,
    OperatorEscalationReconcileRequest, OperatorEscalationReconcileSuccessReturn,
    ReconciledReceiptViolationKind,
};

impl OperatorEscalationAbsentSinkPolicy {
    /// Complete closed member set in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 2] = [Self::AwaitRetry, Self::SettleNoEffect];

    /// Returns the canonical lowercase snake-case spelling for this absent-sink policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AwaitRetry => "await_retry",
            Self::SettleNoEffect => "settle_no_effect",
        }
    }
}

impl OperatorEscalationReconcileMode {
    /// Complete closed member set in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 2] = [Self::SingleKey, Self::LapsedBatch];

    /// Returns the canonical lowercase snake-case spelling for this reconciliation mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SingleKey => "single_key",
            Self::LapsedBatch => "lapsed_batch",
        }
    }
}

impl EscalationReconcileResolutionKind {
    /// Complete closed member set in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 4] = [
        Self::SettledReplay,
        Self::ReceiptCommitted,
        Self::NoEffectSettled,
        Self::RetryPending,
    ];

    /// Returns the canonical lowercase snake-case spelling for this per-record resolution kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SettledReplay => "settled_replay",
            Self::ReceiptCommitted => "receipt_committed",
            Self::NoEffectSettled => "no_effect_settled",
            Self::RetryPending => "retry_pending",
        }
    }
}

impl EscalationDescriptorConflictField {
    /// Complete closed member set in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 12] = [
        Self::KeyScope,
        Self::DurableJobState,
        Self::CustodiedSecret,
        Self::CustodiedSingleUse,
        Self::ContentCommitmentRoot,
        Self::Caip2Namespace,
        Self::Principal,
        Self::Entitlement,
        Self::HandshakeKeyCommitment,
        Self::Credential,
        Self::SignedIntent,
        Self::ClaimVoucher,
    ];

    /// Returns the canonical lowercase snake-case spelling for this descriptor conflict field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyScope => "key_scope",
            Self::DurableJobState => "durable_job_state",
            Self::CustodiedSecret => "custodied_secret",
            Self::CustodiedSingleUse => "custodied_single_use",
            Self::ContentCommitmentRoot => "content_commitment_root",
            Self::Caip2Namespace => "caip2_namespace",
            Self::Principal => "principal",
            Self::Entitlement => "entitlement",
            Self::HandshakeKeyCommitment => "handshake_key_commitment",
            Self::Credential => "credential",
            Self::SignedIntent => "signed_intent",
            Self::ClaimVoucher => "claim_voucher",
        }
    }
}

impl ReconciledReceiptViolationKind {
    /// Complete closed member set in strictly ascending `Ord` declaration order.
    pub const ALL: [Self; 5] = [
        Self::FormDescriptorMismatch,
        Self::IdempotencyKeyMismatch,
        Self::AlertFingerprintMismatch,
        Self::FencingTokenMismatchOnNewRecord,
        Self::UnexpectedNewRecordWithoutRetryAlert,
    ];

    /// Returns the canonical lowercase snake-case spelling for this receipt violation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FormDescriptorMismatch => "form_descriptor_mismatch",
            Self::IdempotencyKeyMismatch => "idempotency_key_mismatch",
            Self::AlertFingerprintMismatch => "alert_fingerprint_mismatch",
            Self::FencingTokenMismatchOnNewRecord => "fencing_token_mismatch_on_new_record",
            Self::UnexpectedNewRecordWithoutRetryAlert => {
                "unexpected_new_record_without_retry_alert"
            }
        }
    }
}

impl OperatorEscalationReconcileRequest {
    /// Projects this closed reconciliation request onto [`OperatorEscalationReconcileMode`].
    #[must_use]
    pub const fn mode(&self) -> OperatorEscalationReconcileMode {
        match self {
            Self::SingleKey(_) => OperatorEscalationReconcileMode::SingleKey,
            Self::LapsedBatch(_) => OperatorEscalationReconcileMode::LapsedBatch,
        }
    }
}

impl EscalationRecordReconcileOutcome {
    /// Projects this closed per-record outcome onto [`EscalationReconcileResolutionKind`].
    #[must_use]
    pub const fn resolution_kind(&self) -> EscalationReconcileResolutionKind {
        match self {
            Self::SettledReplay(_) => EscalationReconcileResolutionKind::SettledReplay,
            Self::ReceiptCommitted(_) => EscalationReconcileResolutionKind::ReceiptCommitted,
            Self::NoEffectSettled(_) => EscalationReconcileResolutionKind::NoEffectSettled,
            Self::RetryPending(_) => EscalationReconcileResolutionKind::RetryPending,
        }
    }

    /// Returns the reconciled record's [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`] by copy.
    #[must_use]
    pub const fn stage_key(
        &self,
    ) -> boundary_wrappers::idempotency_primitives::StageIdempotencyKey {
        match self {
            Self::SettledReplay(rec) => rec.stage_key,
            Self::ReceiptCommitted(rec) => rec.stage_key,
            Self::NoEffectSettled(rec) => rec.stage_key,
            Self::RetryPending(rec) => rec.stage_key,
        }
    }
}

impl OperatorEscalationReconcileSuccessReturn {
    /// Projects this closed two-arm success return onto [`OperatorEscalationReconcileMode`].
    #[must_use]
    pub const fn mode(&self) -> OperatorEscalationReconcileMode {
        match self {
            Self::SingleKey(_) => OperatorEscalationReconcileMode::SingleKey,
            Self::LapsedBatch(_) => OperatorEscalationReconcileMode::LapsedBatch,
        }
    }
}

impl Debug for OperatorEscalationReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorEscalationReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for EscalationDigestKeyMaterial {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EscalationDigestKeyMaterial")
            .field("key_secret", &self.key_secret)
            .field("digest_key_len", &self.digest_key.len())
            .field("transcript_context_len", &self.transcript_context.len())
            .finish()
    }
}

impl Debug for OperatorEscalationReconcilePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorEscalationReconcilePayload")
            .field("execution_context", &self.execution_context)
            .field("request", &self.request)
            .field("upstream_descriptors", &self.upstream_descriptors)
            .field("digest_witness", &self.digest_witness)
            .finish()
    }
}

impl Display for OperatorEscalationReconcileProtocolError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroStartTimestamp => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile rejected zero start timestamp"
            ),
            Self::AlertStageKeyMismatch {
                expected_key,
                alert_key,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile retry alert key mismatch: expected scope={} issued_at={}, alert scope={} issued_at={}",
                expected_key.scope_kind().name(),
                expected_key.issued_at_unix_millis(),
                alert_key.scope_kind().name(),
                alert_key.issued_at_unix_millis()
            ),
            Self::AlertDigestCalculation(source) => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile retry alert keyed digest failed: {source}"
            ),
            Self::IdempotencyPrimitive(source) => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile idempotency primitive error: {source}"
            ),
            Self::StoreDeclaration(source) => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile store declaration error: {source}"
            ),
            Self::AlertDigestFingerprintMismatch { .. } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile retry alert keyed digest fingerprint mismatch"
            ),
            Self::ConflictingUpstreamDescriptors { field_name } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile conflicting upstream descriptor field {}",
                field_name.name()
            ),
            Self::UnexpectedStoreOutput {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile unexpected idempotency store output: expected {}, got {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::UnexpectedSagaEntryInStageScan { run_key } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile unexpected saga run entry in stage scan (scope={}, issued_at={})",
                run_key.scope_kind().name(),
                run_key.issued_at_unix_millis()
            ),
            Self::UnexpectedSingleUseCustody {
                stage_key,
                slot_count,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile unexpected single-use custody ({slot_count} slots) on scope={} issued_at={}",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::SettledReplaySlotInvalid {
                stage_key,
                slot_count,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile invalid settled replay output slots ({slot_count} slots) on scope={} issued_at={}",
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::SettledReceiptDecode(source) => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile settled receipt decode failed: {source}"
            ),
            Self::ReconciledReceiptInvariantViolation { stage_key, reason } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile receipt invariant violation {} on scope={} issued_at={}",
                reason.name(),
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis()
            ),
            Self::MissingReceiptAfterRetry {
                identifier,
                stage_key,
                fencing_token,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile missing receipt after retry delivery on member={} scope={} issued_at={} fencing_token={}",
                identifier.name(),
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis(),
                fencing_token.sequence()
            ),
            Self::CrashRepeatingNoEffectUnprovable {
                identifier,
                stage_key,
                fencing_token,
            } => write!(
                f,
                "{OPERATOR_ESCALATION_CAPABILITY_NAME} reconcile cannot settle no_effect_observed on crash-repeating member={} scope={} issued_at={} fencing_token={}",
                identifier.name(),
                stage_key.scope_kind().name(),
                stage_key.issued_at_unix_millis(),
                fencing_token.sequence()
            ),
        }
    }
}

impl Error for OperatorEscalationReconcileProtocolError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AlertDigestCalculation(source) | Self::SettledReceiptDecode(source) => {
                Some(source)
            }
            Self::IdempotencyPrimitive(source) => Some(source),
            Self::StoreDeclaration(source) => Some(source),
            Self::ZeroStartTimestamp
            | Self::AlertStageKeyMismatch { .. }
            | Self::AlertDigestFingerprintMismatch { .. }
            | Self::ConflictingUpstreamDescriptors { .. }
            | Self::UnexpectedStoreOutput { .. }
            | Self::UnexpectedSagaEntryInStageScan { .. }
            | Self::UnexpectedSingleUseCustody { .. }
            | Self::SettledReplaySlotInvalid { .. }
            | Self::ReconciledReceiptInvariantViolation { .. }
            | Self::MissingReceiptAfterRetry { .. }
            | Self::CrashRepeatingNoEffectUnprovable { .. } => None,
        }
    }
}

impl Display for OperatorEscalationReconcileErrorReturn {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IdempotencyStore(inner) => Display::fmt(inner, f),
            Self::OperatorEscalation(inner) => Display::fmt(inner, f),
            Self::Composition(inner) => Display::fmt(inner, f),
            Self::Protocol(inner) => Display::fmt(inner, f),
        }
    }
}

impl Error for OperatorEscalationReconcileErrorReturn {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyStore(inner) => Some(inner.as_ref()),
            Self::OperatorEscalation(inner) => Some(inner.as_ref()),
            Self::Composition(inner) => Some(inner),
            Self::Protocol(inner) => Some(inner),
        }
    }
}
