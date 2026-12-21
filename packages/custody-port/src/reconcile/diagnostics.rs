//! Closed-set identifier helpers, secret-free `Debug` and `Display` formatting, consuming single-use recovery, `CustodyEscalationReason` projection, and `std::error::Error::source` delegation for [`super`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use crate::error::CustodyRefusalDetail;

use super::interface::{
    CustodyDefinitiveRefusalError, CustodyDefinitiveRefusalParts, CustodyEscalationReason,
    CustodyOutputConformanceViolation, CustodyReconcileDeps, CustodyReconcileError,
    CustodyReconcileMember, CustodyReconcileSlotRefusal, CustodySettledPostEffectError,
    CustodySettlementStoreFailure, CustodyUnresolvableCause, CustodyUnresolvableReconcileError,
};

impl CustodyEscalationReason {
    /// Complete ordered array of all closed [`CustodyEscalationReason`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 5] = [
        Self::AmbiguousPortFailure,
        Self::EmittedOutputFormRejected,
        Self::OutputReceiptDecodeFailed,
        Self::UpgradeBindingOrEnvelopeMismatch,
        Self::RecoveryPrincipalOrAnchorMismatch,
    ];

    /// Total canonical lowercase snake-case spelling for this escalation reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AmbiguousPortFailure => "ambiguous_port_failure",
            Self::EmittedOutputFormRejected => "emitted_output_form_rejected",
            Self::OutputReceiptDecodeFailed => "output_receipt_decode_failed",
            Self::UpgradeBindingOrEnvelopeMismatch => "upgrade_binding_or_envelope_mismatch",
            Self::RecoveryPrincipalOrAnchorMismatch => "recovery_principal_or_anchor_mismatch",
        }
    }
}

impl Debug for CustodyReconcileMember {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyReconcileMember")
            .field("declaration", &self.declaration)
            .finish()
    }
}

impl Debug for CustodyReconcileDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustodyReconcileDeps")
            .field("custody_members", &self.custody_members)
            .field("idempotency_store", &self.idempotency_store)
            .finish()
    }
}

impl CustodyDefinitiveRefusalError {
    /// Consumes this definitive no-effect refusal and returns all single-use inputs released once by move from durable store custody.
    #[must_use]
    pub fn into_released_single_use_inputs(
        self,
    ) -> idempotency_store_port::error::RecoveredSingleUseInputs {
        self.released_single_use_inputs
    }

    /// Consumes this definitive no-effect refusal and decomposes all seven fields by value without copying secret buffers.
    #[must_use]
    pub fn into_parts(self) -> CustodyDefinitiveRefusalParts {
        CustodyDefinitiveRefusalParts {
            stage_key: self.stage_key,
            settled_fencing_token: self.settled_fencing_token,
            previous_lapsed_token: self.previous_lapsed_token,
            settled_at_unix_millis: self.settled_at_unix_millis,
            retention_expires_at_unix_millis: self.retention_expires_at_unix_millis,
            released_single_use_inputs: self.released_single_use_inputs,
            custody_error: self.custody_error,
        }
    }
}

impl CustodyOutputConformanceViolation {
    /// Maps this output conformance or expectation violation deterministically onto its [`CustodyEscalationReason`].
    #[must_use]
    pub const fn escalation_reason(&self) -> CustodyEscalationReason {
        match self {
            Self::ProjectedForm(_) | Self::ExpectedFormMismatch { .. } => {
                CustodyEscalationReason::EmittedOutputFormRejected
            }
            Self::BlobHeader(_)
            | Self::DeploymentIdentity(_)
            | Self::KeyCommitment(_)
            | Self::EnvelopeForms(_) => CustodyEscalationReason::OutputReceiptDecodeFailed,
            Self::UpgradeExpectationMismatch { .. } | Self::FinalizeExpectationMismatch { .. } => {
                CustodyEscalationReason::UpgradeBindingOrEnvelopeMismatch
            }
            Self::RootRecoveryExpectationMismatch { .. } => {
                CustodyEscalationReason::RecoveryPrincipalOrAnchorMismatch
            }
        }
    }
}

impl CustodyUnresolvableCause {
    /// Projects the closed [`CustodyEscalationReason`] governing operator escalation for this unresolvable cause.
    #[must_use]
    pub const fn escalation_reason(&self) -> CustodyEscalationReason {
        match self {
            Self::PortAmbiguous(_) => CustodyEscalationReason::AmbiguousPortFailure,
            Self::OutputConformance(violation) => violation.escalation_reason(),
        }
    }
}

impl CustodyUnresolvableReconcileError {
    /// Projects the closed [`CustodyEscalationReason`] for this unresolvable reconciliation error.
    #[must_use]
    pub const fn escalation_reason(&self) -> CustodyEscalationReason {
        self.cause.escalation_reason()
    }
}

impl Display for CustodyReconcileSlotRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SlotCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "custodied input slot count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ForbiddenForOperation {
                operation,
                slot_form,
            } => write!(
                f,
                "custodied input slot {slot_form:?} is forbidden or missing for custody operation {}",
                operation.name()
            ),
            Self::IssuanceFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "issuance secret custody slot form {actual_form:?} disagrees with expected form {expected_form:?}"
            ),
            Self::DuplicatePresenceNonceSlot => {
                write!(f, "duplicate presence confirmation nonce custody slot")
            }
            Self::IdempotencyDeclaration(err) => {
                write!(f, "custodied slot failed idempotency eligibility: {err}")
            }
        }
    }
}

impl Error for CustodyReconcileSlotRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyDeclaration(err) => Some(err.as_ref()),
            Self::SlotCountExceedsMaximum { .. }
            | Self::ForbiddenForOperation { .. }
            | Self::IssuanceFormMismatch { .. }
            | Self::DuplicatePresenceNonceSlot => None,
        }
    }
}

impl Display for CustodyOutputConformanceViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProjectedForm(detail) => write!(
                f,
                "custody output form projection rejected ({})",
                detail.kind().name()
            ),
            Self::ExpectedFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "custody output form mismatch: expected {}, actual {}",
                expected_form.operation_kind().name(),
                actual_form.operation_kind().name()
            ),
            Self::BlobHeader(err) => write!(f, "custody blob header round-trip failed: {err}"),
            Self::DeploymentIdentity(err) => {
                write!(f, "deployment identity receipt decode failed: {err}")
            }
            Self::KeyCommitment(err) => write!(f, "key commitment receipt decode failed: {err}"),
            Self::EnvelopeForms(err) => {
                write!(f, "envelope public key receipt decode failed: {err}")
            }
            Self::UpgradeExpectationMismatch {
                expected_principal,
                actual_principal,
                verified_held_envelope_count,
                min_expected_count,
            } => write!(
                f,
                "in-place upgrade verification mismatch (expected_principal_form={:?}, actual_principal_form={:?}, verified_held_envelopes={verified_held_envelope_count}, min_expected={min_expected_count})",
                expected_principal.form_descriptor(),
                actual_principal.form_descriptor()
            ),
            Self::FinalizeExpectationMismatch {
                expected_principal,
                actual_principal,
                expected_active_version,
                actual_active_version,
                retired_wrapping_key_generation,
            } => write!(
                f,
                "finalize upgrade verification mismatch (expected_principal_form={:?}, actual_principal_form={:?}, expected_version={}, actual_version={}, retired_generation={retired_wrapping_key_generation})",
                expected_principal.form_descriptor(),
                actual_principal.form_descriptor(),
                expected_active_version.name(),
                actual_active_version.name()
            ),
            Self::RootRecoveryExpectationMismatch {
                expected_principal,
                actual_principal,
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "root recovery verification mismatch (expected_principal_form={:?}, actual_principal_form={:?}, expected_mode={}, actual_mode={})",
                expected_principal.form_descriptor(),
                actual_principal.form_descriptor(),
                expected_mode.name(),
                actual_mode.name()
            ),
        }
    }
}

impl Error for CustodyOutputConformanceViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ProjectedForm(detail) => match detail.as_ref() {
                CustodyRefusalDetail::Declaration(decl_err) => Some(decl_err),
                CustodyRefusalDetail::ReceiptFormRefusal { .. }
                | CustodyRefusalDetail::UnselectedIdentifier { .. }
                | CustodyRefusalDetail::ReplayedFailure { .. }
                | CustodyRefusalDetail::LiveLeaseConflict { .. }
                | CustodyRefusalDetail::KeyPayloadMismatch { .. }
                | CustodyRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
                | CustodyRefusalDetail::InvalidExecutionIdempotencyKey { .. }
                | CustodyRefusalDetail::MissingInFlightResumeRecord { .. }
                | CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden { .. }
                | CustodyRefusalDetail::RoleConfinementViolation { .. }
                | CustodyRefusalDetail::PairwisePairingMaterialForbidden { .. }
                | CustodyRefusalDetail::IssuanceParameterSetDigestMismatch { .. }
                | CustodyRefusalDetail::UpgradeIdentityBindingMismatch { .. }
                | CustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed { .. }
                | CustodyRefusalDetail::RootRecoveryBindingMismatch { .. }
                | CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope { .. } => None,
            },
            Self::BlobHeader(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err.as_ref()),
            Self::KeyCommitment(err) => Some(err.as_ref()),
            Self::EnvelopeForms(err) => Some(err.as_ref()),
            Self::ExpectedFormMismatch { .. }
            | Self::UpgradeExpectationMismatch { .. }
            | Self::FinalizeExpectationMismatch { .. }
            | Self::RootRecoveryExpectationMismatch { .. } => None,
        }
    }
}

impl Display for CustodyDefinitiveRefusalError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "custody reconciliation settled no_effect_observed (scope={}, fencing_token={}, previous_token={}, settled_at={}, released_slots={}): {}",
            self.stage_key.scope_kind().name(),
            self.settled_fencing_token.sequence(),
            self.previous_lapsed_token.sequence(),
            self.settled_at_unix_millis,
            self.released_single_use_inputs.total_slot_count(),
            self.custody_error
        )
    }
}

impl Error for CustodyDefinitiveRefusalError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.custody_error)
    }
}

impl Display for CustodySettledPostEffectError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "custody reconciliation settled reverted_on_service_state (scope={}, fencing_token={}, previous_token={}, settled_at={}): {}",
            self.stage_key.scope_kind().name(),
            self.settled_fencing_token.sequence(),
            self.previous_lapsed_token.sequence(),
            self.settled_at_unix_millis,
            self.custody_error
        )
    }
}

impl Error for CustodySettledPostEffectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.custody_error)
    }
}

impl Display for CustodySettlementStoreFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "idempotency store settlement failed after custody error (scope={}, fencing_token={}, fact_kind={}, custody_disposition={}): {}",
            self.stage_key.scope_kind().name(),
            self.reclaimed_fencing_token.sequence(),
            self.attempted_fact_kind.name(),
            self.custody_error.disposition().name(),
            self.store_error
        )
    }
}

impl Error for CustodySettlementStoreFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.store_error)
    }
}

impl Display for CustodyUnresolvableCause {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PortAmbiguous(err) => write!(f, "ambiguous custody port failure: {err}"),
            Self::OutputConformance(violation) => {
                write!(f, "custody output conformance violation: {violation}")
            }
        }
    }
}

impl Display for CustodyUnresolvableReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "custody reconciliation left unsettled for operator escalation (reason={}, scope={}, fencing_token={}, previous_token={}, lease_expires_at={}): {}",
            self.escalation_reason().name(),
            self.stage_key.scope_kind().name(),
            self.reclaimed_fencing_token.sequence(),
            self.previous_lapsed_token.sequence(),
            self.lease_expires_at_unix_millis,
            self.cause
        )
    }
}

impl Error for CustodyUnresolvableReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.cause {
            CustodyUnresolvableCause::PortAmbiguous(err) => Some(err),
            CustodyUnresolvableCause::OutputConformance(violation) => Some(violation.as_ref()),
        }
    }
}

impl Display for CustodyReconcileError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroStartTimestamp => {
                write!(f, "custody reconciliation start timestamp must be nonzero")
            }
            Self::UnselectedCustodyMember { identifier } => write!(
                f,
                "custody member {} is not registered in reconcile dependencies",
                identifier.name()
            ),
            Self::ReadOnlyOperationUnsupported { operation } => write!(
                f,
                "read-only custody operation {} does not support lapsed-lease reconciliation",
                operation.name()
            ),
            Self::ExecutionKeyScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "stage key scope {} disagrees with planned execution scope {}",
                actual_scope.name(),
                expected_scope.into_scope_kind().name()
            ),
            Self::VerificationExpectationOperationMismatch { operation } => write!(
                f,
                "verification expectation kind disagrees with planned custody operation {}",
                operation.name()
            ),
            Self::CustodyAcceptance(err) => write!(f, "custody acceptance refused: {err}"),
            Self::IneligibleCustodiedSlot { slot_index, reason } => {
                write!(f, "custodied input slot {slot_index} refused: {reason}")
            }
            Self::IncompatibleExpectedOutcomeForm { stage_key } => write!(
                f,
                "expected outcome form for stage scope {} is incompatible with public multi-use custody outputs",
                stage_key.scope_kind().name()
            ),
            Self::UnsupportedOutcomeRecordVersion {
                record_version,
                identifier,
            } => write!(
                f,
                "outcome record version {} is unsupported by custody member {}",
                record_version.name(),
                identifier.name()
            ),
            Self::UnexpectedStoreOutputVariant {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "unexpected idempotency store output variant: expected {}, got {}",
                expected_operation.name(),
                actual_operation.name()
            ),
            Self::DeduplicationIdentityMismatch { stage_key } => write!(
                f,
                "reclaimed deduplication identity mismatch or missing ML-DSA-87 rotation authority for stage scope {}",
                stage_key.scope_kind().name()
            ),
            Self::IdempotencyPrimitive(err) => {
                write!(f, "idempotency primitive construction failed: {err}")
            }
            Self::IdempotencyDeclaration(err) => {
                write!(f, "idempotency outcome record assembly failed: {err}")
            }
            Self::IdempotencyStore(err) => write!(f, "idempotency store call failed: {err}"),
            Self::CustodyLiveLeaseConflict(err) => {
                write!(f, "custody port active live lease conflict: {err}")
            }
            Self::DefinitiveNoEffectSettled(err) => write!(f, "{err}"),
            Self::SettledPostEffectObserved(err) => write!(f, "{err}"),
            Self::SettlementStoreAfterCustodyFailure(err) => write!(f, "{err}"),
            Self::UnresolvableInFlight(err) => write!(f, "{err}"),
        }
    }
}

impl Error for CustodyReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CustodyAcceptance(err) => Some(err.as_ref()),
            Self::IneligibleCustodiedSlot { reason, .. } => Some(reason.as_ref()),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::IdempotencyDeclaration(err) => Some(err.as_ref()),
            Self::IdempotencyStore(err) => Some(err.as_ref()),
            Self::CustodyLiveLeaseConflict(err) => Some(err),
            Self::DefinitiveNoEffectSettled(err) => Some(err.as_ref()),
            Self::SettledPostEffectObserved(err) => Some(err.as_ref()),
            Self::SettlementStoreAfterCustodyFailure(err) => Some(err.as_ref()),
            Self::UnresolvableInFlight(err) => Some(err.as_ref()),
            Self::ZeroStartTimestamp
            | Self::UnselectedCustodyMember { .. }
            | Self::ReadOnlyOperationUnsupported { .. }
            | Self::ExecutionKeyScopeMismatch { .. }
            | Self::VerificationExpectationOperationMismatch { .. }
            | Self::IncompatibleExpectedOutcomeForm { .. }
            | Self::UnsupportedOutcomeRecordVersion { .. }
            | Self::UnexpectedStoreOutputVariant { .. }
            | Self::DeduplicationIdentityMismatch { .. } => None,
        }
    }
}
