//! Closed fold-policy and ordering-context implementations (`ALL`, `name`) and secret-free `Display` and `Error` implementations for [`super::OperatorEscalationCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{
    EscalationFinalityOrderContext, EscalationStageRepetitionPolicy,
    OperatorEscalationCompositionRefusal,
};

impl EscalationStageRepetitionPolicy {
    /// All closed [`EscalationStageRepetitionPolicy`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::KeyDeduplicatedOnly, Self::CrashRepetitionAdmitted];

    /// Returns the total canonical lowercase snake-case spelling for this stage repetition policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyDeduplicatedOnly => "key_deduplicated_only",
            Self::CrashRepetitionAdmitted => "crash_repetition_admitted",
        }
    }
}

impl EscalationFinalityOrderContext {
    /// All closed [`EscalationFinalityOrderContext`] variants in canonical ascending `Ord` order.
    pub const ALL: [Self; 2] = [
        Self::StrictlyDownstream,
        Self::ConcurrentOrLaterRefusalPresent,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this DAG finality-ordering context.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StrictlyDownstream => "strictly_downstream",
            Self::ConcurrentOrLaterRefusalPresent => "concurrent_or_later_refusal_present",
        }
    }
}

impl Display for OperatorEscalationCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FinalityModeMismatch {
                expected_mode,
                declared_mode,
            } => write!(
                f,
                "stage expected finality mode {} disagrees with declared member finality mode {}",
                expected_mode.name(),
                declared_mode.name()
            ),
            Self::ResumableOrderingViolation => write!(
                f,
                "resumable operator-escalation stage must stand strictly downstream of every other refusal-capable stage"
            ),
            Self::UnadmittedCrashRepetition { identifier } => write!(
                f,
                "crash-repeating escalation member {} requires crash_repetition_admitted stage policy",
                identifier.name()
            ),
            Self::PlanFormUnsupportedByMember {
                identifier,
                expected_form,
            } => write!(
                f,
                "plan alert form {} is not accepted by escalation member {}",
                expected_form.name(),
                identifier.name()
            ),
            Self::SlotFormUnsupportedByMember {
                slot,
                identifier,
                received_form,
            } => write!(
                f,
                "slot {} form {} is not accepted by escalation member {}",
                slot.name(),
                received_form.name(),
                identifier.name()
            ),
            Self::SlotFormDisagreesWithPlan {
                slot,
                expected_form,
                received_form,
            } => write!(
                f,
                "slot {} form {} disagrees with stage plan form {}",
                slot.name(),
                received_form.name(),
                expected_form.name()
            ),
            Self::IncompatibleIdempotencyScope {
                incident_kind,
                scope_kind,
            } => write!(
                f,
                "upstream idempotency scope {} is incompatible with incident {}",
                scope_kind.name(),
                incident_kind.name()
            ),
            Self::IncompatibleDurableJobState {
                incident_kind,
                durable_job_state,
            } => write!(
                f,
                "upstream durable job state {} is incompatible with incident {}",
                durable_job_state.name(),
                incident_kind.name()
            ),
            Self::MemoryOnlyCustodySecretForbidden { material_kind } => write!(
                f,
                "memory-only secret material {} is forbidden in persisted escalation custody summaries",
                material_kind.name()
            ),
            Self::CustodiedSecretLengthOutOfBounds {
                declared_byte_length,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "custodied secret declared byte length {declared_byte_length} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::MemoryOnlySingleUseCustodyForbidden { single_use_form } => write!(
                f,
                "memory-only single-use custody descriptor {single_use_form} is forbidden in escalation summaries"
            ),
            Self::CustodiedSingleUseLengthOutOfBounds {
                declared_byte_length,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "custodied single-use declared byte length {declared_byte_length} lies outside [{min_bytes}, {max_bytes}]"
            ),
            Self::AbsentPlaintextMerkleRootUnsupported { root_form } => write!(
                f,
                "absent plaintext merkle root form (role {}, codec {}) lacks concrete commitment root",
                root_form.role().name(),
                root_form.codec_kind().name()
            ),
            Self::ProtocolAnchorForbiddenOnHostProfile { alert_form } => write!(
                f,
                "protocol anchor descriptors are forbidden on host-only alert form {}",
                alert_form.name()
            ),
            Self::ChainNamespaceProfileMismatch {
                profile,
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "caip-2 namespace {} disagrees with profile {} (expected {})",
                actual_namespace.name(),
                profile.name(),
                expected_namespace.name()
            ),
            Self::PrincipalFormProfileMismatch {
                profile,
                expected_form,
                actual_form,
            } => write!(
                f,
                "principal form {} disagrees with profile {} (expected {})",
                actual_form.name(),
                profile.name(),
                expected_form.name()
            ),
            Self::EntitlementFormProfileMismatch {
                profile,
                expected_form,
                actual_form,
            } => write!(
                f,
                "entitlement form {} disagrees with profile {} (expected {})",
                actual_form.name(),
                profile.name(),
                expected_form.name()
            ),
            Self::ConflictingReplayWitnessForms {
                intent_form,
                voucher_form,
            } => write!(
                f,
                "conflicting simultaneous replay witnesses ({} and {})",
                intent_form.name(),
                voucher_form.name()
            ),
            Self::SignedIntentFormProfileMismatch {
                profile,
                expected_namespace,
                intent_form,
            } => write!(
                f,
                "signed intent form {} disagrees with profile {} (expected namespace {})",
                intent_form.name(),
                profile.name(),
                expected_namespace.name()
            ),
            Self::ClaimVoucherFormProfileMismatch {
                profile,
                expected_principal_form,
                voucher_form,
            } => write!(
                f,
                "claim voucher form {} disagrees with profile {} (expected principal form {})",
                voucher_form.name(),
                profile.name(),
                expected_principal_form.name()
            ),
        }
    }
}

impl Error for OperatorEscalationCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FinalityModeMismatch { .. }
            | Self::ResumableOrderingViolation
            | Self::UnadmittedCrashRepetition { .. }
            | Self::PlanFormUnsupportedByMember { .. }
            | Self::SlotFormUnsupportedByMember { .. }
            | Self::SlotFormDisagreesWithPlan { .. }
            | Self::IncompatibleIdempotencyScope { .. }
            | Self::IncompatibleDurableJobState { .. }
            | Self::MemoryOnlyCustodySecretForbidden { .. }
            | Self::CustodiedSecretLengthOutOfBounds { .. }
            | Self::MemoryOnlySingleUseCustodyForbidden { .. }
            | Self::CustodiedSingleUseLengthOutOfBounds { .. }
            | Self::AbsentPlaintextMerkleRootUnsupported { .. }
            | Self::ProtocolAnchorForbiddenOnHostProfile { .. }
            | Self::ChainNamespaceProfileMismatch { .. }
            | Self::PrincipalFormProfileMismatch { .. }
            | Self::EntitlementFormProfileMismatch { .. }
            | Self::ConflictingReplayWitnessForms { .. }
            | Self::SignedIntentFormProfileMismatch { .. }
            | Self::ClaimVoucherFormProfileMismatch { .. } => None,
        }
    }
}
