//! Secret-free `Debug`, `Display`, and `std::error::Error` implementations across [`super`].

use super::interface::{
    ChainErrorDigestError, ChainErrorDomainAdmissionError, ChainErrorInvariantViolation,
};
use super::interface_chain_error::{
    ChainCauseInput, ChainCauseRef, ChainError, ChainErrorBuildError, ChainRecoveredSingleUseInput,
    ChainRefusalDetail, ChainSingleUseRecoverySlotError,
};

impl std::fmt::Display for ChainErrorDomainAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName { domain } => {
                write!(
                    f,
                    "unknown identifier spelling in chain-port/error domain `{}`",
                    domain.name()
                )
            }
            Self::UnrecognizedWireCode { domain, wire_code } => {
                write!(
                    f,
                    "unrecognized wire code `{wire_code}` in chain-port/error domain `{}`",
                    domain.name()
                )
            }
        }
    }
}

impl std::error::Error for ChainErrorDomainAdmissionError {}

impl std::fmt::Display for ChainErrorInvariantViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::QuorumReferenceChainMismatch => {
                "quorum refusal settlement reference disagreed with declared chain identifier"
            }
            Self::QuorumEndpointCountsInconsistent => {
                "quorum endpoint counts were inconsistent or already satisfied 2-of-3 agreement"
            }
            Self::QuorumDivergenceCountsInvalid => {
                "quorum divergence refusal requires nonzero agreeing and dissenting endpoint counts"
            }
            Self::QuorumProofRequiresChainPqCtMerkle => {
                "quorum proof refusal requires Chain_PQ and CtMerkle512_4kV1 root commitment"
            }
            Self::QuorumStalenessBoundsNotViolated => {
                "quorum staleness refusal requires bounded tau_soft and age strictly exceeding tau_soft"
            }
            Self::QuorumReorgReplacementInvalid => {
                "quorum reorganization replacement reference must differ on the same chain"
            }
            Self::QuorumSettlementTierAlreadySatisfied => {
                "quorum settlement reference already satisfies the required minimum finality tier"
            }
            Self::ServiceDeclarationInvariantInvalid => {
                "pre-fold service declaration refusal violated declared chain or quorum invariants"
            }
            Self::MemberSourceRequiresChainIdentifier => {
                "opaque member source requires a declared chain identifier"
            }
            Self::DispositionIncompatibleWithRefusal => {
                "chain failure disposition is incompatible with the supplied refusal detail kind"
            }
            Self::ReplayedFailureCarriesOutputProducts => {
                "replayed failure outcome must carry ObservedServiceSettlement rather than OutputProducts"
            }
            Self::KeyPayloadFingerprintsIdentical => {
                "key payload mismatch requires distinct recorded and presented fingerprints"
            }
            Self::AccessScopeTargetAlreadyAdmitted => {
                "access scope violation target is already admitted or mismatches chain principal width"
            }
            Self::QuorumRefusalContextMismatch => {
                "quorum verification refusal disagreed with outer chain member or operation"
            }
            Self::SingleUseInputsForbiddenForDisposition => {
                "recovered single-use inputs are forbidden on post-effect or in-flight dispositions"
            }
            Self::SingleUseInputsForbiddenOnReplayedFailure => {
                "recovered single-use inputs are forbidden on replayed failure outcomes"
            }
            Self::DuplicateRecoveredSingleUseSlot => {
                "recovered single-use inputs contained duplicate chain input slots"
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for ChainErrorInvariantViolation {}

impl std::fmt::Display for ChainErrorDigestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ContextExceedsMaximum {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "chain error keyed-digest context length {actual_bytes} exceeds maximum {max_bytes}"
            ),
            Self::TranscriptLengthOverflow => {
                f.write_str("chain error keyed-digest transcript length overflowed checked bounds")
            }
            Self::SecretWrapper(error) => {
                write!(
                    f,
                    "chain error keyed-digest secret wrapper refusal: {error}"
                )
            }
        }
    }
}

impl std::error::Error for ChainErrorDigestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SecretWrapper(error) => Some(error),
            Self::ContextExceedsMaximum { .. } | Self::TranscriptLengthOverflow => None,
        }
    }
}

impl std::fmt::Debug for ChainRecoveredSingleUseInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainRecoveredSingleUseInput")
            .field("input_slot", &self.input_slot.name())
            .field("form_descriptor", &self.form_descriptor())
            .finish()
    }
}

impl std::fmt::Display for ChainRecoveredSingleUseInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "recovered single-use input slot `{}` ({})",
            self.input_slot.name(),
            self.form_descriptor()
        )
    }
}

impl std::fmt::Debug for ChainSingleUseRecoverySlotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainSingleUseRecoverySlotError")
            .field("rejected_slot", &self.rejected_slot.name())
            .field(
                "unconsumed_form_descriptor",
                &self.unconsumed_form_descriptor(),
            )
            .finish()
    }
}

impl std::fmt::Display for ChainSingleUseRecoverySlotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "chain input slot `{}` does not admit single-use recovery (returned {})",
            self.rejected_slot.name(),
            self.unconsumed_form_descriptor()
        )
    }
}

impl std::error::Error for ChainSingleUseRecoverySlotError {}

impl std::fmt::Debug for ChainErrorBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainErrorBuildError")
            .field("violation", &self.violation)
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl std::fmt::Display for ChainErrorBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "chain error construction rejected ({}; returned {} unconsumed single-use inputs)",
            self.violation,
            self.unconsumed_single_use_inputs.len()
        )
    }
}

impl std::error::Error for ChainErrorBuildError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.violation)
    }
}

impl PartialEq for ChainCauseRef<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::MemberSource(_), Self::MemberSource(_)) => true,
            (Self::RefusalDetail(left), Self::RefusalDetail(right)) => left == right,
            (Self::MemberSource(_), Self::RefusalDetail(_))
            | (Self::RefusalDetail(_), Self::MemberSource(_)) => false,
        }
    }
}

impl Eq for ChainCauseRef<'_> {}

impl std::fmt::Debug for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainError")
            .field("disposition", &self.disposition.name())
            .field(
                "member",
                &self.member.map(crate::ledger_views::ChainIdentifier::name),
            )
            .field("operation", &self.operation.name())
            .field(
                "refusal_kind",
                &self
                    .refusal_kind()
                    .map(super::interface::ChainRefusalKind::name),
            )
            .field("recovery_action", &self.recovery_action().name())
            .field("has_member_source", &self.member_source().is_some())
            .field(
                "has_observation_context",
                &self.observation_context.is_some(),
            )
            .field(
                "unconsumed_single_use_inputs",
                &self.unconsumed_single_use_inputs,
            )
            .finish()
    }
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let member_label = match self.member {
            Some(member) => member.name(),
            None => "unselected",
        };
        match self.refusal_kind() {
            Some(kind) => write!(
                f,
                "chain error `{}` on `{}` during `{}` (refusal=`{}`, recovery=`{}`)",
                self.disposition.name(),
                member_label,
                self.operation.name(),
                kind.name(),
                self.recovery_action().name(),
            ),
            None => write!(
                f,
                "chain error `{}` on `{}` during `{}` (member_source, recovery=`{}`)",
                self.disposition.name(),
                member_label,
                self.operation.name(),
                self.recovery_action().name(),
            ),
        }
    }
}

impl std::error::Error for ChainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            ChainCauseInput::MemberSource(source) => Some(source.as_ref()),
            ChainCauseInput::RefusalDetail(detail) => match detail.as_ref() {
                ChainRefusalDetail::ReceiptFormRefusal {
                    declaration_error: Some(err),
                    ..
                } => Some(err),
                ChainRefusalDetail::ReceiptFormRefusal {
                    declaration_error: None,
                    ..
                }
                | ChainRefusalDetail::UnselectedIdentifier { .. }
                | ChainRefusalDetail::ReplayedFailure { .. }
                | ChainRefusalDetail::LiveLeaseConflict { .. }
                | ChainRefusalDetail::KeyPayloadMismatch { .. }
                | ChainRefusalDetail::AlreadyClaimedSingleUseOutput { .. }
                | ChainRefusalDetail::AccessScopeViolation { .. }
                | ChainRefusalDetail::QuorumVerification(_) => None,
            },
        }
    }
}
