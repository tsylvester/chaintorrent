//! Closed-set `ALL`, `name`, `failure_disposition`, and secret-free `Display` / `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::error::AtRestCipherDisposition;

use super::interface::{
    AtRestPortContractCheck, AtRestPortContractError, AtRestSubstituteCiphertextLifecycle,
    AtRestSubstituteConstructionError, AtRestSubstituteKeySlotState, AtRestSubstituteMemberError,
    AtRestSubstituteServiceState,
};

impl AtRestSubstituteServiceState {
    /// Complete ordered array of all six closed [`AtRestSubstituteServiceState`] variants in ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::Operational,
        Self::EntropyUnavailable,
        Self::KeySlotBackendOffline,
        Self::PreEffectDeadlineElapsed,
        Self::AmbiguousInFlightInterruption,
        Self::SettledPostEffectFault,
    ];

    /// Total canonical lowercase snake-case spelling for this substitute service state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Operational => "operational",
            Self::EntropyUnavailable => "entropy_unavailable",
            Self::KeySlotBackendOffline => "key_slot_backend_offline",
            Self::PreEffectDeadlineElapsed => "pre_effect_deadline_elapsed",
            Self::AmbiguousInFlightInterruption => "ambiguous_in_flight_interruption",
            Self::SettledPostEffectFault => "settled_post_effect_fault",
        }
    }

    /// Maps each outer-edge fault state to its concrete-independent [`AtRestCipherDisposition`], or `None` when `Operational`.
    #[must_use]
    pub const fn failure_disposition(self) -> Option<AtRestCipherDisposition> {
        match self {
            Self::Operational => None,
            Self::EntropyUnavailable
            | Self::KeySlotBackendOffline
            | Self::PreEffectDeadlineElapsed => Some(AtRestCipherDisposition::PreEffectFailure),
            Self::AmbiguousInFlightInterruption => {
                Some(AtRestCipherDisposition::AmbiguousInFlightFailure)
            }
            Self::SettledPostEffectFault => Some(AtRestCipherDisposition::SettledPostEffectFailure),
        }
    }
}

impl AtRestSubstituteCiphertextLifecycle {
    /// Total canonical lowercase snake-case spelling for this ciphertext lifecycle state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LiveMultiEntry => "live_multi_entry",
            Self::PendingSingleClaim => "pending_single_claim",
            Self::ClaimedAndScrubbed => "claimed_and_scrubbed",
            Self::ErasedForLifecycle { .. } => "erased_for_lifecycle",
        }
    }
}

impl AtRestSubstituteKeySlotState {
    /// Total canonical lowercase snake-case spelling for this per-seal key-slot state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyMaterialActive => "key_material_active",
            Self::PairwiseCallerBound => "pairwise_caller_bound",
            Self::ZeroizedAndRetired { .. } => "zeroized_and_retired",
        }
    }
}

impl AtRestPortContractCheck {
    /// Complete ordered array of all seven closed [`AtRestPortContractCheck`] suites in ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::ProducerAndConsumerConformance,
        Self::FreshNonceDistinctness,
        Self::AssociatedDataAndTagAuthentication,
        Self::SingleUseClaimOnceLifecycle,
        Self::MultiUseKeyringAndPairwiseOpen,
        Self::IdempotentEraseAndPostEraseRefusal,
        Self::DirectPortGuardAndResumeRejection,
    ];

    /// Total canonical lowercase snake-case spelling for this port-contract check suite.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerConformance => "producer_and_consumer_conformance",
            Self::FreshNonceDistinctness => "fresh_nonce_distinctness",
            Self::AssociatedDataAndTagAuthentication => "associated_data_and_tag_authentication",
            Self::SingleUseClaimOnceLifecycle => "single_use_claim_once_lifecycle",
            Self::MultiUseKeyringAndPairwiseOpen => "multi_use_keyring_and_pairwise_open",
            Self::IdempotentEraseAndPostEraseRefusal => "idempotent_erase_and_post_erase_refusal",
            Self::DirectPortGuardAndResumeRejection => "direct_port_guard_and_resume_rejection",
        }
    }
}

impl Display for AtRestSubstituteConstructionError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroDeterministicSeed => {
                write!(
                    f,
                    "at-rest cipher substitute deterministic_seed must be non-zero"
                )
            }
            Self::EmptyCiphertextCapacity => {
                write!(
                    f,
                    "at-rest cipher substitute max_tracked_ciphertexts must be >= 1"
                )
            }
            Self::CapacityExceedsCeiling { requested, ceiling } => write!(
                f,
                "at-rest cipher substitute capacity {requested} exceeds ceiling {ceiling}"
            ),
            Self::SecretWrapper(err) => Display::fmt(err, f),
        }
    }
}

impl Error for AtRestSubstituteConstructionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::ZeroDeterministicSeed
            | Self::EmptyCiphertextCapacity
            | Self::CapacityExceedsCeiling { .. } => None,
        }
    }
}

impl Display for AtRestSubstituteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(err) => Display::fmt(err, f),
            Self::OuterEdgeState { state } => write!(
                f,
                "at-rest cipher substitute outer-edge state refused call: {}",
                state.name()
            ),
            Self::StateLockPoisoned => {
                write!(
                    f,
                    "at-rest cipher substitute custody-ledger lock is poisoned"
                )
            }
            Self::UnsupportedResumeEnvelope { operation } => write!(
                f,
                "at-rest cipher substitute does not support resume_by_key for operation {}",
                operation.name()
            ),
            Self::PlaintextExceedsMemberCeiling {
                actual_bytes,
                declared_max_bytes,
            } => write!(
                f,
                "at-rest cipher substitute staged plaintext {actual_bytes}B exceeds declared ceiling {declared_max_bytes}B"
            ),
            Self::TrackedCapacityExhausted {
                max_tracked_ciphertexts,
            } => write!(
                f,
                "at-rest cipher substitute tracked ciphertext capacity {max_tracked_ciphertexts} exhausted"
            ),
            Self::NonceSequenceOverflow => {
                write!(
                    f,
                    "at-rest cipher substitute sealed_nonce_counter overflowed"
                )
            }
            Self::AssociatedDataMismatch { operation } => write!(
                f,
                "at-rest cipher substitute associated-data commitment mismatch during {}",
                operation.name()
            ),
            Self::UntrackedOrTamperedCiphertext { operation } => write!(
                f,
                "at-rest cipher substitute rejected untracked, tampered, or wrong-key ciphertext during {}",
                operation.name()
            ),
            Self::CiphertextAlreadyErased { erasure_reason } => write!(
                f,
                "at-rest cipher substitute ciphertext or key slot already erased ({})",
                erasure_reason.name()
            ),
        }
    }
}

impl Error for AtRestSubstituteMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::OuterEdgeState { .. }
            | Self::StateLockPoisoned
            | Self::UnsupportedResumeEnvelope { .. }
            | Self::PlaintextExceedsMemberCeiling { .. }
            | Self::TrackedCapacityExhausted { .. }
            | Self::NonceSequenceOverflow
            | Self::AssociatedDataMismatch { .. }
            | Self::UntrackedOrTamperedCiphertext { .. }
            | Self::CiphertextAlreadyErased { .. } => None,
        }
    }
}

impl Display for AtRestPortContractError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCaseCount => {
                write!(
                    f,
                    "at-rest cipher port contract requires cases_per_form >= 1"
                )
            }
            Self::DeclarationIdentifierMismatch {
                expected_identifier,
                declaration_identifier,
            } => write!(
                f,
                "at-rest cipher port contract expected member {} but declaration carried {}",
                expected_identifier.name(),
                declaration_identifier.name()
            ),
            Self::Declaration(err) => Display::fmt(err, f),
            Self::Composition(err) => Display::fmt(err, f),
            Self::ProducerContract(err) => Display::fmt(err, f),
            Self::ConsumerVerification(err) => Display::fmt(err, f),
            Self::UnboundPortMember { identifier } => write!(
                f,
                "at-rest cipher port contract target member {} is not bound in call_deps",
                identifier.name()
            ),
            Self::UnexpectedCallFailure { check, source } => write!(
                f,
                "at-rest cipher port contract check {} encountered unexpected failure: {source}",
                check.name()
            ),
            Self::ViolationDetected { check, operation } => write!(
                f,
                "at-rest cipher port contract check {} detected invariant violation during {}",
                check.name(),
                operation.name()
            ),
            Self::CounterOverflow => {
                write!(
                    f,
                    "at-rest cipher port contract verification counter overflowed"
                )
            }
        }
    }
}

impl Error for AtRestPortContractError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(err) => Some(err),
            Self::Composition(err) => Some(err),
            Self::ProducerContract(err) => Some(err),
            Self::ConsumerVerification(err) => Some(err),
            Self::UnexpectedCallFailure { source, .. } => Some(source.as_ref()),
            Self::InvalidCaseCount
            | Self::DeclarationIdentifierMismatch { .. }
            | Self::UnboundPortMember { .. }
            | Self::ViolationDetected { .. }
            | Self::CounterOverflow => None,
        }
    }
}
