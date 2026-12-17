//! Closed identifier spellings, nonzero wire codes, boundary admissions, and closed projections for [`TransportReceiptFormMismatch`], [`TransportObjectErrorScope`], and [`TransportRefusalDetail`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::MerkleRoot;
use protocol_products::swarm_locators::SwarmLocatorScope;

use crate::declaration::{TransportObjectKind, TransportOperationKind};

use super::interface::{
    InternalAdmissionReturn, TransportDisposition, TransportDispositionAdmissionReturn,
    TransportErrorDomain, TransportErrorDomainAdmissionReturn, TransportErrorValidationError,
    TransportInterruptionReason, TransportInterruptionReasonAdmissionReturn,
    TransportObjectErrorScope, TransportPieceVerificationFailureReason,
    TransportPieceVerificationFailureReasonAdmissionReturn, TransportReceiptBoundary,
    TransportReceiptBoundaryAdmissionReturn, TransportReceiptFormMismatch, TransportRefusalDetail,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: TransportErrorDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(TransportErrorValidationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: TransportErrorDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(TransportErrorValidationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_error_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant by scanning [`Self::ALL`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant by scanning [`Self::ALL`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = TransportErrorValidationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = TransportErrorValidationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl TransportErrorDomain {
    /// Complete ordered array of all ten closed [`TransportErrorDomain`] variants.
    pub const ALL: [Self; 10] = [
        Self::Domain,
        Self::Disposition,
        Self::ReceiptBoundary,
        Self::PieceVerificationFailureReason,
        Self::InterruptionReason,
        Self::UnselectedIdentifierDisposition,
        Self::LiveLeaseDisposition,
        Self::AlreadyClaimedDisposition,
        Self::ReplayedFailureDisposition,
        Self::NetworkOperationKind,
    ];

    /// Total canonical lowercase snake-case spelling for this error identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Disposition => "disposition",
            Self::ReceiptBoundary => "receipt_boundary",
            Self::PieceVerificationFailureReason => "piece_verification_failure_reason",
            Self::InterruptionReason => "interruption_reason",
            Self::UnselectedIdentifierDisposition => "unselected_identifier_disposition",
            Self::LiveLeaseDisposition => "live_lease_disposition",
            Self::AlreadyClaimedDisposition => "already_claimed_disposition",
            Self::ReplayedFailureDisposition => "replayed_failure_disposition",
            Self::NetworkOperationKind => "network_operation_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Disposition => 2_u8,
            Self::ReceiptBoundary => 3_u8,
            Self::PieceVerificationFailureReason => 4_u8,
            Self::InterruptionReason => 5_u8,
            Self::UnselectedIdentifierDisposition => 6_u8,
            Self::LiveLeaseDisposition => 7_u8,
            Self::AlreadyClaimedDisposition => 8_u8,
            Self::ReplayedFailureDisposition => 9_u8,
            Self::NetworkOperationKind => 10_u8,
        }
    }
}

impl_closed_error_identifier_admissions!(
    TransportErrorDomain,
    TransportErrorDomainAdmissionReturn,
    TransportErrorDomain::Domain
);

impl TransportDisposition {
    /// Complete ordered array of all four closed [`TransportDisposition`] variants.
    pub const ALL: [Self; 4] = [
        Self::ValueRefusal,
        Self::PreEffectFailure,
        Self::SettledPostEffectFailure,
        Self::AmbiguousInFlightFailure,
    ];

    /// Total canonical lowercase snake-case spelling for this failure disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ValueRefusal => "value_refusal",
            Self::PreEffectFailure => "pre_effect_failure",
            Self::SettledPostEffectFailure => "settled_post_effect_failure",
            Self::AmbiguousInFlightFailure => "ambiguous_in_flight_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ValueRefusal => 1_u8,
            Self::PreEffectFailure => 2_u8,
            Self::SettledPostEffectFailure => 3_u8,
            Self::AmbiguousInFlightFailure => 4_u8,
        }
    }

    /// Returns `true` when no irreversible effect entered custody and zero unauthenticated partial bytes entered storage (`SW-01`, `SW-06`).
    #[must_use]
    pub const fn preserves_resumable_pre_effect_state(self) -> bool {
        match self {
            Self::ValueRefusal | Self::PreEffectFailure => true,
            Self::SettledPostEffectFailure | Self::AmbiguousInFlightFailure => false,
        }
    }
}

impl_closed_error_identifier_admissions!(
    TransportDisposition,
    TransportDispositionAdmissionReturn,
    TransportErrorDomain::Disposition
);

impl TransportReceiptBoundary {
    /// Complete ordered array of all three closed [`TransportReceiptBoundary`] variants.
    pub const ALL: [Self; 3] = [Self::InputEnvelope, Self::InputSlot, Self::EmittedOutput];

    /// Total canonical lowercase snake-case spelling for this receipt boundary.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InputEnvelope => "input_envelope",
            Self::InputSlot => "input_slot",
            Self::EmittedOutput => "emitted_output",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InputEnvelope => 1_u8,
            Self::InputSlot => 2_u8,
            Self::EmittedOutput => 3_u8,
        }
    }
}

impl_closed_error_identifier_admissions!(
    TransportReceiptBoundary,
    TransportReceiptBoundaryAdmissionReturn,
    TransportErrorDomain::ReceiptBoundary
);

impl TransportPieceVerificationFailureReason {
    /// Complete ordered array of all four closed [`TransportPieceVerificationFailureReason`] variants.
    pub const ALL: [Self; 4] = [
        Self::StreamingMerklePathMismatch,
        Self::FinalLeafByteLengthMismatch,
        Self::PieceSpanCoverageMismatch,
        Self::ObjectRootOrExtentDisagreement,
    ];

    /// Total canonical lowercase snake-case spelling for this piece-verification failure reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StreamingMerklePathMismatch => "streaming_merkle_path_mismatch",
            Self::FinalLeafByteLengthMismatch => "final_leaf_byte_length_mismatch",
            Self::PieceSpanCoverageMismatch => "piece_span_coverage_mismatch",
            Self::ObjectRootOrExtentDisagreement => "object_root_or_extent_disagreement",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StreamingMerklePathMismatch => 1_u8,
            Self::FinalLeafByteLengthMismatch => 2_u8,
            Self::PieceSpanCoverageMismatch => 3_u8,
            Self::ObjectRootOrExtentDisagreement => 4_u8,
        }
    }
}

impl_closed_error_identifier_admissions!(
    TransportPieceVerificationFailureReason,
    TransportPieceVerificationFailureReasonAdmissionReturn,
    TransportErrorDomain::PieceVerificationFailureReason
);

impl TransportInterruptionReason {
    /// Complete ordered array of all four closed [`TransportInterruptionReason`] variants.
    pub const ALL: [Self; 4] = [
        Self::PeerDisconnected,
        Self::CallDeadlineElapsed,
        Self::TransferCancelled,
        Self::NoReachableCandidatePeers,
    ];

    /// Total canonical lowercase snake-case spelling for this transfer-interruption reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PeerDisconnected => "peer_disconnected",
            Self::CallDeadlineElapsed => "call_deadline_elapsed",
            Self::TransferCancelled => "transfer_cancelled",
            Self::NoReachableCandidatePeers => "no_reachable_candidate_peers",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PeerDisconnected => 1_u8,
            Self::CallDeadlineElapsed => 2_u8,
            Self::TransferCancelled => 3_u8,
            Self::NoReachableCandidatePeers => 4_u8,
        }
    }
}

impl_closed_error_identifier_admissions!(
    TransportInterruptionReason,
    TransportInterruptionReasonAdmissionReturn,
    TransportErrorDomain::InterruptionReason
);

impl TransportReceiptFormMismatch {
    /// Projects the [`TransportReceiptBoundary`] at which this form or relation mismatch occurred.
    #[must_use]
    pub const fn boundary(self) -> TransportReceiptBoundary {
        match self {
            Self::InputEnvelopeForm { .. } => TransportReceiptBoundary::InputEnvelope,
            Self::InputSlotCapability { .. } | Self::SlotRelation { .. } => {
                TransportReceiptBoundary::InputSlot
            }
            Self::OutputEnvelopeForm { .. } => TransportReceiptBoundary::EmittedOutput,
        }
    }

    /// Projects the [`TransportOperationKind`] implied by the expected envelope or output form descriptor, if any.
    #[must_use]
    pub const fn implied_operation_kind(self) -> Option<TransportOperationKind> {
        match self {
            Self::InputEnvelopeForm { expected_form, .. } => Some(expected_form.operation_kind()),
            Self::InputSlotCapability { .. } | Self::SlotRelation { .. } => None,
            Self::OutputEnvelopeForm { expected_form, .. } => Some(expected_form.operation_kind()),
        }
    }
}

impl TransportObjectErrorScope {
    /// Projects the [`TransportObjectKind`] of this swarm-object error scope.
    #[must_use]
    pub const fn object_kind(&self) -> TransportObjectKind {
        match self {
            Self::DeploymentCiphertext { .. } => TransportObjectKind::DeploymentCiphertext,
            Self::HeaderSidecar { .. } => TransportObjectKind::HeaderSidecar,
            Self::RootScopedCiphertext { .. } => TransportObjectKind::RootScopedCiphertext,
        }
    }

    /// Projects the [`SwarmLocatorScope`] corresponding to this swarm-object error scope.
    #[must_use]
    pub const fn locator_scope(&self) -> SwarmLocatorScope {
        match self {
            Self::DeploymentCiphertext { .. } => SwarmLocatorScope::DeploymentCiphertext,
            Self::HeaderSidecar { .. } => SwarmLocatorScope::DeploymentSidecar,
            Self::RootScopedCiphertext { .. } => SwarmLocatorScope::RootOnly,
        }
    }

    /// Copies the authenticated `bytes64` [`MerkleRoot`] of this swarm-object error scope.
    #[must_use]
    pub const fn object_root(&self) -> MerkleRoot {
        match self {
            Self::DeploymentCiphertext { object_root, .. }
            | Self::HeaderSidecar { object_root, .. }
            | Self::RootScopedCiphertext { object_root } => *object_root,
        }
    }

    /// Borrows the [`DeploymentId`] when this scope targets a deployment ciphertext or header sidecar.
    #[must_use]
    pub const fn deployment_id(&self) -> Option<&DeploymentId> {
        match self {
            Self::DeploymentCiphertext { deployment_id, .. }
            | Self::HeaderSidecar { deployment_id, .. } => Some(deployment_id),
            Self::RootScopedCiphertext { .. } => None,
        }
    }

    /// Borrows the [`ParameterSetDigest`] strictly when this scope targets an independent header sidecar.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> Option<&ParameterSetDigest> {
        match self {
            Self::HeaderSidecar {
                parameter_set_digest,
                ..
            } => Some(parameter_set_digest),
            Self::DeploymentCiphertext { .. } | Self::RootScopedCiphertext { .. } => None,
        }
    }
}

impl TransportRefusalDetail {
    /// Projects the canonical default [`TransportDisposition`] of this refusal detail.
    #[must_use]
    pub const fn default_disposition(&self) -> TransportDisposition {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::HolderScopeRefusal { .. }
            | Self::DeclarationValidation { .. }
            | Self::PieceMerkleVerificationRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::AlreadyClaimedSingleUseOutput { .. } => TransportDisposition::ValueRefusal,
            Self::ResumableTransferInterrupted { .. } | Self::LiveLeaseConflict { .. } => {
                TransportDisposition::PreEffectFailure
            }
            Self::ReplayedFailure { .. } => TransportDisposition::SettledPostEffectFailure,
        }
    }

    /// Returns whether `disposition` is admitted for this [`TransportRefusalDetail`] variant.
    #[must_use]
    pub const fn admits_disposition(&self, disposition: TransportDisposition) -> bool {
        match self {
            Self::ReceiptFormRefusal { .. }
            | Self::HolderScopeRefusal { .. }
            | Self::DeclarationValidation { .. }
            | Self::PieceMerkleVerificationRefusal { .. }
            | Self::KeyPayloadMismatch { .. } => match disposition {
                TransportDisposition::ValueRefusal => true,
                TransportDisposition::PreEffectFailure
                | TransportDisposition::SettledPostEffectFailure
                | TransportDisposition::AmbiguousInFlightFailure => false,
            },
            Self::ResumableTransferInterrupted { .. } => match disposition {
                TransportDisposition::PreEffectFailure => true,
                TransportDisposition::ValueRefusal
                | TransportDisposition::SettledPostEffectFailure
                | TransportDisposition::AmbiguousInFlightFailure => false,
            },
            Self::UnselectedIdentifier { .. } => match disposition {
                TransportDisposition::ValueRefusal | TransportDisposition::PreEffectFailure => true,
                TransportDisposition::SettledPostEffectFailure
                | TransportDisposition::AmbiguousInFlightFailure => false,
            },
            Self::LiveLeaseConflict { .. } => match disposition {
                TransportDisposition::PreEffectFailure
                | TransportDisposition::AmbiguousInFlightFailure => true,
                TransportDisposition::ValueRefusal
                | TransportDisposition::SettledPostEffectFailure => false,
            },
            Self::AlreadyClaimedSingleUseOutput { .. } | Self::ReplayedFailure { .. } => {
                match disposition {
                    TransportDisposition::ValueRefusal
                    | TransportDisposition::SettledPostEffectFailure => true,
                    TransportDisposition::PreEffectFailure
                    | TransportDisposition::AmbiguousInFlightFailure => false,
                }
            }
        }
    }

    /// Projects the [`TransportOperationKind`] implied by this refusal detail, if any.
    #[must_use]
    pub const fn implied_operation_kind(&self) -> Option<TransportOperationKind> {
        match self {
            Self::ReceiptFormRefusal { mismatch } => mismatch.implied_operation_kind(),
            Self::HolderScopeRefusal { operation_kind, .. }
            | Self::ResumableTransferInterrupted { operation_kind, .. } => Some(*operation_kind),
            Self::DeclarationValidation { .. }
            | Self::PieceMerkleVerificationRefusal { .. }
            | Self::UnselectedIdentifier { .. }
            | Self::ReplayedFailure { .. }
            | Self::LiveLeaseConflict { .. }
            | Self::KeyPayloadMismatch { .. }
            | Self::AlreadyClaimedSingleUseOutput { .. } => None,
        }
    }

    /// Projects the [`StageIdempotencyKey`] implied by this refusal detail, if any.
    #[must_use]
    pub const fn implied_idempotency_key(&self) -> Option<StageIdempotencyKey> {
        match self {
            Self::ReplayedFailure {
                idempotency_key, ..
            }
            | Self::LiveLeaseConflict {
                idempotency_key, ..
            }
            | Self::KeyPayloadMismatch {
                idempotency_key, ..
            }
            | Self::AlreadyClaimedSingleUseOutput { idempotency_key } => Some(*idempotency_key),
            Self::ReceiptFormRefusal { .. }
            | Self::HolderScopeRefusal { .. }
            | Self::DeclarationValidation { .. }
            | Self::PieceMerkleVerificationRefusal { .. }
            | Self::ResumableTransferInterrupted { .. }
            | Self::UnselectedIdentifier { .. } => None,
        }
    }
}
