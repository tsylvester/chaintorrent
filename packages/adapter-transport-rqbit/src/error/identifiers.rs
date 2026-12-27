//! Closed error identifier projections, boundary text/wire-code admissions, verification-defect
//! port-reason projection, and [`RqbitEngineDiagnosticSummary`] implementation for [`super`].

use transport_port::error::TransportPieceVerificationFailureReason;

use super::interface::{
    MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES, RqbitEngineDiagnosticSummary,
    RqbitEngineDiagnosticSummaryParams, RqbitEngineDiagnosticSummaryTryNewReturn,
    RqbitEngineFaultKind, RqbitEngineFaultKindAdmissionReturn, RqbitErrorDomain,
    RqbitErrorDomainAdmissionReturn, RqbitFailureCategory, RqbitFailureCategoryAdmissionReturn,
    RqbitRecoveryAction, RqbitRecoveryActionAdmissionReturn, RqbitTransportErrorValidationError,
    RqbitVerificationDefectKind, RqbitVerificationDefectKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: RqbitErrorDomain,
    name: &str,
) -> Result<T, RqbitTransportErrorValidationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(RqbitTransportErrorValidationError::UnrecognizedName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: RqbitErrorDomain,
    wire_code: u8,
) -> Result<T, RqbitTransportErrorValidationError> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(RqbitTransportErrorValidationError::InvalidWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier_try_from {
    ($ty:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = RqbitTransportErrorValidationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = RqbitTransportErrorValidationError;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl RqbitErrorDomain {
    /// All closed [`RqbitErrorDomain`] variants in declaration and strictly ascending wire-code
    /// order.
    pub const ALL: &'static [Self] = &[
        Self::Domain,
        Self::Category,
        Self::Recovery,
        Self::EngineFault,
        Self::VerificationDefect,
    ];

    /// Canonical lowercase snake-case spelling of this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Category => "category",
            Self::Recovery => "recovery",
            Self::EngineFault => "engine_fault",
            Self::VerificationDefect => "verification_defect",
        }
    }

    /// Distinct nonzero `u8` wire code for this identifier domain (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Category => 2_u8,
            Self::Recovery => 3_u8,
            Self::EngineFault => 4_u8,
            Self::VerificationDefect => 5_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitErrorDomain`].
    pub fn try_from_name(name: &str) -> RqbitErrorDomainAdmissionReturn {
        admit_by_name(Self::ALL, Self::name, RqbitErrorDomain::Domain, name)
    }

    /// Admits a nonzero `u8` wire code into [`RqbitErrorDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitErrorDomainAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitErrorDomain::Domain,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitErrorDomain);

impl RqbitFailureCategory {
    /// All closed [`RqbitFailureCategory`] variants in declaration and strictly ascending
    /// wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::DeclarationRefusal,
        Self::HashingFailure,
        Self::ClockFault,
        Self::MerkleVerification,
        Self::EngineOperation,
        Self::TransferInterruption,
    ];

    /// Canonical lowercase snake-case spelling of this failure category.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclarationRefusal => "declaration_refusal",
            Self::HashingFailure => "hashing_failure",
            Self::ClockFault => "clock_fault",
            Self::MerkleVerification => "merkle_verification",
            Self::EngineOperation => "engine_operation",
            Self::TransferInterruption => "transfer_interruption",
        }
    }

    /// Distinct nonzero `u8` wire code for this failure category (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeclarationRefusal => 1_u8,
            Self::HashingFailure => 2_u8,
            Self::ClockFault => 3_u8,
            Self::MerkleVerification => 4_u8,
            Self::EngineOperation => 5_u8,
            Self::TransferInterruption => 6_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitFailureCategory`].
    pub fn try_from_name(name: &str) -> RqbitFailureCategoryAdmissionReturn {
        admit_by_name(Self::ALL, Self::name, RqbitErrorDomain::Category, name)
    }

    /// Admits a nonzero `u8` wire code into [`RqbitFailureCategory`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitFailureCategoryAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitErrorDomain::Category,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitFailureCategory);

impl RqbitRecoveryAction {
    /// All closed [`RqbitRecoveryAction`] variants in declaration and strictly ascending
    /// wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::ReconcileDeclaration,
        Self::ResumeMissingWindow,
        Self::RefreshPeerCandidates,
        Self::DiscardUnverifiedPiece,
        Self::InspectClockService,
        Self::RestartTransportSession,
    ];

    /// Canonical lowercase snake-case spelling of this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReconcileDeclaration => "reconcile_declaration",
            Self::ResumeMissingWindow => "resume_missing_window",
            Self::RefreshPeerCandidates => "refresh_peer_candidates",
            Self::DiscardUnverifiedPiece => "discard_unverified_piece",
            Self::InspectClockService => "inspect_clock_service",
            Self::RestartTransportSession => "restart_transport_session",
        }
    }

    /// Distinct nonzero `u8` wire code for this recovery action (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReconcileDeclaration => 1_u8,
            Self::ResumeMissingWindow => 2_u8,
            Self::RefreshPeerCandidates => 3_u8,
            Self::DiscardUnverifiedPiece => 4_u8,
            Self::InspectClockService => 5_u8,
            Self::RestartTransportSession => 6_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitRecoveryAction`].
    pub fn try_from_name(name: &str) -> RqbitRecoveryActionAdmissionReturn {
        admit_by_name(Self::ALL, Self::name, RqbitErrorDomain::Recovery, name)
    }

    /// Admits a nonzero `u8` wire code into [`RqbitRecoveryAction`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitRecoveryActionAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitErrorDomain::Recovery,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitRecoveryAction);

impl RqbitEngineFaultKind {
    /// All closed [`RqbitEngineFaultKind`] variants in declaration and strictly ascending
    /// wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::SessionUnavailable,
        Self::BindPortRefused,
        Self::TorrentMetadataInvalid,
        Self::PeerEncryptionRequired,
        Self::StorageIoBlocked,
        Self::RuntimeTrapContained,
    ];

    /// Canonical lowercase snake-case spelling of this private engine fault kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SessionUnavailable => "session_unavailable",
            Self::BindPortRefused => "bind_port_refused",
            Self::TorrentMetadataInvalid => "torrent_metadata_invalid",
            Self::PeerEncryptionRequired => "peer_encryption_required",
            Self::StorageIoBlocked => "storage_io_blocked",
            Self::RuntimeTrapContained => "runtime_trap_contained",
        }
    }

    /// Distinct nonzero `u8` wire code for this private engine fault kind (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SessionUnavailable => 1_u8,
            Self::BindPortRefused => 2_u8,
            Self::TorrentMetadataInvalid => 3_u8,
            Self::PeerEncryptionRequired => 4_u8,
            Self::StorageIoBlocked => 5_u8,
            Self::RuntimeTrapContained => 6_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitEngineFaultKind`].
    pub fn try_from_name(name: &str) -> RqbitEngineFaultKindAdmissionReturn {
        admit_by_name(Self::ALL, Self::name, RqbitErrorDomain::EngineFault, name)
    }

    /// Admits a nonzero `u8` wire code into [`RqbitEngineFaultKind`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitEngineFaultKindAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitErrorDomain::EngineFault,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitEngineFaultKind);

impl RqbitVerificationDefectKind {
    /// All closed [`RqbitVerificationDefectKind`] variants in declaration and strictly ascending
    /// wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::MerkleProofMismatch,
        Self::EmptyLeafLengthInvalid,
        Self::PieceSpanDivergence,
        Self::OutboardHeaderDisagreement,
        Self::SchemeAlignmentBroken,
    ];

    /// Canonical lowercase snake-case spelling of this verification defect kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MerkleProofMismatch => "merkle_proof_mismatch",
            Self::EmptyLeafLengthInvalid => "empty_leaf_length_invalid",
            Self::PieceSpanDivergence => "piece_span_divergence",
            Self::OutboardHeaderDisagreement => "outboard_header_disagreement",
            Self::SchemeAlignmentBroken => "scheme_alignment_broken",
        }
    }

    /// Distinct nonzero `u8` wire code for this verification defect kind (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MerkleProofMismatch => 1_u8,
            Self::EmptyLeafLengthInvalid => 2_u8,
            Self::PieceSpanDivergence => 3_u8,
            Self::OutboardHeaderDisagreement => 4_u8,
            Self::SchemeAlignmentBroken => 5_u8,
        }
    }

    /// Projects this adapter verification defect onto [`TransportPieceVerificationFailureReason`].
    #[must_use]
    pub const fn into_port_reason(self) -> TransportPieceVerificationFailureReason {
        match self {
            Self::MerkleProofMismatch => {
                TransportPieceVerificationFailureReason::StreamingMerklePathMismatch
            }
            Self::EmptyLeafLengthInvalid => {
                TransportPieceVerificationFailureReason::FinalLeafByteLengthMismatch
            }
            Self::PieceSpanDivergence => {
                TransportPieceVerificationFailureReason::PieceSpanCoverageMismatch
            }
            Self::OutboardHeaderDisagreement | Self::SchemeAlignmentBroken => {
                TransportPieceVerificationFailureReason::ObjectRootOrExtentDisagreement
            }
        }
    }

    /// Admits a canonical spelling into [`RqbitVerificationDefectKind`].
    pub fn try_from_name(name: &str) -> RqbitVerificationDefectKindAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitErrorDomain::VerificationDefect,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`RqbitVerificationDefectKind`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitVerificationDefectKindAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitErrorDomain::VerificationDefect,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitVerificationDefectKind);

impl RqbitEngineDiagnosticSummary {
    /// Admits a trimmed non-empty diagnostic summary bounded to
    /// `1..=MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES` UTF-8 bytes.
    pub fn try_new(
        params: RqbitEngineDiagnosticSummaryParams<'_>,
    ) -> RqbitEngineDiagnosticSummaryTryNewReturn {
        let trimmed = params.raw_summary.trim();
        if trimmed.is_empty() {
            return Err(RqbitTransportErrorValidationError::BlankEngineMessage);
        }
        let actual_bytes = trimmed.len();
        if actual_bytes > MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES {
            return Err(RqbitTransportErrorValidationError::OversizedDiagnostic {
                max_bytes: MAX_ENGINE_DIAGNOSTIC_SUMMARY_BYTES,
                actual_bytes,
            });
        }
        Ok(Self {
            summary: trimmed.to_owned(),
        })
    }

    /// Infallibly constructs a bounded summary from a closed [`RqbitEngineFaultKind`].
    #[must_use]
    pub fn from_static_fault(fault: RqbitEngineFaultKind) -> Self {
        Self {
            summary: fault.name().to_owned(),
        }
    }

    /// Borrows the trimmed bounded diagnostic summary text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.summary.as_str()
    }
}
