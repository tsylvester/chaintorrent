//! Closed identifier spellings, nonzero wire codes, boundary admissions, and [`TransportProvenanceToken`] validation for [`super`].

use super::interface::{
    InternalAcceptanceAdmissionReturn, MIN_PROVENANCE_LINEAGE_ID, TransportAcceptanceDomain,
    TransportAcceptanceDomainAdmissionReturn, TransportCompositionRefusal,
    TransportPieceCoverageMode, TransportPieceCoverageModeAdmissionReturn,
    TransportProvenanceToken, TransportProvenanceTokenConstructorParams,
    TransportProvenanceTokenTryNewReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: TransportAcceptanceDomain,
    candidate: &str,
) -> InternalAcceptanceAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(TransportCompositionRefusal::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: TransportAcceptanceDomain,
    wire_code: u8,
) -> InternalAcceptanceAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(TransportCompositionRefusal::UnknownWireCode { domain, wire_code })
}

impl TransportAcceptanceDomain {
    /// Complete ordered array of all two closed [`TransportAcceptanceDomain`] variants.
    pub const ALL: [Self; 2] = [Self::Domain, Self::PieceCoverageMode];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::PieceCoverageMode => "piece_coverage_mode",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::PieceCoverageMode => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`TransportAcceptanceDomain`] variant by scanning [`Self::ALL`].
    pub fn try_from_name(name: &str) -> TransportAcceptanceDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`TransportAcceptanceDomain`] variant by scanning [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> TransportAcceptanceDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for TransportAcceptanceDomain {
    type Error = TransportCompositionRefusal;

    fn try_from(value: &str) -> TransportAcceptanceDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for TransportAcceptanceDomain {
    type Error = TransportCompositionRefusal;

    fn try_from(value: u8) -> TransportAcceptanceDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TransportPieceCoverageMode {
    /// Complete ordered array of all two closed [`TransportPieceCoverageMode`] variants.
    pub const ALL: [Self; 2] = [Self::CompleteObjectExtent, Self::IncrementalPieceWindow];

    /// Total canonical lowercase snake-case spelling for this piece-coverage mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CompleteObjectExtent => "complete_object_extent",
            Self::IncrementalPieceWindow => "incremental_piece_window",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CompleteObjectExtent => 1_u8,
            Self::IncrementalPieceWindow => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`TransportPieceCoverageMode`] variant by scanning [`Self::ALL`].
    pub fn try_from_name(name: &str) -> TransportPieceCoverageModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            TransportAcceptanceDomain::PieceCoverageMode,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`TransportPieceCoverageMode`] variant by scanning [`Self::ALL`].
    pub fn try_from_wire_code(wire_code: u8) -> TransportPieceCoverageModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            TransportAcceptanceDomain::PieceCoverageMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for TransportPieceCoverageMode {
    type Error = TransportCompositionRefusal;

    fn try_from(value: &str) -> TransportPieceCoverageModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for TransportPieceCoverageMode {
    type Error = TransportCompositionRefusal;

    fn try_from(value: u8) -> TransportPieceCoverageModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl TransportProvenanceToken {
    /// Validates `params.lineage_id >= MIN_PROVENANCE_LINEAGE_ID` (`1_u64`) and constructs [`TransportProvenanceToken`].
    pub const fn try_new(
        params: TransportProvenanceTokenConstructorParams,
    ) -> TransportProvenanceTokenTryNewReturn {
        if params.lineage_id < MIN_PROVENANCE_LINEAGE_ID {
            return Err(TransportCompositionRefusal::ZeroProvenanceLineageId);
        }
        Ok(Self {
            lineage_id: params.lineage_id,
        })
    }

    /// Reads the validated nonzero upstream producer lineage identifier (`>= MIN_PROVENANCE_LINEAGE_ID`).
    #[must_use]
    pub const fn lineage_id(self) -> u64 {
        self.lineage_id
    }
}
