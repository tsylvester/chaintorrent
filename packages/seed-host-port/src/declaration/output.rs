//! Implementations for [`super::SeedHostInvocationEnvelope`] and [`super::SeedHostOutput`].

use super::interface::{
    MAX_ARCHIVE_HOLDING_RECORDS, MAX_EVICTED_ROOTS_PER_CALL, SeedHostCapacitySnapshot,
    SeedHostCustodyState, SeedHostDeclarationError, SeedHostInput, SeedHostInputForm,
    SeedHostInvocationEnvelope, SeedHostObjectRole, SeedHostOperationKind, SeedHostOutput,
    SeedHostOutputConstructorParams, SeedHostOutputPayload, SeedHostOutputTryNewReturn,
    SeedHostSingleUseTicket,
};
use super::tickets_and_records::extract_verified_root_scheme;

impl SeedHostInvocationEnvelope {
    /// Returns `true` on `ResumeByKey` and `false` on `Fresh`.
    #[must_use]
    pub const fn is_resume_by_key(&self) -> bool {
        match self {
            Self::Fresh(_) => false,
            Self::ResumeByKey => true,
        }
    }

    /// Borrows the fresh [`SeedHostInput`] on `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn fresh_input(&self) -> Option<&SeedHostInput> {
        match self {
            Self::Fresh(input) => Some(input),
            Self::ResumeByKey => None,
        }
    }

    /// Projects `Some(SeedHostOperationKind)` on `Fresh` or `None` on `ResumeByKey`.
    #[must_use]
    pub fn operation_kind(&self) -> Option<SeedHostOperationKind> {
        match self {
            Self::Fresh(input) => Some(input.operation_kind()),
            Self::ResumeByKey => None,
        }
    }

    /// Projects `Some(SeedHostInputForm)` on `Fresh` or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn input_form(&self) -> Option<SeedHostInputForm> {
        match self {
            Self::Fresh(input) => Some(input.input_form()),
            Self::ResumeByKey => None,
        }
    }

    /// Extracts any single-use stage ticket on `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub fn into_single_use_ticket(self) -> Option<SeedHostSingleUseTicket> {
        match self {
            Self::Fresh(input) => input.into_single_use_ticket(),
            Self::ResumeByKey => None,
        }
    }
}

impl SeedHostOutput {
    /// Validates per-operation collection bounds, finalization non-provisional state, `AuditPacket` form and verified audit status, and visible-only archive entries.
    pub fn try_new(params: SeedHostOutputConstructorParams) -> SeedHostOutputTryNewReturn {
        match &params.payload {
            SeedHostOutputPayload::CustodyPinned { .. }
            | SeedHostOutputPayload::HoldingPolicyUpdated { .. } => {}
            SeedHostOutputPayload::CustodyFinalized { holding } => {
                if holding.custody_state() == SeedHostCustodyState::Provisional {
                    return Err(SeedHostDeclarationError::FinalizedHoldingRemainsProvisional);
                }
            }
            SeedHostOutputPayload::CustodyCompensated {
                object_role,
                compensated_root,
                ..
            } => {
                let actual_role = SeedHostObjectRole::try_from_merkle_object_role(
                    compensated_root.form().role(),
                )?;
                if actual_role != *object_role {
                    return Err(SeedHostDeclarationError::ObjectRoleMismatch {
                        expected_role: *object_role,
                        actual_role,
                    });
                }
            }
            SeedHostOutputPayload::VoluntaryEvicted {
                evicted_voluntary_roots,
                ..
            } => {
                if evicted_voluntary_roots.len() > MAX_EVICTED_ROOTS_PER_CALL {
                    return Err(SeedHostDeclarationError::EvictedRootCountExceedsMaximum {
                        actual_count: evicted_voluntary_roots.len(),
                        max_count: MAX_EVICTED_ROOTS_PER_CALL,
                    });
                }
                for root in evicted_voluntary_roots {
                    let _ = SeedHostObjectRole::try_from_merkle_object_role(root.form().role())?;
                }
            }
            SeedHostOutputPayload::CustodyChallengeVerified {
                holding,
                audit_packet,
            } => {
                if !audit_packet.form().is_audit_packet() {
                    return Err(SeedHostDeclarationError::AuditPacketOutputCarriesRequestForm);
                }
                if holding.audit_status().is_none() {
                    return Err(
                        SeedHostDeclarationError::AuditStatusInconsistentWithCustodyState {
                            custody_state: holding.custody_state(),
                            has_audit_status: false,
                        },
                    );
                }
                let expected_scheme_id =
                    extract_verified_root_scheme(holding.object_root().form())?;
                if audit_packet.form().scheme_id() != expected_scheme_id {
                    return Err(SeedHostDeclarationError::CommitmentSchemeMismatch {
                        expected_scheme_id,
                        actual_scheme_id: audit_packet.form().scheme_id(),
                    });
                }
            }
            SeedHostOutputPayload::ArchiveSnapshot { holdings } => {
                if holdings.len() > MAX_ARCHIVE_HOLDING_RECORDS {
                    return Err(SeedHostDeclarationError::ArchiveRecordCountExceedsMaximum {
                        actual_count: holdings.len(),
                        max_count: MAX_ARCHIVE_HOLDING_RECORDS,
                    });
                }
                for holding in holdings {
                    if !holding.custody_state().is_visible_in_archive() {
                        return Err(SeedHostDeclarationError::HiddenHoldingInArchiveSnapshot {
                            custody_state: holding.custody_state(),
                        });
                    }
                }
            }
        }
        Ok(Self {
            payload: params.payload,
            capacity_snapshot: params.capacity_snapshot,
        })
    }

    /// Returns the stage [`SeedHostOperationKind`] corresponding to `self.payload()`.
    #[must_use]
    pub const fn operation_kind(&self) -> SeedHostOperationKind {
        match &self.payload {
            SeedHostOutputPayload::CustodyPinned { .. } => SeedHostOperationKind::PinCustody,
            SeedHostOutputPayload::CustodyFinalized { .. } => {
                SeedHostOperationKind::FinalizeCustody
            }
            SeedHostOutputPayload::CustodyCompensated { .. } => {
                SeedHostOperationKind::CompensateCustody
            }
            SeedHostOutputPayload::HoldingPolicyUpdated { .. } => {
                SeedHostOperationKind::UpdateHoldingPolicy
            }
            SeedHostOutputPayload::VoluntaryEvicted { .. } => SeedHostOperationKind::EvictVoluntary,
            SeedHostOutputPayload::CustodyChallengeVerified { .. } => {
                SeedHostOperationKind::ChallengeCustody
            }
            SeedHostOutputPayload::ArchiveSnapshot { .. } => SeedHostOperationKind::InspectArchive,
        }
    }

    /// Borrows the closed output payload.
    #[must_use]
    pub const fn payload(&self) -> &SeedHostOutputPayload {
        &self.payload
    }

    /// Borrows the post-operation capacity accounting snapshot.
    #[must_use]
    pub const fn capacity_snapshot(&self) -> &SeedHostCapacitySnapshot {
        &self.capacity_snapshot
    }
}
