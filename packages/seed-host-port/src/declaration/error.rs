//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::SeedHostDeclarationError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::SeedHostDeclarationError;

impl Display for SeedHostDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(err) => write!(f, "{err}"),
            Self::SingleUseWrapper(err) => write!(f, "{err}"),
            Self::IdempotencyPrimitive(err) => write!(f, "{err}"),
            Self::DeploymentIdentity(err) => write!(f, "{err}"),
            Self::PieceGeometry(err) => write!(f, "{err}"),
            Self::MerkleCommitment(err) => write!(f, "{err}"),
            Self::SwarmLocators(err) => write!(f, "{err}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unknown seed-host {} identifier spelling {:?}",
                domain.name(),
                unrecognized_name
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unknown seed-host {} wire code {wire_code}",
                domain.name()
            ),
            Self::ForbiddenMerkleObjectRole { role } => write!(
                f,
                "Merkle object role {} is excluded from the ciphertext seed-host store",
                role.name()
            ),
            Self::UnboundedQuotaCarriesByteLimit {
                unexpected_max_bytes,
            } => write!(
                f,
                "unbounded capacity quota must not carry byte ceiling {unexpected_max_bytes}"
            ),
            Self::BoundedQuotaMissingOrZeroByteLimit => {
                write!(f, "bounded_bytes capacity quota requires max_bytes >= 1")
            }
            Self::CapacityByteArithmeticOverflow {
                current_total_bytes,
                additional_bytes,
            } => write!(
                f,
                "capacity byte addition overflowed u64 ({current_total_bytes} + {additional_bytes})"
            ),
            Self::EmptyAdmittedOperations => {
                write!(
                    f,
                    "authority scope requires at least one admitted operation"
                )
            }
            Self::EmptyAdmittedObjectRoles => write!(
                f,
                "authority scope requires at least one admitted object role"
            ),
            Self::EmptyAdmittedCommitmentSchemes => write!(
                f,
                "authority scope requires at least one admitted commitment scheme"
            ),
            Self::CustodyMutationRequiresAdmittedHoldingKind => write!(
                f,
                "authority scope admitting custody mutations requires at least one holding kind"
            ),
            Self::VoluntaryEvictionRequiresVoluntaryHoldingAuthority => write!(
                f,
                "authority scope admitting evict_voluntary requires voluntary holding authority"
            ),
            Self::EmptyAdmittedFinalityModes => write!(
                f,
                "finality declaration requires at least one admitted custody finality mode"
            ),
            Self::RefusalAfterOwnEffectRequiresPostAdmissionRefusalFlag => write!(
                f,
                "can_refuse_after_own_effect requires can_refuse_after_admission to be true"
            ),
            Self::RefusalAfterOwnEffectRequiresCompensableFinality => write!(
                f,
                "can_refuse_after_own_effect requires compensable finality mode"
            ),
            Self::EmptyAcceptedMerkleCodecs => write!(
                f,
                "seed-host declaration requires at least one accepted Merkle codec"
            ),
            Self::EmptyAcceptedSwarmCodecs => write!(
                f,
                "seed-host declaration requires at least one accepted swarm codec"
            ),
            Self::EmptyAcceptedLocatorKinds => write!(
                f,
                "seed-host declaration requires at least one accepted swarm locator kind"
            ),
            Self::CiphertextPinRequiresAcceptedPieceGeometryForms => write!(
                f,
                "ciphertext pin_custody authority requires at least one accepted piece geometry form"
            ),
            Self::DelegatedMemberRequiresCustodyChallenge { member_id } => write!(
                f,
                "delegated seed-host member {} requires random streaming Merkle custody challenges",
                member_id.name()
            ),
            Self::MissingObjectRoleForOperation { operation } => write!(
                f,
                "operation {} requires an explicit object_role",
                operation.name()
            ),
            Self::MissingHoldingKindForOperation { operation } => write!(
                f,
                "operation {} requires an explicit holding_kind",
                operation.name()
            ),
            Self::UnexpectedHoldingKindForOperation { operation } => {
                write!(f, "operation {} forbids holding_kind", operation.name())
            }
            Self::ObligatedHoldingEvictionForbidden => {
                write!(f, "evict_voluntary forbids targeting obligated holdings")
            }
            Self::MissingFinalityForIrreversibleOperation { operation } => write!(
                f,
                "irreversible operation {} requires requested_finality",
                operation.name()
            ),
            Self::SagaSettlementRequiresResumableFinality { operation } => write!(
                f,
                "saga settlement step {} requires resumable finality",
                operation.name()
            ),
            Self::UnexpectedFinalityForReadOnlyOperation { operation } => write!(
                f,
                "read-only operation {} forbids requested_finality",
                operation.name()
            ),
            Self::UnexpectedCrashRepetitionForReadOnlyOperation { operation } => write!(
                f,
                "read-only operation {} forbids admits_crash_repetition",
                operation.name()
            ),
            Self::ChallengeRequestSlotCarriesAuditPacketForm => write!(
                f,
                "challenge_request input slot forbids audit_packet challenge descriptors"
            ),
            Self::AuditPacketOutputCarriesRequestForm => write!(
                f,
                "emitted_audit_packet output slot requires audit_packet challenge descriptors"
            ),
            Self::ConflictingDeploymentIdAndSingleUseAllocationSlots => write!(
                f,
                "deployment_id slot and single-use deployment_id allocation ticket are mutually exclusive"
            ),
            Self::MissingRequiredInputSlot { operation, slot } => write!(
                f,
                "operation {} requires input slot {}",
                operation.name(),
                slot.name()
            ),
            Self::UnexpectedInputSlotForOperation { operation, slot } => write!(
                f,
                "operation {} forbids input slot {}",
                operation.name(),
                slot.name()
            ),
            Self::ObjectRoleMismatch {
                expected_role,
                actual_role,
            } => write!(
                f,
                "object role mismatch: expected {}, got {}",
                expected_role.name(),
                actual_role.name()
            ),
            Self::CommitmentSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id,
            } => write!(
                f,
                "commitment scheme mismatch: expected {}, got {}",
                expected_scheme_id.name(),
                actual_scheme_id.name()
            ),
            Self::MerkleCodecMismatch {
                expected_codec,
                actual_codec,
            } => write!(
                f,
                "Merkle codec mismatch: expected {}, got {}",
                expected_codec.name(),
                actual_codec.name()
            ),
            Self::SwarmCodecMismatch {
                expected_codec,
                actual_codec,
            } => write!(
                f,
                "swarm codec mismatch: expected {}, got {}",
                expected_codec.name(),
                actual_codec.name()
            ),
            Self::LocatorScopeMismatch {
                expected_scope,
                actual_scope,
            } => write!(
                f,
                "swarm locator scope mismatch: expected {}, got {}",
                expected_scope.name(),
                actual_scope.name()
            ),
            Self::InvalidOutputFormInheritance => write!(
                f,
                "output form inherited_slots contains duplicate or unpopulated output slots"
            ),
            Self::ProvisionalFlagFinalityMismatch {
                operation,
                effective_finality,
                provisional_on_return,
            } => {
                let finality_name = effective_finality.map_or("none", |mode| mode.name());
                write!(
                    f,
                    "provisional_on_return={provisional_on_return} inconsistent with operation {} and finality {finality_name}",
                    operation.name()
                )
            }
            Self::SecretSingleUseTicketForbidden => {
                write!(
                    f,
                    "secret-backed single-use wrappers are forbidden on seed-host tickets"
                )
            }
            Self::UnsupportedSingleUseTicketMaterial { material_kind } => write!(
                f,
                "unsupported public single-use ticket material kind {}",
                material_kind.name()
            ),
            Self::UnsupportedSingleUseCommitMode { mode } => write!(
                f,
                "unsupported single-use commit mode {} on seed-host stage ticket",
                mode.name()
            ),
            Self::ZeroDeduplicationIdentity => write!(
                f,
                "seed-host 64-byte external deduplication identity must not be all zeros"
            ),
            Self::MissingOutboardAndVerifiedSlices => write!(
                f,
                "pin_custody requires an outboard product or at least one verified slice product"
            ),
            Self::VerifiedSliceCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "verified slice count {actual_count} exceeds maximum {max_count}"
            ),
            Self::LocatorCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "swarm locator count {actual_count} exceeds maximum {max_count}"
            ),
            Self::EvictedRootCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "evicted voluntary root count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ArchiveRecordCountExceedsMaximum {
                actual_count,
                max_count,
            } => write!(
                f,
                "archive holding record count {actual_count} exceeds maximum {max_count}"
            ),
            Self::CiphertextGeometryTotalBytesMismatch {
                geometry_total_bytes,
                merkle_total_bytes,
            } => write!(
                f,
                "piece geometry total_bytes {geometry_total_bytes} disagrees with Merkle total_byte_length {merkle_total_bytes}"
            ),
            Self::AuditStatusInconsistentWithCustodyState {
                custody_state,
                has_audit_status,
            } => write!(
                f,
                "custody state {} inconsistent with has_audit_status={has_audit_status}",
                custody_state.name()
            ),
            Self::TotalHeldBytesMismatch {
                obligated_bytes,
                voluntary_bytes,
                declared_total_bytes,
            } => write!(
                f,
                "obligated_bytes ({obligated_bytes}) + voluntary_bytes ({voluntary_bytes}) != total_held_bytes ({declared_total_bytes})"
            ),
            Self::InvalidSettlementOperation { operation } => write!(
                f,
                "settlement request requires finalize_custody or compensate_custody, got {}",
                operation.name()
            ),
            Self::FinalizedHoldingRemainsProvisional => {
                write!(
                    f,
                    "custody_finalized output cannot remain in provisional state"
                )
            }
            Self::HiddenHoldingInArchiveSnapshot { custody_state } => write!(
                f,
                "archive snapshot forbids hidden custody state {}",
                custody_state.name()
            ),
        }
    }
}

impl Error for SeedHostDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(err) => Some(err),
            Self::SingleUseWrapper(err) => Some(err),
            Self::IdempotencyPrimitive(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::PieceGeometry(err) => Some(err),
            Self::MerkleCommitment(err) => Some(err),
            Self::SwarmLocators(err) => Some(err),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::ForbiddenMerkleObjectRole { .. }
            | Self::UnboundedQuotaCarriesByteLimit { .. }
            | Self::BoundedQuotaMissingOrZeroByteLimit
            | Self::CapacityByteArithmeticOverflow { .. }
            | Self::EmptyAdmittedOperations
            | Self::EmptyAdmittedObjectRoles
            | Self::EmptyAdmittedCommitmentSchemes
            | Self::CustodyMutationRequiresAdmittedHoldingKind
            | Self::VoluntaryEvictionRequiresVoluntaryHoldingAuthority
            | Self::EmptyAdmittedFinalityModes
            | Self::RefusalAfterOwnEffectRequiresPostAdmissionRefusalFlag
            | Self::RefusalAfterOwnEffectRequiresCompensableFinality
            | Self::EmptyAcceptedMerkleCodecs
            | Self::EmptyAcceptedSwarmCodecs
            | Self::EmptyAcceptedLocatorKinds
            | Self::CiphertextPinRequiresAcceptedPieceGeometryForms
            | Self::DelegatedMemberRequiresCustodyChallenge { .. }
            | Self::MissingObjectRoleForOperation { .. }
            | Self::MissingHoldingKindForOperation { .. }
            | Self::UnexpectedHoldingKindForOperation { .. }
            | Self::ObligatedHoldingEvictionForbidden
            | Self::MissingFinalityForIrreversibleOperation { .. }
            | Self::SagaSettlementRequiresResumableFinality { .. }
            | Self::UnexpectedFinalityForReadOnlyOperation { .. }
            | Self::UnexpectedCrashRepetitionForReadOnlyOperation { .. }
            | Self::ChallengeRequestSlotCarriesAuditPacketForm
            | Self::AuditPacketOutputCarriesRequestForm
            | Self::ConflictingDeploymentIdAndSingleUseAllocationSlots
            | Self::MissingRequiredInputSlot { .. }
            | Self::UnexpectedInputSlotForOperation { .. }
            | Self::ObjectRoleMismatch { .. }
            | Self::CommitmentSchemeMismatch { .. }
            | Self::MerkleCodecMismatch { .. }
            | Self::SwarmCodecMismatch { .. }
            | Self::LocatorScopeMismatch { .. }
            | Self::InvalidOutputFormInheritance
            | Self::ProvisionalFlagFinalityMismatch { .. }
            | Self::SecretSingleUseTicketForbidden
            | Self::UnsupportedSingleUseTicketMaterial { .. }
            | Self::UnsupportedSingleUseCommitMode { .. }
            | Self::ZeroDeduplicationIdentity
            | Self::MissingOutboardAndVerifiedSlices
            | Self::VerifiedSliceCountExceedsMaximum { .. }
            | Self::LocatorCountExceedsMaximum { .. }
            | Self::EvictedRootCountExceedsMaximum { .. }
            | Self::ArchiveRecordCountExceedsMaximum { .. }
            | Self::CiphertextGeometryTotalBytesMismatch { .. }
            | Self::AuditStatusInconsistentWithCustodyState { .. }
            | Self::TotalHeldBytesMismatch { .. }
            | Self::InvalidSettlementOperation { .. }
            | Self::FinalizedHoldingRemainsProvisional
            | Self::HiddenHoldingInArchiveSnapshot { .. } => None,
        }
    }
}
