//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::SeedHostCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::SeedHostCapacityQuota;

use super::interface::SeedHostCompositionRefusal;

fn write_capacity_quota(f: &mut Formatter<'_>, quota: SeedHostCapacityQuota) -> std::fmt::Result {
    match quota.max_bytes() {
        Some(max_bytes) => write!(f, "{}({max_bytes})", quota.mode().name()),
        None => f.write_str(quota.mode().name()),
    }
}

impl Display for SeedHostCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(inner) => write!(f, "{inner}"),
            Self::OperationNotAdmittedByScope {
                member_id,
                operation,
            } => write!(
                f,
                "seed-host member {} authority scope does not admit operation {}",
                member_id.name(),
                operation.name()
            ),
            Self::ObjectRoleNotAdmittedByScope {
                member_id,
                object_role,
            } => write!(
                f,
                "seed-host member {} authority scope does not admit object role {}",
                member_id.name(),
                object_role.name()
            ),
            Self::HoldingKindNotAdmittedByScope {
                member_id,
                holding_kind,
            } => write!(
                f,
                "seed-host member {} authority scope does not admit holding kind {}",
                member_id.name(),
                holding_kind.name()
            ),
            Self::CommitmentSchemeNotAdmittedByScope {
                member_id,
                commitment_scheme_id,
            } => write!(
                f,
                "seed-host member {} authority scope does not admit commitment scheme {}",
                member_id.name(),
                commitment_scheme_id.name()
            ),
            Self::CapacityQuotaExceedsAuthorityCeiling {
                member_id,
                requested_quota,
                max_admitted_quota,
            } => {
                write!(f, "seed-host member {} capacity quota ", member_id.name())?;
                write_capacity_quota(f, *requested_quota)?;
                f.write_str(" exceeds authority ceiling ")?;
                write_capacity_quota(f, *max_admitted_quota)
            }
            Self::UnsupportedMerkleCodec {
                member_id,
                merkle_codec_kind,
            } => write!(
                f,
                "seed-host member {} does not accept Merkle codec {}",
                member_id.name(),
                merkle_codec_kind.name()
            ),
            Self::UnsupportedSwarmCodec {
                member_id,
                swarm_codec_kind,
            } => write!(
                f,
                "seed-host member {} does not accept swarm codec {}",
                member_id.name(),
                swarm_codec_kind.name()
            ),
            Self::UnsupportedSwarmLocatorKind {
                member_id,
                locator_kind,
            } => write!(
                f,
                "seed-host member {} does not accept swarm locator kind {}",
                member_id.name(),
                locator_kind.name()
            ),
            Self::UnsupportedPieceGeometryForm {
                member_id,
                piece_geometry_form,
            } => write!(
                f,
                "seed-host member {} does not accept piece geometry form {}",
                member_id.name(),
                piece_geometry_form.name()
            ),
            Self::SingleUseTicketFormNotAdmitted {
                member_id,
                single_use_ticket_form,
            } => write!(
                f,
                "seed-host member {} does not admit single-use ticket form {single_use_ticket_form}",
                member_id.name()
            ),
            Self::FinalityModeNotAdmitted {
                member_id,
                operation,
                requested_finality,
            } => write!(
                f,
                "seed-host member {} does not admit finality mode {} for operation {}",
                member_id.name(),
                requested_finality.name(),
                operation.name()
            ),
            Self::PostEffectRefusalRequiresCompensableFinality {
                member_id,
                operation,
                requested_finality,
            } => write!(
                f,
                "seed-host member {} can refuse after own effect on operation {} and requires compensable finality, got {}",
                member_id.name(),
                operation.name(),
                requested_finality.name()
            ),
            Self::SagaSettlementRequiresCompensableMember {
                member_id,
                operation,
            } => write!(
                f,
                "seed-host member {} does not admit compensable custody required by saga settlement operation {}",
                member_id.name(),
                operation.name()
            ),
            Self::CrashRepetitionNotAdmittedByPlan {
                member_id,
                operation,
                crash_repetition,
            } => write!(
                f,
                "seed-host member {} crash repetition {} is not admitted by stage plan for operation {}",
                member_id.name(),
                crash_repetition.name(),
                operation.name()
            ),
        }
    }
}

impl Error for SeedHostCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::OperationNotAdmittedByScope { .. }
            | Self::ObjectRoleNotAdmittedByScope { .. }
            | Self::HoldingKindNotAdmittedByScope { .. }
            | Self::CommitmentSchemeNotAdmittedByScope { .. }
            | Self::CapacityQuotaExceedsAuthorityCeiling { .. }
            | Self::UnsupportedMerkleCodec { .. }
            | Self::UnsupportedSwarmCodec { .. }
            | Self::UnsupportedSwarmLocatorKind { .. }
            | Self::UnsupportedPieceGeometryForm { .. }
            | Self::SingleUseTicketFormNotAdmitted { .. }
            | Self::FinalityModeNotAdmitted { .. }
            | Self::PostEffectRefusalRequiresCompensableFinality { .. }
            | Self::SagaSettlementRequiresCompensableMember { .. }
            | Self::CrashRepetitionNotAdmittedByPlan { .. } => None,
        }
    }
}
