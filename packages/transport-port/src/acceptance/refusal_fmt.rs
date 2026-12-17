//! Secret-free [`Display`] and [`std::error::Error`] implementations for [`TransportCompositionRefusal`].

use std::fmt::{Display, Formatter};

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::TransportCompositionRefusal;

const fn deployment_id_form_label(form: Option<DeploymentIdFormDescriptor>) -> &'static str {
    match form {
        Some(descriptor) => descriptor.name(),
        None => "none",
    }
}

const fn parameter_set_digest_form_label(
    form: Option<ParameterSetDigestFormDescriptor>,
) -> &'static str {
    match form {
        Some(descriptor) => descriptor.name(),
        None => "none",
    }
}

const fn merkle_root_scheme_label(form: MerkleRootForm) -> &'static str {
    match form.scheme_id() {
        Some(scheme_id) => scheme_id.name(),
        None => "none",
    }
}

impl Display for TransportCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroProvenanceLineageId => {
                write!(f, "pre-fold DAG provenance lineage_id must be nonzero")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::UnsupportedExecutionScope {
                member,
                execution_scope,
                finality_profile,
            } => write!(
                f,
                "transport member {} ({}) refuses unsupported execution scope {}",
                member.name(),
                finality_profile.name(),
                execution_scope.name()
            ),
            Self::HolderScopeDisallowsOperation {
                member,
                capability_field,
                operation_kind,
            } => write!(
                f,
                "holder scope {} on member {} disallows operation {}",
                capability_field.name(),
                member.name(),
                operation_kind.name()
            ),
            Self::HolderScopeDisallowsObjectKind {
                member,
                capability_field,
                object_kind,
            } => write!(
                f,
                "holder scope {} on member {} disallows object kind {}",
                capability_field.name(),
                member.name(),
                object_kind.name()
            ),
            Self::HolderScopeDisallowsLocatorKind {
                member,
                capability_field,
                locator_kind,
            } => write!(
                f,
                "holder scope {} on member {} disallows locator kind {}",
                capability_field.name(),
                member.name(),
                locator_kind.name()
            ),
            Self::HolderScopeDisallowsPeerDialPolicy {
                member,
                capability_field,
                peer_dial_policy,
            } => write!(
                f,
                "holder scope {} on member {} disallows peer dial policy {}",
                capability_field.name(),
                member.name(),
                peer_dial_policy.name()
            ),
            Self::ObjectKindNotAcceptedByMember {
                member,
                capability_field,
                object_kind,
            } => write!(
                f,
                "member {} declaration {} refuses object kind {}",
                member.name(),
                capability_field.name(),
                object_kind.name()
            ),
            Self::CommitmentSchemeNotAcceptedByMember {
                member,
                capability_field,
                commitment_scheme_id,
            } => write!(
                f,
                "member {} declaration {} refuses commitment scheme {}",
                member.name(),
                capability_field.name(),
                commitment_scheme_id.name()
            ),
            Self::MerkleCodecNotAcceptedByMember {
                member,
                capability_field,
                merkle_codec_kind,
            } => write!(
                f,
                "member {} declaration {} refuses Merkle codec {}",
                member.name(),
                capability_field.name(),
                merkle_codec_kind.name()
            ),
            Self::PieceGeometryFormNotAcceptedByMember {
                member,
                capability_field,
                geometry_form,
            } => write!(
                f,
                "member {} declaration {} refuses piece geometry form {}",
                member.name(),
                capability_field.name(),
                geometry_form.name()
            ),
            Self::LocatorKindNotAcceptedByMember {
                member,
                capability_field,
                locator_kind,
            } => write!(
                f,
                "member {} declaration {} refuses locator kind {}",
                member.name(),
                capability_field.name(),
                locator_kind.name()
            ),
            Self::SwarmCodecNotAcceptedByMember {
                member,
                capability_field,
                swarm_codec_kind,
            } => write!(
                f,
                "member {} declaration {} refuses swarm codec {}",
                member.name(),
                capability_field.name(),
                swarm_codec_kind.name()
            ),
            Self::PeerDialPolicyNotAcceptedByMember {
                member,
                capability_field,
                peer_dial_policy,
            } => write!(
                f,
                "member {} declaration {} refuses peer dial policy {}",
                member.name(),
                capability_field.name(),
                peer_dial_policy.name()
            ),
            Self::EnvelopeFormMismatch {
                member,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} envelope form mismatch (expected operation {}, actual operation {})",
                member.name(),
                expected_form.operation_kind().name(),
                actual_form.operation_kind().name()
            ),
            Self::ObjectTargetFormMismatch {
                member,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} object target form mismatch (expected {}/{}/{}/{}, actual {}/{}/{}/{})",
                member.name(),
                expected_form.object_kind.name(),
                expected_form.commitment_scheme_id.name(),
                expected_form.merkle_codec_kind.name(),
                expected_form.geometry_form.name(),
                actual_form.object_kind.name(),
                actual_form.commitment_scheme_id.name(),
                actual_form.merkle_codec_kind.name(),
                actual_form.geometry_form.name()
            ),
            Self::TargetDeploymentIdFormMismatch {
                member,
                object_kind,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} target deployment_id form mismatch for {} (expected {}, actual {})",
                member.name(),
                object_kind.name(),
                deployment_id_form_label(*expected_form),
                deployment_id_form_label(*actual_form)
            ),
            Self::TargetParameterSetDigestFormMismatch {
                member,
                object_kind,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} target parameter_set_digest form mismatch for {} (expected {}, actual {})",
                member.name(),
                object_kind.name(),
                parameter_set_digest_form_label(*expected_form),
                parameter_set_digest_form_label(*actual_form)
            ),
            Self::TargetMerkleRootFormMismatch {
                member,
                expected_role,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} target Merkle root form mismatch for role {} (expected {}/{}/{}, actual {}/{}/{})",
                member.name(),
                expected_role.name(),
                expected_form.role().name(),
                merkle_root_scheme_label(*expected_form),
                expected_form.codec_kind().name(),
                actual_form.role().name(),
                merkle_root_scheme_label(*actual_form),
                actual_form.codec_kind().name()
            ),
            Self::TargetPieceGeometryFormMismatch {
                member,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} target piece geometry form mismatch (expected {}, actual {})",
                member.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::MissingRequiredInputSlot {
                member,
                operation_kind,
                slot,
            } => write!(
                f,
                "member {} operation {} missing required input slot {}",
                member.name(),
                operation_kind.name(),
                slot.name()
            ),
            Self::UnexpectedInputSlotForOperation {
                member,
                operation_kind,
                slot,
            } => write!(
                f,
                "member {} operation {} received unexpected input slot {}",
                member.name(),
                operation_kind.name(),
                slot.name()
            ),
            Self::EmptySlotFormDescriptorSet { member, slot } => write!(
                f,
                "member {} input slot {} carried an empty form-descriptor set",
                member.name(),
                slot.name()
            ),
            Self::OutboardFormMismatch {
                member,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} outboard form violated {} (expected {}/{}/{}, actual {}/{}/{})",
                member.name(),
                relation.name(),
                expected_form.role().name(),
                expected_form.scheme_id().name(),
                expected_form.codec_kind().name(),
                actual_form.role().name(),
                actual_form.scheme_id().name(),
                actual_form.codec_kind().name()
            ),
            Self::VerifiedSliceFormMismatch {
                member,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} verified slice form violated {} (expected {}/{}/{}, actual {}/{}/{})",
                member.name(),
                relation.name(),
                expected_form.role().name(),
                expected_form.scheme_id().name(),
                expected_form.codec_kind().name(),
                actual_form.role().name(),
                actual_form.scheme_id().name(),
                actual_form.codec_kind().name()
            ),
            Self::IncompletePieceCoverageForTranslation {
                member,
                relation,
                actual_coverage,
            } => write!(
                f,
                "member {} translation violated {} with piece coverage {}",
                member.name(),
                relation.name(),
                actual_coverage.name()
            ),
            Self::SwarmLocatorFormMismatch {
                member,
                relation,
                expected_scope,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} swarm locator form violated {} for scope {} (expected {}/{}/{}/{}, actual {}/{}/{}/{})",
                member.name(),
                relation.name(),
                expected_scope.name(),
                expected_form.locator_kind().name(),
                expected_form.scope().name(),
                expected_form.scheme_id().name(),
                expected_form.codec_kind().name(),
                actual_form.locator_kind().name(),
                actual_form.scope().name(),
                actual_form.scheme_id().name(),
                actual_form.codec_kind().name()
            ),
            Self::UnfilteredCandidatePeerFormForbidden {
                member,
                actual_form,
            } => write!(
                f,
                "member {} forbids unfiltered candidate peer form {}/{}/{}",
                member.name(),
                actual_form.policy().name(),
                actual_form.scheme_id().name(),
                actual_form.codec_kind().name()
            ),
            Self::CandidatePeerFormMismatch {
                member,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "member {} candidate peer form violated {} (expected {}/{}/{}, actual {}/{}/{})",
                member.name(),
                relation.name(),
                expected_form.policy().name(),
                expected_form.scheme_id().name(),
                expected_form.codec_kind().name(),
                actual_form.policy().name(),
                actual_form.scheme_id().name(),
                actual_form.codec_kind().name()
            ),
            Self::TargetIdentityProvenanceShapeMismatch {
                member,
                object_kind,
            } => write!(
                f,
                "member {} pre-fold target identity provenance shape disagreed with {}",
                member.name(),
                object_kind.name()
            ),
            Self::MissingSlotProvenance { member, slot } => write!(
                f,
                "member {} missing pre-fold DAG provenance for wired slot {}",
                member.name(),
                slot.name()
            ),
            Self::UnexpectedSlotProvenance {
                member,
                operation_kind,
                slot,
            } => write!(
                f,
                "member {} operation {} received unexpected pre-fold DAG provenance for absent slot {}",
                member.name(),
                operation_kind.name(),
                slot.name()
            ),
            Self::SlotProvenanceRelationViolation {
                member,
                relation,
                slot,
            } => write!(
                f,
                "member {} pre-fold DAG provenance for slot {} violated {}",
                member.name(),
                slot.name(),
                relation.name()
            ),
        }
    }
}

impl std::error::Error for TransportCompositionRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ZeroProvenanceLineageId
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnsupportedExecutionScope { .. }
            | Self::HolderScopeDisallowsOperation { .. }
            | Self::HolderScopeDisallowsObjectKind { .. }
            | Self::HolderScopeDisallowsLocatorKind { .. }
            | Self::HolderScopeDisallowsPeerDialPolicy { .. }
            | Self::ObjectKindNotAcceptedByMember { .. }
            | Self::CommitmentSchemeNotAcceptedByMember { .. }
            | Self::MerkleCodecNotAcceptedByMember { .. }
            | Self::PieceGeometryFormNotAcceptedByMember { .. }
            | Self::LocatorKindNotAcceptedByMember { .. }
            | Self::SwarmCodecNotAcceptedByMember { .. }
            | Self::PeerDialPolicyNotAcceptedByMember { .. }
            | Self::EnvelopeFormMismatch { .. }
            | Self::ObjectTargetFormMismatch { .. }
            | Self::TargetDeploymentIdFormMismatch { .. }
            | Self::TargetParameterSetDigestFormMismatch { .. }
            | Self::TargetMerkleRootFormMismatch { .. }
            | Self::TargetPieceGeometryFormMismatch { .. }
            | Self::MissingRequiredInputSlot { .. }
            | Self::UnexpectedInputSlotForOperation { .. }
            | Self::EmptySlotFormDescriptorSet { .. }
            | Self::OutboardFormMismatch { .. }
            | Self::VerifiedSliceFormMismatch { .. }
            | Self::IncompletePieceCoverageForTranslation { .. }
            | Self::SwarmLocatorFormMismatch { .. }
            | Self::UnfilteredCandidatePeerFormForbidden { .. }
            | Self::CandidatePeerFormMismatch { .. }
            | Self::TargetIdentityProvenanceShapeMismatch { .. }
            | Self::MissingSlotProvenance { .. }
            | Self::UnexpectedSlotProvenance { .. }
            | Self::SlotProvenanceRelationViolation { .. } => None,
        }
    }
}
