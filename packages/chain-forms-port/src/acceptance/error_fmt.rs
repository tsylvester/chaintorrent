//! Secret-free `std::fmt::Display` and `std::error::Error::source` implementations for [`ChainFormsCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{ChainIntentSignerCommitmentForm, DeploymentAllocationSlotExpectation};

use super::interface::ChainFormsCompositionRefusal;

fn format_merkle_root_form(form: MerkleRootForm, f: &mut Formatter<'_>) -> std::fmt::Result {
    match form {
        MerkleRootForm::PlaintextPublic { codec_kind } => {
            write!(f, "{}:public:{}", form.role().name(), codec_kind.name())
        }
        MerkleRootForm::PlaintextKeyed {
            scheme_id,
            codec_kind,
        } => write!(
            f,
            "{}:keyed:{}:{}",
            form.role().name(),
            scheme_id.name(),
            codec_kind.name()
        ),
        MerkleRootForm::PlaintextAbsent { codec_kind } => {
            write!(f, "{}:absent:{}", form.role().name(), codec_kind.name())
        }
        MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        }
        | MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        } => write!(
            f,
            "{}:{}:{}",
            form.role().name(),
            scheme_id.name(),
            codec_kind.name()
        ),
        MerkleRootForm::ClaimSet { codec_kind } => {
            write!(f, "{}:{}", form.role().name(), codec_kind.name())
        }
    }
}

const fn allocation_slot_name(slot: DeploymentAllocationSlotExpectation) -> &'static str {
    match slot {
        DeploymentAllocationSlotExpectation::Absent => "absent",
        DeploymentAllocationSlotExpectation::SingleUseAllocation(form) => form.name(),
    }
}

const fn signer_commitment_form_name(form: ChainIntentSignerCommitmentForm) -> &'static str {
    match form {
        ChainIntentSignerCommitmentForm::Handshake(handshake) => handshake.name(),
        ChainIntentSignerCommitmentForm::PqAnchor(pq_anchor) => pq_anchor.name(),
    }
}

impl Display for ChainFormsCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling: {unrecognized_name}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized {} u8 wire code: {wire_code}",
                domain.name()
            ),
            Self::InvalidDeclaration { slot, source } => write!(
                f,
                "invalid chain-forms declaration on slot {}: {source}",
                slot.name()
            ),
            Self::InvalidPlanParams { slot, source } => write!(
                f,
                "invalid chain-forms plan parameters on slot {}: {source}",
                slot.name()
            ),
            Self::SelectedMemberDisagreement {
                declared_member,
                expected_member,
            } => write!(
                f,
                "selected chain-forms member disagreement: declared {}, expected {}",
                declared_member.name(),
                expected_member.name()
            ),
            Self::WordLayoutConflict {
                slot,
                expected_layout,
                actual_layout,
            } => write!(
                f,
                "word-layout conflict on slot {}: expected {}, actual {}",
                slot.name(),
                expected_layout.name(),
                actual_layout.name()
            ),
            Self::PrincipalWidthConflict {
                slot,
                expected_principal_form,
                actual_principal_form,
            } => write!(
                f,
                "principal-width conflict on slot {}: expected {}, actual {}",
                slot.name(),
                expected_principal_form.name(),
                actual_principal_form.name()
            ),
            Self::EntitlementWidthConflict {
                slot,
                expected_entitlement_form,
                actual_entitlement_form,
            } => write!(
                f,
                "entitlement-width conflict on slot {}: expected {}, actual {}",
                slot.name(),
                expected_entitlement_form.name(),
                actual_entitlement_form.name()
            ),
            Self::InadmissibleHandshakeCommitmentForm {
                slot,
                release_form,
                handshake_form,
            } => write!(
                f,
                "inadmissible handshake commitment form {} under {} on slot {}",
                handshake_form.name(),
                release_form.name(),
                slot.name()
            ),
            Self::InadmissiblePqAnchorForm {
                slot,
                expected_anchor_form,
                actual_anchor_form,
            } => write!(
                f,
                "inadmissible post-quantum anchor form on slot {}: expected {}, actual {}",
                slot.name(),
                expected_anchor_form.name(),
                actual_anchor_form.name()
            ),
            Self::UnsupportedDidAnchorForm {
                identity_form,
                did_anchor_form,
            } => write!(
                f,
                "unsupported DID-document anchor form {} for {}",
                did_anchor_form.name(),
                identity_form.name()
            ),
            Self::IncompatibleSuiteStatement {
                chain_forms,
                release_form,
                capability_choice,
                compatibility_statement_form,
            } => write!(
                f,
                "incompatible suite statement form {} for capability {} on {} under {}",
                compatibility_statement_form.name(),
                capability_choice.name(),
                chain_forms.name(),
                release_form.name()
            ),
            Self::IncompatibleDeliveryCollaborators {
                statement_form,
                verifier_form,
                credential_form,
                envelope_algebra,
            } => write!(
                f,
                "incompatible delivery collaborators ({}, {}, {}) for {}",
                verifier_form.name(),
                credential_form.name(),
                envelope_algebra.name(),
                statement_form.name()
            ),
            Self::DisallowedDeliveryPurpose {
                statement_form,
                identity_scope,
                purpose,
            } => write!(
                f,
                "disallowed delivery purpose {} under {} for {}",
                purpose.name(),
                identity_scope.name(),
                statement_form.name()
            ),
            Self::DeliveryTranscriptResolutionFailed {
                chain_forms,
                statement_form,
                source,
            } => write!(
                f,
                "delivery transcript resolution failed for {} on {}: {source}",
                statement_form.name(),
                chain_forms.name()
            ),
            Self::InvalidIntervalTransition {
                purpose,
                old_interval_form,
                new_interval_form,
            } => write!(
                f,
                "invalid interval transition ({} -> {}) for purpose {}",
                old_interval_form.name(),
                new_interval_form.name(),
                purpose.name()
            ),
            Self::PopTranscriptResolutionFailed {
                chain_forms,
                pop_form,
                source,
            } => write!(
                f,
                "recipient PoP transcript resolution failed for {} on {}: {source}",
                pop_form.name(),
                chain_forms.name()
            ),
            Self::InadmissibleAssetRootForm {
                chain_forms,
                asset_root_form,
            } => {
                write!(
                    f,
                    "inadmissible asset-root form on {}: ",
                    chain_forms.name()
                )?;
                format_merkle_root_form(*asset_root_form, f)
            }
            Self::InsufficientSettlementTier {
                attempted_tier,
                required_floor,
            } => write!(
                f,
                "insufficient settlement tier {} below floor {}",
                attempted_tier.name(),
                required_floor.name()
            ),
            Self::PlanExpectationViolated { slot } => {
                write!(f, "stage plan expectation violated on slot {}", slot.name())
            }
            Self::Caip2NamespaceConflict {
                expected_namespace,
                actual_namespace,
            } => write!(
                f,
                "CAIP-2 namespace conflict: expected {}, actual {}",
                expected_namespace.name(),
                actual_namespace.name()
            ),
            Self::InadmissibleReplayKeyingMode {
                expected_mode,
                actual_mode,
            } => write!(
                f,
                "inadmissible replay-keying mode: expected {}, actual {}",
                expected_mode.name(),
                actual_mode.name()
            ),
            Self::InvalidDeploymentAllocationSlot {
                action_kind,
                allocation_slot,
            } => write!(
                f,
                "invalid deployment allocation slot {} for action {}",
                allocation_slot_name(*allocation_slot),
                action_kind.name()
            ),
            Self::IntentTranscriptFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "unsigned intent transcript form disagreement: expected {}, actual {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::SignedIntentFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "signed intent form disagreement: expected {}, actual {}",
                expected_form.name(),
                actual_form.name()
            ),
            Self::UnauthorizedIntentSignerScheme {
                chain_forms,
                action_kind,
                signer_scheme,
            } => write!(
                f,
                "unauthorized signer scheme {} for action {} on {}",
                signer_scheme.name(),
                action_kind.name(),
                chain_forms.name()
            ),
            Self::IncompatibleSignerCommitmentForm {
                chain_forms,
                action_kind,
                signer_scheme,
                commitment_form,
            } => write!(
                f,
                "incompatible signer commitment form {} for scheme {} and action {} on {}",
                signer_commitment_form_name(*commitment_form),
                signer_scheme.name(),
                action_kind.name(),
                chain_forms.name()
            ),
            Self::UnexpectedSingleUseWrapper { operation, slot } => write!(
                f,
                "unexpected single-use wrapper on slot {} for operation {}",
                slot.name(),
                operation.name()
            ),
            Self::SecretMaterialOnPublicChainSlot {
                slot,
                material_kind,
                custody_class,
            } => write!(
                f,
                "secret material ({}:{}) refused on public chain slot {}",
                material_kind.name(),
                custody_class.name(),
                slot.name()
            ),
            Self::InadmissibleSingleUsePublicForm {
                slot,
                expected_material,
                actual_form,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "inadmissible public single-use form {actual_form} on slot {} (expected {} within {min_bytes}..={max_bytes}B)",
                slot.name(),
                expected_material.name()
            ),
        }
    }
}

impl Error for ChainFormsCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidDeclaration { source, .. }
            | Self::InvalidPlanParams { source, .. }
            | Self::DeliveryTranscriptResolutionFailed { source, .. }
            | Self::PopTranscriptResolutionFailed { source, .. } => Some(source),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::SelectedMemberDisagreement { .. }
            | Self::WordLayoutConflict { .. }
            | Self::PrincipalWidthConflict { .. }
            | Self::EntitlementWidthConflict { .. }
            | Self::InadmissibleHandshakeCommitmentForm { .. }
            | Self::InadmissiblePqAnchorForm { .. }
            | Self::UnsupportedDidAnchorForm { .. }
            | Self::IncompatibleSuiteStatement { .. }
            | Self::IncompatibleDeliveryCollaborators { .. }
            | Self::DisallowedDeliveryPurpose { .. }
            | Self::InvalidIntervalTransition { .. }
            | Self::InadmissibleAssetRootForm { .. }
            | Self::InsufficientSettlementTier { .. }
            | Self::PlanExpectationViolated { .. }
            | Self::Caip2NamespaceConflict { .. }
            | Self::InadmissibleReplayKeyingMode { .. }
            | Self::InvalidDeploymentAllocationSlot { .. }
            | Self::IntentTranscriptFormDisagreement { .. }
            | Self::SignedIntentFormDisagreement { .. }
            | Self::UnauthorizedIntentSignerScheme { .. }
            | Self::IncompatibleSignerCommitmentForm { .. }
            | Self::UnexpectedSingleUseWrapper { .. }
            | Self::SecretMaterialOnPublicChainSlot { .. }
            | Self::InadmissibleSingleUsePublicForm { .. } => None,
        }
    }
}
