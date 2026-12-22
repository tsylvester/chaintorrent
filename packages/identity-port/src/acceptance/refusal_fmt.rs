//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`IdentityCompositionRefusal`].

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;

use crate::declaration::IdentitySlotRelation;

use super::interface::IdentityCompositionRefusal;

impl std::fmt::Display for IdentityCompositionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperationSlotMismatch {
                plan_operation,
                input_operation,
            } => write!(
                f,
                "identity stage plan operation `{}` disagrees with input slot-form operation `{}`",
                plan_operation.name(),
                input_operation.name()
            ),
            Self::AuthorityPostureMismatch {
                declaration_posture,
                plan_posture,
            } => write!(
                f,
                "identity member declaration authority posture `{}` disagrees with stage plan posture `{}`",
                declaration_posture.name(),
                plan_posture.name()
            ),
            Self::UnsupportedOperation { operation } => write!(
                f,
                "identity member declaration does not support operation `{}`",
                operation.name()
            ),
            Self::UnacceptedChainForms { chain_forms } => write!(
                f,
                "identity member declaration does not accept chain-forms profile `{}`",
                chain_forms.name()
            ),
            Self::LaunchStageHandshakeDisallowedOnChainPq => write!(
                f,
                "stage plan cannot enable launch-stage ed25519 handshakes on chain-forms profile `{}`",
                SuiteChainFormsIdentifier::ChainPq.name()
            ),
            Self::MissingRequiredSlotRelation { relation } => write!(
                f,
                "identity member declaration omits required cross-slot relation `{}`",
                relation.name()
            ),
            Self::DistinctLayerKeysRequiredByDeclaration => write!(
                f,
                "identity member declaration requires slot relation `{}` while stage plan disables distinct capability-layer keys",
                IdentitySlotRelation::DistinctCapabilityLayersBound.name()
            ),
            Self::UnacceptedPublisherBindingForm { binding_form } => write!(
                f,
                "identity member declaration does not accept publisher authority binding form `{}`",
                binding_form.name()
            ),
            Self::BindingFormChainMismatch {
                expected_chain,
                binding_form,
            } => write!(
                f,
                "publisher authority binding form `{}` disagrees with planned chain-forms profile `{}`",
                binding_form.name(),
                expected_chain.name()
            ),
            Self::UnacceptedPrincipalForm { principal_form } => write!(
                f,
                "identity member declaration does not accept principal form `{}`",
                principal_form.name()
            ),
            Self::PrincipalFormChainMismatch {
                chain_forms,
                expected_principal_form,
                actual_principal_form,
            } => write!(
                f,
                "chain-forms profile `{}` requires principal form `{}`, got `{}`",
                chain_forms.name(),
                expected_principal_form.name(),
                actual_principal_form.name()
            ),
            Self::UnacceptedHandshakeForm { handshake_form } => write!(
                f,
                "identity member declaration does not accept handshake key-commitment form `{}`",
                handshake_form.name()
            ),
            Self::LaunchStageHandshakeNotPermitted {
                chain_forms,
                allow_launch_stage_ed25519_handshake,
            } => write!(
                f,
                "launch-stage handshake commitment is not permitted on chain-forms profile `{}` with allow_launch_stage_ed25519_handshake={allow_launch_stage_ed25519_handshake}",
                chain_forms.name()
            ),
            Self::UnacceptedPqAnchorForm { pq_anchor_form } => write!(
                f,
                "identity member declaration does not accept post-quantum anchor form `{}`",
                pq_anchor_form.name()
            ),
            Self::UnacceptedDidAnchorForm { did_anchor_form } => write!(
                f,
                "identity member declaration does not accept DID document anchor form `{}`",
                did_anchor_form.name()
            ),
            Self::UnacceptedEnvelopePublicKeyForm {
                envelope_public_key_form,
            } => write!(
                f,
                "identity member declaration does not accept envelope public-key form `{}`",
                envelope_public_key_form.name()
            ),
            Self::UnacceptedPopStatementForm { pop_statement_form } => write!(
                f,
                "identity member declaration does not accept PoP statement form `{}`",
                pop_statement_form.name()
            ),
            Self::EnvelopeAndPopAlgebraMismatch {
                envelope_algebra,
                pop_algebra,
            } => write!(
                f,
                "envelope public-key algebra `{}` disagrees with PoP statement algebra `{}`",
                envelope_algebra.name(),
                pop_algebra.name()
            ),
            Self::UnacceptedReplayKeyingMode { replay_keying_mode } => write!(
                f,
                "identity member declaration does not accept replay-keying mode `{}`",
                replay_keying_mode.name()
            ),
            Self::UnacceptedEscrowForm { escrow_form } => write!(
                f,
                "identity member declaration does not accept escrow commitment form `{}`",
                escrow_form.name()
            ),
            Self::UnacceptedUpstreamAttestationPresence {
                upstream_attestation_presence,
            } => write!(
                f,
                "identity member declaration does not accept upstream attestation presence `{}`",
                upstream_attestation_presence.name()
            ),
            Self::DidRecordFormChainMismatch {
                expected_chain,
                did_record_form,
            } => write!(
                f,
                "DID anchor record form `{}` disagrees with planned chain-forms profile `{}`",
                did_record_form.name(),
                expected_chain.name()
            ),
            Self::DidRecordAnchorFormMismatch {
                did_record_form,
                actual_did_anchor_form,
            } => write!(
                f,
                "DID anchor record form `{}` disagrees with presented DID document anchor form `{}`",
                did_record_form.name(),
                actual_did_anchor_form.name()
            ),
        }
    }
}

impl std::error::Error for IdentityCompositionRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::OperationSlotMismatch { .. }
            | Self::AuthorityPostureMismatch { .. }
            | Self::UnsupportedOperation { .. }
            | Self::UnacceptedChainForms { .. }
            | Self::LaunchStageHandshakeDisallowedOnChainPq
            | Self::MissingRequiredSlotRelation { .. }
            | Self::DistinctLayerKeysRequiredByDeclaration
            | Self::UnacceptedPublisherBindingForm { .. }
            | Self::BindingFormChainMismatch { .. }
            | Self::UnacceptedPrincipalForm { .. }
            | Self::PrincipalFormChainMismatch { .. }
            | Self::UnacceptedHandshakeForm { .. }
            | Self::LaunchStageHandshakeNotPermitted { .. }
            | Self::UnacceptedPqAnchorForm { .. }
            | Self::UnacceptedDidAnchorForm { .. }
            | Self::UnacceptedEnvelopePublicKeyForm { .. }
            | Self::UnacceptedPopStatementForm { .. }
            | Self::EnvelopeAndPopAlgebraMismatch { .. }
            | Self::UnacceptedReplayKeyingMode { .. }
            | Self::UnacceptedEscrowForm { .. }
            | Self::UnacceptedUpstreamAttestationPresence { .. }
            | Self::DidRecordFormChainMismatch { .. }
            | Self::DidRecordAnchorFormMismatch { .. } => None,
        }
    }
}
