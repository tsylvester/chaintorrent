//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`super::SignatureCompositionRefusal`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use super::interface::{
    SignatureCompositionRefusal, SignatureProtocolFormBinding, SignatureSigningCustodyForm,
};

const fn optional_replay_mode_name(mode: Option<ReplayKeyingModeIdentifier>) -> &'static str {
    match mode {
        Some(replay_mode) => replay_mode.name(),
        None => "none",
    }
}

fn write_signing_custody_form(
    custody_form: SignatureSigningCustodyForm,
    f: &mut Formatter<'_>,
) -> std::fmt::Result {
    match custody_form {
        SignatureSigningCustodyForm::Persistent { secret_form } => {
            write!(f, "persistent({secret_form})")
        }
        SignatureSigningCustodyForm::SingleUse { single_use_form } => {
            write!(f, "single_use({single_use_form})")
        }
    }
}

const fn protocol_form_binding_descriptor_name(
    binding: SignatureProtocolFormBinding,
) -> &'static str {
    match binding {
        SignatureProtocolFormBinding::HandshakeCommitment(form) => form.name(),
        SignatureProtocolFormBinding::PqAnchorCommitment(form) => form.name(),
        SignatureProtocolFormBinding::DidAnchor(form) => form.name(),
        SignatureProtocolFormBinding::SignedIntent(form) => form.name(),
        SignatureProtocolFormBinding::ClaimVoucher(form) => form.name(),
        SignatureProtocolFormBinding::PrincipalWidth(form) => form.name(),
    }
}

const fn protocol_form_binding_family_label(binding: SignatureProtocolFormBinding) -> &'static str {
    match binding {
        SignatureProtocolFormBinding::HandshakeCommitment(_) => "handshake_commitment",
        SignatureProtocolFormBinding::PqAnchorCommitment(_) => "pq_anchor_commitment",
        SignatureProtocolFormBinding::DidAnchor(_) => "did_anchor",
        SignatureProtocolFormBinding::SignedIntent(_) => "signed_intent",
        SignatureProtocolFormBinding::ClaimVoucher(_) => "claim_voucher",
        SignatureProtocolFormBinding::PrincipalWidth(_) => "principal_width",
    }
}

impl Display for SignatureCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::CollaboratorSetMismatch {
                member_identifier,
                scheme_id,
                expected_set,
                actual_set,
            } => write!(
                f,
                "collaborator set mismatch for member {} ({}): expected {}, got {}",
                member_identifier.name(),
                scheme_id.name(),
                expected_set.name(),
                actual_set.name()
            ),
            Self::OperationMismatch {
                planned_operation,
                actual_operation,
            } => write!(
                f,
                "signature stage operation mismatch: planned {}, got {}",
                planned_operation.name(),
                actual_operation.name()
            ),
            Self::PqRotationAndMigrationAuthorityDenied {
                member_identifier,
                scheme_id,
                layer_role,
            } => write!(
                f,
                "post-quantum rotation and migration authority denied for member {} ({}) on layer {}",
                member_identifier.name(),
                scheme_id.name(),
                layer_role.name()
            ),
            Self::SchemeDisallowedForLayer {
                member_identifier,
                scheme_id,
                layer_role,
            } => write!(
                f,
                "signature scheme {} on member {} is disallowed for layer {}",
                scheme_id.name(),
                member_identifier.name(),
                layer_role.name()
            ),
            Self::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id,
                layer_role,
                context_policy,
            } => write!(
                f,
                "context policy {} is disallowed for layer {} and scheme {}",
                context_policy.name(),
                layer_role.name(),
                scheme_id.name()
            ),
            Self::SigningKeySchemeOrIsolationMismatch {
                expected_scheme,
                actual_scheme,
                expected_isolation,
                actual_isolation,
            } => write!(
                f,
                "signing key scheme or isolation mismatch: expected ({}, {}), got ({}, {})",
                expected_scheme.name(),
                expected_isolation.name(),
                actual_scheme.name(),
                actual_isolation.name()
            ),
            Self::SigningKeyMaterialKindMismatch {
                layer_role,
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "signing key secret material kind mismatch on layer {}: expected {}, got {}",
                layer_role.name(),
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::UnacceptedSigningKeyForm {
                member_identifier,
                form_descriptor,
            } => write!(
                f,
                "signing key form {} is not accepted by member {}",
                form_descriptor.name(),
                member_identifier.name()
            ),
            Self::MemoryOnlySigningCustodyForbidden { custody_class } => write!(
                f,
                "signing key custody class {} is forbidden on signing key slot",
                custody_class.name()
            ),
            Self::InvalidSingleUseSigningScope { actual_scope } => write!(
                f,
                "single-use signing material scope {} is disallowed (expected unscoped)",
                actual_scope.name()
            ),
            Self::InvalidSingleUseSigningPayloadKind { actual_kind } => write!(
                f,
                "single-use signing material payload kind {} is disallowed (expected secret)",
                actual_kind.name()
            ),
            Self::SigningCustodyDescriptorMismatch {
                signing_key_form,
                actual_custody_form,
            } => {
                write!(
                    f,
                    "signing custody descriptor mismatch for {}: got ",
                    signing_key_form.name()
                )?;
                write_signing_custody_form(actual_custody_form, f)
            }
            Self::UnacceptedVerifyingKeyForm {
                member_identifier,
                expected_scheme,
                form_descriptor,
            } => write!(
                f,
                "verifying key form {} is not accepted by member {} (expected scheme {})",
                form_descriptor.name(),
                member_identifier.name(),
                expected_scheme.name()
            ),
            Self::UnacceptedDigitalSignatureForm {
                member_identifier,
                expected_scheme,
                expected_isolation,
                form_descriptor,
            } => write!(
                f,
                "digital signature form {} is not accepted by member {} (expected {}, {})",
                form_descriptor.name(),
                member_identifier.name(),
                expected_scheme.name(),
                expected_isolation.name()
            ),
            Self::MessageLayerOrContextMismatch {
                planned_layer_role,
                message_layer_role,
                planned_context_policy,
                message_context_policy,
                planned_replay_mode,
                message_replay_mode,
            } => write!(
                f,
                "message form ({}, {}, replay {}) disagrees with planned stage ({}, {}, replay {})",
                message_layer_role.name(),
                message_context_policy.name(),
                optional_replay_mode_name(message_replay_mode),
                planned_layer_role.name(),
                planned_context_policy.name(),
                optional_replay_mode_name(planned_replay_mode)
            ),
            Self::UnacceptedMessageForm {
                member_identifier,
                form_descriptor,
            } => write!(
                f,
                "message transcript form {} is not accepted by member {}",
                form_descriptor.name(),
                member_identifier.name()
            ),
            Self::IncompatibleProtocolFormBinding {
                layer_role,
                scheme_id,
                binding,
            } => write!(
                f,
                "protocol form binding {}({}) is incompatible with layer {} and scheme {}",
                protocol_form_binding_family_label(binding),
                protocol_form_binding_descriptor_name(binding),
                layer_role.name(),
                scheme_id.name()
            ),
            Self::ZeroProvenanceCommitment => {
                f.write_str("all-zero 64-byte key commitment in DAG provenance is forbidden")
            }
            Self::TooManyProvenanceCommitments {
                actual_count,
                max_count,
            } => write!(
                f,
                "DAG provenance peer commitment count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ProvenanceSignerCommitmentMismatch { operation } => write!(
                f,
                "DAG provenance signature signer commitment is invalid for operation {}",
                operation.name()
            ),
            Self::MissingCompositeComponentProvenance { scheme_id } => write!(
                f,
                "composite scheme {} requires composite component key commitments in DAG provenance",
                scheme_id.name()
            ),
            Self::UnexpectedCompositeComponentProvenance { scheme_id } => write!(
                f,
                "standalone scheme {} forbids composite component key commitments in DAG provenance",
                scheme_id.name()
            ),
            Self::DuplicateCompositeComponentProvenance { scheme_id } => write!(
                f,
                "composite scheme {} has duplicate outer or component key commitments in DAG provenance",
                scheme_id.name()
            ),
            Self::CompositeComponentKeyReuseForbidden {
                scheme_id,
                isolation,
            } => write!(
                f,
                "RFC 10073 composite component key reuse forbidden for scheme {} under {}",
                scheme_id.name(),
                isolation.name()
            ),
        }
    }
}

impl Error for SignatureCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match *self {
            Self::CollaboratorSetMismatch { .. }
            | Self::OperationMismatch { .. }
            | Self::PqRotationAndMigrationAuthorityDenied { .. }
            | Self::SchemeDisallowedForLayer { .. }
            | Self::ContextPolicyDisallowedForLayerAndScheme { .. }
            | Self::SigningKeySchemeOrIsolationMismatch { .. }
            | Self::SigningKeyMaterialKindMismatch { .. }
            | Self::UnacceptedSigningKeyForm { .. }
            | Self::MemoryOnlySigningCustodyForbidden { .. }
            | Self::InvalidSingleUseSigningScope { .. }
            | Self::InvalidSingleUseSigningPayloadKind { .. }
            | Self::SigningCustodyDescriptorMismatch { .. }
            | Self::UnacceptedVerifyingKeyForm { .. }
            | Self::UnacceptedDigitalSignatureForm { .. }
            | Self::MessageLayerOrContextMismatch { .. }
            | Self::UnacceptedMessageForm { .. }
            | Self::IncompatibleProtocolFormBinding { .. }
            | Self::ZeroProvenanceCommitment
            | Self::TooManyProvenanceCommitments { .. }
            | Self::ProvenanceSignerCommitmentMismatch { .. }
            | Self::MissingCompositeComponentProvenance { .. }
            | Self::UnexpectedCompositeComponentProvenance { .. }
            | Self::DuplicateCompositeComponentProvenance { .. }
            | Self::CompositeComponentKeyReuseForbidden { .. } => None,
        }
    }
}
