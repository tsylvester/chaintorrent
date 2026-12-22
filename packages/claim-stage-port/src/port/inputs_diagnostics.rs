//! Form-descriptor-only `Debug` and `Display` implementations for move-only single-use stage input containers, invocation envelopes, payloads, and constructor params in [`super`] (rendering zero secret or single-use payload bytes).

use std::fmt::{self, Debug, Display, Formatter};

use super::interface_inputs::{
    AddSidecarInput, AddSidecarInputConstructorParams, ClaimEscrowHandoverInput, ClaimEscrowInput,
    ClaimEscrowInputConstructorParams, ClaimStageInput, ClaimStageInvocationEnvelope,
    ClaimStagePayload, ClaimStagePayloadConstructorParams, ClaimStagePayloadParts,
    PublishSuccessorInput, PublishSuccessorInputConstructorParams, ReplaceCredentialInput,
    ReplaceCredentialInputConstructorParams, RetireParameterSetInput,
    RetireParameterSetInputConstructorParams,
};

impl Debug for ClaimEscrowHandoverInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimEscrowHandoverInput")
            .field(
                "issuance_secret_form",
                &self.issuance_secret.form_descriptor(),
            )
            .field(
                "recipient_envelope_key_form",
                &self.recipient_envelope_key.form_descriptor(),
            )
            .field(
                "compatibility_statement_form",
                &self.compatibility_statement.form_descriptor(),
            )
            .field(
                "compatibility_proof_form",
                &self.compatibility_proof.form_descriptor(),
            )
            .finish()
    }
}

impl Display for ClaimEscrowHandoverInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClaimEscrowHandoverInput(issuance_secret={}, envelope_key={}, statement={}, proof={})",
            self.issuance_secret.form_descriptor().name(),
            self.recipient_envelope_key.form_descriptor().name(),
            self.compatibility_statement.form_descriptor().name(),
            self.compatibility_proof.form_descriptor().name()
        )
    }
}

impl Debug for ClaimEscrowInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimEscrowInput")
            .field("slot_forms", &self.input_slot_forms())
            .field("escrow_hash_card_count", &self.escrow_hash_cards.len())
            .field(
                "has_classical_verifier_key",
                &self.classical_verifier_key.is_some(),
            )
            .field("has_handover", &self.handover.is_some())
            .finish()
    }
}

impl Display for ClaimEscrowInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClaimEscrowInput(voucher={}, intent={}, cards={}, handover={})",
            self.voucher.form_descriptor().name(),
            self.intent.form_descriptor().name(),
            self.escrow_hash_cards.len(),
            self.handover.is_some()
        )
    }
}

impl Debug for ClaimEscrowInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimEscrowInputConstructorParams")
            .field("voucher_form", &self.voucher.form_descriptor())
            .field("proof_class", &self.proof_class)
            .field("intent_form", &self.intent.form_descriptor())
            .field("escrow_hash_card_count", &self.escrow_hash_cards.len())
            .field("has_handover", &self.handover.is_some())
            .finish()
    }
}

impl Debug for AddSidecarInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddSidecarInput")
            .field("slot_forms", &self.input_slot_forms())
            .finish()
    }
}

impl Display for AddSidecarInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AddSidecarInput(intent={}, mutation_policy={})",
            self.intent.form_descriptor().name(),
            self.sidecar_bundle.mutation_policy().name()
        )
    }
}

impl Debug for AddSidecarInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddSidecarInputConstructorParams")
            .field("intent_form", &self.intent.form_descriptor())
            .field(
                "hash_card_form",
                &self.escrow_hash_card.input_form_descriptor(),
            )
            .field(
                "sidecar_bundle_form",
                &self.sidecar_bundle.input_form_descriptor(),
            )
            .finish()
    }
}

impl Debug for PublishSuccessorInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishSuccessorInput")
            .field("slot_forms", &self.input_slot_forms())
            .field("piece_group_key_count", &self.piece_group_keys.len())
            .field("sidecar_bundle_count", &self.sidecar_bundles.len())
            .finish()
    }
}

impl Display for PublishSuccessorInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublishSuccessorInput(intent={}, deployment_id_form={}, piece_group_keys={}, sidecar_bundles={})",
            self.intent.form_descriptor().name(),
            self.deployment_id.form_descriptor().name(),
            self.piece_group_keys.len(),
            self.sidecar_bundles.len()
        )
    }
}

impl Debug for PublishSuccessorInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishSuccessorInputConstructorParams")
            .field("intent_form", &self.intent.form_descriptor())
            .field("deployment_id_form", &self.deployment_id.form_descriptor())
            .field("piece_group_key_count", &self.piece_group_keys.len())
            .field("sidecar_bundle_count", &self.sidecar_bundles.len())
            .finish()
    }
}

impl Debug for ReplaceCredentialInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplaceCredentialInput")
            .field("slot_forms", &self.input_slot_forms())
            .finish()
    }
}

impl Display for ReplaceCredentialInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReplaceCredentialInput(intent={}, statement={}, credential={}, interval={})",
            self.intent.form_descriptor().name(),
            self.delivery_statement.form_descriptor().name(),
            self.credential.form_descriptor().name(),
            self.target_interval.form_descriptor().name()
        )
    }
}

impl Debug for ReplaceCredentialInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplaceCredentialInputConstructorParams")
            .field("intent_form", &self.intent.form_descriptor())
            .field("statement_form", &self.delivery_statement.form_descriptor())
            .field("credential_form", &self.credential.form_descriptor())
            .field("witness_form", &self.witness.form_descriptor())
            .field("wrap_coins_form", &self.wrap_coins.form_descriptor())
            .finish()
    }
}

impl Debug for RetireParameterSetInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetireParameterSetInput")
            .field("slot_forms", &self.input_slot_forms())
            .field(
                "retiring_parameter_set_digest_form",
                &self.retiring_parameter_set_digest.form_descriptor(),
            )
            .finish()
    }
}

impl Display for RetireParameterSetInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RetireParameterSetInput(intent={}, retiring_digest_form={})",
            self.intent.form_descriptor().name(),
            self.retiring_parameter_set_digest.form_descriptor().name()
        )
    }
}

impl Debug for RetireParameterSetInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetireParameterSetInputConstructorParams")
            .field("intent_form", &self.intent.form_descriptor())
            .field(
                "retiring_parameter_set_digest_form",
                &self.retiring_parameter_set_digest.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for ClaimStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClaimEscrow(inner) => f.debug_tuple("ClaimEscrow").field(inner).finish(),
            Self::AddSidecar(inner) => f.debug_tuple("AddSidecar").field(inner).finish(),
            Self::PublishSuccessor(inner) => {
                f.debug_tuple("PublishSuccessor").field(inner).finish()
            }
            Self::ReplaceCredential(inner) => {
                f.debug_tuple("ReplaceCredential").field(inner).finish()
            }
            Self::RetireParameterSet(inner) => {
                f.debug_tuple("RetireParameterSet").field(inner).finish()
            }
        }
    }
}

impl Display for ClaimStageInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClaimEscrow(inner) => Display::fmt(inner, f),
            Self::AddSidecar(inner) => Display::fmt(inner, f),
            Self::PublishSuccessor(inner) => Display::fmt(inner, f),
            Self::ReplaceCredential(inner) => Display::fmt(inner, f),
            Self::RetireParameterSet(inner) => Display::fmt(inner, f),
        }
    }
}

impl Debug for ClaimStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh(input) => f.debug_tuple("Fresh").field(input).finish(),
            Self::ResumeByKey => f.write_str("ResumeByKey"),
        }
    }
}

impl Display for ClaimStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fresh(input) => write!(f, "Fresh({input})"),
            Self::ResumeByKey => f.write_str("ResumeByKey"),
        }
    }
}

impl Debug for ClaimStagePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStagePayload")
            .field(
                "execution_scope_kind",
                &self.idempotency_key.execution_scope_kind(),
            )
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for ClaimStagePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClaimStagePayload(scope={}, envelope={})",
            self.idempotency_key.execution_scope_kind().name(),
            self.envelope
        )
    }
}

impl Debug for ClaimStagePayloadConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStagePayloadConstructorParams")
            .field(
                "execution_scope_kind",
                &self.idempotency_key.execution_scope_kind(),
            )
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Debug for ClaimStagePayloadParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimStagePayloadParts")
            .field(
                "execution_scope_kind",
                &self.idempotency_key.execution_scope_kind(),
            )
            .field("envelope", &self.envelope)
            .finish()
    }
}
