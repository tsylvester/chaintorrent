//! Secret-free form-descriptor-only `std::fmt::Debug` and `std::fmt::Display` implementations on move-only runtime containers in [`super`].

use std::fmt::{Debug, Display, Formatter};

use super::interface::{
    BindIdentityFreshInput, CoordinateQ17gPairingFreshInput,
    CoordinateQ17gPairingFreshInputConstructorParams, DeviceMutationFreshInput,
    IdentityStageFreshInput, IdentityStageInvocationEnvelope, IdentityStagePayload,
    IdentityStageUnconsumedInputs, PurgeRevokedDeviceFreshInput, RecoverIdentityFreshInput,
    RegisterEnvelopeKeysFreshInput, RotateAuthorityFreshInput,
    RotateAuthorityFreshInputConstructorParams, RotatePqKeyCommitmentFreshInput,
    UpgradeCustodyInPlaceFreshInput, UpgradeCustodyInPlaceFreshInputConstructorParams,
};

impl Debug for BindIdentityFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindIdentityFreshInput")
            .field("principal_form", &self.principal.form_descriptor())
            .field("signed_intent_form", &self.signed_intent.form_descriptor())
            .field(
                "handshake_form",
                &self.handshake_key_commitment.form_descriptor(),
            )
            .field(
                "pq_key_commitment_form",
                &self.pq_key_commitment.form_descriptor(),
            )
            .field(
                "did_anchor_form",
                &self.did_document_anchor.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for RegisterEnvelopeKeysFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterEnvelopeKeysFreshInput")
            .field("principal_form", &self.principal.form_descriptor())
            .field("signed_intent_form", &self.signed_intent.form_descriptor())
            .field(
                "envelope_public_key_form",
                &self.envelope_public_key.form_descriptor(),
            )
            .field("pop_statement_form", &self.pop_statement.form_descriptor())
            .field(
                "compatibility_statement_form",
                &self.compatibility_statement.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for RotatePqKeyCommitmentFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatePqKeyCommitmentFreshInput")
            .field("principal_form", &self.principal.form_descriptor())
            .field("signed_intent_form", &self.signed_intent.form_descriptor())
            .field(
                "current_pq_key_commitment_form",
                &self.current_pq_key_commitment.form_descriptor(),
            )
            .field(
                "next_pq_key_commitment_form",
                &self.next_pq_key_commitment.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for CoordinateQ17gPairingFreshInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinateQ17gPairingFreshInputConstructorParams")
            .field("principal_form", &self.principal.form_descriptor())
            .field(
                "pairwise_public_key_form",
                &self.pairwise_public_key.form_descriptor(),
            )
            .field("pairwise_pop_form", &self.pairwise_pop.form_descriptor())
            .field(
                "recipient_envelope_secret_form",
                &self.recipient_envelope_secret.form_descriptor(),
            )
            .field(
                "pairwise_wrap_coins_form",
                &self.pairwise_wrap_coins.form_descriptor(),
            )
            .field(
                "presence_confirmation_form",
                &self.presence_confirmation.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for CoordinateQ17gPairingFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinateQ17gPairingFreshInput")
            .field("principal_form", &self.principal.form_descriptor())
            .field(
                "pairwise_public_key_form",
                &self.pairwise_public_key.form_descriptor(),
            )
            .field("pairwise_pop_form", &self.pairwise_pop.form_descriptor())
            .field(
                "recipient_envelope_secret_form",
                &self.recipient_envelope_secret.form_descriptor(),
            )
            .field(
                "pairwise_wrap_coins_form",
                &self.pairwise_wrap_coins.form_descriptor(),
            )
            .field(
                "presence_confirmation_form",
                &self.presence_confirmation.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for DeviceMutationFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceMutationFreshInput")
            .field("principal_form", &self.principal.form_descriptor())
            .field("signed_intent_form", &self.signed_intent.form_descriptor())
            .field(
                "device_key_commitment_form",
                &self.device_key_commitment.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for PurgeRevokedDeviceFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PurgeRevokedDeviceFreshInput")
            .field("principal_form", &self.principal.form_descriptor())
            .field(
                "device_key_commitment_form",
                &self.device_key_commitment.form_descriptor(),
            )
            .field("revocation_tier", &self.revocation_tier)
            .field(
                "revocation_view_age_seconds",
                &self.revocation_view_age_seconds,
            )
            .finish()
    }
}

impl Debug for UpgradeCustodyInPlaceFreshInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeCustodyInPlaceFreshInputConstructorParams")
            .field("principal_form", &self.principal.form_descriptor())
            .field("previous_adapter_version", &self.previous_adapter_version)
            .field(
                "custody_secret_form",
                &self.custody_secret.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for UpgradeCustodyInPlaceFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeCustodyInPlaceFreshInput")
            .field("principal_form", &self.principal.form_descriptor())
            .field("previous_adapter_version", &self.previous_adapter_version)
            .field(
                "custody_secret_form",
                &self.custody_secret.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for RecoverIdentityFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverIdentityFreshInput")
            .field("principal_form", &self.principal.form_descriptor())
            .field(
                "pq_key_commitment_form",
                &self.pq_key_commitment.form_descriptor(),
            )
            .field(
                "recipient_envelope_public_key_form",
                &self.recipient_envelope_public_key.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for RotateAuthorityFreshInputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateAuthorityFreshInputConstructorParams")
            .field(
                "current_authority_form",
                &self.current_authority.form_descriptor(),
            )
            .field(
                "successor_authority_form",
                &self.successor_authority.form_descriptor(),
            )
            .field("signed_intent_form", &self.signed_intent.form_descriptor())
            .field(
                "successor_pq_key_commitment_form",
                &self.successor_pq_key_commitment.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for RotateAuthorityFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateAuthorityFreshInput")
            .field(
                "current_authority_form",
                &self.current_authority.form_descriptor(),
            )
            .field(
                "successor_authority_form",
                &self.successor_authority.form_descriptor(),
            )
            .field("signed_intent_form", &self.signed_intent.form_descriptor())
            .field(
                "successor_pq_key_commitment_form",
                &self.successor_pq_key_commitment.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for IdentityStageFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityStageFreshInput")
            .field("operation", &self.operation_kind().name())
            .field("input_form_bundle", &self.input_form_bundle())
            .finish()
    }
}

impl Display for IdentityStageFreshInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "IdentityStageFreshInput(operation={}, forms={:?})",
            self.operation_kind().name(),
            self.input_form_bundle()
        )
    }
}

impl Debug for IdentityStageUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("IdentityStageUnconsumedInputs::None"),
            Self::SignedIntent(intent) => f
                .debug_struct("IdentityStageUnconsumedInputs::SignedIntent")
                .field("signed_intent_form", &intent.form_descriptor())
                .finish(),
            Self::PairwisePairing {
                pairwise_wrap_coins,
                presence_confirmation,
            } => f
                .debug_struct("IdentityStageUnconsumedInputs::PairwisePairing")
                .field(
                    "pairwise_wrap_coins_form",
                    &pairwise_wrap_coins.form_descriptor(),
                )
                .field(
                    "presence_confirmation_form",
                    &presence_confirmation.form_descriptor(),
                )
                .finish(),
        }
    }
}

impl Display for IdentityStageUnconsumedInputs {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("IdentityStageUnconsumedInputs(none)"),
            Self::SignedIntent(intent) => write!(
                f,
                "IdentityStageUnconsumedInputs(signed_intent={})",
                intent.form_descriptor().name()
            ),
            Self::PairwisePairing {
                pairwise_wrap_coins,
                presence_confirmation,
            } => write!(
                f,
                "IdentityStageUnconsumedInputs(pairwise_pairing: coins={}, presence={})",
                pairwise_wrap_coins.form_descriptor().name(),
                presence_confirmation.form_descriptor()
            ),
        }
    }
}

impl Debug for IdentityStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => f
                .debug_struct("IdentityStageInvocationEnvelope::Fresh")
                .field("input", input)
                .finish(),
            Self::ResumeByKey => f.write_str("IdentityStageInvocationEnvelope::ResumeByKey"),
        }
    }
}

impl Display for IdentityStageInvocationEnvelope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fresh(input) => write!(f, "fresh({input})"),
            Self::ResumeByKey => f.write_str("resume_by_key"),
        }
    }
}

impl Debug for IdentityStagePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityStagePayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("envelope", &self.envelope)
            .finish()
    }
}

impl Display for IdentityStagePayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "IdentityStagePayload(idempotency_key={:?}, envelope={})",
            self.idempotency_key, self.envelope
        )
    }
}
