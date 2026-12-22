//! `#[cfg(any(test, feature = "test-support"))]` constant-time `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` implementations on move-only runtime containers in [`super`].

use subtle::{Choice, ConstantTimeEq};

use super::interface::{
    BindIdentityFreshInput, CoordinateQ17gPairingFreshInput, DeviceMutationFreshInput,
    IdentityStageFreshInput, IdentityStageInvocationEnvelope, IdentityStagePayload,
    IdentityStageUnconsumedInputs, PurgeRevokedDeviceFreshInput, RecoverIdentityFreshInput,
    RegisterEnvelopeKeysFreshInput, RotateAuthorityFreshInput, RotatePqKeyCommitmentFreshInput,
    UpgradeCustodyInPlaceFreshInput,
};

fn eq_choice<T: Eq>(left: &T, right: &T) -> Choice {
    Choice::from(u8::from(left == right))
}

impl ConstantTimeEq for BindIdentityFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.principal, &other.principal)
            & self.signed_intent.ct_eq(&other.signed_intent)
            & eq_choice(
                &self.handshake_key_commitment,
                &other.handshake_key_commitment,
            )
            & eq_choice(&self.pq_key_commitment, &other.pq_key_commitment)
            & eq_choice(&self.did_document_anchor, &other.did_document_anchor)
    }
}

impl PartialEq for BindIdentityFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BindIdentityFreshInput {}

impl ConstantTimeEq for RegisterEnvelopeKeysFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.principal, &other.principal)
            & self.signed_intent.ct_eq(&other.signed_intent)
            & eq_choice(&self.envelope_public_key, &other.envelope_public_key)
            & eq_choice(&self.pop_statement, &other.pop_statement)
            & eq_choice(
                &self.compatibility_statement,
                &other.compatibility_statement,
            )
    }
}

impl PartialEq for RegisterEnvelopeKeysFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for RegisterEnvelopeKeysFreshInput {}

impl ConstantTimeEq for RotatePqKeyCommitmentFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.principal, &other.principal)
            & self.signed_intent.ct_eq(&other.signed_intent)
            & eq_choice(
                &self.current_pq_key_commitment,
                &other.current_pq_key_commitment,
            )
            & eq_choice(&self.next_pq_key_commitment, &other.next_pq_key_commitment)
    }
}

impl PartialEq for RotatePqKeyCommitmentFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for RotatePqKeyCommitmentFreshInput {}

impl ConstantTimeEq for CoordinateQ17gPairingFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.principal, &other.principal)
            & eq_choice(&self.pairwise_public_key, &other.pairwise_public_key)
            & eq_choice(&self.pairwise_pop, &other.pairwise_pop)
            & self
                .recipient_envelope_secret
                .ct_eq(&other.recipient_envelope_secret)
            & self.pairwise_wrap_coins.ct_eq(&other.pairwise_wrap_coins)
            & self
                .presence_confirmation
                .ct_eq(&other.presence_confirmation)
    }
}

impl PartialEq for CoordinateQ17gPairingFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CoordinateQ17gPairingFreshInput {}

impl ConstantTimeEq for DeviceMutationFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.principal, &other.principal)
            & self.signed_intent.ct_eq(&other.signed_intent)
            & eq_choice(&self.device_key_commitment, &other.device_key_commitment)
    }
}

impl PartialEq for DeviceMutationFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for DeviceMutationFreshInput {}

impl ConstantTimeEq for PurgeRevokedDeviceFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.principal, &other.principal)
            & eq_choice(&self.device_key_commitment, &other.device_key_commitment)
            & eq_choice(&self.revocation_tier, &other.revocation_tier)
            & eq_choice(
                &self.revocation_view_age_seconds,
                &other.revocation_view_age_seconds,
            )
    }
}

impl PartialEq for PurgeRevokedDeviceFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PurgeRevokedDeviceFreshInput {}

impl ConstantTimeEq for UpgradeCustodyInPlaceFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.principal, &other.principal)
            & eq_choice(
                &self.previous_adapter_version,
                &other.previous_adapter_version,
            )
            & self.wrapping_key_id[..].ct_eq(&other.wrapping_key_id[..])
            & self.derivation_params_digest[..].ct_eq(&other.derivation_params_digest[..])
            & self.custody_secret.ct_eq(&other.custody_secret)
    }
}

impl PartialEq for UpgradeCustodyInPlaceFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for UpgradeCustodyInPlaceFreshInput {}

impl ConstantTimeEq for RecoverIdentityFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.principal, &other.principal)
            & eq_choice(&self.pq_key_commitment, &other.pq_key_commitment)
            & eq_choice(
                &self.recipient_envelope_public_key,
                &other.recipient_envelope_public_key,
            )
    }
}

impl PartialEq for RecoverIdentityFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for RecoverIdentityFreshInput {}

impl ConstantTimeEq for RotateAuthorityFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.current_authority, &other.current_authority)
            & eq_choice(&self.successor_authority, &other.successor_authority)
            & self.signed_intent.ct_eq(&other.signed_intent)
            & eq_choice(
                &self.successor_pq_key_commitment,
                &other.successor_pq_key_commitment,
            )
            & eq_choice(
                &self.preserved_parameter_set,
                &other.preserved_parameter_set,
            )
            & eq_choice(&self.preserved_suite, &other.preserved_suite)
            & eq_choice(&self.preserved_deployment, &other.preserved_deployment)
    }
}

impl PartialEq for RotateAuthorityFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for RotateAuthorityFreshInput {}

impl ConstantTimeEq for IdentityStageFreshInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match self {
            Self::BindIdentity(a) => match other {
                Self::BindIdentity(b) => a.ct_eq(b),
                Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::RegisterEnvelopeKeys(a) => match other {
                Self::RegisterEnvelopeKeys(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::RotatePqKeyCommitment(a) => match other {
                Self::RotatePqKeyCommitment(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::CoordinateQ17gPairing(a) => match other {
                Self::CoordinateQ17gPairing(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::AdmitDevice(a) => match other {
                Self::AdmitDevice(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::RescopeDevice(a) => match other {
                Self::RescopeDevice(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::RevokeDevice(a) => match other {
                Self::RevokeDevice(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::PurgeRevokedDeviceLocalState(a) => match other {
                Self::PurgeRevokedDeviceLocalState(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::UpgradeCustodyInPlace(a) => match other {
                Self::UpgradeCustodyInPlace(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::RecoverIdentity(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::RecoverIdentity(a) => match other {
                Self::RecoverIdentity(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RotateAuthority(_) => Choice::from(0_u8),
            },
            Self::RotateAuthority(a) => match other {
                Self::RotateAuthority(b) => a.ct_eq(b),
                Self::BindIdentity(_)
                | Self::RegisterEnvelopeKeys(_)
                | Self::RotatePqKeyCommitment(_)
                | Self::CoordinateQ17gPairing(_)
                | Self::AdmitDevice(_)
                | Self::RescopeDevice(_)
                | Self::RevokeDevice(_)
                | Self::PurgeRevokedDeviceLocalState(_)
                | Self::UpgradeCustodyInPlace(_)
                | Self::RecoverIdentity(_) => Choice::from(0_u8),
            },
        }
    }
}

impl PartialEq for IdentityStageFreshInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IdentityStageFreshInput {}

impl ConstantTimeEq for IdentityStageUnconsumedInputs {
    fn ct_eq(&self, other: &Self) -> Choice {
        match self {
            Self::None => match other {
                Self::None => Choice::from(1_u8),
                Self::SignedIntent(_) | Self::PairwisePairing { .. } => Choice::from(0_u8),
            },
            Self::SignedIntent(a) => match other {
                Self::SignedIntent(b) => a.as_ref().ct_eq(b.as_ref()),
                Self::None | Self::PairwisePairing { .. } => Choice::from(0_u8),
            },
            Self::PairwisePairing {
                pairwise_wrap_coins: coins_a,
                presence_confirmation: pres_a,
            } => match other {
                Self::PairwisePairing {
                    pairwise_wrap_coins: coins_b,
                    presence_confirmation: pres_b,
                } => coins_a.as_ref().ct_eq(coins_b.as_ref()) & pres_a.ct_eq(pres_b),
                Self::None | Self::SignedIntent(_) => Choice::from(0_u8),
            },
        }
    }
}

impl PartialEq for IdentityStageUnconsumedInputs {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IdentityStageUnconsumedInputs {}

impl ConstantTimeEq for IdentityStageInvocationEnvelope {
    fn ct_eq(&self, other: &Self) -> Choice {
        match self {
            Self::Fresh(a) => match other {
                Self::Fresh(b) => a.as_ref().ct_eq(b.as_ref()),
                Self::ResumeByKey => Choice::from(0_u8),
            },
            Self::ResumeByKey => match other {
                Self::ResumeByKey => Choice::from(1_u8),
                Self::Fresh(_) => Choice::from(0_u8),
            },
        }
    }
}

impl PartialEq for IdentityStageInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IdentityStageInvocationEnvelope {}

impl ConstantTimeEq for IdentityStagePayload {
    fn ct_eq(&self, other: &Self) -> Choice {
        eq_choice(&self.idempotency_key, &other.idempotency_key)
            & self.envelope.ct_eq(&other.envelope)
    }
}

impl PartialEq for IdentityStagePayload {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IdentityStagePayload {}
