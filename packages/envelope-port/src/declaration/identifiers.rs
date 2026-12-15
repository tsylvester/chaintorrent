//! Closed domain, member, role, `Q17g` KEM code-point, operation, named slot, and cross-slot relation identifier spellings, boundary text and `u8` wire-code admissions, and single-use slot classification for [`super`].

use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, HPKE_KEM_ID_ML_KEM_1024, HPKE_KEM_ID_MLKEM1024_P384,
};

use super::interface::{
    EnvelopeChannelRole, EnvelopeChannelRoleAdmissionReturn, EnvelopeCrossSlotRelation,
    EnvelopeCrossSlotRelationAdmissionReturn, EnvelopeDeclarationDomain,
    EnvelopeDeclarationDomainAdmissionReturn, EnvelopeDeclarationError, EnvelopeIdentifier,
    EnvelopeIdentifierAdmissionReturn, EnvelopeInputSlot, EnvelopeInputSlotAdmissionReturn,
    EnvelopeOperation, EnvelopeOperationAdmissionReturn, EnvelopeOutputSlot,
    EnvelopeOutputSlotAdmissionReturn, PairwiseHpkeKemId, PairwiseHpkeKemIdAdmissionReturn,
};
use super::interface_declaration_and_error::InternalAdmissionReturn;

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: EnvelopeDeclarationDomain,
    name: &str,
) -> InternalAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(EnvelopeDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: EnvelopeDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for &candidate in all {
        if code_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(EnvelopeDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_u8_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary nonzero `u8` wire code into its owning closed variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = EnvelopeDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = EnvelopeDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl EnvelopeDeclarationDomain {
    /// Complete ordered array of all `12` closed [`EnvelopeDeclarationDomain`] variants.
    pub const ALL: [Self; 12] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::ChannelRole,
        Self::PairwiseKemId,
        Self::Operation,
        Self::InputSlot,
        Self::OutputSlot,
        Self::CrossSlotRelation,
        Self::EffectPosture,
        Self::FinalityMode,
        Self::CrashRepetition,
        Self::SyncedSecretsForm,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "member_identifier",
            Self::ChannelRole => "channel_role",
            Self::PairwiseKemId => "pairwise_kem_id",
            Self::Operation => "operation",
            Self::InputSlot => "input_slot",
            Self::OutputSlot => "output_slot",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::EffectPosture => "effect_posture",
            Self::FinalityMode => "finality_mode",
            Self::CrashRepetition => "crash_repetition",
            Self::SyncedSecretsForm => "synced_secrets_form",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=12_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::MemberIdentifier => 2,
            Self::ChannelRole => 3,
            Self::PairwiseKemId => 4,
            Self::Operation => 5,
            Self::InputSlot => 6,
            Self::OutputSlot => 7,
            Self::CrossSlotRelation => 8,
            Self::EffectPosture => 9,
            Self::FinalityMode => 10,
            Self::CrashRepetition => 11,
            Self::SyncedSecretsForm => 12,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeDeclarationDomain,
    EnvelopeDeclarationDomainAdmissionReturn,
    EnvelopeDeclarationDomain::Domain
);

impl EnvelopeIdentifier {
    /// Complete ordered array of all `9` closed [`EnvelopeIdentifier`] variants.
    pub const ALL: [Self; 9] = [
        Self::MlweCat5,
        Self::MlweCat3,
        Self::MlKem1024,
        Self::MlKem1024P384,
        Self::DualMlweElgamalBls12_381,
        Self::ElgamalBls12_381Arkworks,
        Self::ElgamalBls12_381Halo2curves,
        Self::ElgamalBn254Arkworks,
        Self::ElgamalBn254Halo2curves,
    ];

    /// Total canonical lowercase snake-case spelling for this concrete member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlweCat5 => "mlwe_cat5",
            Self::MlweCat3 => "mlwe_cat3",
            Self::MlKem1024 => "ml_kem_1024",
            Self::MlKem1024P384 => "ml_kem_1024_p384",
            Self::DualMlweElgamalBls12_381 => "dual_mlwe_elgamal_bls12_381",
            Self::ElgamalBls12_381Arkworks => "elgamal_bls12_381_arkworks",
            Self::ElgamalBls12_381Halo2curves => "elgamal_bls12_381_halo2curves",
            Self::ElgamalBn254Arkworks => "elgamal_bn254_arkworks",
            Self::ElgamalBn254Halo2curves => "elgamal_bn254_halo2curves",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::MlweCat5 => 1,
            Self::MlweCat3 => 2,
            Self::MlKem1024 => 3,
            Self::MlKem1024P384 => 4,
            Self::DualMlweElgamalBls12_381 => 5,
            Self::ElgamalBls12_381Arkworks => 6,
            Self::ElgamalBls12_381Halo2curves => 7,
            Self::ElgamalBn254Arkworks => 8,
            Self::ElgamalBn254Halo2curves => 9,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeIdentifier,
    EnvelopeIdentifierAdmissionReturn,
    EnvelopeDeclarationDomain::MemberIdentifier
);

impl EnvelopeChannelRole {
    /// Complete ordered array of both closed [`EnvelopeChannelRole`] variants.
    pub const ALL: [Self; 2] = [Self::RecipientDelivery, Self::PairwiseDevicePairing];

    /// Total canonical lowercase snake-case spelling for this channel role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RecipientDelivery => "recipient_delivery",
            Self::PairwiseDevicePairing => "pairwise_device_pairing",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RecipientDelivery => 1,
            Self::PairwiseDevicePairing => 2,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeChannelRole,
    EnvelopeChannelRoleAdmissionReturn,
    EnvelopeDeclarationDomain::ChannelRole
);

impl PairwiseHpkeKemId {
    /// Complete ordered array of both closed [`PairwiseHpkeKemId`] variants.
    pub const ALL: [Self; 2] = [Self::PureMlKem1024, Self::HybridMlKem1024P384];

    /// Total canonical lowercase snake-case spelling for this `Q17g` `HPKE` KEM identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PureMlKem1024 => "ml_kem_1024",
            Self::HybridMlKem1024P384 => "ml_kem_1024_p384",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PureMlKem1024 => 1,
            Self::HybridMlKem1024P384 => 2,
        }
    }

    /// Projects the `draft-ietf-hpke-pq-05` `u16` IANA `HPKE` KEM code point (`0x0042` or `0x0051`).
    #[must_use]
    pub const fn iana_kem_id(self) -> u16 {
        match self {
            Self::PureMlKem1024 => HPKE_KEM_ID_ML_KEM_1024,
            Self::HybridMlKem1024P384 => HPKE_KEM_ID_MLKEM1024_P384,
        }
    }

    /// Projects the paired `Q17g` [`EnvelopeAlgebraIdentifier`] (`MlKem1024Pairwise` or `MlKem1024P384Pairwise`).
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::PureMlKem1024 => EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            Self::HybridMlKem1024P384 => EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
        }
    }

    /// Admits a boundary `u16` IANA `HPKE` KEM identifier (`0x0042` or `0x0051`) into [`PairwiseHpkeKemId`], failing closed on all other code points (`IW-05`).
    pub fn try_from_iana_kem_id(iana_kem_id: u16) -> PairwiseHpkeKemIdAdmissionReturn {
        if iana_kem_id == Self::PureMlKem1024.iana_kem_id() {
            Ok(Self::PureMlKem1024)
        } else if iana_kem_id == Self::HybridMlKem1024P384.iana_kem_id() {
            Ok(Self::HybridMlKem1024P384)
        } else {
            Err(EnvelopeDeclarationError::UnknownHpkeKemId { iana_kem_id })
        }
    }
}

impl_closed_u8_identifier_admissions!(
    PairwiseHpkeKemId,
    PairwiseHpkeKemIdAdmissionReturn,
    EnvelopeDeclarationDomain::PairwiseKemId
);

impl TryFrom<u16> for PairwiseHpkeKemId {
    type Error = EnvelopeDeclarationError;

    fn try_from(value: u16) -> PairwiseHpkeKemIdAdmissionReturn {
        Self::try_from_iana_kem_id(value)
    }
}

impl EnvelopeOperation {
    /// Complete ordered array of all `4` closed [`EnvelopeOperation`] variants.
    pub const ALL: [Self; 4] = [
        Self::GenerateKeys,
        Self::VerifyPop,
        Self::Wrap,
        Self::Unwrap,
    ];

    /// Total canonical lowercase snake-case spelling for this `IEnvelopePort` operation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::GenerateKeys => "generate_keys",
            Self::VerifyPop => "verify_pop",
            Self::Wrap => "wrap",
            Self::Unwrap => "unwrap",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::GenerateKeys => 1,
            Self::VerifyPop => 2,
            Self::Wrap => 3,
            Self::Unwrap => 4,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeOperation,
    EnvelopeOperationAdmissionReturn,
    EnvelopeDeclarationDomain::Operation
);

impl EnvelopeInputSlot {
    /// Complete ordered array of all `14` closed [`EnvelopeInputSlot`] variants.
    pub const ALL: [Self; 14] = [
        Self::KeyGenerationSeed,
        Self::CompatibilitySuite,
        Self::RecipientPrincipal,
        Self::SignerKeyCommitment,
        Self::RootPqAnchor,
        Self::ReaderPqAnchor,
        Self::RecipientPublicKey,
        Self::RecipientSecretKey,
        Self::PopStatement,
        Self::ParameterSetDigest,
        Self::CredentialPayload,
        Self::PairwiseSecretsPayload,
        Self::WrapCoins,
        Self::WrappedEnvelope,
    ];

    /// Total canonical lowercase snake-case spelling for this named input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyGenerationSeed => "key_generation_seed",
            Self::CompatibilitySuite => "compatibility_suite",
            Self::RecipientPrincipal => "recipient_principal",
            Self::SignerKeyCommitment => "signer_key_commitment",
            Self::RootPqAnchor => "root_pq_anchor",
            Self::ReaderPqAnchor => "reader_pq_anchor",
            Self::RecipientPublicKey => "recipient_public_key",
            Self::RecipientSecretKey => "recipient_secret_key",
            Self::PopStatement => "pop_statement",
            Self::ParameterSetDigest => "parameter_set_digest",
            Self::CredentialPayload => "credential_payload",
            Self::PairwiseSecretsPayload => "pairwise_secrets_payload",
            Self::WrapCoins => "wrap_coins",
            Self::WrappedEnvelope => "wrapped_envelope",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=14_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::KeyGenerationSeed => 1,
            Self::CompatibilitySuite => 2,
            Self::RecipientPrincipal => 3,
            Self::SignerKeyCommitment => 4,
            Self::RootPqAnchor => 5,
            Self::ReaderPqAnchor => 6,
            Self::RecipientPublicKey => 7,
            Self::RecipientSecretKey => 8,
            Self::PopStatement => 9,
            Self::ParameterSetDigest => 10,
            Self::CredentialPayload => 11,
            Self::PairwiseSecretsPayload => 12,
            Self::WrapCoins => 13,
            Self::WrappedEnvelope => 14,
        }
    }

    /// Returns `true` exclusively for single-use wrap randomness [`EnvelopeInputSlot::WrapCoins`].
    #[must_use]
    pub const fn is_single_use(self) -> bool {
        match self {
            Self::WrapCoins => true,
            Self::KeyGenerationSeed
            | Self::CompatibilitySuite
            | Self::RecipientPrincipal
            | Self::SignerKeyCommitment
            | Self::RootPqAnchor
            | Self::ReaderPqAnchor
            | Self::RecipientPublicKey
            | Self::RecipientSecretKey
            | Self::PopStatement
            | Self::ParameterSetDigest
            | Self::CredentialPayload
            | Self::PairwiseSecretsPayload
            | Self::WrappedEnvelope => false,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeInputSlot,
    EnvelopeInputSlotAdmissionReturn,
    EnvelopeDeclarationDomain::InputSlot
);

impl EnvelopeOutputSlot {
    /// Complete ordered array of all `8` closed [`EnvelopeOutputSlot`] variants.
    pub const ALL: [Self; 8] = [
        Self::GeneratedPublicKey,
        Self::GeneratedSecretKey,
        Self::RegistrationPop,
        Self::VerifiedPopBinding,
        Self::WrappedEnvelope,
        Self::WrapCoinsCommitScope,
        Self::DecryptedCredential,
        Self::SyncedEnvelopeSecrets,
    ];

    /// Total canonical lowercase snake-case spelling for this named output slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::GeneratedPublicKey => "generated_public_key",
            Self::GeneratedSecretKey => "generated_secret_key",
            Self::RegistrationPop => "registration_pop",
            Self::VerifiedPopBinding => "verified_pop_binding",
            Self::WrappedEnvelope => "wrapped_envelope",
            Self::WrapCoinsCommitScope => "wrap_coins_commit_scope",
            Self::DecryptedCredential => "decrypted_credential",
            Self::SyncedEnvelopeSecrets => "synced_envelope_secrets",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::GeneratedPublicKey => 1,
            Self::GeneratedSecretKey => 2,
            Self::RegistrationPop => 3,
            Self::VerifiedPopBinding => 4,
            Self::WrappedEnvelope => 5,
            Self::WrapCoinsCommitScope => 6,
            Self::DecryptedCredential => 7,
            Self::SyncedEnvelopeSecrets => 8,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeOutputSlot,
    EnvelopeOutputSlotAdmissionReturn,
    EnvelopeDeclarationDomain::OutputSlot
);

impl EnvelopeCrossSlotRelation {
    /// Complete ordered array of all `9` closed [`EnvelopeCrossSlotRelation`] variants.
    pub const ALL: [Self; 9] = [
        Self::PublicKeyMatchesMemberAlgebra,
        Self::SecretKeyMatchesMemberAlgebra,
        Self::PopMatchesPublicKeyAndCommitments,
        Self::ChainFormsMatchesPrincipalAndHandshake,
        Self::PairwiseAnchorsRequireInitialMlDsa87,
        Self::CredentialMatchesEnvelopeAlgebra,
        Self::WrapCoinsMatchesEnvelopeAndCommitMode,
        Self::PairwiseSecretsRequireRecipientEnvelopeMaterial,
        Self::UnwrapOutputInheritsEnvelopeForm,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicKeyMatchesMemberAlgebra => "public_key_matches_member_algebra",
            Self::SecretKeyMatchesMemberAlgebra => "secret_key_matches_member_algebra",
            Self::PopMatchesPublicKeyAndCommitments => "pop_matches_public_key_and_commitments",
            Self::ChainFormsMatchesPrincipalAndHandshake => {
                "chain_forms_matches_principal_and_handshake"
            }
            Self::PairwiseAnchorsRequireInitialMlDsa87 => {
                "pairwise_anchors_require_initial_ml_dsa_87"
            }
            Self::CredentialMatchesEnvelopeAlgebra => "credential_matches_envelope_algebra",
            Self::WrapCoinsMatchesEnvelopeAndCommitMode => {
                "wrap_coins_matches_envelope_and_commit_mode"
            }
            Self::PairwiseSecretsRequireRecipientEnvelopeMaterial => {
                "pairwise_secrets_require_recipient_envelope_material"
            }
            Self::UnwrapOutputInheritsEnvelopeForm => "unwrap_output_inherits_envelope_form",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=9_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PublicKeyMatchesMemberAlgebra => 1,
            Self::SecretKeyMatchesMemberAlgebra => 2,
            Self::PopMatchesPublicKeyAndCommitments => 3,
            Self::ChainFormsMatchesPrincipalAndHandshake => 4,
            Self::PairwiseAnchorsRequireInitialMlDsa87 => 5,
            Self::CredentialMatchesEnvelopeAlgebra => 6,
            Self::WrapCoinsMatchesEnvelopeAndCommitMode => 7,
            Self::PairwiseSecretsRequireRecipientEnvelopeMaterial => 8,
            Self::UnwrapOutputInheritsEnvelopeForm => 9,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeCrossSlotRelation,
    EnvelopeCrossSlotRelationAdmissionReturn,
    EnvelopeDeclarationDomain::CrossSlotRelation
);

pub(super) use impl_closed_u8_identifier_admissions;
