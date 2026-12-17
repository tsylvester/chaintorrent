//! Closed identifier methods (`ALL`, `name`, `tag`, `try_from_name`, `TryFrom<&str>`) for [`SchnorrContextField`], [`SchnorrMintEquationSlot`], and [`SchnorrTransferEquationSlot`].

use super::identifiers_and_context::admit_identifier_by_name;
use super::interface::{
    SchnorrContextField, SchnorrContextFieldAdmissionReturn, SchnorrMintEquationSlot,
    SchnorrMintEquationSlotAdmissionReturn, SchnorrProverIdentifierDomain,
    SchnorrTransferEquationSlot, SchnorrTransferEquationSlotAdmissionReturn,
};
use super::interface_error::SchnorrProverError;

impl SchnorrContextField {
    /// Complete ordered array of all eleven closed [`SchnorrContextField`] variants.
    pub const ALL: [Self; 11] = [
        Self::SuiteId,
        Self::EntitlementContract,
        Self::AssetRoot,
        Self::ParameterSetDigest,
        Self::SourceEntitlement,
        Self::TargetEntitlement,
        Self::AuthorPrincipal,
        Self::RecipientPrincipal,
        Self::RecipientPqKeyCommitment,
        Self::SharedT3ContextDigest,
        Self::PreviousEnvelopeDigest,
    ];

    /// Total canonical lowercase snake-case spelling for this context field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SuiteId => "suite_id",
            Self::EntitlementContract => "entitlement_contract",
            Self::AssetRoot => "asset_root",
            Self::ParameterSetDigest => "parameter_set_digest",
            Self::SourceEntitlement => "source_entitlement",
            Self::TargetEntitlement => "target_entitlement",
            Self::AuthorPrincipal => "author_principal",
            Self::RecipientPrincipal => "recipient_principal",
            Self::RecipientPqKeyCommitment => "recipient_pq_key_commitment",
            Self::SharedT3ContextDigest => "shared_t3_context_digest",
            Self::PreviousEnvelopeDigest => "previous_envelope_digest",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=11_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SuiteId => 1_u8,
            Self::EntitlementContract => 2_u8,
            Self::AssetRoot => 3_u8,
            Self::ParameterSetDigest => 4_u8,
            Self::SourceEntitlement => 5_u8,
            Self::TargetEntitlement => 6_u8,
            Self::AuthorPrincipal => 7_u8,
            Self::RecipientPrincipal => 8_u8,
            Self::RecipientPqKeyCommitment => 9_u8,
            Self::SharedT3ContextDigest => 10_u8,
            Self::PreviousEnvelopeDigest => 11_u8,
        }
    }

    /// Admits boundary text into [`SchnorrContextField`].
    pub fn try_from_name(name: &str) -> SchnorrContextFieldAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            SchnorrProverIdentifierDomain::ContextField,
            name,
        )
    }
}

impl TryFrom<&str> for SchnorrContextField {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrContextFieldAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrMintEquationSlot {
    /// Complete ordered array of all five closed [`SchnorrMintEquationSlot`] variants.
    pub const ALL: [Self; 5] = [
        Self::MasterPublicKeyHpub,
        Self::CiphertextC1,
        Self::CiphertextC2,
        Self::CiphertextD1,
        Self::CiphertextD2,
    ];

    /// Total canonical lowercase snake-case spelling for this mint equation slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MasterPublicKeyHpub => "master_public_key_hpub",
            Self::CiphertextC1 => "ciphertext_c1",
            Self::CiphertextC2 => "ciphertext_c2",
            Self::CiphertextD1 => "ciphertext_d1",
            Self::CiphertextD2 => "ciphertext_d2",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=5_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MasterPublicKeyHpub => 1_u8,
            Self::CiphertextC1 => 2_u8,
            Self::CiphertextC2 => 3_u8,
            Self::CiphertextD1 => 4_u8,
            Self::CiphertextD2 => 5_u8,
        }
    }

    /// Admits boundary text into [`SchnorrMintEquationSlot`].
    pub fn try_from_name(name: &str) -> SchnorrMintEquationSlotAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            SchnorrProverIdentifierDomain::MintEquation,
            name,
        )
    }
}

impl TryFrom<&str> for SchnorrMintEquationSlot {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrMintEquationSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrTransferEquationSlot {
    /// Complete ordered array of all six closed [`SchnorrTransferEquationSlot`] variants.
    pub const ALL: [Self; 6] = [
        Self::AuthorPublicKeyG1,
        Self::CiphertextC1,
        Self::ChainedCiphertextC2,
        Self::AuthorPublicKeyG2,
        Self::CiphertextD1,
        Self::ChainedCiphertextD2,
    ];

    /// Total canonical lowercase snake-case spelling for this transfer equation slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AuthorPublicKeyG1 => "author_public_key_g1",
            Self::CiphertextC1 => "ciphertext_c1",
            Self::ChainedCiphertextC2 => "chained_ciphertext_c2",
            Self::AuthorPublicKeyG2 => "author_public_key_g2",
            Self::CiphertextD1 => "ciphertext_d1",
            Self::ChainedCiphertextD2 => "chained_ciphertext_d2",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=6_u8`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::AuthorPublicKeyG1 => 1_u8,
            Self::CiphertextC1 => 2_u8,
            Self::ChainedCiphertextC2 => 3_u8,
            Self::AuthorPublicKeyG2 => 4_u8,
            Self::CiphertextD1 => 5_u8,
            Self::ChainedCiphertextD2 => 6_u8,
        }
    }

    /// Admits boundary text into [`SchnorrTransferEquationSlot`].
    pub fn try_from_name(name: &str) -> SchnorrTransferEquationSlotAdmissionReturn {
        admit_identifier_by_name(
            &Self::ALL,
            Self::name,
            SchnorrProverIdentifierDomain::TransferEquation,
            name,
        )
    }
}

impl TryFrom<&str> for SchnorrTransferEquationSlot {
    type Error = SchnorrProverError;

    fn try_from(value: &str) -> SchnorrTransferEquationSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}
