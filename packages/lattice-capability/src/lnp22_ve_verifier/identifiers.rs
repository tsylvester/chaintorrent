//! Closed identifier metadata (`name`, `tag`) and fail-closed boundary text admission (`try_from_name`, `TryFrom<&str>`)
//! for [`Lnp22VeLinearRelationKind`] and [`Lnp22VeVerificationStage`].

use super::interface::{
    Lnp22VeLinearRelationKind, Lnp22VeLinearRelationKindTryFromNameReturn,
    Lnp22VeVerificationStage, Lnp22VeVerificationStageTryFromNameReturn, Lnp22VeVerifierError,
};

impl Lnp22VeLinearRelationKind {
    /// Total canonical lowercase snake-case spelling for this `1`-step unchained `R_p`-linear relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HeadSyndromeReconstruction => "head_syndrome_reconstruction",
            Self::KemFirstComponentU => "kem_first_component_u",
            Self::KemSecondComponentV => "kem_second_component_v",
            Self::PayloadStreamCiphertext => "payload_stream_ciphertext",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=4_u8`) in strictly ascending `Ord` order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::HeadSyndromeReconstruction => 1,
            Self::KemFirstComponentU => 2,
            Self::KemSecondComponentV => 3,
            Self::PayloadStreamCiphertext => 4,
        }
    }

    /// Admits a canonical boundary spelling into [`Lnp22VeLinearRelationKind`] or fails closed.
    pub fn try_from_name(name: &str) -> Lnp22VeLinearRelationKindTryFromNameReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(Lnp22VeVerifierError::UnknownLinearRelationKindName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for Lnp22VeLinearRelationKind {
    type Error = Lnp22VeVerifierError;

    fn try_from(value: &str) -> Lnp22VeLinearRelationKindTryFromNameReturn {
        Self::try_from_name(value)
    }
}

impl Lnp22VeVerificationStage {
    /// Total canonical lowercase snake-case spelling for this deterministic verification stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StatementAndReceipt => "statement_and_receipt",
            Self::TranscriptWireAndChallenge => "transcript_wire_and_challenge",
            Self::AbdlopOpeningAndBounds => "abdlop_opening_and_bounds",
            Self::UnchainedLinearEnvelope => "unchained_linear_envelope",
            Self::QromRoundChainAndExactNorms => "qrom_round_chain_and_exact_norms",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=5_u8`) in strictly ascending `Ord` order.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::StatementAndReceipt => 1,
            Self::TranscriptWireAndChallenge => 2,
            Self::AbdlopOpeningAndBounds => 3,
            Self::UnchainedLinearEnvelope => 4,
            Self::QromRoundChainAndExactNorms => 5,
        }
    }

    /// Admits a canonical boundary spelling into [`Lnp22VeVerificationStage`] or fails closed.
    pub fn try_from_name(name: &str) -> Lnp22VeVerificationStageTryFromNameReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(Lnp22VeVerifierError::UnknownVerificationStageName {
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for Lnp22VeVerificationStage {
    type Error = Lnp22VeVerifierError;

    fn try_from(value: &str) -> Lnp22VeVerificationStageTryFromNameReturn {
        Self::try_from_name(value)
    }
}
