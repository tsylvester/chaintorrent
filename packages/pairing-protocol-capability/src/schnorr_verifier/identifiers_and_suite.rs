//! Closed typed identifier projections, boundary text admissions, and [`SchnorrVerifierSuiteDeclaration`] methods for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::{HashToScalarAlgorithmId, ScalarFieldModulusId};
use pairing_capability::pairing_trait::{
    PairingCurveIdentifier, PairingGroupIdentifier, PairingVerifierFormIdentifier,
    TargetGroupEncodingIdentifier,
};
use protocol_products::delivery_statements::VerifierForm;

use crate::schnorr_prover::{SchnorrProverSuiteDeclaration, SchnorrStatementContext};

use super::interface::{
    BN254_WEIGHTED_MINT_G1_MSM_COUNT, BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
    BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT, BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
    G2_DIRECT_MINT_MSM_COUNT, G2_DIRECT_TRANSFER_MSM_COUNT, SchnorrBn254WeightSlot,
    SchnorrBn254WeightSlotAdmissionReturn, SchnorrContractStateSlot,
    SchnorrContractStateSlotAdmissionReturn, SchnorrFirstMessageSlot,
    SchnorrFirstMessageSlotAdmissionReturn, SchnorrVerificationForm,
    SchnorrVerificationFormAdmissionReturn, SchnorrVerifierIdentifierDomain,
    SchnorrVerifierIdentifierDomainAdmissionReturn, SchnorrVerifierSuiteDeclaration,
};
use super::interface_error::SchnorrVerifierError;

impl SchnorrVerifierIdentifierDomain {
    /// Complete ordered array of all six closed [`SchnorrVerifierIdentifierDomain`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::VerificationForm,
        Self::Bn254WeightSlot,
        Self::FirstMessageSlot,
        Self::ContractStateSlot,
        Self::ConformanceCheck,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::VerificationForm => "verification_form",
            Self::Bn254WeightSlot => "bn254_weight_slot",
            Self::FirstMessageSlot => "first_message_slot",
            Self::ContractStateSlot => "contract_state_slot",
            Self::ConformanceCheck => "conformance_check",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=6_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::VerificationForm => 2_u8,
            Self::Bn254WeightSlot => 3_u8,
            Self::FirstMessageSlot => 4_u8,
            Self::ContractStateSlot => 5_u8,
            Self::ConformanceCheck => 6_u8,
        }
    }

    /// Admits boundary text matching a declared [`SchnorrVerifierIdentifierDomain`] spelling.
    pub fn try_from_name(name: &str) -> SchnorrVerifierIdentifierDomainAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for SchnorrVerifierIdentifierDomain {
    type Error = SchnorrVerifierError;

    fn try_from(value: &str) -> SchnorrVerifierIdentifierDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrVerificationForm {
    /// Complete ordered array of both closed [`SchnorrVerificationForm`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::G2DirectMsm, Self::Bn254HashWeightedPairing];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::G2DirectMsm => "g2_direct_msm",
            Self::Bn254HashWeightedPairing => "bn254_hash_weighted_pairing",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=2_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::G2DirectMsm => 1_u8,
            Self::Bn254HashWeightedPairing => 2_u8,
        }
    }

    /// Admits boundary text matching a declared [`SchnorrVerificationForm`] spelling.
    pub fn try_from_name(name: &str) -> SchnorrVerificationFormAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::VerificationForm,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Maps [`PairingVerifierFormIdentifier`] onto its bijective [`SchnorrVerificationForm`].
    #[must_use]
    pub const fn from_pairing_verifier_form(pairing_form: PairingVerifierFormIdentifier) -> Self {
        match pairing_form {
            PairingVerifierFormIdentifier::BothSourceGroupsMsm => Self::G2DirectMsm,
            PairingVerifierFormIdentifier::G1ArithmeticOnly => Self::Bn254HashWeightedPairing,
        }
    }

    /// Projects the corresponding [`PairingVerifierFormIdentifier`].
    #[must_use]
    pub const fn pairing_verifier_form(self) -> PairingVerifierFormIdentifier {
        match self {
            Self::G2DirectMsm => PairingVerifierFormIdentifier::BothSourceGroupsMsm,
            Self::Bn254HashWeightedPairing => PairingVerifierFormIdentifier::G1ArithmeticOnly,
        }
    }

    /// Returns `true` iff verification evaluates a single-call hash-weighted pairing product (`Bn254HashWeightedPairing`).
    #[must_use]
    pub const fn uses_pairing_product(self) -> bool {
        match self {
            Self::G2DirectMsm => false,
            Self::Bn254HashWeightedPairing => true,
        }
    }

    /// Projects the exact source-group MSM count (`5`/`6` on `G2DirectMsm`; `2`/`3` `G1` MSMs on `Bn254HashWeightedPairing`).
    #[must_use]
    pub const fn expected_msm_count(self, is_chained_transfer: bool) -> usize {
        match (self, is_chained_transfer) {
            (Self::G2DirectMsm, false) => G2_DIRECT_MINT_MSM_COUNT,
            (Self::G2DirectMsm, true) => G2_DIRECT_TRANSFER_MSM_COUNT,
            (Self::Bn254HashWeightedPairing, false) => BN254_WEIGHTED_MINT_G1_MSM_COUNT,
            (Self::Bn254HashWeightedPairing, true) => BN254_WEIGHTED_TRANSFER_G1_MSM_COUNT,
        }
    }

    /// Projects the exact pairing-product term count (`0` on `G2DirectMsm`; `8`/`10` on `Bn254HashWeightedPairing`).
    #[must_use]
    pub const fn expected_pairing_term_count(self, is_chained_transfer: bool) -> usize {
        match (self, is_chained_transfer) {
            (Self::G2DirectMsm, false | true) => 0_usize,
            (Self::Bn254HashWeightedPairing, false) => BN254_WEIGHTED_MINT_PAIRING_TERM_COUNT,
            (Self::Bn254HashWeightedPairing, true) => BN254_WEIGHTED_TRANSFER_PAIRING_TERM_COUNT,
        }
    }
}

impl TryFrom<&str> for SchnorrVerificationForm {
    type Error = SchnorrVerifierError;

    fn try_from(value: &str) -> SchnorrVerificationFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrBn254WeightSlot {
    /// Complete ordered array of both closed [`SchnorrBn254WeightSlot`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 2] = [Self::SecondG2EquationEta1, Self::ThirdG2EquationEta2];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SecondG2EquationEta1 => "second_g2_equation_eta1",
            Self::ThirdG2EquationEta2 => "third_g2_equation_eta2",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=2_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SecondG2EquationEta1 => 1_u8,
            Self::ThirdG2EquationEta2 => 2_u8,
        }
    }

    /// Admits boundary text matching a declared [`SchnorrBn254WeightSlot`] spelling.
    pub fn try_from_name(name: &str) -> SchnorrBn254WeightSlotAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::Bn254WeightSlot,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for SchnorrBn254WeightSlot {
    type Error = SchnorrVerifierError;

    fn try_from(value: &str) -> SchnorrBn254WeightSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrFirstMessageSlot {
    /// Complete ordered array of all `11` closed [`SchnorrFirstMessageSlot`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 11] = [
        Self::MintCiphertextC1G1,
        Self::MintCiphertextC2G1,
        Self::MintMasterHpubG2,
        Self::MintCiphertextD1G2,
        Self::MintCiphertextD2G2,
        Self::TransferAuthorPk1G1,
        Self::TransferCiphertextC1G1,
        Self::TransferChainedC2G1,
        Self::TransferAuthorPk2G2,
        Self::TransferCiphertextD1G2,
        Self::TransferChainedD2G2,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MintCiphertextC1G1 => "mint_ciphertext_c1_g1",
            Self::MintCiphertextC2G1 => "mint_ciphertext_c2_g1",
            Self::MintMasterHpubG2 => "mint_master_hpub_g2",
            Self::MintCiphertextD1G2 => "mint_ciphertext_d1_g2",
            Self::MintCiphertextD2G2 => "mint_ciphertext_d2_g2",
            Self::TransferAuthorPk1G1 => "transfer_author_pk1_g1",
            Self::TransferCiphertextC1G1 => "transfer_ciphertext_c1_g1",
            Self::TransferChainedC2G1 => "transfer_chained_c2_g1",
            Self::TransferAuthorPk2G2 => "transfer_author_pk2_g2",
            Self::TransferCiphertextD1G2 => "transfer_ciphertext_d1_g2",
            Self::TransferChainedD2G2 => "transfer_chained_d2_g2",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=11_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MintCiphertextC1G1 => 1_u8,
            Self::MintCiphertextC2G1 => 2_u8,
            Self::MintMasterHpubG2 => 3_u8,
            Self::MintCiphertextD1G2 => 4_u8,
            Self::MintCiphertextD2G2 => 5_u8,
            Self::TransferAuthorPk1G1 => 6_u8,
            Self::TransferCiphertextC1G1 => 7_u8,
            Self::TransferChainedC2G1 => 8_u8,
            Self::TransferAuthorPk2G2 => 9_u8,
            Self::TransferCiphertextD1G2 => 10_u8,
            Self::TransferChainedD2G2 => 11_u8,
        }
    }

    /// Admits boundary text matching a declared [`SchnorrFirstMessageSlot`] spelling.
    pub fn try_from_name(name: &str) -> SchnorrFirstMessageSlotAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::FirstMessageSlot,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Projects the Type-3 pairing source group (`G1` or `G2`) owning this commitment slot.
    #[must_use]
    pub const fn group(self) -> PairingGroupIdentifier {
        match self {
            Self::MintCiphertextC1G1
            | Self::MintCiphertextC2G1
            | Self::TransferAuthorPk1G1
            | Self::TransferCiphertextC1G1
            | Self::TransferChainedC2G1 => PairingGroupIdentifier::G1,
            Self::MintMasterHpubG2
            | Self::MintCiphertextD1G2
            | Self::MintCiphertextD2G2
            | Self::TransferAuthorPk2G2
            | Self::TransferCiphertextD1G2
            | Self::TransferChainedD2G2 => PairingGroupIdentifier::G2,
        }
    }
}

impl TryFrom<&str> for SchnorrFirstMessageSlot {
    type Error = SchnorrVerifierError;

    fn try_from(value: &str) -> SchnorrFirstMessageSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrContractStateSlot {
    /// Complete ordered array of all five closed [`SchnorrContractStateSlot`] variants in ascending `Ord` and `tag` order.
    pub const ALL: [Self; 5] = [
        Self::StatementContext,
        Self::AuthorPublicKey,
        Self::RecipientPublicKey,
        Self::PreviousSettledEnvelope,
        Self::NewDeliveredEnvelope,
    ];

    /// Total canonical lowercase snake-case spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StatementContext => "statement_context",
            Self::AuthorPublicKey => "author_public_key",
            Self::RecipientPublicKey => "recipient_public_key",
            Self::PreviousSettledEnvelope => "previous_settled_envelope",
            Self::NewDeliveredEnvelope => "new_delivered_envelope",
        }
    }

    /// Distinct nonzero `u8` tag (`1_u8..=5_u8`, `0_u8` reserved).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::StatementContext => 1_u8,
            Self::AuthorPublicKey => 2_u8,
            Self::RecipientPublicKey => 3_u8,
            Self::PreviousSettledEnvelope => 4_u8,
            Self::NewDeliveredEnvelope => 5_u8,
        }
    }

    /// Admits boundary text matching a declared [`SchnorrContractStateSlot`] spelling.
    pub fn try_from_name(name: &str) -> SchnorrContractStateSlotAdmissionReturn {
        for candidate in Self::ALL {
            if candidate.name() == name {
                return Ok(candidate);
            }
        }
        Err(SchnorrVerifierError::UnknownIdentifierName {
            domain: SchnorrVerifierIdentifierDomain::ContractStateSlot,
            unrecognized_name: name.to_owned(),
        })
    }
}

impl TryFrom<&str> for SchnorrContractStateSlot {
    type Error = SchnorrVerifierError;

    fn try_from(value: &str) -> SchnorrContractStateSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl SchnorrVerifierSuiteDeclaration {
    /// Projects the validated [`PairingCurveIdentifier`].
    #[must_use]
    pub const fn curve(&self) -> PairingCurveIdentifier {
        self.prover_declaration.curve()
    }

    /// Projects the validated [`PairingVerifierFormIdentifier`].
    #[must_use]
    pub const fn pairing_verifier_form(&self) -> PairingVerifierFormIdentifier {
        self.prover_declaration.pairing_verifier_form()
    }

    /// Projects the resolved dual-form [`SchnorrVerificationForm`].
    #[must_use]
    pub const fn verification_form(&self) -> SchnorrVerificationForm {
        SchnorrVerificationForm::from_pairing_verifier_form(
            self.prover_declaration.pairing_verifier_form(),
        )
    }

    /// Projects the validated [`TargetGroupEncodingIdentifier`].
    #[must_use]
    pub const fn target_group_encoding(&self) -> TargetGroupEncodingIdentifier {
        self.prover_declaration.target_group_encoding()
    }

    /// Projects the validated [`ScalarFieldModulusId`].
    #[must_use]
    pub const fn scalar_modulus_id(&self) -> ScalarFieldModulusId {
        self.prover_declaration.scalar_modulus_id()
    }

    /// Projects the validated [`HashToScalarAlgorithmId`].
    #[must_use]
    pub const fn scalar_hash_algorithm(&self) -> HashToScalarAlgorithmId {
        self.prover_declaration.scalar_hash_algorithm()
    }

    /// Projects the underlying [`SchnorrProverSuiteDeclaration`].
    #[must_use]
    pub const fn prover_declaration(&self) -> SchnorrProverSuiteDeclaration {
        self.prover_declaration
    }

    /// Returns `true` iff `verifier_form` is a pairing verifier supported on `self.curve()`.
    #[must_use]
    pub const fn admits_verifier_form(&self, verifier_form: VerifierForm) -> bool {
        self.prover_declaration.admits_verifier_form(verifier_form)
    }

    /// Returns `true` iff `context.verifier_form()` is admitted by `self`.
    #[must_use]
    pub const fn admits_statement_context(&self, context: &SchnorrStatementContext) -> bool {
        self.prover_declaration.admits_statement_context(context)
    }
}
