//! Closed chaining, soundness, finality, crash-repetition, slot, relation, inheritance, and collaborator identifier implementations for [`super`].

use super::identifiers::{admit_by_name, admit_by_wire_code, impl_closed_u8_identifier_admissions};
use super::interface::{
    DeliveryProofChainingMode, DeliveryProofChainingModeAdmissionReturn,
    DeliveryProofCollaboratorRole, DeliveryProofCollaboratorRoleAdmissionReturn,
    DeliveryProofCrashRepetitionPolicy, DeliveryProofCrashRepetitionPolicyAdmissionReturn,
    DeliveryProofCrossSlotRelation, DeliveryProofCrossSlotRelationAdmissionReturn,
    DeliveryProofDeclarationDomain, DeliveryProofFinalityPosture,
    DeliveryProofFinalityPostureAdmissionReturn, DeliveryProofInheritedProperty,
    DeliveryProofInheritedPropertyAdmissionReturn, DeliveryProofInputSlot,
    DeliveryProofInputSlotAdmissionReturn, DeliveryProofSoundnessMode,
    DeliveryProofSoundnessModeAdmissionReturn,
};
use super::interface_declarations::DeliveryProofDeclarationError;

impl DeliveryProofChainingMode {
    /// Complete ordered array of all three closed [`DeliveryProofChainingMode`] variants.
    pub const ALL: [Self; 3] = [
        Self::OneStepUnchainedEn,
        Self::ConjunctiveHybridSharedT3Context,
        Self::PreviousEnvelopeEoChainedTransfer,
    ];

    /// Total canonical lowercase snake-case spelling for this chaining mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OneStepUnchainedEn => "one_step_unchained_en",
            Self::ConjunctiveHybridSharedT3Context => "conjunctive_hybrid_shared_t3_context",
            Self::PreviousEnvelopeEoChainedTransfer => "previous_envelope_eo_chained_transfer",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OneStepUnchainedEn => 1,
            Self::ConjunctiveHybridSharedT3Context => 2,
            Self::PreviousEnvelopeEoChainedTransfer => 3,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofChainingMode,
    DeliveryProofChainingModeAdmissionReturn,
    DeliveryProofDeclarationDomain::ChainingMode
);

impl DeliveryProofSoundnessMode {
    /// Complete ordered array of all three closed [`DeliveryProofSoundnessMode`] variants.
    pub const ALL: [Self; 3] = [
        Self::QromExactLnp22ZeroOuterRepetition,
        Self::ConjunctiveQromLnp22AndRomSchnorr,
        Self::ClassicalRomPairingSchnorr,
    ];

    /// Total canonical lowercase snake-case spelling for this soundness mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::QromExactLnp22ZeroOuterRepetition => "qrom_exact_lnp22_zero_outer_repetition",
            Self::ConjunctiveQromLnp22AndRomSchnorr => "conjunctive_qrom_lnp22_and_rom_schnorr",
            Self::ClassicalRomPairingSchnorr => "classical_rom_pairing_schnorr",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::QromExactLnp22ZeroOuterRepetition => 1,
            Self::ConjunctiveQromLnp22AndRomSchnorr => 2,
            Self::ClassicalRomPairingSchnorr => 3,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofSoundnessMode,
    DeliveryProofSoundnessModeAdmissionReturn,
    DeliveryProofDeclarationDomain::SoundnessMode
);

impl DeliveryProofFinalityPosture {
    /// Complete ordered array of all closed [`DeliveryProofFinalityPosture`] variants.
    pub const ALL: [Self; 1] = [Self::NoIrreversibleEffect];

    /// Total canonical lowercase snake-case spelling for this finality posture.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoIrreversibleEffect => "no_irreversible_effect",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NoIrreversibleEffect => 1,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofFinalityPosture,
    DeliveryProofFinalityPostureAdmissionReturn,
    DeliveryProofDeclarationDomain::FinalityPosture
);

impl DeliveryProofCrashRepetitionPolicy {
    /// Complete ordered array of both closed [`DeliveryProofCrashRepetitionPolicy`] variants.
    pub const ALL: [Self; 2] = [
        Self::SafeStatelessReplay,
        Self::FreshSingleUseInputsAfterCrash,
    ];

    /// Total canonical lowercase snake-case spelling for this crash-repetition policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SafeStatelessReplay => "safe_stateless_replay",
            Self::FreshSingleUseInputsAfterCrash => "fresh_single_use_inputs_after_crash",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SafeStatelessReplay => 1,
            Self::FreshSingleUseInputsAfterCrash => 2,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofCrashRepetitionPolicy,
    DeliveryProofCrashRepetitionPolicyAdmissionReturn,
    DeliveryProofDeclarationDomain::CrashRepetitionPolicy
);

impl DeliveryProofInputSlot {
    /// Complete ordered array of all six closed [`DeliveryProofInputSlot`] variants.
    pub const ALL: [Self; 6] = [
        Self::ParameterSet,
        Self::DeliveryStatement,
        Self::SingleUseWitness,
        Self::SingleUseWrapCoins,
        Self::AuthorEnvelopeSecretKey,
        Self::DeliveryProof,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParameterSet => "parameter_set",
            Self::DeliveryStatement => "delivery_statement",
            Self::SingleUseWitness => "single_use_witness",
            Self::SingleUseWrapCoins => "single_use_wrap_coins",
            Self::AuthorEnvelopeSecretKey => "author_envelope_secret_key",
            Self::DeliveryProof => "delivery_proof",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ParameterSet => 1,
            Self::DeliveryStatement => 2,
            Self::SingleUseWitness => 3,
            Self::SingleUseWrapCoins => 4,
            Self::AuthorEnvelopeSecretKey => 5,
            Self::DeliveryProof => 6,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofInputSlot,
    DeliveryProofInputSlotAdmissionReturn,
    DeliveryProofDeclarationDomain::InputSlot
);

impl DeliveryProofCrossSlotRelation {
    /// Complete ordered array of all five closed [`DeliveryProofCrossSlotRelation`] variants.
    pub const ALL: [Self; 5] = [
        Self::ParameterSetDigestEquality,
        Self::WitnessCredentialAndOriginAgreement,
        Self::WrapCoinsNewEnvelopeConsistency,
        Self::AuthorSecretPreviousEnvelopeConsistency,
        Self::StatementAndProofBinding,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ParameterSetDigestEquality => "parameter_set_digest_equality",
            Self::WitnessCredentialAndOriginAgreement => "witness_credential_and_origin_agreement",
            Self::WrapCoinsNewEnvelopeConsistency => "wrap_coins_new_envelope_consistency",
            Self::AuthorSecretPreviousEnvelopeConsistency => {
                "author_secret_previous_envelope_consistency"
            }
            Self::StatementAndProofBinding => "statement_and_proof_binding",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ParameterSetDigestEquality => 1,
            Self::WitnessCredentialAndOriginAgreement => 2,
            Self::WrapCoinsNewEnvelopeConsistency => 3,
            Self::AuthorSecretPreviousEnvelopeConsistency => 4,
            Self::StatementAndProofBinding => 5,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofCrossSlotRelation,
    DeliveryProofCrossSlotRelationAdmissionReturn,
    DeliveryProofDeclarationDomain::CrossSlotRelation
);

impl DeliveryProofInheritedProperty {
    /// Complete ordered array of all seven closed [`DeliveryProofInheritedProperty`] variants.
    pub const ALL: [Self; 7] = [
        Self::StatementVersion,
        Self::VerifierForm,
        Self::DeliveryPurpose,
        Self::CredentialForm,
        Self::EnvelopeAlgebra,
        Self::ChainAddressingWidths,
        Self::SharedT3ContextPresence,
    ];

    /// Total canonical lowercase snake-case spelling for this inherited property.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StatementVersion => "statement_version",
            Self::VerifierForm => "verifier_form",
            Self::DeliveryPurpose => "delivery_purpose",
            Self::CredentialForm => "credential_form",
            Self::EnvelopeAlgebra => "envelope_algebra",
            Self::ChainAddressingWidths => "chain_addressing_widths",
            Self::SharedT3ContextPresence => "shared_t3_context_presence",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StatementVersion => 1,
            Self::VerifierForm => 2,
            Self::DeliveryPurpose => 3,
            Self::CredentialForm => 4,
            Self::EnvelopeAlgebra => 5,
            Self::ChainAddressingWidths => 6,
            Self::SharedT3ContextPresence => 7,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofInheritedProperty,
    DeliveryProofInheritedPropertyAdmissionReturn,
    DeliveryProofDeclarationDomain::InheritedProperty
);

impl DeliveryProofCollaboratorRole {
    /// Complete ordered array of all six closed [`DeliveryProofCollaboratorRole`] variants.
    pub const ALL: [Self; 6] = [
        Self::ProverMaskingEntropy,
        Self::TranscriptDigestAndXof,
        Self::CanonicalChainForms,
        Self::CredentialKemSlot,
        Self::RecipientEnvelopeSlot,
        Self::LedgerVerifierSlot,
    ];

    /// Total canonical lowercase snake-case spelling for this collaborator role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProverMaskingEntropy => "prover_masking_entropy",
            Self::TranscriptDigestAndXof => "transcript_digest_and_xof",
            Self::CanonicalChainForms => "canonical_chain_forms",
            Self::CredentialKemSlot => "credential_kem_slot",
            Self::RecipientEnvelopeSlot => "recipient_envelope_slot",
            Self::LedgerVerifierSlot => "ledger_verifier_slot",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProverMaskingEntropy => 1,
            Self::TranscriptDigestAndXof => 2,
            Self::CanonicalChainForms => 3,
            Self::CredentialKemSlot => 4,
            Self::RecipientEnvelopeSlot => 5,
            Self::LedgerVerifierSlot => 6,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    DeliveryProofCollaboratorRole,
    DeliveryProofCollaboratorRoleAdmissionReturn,
    DeliveryProofDeclarationDomain::CollaboratorRole
);
