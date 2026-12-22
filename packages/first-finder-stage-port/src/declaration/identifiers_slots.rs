//! `ALL`, canonical spellings, nonzero wire codes, and boundary admissions for checkpoint, slot, relation, inheritance, and inner-family closed identifier enums in [`super`].

use super::identifiers::admit_closed_name;
use super::interface_error::FirstFinderStageDeclarationError;
use super::interface_identifiers::{
    FirstFinderCheckpointKind, FirstFinderCheckpointKindAdmissionReturn,
    FirstFinderCrossSlotRelation, FirstFinderCrossSlotRelationAdmissionReturn,
    FirstFinderDeclaredSlotKind, FirstFinderDeclaredSlotKindAdmissionReturn,
    FirstFinderInnerFamilySelection, FirstFinderInnerFamilySelectionAdmissionReturn,
    FirstFinderOutputInheritanceRule, FirstFinderOutputInheritanceRuleAdmissionReturn,
    FirstFinderStageDeclarationDomain,
};

impl FirstFinderCheckpointKind {
    /// All closed [`FirstFinderCheckpointKind`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::ForegroundPlaintextCommitted,
        Self::DeploymentIdAllocated,
        Self::ArtifactsEncryptedAndWrapped,
        Self::CanonicalDeploymentRegistered,
        Self::SeedAndSelfGrantSettled,
        Self::EscrowHandoverErased,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForegroundPlaintextCommitted => "foreground_plaintext_committed",
            Self::DeploymentIdAllocated => "deployment_id_allocated",
            Self::ArtifactsEncryptedAndWrapped => "artifacts_encrypted_and_wrapped",
            Self::CanonicalDeploymentRegistered => "canonical_deployment_registered",
            Self::SeedAndSelfGrantSettled => "seed_and_self_grant_settled",
            Self::EscrowHandoverErased => "escrow_handover_erased",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ForegroundPlaintextCommitted => 1_u8,
            Self::DeploymentIdAllocated => 2_u8,
            Self::ArtifactsEncryptedAndWrapped => 3_u8,
            Self::CanonicalDeploymentRegistered => 4_u8,
            Self::SeedAndSelfGrantSettled => 5_u8,
            Self::EscrowHandoverErased => 6_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::CheckpointKind`].
    pub fn try_from_name(name: &str) -> FirstFinderCheckpointKindAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::CheckpointKind,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::CheckpointKind`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderCheckpointKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ForegroundPlaintextCommitted),
            2_u8 => Ok(Self::DeploymentIdAllocated),
            3_u8 => Ok(Self::ArtifactsEncryptedAndWrapped),
            4_u8 => Ok(Self::CanonicalDeploymentRegistered),
            5_u8 => Ok(Self::SeedAndSelfGrantSettled),
            6_u8 => Ok(Self::EscrowHandoverErased),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::CheckpointKind,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderCheckpointKind {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderCheckpointKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderCheckpointKind {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderCheckpointKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderDeclaredSlotKind {
    /// All closed [`FirstFinderDeclaredSlotKind`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 10] = [
        Self::ForegroundIngest,
        Self::DeploymentBootstrap,
        Self::EscrowKemAndDelivery,
        Self::RegistrationAndSeeding,
        Self::EmittedOutput,
        Self::AdmittedOrigins,
        Self::AdmittedIntentActions,
        Self::CrossSlotRelations,
        Self::OutputInheritance,
        Self::InnerFamilySelections,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForegroundIngest => "foreground_ingest",
            Self::DeploymentBootstrap => "deployment_bootstrap",
            Self::EscrowKemAndDelivery => "escrow_kem_and_delivery",
            Self::RegistrationAndSeeding => "registration_and_seeding",
            Self::EmittedOutput => "emitted_output",
            Self::AdmittedOrigins => "admitted_origins",
            Self::AdmittedIntentActions => "admitted_intent_actions",
            Self::CrossSlotRelations => "cross_slot_relations",
            Self::OutputInheritance => "output_inheritance",
            Self::InnerFamilySelections => "inner_family_selections",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ForegroundIngest => 1_u8,
            Self::DeploymentBootstrap => 2_u8,
            Self::EscrowKemAndDelivery => 3_u8,
            Self::RegistrationAndSeeding => 4_u8,
            Self::EmittedOutput => 5_u8,
            Self::AdmittedOrigins => 6_u8,
            Self::AdmittedIntentActions => 7_u8,
            Self::CrossSlotRelations => 8_u8,
            Self::OutputInheritance => 9_u8,
            Self::InnerFamilySelections => 10_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::DeclaredSlotKind`].
    pub fn try_from_name(name: &str) -> FirstFinderDeclaredSlotKindAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::DeclaredSlotKind,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::DeclaredSlotKind`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderDeclaredSlotKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ForegroundIngest),
            2_u8 => Ok(Self::DeploymentBootstrap),
            3_u8 => Ok(Self::EscrowKemAndDelivery),
            4_u8 => Ok(Self::RegistrationAndSeeding),
            5_u8 => Ok(Self::EmittedOutput),
            6_u8 => Ok(Self::AdmittedOrigins),
            7_u8 => Ok(Self::AdmittedIntentActions),
            8_u8 => Ok(Self::CrossSlotRelations),
            9_u8 => Ok(Self::OutputInheritance),
            10_u8 => Ok(Self::InnerFamilySelections),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::DeclaredSlotKind,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderDeclaredSlotKind {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderDeclaredSlotKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderDeclaredSlotKind {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderDeclaredSlotKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderCrossSlotRelation {
    /// All closed [`FirstFinderCrossSlotRelation`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 10] = [
        Self::PlaintextRootIsUniversalCtMerkle512,
        Self::DeploymentIdSingleUseMatchesForm,
        Self::CiphertextAndSidecarShareCommitmentScheme,
        Self::PieceGroupKeyMatchesCounterLayout,
        Self::EscrowCredentialScopeIsAsset,
        Self::SelfGrantDeliveryMatchesCredentialAndMint,
        Self::HashCardIsFirstFinderEscrowPublic,
        Self::SignedIntentMatchesChainPrincipalForm,
        Self::SidecarAndCiphertextLocatorsMatchScheme,
        Self::RandomnessIsCsprngOnlyWithImmediateKeyZeroization,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PlaintextRootIsUniversalCtMerkle512 => {
                "plaintext_root_is_universal_ct_merkle_512"
            }
            Self::DeploymentIdSingleUseMatchesForm => "deployment_id_single_use_matches_form",
            Self::CiphertextAndSidecarShareCommitmentScheme => {
                "ciphertext_and_sidecar_share_commitment_scheme"
            }
            Self::PieceGroupKeyMatchesCounterLayout => "piece_group_key_matches_counter_layout",
            Self::EscrowCredentialScopeIsAsset => "escrow_credential_scope_is_asset",
            Self::SelfGrantDeliveryMatchesCredentialAndMint => {
                "self_grant_delivery_matches_credential_and_mint"
            }
            Self::HashCardIsFirstFinderEscrowPublic => "hash_card_is_first_finder_escrow_public",
            Self::SignedIntentMatchesChainPrincipalForm => {
                "signed_intent_matches_chain_principal_form"
            }
            Self::SidecarAndCiphertextLocatorsMatchScheme => {
                "sidecar_and_ciphertext_locators_match_scheme"
            }
            Self::RandomnessIsCsprngOnlyWithImmediateKeyZeroization => {
                "randomness_is_csprng_only_with_immediate_key_zeroization"
            }
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=10_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PlaintextRootIsUniversalCtMerkle512 => 1_u8,
            Self::DeploymentIdSingleUseMatchesForm => 2_u8,
            Self::CiphertextAndSidecarShareCommitmentScheme => 3_u8,
            Self::PieceGroupKeyMatchesCounterLayout => 4_u8,
            Self::EscrowCredentialScopeIsAsset => 5_u8,
            Self::SelfGrantDeliveryMatchesCredentialAndMint => 6_u8,
            Self::HashCardIsFirstFinderEscrowPublic => 7_u8,
            Self::SignedIntentMatchesChainPrincipalForm => 8_u8,
            Self::SidecarAndCiphertextLocatorsMatchScheme => 9_u8,
            Self::RandomnessIsCsprngOnlyWithImmediateKeyZeroization => 10_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::CrossSlotRelation`].
    pub fn try_from_name(name: &str) -> FirstFinderCrossSlotRelationAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::CrossSlotRelation,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::CrossSlotRelation`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderCrossSlotRelationAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::PlaintextRootIsUniversalCtMerkle512),
            2_u8 => Ok(Self::DeploymentIdSingleUseMatchesForm),
            3_u8 => Ok(Self::CiphertextAndSidecarShareCommitmentScheme),
            4_u8 => Ok(Self::PieceGroupKeyMatchesCounterLayout),
            5_u8 => Ok(Self::EscrowCredentialScopeIsAsset),
            6_u8 => Ok(Self::SelfGrantDeliveryMatchesCredentialAndMint),
            7_u8 => Ok(Self::HashCardIsFirstFinderEscrowPublic),
            8_u8 => Ok(Self::SignedIntentMatchesChainPrincipalForm),
            9_u8 => Ok(Self::SidecarAndCiphertextLocatorsMatchScheme),
            10_u8 => Ok(Self::RandomnessIsCsprngOnlyWithImmediateKeyZeroization),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::CrossSlotRelation,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderCrossSlotRelation {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderCrossSlotRelationAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderCrossSlotRelation {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderCrossSlotRelationAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderOutputInheritanceRule {
    /// All closed [`FirstFinderOutputInheritanceRule`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 7] = [
        Self::ForegroundPlaintextRootFromIngest,
        Self::AttestationPresenceFromIngest,
        Self::DeploymentIdFromBootstrapAllocation,
        Self::CiphertextAndSidecarRootsFromBootstrap,
        Self::HashCardAndLocatorsFromRegistration,
        Self::SelfGrantEnvelopeAndIntervalFromEscrowDelivery,
        Self::CheckpointRecordVersionFromRegistration,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForegroundPlaintextRootFromIngest => "foreground_plaintext_root_from_ingest",
            Self::AttestationPresenceFromIngest => "attestation_presence_from_ingest",
            Self::DeploymentIdFromBootstrapAllocation => "deployment_id_from_bootstrap_allocation",
            Self::CiphertextAndSidecarRootsFromBootstrap => {
                "ciphertext_and_sidecar_roots_from_bootstrap"
            }
            Self::HashCardAndLocatorsFromRegistration => "hash_card_and_locators_from_registration",
            Self::SelfGrantEnvelopeAndIntervalFromEscrowDelivery => {
                "self_grant_envelope_and_interval_from_escrow_delivery"
            }
            Self::CheckpointRecordVersionFromRegistration => {
                "checkpoint_record_version_from_registration"
            }
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=7_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ForegroundPlaintextRootFromIngest => 1_u8,
            Self::AttestationPresenceFromIngest => 2_u8,
            Self::DeploymentIdFromBootstrapAllocation => 3_u8,
            Self::CiphertextAndSidecarRootsFromBootstrap => 4_u8,
            Self::HashCardAndLocatorsFromRegistration => 5_u8,
            Self::SelfGrantEnvelopeAndIntervalFromEscrowDelivery => 6_u8,
            Self::CheckpointRecordVersionFromRegistration => 7_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::OutputInheritanceRule`].
    pub fn try_from_name(name: &str) -> FirstFinderOutputInheritanceRuleAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::OutputInheritanceRule,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::OutputInheritanceRule`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderOutputInheritanceRuleAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::ForegroundPlaintextRootFromIngest),
            2_u8 => Ok(Self::AttestationPresenceFromIngest),
            3_u8 => Ok(Self::DeploymentIdFromBootstrapAllocation),
            4_u8 => Ok(Self::CiphertextAndSidecarRootsFromBootstrap),
            5_u8 => Ok(Self::HashCardAndLocatorsFromRegistration),
            6_u8 => Ok(Self::SelfGrantEnvelopeAndIntervalFromEscrowDelivery),
            7_u8 => Ok(Self::CheckpointRecordVersionFromRegistration),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::OutputInheritanceRule,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderOutputInheritanceRule {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderOutputInheritanceRuleAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderOutputInheritanceRule {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderOutputInheritanceRuleAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FirstFinderInnerFamilySelection {
    /// All closed [`FirstFinderInnerFamilySelection`] variants in strictly ascending [`Ord`] and `wire_code` order.
    pub const ALL: [Self; 19] = [
        Self::Ingest,
        Self::Cas,
        Self::Entropy,
        Self::AtRestCipher,
        Self::Signature,
        Self::ChainForms,
        Self::Kem,
        Self::Cipher,
        Self::Hashing,
        Self::SidecarStage,
        Self::Envelope,
        Self::Proof,
        Self::Chain,
        Self::Transport,
        Self::Discovery,
        Self::Submission,
        Self::Custody,
        Self::SeedHost,
        Self::IdempotencyStore,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ingest => "ingest_port",
            Self::Cas => "cas_port",
            Self::Entropy => "entropy_port",
            Self::AtRestCipher => "at_rest_cipher_port",
            Self::Signature => "signature_port",
            Self::ChainForms => "chain_forms_port",
            Self::Kem => "kem_port",
            Self::Cipher => "cipher_port",
            Self::Hashing => "hashing_port",
            Self::SidecarStage => "sidecar_stage_port",
            Self::Envelope => "envelope_port",
            Self::Proof => "proof_port",
            Self::Chain => "chain_port",
            Self::Transport => "transport_port",
            Self::Discovery => "discovery_port",
            Self::Submission => "submission_port",
            Self::Custody => "custody_port",
            Self::SeedHost => "seed_host_port",
            Self::IdempotencyStore => "idempotency_store_port",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=19_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Ingest => 1_u8,
            Self::Cas => 2_u8,
            Self::Entropy => 3_u8,
            Self::AtRestCipher => 4_u8,
            Self::Signature => 5_u8,
            Self::ChainForms => 6_u8,
            Self::Kem => 7_u8,
            Self::Cipher => 8_u8,
            Self::Hashing => 9_u8,
            Self::SidecarStage => 10_u8,
            Self::Envelope => 11_u8,
            Self::Proof => 12_u8,
            Self::Chain => 13_u8,
            Self::Transport => 14_u8,
            Self::Discovery => 15_u8,
            Self::Submission => 16_u8,
            Self::Custody => 17_u8,
            Self::SeedHost => 18_u8,
            Self::IdempotencyStore => 19_u8,
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`FirstFinderStageDeclarationDomain::InnerFamilySelection`].
    pub fn try_from_name(name: &str) -> FirstFinderInnerFamilySelectionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            FirstFinderStageDeclarationDomain::InnerFamilySelection,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code or fails closed under [`FirstFinderStageDeclarationDomain::InnerFamilySelection`].
    pub fn try_from_wire_code(wire_code: u8) -> FirstFinderInnerFamilySelectionAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Ingest),
            2_u8 => Ok(Self::Cas),
            3_u8 => Ok(Self::Entropy),
            4_u8 => Ok(Self::AtRestCipher),
            5_u8 => Ok(Self::Signature),
            6_u8 => Ok(Self::ChainForms),
            7_u8 => Ok(Self::Kem),
            8_u8 => Ok(Self::Cipher),
            9_u8 => Ok(Self::Hashing),
            10_u8 => Ok(Self::SidecarStage),
            11_u8 => Ok(Self::Envelope),
            12_u8 => Ok(Self::Proof),
            13_u8 => Ok(Self::Chain),
            14_u8 => Ok(Self::Transport),
            15_u8 => Ok(Self::Discovery),
            16_u8 => Ok(Self::Submission),
            17_u8 => Ok(Self::Custody),
            18_u8 => Ok(Self::SeedHost),
            19_u8 => Ok(Self::IdempotencyStore),
            other => Err(FirstFinderStageDeclarationError::UnknownWireCode {
                domain: FirstFinderStageDeclarationDomain::InnerFamilySelection,
                wire_code: other,
            }),
        }
    }
}

impl TryFrom<&str> for FirstFinderInnerFamilySelection {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: &str) -> FirstFinderInnerFamilySelectionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FirstFinderInnerFamilySelection {
    type Error = FirstFinderStageDeclarationError;

    fn try_from(value: u8) -> FirstFinderInnerFamilySelectionAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
