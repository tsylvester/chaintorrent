//! `ALL`, canonical spellings, boundary admission, and projection/narrowing methods for domain, member, KEM suite, commit-reveal, SAS confirmation, and session form closed sets in [`super`].

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, HPKE_KEM_ID_ML_KEM_1024, HPKE_KEM_ID_MLKEM1024_P384,
    PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};

use super::interface::{
    PAIRING_PRESENCE_NONCE_BYTES, PairingCommitRevealFormDescriptor,
    PairingCommitRevealFormDescriptorAdmissionReturn, PairingDeclarationDomain,
    PairingDeclarationDomainAdmissionReturn, PairingKemSuite, PairingKemSuiteAdmissionReturn,
    PairingKemSuiteReturn, PairingSasConfirmationFormDescriptor,
    PairingSasConfirmationFormDescriptorAdmissionReturn, PairingSessionFormDescriptor,
    PairingSessionFormDescriptorAdmissionReturn, PairingStageDeclarationError,
    PairingStageIdentifier, PairingStageIdentifierAdmissionReturn,
};

pub(super) fn admit_closed_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PairingDeclarationDomain,
    name: &str,
) -> Result<T, PairingStageDeclarationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(PairingStageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

impl PairingDeclarationDomain {
    /// All closed [`PairingDeclarationDomain`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 17] = [
        Self::Domain,
        Self::StageIdentifier,
        Self::KemSuite,
        Self::CommitRevealForm,
        Self::SasConfirmationForm,
        Self::SessionForm,
        Self::RecipientSecretForm,
        Self::SettlementTier,
        Self::InputSlot,
        Self::OutputSlot,
        Self::SlotRelation,
        Self::InnerCollaborator,
        Self::EffectPosture,
        Self::CrashRepetition,
        Self::FailurePosture,
        Self::KemCoverage,
        Self::CommitRevealCoverage,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::StageIdentifier => "stage_identifier",
            Self::KemSuite => "kem_suite",
            Self::CommitRevealForm => "commit_reveal_form",
            Self::SasConfirmationForm => "sas_confirmation_form",
            Self::SessionForm => "session_form",
            Self::RecipientSecretForm => "recipient_secret_form",
            Self::SettlementTier => "settlement_tier",
            Self::InputSlot => "input_slot",
            Self::OutputSlot => "output_slot",
            Self::SlotRelation => "slot_relation",
            Self::InnerCollaborator => "inner_collaborator",
            Self::EffectPosture => "effect_posture",
            Self::CrashRepetition => "crash_repetition",
            Self::FailurePosture => "failure_posture",
            Self::KemCoverage => "kem_coverage",
            Self::CommitRevealCoverage => "commit_reveal_coverage",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::Domain`].
    pub fn try_from_name(name: &str) -> PairingDeclarationDomainAdmissionReturn {
        admit_closed_name(&Self::ALL, Self::name, Self::Domain, name)
    }
}

impl TryFrom<&str> for PairingDeclarationDomain {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingDeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingStageIdentifier {
    /// All closed [`PairingStageIdentifier`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 1] = [Self::Q17g];

    /// Returns the distinct canonical lowercase snake-case spelling (`"q17g"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Q17g => "q17g",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::StageIdentifier`].
    pub fn try_from_name(name: &str) -> PairingStageIdentifierAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::StageIdentifier,
            name,
        )
    }
}

impl TryFrom<&str> for PairingStageIdentifier {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingStageIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingKemSuite {
    /// All closed [`PairingKemSuite`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [Self::PureMlKem1024, Self::HybridMlKem1024P384];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PureMlKem1024 => "ml_kem_1024",
            Self::HybridMlKem1024P384 => "ml_kem_1024_p384",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::KemSuite`].
    pub fn try_from_name(name: &str) -> PairingKemSuiteAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::KemSuite,
            name,
        )
    }

    /// Returns the `draft-ietf-hpke-pq-05` `HPKE` KEM code point (`0x0042` or `0x0051`).
    #[must_use]
    pub const fn hpke_kem_id(self) -> u16 {
        match self {
            Self::PureMlKem1024 => HPKE_KEM_ID_ML_KEM_1024,
            Self::HybridMlKem1024P384 => HPKE_KEM_ID_MLKEM1024_P384,
        }
    }

    /// Returns `true` for the pure post-quantum `0x0042` target and `false` for the `P-384` hybrid floor.
    #[must_use]
    pub const fn is_pure_post_quantum(self) -> bool {
        match self {
            Self::PureMlKem1024 => true,
            Self::HybridMlKem1024P384 => false,
        }
    }

    /// Projects the corresponding pairwise [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::PureMlKem1024 => EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            Self::HybridMlKem1024P384 => EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
        }
    }

    /// Projects the reader ephemeral `ek_pair` [`EnvelopePublicKeyFormDescriptor`].
    #[must_use]
    pub const fn ephemeral_public_key_form(self) -> EnvelopePublicKeyFormDescriptor {
        match self {
            Self::PureMlKem1024 => EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            Self::HybridMlKem1024P384 => {
                EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral
            }
        }
    }

    /// Projects the reader ephemeral `dk_pair` [`EnvelopeSecretKeyFormDescriptor`].
    #[must_use]
    pub const fn ephemeral_secret_key_form(self) -> EnvelopeSecretKeyFormDescriptor {
        match self {
            Self::PureMlKem1024 => EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            Self::HybridMlKem1024P384 => {
                EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral
            }
        }
    }

    /// Projects the pairwise `ML-DSA-87` device-binding [`PopStatementFormDescriptor`].
    #[must_use]
    pub const fn device_binding_pop_form(self) -> PopStatementFormDescriptor {
        match self {
            Self::PureMlKem1024 => PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
            Self::HybridMlKem1024P384 => {
                PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding
            }
        }
    }

    /// Projects the pairwise secret-sync [`EnvelopeProductFormDescriptor`].
    #[must_use]
    pub const fn pairwise_sync_envelope_form(self) -> EnvelopeProductFormDescriptor {
        match self {
            Self::PureMlKem1024 => EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
            Self::HybridMlKem1024P384 => {
                EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync
            }
        }
    }

    /// Projects the hedged encapsulation coin `m` [`WrapCoinsFormDescriptor`].
    #[must_use]
    pub const fn hedged_wrap_coins_form(self) -> WrapCoinsFormDescriptor {
        match self {
            Self::PureMlKem1024 => WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            Self::HybridMlKem1024P384 => WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
        }
    }

    /// Narrows a pairwise [`EnvelopeAlgebraIdentifier`] onto [`PairingKemSuite`], refusing recipient-delivery algebras.
    pub fn try_from_envelope_algebra(algebra: EnvelopeAlgebraIdentifier) -> PairingKemSuiteReturn {
        match algebra {
            EnvelopeAlgebraIdentifier::MlKem1024Pairwise => Ok(Self::PureMlKem1024),
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => Ok(Self::HybridMlKem1024P384),
            EnvelopeAlgebraIdentifier::ModuleLweCat5
            | EnvelopeAlgebraIdentifier::ElGamalBls12_381
            | EnvelopeAlgebraIdentifier::ElGamalBn254
            | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
            | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
                Err(PairingStageDeclarationError::NonPairwiseEnvelopeAlgebra {
                    actual_algebra: algebra,
                })
            }
        }
    }
}

impl TryFrom<&str> for PairingKemSuite {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingKemSuiteAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingCommitRevealFormDescriptor {
    /// All closed [`PairingCommitRevealFormDescriptor`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [
        Self::ScannedQr512Commitment,
        Self::PreEncapsulationCommitThenReveal,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ScannedQr512Commitment => "scanned_qr_512_commitment",
            Self::PreEncapsulationCommitThenReveal => "pre_encapsulation_commit_then_reveal",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::CommitRevealForm`].
    pub fn try_from_name(name: &str) -> PairingCommitRevealFormDescriptorAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::CommitRevealForm,
            name,
        )
    }

    /// Returns `true` when a separate pre-encapsulation `cmt_R` commit and post-challenge `r_R` reveal phase is mandatory.
    #[must_use]
    pub const fn requires_reveal_phase(self) -> bool {
        match self {
            Self::ScannedQr512Commitment => false,
            Self::PreEncapsulationCommitThenReveal => true,
        }
    }
}

impl TryFrom<&str> for PairingCommitRevealFormDescriptor {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingCommitRevealFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingSasConfirmationFormDescriptor {
    /// All closed [`PairingSasConfirmationFormDescriptor`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 2] = [
        Self::QrOutOfBandPresence,
        Self::TranscriptSasInteractiveApproval,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::QrOutOfBandPresence => "qr_out_of_band_presence",
            Self::TranscriptSasInteractiveApproval => "transcript_sas_interactive_approval",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::SasConfirmationForm`].
    pub fn try_from_name(name: &str) -> PairingSasConfirmationFormDescriptorAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::SasConfirmationForm,
            name,
        )
    }

    /// Returns whether `self` admits `commit_reveal_form` (`QrOutOfBandPresence` admits `ScannedQr512Commitment` alone).
    #[must_use]
    pub const fn admits_commit_reveal_form(
        self,
        commit_reveal_form: PairingCommitRevealFormDescriptor,
    ) -> bool {
        match (self, commit_reveal_form) {
            (
                Self::QrOutOfBandPresence,
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            )
            | (
                Self::TranscriptSasInteractiveApproval,
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment
                | PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ) => true,
            (
                Self::QrOutOfBandPresence,
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ) => false,
        }
    }

    /// Returns the daemon-owned `XA-02` `32`-byte `PresenceConfirmationNonce` [`SingleUseFormDescriptor`].
    #[must_use]
    pub const fn presence_nonce_form_descriptor(self) -> SingleUseFormDescriptor {
        match self {
            Self::QrOutOfBandPresence | Self::TranscriptSasInteractiveApproval => {
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
                }
            }
        }
    }
}

impl TryFrom<&str> for PairingSasConfirmationFormDescriptor {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingSasConfirmationFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingSessionFormDescriptor {
    /// All closed [`PairingSessionFormDescriptor`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::ReaderBootstrapPrepare,
        Self::RootChallengeEncapsulate,
        Self::RootConfirmAndWrapSecrets,
        Self::ReaderVerifyAndUnwrapSecrets,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReaderBootstrapPrepare => "reader_bootstrap_prepare",
            Self::RootChallengeEncapsulate => "root_challenge_encapsulate",
            Self::RootConfirmAndWrapSecrets => "root_confirm_and_wrap_secrets",
            Self::ReaderVerifyAndUnwrapSecrets => "reader_verify_and_unwrap_secrets",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::SessionForm`].
    pub fn try_from_name(name: &str) -> PairingSessionFormDescriptorAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::SessionForm,
            name,
        )
    }

    /// Returns whether `self` admits `commit_reveal_form` (confining `RootChallengeEncapsulate` to `PreEncapsulationCommitThenReveal`).
    #[must_use]
    pub const fn admits_commit_reveal_form(
        self,
        commit_reveal_form: PairingCommitRevealFormDescriptor,
    ) -> bool {
        match (self, commit_reveal_form) {
            (
                Self::RootChallengeEncapsulate,
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            ) => false,
            (
                Self::RootChallengeEncapsulate,
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            )
            | (
                Self::ReaderBootstrapPrepare
                | Self::RootConfirmAndWrapSecrets
                | Self::ReaderVerifyAndUnwrapSecrets,
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment
                | PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ) => true,
        }
    }

    /// Returns `true` on `RootConfirmAndWrapSecrets` and `ReaderVerifyAndUnwrapSecrets` (`XA-02`).
    #[must_use]
    pub const fn requires_local_presence_nonce(self) -> bool {
        match self {
            Self::RootConfirmAndWrapSecrets | Self::ReaderVerifyAndUnwrapSecrets => true,
            Self::ReaderBootstrapPrepare | Self::RootChallengeEncapsulate => false,
        }
    }

    /// Returns `true` when hedged `WrapCoinsProduct` coin `m` (`X33`) is required by this session step.
    #[must_use]
    pub const fn requires_hedged_wrap_coins(
        self,
        commit_reveal_form: PairingCommitRevealFormDescriptor,
    ) -> bool {
        match (self, commit_reveal_form) {
            (
                Self::RootChallengeEncapsulate,
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment
                | PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            )
            | (
                Self::RootConfirmAndWrapSecrets,
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            ) => true,
            (
                Self::RootConfirmAndWrapSecrets,
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            )
            | (
                Self::ReaderBootstrapPrepare | Self::ReaderVerifyAndUnwrapSecrets,
                PairingCommitRevealFormDescriptor::ScannedQr512Commitment
                | PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ) => false,
        }
    }

    /// Returns `true` across all `4` session transforms, mandating immediate `MemoryOnly` secret scrubbing on exit (`IW-05`).
    #[must_use]
    pub const fn erases_ephemeral_secrets_on_exit(self) -> bool {
        match self {
            Self::ReaderBootstrapPrepare
            | Self::RootChallengeEncapsulate
            | Self::RootConfirmAndWrapSecrets
            | Self::ReaderVerifyAndUnwrapSecrets => true,
        }
    }
}

impl TryFrom<&str> for PairingSessionFormDescriptor {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingSessionFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}
