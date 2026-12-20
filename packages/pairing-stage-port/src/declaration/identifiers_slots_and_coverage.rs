//! `ALL`, canonical spellings, boundary admission, posture invariants, and `Q17g` coverage expansion for slot, relation, collaborator, posture, and coverage closed sets in [`super`].

use std::collections::BTreeSet;

use super::identifiers::admit_closed_name;
use super::interface::{
    PairingCommitRevealFormDescriptor, PairingCrashRepetition,
    PairingCrashRepetitionAdmissionReturn, PairingDeclarationDomain, PairingEffectPosture,
    PairingEffectPostureAdmissionReturn, PairingInnerCollaborator,
    PairingInnerCollaboratorAdmissionReturn, PairingInputSlot, PairingInputSlotAdmissionReturn,
    PairingKemSuite, PairingOutputSlot, PairingOutputSlotAdmissionReturn,
    PairingPostAdmissionFailurePosture, PairingPostAdmissionFailurePostureAdmissionReturn,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingSlotRelation,
    PairingSlotRelationAdmissionReturn, PairingStageDeclarationError, Q17gCommitRevealCoverage,
    Q17gCommitRevealCoverageAdmissionReturn, Q17gKemSuiteCoverage,
    Q17gKemSuiteCoverageAdmissionReturn,
};

impl PairingInputSlot {
    /// All closed [`PairingInputSlot`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 14] = [
        Self::PrincipalIdentity,
        Self::IdentityPqAnchor,
        Self::ReaderDeviceCommitment,
        Self::RootDeviceCommitment,
        Self::ReaderEphemeralPublicKey,
        Self::DeviceBindingPop,
        Self::RootStaticHedgeSalt,
        Self::HedgedWrapCoins,
        Self::PreEstablishedSessionKey,
        Self::EphemeralDecapsulationKey,
        Self::CommitRevealToken,
        Self::LocalPresenceNonce,
        Self::PairwiseSyncEnvelope,
        Self::RecipientSecretsBundle,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrincipalIdentity => "principal_identity",
            Self::IdentityPqAnchor => "identity_pq_anchor",
            Self::ReaderDeviceCommitment => "reader_device_commitment",
            Self::RootDeviceCommitment => "root_device_commitment",
            Self::ReaderEphemeralPublicKey => "reader_ephemeral_public_key",
            Self::DeviceBindingPop => "device_binding_pop",
            Self::RootStaticHedgeSalt => "root_static_hedge_salt",
            Self::HedgedWrapCoins => "hedged_wrap_coins",
            Self::PreEstablishedSessionKey => "pre_established_session_key",
            Self::EphemeralDecapsulationKey => "ephemeral_decapsulation_key",
            Self::CommitRevealToken => "commit_reveal_token",
            Self::LocalPresenceNonce => "local_presence_nonce",
            Self::PairwiseSyncEnvelope => "pairwise_sync_envelope",
            Self::RecipientSecretsBundle => "recipient_secrets_bundle",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::InputSlot`].
    pub fn try_from_name(name: &str) -> PairingInputSlotAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::InputSlot,
            name,
        )
    }
}

impl TryFrom<&str> for PairingInputSlot {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingInputSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingOutputSlot {
    /// All closed [`PairingOutputSlot`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 4] = [
        Self::PreparedReaderBootstrap,
        Self::IssuedRootChallenge,
        Self::WrappedSecretSyncEnvelope,
        Self::SyncedReaderSecrets,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreparedReaderBootstrap => "prepared_reader_bootstrap",
            Self::IssuedRootChallenge => "issued_root_challenge",
            Self::WrappedSecretSyncEnvelope => "wrapped_secret_sync_envelope",
            Self::SyncedReaderSecrets => "synced_reader_secrets",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::OutputSlot`].
    pub fn try_from_name(name: &str) -> PairingOutputSlotAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::OutputSlot,
            name,
        )
    }
}

impl TryFrom<&str> for PairingOutputSlot {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingOutputSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingSlotRelation {
    /// All closed [`PairingSlotRelation`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 7] = [
        Self::PairwiseKemSuiteCoherence,
        Self::MlDsa87SignerAndDistinctDeviceBindings,
        Self::CommitThenRevealOrQr512AntiGrinding,
        Self::DaemonInteractivePresenceBeforeSecretTransfer,
        Self::HedgedCoinAndRootHolderSeedNonExport,
        Self::ExplicitSessionNonceReplayProtection,
        Self::ImmediateEphemeralSecretErasure,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PairwiseKemSuiteCoherence => "pairwise_kem_suite_coherence",
            Self::MlDsa87SignerAndDistinctDeviceBindings => {
                "ml_dsa_87_signer_and_distinct_device_bindings"
            }
            Self::CommitThenRevealOrQr512AntiGrinding => {
                "commit_then_reveal_or_qr512_anti_grinding"
            }
            Self::DaemonInteractivePresenceBeforeSecretTransfer => {
                "daemon_interactive_presence_before_secret_transfer"
            }
            Self::HedgedCoinAndRootHolderSeedNonExport => {
                "hedged_coin_and_root_holder_seed_non_export"
            }
            Self::ExplicitSessionNonceReplayProtection => {
                "explicit_session_nonce_replay_protection"
            }
            Self::ImmediateEphemeralSecretErasure => "immediate_ephemeral_secret_erasure",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::SlotRelation`].
    pub fn try_from_name(name: &str) -> PairingSlotRelationAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::SlotRelation,
            name,
        )
    }
}

impl TryFrom<&str> for PairingSlotRelation {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingSlotRelationAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingInnerCollaborator {
    /// All closed [`PairingInnerCollaborator`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [
        Self::PairwiseMlKemEnvelopePort,
        Self::CsprngEntropyPort,
        Self::TranscriptBoundAtRestCipher,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PairwiseMlKemEnvelopePort => "pairwise_ml_kem_envelope_port",
            Self::CsprngEntropyPort => "csprng_entropy_port",
            Self::TranscriptBoundAtRestCipher => "transcript_bound_at_rest_cipher",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::InnerCollaborator`].
    pub fn try_from_name(name: &str) -> PairingInnerCollaboratorAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::InnerCollaborator,
            name,
        )
    }
}

impl TryFrom<&str> for PairingInnerCollaborator {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingInnerCollaboratorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingEffectPosture {
    /// All closed [`PairingEffectPosture`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 1] = [Self::NonIrreversibleInProcess];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NonIrreversibleInProcess => "non_irreversible_in_process",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::EffectPosture`].
    pub fn try_from_name(name: &str) -> PairingEffectPostureAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::EffectPosture,
            name,
        )
    }

    /// Always returns `false`: `pairing-stage-port` performs zero irreversible effects.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::NonIrreversibleInProcess => false,
        }
    }

    /// Returns the fixed non-irreversible crash-repetition posture.
    #[must_use]
    pub const fn crash_repetition(self) -> PairingCrashRepetition {
        match self {
            Self::NonIrreversibleInProcess => {
                PairingCrashRepetition::FreshSessionRestartWithImmediateMemoryErasure
            }
        }
    }
}

impl TryFrom<&str> for PairingEffectPosture {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingEffectPostureAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingCrashRepetition {
    /// All closed [`PairingCrashRepetition`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 1] = [Self::FreshSessionRestartWithImmediateMemoryErasure];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FreshSessionRestartWithImmediateMemoryErasure => {
                "fresh_session_restart_with_immediate_memory_erasure"
            }
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::CrashRepetition`].
    pub fn try_from_name(name: &str) -> PairingCrashRepetitionAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::CrashRepetition,
            name,
        )
    }
}

impl TryFrom<&str> for PairingCrashRepetition {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingCrashRepetitionAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PairingPostAdmissionFailurePosture {
    /// All closed [`PairingPostAdmissionFailurePosture`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 1] = [Self::RuntimeRefusalWithoutIrreversibleEffect];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RuntimeRefusalWithoutIrreversibleEffect => {
                "runtime_refusal_without_irreversible_effect"
            }
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::FailurePosture`].
    pub fn try_from_name(name: &str) -> PairingPostAdmissionFailurePostureAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::FailurePosture,
            name,
        )
    }

    /// Always returns `true`: pairing stages can refuse at runtime after fold admission.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::RuntimeRefusalWithoutIrreversibleEffect => true,
        }
    }

    /// Always returns `false`: pairing stages own zero irreversible effects.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        match self {
            Self::RuntimeRefusalWithoutIrreversibleEffect => false,
        }
    }
}

impl TryFrom<&str> for PairingPostAdmissionFailurePosture {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> PairingPostAdmissionFailurePostureAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Q17gKemSuiteCoverage {
    /// All closed [`Q17gKemSuiteCoverage`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [
        Self::BothTargetAndHybridFloor,
        Self::PureMlKem1024Only,
        Self::HybridMlKem1024P384Only,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BothTargetAndHybridFloor => "both_target_and_hybrid_floor",
            Self::PureMlKem1024Only => "pure_ml_kem_1024_only",
            Self::HybridMlKem1024P384Only => "hybrid_ml_kem_1024_p384_only",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::KemCoverage`].
    pub fn try_from_name(name: &str) -> Q17gKemSuiteCoverageAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::KemCoverage,
            name,
        )
    }

    /// Expands `self` into the non-empty accepted [`PairingKemSuite`] set.
    #[must_use]
    pub fn accepted_kem_suites(self) -> BTreeSet<PairingKemSuite> {
        match self {
            Self::BothTargetAndHybridFloor => BTreeSet::from(PairingKemSuite::ALL),
            Self::PureMlKem1024Only => BTreeSet::from([PairingKemSuite::PureMlKem1024]),
            Self::HybridMlKem1024P384Only => BTreeSet::from([PairingKemSuite::HybridMlKem1024P384]),
        }
    }
}

impl TryFrom<&str> for Q17gKemSuiteCoverage {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> Q17gKemSuiteCoverageAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl Q17gCommitRevealCoverage {
    /// All closed [`Q17gCommitRevealCoverage`] variants in strictly ascending [`Ord`] order.
    pub const ALL: [Self; 3] = [
        Self::BothQr512AndCommitThenReveal,
        Self::ScannedQr512Only,
        Self::CommitThenRevealOnly,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BothQr512AndCommitThenReveal => "both_qr512_and_commit_then_reveal",
            Self::ScannedQr512Only => "scanned_qr512_only",
            Self::CommitThenRevealOnly => "commit_then_reveal_only",
        }
    }

    /// Admits a boundary spelling matching [`Self::ALL`] or fails closed under [`PairingDeclarationDomain::CommitRevealCoverage`].
    pub fn try_from_name(name: &str) -> Q17gCommitRevealCoverageAdmissionReturn {
        admit_closed_name(
            &Self::ALL,
            Self::name,
            PairingDeclarationDomain::CommitRevealCoverage,
            name,
        )
    }

    /// Expands `self` into the non-empty accepted [`PairingCommitRevealFormDescriptor`] set.
    #[must_use]
    pub fn accepted_commit_reveal_forms(self) -> BTreeSet<PairingCommitRevealFormDescriptor> {
        match self {
            Self::BothQr512AndCommitThenReveal => {
                BTreeSet::from(PairingCommitRevealFormDescriptor::ALL)
            }
            Self::ScannedQr512Only => {
                BTreeSet::from([PairingCommitRevealFormDescriptor::ScannedQr512Commitment])
            }
            Self::CommitThenRevealOnly => BTreeSet::from([
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ]),
        }
    }

    /// Expands `self` into the non-empty compatible [`PairingSasConfirmationFormDescriptor`] set (omitting `QrOutOfBandPresence` on `CommitThenRevealOnly`).
    #[must_use]
    pub fn accepted_sas_confirmation_forms(self) -> BTreeSet<PairingSasConfirmationFormDescriptor> {
        match self {
            Self::BothQr512AndCommitThenReveal | Self::ScannedQr512Only => {
                BTreeSet::from(PairingSasConfirmationFormDescriptor::ALL)
            }
            Self::CommitThenRevealOnly => BTreeSet::from([
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            ]),
        }
    }

    /// Expands `self` into the non-empty compatible [`PairingSessionFormDescriptor`] set (omitting `RootChallengeEncapsulate` on `ScannedQr512Only`).
    #[must_use]
    pub fn accepted_session_forms(self) -> BTreeSet<PairingSessionFormDescriptor> {
        match self {
            Self::BothQr512AndCommitThenReveal | Self::CommitThenRevealOnly => {
                BTreeSet::from(PairingSessionFormDescriptor::ALL)
            }
            Self::ScannedQr512Only => BTreeSet::from([
                PairingSessionFormDescriptor::ReaderBootstrapPrepare,
                PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
                PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
            ]),
        }
    }
}

impl TryFrom<&str> for Q17gCommitRevealCoverage {
    type Error = PairingStageDeclarationError;

    fn try_from(value: &str) -> Q17gCommitRevealCoverageAdmissionReturn {
        Self::try_from_name(value)
    }
}
