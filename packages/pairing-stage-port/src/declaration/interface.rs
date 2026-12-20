//! Public constants, closed-set identifiers, form descriptors, narrowed subsets, non-irreversible lifecycle postures, and `Q17g` coverage profiles for [`super`], re-exporting form bundles, single-use custody carriers, declarations, and typed errors.

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES;

pub use super::interface_custody_and_error::{
    CommitRevealRootWrapRecovery, ConsumedPairingDecapsulationKey, HedgedCoinsRecovery,
    PairingRecoverableSingleUseInputs, PairingStageDeclarationError, QrRootWrapRecovery,
    ReaderUnwrapRecovery, SingleUsePairingDecapsulationKey,
    SingleUsePairingDecapsulationKeyCommitError, SingleUsePairingDecapsulationKeyConstructorParams,
    SingleUsePairingDecapsulationKeyConsumeReturn, SingleUsePairingDecapsulationKeyReturn,
};
pub use super::interface_forms::{
    CommitRevealWrapBootstrapForms, IssuedChallengeOutputForms, PairingOutputFormInheritance,
    PairingStageDeclaration, PairingStageDeclarationConstructorParams,
    PairingStageDeclarationReturn, PairingStageInputForms, PairingStageOutputForms,
    PairingStagePlanParams, PairingStagePlanParamsConstructorParams, PairingStagePlanParamsReturn,
    PairingTranscriptContext, PairingTranscriptContextConstructorParams,
    PairingTranscriptContextReturn, PairingTranscriptFingerprintParams,
    PairingTranscriptFingerprintReturn, PreparedBootstrapOutputForms, Q17gDeclarationParams,
    Qr512WrapBootstrapForms, ReaderBootstrapInputForms, ReaderUnwrapSecretsInputForms,
    RootChallengeInputForms, RootWrapBootstrapInputForms, RootWrapSecretsInputForms,
    SyncedEnvelopeSecretSlotKey, SyncedEnvelopeSecretSlotKeyConstructorParams,
    SyncedEnvelopeSecretSlotKeyReturn, SyncedReaderSecretsOutputForms, WrappedSecretsOutputForms,
};

/// Fixed `13`-byte ASCII domain-separation prefix isolating `Q17g` commit-then-reveal `cmt_R = H_512("CT-PAIR-CMT-R" || pk_dev || ek_pair || r_R)` from key-commitment and signature preimages.
pub const PAIRING_COMMIT_REVEAL_DOMAIN_TAG: &[u8] = b"CT-PAIR-CMT-R";

/// Fixed `12`-byte ASCII domain tag for root static hedge salt derivation `H_512(holder_seed || "CT-KEM-HEDGE")` (`X33`).
pub const PAIRING_KEM_HEDGE_DOMAIN_TAG: &[u8] = b"CT-KEM-HEDGE";

/// Fixed `10`-byte `NIST SP 800-185` `KMAC256` customization label binding `(K_kem, transcript, identity_id, role, admission_tx)`.
pub const PAIRING_SESSION_KDF_DOMAIN_TAG: &[u8] = b"CT-PAIR-v1";

/// Non-empty `40`-byte `NIST SP 800-185` `KMAC256` customization tag isolating pairing-stage transcript [`boundary_wrappers::idempotency_primitives::InputFingerprint`] digests.
pub const PAIRING_TRANSCRIPT_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.pairing-stage.transcript.v1";

/// Fixed `512`-bit (`64`-byte) width reused for `cmt_R`, out-of-band QR commitments, `SAS` transcript digests, `admission_tx` digests, and pre-derived root hedge salts.
pub const PAIRING_COMMITMENT_BYTES: usize = BYTES64_IDENTIFIER_BYTES;

/// Fixed `256`-bit (`32`-byte) width reused for commit-then-reveal `r_R`, root challenge `r_I`, and single-use `dk_pair` session-guard tokens.
pub const PAIRING_RANDOMNESS_TOKEN_BYTES: usize = FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES;

/// Fixed `256`-bit (`32`-byte) width for daemon-owned `XA-02` interactive `PresenceConfirmationNonce` tokens.
pub const PAIRING_PRESENCE_NONCE_BYTES: usize = 32;

/// Inclusive lower bound for explicit pairing session nonces under `X33` (`1_u64`, refusing `0_u64`).
pub const MIN_PAIRING_SESSION_NONCE: u64 = 1_u64;

/// Inclusive minimum number of synced recipient secret forms in a pairing plan (`1`).
pub const MIN_SYNCED_RECIPIENT_SECRET_FORMS: usize = 1;

/// Inclusive maximum number of synced recipient secret forms in a pairing plan (`5`, matching the `5` closed `CustodyProtected` recipient delivery algebras).
pub const MAX_SYNCED_RECIPIENT_SECRET_FORMS: usize = 5;

/// Closed domain classifier typing unknown-spelling refusals in [`PairingStageDeclarationError::UnknownIdentifierName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingDeclarationDomain {
    /// Domain classifier itself ([`PairingDeclarationDomain`]).
    Domain,
    /// Pairing-stage family member identifier ([`PairingStageIdentifier`]).
    StageIdentifier,
    /// `Q17g` pairwise KEM cipher-suite identifier ([`PairingKemSuite`]).
    KemSuite,
    /// `Q17g` commit-then-reveal vs out-of-band QR bootstrap form ([`PairingCommitRevealFormDescriptor`]).
    CommitRevealForm,
    /// Daemon-owned `XA-02` local-presence and SAS confirmation form ([`PairingSasConfirmationFormDescriptor`]).
    SasConfirmationForm,
    /// `Q17g` pairing session step form ([`PairingSessionFormDescriptor`]).
    SessionForm,
    /// Narrowed `CustodyProtected` recipient delivery secret form ([`RecipientDeliverySecretForm`]).
    RecipientSecretForm,
    /// Narrowed verified device-admission settlement finality tier ([`VerifiedAdmissionSettlementTier`]).
    SettlementTier,
    /// Pairing-stage input slot identifier ([`PairingInputSlot`]).
    InputSlot,
    /// Pairing-stage output slot identifier ([`PairingOutputSlot`]).
    OutputSlot,
    /// Mandatory cross-slot security relation ([`PairingSlotRelation`]).
    SlotRelation,
    /// Mandatory inner family collaborator expectation ([`PairingInnerCollaborator`]).
    InnerCollaborator,
    /// Non-irreversible in-process effect posture ([`PairingEffectPosture`]).
    EffectPosture,
    /// Crash-repetition posture ([`PairingCrashRepetition`]).
    CrashRepetition,
    /// Post-admission failure posture ([`PairingPostAdmissionFailurePosture`]).
    FailurePosture,
    /// Narrowed `Q17g` KEM suite coverage profile ([`Q17gKemSuiteCoverage`]).
    KemCoverage,
    /// Narrowed `Q17g` commit-reveal coverage profile ([`Q17gCommitRevealCoverage`]).
    CommitRevealCoverage,
}

/// Closed pairing-stage member identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingStageIdentifier {
    /// Cohesive in-process `Q17g` commit-then-reveal reader-pairing stage member (`"q17g"`).
    Q17g,
}

/// Closed `Q17g` pairwise KEM cipher-suite identifier (`0x0042` pure post-quantum target and `0x0051` `P-384` Category 5 hybrid floor).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, X33, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-KEM-SUITE-PURE-ML-KEM-1024-PROJECTIONS, BRANCH-KEM-SUITE-FROM-PAIRWISE-ALGEBRA-VALID
/// // Contract: PairingKemSuite admits its canonical spelling, projects HPKE 0x0042 pairwise descriptors, and round-trips through EnvelopeAlgebraIdentifier.
/// // Arrange: canonical spelling "ml_kem_1024".
/// // Act: admit via try_from_name, read name(), hpke_kem_id(), and envelope_algebra(), and narrow back via try_from_envelope_algebra.
/// // Assert: suite.name() equals "ml_kem_1024", hpke_kem_id() equals 0x0042_u16, is_pure_post_quantum() is true, and try_from_envelope_algebra returns PureMlKem1024.
/// use pairing_stage_port::declaration::{PairingKemSuite, PairingStageDeclarationError};
///
/// // Arrange
/// let spelling = "ml_kem_1024";
///
/// // Act
/// let suite = PairingKemSuite::try_from_name(spelling)?;
/// let canonical_name = suite.name();
/// let hpke_id = suite.hpke_kem_id();
/// let narrowed = PairingKemSuite::try_from_envelope_algebra(suite.envelope_algebra())?;
///
/// // Assert
/// assert_eq!(canonical_name, "ml_kem_1024");
/// assert_eq!(hpke_id, 0x0042_u16);
/// assert!(suite.is_pure_post_quantum());
/// assert_eq!(narrowed, PairingKemSuite::PureMlKem1024);
/// Ok::<(), PairingStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingKemSuite {
    /// `FIPS 203` `ML-KEM-1024` (`HPKE` `0x0042` NIST Category 5 pure post-quantum target).
    PureMlKem1024,
    /// `draft-ietf-hpke-pq-05` `MLKEM1024-P384` (`HPKE` `0x0051` `P-384` Category 5 hybrid floor).
    HybridMlKem1024P384,
}

/// Closed `Q17g` reader-bootstrap anti-grinding commitment form descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingCommitRevealFormDescriptor {
    /// `512`-bit out-of-band QR reader commitment scanned under physical presence.
    ScannedQr512Commitment,
    /// Pre-encapsulation `cmt_R` commit prior to root encapsulation and post-challenge single-use `r_R` reveal.
    PreEncapsulationCommitThenReveal,
}

/// Closed daemon-owned `XA-02` interactive local-presence and SAS confirmation form descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingSasConfirmationFormDescriptor {
    /// Physical-presence out-of-band QR scan confirmation (admitting `ScannedQr512Commitment` alone).
    QrOutOfBandPresence,
    /// Interactive daemon-owned transcript SAS comparison and approval (admitting both bootstrap forms).
    TranscriptSasInteractiveApproval,
}

/// Closed `Q17g` pairing-session transform form descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingSessionFormDescriptor {
    /// Reader prepares ephemeral `ML-KEM` keypair, commitment, and device-binding PoP.
    ReaderBootstrapPrepare,
    /// Root validates reader `ek_pair` (`FIPS 203` §7.2), encapsulates with hedged coin `m`, and issues signed challenge.
    RootChallengeEncapsulate,
    /// Root enforces `XA-02` interactive local-presence confirmation and wraps `envelope_secrets` under session key.
    RootConfirmAndWrapSecrets,
    /// Reader enforces `XA-02` interactive local-presence confirmation, consumes `dk_pair` once, unwraps, and erases ephemera.
    ReaderVerifyAndUnwrapSecrets,
}

/// Narrowed `CustodyProtected` recipient delivery secret-key form admitted inside synced reader `envelope_secrets` bundles (`IW-04`, `IW-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecipientDeliverySecretForm {
    /// NIST Category 5 `Module-LWE` recipient delivery secret key (`EnvelopeSecretKeyFormDescriptor` wire code `1`).
    ModuleLweCat5,
    /// `BLS12-381` `ElGamal` recipient delivery secret key (`EnvelopeSecretKeyFormDescriptor` wire code `2`).
    ElGamalBls12_381,
    /// `BN254` `ElGamal` recipient delivery secret key (`EnvelopeSecretKeyFormDescriptor` wire code `3`).
    ElGamalBn254,
    /// `Alternative D` dual combiner recipient delivery secret key (`EnvelopeSecretKeyFormDescriptor` wire code `4`).
    AlternativeDDual,
    /// NIST Category 3 `Module-LWE` recipient delivery secret key (`EnvelopeSecretKeyFormDescriptor` wire code `7`).
    ModuleLweCat3,
}

/// Narrowed confirmed settlement finality tier for device-admission transactions, excluding unconfirmed `Included`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifiedAdmissionSettlementTier {
    /// Soft-confirmed device-admission transaction.
    Soft,
    /// Hard-finalized device-admission transaction.
    Hard,
    /// Settled device-admission transaction.
    Settled,
}

/// Closed pairing-stage input slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingInputSlot {
    /// Authorizing principal identity slot.
    PrincipalIdentity,
    /// Post-quantum `ML-DSA-87` identity anchor slot.
    IdentityPqAnchor,
    /// Reader device handshake key-commitment slot.
    ReaderDeviceCommitment,
    /// Root device handshake key-commitment slot.
    RootDeviceCommitment,
    /// Reader ephemeral `ML-KEM` encapsulation public-key slot.
    ReaderEphemeralPublicKey,
    /// Reader or root `ML-DSA-87` device-binding PoP slot.
    DeviceBindingPop,
    /// Pre-derived `64`-byte `DerivedKeyMaterial` root static hedge salt slot (`HolderSeed` excluded).
    RootStaticHedgeSalt,
    /// Single-use hedged `WrapCoinsProduct` coin `m` slot (`X33`).
    HedgedWrapCoins,
    /// Single-use pre-established session key carried from `RootChallengeEncapsulate` to `RootConfirmAndWrapSecrets`.
    PreEstablishedSessionKey,
    /// Move-only single-use reader `dk_pair` decapsulation key slot (`IW-05`).
    EphemeralDecapsulationKey,
    /// Single-use commit-then-reveal `r_R` token slot.
    CommitRevealToken,
    /// Daemon-owned `XA-02` single-use interactive local-presence confirmation nonce slot.
    LocalPresenceNonce,
    /// Pairwise `AES-256-GCM` secret-sync envelope slot.
    PairwiseSyncEnvelope,
    /// Synced `CustodyProtected` recipient `envelope_secrets` bundle slot.
    RecipientSecretsBundle,
}

/// Closed pairing-stage output slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingOutputSlot {
    /// Reader bootstrap bundle output (`ReaderBootstrapPrepare`).
    PreparedReaderBootstrap,
    /// Signed root challenge and pre-established session output (`RootChallengeEncapsulate`).
    IssuedRootChallenge,
    /// Wrapped pairwise secret-sync envelope output (`RootConfirmAndWrapSecrets`).
    WrappedSecretSyncEnvelope,
    /// Unwrapped synced recipient secret bundle output (`ReaderVerifyAndUnwrapSecrets`).
    SyncedReaderSecrets,
}

/// Closed mandatory cross-slot security relation declared by every `Q17g` pairing-stage member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingSlotRelation {
    /// Pairwise KEM cipher-suite coherence across public key, secret key, PoP, wrap coins, and sync envelope.
    PairwiseKemSuiteCoherence,
    /// `ML-DSA-87` device signer policy and distinct reader/root device commitments.
    MlDsa87SignerAndDistinctDeviceBindings,
    /// Commit-then-reveal `cmt_R` or `512`-bit out-of-band QR anti-grinding binding.
    CommitThenRevealOrQr512AntiGrinding,
    /// Daemon-owned `XA-02` interactive local-presence confirmation before secret export or reader admission.
    DaemonInteractivePresenceBeforeSecretTransfer,
    /// Hedged coin `m` derivation with pre-derived salt keeping raw `holder_seed` non-exportable (`IW-05`, `X33`).
    HedgedCoinAndRootHolderSeedNonExport,
    /// Explicit nonzero session nonce replay keying (`IntentCounter`, `X33`).
    ExplicitSessionNonceReplayProtection,
    /// Immediate `MemoryOnly` erasure of `dk_pair`, coin `m`, and session ephemera on every exit path (`IW-05`).
    ImmediateEphemeralSecretErasure,
}

/// Closed mandatory inner family collaborator declared by every `Q17g` pairing-stage member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingInnerCollaborator {
    /// Pairwise `ML-KEM` envelope family port (`0x0042` / `0x0051`).
    PairwiseMlKemEnvelopePort,
    /// OS CSPRNG entropy family port for hedged coin `m` and nonces.
    CsprngEntropyPort,
    /// Transcript-bound at-rest cipher collaborator for recipient secret custody.
    TranscriptBoundAtRestCipher,
}

/// Closed non-irreversible in-process effect posture for `pairing-stage-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingEffectPosture {
    /// In-process cryptographic session transform performing zero irreversible outside effects.
    NonIrreversibleInProcess,
}

/// Closed crash-repetition posture for `pairing-stage-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingCrashRepetition {
    /// Restarting after interruption establishes a fresh session while scrubbing prior in-memory ephemera immediately.
    FreshSessionRestartWithImmediateMemoryErasure,
}

/// Closed post-admission failure posture for `pairing-stage-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingPostAdmissionFailurePosture {
    /// Member may refuse at runtime without ever following an irreversible side effect of its own.
    RuntimeRefusalWithoutIrreversibleEffect,
}

/// Narrowed `Q17g` KEM suite coverage profile for infallible member declaration construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Q17gKemSuiteCoverage {
    /// Admits both `PureMlKem1024` (`0x0042`) and `HybridMlKem1024P384` (`0x0051`).
    BothTargetAndHybridFloor,
    /// Admits `PureMlKem1024` (`0x0042`) alone.
    PureMlKem1024Only,
    /// Admits `HybridMlKem1024P384` (`0x0051`) alone.
    HybridMlKem1024P384Only,
}

/// Narrowed `Q17g` commit-reveal coverage profile for infallible member declaration construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Q17gCommitRevealCoverage {
    /// Admits both `ScannedQr512Commitment` and `PreEncapsulationCommitThenReveal`.
    BothQr512AndCommitThenReveal,
    /// Admits `ScannedQr512Commitment` alone (omitting `RootChallengeEncapsulate`).
    ScannedQr512Only,
    /// Admits `PreEncapsulationCommitThenReveal` alone (omitting `QrOutOfBandPresence`).
    CommitThenRevealOnly,
}

/// Two-arm boundary-spelling admission return alias for [`PairingDeclarationDomain::try_from_name`].
pub type PairingDeclarationDomainAdmissionReturn =
    Result<PairingDeclarationDomain, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingStageIdentifier::try_from_name`].
pub type PairingStageIdentifierAdmissionReturn =
    Result<PairingStageIdentifier, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingKemSuite::try_from_name`].
pub type PairingKemSuiteAdmissionReturn = Result<PairingKemSuite, PairingStageDeclarationError>;
/// Two-arm narrowing return alias for [`PairingKemSuite::try_from_envelope_algebra`].
pub type PairingKemSuiteReturn = Result<PairingKemSuite, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingCommitRevealFormDescriptor::try_from_name`].
pub type PairingCommitRevealFormDescriptorAdmissionReturn =
    Result<PairingCommitRevealFormDescriptor, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingSasConfirmationFormDescriptor::try_from_name`].
pub type PairingSasConfirmationFormDescriptorAdmissionReturn =
    Result<PairingSasConfirmationFormDescriptor, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingSessionFormDescriptor::try_from_name`].
pub type PairingSessionFormDescriptorAdmissionReturn =
    Result<PairingSessionFormDescriptor, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`RecipientDeliverySecretForm::try_from_name`].
pub type RecipientDeliverySecretFormAdmissionReturn =
    Result<RecipientDeliverySecretForm, PairingStageDeclarationError>;
/// Two-arm narrowing return alias for [`RecipientDeliverySecretForm::try_from_envelope_secret_key_form`].
pub type RecipientDeliverySecretFormReturn =
    Result<RecipientDeliverySecretForm, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`VerifiedAdmissionSettlementTier::try_from_name`].
pub type VerifiedAdmissionSettlementTierAdmissionReturn =
    Result<VerifiedAdmissionSettlementTier, PairingStageDeclarationError>;
/// Two-arm narrowing return alias for [`VerifiedAdmissionSettlementTier::try_from_settlement_tier`].
pub type VerifiedAdmissionSettlementTierReturn =
    Result<VerifiedAdmissionSettlementTier, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingInputSlot::try_from_name`].
pub type PairingInputSlotAdmissionReturn = Result<PairingInputSlot, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingOutputSlot::try_from_name`].
pub type PairingOutputSlotAdmissionReturn = Result<PairingOutputSlot, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingSlotRelation::try_from_name`].
pub type PairingSlotRelationAdmissionReturn =
    Result<PairingSlotRelation, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingInnerCollaborator::try_from_name`].
pub type PairingInnerCollaboratorAdmissionReturn =
    Result<PairingInnerCollaborator, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingEffectPosture::try_from_name`].
pub type PairingEffectPostureAdmissionReturn =
    Result<PairingEffectPosture, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingCrashRepetition::try_from_name`].
pub type PairingCrashRepetitionAdmissionReturn =
    Result<PairingCrashRepetition, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`PairingPostAdmissionFailurePosture::try_from_name`].
pub type PairingPostAdmissionFailurePostureAdmissionReturn =
    Result<PairingPostAdmissionFailurePosture, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`Q17gKemSuiteCoverage::try_from_name`].
pub type Q17gKemSuiteCoverageAdmissionReturn =
    Result<Q17gKemSuiteCoverage, PairingStageDeclarationError>;
/// Two-arm boundary-spelling admission return alias for [`Q17gCommitRevealCoverage::try_from_name`].
pub type Q17gCommitRevealCoverageAdmissionReturn =
    Result<Q17gCommitRevealCoverage, PairingStageDeclarationError>;
