//! Validated slot-key, run-correlated transcript-context, plan-parameter, deterministic input/output form-bundle, and static member-declaration types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::{
    PAIRING_COMMITMENT_BYTES, PairingCommitRevealFormDescriptor, PairingEffectPosture,
    PairingInnerCollaborator, PairingInputSlot, PairingKemSuite, PairingOutputSlot,
    PairingPostAdmissionFailurePosture, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingSlotRelation, PairingStageIdentifier,
    Q17gCommitRevealCoverage, Q17gKemSuiteCoverage, RecipientDeliverySecretForm,
    VerifiedAdmissionSettlementTier,
};
use super::interface_custody_and_error::PairingStageDeclarationError;

/// Constructor parameters for [`SyncedEnvelopeSecretSlotKey::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyncedEnvelopeSecretSlotKeyConstructorParams {
    /// Narrowed `CustodyProtected` recipient delivery secret-key form.
    pub secret_form: RecipientDeliverySecretForm,
    /// Non-zero `64`-byte parameter-set digest bytes identifying the synced suite instance.
    pub parameter_set_digest_bytes: [u8; PAIRING_COMMITMENT_BYTES],
}

/// Two-arm constructor return alias for [`SyncedEnvelopeSecretSlotKey::try_new`].
pub type SyncedEnvelopeSecretSlotKeyReturn =
    Result<SyncedEnvelopeSecretSlotKey, PairingStageDeclarationError>;

/// Deterministic totally ordered map/set key pairing a narrowed [`RecipientDeliverySecretForm`] with non-zero parameter-set digest bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyncedEnvelopeSecretSlotKey {
    pub(super) secret_form: RecipientDeliverySecretForm,
    pub(super) parameter_set_digest_bytes: [u8; PAIRING_COMMITMENT_BYTES],
}

/// Constructor parameters for [`PairingTranscriptContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingTranscriptContextConstructorParams {
    /// Narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`] correlating the pairing execution.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Target chain-form family (`Evm` vs `ChainPq`) projecting [`PrincipalIdFormDescriptor`].
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Non-zero `64`-byte device-admission transaction digest bound into the session KDF and transcript.
    pub admission_tx_digest: [u8; PAIRING_COMMITMENT_BYTES],
    /// Observed confirmed settlement tier (`Soft`, `Hard`, or `Settled`) of the device-admission transaction.
    pub observed_admission_tier: VerifiedAdmissionSettlementTier,
    /// Explicit nonzero pairing session counter (`>= MIN_PAIRING_SESSION_NONCE`, `X33`).
    pub explicit_session_nonce: u64,
}

/// Two-arm constructor return alias for [`PairingTranscriptContext::try_new`].
pub type PairingTranscriptContextReturn =
    Result<PairingTranscriptContext, PairingStageDeclarationError>;

/// Borrowed parameters for [`PairingTranscriptContext::transcript_fingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PairingTranscriptFingerprintParams<'a> {
    /// Borrowed [`SecretWrapper`] fingerprinted in place without copying raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` keying material bounded by [`boundary_wrappers::secret_wrapper`] key limits.
    pub digest_key: &'a [u8],
}

/// Two-arm return alias for [`PairingTranscriptContext::transcript_fingerprint`].
pub type PairingTranscriptFingerprintReturn =
    Result<InputFingerprint, PairingStageDeclarationError>;

/// Validated run-correlated transcript binding for a `Q17g` pairing stage execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingTranscriptContext {
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) admission_tx_digest: [u8; PAIRING_COMMITMENT_BYTES],
    pub(super) observed_admission_tier: VerifiedAdmissionSettlementTier,
    pub(super) explicit_session_nonce: u64,
}

/// Constructor parameters for [`PairingStagePlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStagePlanParamsConstructorParams {
    /// Selected `Q17g` pairwise KEM suite (`0x0042` or `0x0051`).
    pub kem_suite: PairingKemSuite,
    /// Selected reader-bootstrap anti-grinding commitment form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Selected daemon-owned `XA-02` interactive confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Selected `Q17g` pairing session transform form.
    pub session_form: PairingSessionFormDescriptor,
    /// Target chain-form family (`Evm` vs `ChainPq`).
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Required post-quantum `ML-DSA-87` identity anchor form.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Minimum confirmed device-admission settlement tier required before syncing secrets.
    pub minimum_admission_tier: VerifiedAdmissionSettlementTier,
    /// Non-empty set of `CustodyProtected` recipient secret forms synced during this plan (`1..=5`, each admitted on `chain_forms`).
    pub synced_recipient_secret_forms: BTreeSet<RecipientDeliverySecretForm>,
}

/// Two-arm constructor return alias for [`PairingStagePlanParams::try_new`].
pub type PairingStagePlanParamsReturn =
    Result<PairingStagePlanParams, PairingStageDeclarationError>;

/// Validated plan parameters deterministically fixing all input and output slot forms ahead of runtime execution.
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-02, X33, BRANCH-PLAN-PARAMS-VALID, BRANCH-PLAN-PARAMS-EXPECTED-INPUT-FORMS, BRANCH-PLAN-PARAMS-COMPUTED-OUTPUT-FORMS
/// // Contract: validated PairingStagePlanParams deterministically computes expected_input_forms and computed_output_forms from plan parameters alone.
/// // Arrange: PureMlKem1024 ChainPq plan for RootConfirmAndWrapSecrets with TranscriptSasInteractiveApproval and ModuleLweCat5.
/// // Act: construct PairingStagePlanParams::try_new and compute expected_input_forms() and computed_output_forms().
/// // Assert: input forms select ConfirmAndWrap and output forms select WrappedSecrets with non-empty inheritance.
/// use std::collections::BTreeSet;
///
/// use pairing_stage_port::declaration::{
///     PairingCommitRevealFormDescriptor, PairingKemSuite, PairingSasConfirmationFormDescriptor,
///     PairingSessionFormDescriptor, PairingStageDeclarationError, PairingStageInputForms,
///     PairingStageOutputForms, PairingStagePlanParams, PairingStagePlanParamsConstructorParams,
///     RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;
///
/// // Arrange
/// let params = PairingStagePlanParamsConstructorParams {
///     kem_suite: PairingKemSuite::PureMlKem1024,
///     commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
///     sas_confirmation_form: PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
///     session_form: PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     minimum_admission_tier: VerifiedAdmissionSettlementTier::Hard,
///     synced_recipient_secret_forms: BTreeSet::from([RecipientDeliverySecretForm::ModuleLweCat5]),
/// };
///
/// // Act
/// let plan = PairingStagePlanParams::try_new(params)?;
/// let inputs = plan.expected_input_forms();
/// let outputs = plan.computed_output_forms();
///
/// // Assert
/// assert!(matches!(inputs, PairingStageInputForms::ConfirmAndWrap(_)));
/// assert!(matches!(outputs, PairingStageOutputForms::WrappedSecrets(ref w) if !w.inheritance.is_empty()));
/// Ok::<(), PairingStageDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStagePlanParams {
    pub(super) kem_suite: PairingKemSuite,
    pub(super) commit_reveal_form: PairingCommitRevealFormDescriptor,
    pub(super) sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    pub(super) session_form: PairingSessionFormDescriptor,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) pq_anchor_form: PqKeyCommitmentFormDescriptor,
    pub(super) minimum_admission_tier: VerifiedAdmissionSettlementTier,
    pub(super) synced_recipient_secret_forms: BTreeSet<RecipientDeliverySecretForm>,
}

/// Expected input slot form descriptors for [`PairingSessionFormDescriptor::ReaderBootstrapPrepare`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReaderBootstrapInputForms {
    /// Pairwise KEM cipher suite selected for reader keypair generation.
    pub kem_suite: PairingKemSuite,
    /// Reader bootstrap anti-grinding form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Principal identity form projected from the plan's chain family.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Post-quantum `ML-DSA-87` anchor commitment form.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Reader device commitment form (fixed to `PostQuantumOrHybridHandshake`).
    pub reader_device_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Expected input slot form descriptors for [`PairingSessionFormDescriptor::RootChallengeEncapsulate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootChallengeInputForms {
    /// Pairwise KEM cipher suite selected for root encapsulation.
    pub kem_suite: PairingKemSuite,
    /// Principal identity form projected from the plan's chain family.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Post-quantum `ML-DSA-87` anchor commitment form.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Reader device commitment form (fixed to `PostQuantumOrHybridHandshake`).
    pub reader_device_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Root device commitment form (fixed to `PostQuantumOrHybridHandshake`).
    pub root_device_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Reader ephemeral `ML-KEM` encapsulation public-key form.
    pub reader_ephemeral_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Reader device-binding PoP statement form.
    pub device_binding_pop_form: PopStatementFormDescriptor,
    /// Root static hedge salt form (fixed to `64`-byte `MemoryOnly` `DerivedKeyMaterial`, never `HolderSeed`).
    pub root_static_hedge_salt_form: SecretFormDescriptor,
    /// Single-use hedged wrap-coins form for `ML-KEM.Encaps` coin `m` (`X33`).
    pub hedged_wrap_coins_form: WrapCoinsFormDescriptor,
}

/// Direct QR-512 bootstrap input slot forms for [`PairingSessionFormDescriptor::RootConfirmAndWrapSecrets`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Qr512WrapBootstrapForms {
    /// Reader ephemeral `ML-KEM` encapsulation public-key form.
    pub reader_ephemeral_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Reader device-binding PoP statement form.
    pub device_binding_pop_form: PopStatementFormDescriptor,
    /// Root static hedge salt form (`64`-byte `DerivedKeyMaterial`, `HolderSeed` excluded).
    pub root_static_hedge_salt_form: SecretFormDescriptor,
    /// Single-use hedged wrap-coins form for `ML-KEM.Encaps` coin `m` (`X33`).
    pub hedged_wrap_coins_form: WrapCoinsFormDescriptor,
}

/// Pre-established commit-then-reveal session input slot forms for [`PairingSessionFormDescriptor::RootConfirmAndWrapSecrets`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommitRevealWrapBootstrapForms {
    /// Single-use `32`-byte `EphemeralPairingSecret` pre-established session key form.
    pub pre_established_session_key_form: SingleUseFormDescriptor,
    /// Single-use `32`-byte `EphemeralPairingSecret` revealed `r_R` token form.
    pub commit_reveal_token_form: SingleUseFormDescriptor,
}

/// Closed bootstrap-input sum for [`RootWrapSecretsInputForms`], eliminating invalid `Option` combinations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RootWrapBootstrapInputForms {
    /// Single-step QR-512 direct encapsulation and wrapping inputs.
    Qr512Direct(Qr512WrapBootstrapForms),
    /// Second-step commit-then-reveal session-key and `r_R` reveal inputs.
    CommitRevealSession(CommitRevealWrapBootstrapForms),
}

/// Expected input slot form descriptors for [`PairingSessionFormDescriptor::RootConfirmAndWrapSecrets`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootWrapSecretsInputForms {
    /// Pairwise KEM cipher suite selected for secret wrapping.
    pub kem_suite: PairingKemSuite,
    /// Daemon-owned `XA-02` interactive confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Principal identity form projected from the plan's chain family.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Post-quantum `ML-DSA-87` anchor commitment form.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Reader device commitment form (`PostQuantumOrHybridHandshake`).
    pub reader_device_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Root device commitment form (`PostQuantumOrHybridHandshake`).
    pub root_device_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Bootstrap-mode-specific input slot forms (`Qr512Direct` vs `CommitRevealSession`).
    pub bootstrap: RootWrapBootstrapInputForms,
    /// Daemon-owned `XA-02` `32`-byte single-use `PresenceConfirmationNonce` form.
    pub local_presence_nonce_form: SingleUseFormDescriptor,
    /// Widened `CustodyProtected` recipient delivery secret-key forms to wrap.
    pub recipient_secret_key_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
}

/// Expected input slot form descriptors for [`PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReaderUnwrapSecretsInputForms {
    /// Pairwise KEM cipher suite selected for secret unwrapping.
    pub kem_suite: PairingKemSuite,
    /// Reader bootstrap anti-grinding form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Daemon-owned `XA-02` interactive confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Principal identity form projected from the plan's chain family.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Post-quantum `ML-DSA-87` anchor commitment form.
    pub pq_anchor_form: PqKeyCommitmentFormDescriptor,
    /// Reader device commitment form (`PostQuantumOrHybridHandshake`).
    pub reader_device_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Root device commitment form (`PostQuantumOrHybridHandshake`).
    pub root_device_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Reader ephemeral `dk_pair` secret-key form (`MemoryOnly`).
    pub ephemeral_decapsulation_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Move-only single-use `32`-byte `EphemeralPairingSecret` `dk_pair` session-guard form.
    pub decapsulation_session_guard_form: SingleUseFormDescriptor,
    /// Daemon-owned `XA-02` `32`-byte single-use `PresenceConfirmationNonce` form.
    pub local_presence_nonce_form: SingleUseFormDescriptor,
    /// Pairwise secret-sync envelope form emitted by the root device.
    pub pairwise_sync_envelope_form: EnvelopeProductFormDescriptor,
}

/// Closed sum of fold- and receipt-computable input slot form bundles for `pairing-stage-port`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingStageInputForms {
    /// Inputs for [`PairingSessionFormDescriptor::ReaderBootstrapPrepare`].
    BootstrapPrepare(ReaderBootstrapInputForms),
    /// Inputs for [`PairingSessionFormDescriptor::RootChallengeEncapsulate`].
    ChallengeEncapsulate(RootChallengeInputForms),
    /// Inputs for [`PairingSessionFormDescriptor::RootConfirmAndWrapSecrets`].
    ConfirmAndWrap(RootWrapSecretsInputForms),
    /// Inputs for [`PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets`].
    VerifyAndUnwrap(ReaderUnwrapSecretsInputForms),
}

/// Explicit input-to-output slot inheritance record declaring which [`PairingInputSlot`] an emitted [`PairingOutputSlot`] depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingOutputFormInheritance {
    /// Emitted output slot whose form depends on `inherited_from_input_slot`.
    pub output_slot: PairingOutputSlot,
    /// Originating input slot whose form property governs `output_slot`.
    pub inherited_from_input_slot: PairingInputSlot,
}

/// Computed output slot form descriptors for [`PairingSessionFormDescriptor::ReaderBootstrapPrepare`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreparedBootstrapOutputForms {
    /// Pairwise KEM cipher suite bound to the prepared bootstrap bundle.
    pub kem_suite: PairingKemSuite,
    /// Reader bootstrap anti-grinding form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Emitted reader ephemeral `ML-KEM` encapsulation public-key form.
    pub ephemeral_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Emitted reader ephemeral `dk_pair` secret-key form (`MemoryOnly`).
    pub ephemeral_secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Emitted move-only `32`-byte `EphemeralPairingSecret` session-guard form.
    pub decapsulation_session_guard_form: SingleUseFormDescriptor,
    /// Emitted reader device-binding PoP statement form.
    pub device_binding_pop_form: PopStatementFormDescriptor,
    /// Non-empty set of explicit input-slot inheritance edges for `PreparedReaderBootstrap`.
    pub inheritance: BTreeSet<PairingOutputFormInheritance>,
}

/// Computed output slot form descriptors for [`PairingSessionFormDescriptor::RootChallengeEncapsulate`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IssuedChallengeOutputForms {
    /// Pairwise KEM cipher suite bound to the issued root challenge.
    pub kem_suite: PairingKemSuite,
    /// Emitted single-use `32`-byte `EphemeralPairingSecret` pre-established session-key form.
    pub pre_established_session_key_form: SingleUseFormDescriptor,
    /// Emitted root device-binding PoP statement form.
    pub device_binding_pop_form: PopStatementFormDescriptor,
    /// Non-empty set of explicit input-slot inheritance edges for `IssuedRootChallenge`.
    pub inheritance: BTreeSet<PairingOutputFormInheritance>,
}

/// Computed output slot form descriptors for [`PairingSessionFormDescriptor::RootConfirmAndWrapSecrets`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WrappedSecretsOutputForms {
    /// Pairwise KEM cipher suite bound to the wrapped sync envelope.
    pub kem_suite: PairingKemSuite,
    /// Reader bootstrap anti-grinding form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Daemon-owned `XA-02` interactive confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Emitted pairwise secret-sync envelope form.
    pub pairwise_sync_envelope_form: EnvelopeProductFormDescriptor,
    /// Widened `CustodyProtected` recipient secret-key forms sealed inside the sync envelope.
    pub wrapped_recipient_secret_key_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
    /// Non-empty set of explicit input-slot inheritance edges for `WrappedSecretSyncEnvelope`.
    pub inheritance: BTreeSet<PairingOutputFormInheritance>,
}

/// Computed output slot form descriptors for [`PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SyncedReaderSecretsOutputForms {
    /// Pairwise KEM cipher suite verified during unwrap.
    pub kem_suite: PairingKemSuite,
    /// Daemon-owned `XA-02` interactive confirmation form verified prior to secret admission.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Widened `CustodyProtected` recipient secret-key forms admitted into reader custody.
    pub synced_recipient_secret_key_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
    /// Non-empty set of explicit input-slot inheritance edges for `SyncedReaderSecrets`.
    pub inheritance: BTreeSet<PairingOutputFormInheritance>,
}

/// Closed sum of fold- and receipt-computable output slot form bundles with explicit input-slot inheritance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingStageOutputForms {
    /// Outputs for [`PairingSessionFormDescriptor::ReaderBootstrapPrepare`].
    PreparedBootstrap(PreparedBootstrapOutputForms),
    /// Outputs for [`PairingSessionFormDescriptor::RootChallengeEncapsulate`].
    IssuedChallenge(IssuedChallengeOutputForms),
    /// Outputs for [`PairingSessionFormDescriptor::RootConfirmAndWrapSecrets`].
    WrappedSecrets(WrappedSecretsOutputForms),
    /// Outputs for [`PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets`].
    SyncedSecrets(SyncedReaderSecretsOutputForms),
}

/// Narrowed infallible coverage parameters for [`PairingStageDeclaration::new_q17g`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Q17gDeclarationParams {
    /// Narrowed `Q17g` pairwise KEM suite coverage profile.
    pub kem_suite_coverage: Q17gKemSuiteCoverage,
    /// Narrowed `Q17g` commit-reveal / QR-512 coverage profile.
    pub commit_reveal_coverage: Q17gCommitRevealCoverage,
    /// Release compatibility stage coverage (`DualStage` vs `PostQuantumOnly`).
    pub chain_stage_coverage: ReleaseCompatibilitySetFormDescriptor,
    /// Minimum confirmed device-admission settlement finality tier.
    pub minimum_admission_tier: VerifiedAdmissionSettlementTier,
}

/// Constructor parameters for boundary-validating [`PairingStageDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageDeclarationConstructorParams {
    /// Closed pairing-stage member identifier (`Q17g`).
    pub identifier: PairingStageIdentifier,
    /// Non-empty set of accepted `Q17g` pairwise KEM suites.
    pub accepted_kem_suites: BTreeSet<PairingKemSuite>,
    /// Non-empty set of accepted commit-reveal / QR-512 bootstrap forms.
    pub accepted_commit_reveal_forms: BTreeSet<PairingCommitRevealFormDescriptor>,
    /// Non-empty set of accepted daemon-owned `XA-02` confirmation forms.
    pub accepted_sas_confirmation_forms: BTreeSet<PairingSasConfirmationFormDescriptor>,
    /// Non-empty set of accepted pairing session transform forms.
    pub accepted_session_forms: BTreeSet<PairingSessionFormDescriptor>,
    /// Non-empty set of accepted chain-form families.
    pub accepted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    /// Non-empty set of accepted post-quantum `ML-DSA-87` anchor forms.
    pub accepted_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    /// Non-empty set of accepted `CustodyProtected` recipient secret forms (each admitted on at least one accepted chain).
    pub accepted_recipient_secret_forms: BTreeSet<RecipientDeliverySecretForm>,
    /// Mandatory device signer scheme (must be `SignatureSchemeId::MlDsa87`).
    pub required_signer_scheme: SignatureSchemeId,
    /// Mandatory session KDF (must be `SuiteKdfIdentifier::Kmac256`).
    pub required_kdf: SuiteKdfIdentifier,
    /// Mandatory replay-keying mode (must be `ReplayKeyingModeIdentifier::IntentCounter`, `X33`).
    pub required_replay_keying_mode: ReplayKeyingModeIdentifier,
    /// Minimum confirmed device-admission settlement tier.
    pub minimum_admission_tier: VerifiedAdmissionSettlementTier,
    /// Mandatory cross-slot security relations (must contain all `7` [`PairingSlotRelation`] variants).
    pub required_slot_relations: BTreeSet<PairingSlotRelation>,
    /// Mandatory inner family collaborators (must contain all `3` [`PairingInnerCollaborator`] variants).
    pub declared_inner_collaborators: BTreeSet<PairingInnerCollaborator>,
    /// Non-irreversible in-process effect posture.
    pub effect_posture: PairingEffectPosture,
    /// Post-admission failure posture without irreversible effect.
    pub failure_posture: PairingPostAdmissionFailurePosture,
}

/// Two-arm constructor return alias for [`PairingStageDeclaration::try_new`].
pub type PairingStageDeclarationReturn =
    Result<PairingStageDeclaration, PairingStageDeclarationError>;

/// Validated non-irreversible static member declaration for `pairing-stage-port`.
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-02, X33, BRANCH-DECLARATION-NEW-Q17G-INFALLIBLE, BRANCH-EFFECT-AND-FAILURE-POSTURE-INVARIANTS
/// // Contract: PairingStageDeclaration::new_q17g infallibly constructs a non-irreversible Q17g declaration with ML-DSA-87, KMAC256, and IntentCounter policies.
/// // Arrange: Q17gDeclarationParams covering both KEM suites, both commit-reveal forms, DualStage, and Soft tier.
/// // Act: invoke PairingStageDeclaration::new_q17g.
/// // Assert: identifier is Q17g ("q17g") and effect_posture reports performs_irreversible_effect() == false.
/// use pairing_stage_port::declaration::{
///     PairingStageDeclaration, PairingStageIdentifier, Q17gCommitRevealCoverage,
///     Q17gDeclarationParams, Q17gKemSuiteCoverage, VerifiedAdmissionSettlementTier,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
///
/// // Arrange
/// let params = Q17gDeclarationParams {
///     kem_suite_coverage: Q17gKemSuiteCoverage::BothTargetAndHybridFloor,
///     commit_reveal_coverage: Q17gCommitRevealCoverage::BothQr512AndCommitThenReveal,
///     chain_stage_coverage: ReleaseCompatibilitySetFormDescriptor::DualStage,
///     minimum_admission_tier: VerifiedAdmissionSettlementTier::Soft,
/// };
///
/// // Act
/// let declaration = PairingStageDeclaration::new_q17g(params);
///
/// // Assert
/// assert_eq!(declaration.identifier(), PairingStageIdentifier::Q17g);
/// assert_eq!(declaration.identifier().name(), "q17g");
/// assert!(!declaration.effect_posture().performs_irreversible_effect());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStageDeclaration {
    pub(super) identifier: PairingStageIdentifier,
    pub(super) accepted_kem_suites: BTreeSet<PairingKemSuite>,
    pub(super) accepted_commit_reveal_forms: BTreeSet<PairingCommitRevealFormDescriptor>,
    pub(super) accepted_sas_confirmation_forms: BTreeSet<PairingSasConfirmationFormDescriptor>,
    pub(super) accepted_session_forms: BTreeSet<PairingSessionFormDescriptor>,
    pub(super) accepted_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    pub(super) accepted_pq_anchor_forms: BTreeSet<PqKeyCommitmentFormDescriptor>,
    pub(super) accepted_recipient_secret_forms: BTreeSet<RecipientDeliverySecretForm>,
    pub(super) required_signer_scheme: SignatureSchemeId,
    pub(super) required_kdf: SuiteKdfIdentifier,
    pub(super) required_replay_keying_mode: ReplayKeyingModeIdentifier,
    pub(super) minimum_admission_tier: VerifiedAdmissionSettlementTier,
    pub(super) required_slot_relations: BTreeSet<PairingSlotRelation>,
    pub(super) declared_inner_collaborators: BTreeSet<PairingInnerCollaborator>,
    pub(super) effect_posture: PairingEffectPosture,
    pub(super) failure_posture: PairingPostAdmissionFailurePosture,
}
