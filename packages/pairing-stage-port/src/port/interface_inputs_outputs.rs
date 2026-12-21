//! Move-only 4-arm [`PairingStageInput`], validated stage output objects, move-only 4-arm [`PairingStageOutput`], and secret-free [`PairingPortValidationError`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalId, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProduct, PopStatementProduct, WrapCoinsProduct,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor,
    PairingKemSuite, PairingSasConfirmationFormDescriptor, PairingStageDeclarationError,
    RecipientDeliverySecretForm, SingleUsePairingDecapsulationKey, SyncedEnvelopeSecretSlotKey,
};

use super::interface::{
    PairingBootstrapCommitmentArtifact, PairingPortDomain, PairwiseKemChallengeCiphertext,
    SyncedRecipientSecretEntry,
};

/// Input payload for [`crate::declaration::PairingSessionFormDescriptor::ReaderBootstrapPrepare`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReaderBootstrapInput {
    /// Selected `Q17g` pairwise KEM cipher suite (`0x0042` or `0x0051`).
    pub kem_suite: PairingKemSuite,
    /// Selected reader-bootstrap anti-grinding form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Selected daemon-owned `XA-02` interactive confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Principal identity bound into the pairing transcript.
    pub principal_id: PrincipalId,
    /// Post-quantum `ML-DSA-87` identity anchor commitment.
    pub identity_pq_anchor: PqKeyCommitment,
    /// Reader device handshake key commitment.
    pub reader_device_commitment: HandshakeKeyCommitment,
}

/// Move-only input payload for [`crate::declaration::PairingSessionFormDescriptor::RootChallengeEncapsulate`].
pub struct RootChallengeInput {
    /// Selected `Q17g` pairwise KEM cipher suite (`0x0042` or `0x0051`).
    pub kem_suite: PairingKemSuite,
    /// Selected daemon-owned `XA-02` interactive confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Principal identity bound into the pairing transcript.
    pub principal_id: PrincipalId,
    /// Post-quantum `ML-DSA-87` identity anchor commitment.
    pub identity_pq_anchor: PqKeyCommitment,
    /// Reader device handshake key commitment.
    pub reader_device_commitment: HandshakeKeyCommitment,
    /// Root device handshake key commitment.
    pub root_device_commitment: HandshakeKeyCommitment,
    /// Reader pre-encapsulation `cmt_R` commitment bytes.
    pub reader_pre_commitment: [u8; PAIRING_COMMITMENT_BYTES],
    /// Reader ephemeral `ek_pair` public-key product.
    pub reader_ephemeral_public_key: EnvelopePublicKeyProduct,
    /// Reader device-binding PoP statement product.
    pub device_binding_pop: PopStatementProduct,
    /// Root `64`-byte `MemoryOnly` `DerivedKeyMaterial` static hedge salt (`HolderSeed` confined to root custody).
    pub root_static_hedge_salt: SecretWrapper,
    /// Move-only single-use hedged `ML-KEM.Encaps` wrap coins (`X33`).
    pub hedged_wrap_coins: WrapCoinsProduct,
}

/// Move-only QR-512 direct bootstrap input arm for [`RootWrapBootstrapInput`].
pub struct Qr512WrapBootstrapInput {
    /// Scanned `512`-bit out-of-band QR commitment bytes.
    pub scanned_qr_commitment: [u8; PAIRING_COMMITMENT_BYTES],
    /// Root `64`-byte `MemoryOnly` `DerivedKeyMaterial` static hedge salt (`HolderSeed` confined to root custody).
    pub root_static_hedge_salt: SecretWrapper,
    /// Move-only single-use hedged `ML-KEM.Encaps` wrap coins (`X33`).
    pub hedged_wrap_coins: WrapCoinsProduct,
}

/// Move-only commit-then-reveal session bootstrap input arm for [`RootWrapBootstrapInput`].
pub struct CommitRevealWrapBootstrapInput {
    /// Reader pre-encapsulation `cmt_R` commitment bytes.
    pub reader_pre_commitment: [u8; PAIRING_COMMITMENT_BYTES],
    /// Root challenge randomness `r_I` emitted during challenge encapsulation.
    pub root_challenge_randomness: [u8; PAIRING_RANDOMNESS_TOKEN_BYTES],
    /// Validated `0x0042`/`0x0051` KEM challenge ciphertext emitted during challenge encapsulation.
    pub challenge_ciphertext: PairwiseKemChallengeCiphertext,
    /// Move-only single-use pre-established session key.
    pub pre_established_session_key: SingleUseWrapper,
    /// Move-only single-use commit-then-reveal `r_R` reveal token.
    pub commit_reveal_token: SingleUseWrapper,
}

/// Move-only closed two-arm bootstrap sum for [`RootWrapSecretsInput`], eliminating illegal `Option` combinations.
pub enum RootWrapBootstrapInput {
    /// Single-step QR-512 direct encapsulation and wrapping inputs.
    Qr512Direct(Qr512WrapBootstrapInput),
    /// Second-step commit-then-reveal session-key and `r_R` reveal inputs (boxed to bound enum variant size disparity).
    CommitRevealSession(Box<CommitRevealWrapBootstrapInput>),
}

/// Move-only input payload for [`crate::declaration::PairingSessionFormDescriptor::RootConfirmAndWrapSecrets`].
pub struct RootWrapSecretsInput {
    /// Selected `Q17g` pairwise KEM cipher suite (`0x0042` or `0x0051`).
    pub kem_suite: PairingKemSuite,
    /// Selected daemon-owned `XA-02` interactive confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Principal identity bound into the pairing transcript.
    pub principal_id: PrincipalId,
    /// Post-quantum `ML-DSA-87` identity anchor commitment.
    pub identity_pq_anchor: PqKeyCommitment,
    /// Reader device handshake key commitment.
    pub reader_device_commitment: HandshakeKeyCommitment,
    /// Root device handshake key commitment.
    pub root_device_commitment: HandshakeKeyCommitment,
    /// Reader ephemeral `ek_pair` public-key product.
    pub reader_ephemeral_public_key: EnvelopePublicKeyProduct,
    /// Reader device-binding PoP statement product.
    pub device_binding_pop: PopStatementProduct,
    /// Move-only daemon-owned `XA-02` interactive `PresenceConfirmationNonce`.
    pub local_presence_nonce: SingleUseWrapper,
    /// Recipient envelope secrets bundle keyed deterministically by [`SyncedEnvelopeSecretSlotKey`].
    pub recipient_secrets_bundle: BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>,
    /// Bootstrap-mode-specific wrapping inputs (`Qr512Direct` vs `CommitRevealSession`).
    pub bootstrap: RootWrapBootstrapInput,
}

/// Move-only input payload for [`crate::declaration::PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets`].
pub struct ReaderUnwrapSecretsInput {
    /// Selected `Q17g` pairwise KEM cipher suite (`0x0042` or `0x0051`).
    pub kem_suite: PairingKemSuite,
    /// Selected reader-bootstrap anti-grinding form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Selected daemon-owned `XA-02` interactive confirmation form.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Principal identity bound into the pairing transcript.
    pub principal_id: PrincipalId,
    /// Post-quantum `ML-DSA-87` identity anchor commitment.
    pub identity_pq_anchor: PqKeyCommitment,
    /// Reader device handshake key commitment.
    pub reader_device_commitment: HandshakeKeyCommitment,
    /// Root device handshake key commitment.
    pub root_device_commitment: HandshakeKeyCommitment,
    /// Reader ephemeral `ek_pair` public-key product.
    pub reader_ephemeral_public_key: EnvelopePublicKeyProduct,
    /// Reader device-binding PoP statement product.
    pub device_binding_pop: PopStatementProduct,
    /// Expected `64`-byte SAS transcript digest verified prior to unwrapping.
    pub expected_sas_transcript_digest: [u8; PAIRING_COMMITMENT_BYTES],
    /// Move-only single-use reader `dk_pair` decapsulation key (`IW-05`).
    pub ephemeral_decapsulation_key: SingleUsePairingDecapsulationKey,
    /// Move-only daemon-owned `XA-02` interactive `PresenceConfirmationNonce`.
    pub local_presence_nonce: SingleUseWrapper,
    /// Pairwise secret-sync [`EnvelopeProduct`] emitted by the root device.
    pub pairwise_sync_envelope: EnvelopeProduct,
}

/// Move-only closed 4-arm boundary input sum across all four `Q17g` pairing session transforms (`IW-05`, `XA-02`, `X33`).
pub enum PairingStageInput {
    /// Reader bootstrap keypair and commitment preparation input.
    BootstrapPrepare(ReaderBootstrapInput),
    /// Root challenge encapsulation input.
    ChallengeEncapsulate(RootChallengeInput),
    /// Root SAS confirmation and recipient-secret wrapping input.
    ConfirmAndWrap(RootWrapSecretsInput),
    /// Reader SAS verification and recipient-secret unwrapping input.
    VerifyAndUnwrap(ReaderUnwrapSecretsInput),
}

/// Move-only constructor parameters for [`PreparedReaderBootstrapOutput::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PreparedReaderBootstrapOutputConstructorParams {
    /// Pairwise KEM cipher suite bound to the prepared bootstrap output.
    pub kem_suite: PairingKemSuite,
    /// Reader ephemeral `ek_pair` public-key product matching `kem_suite`.
    pub reader_ephemeral_public_key: EnvelopePublicKeyProduct,
    /// Move-only single-use reader `dk_pair` decapsulation key.
    pub ephemeral_decapsulation_key: SingleUsePairingDecapsulationKey,
    /// Move-only `Q17g` reader bootstrap commitment artifact (`ScannedQr512` vs `PreEncapsulationCommitReveal`).
    pub bootstrap_artifact: PairingBootstrapCommitmentArtifact,
}

/// Two-arm constructor return alias for [`PreparedReaderBootstrapOutput::try_new`].
pub type PreparedReaderBootstrapOutputReturn =
    Result<PreparedReaderBootstrapOutput, PairingPortValidationError>;

/// Move-only owned decomposition returned by [`PreparedReaderBootstrapOutput::into_parts`].
pub struct PreparedReaderBootstrapOutputParts {
    /// Pairwise KEM cipher suite bound to the prepared bootstrap output.
    pub kem_suite: PairingKemSuite,
    /// Reader ephemeral `ek_pair` public-key product.
    pub reader_ephemeral_public_key: EnvelopePublicKeyProduct,
    /// Move-only single-use reader `dk_pair` decapsulation key.
    pub ephemeral_decapsulation_key: SingleUsePairingDecapsulationKey,
    /// Move-only `Q17g` reader bootstrap commitment artifact.
    pub bootstrap_artifact: PairingBootstrapCommitmentArtifact,
}

/// Move-only validated output of [`crate::declaration::PairingSessionFormDescriptor::ReaderBootstrapPrepare`].
pub struct PreparedReaderBootstrapOutput {
    pub(super) kem_suite: PairingKemSuite,
    pub(super) reader_ephemeral_public_key: EnvelopePublicKeyProduct,
    pub(super) ephemeral_decapsulation_key: SingleUsePairingDecapsulationKey,
    pub(super) bootstrap_artifact: PairingBootstrapCommitmentArtifact,
}

/// Move-only constructor parameters for [`IssuedRootChallengeOutput::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IssuedRootChallengeOutputConstructorParams {
    /// Pairwise KEM cipher suite bound to the issued root challenge.
    pub kem_suite: PairingKemSuite,
    /// Root device handshake commitment (`PostQuantumOrHybridHandshake` required).
    pub root_device_commitment: HandshakeKeyCommitment,
    /// Validated `0x0042`/`0x0051` KEM challenge ciphertext matching `kem_suite`.
    pub challenge_ciphertext: PairwiseKemChallengeCiphertext,
    /// Non-zero `32`-byte root challenge randomness `r_I`.
    pub root_challenge_randomness_r_i: [u8; PAIRING_RANDOMNESS_TOKEN_BYTES],
    /// Move-only `Unscoped` `MemoryOnly` `32`-byte or `64`-byte pre-established session key.
    pub pre_established_session_key: SingleUseWrapper,
}

/// Two-arm constructor return alias for [`IssuedRootChallengeOutput::try_new`].
pub type IssuedRootChallengeOutputReturn =
    Result<IssuedRootChallengeOutput, PairingPortValidationError>;

/// Move-only owned decomposition returned by [`IssuedRootChallengeOutput::into_parts`].
pub struct IssuedRootChallengeOutputParts {
    /// Pairwise KEM cipher suite bound to the issued root challenge.
    pub kem_suite: PairingKemSuite,
    /// Root device handshake commitment.
    pub root_device_commitment: HandshakeKeyCommitment,
    /// Validated `0x0042`/`0x0051` KEM challenge ciphertext.
    pub challenge_ciphertext: PairwiseKemChallengeCiphertext,
    /// Non-zero `32`-byte root challenge randomness `r_I`.
    pub root_challenge_randomness_r_i: [u8; PAIRING_RANDOMNESS_TOKEN_BYTES],
    /// Move-only pre-established session key.
    pub pre_established_session_key: SingleUseWrapper,
}

/// Move-only validated output of [`crate::declaration::PairingSessionFormDescriptor::RootChallengeEncapsulate`].
pub struct IssuedRootChallengeOutput {
    pub(super) kem_suite: PairingKemSuite,
    pub(super) root_device_commitment: HandshakeKeyCommitment,
    pub(super) challenge_ciphertext: Box<PairwiseKemChallengeCiphertext>,
    pub(super) root_challenge_randomness_r_i: [u8; PAIRING_RANDOMNESS_TOKEN_BYTES],
    pub(super) pre_established_session_key: SingleUseWrapper,
}

/// Constructor parameters for [`WrappedSecretsOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedSecretsOutputConstructorParams {
    /// Pairwise KEM cipher suite bound to the wrapped sync envelope.
    pub kem_suite: PairingKemSuite,
    /// Reader bootstrap anti-grinding form.
    pub commit_reveal_form: PairingCommitRevealFormDescriptor,
    /// Daemon-owned `XA-02` interactive confirmation form compatible with `commit_reveal_form`.
    pub sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    /// Root device handshake commitment (`PostQuantumOrHybridHandshake` required).
    pub root_device_commitment: HandshakeKeyCommitment,
    /// Non-zero `64`-byte SAS transcript digest.
    pub sas_transcript_digest: [u8; PAIRING_COMMITMENT_BYTES],
    /// Pairwise secret-sync [`EnvelopeProduct`] matching `kem_suite`.
    pub pairwise_sync_envelope: EnvelopeProduct,
    /// Non-empty bounded (`1..=5`) set of synced recipient-secret slot keys sealed in `pairwise_sync_envelope`.
    pub synced_slot_keys: BTreeSet<SyncedEnvelopeSecretSlotKey>,
}

/// Two-arm constructor return alias for [`WrappedSecretsOutput::try_new`].
pub type WrappedSecretsOutputReturn = Result<WrappedSecretsOutput, PairingPortValidationError>;

/// Validated secret-free output of [`crate::declaration::PairingSessionFormDescriptor::RootConfirmAndWrapSecrets`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedSecretsOutput {
    pub(super) kem_suite: PairingKemSuite,
    pub(super) commit_reveal_form: PairingCommitRevealFormDescriptor,
    pub(super) sas_confirmation_form: PairingSasConfirmationFormDescriptor,
    pub(super) root_device_commitment: HandshakeKeyCommitment,
    pub(super) sas_transcript_digest: [u8; PAIRING_COMMITMENT_BYTES],
    pub(super) pairwise_sync_envelope: EnvelopeProduct,
    pub(super) synced_slot_keys: BTreeSet<SyncedEnvelopeSecretSlotKey>,
}

/// Constructor parameters for [`SyncedReaderSecretsOutput::try_new`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SyncedReaderSecretsOutputConstructorParams {
    /// Target chain-form family governing principal form and admitted recipient capability suites.
    pub chain_forms: SuiteChainFormsIdentifier,
    /// Principal identity matching `chain_forms.principal_form()`.
    pub principal_id: PrincipalId,
    /// Non-zero `64`-byte verified SAS transcript digest.
    pub verified_sas_transcript_digest: [u8; PAIRING_COMMITMENT_BYTES],
    /// Non-empty bounded (`1..=5`) map of `CustodyProtected` synced recipient envelope secrets.
    pub synced_recipient_secrets: BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>,
}

/// Two-arm constructor return alias for [`SyncedReaderSecretsOutput::try_new`].
pub type SyncedReaderSecretsOutputReturn =
    Result<SyncedReaderSecretsOutput, PairingPortValidationError>;

/// Validated fail-closed output of [`crate::declaration::PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets`], confining synced secrets to `CustodyProtected` `RecipientEnvelopeSecret` forms (`IW-05`).
#[derive(Clone)]
pub struct SyncedReaderSecretsOutput {
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) principal_id: PrincipalId,
    pub(super) verified_sas_transcript_digest: [u8; PAIRING_COMMITMENT_BYTES],
    pub(super) synced_recipient_secrets:
        BTreeMap<SyncedEnvelopeSecretSlotKey, SyncedRecipientSecretEntry>,
}

/// Move-only closed 4-arm boundary output sum across all four `Q17g` pairing session transforms (`IW-05`, `XA-02`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-02, BRANCH-WRAPPED-SECRETS-VALID, BRANCH-STAGE-OUTPUT-KIND-AND-SLOT-PROJECTIONS
/// // Contract: PairingStageOutput classifies its active arm into PairingOutputKind, PairingSessionFormDescriptor, and PairingOutputSlot without consuming carried payloads.
/// // Arrange: a valid WrappedSecretsOutput wrapped in PairingStageOutput::WrappedSecrets.
/// // Act: inspect kind(), session_form(), and output_slot().
/// // Assert: projections equal WrappedSecrets, RootConfirmAndWrapSecrets, and WrappedSecretSyncEnvelope.
/// use std::collections::BTreeSet;
///
/// use pairing_stage_port::declaration::{
///     PAIRING_COMMITMENT_BYTES, PairingCommitRevealFormDescriptor, PairingKemSuite,
///     PairingOutputSlot, PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor,
///     RecipientDeliverySecretForm, SyncedEnvelopeSecretSlotKey,
///     SyncedEnvelopeSecretSlotKeyConstructorParams,
/// };
/// use pairing_stage_port::port::{
///     PairingOutputKind, PairingStageOutput, WrappedSecretsOutput,
///     WrappedSecretsOutputConstructorParams,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     AES_256_GCM_NONCE_BYTES, EnvelopeProduct, EnvelopeProductConstructorParams,
///     EnvelopeProductFormDescriptor, EnvelopeView, FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
///     MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES, MlKem1024PairwiseEnvelopeView,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
///     PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
///     PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let root_commit = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     view: HandshakeKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x12_u8; PAIRING_COMMITMENT_BYTES],
///     },
/// })?;
/// let reader_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x34_u8; PAIRING_COMMITMENT_BYTES],
///     }),
/// })?;
/// let root_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x56_u8; PAIRING_COMMITMENT_BYTES],
///     }),
/// })?;
/// let envelope = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
///     form_descriptor: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
///     view: EnvelopeView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseEnvelopeView {
///         reader_pq_key_commitment: reader_pq,
///         root_pq_key_commitment: root_pq,
///         transcript_digest: [0x78_u8; PAIRING_COMMITMENT_BYTES],
///         mlkem_ciphertext_ct: vec![0x9A_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
///         aes_gcm_nonce: [0xBC_u8; AES_256_GCM_NONCE_BYTES],
///         wrapped_envelope_secrets_ciphertext: vec![
///             0xDE_u8;
///             MIN_PAIRWISE_WRAPPED_ENVELOPE_SECRETS_BYTES
///         ],
///     }),
/// })?;
/// let slot_key = SyncedEnvelopeSecretSlotKey::try_new(
///     SyncedEnvelopeSecretSlotKeyConstructorParams {
///         secret_form: RecipientDeliverySecretForm::ModuleLweCat5,
///         parameter_set_digest_bytes: [0x21_u8; PAIRING_COMMITMENT_BYTES],
///     },
/// )?;
/// let wrapped = WrappedSecretsOutput::try_new(WrappedSecretsOutputConstructorParams {
///     kem_suite: PairingKemSuite::PureMlKem1024,
///     commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
///     sas_confirmation_form: PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
///     root_device_commitment: root_commit,
///     sas_transcript_digest: [0x78_u8; PAIRING_COMMITMENT_BYTES],
///     pairwise_sync_envelope: envelope,
///     synced_slot_keys: BTreeSet::from([slot_key]),
/// })?;
/// let output = PairingStageOutput::WrappedSecrets(wrapped);
///
/// // Act
/// let kind = output.kind();
/// let session_form = output.session_form();
/// let output_slot = output.output_slot();
///
/// // Assert
/// assert_eq!(kind, PairingOutputKind::WrappedSecrets);
/// assert_eq!(
///     session_form,
///     PairingSessionFormDescriptor::RootConfirmAndWrapSecrets
/// );
/// assert_eq!(output_slot, PairingOutputSlot::WrappedSecretSyncEnvelope);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub enum PairingStageOutput {
    /// Prepared reader bootstrap output.
    PreparedBootstrap(PreparedReaderBootstrapOutput),
    /// Issued root challenge output.
    IssuedChallenge(IssuedRootChallengeOutput),
    /// Wrapped pairwise secret-sync envelope output.
    WrappedSecrets(WrappedSecretsOutput),
    /// Verified and unwrapped synced reader recipient-secrets output.
    SyncedSecrets(SyncedReaderSecretsOutput),
}

/// Uniquely owned secret-free typed validation error for identifiers, challenge ciphertexts, bootstrap artifacts, and stage outputs in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingPortValidationError {
    /// Surfaced upstream [`PairingStageDeclarationError`] intact via `Error::source`.
    Declaration(PairingStageDeclarationError),
    /// Surfaced upstream [`DeploymentIdentityError`] intact via `Error::source`.
    DeploymentIdentity(DeploymentIdentityError),
    /// Boundary spelling matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed port identifier domain whose spelling lookup failed.
        domain: PairingPortDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// All-zero `1_568`-byte `ML-KEM-1024` challenge ciphertext bytes were presented.
    ZeroMlKemChallengeCiphertext,
    /// Hybrid `0x0051` `P-384` ephemeral public key carried a leading SEC1 point tag other than `0x04_u8`.
    InvalidHybridP384EphemeralPointTag {
        /// Observed leading SEC1 tag byte.
        actual_tag: u8,
    },
    /// Hybrid `0x0051` `P-384` ephemeral public key carried an all-zero `48`-byte `X` or `Y` coordinate.
    ZeroHybridP384EphemeralCoordinate,
    /// All-zero `64`-byte bootstrap commitment (`qr_commitment` or `cmt_R`) was presented.
    ZeroBootstrapCommitmentBytes,
    /// Commit-then-reveal `r_R` token wrapper did not carry `32`-byte `Unscoped` `EphemeralPairingSecret`.
    InvalidCommitRevealTokenForm {
        /// Expected `32`-byte `Unscoped` `EphemeralPairingSecret` descriptor.
        expected_form: SingleUseFormDescriptor,
        /// Actual descriptor carried by the supplied wrapper.
        actual_form: SingleUseFormDescriptor,
    },
    /// Reader ephemeral `ek_pair` public-key product form disagreed with `kem_suite.ephemeral_public_key_form()`.
    EphemeralPublicKeySuiteMismatch {
        /// Selected pairwise KEM cipher suite.
        kem_suite: PairingKemSuite,
        /// Expected pairwise `ek_pair` public-key form descriptor.
        expected_form: EnvelopePublicKeyFormDescriptor,
        /// Actual public-key form descriptor carried by the supplied product.
        actual_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Root device commitment was not [`HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake`].
    NonPqOrHybridRootDeviceCommitment {
        /// Actual non-PQ/hybrid handshake commitment form descriptor.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Validated KEM challenge ciphertext suite disagreed with `expected_suite`.
    ChallengeCiphertextSuiteMismatch {
        /// Expected pairwise KEM cipher suite.
        expected_suite: PairingKemSuite,
        /// Actual pairwise KEM cipher suite carried by `challenge_ciphertext`.
        actual_suite: PairingKemSuite,
    },
    /// All-zero `32`-byte root challenge randomness `r_I` was presented.
    ZeroRootChallengeRandomness,
    /// Pre-established session key wrapper did not carry an admitted `Unscoped` `MemoryOnly` `32`-byte or `64`-byte secret form.
    InvalidPreEstablishedSessionKeyForm {
        /// Actual descriptor carried by the supplied session-key wrapper.
        actual_form: SingleUseFormDescriptor,
    },
    /// Output `sas_confirmation_form` does not admit `commit_reveal_form` (`XA-02`).
    IncompatibleOutputSasAndCommitRevealForms {
        /// Selected `XA-02` confirmation form.
        sas_confirmation_form: PairingSasConfirmationFormDescriptor,
        /// Incompatible reader-bootstrap form.
        commit_reveal_form: PairingCommitRevealFormDescriptor,
    },
    /// All-zero `64`-byte SAS transcript digest was presented.
    ZeroSasTranscriptDigest,
    /// Pairwise sync envelope product form disagreed with `kem_suite.pairwise_sync_envelope_form()`.
    PairwiseSyncEnvelopeSuiteMismatch {
        /// Selected pairwise KEM cipher suite.
        kem_suite: PairingKemSuite,
        /// Expected pairwise sync envelope form descriptor.
        expected_form: EnvelopeProductFormDescriptor,
        /// Actual envelope form descriptor carried by the supplied product.
        actual_form: EnvelopeProductFormDescriptor,
    },
    /// Zero synced recipient-secret slots were supplied.
    EmptySyncedSecretSlots,
    /// Synced recipient-secret slot count exceeded `MAX_SYNCED_RECIPIENT_SECRET_FORMS`.
    SyncedSecretSlotCountExceedsMaximum {
        /// Observed synced slot count.
        actual_count: usize,
        /// Inclusive upper bound (`MAX_SYNCED_RECIPIENT_SECRET_FORMS`).
        max_count: usize,
    },
    /// Principal identity form disagreed with `chain_forms.principal_form()`.
    PrincipalChainFormMismatch {
        /// Target chain-form family.
        chain_forms: SuiteChainFormsIdentifier,
        /// Expected principal identity form descriptor.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal identity form descriptor.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Synced recipient secret form does not admit the entry's `credential_form`.
    IncompatibleSyncedSecretCredentialForm {
        /// Narrowed `CustodyProtected` recipient delivery secret form.
        secret_form: RecipientDeliverySecretForm,
        /// Incompatible credential form declared on the entry.
        credential_form: CredentialForm,
    },
    /// Synced recipient secret capability choice is disallowed on `chain_forms`.
    SyncedSecretDisallowedOnChain {
        /// Target chain-form family refusing `secret_form`.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed recipient delivery secret form.
        secret_form: RecipientDeliverySecretForm,
        /// Capability choice projected from `secret_form`.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Reconstructed [`SyncedEnvelopeSecretSlotKey`] from entry fields disagreed with the map key.
    SyncedSecretSlotKeyMismatch {
        /// Map key under which the entry was stored (boxed to keep error footprint compact).
        map_key: Box<SyncedEnvelopeSecretSlotKey>,
        /// Slot key reconstructed from the entry's narrowed secret form and decoded `ParameterSetDigest` (boxed to keep error footprint compact).
        entry_key: Box<SyncedEnvelopeSecretSlotKey>,
    },
}
