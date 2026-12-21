//! Public closed identifiers, `dyn`-compatible `Send`-future [`IPairingStagePort`] trait, call parameter and payload types, validated challenge ciphertexts, `Q17g` bootstrap artifacts, and synced secret entries for [`super`], re-exporting stage input/output sums and [`PairingPortValidationError`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{ParameterSetDigest, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyProduct, FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES,
};
use protocol_products::key_commitment::{
    ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PairingStagePlanParams, PairingTranscriptContext,
};
use crate::error::{PairingPreEffectDisposition, PairingPreEffectRefusalDetail, PairingStageError};

pub use super::interface_inputs_outputs::{
    CommitRevealWrapBootstrapInput, IssuedRootChallengeOutput,
    IssuedRootChallengeOutputConstructorParams, IssuedRootChallengeOutputParts,
    IssuedRootChallengeOutputReturn, PairingPortValidationError, PairingStageInput,
    PairingStageOutput, PreparedReaderBootstrapOutput,
    PreparedReaderBootstrapOutputConstructorParams, PreparedReaderBootstrapOutputParts,
    PreparedReaderBootstrapOutputReturn, Qr512WrapBootstrapInput, ReaderBootstrapInput,
    ReaderUnwrapSecretsInput, RootChallengeInput, RootWrapBootstrapInput, RootWrapSecretsInput,
    SyncedReaderSecretsOutput, SyncedReaderSecretsOutputConstructorParams,
    SyncedReaderSecretsOutputReturn, WrappedSecretsOutput, WrappedSecretsOutputConstructorParams,
    WrappedSecretsOutputReturn,
};

/// Closed domain classifier typing unknown-spelling refusals in [`PairingPortValidationError::UnknownIdentifierName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingPortDomain {
    /// Domain classifier itself ([`PairingPortDomain`]).
    Domain,
    /// Stage output classifier ([`PairingOutputKind`]).
    OutputKind,
}

/// Two-arm boundary-spelling admission return alias for [`PairingPortDomain::try_from_name`].
pub type PairingPortDomainAdmissionReturn = Result<PairingPortDomain, PairingPortValidationError>;

/// Closed non-consuming output classifier mapping every [`PairingStageOutput`] arm onto its [`crate::declaration::PairingSessionFormDescriptor`] and [`crate::declaration::PairingOutputSlot`].
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-02, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-OUTPUT-KIND-PROJECTIONS
/// // Contract: PairingOutputKind admits its canonical spelling and projects the matching PairingSessionFormDescriptor and PairingOutputSlot.
/// // Arrange: canonical spelling "synced_secrets".
/// // Act: admit via PairingOutputKind::try_from_name and project name(), session_form(), and output_slot().
/// // Assert: spelling equals "synced_secrets", session_form is ReaderVerifyAndUnwrapSecrets, and output_slot is SyncedReaderSecrets.
/// use pairing_stage_port::declaration::{PairingOutputSlot, PairingSessionFormDescriptor};
/// use pairing_stage_port::port::{PairingOutputKind, PairingPortValidationError};
///
/// // Arrange
/// let spelling = "synced_secrets";
///
/// // Act
/// let kind = PairingOutputKind::try_from_name(spelling)?;
/// let canonical_name = kind.name();
/// let session_form = kind.session_form();
/// let output_slot = kind.output_slot();
///
/// // Assert
/// assert_eq!(kind, PairingOutputKind::SyncedSecrets);
/// assert_eq!(canonical_name, "synced_secrets");
/// assert_eq!(
///     session_form,
///     PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets
/// );
/// assert_eq!(output_slot, PairingOutputSlot::SyncedReaderSecrets);
/// Ok::<(), PairingPortValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingOutputKind {
    /// Prepared reader bootstrap output ([`PairingStageOutput::PreparedBootstrap`]).
    PreparedBootstrap,
    /// Issued root challenge output ([`PairingStageOutput::IssuedChallenge`]).
    IssuedChallenge,
    /// Wrapped pairwise secret-sync envelope output ([`PairingStageOutput::WrappedSecrets`]).
    WrappedSecrets,
    /// Verified and unwrapped synced reader recipient-secrets output ([`PairingStageOutput::SyncedSecrets`]).
    SyncedSecrets,
}

/// Two-arm boundary-spelling admission return alias for [`PairingOutputKind::try_from_name`].
pub type PairingOutputKindAdmissionReturn = Result<PairingOutputKind, PairingPortValidationError>;

/// Direct two-arm port return alias for [`IPairingStagePort::invoke`] with zero per-function return wrapper.
pub type PairingStagePortReturn = Result<PairingStageOutput, PairingStageError>;

/// Boxed `Send` future returned by [`IPairingStagePort::invoke`].
pub type PairingStageCallFuture<'a> =
    Pin<Box<dyn Future<Output = PairingStagePortReturn> + Send + 'a>>;

/// Cohesive dynamically dispatchable `Send`-future port trait executing `Q17g` `0x0042`/`0x0051` reader pairing with immediate `dk_pair` and coin `m` erasure (`IW-05`, `XA-02`, `X33`).
pub trait IPairingStagePort: Send + Sync {
    /// Executes one fresh `Q17g` pairing stage transform under `params` and move-only `payload`, returning either the validated [`PairingStageOutput`] or [`PairingStageError`] with pre-effect single-use move recovery.
    fn invoke<'a>(
        &'a self,
        params: PairingStagePortParams,
        payload: PairingStagePayload,
    ) -> PairingStageCallFuture<'a>;
}

/// Per-call plan parameters supplied to [`IPairingStagePort::invoke`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingStagePortParams {
    /// Validated pairing-stage plan parameters deterministically fixing input and output slot forms.
    pub plan_params: PairingStagePlanParams,
}

/// Execution-guard metadata binding idempotency key, observed admission finality, `X33` counter nonce floor, and requested session KDF.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairingExecutionMetadata {
    /// Narrowed non-`SagaRun` execution idempotency key correlating this pairing call.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Observed device-admission settlement finality tier (wider [`SettlementTierIdentifier`] so unconfirmed `Included` views fail closed on receipt).
    pub observed_admission_settlement_tier: SettlementTierIdentifier,
    /// Replay-keying mode requested for this session (`ReplayKeyingModeIdentifier::IntentCounter` required under `X33`).
    pub replay_keying_mode: ReplayKeyingModeIdentifier,
    /// Inclusive minimum unspent session counter required to refuse replayed or stale `X33` session nonces.
    pub minimum_unspent_session_nonce: u64,
    /// Session KDF requested for transcript key derivation (`SuiteKdfIdentifier::Kmac256` required under `X33`).
    pub requested_session_kdf: SuiteKdfIdentifier,
}

/// Pre-effect refusal classification parameters consumed by [`PairingStagePayload::into_pre_effect_refusal_error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingPayloadRefusalParams {
    /// Narrowed pre-effect disposition admitting move-only single-use input recovery.
    pub disposition: PairingPreEffectDisposition,
    /// Narrowed pre-effect-recoverable refusal detail deriving `XA-04` capability and recovery metadata.
    pub detail: PairingPreEffectRefusalDetail,
}

/// Move-only fresh-session execution payload handed to [`IPairingStagePort::invoke`] with zero durable-resume envelope (`IW-05`, `XA-02`, `X33`).
pub struct PairingStagePayload {
    /// Execution-guard metadata verified before decoding or consuming single-use wrappers.
    pub metadata: PairingExecutionMetadata,
    /// Validated run-correlated pairing transcript context.
    pub transcript_context: PairingTranscriptContext,
    /// Move-only 4-arm pairing stage input carrying unconsumed single-use wrappers.
    pub input: PairingStageInput,
}

/// Constructor parameters for [`MlKem1024ChallengeCiphertext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlKem1024ChallengeCiphertextConstructorParams {
    /// Non-zero `1_568`-byte `FIPS 203` `ML-KEM-1024` (`0x0042`) challenge ciphertext bytes.
    pub mlkem_ciphertext_ct: [u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
}

/// Two-arm constructor return alias for [`MlKem1024ChallengeCiphertext::try_new`].
pub type MlKem1024ChallengeCiphertextReturn =
    Result<MlKem1024ChallengeCiphertext, PairingPortValidationError>;

/// Validated non-zero `FIPS 203` `ML-KEM-1024` (`0x0042`) pairwise challenge ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlKem1024ChallengeCiphertext {
    pub(super) mlkem_ciphertext_ct: [u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
}

/// Constructor parameters for [`MlKem1024P384ChallengeCiphertext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlKem1024P384ChallengeCiphertextConstructorParams {
    /// Non-zero `1_568`-byte `ML-KEM-1024` component ciphertext bytes.
    pub mlkem_ciphertext_ct: [u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
    /// `97`-byte uncompressed SEC1 (`0x04 || X || Y`, non-zero `X` and `Y`) ephemeral `P-384` public key.
    pub p384_ephemeral_public_key_sec1: [u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES],
}

/// Two-arm constructor return alias for [`MlKem1024P384ChallengeCiphertext::try_new`].
pub type MlKem1024P384ChallengeCiphertextReturn =
    Result<MlKem1024P384ChallengeCiphertext, PairingPortValidationError>;

/// Validated `draft-ietf-hpke-pq-05` `MLKEM1024-P384` (`0x0051`) hybrid pairwise challenge ciphertext.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlKem1024P384ChallengeCiphertext {
    pub(super) mlkem_ciphertext_ct: [u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
    pub(super) p384_ephemeral_public_key_sec1: [u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES],
}

/// Closed two-arm validated `0x0042`/`0x0051` pairwise KEM challenge ciphertext sum.
///
/// # Examples
///
/// ```
/// // Covers: IW-05, X33, BRANCH-CHALLENGE-CT-PURE-VALID, BRANCH-CHALLENGE-CT-HYBRID-VALID
/// // Contract: PairwiseKemChallengeCiphertext projects suite, ML-KEM ciphertext, and optional P-384 SEC1 public key across PureMlKem1024 and HybridMlKem1024P384.
/// // Arrange: validated 0x0042 MlKem1024ChallengeCiphertext and 0x0051 MlKem1024P384ChallengeCiphertext.
/// // Act: wrap each in PairwiseKemChallengeCiphertext and inspect kem_suite(), mlkem_ciphertext_ct(), and p384_ephemeral_public_key_sec1().
/// // Assert: PureMlKem1024 yields None for P-384 while HybridMlKem1024P384 yields Some with leading 0x04 SEC1 uncompressed tag.
/// use pairing_stage_port::declaration::PairingKemSuite;
/// use pairing_stage_port::port::{
///     MlKem1024ChallengeCiphertext, MlKem1024ChallengeCiphertextConstructorParams,
///     MlKem1024P384ChallengeCiphertext, MlKem1024P384ChallengeCiphertextConstructorParams,
///     PairingPortValidationError, PairwiseKemChallengeCiphertext,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES, SEC1_UNCOMPRESSED_POINT_TAG,
/// };
/// use protocol_products::key_commitment::ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES;
///
/// // Arrange
/// let pure_ct = MlKem1024ChallengeCiphertext::try_new(
///     MlKem1024ChallengeCiphertextConstructorParams {
///         mlkem_ciphertext_ct: [0x11_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
///     },
/// )?;
/// let mut p384 = [0x22_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
/// p384[0] = SEC1_UNCOMPRESSED_POINT_TAG;
/// let hybrid_ct = MlKem1024P384ChallengeCiphertext::try_new(
///     MlKem1024P384ChallengeCiphertextConstructorParams {
///         mlkem_ciphertext_ct: [0x33_u8; FIPS203_ML_KEM_1024_CIPHERTEXT_BYTES],
///         p384_ephemeral_public_key_sec1: p384,
///     },
/// )?;
///
/// // Act
/// let pure = PairwiseKemChallengeCiphertext::PureMlKem1024(pure_ct);
/// let hybrid = PairwiseKemChallengeCiphertext::HybridMlKem1024P384(hybrid_ct);
///
/// // Assert
/// assert_eq!(pure.kem_suite(), PairingKemSuite::PureMlKem1024);
/// assert_eq!(pure.mlkem_ciphertext_ct()[0], 0x11_u8);
/// assert!(pure.p384_ephemeral_public_key_sec1().is_none());
/// assert_eq!(hybrid.kem_suite(), PairingKemSuite::HybridMlKem1024P384);
/// assert_eq!(hybrid.mlkem_ciphertext_ct()[0], 0x33_u8);
/// assert_eq!(
///     hybrid.p384_ephemeral_public_key_sec1().map(|k| k[0]),
///     Some(SEC1_UNCOMPRESSED_POINT_TAG)
/// );
/// Ok::<(), PairingPortValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairwiseKemChallengeCiphertext {
    /// Pure post-quantum `FIPS 203` `ML-KEM-1024` (`0x0042`) challenge ciphertext.
    PureMlKem1024(MlKem1024ChallengeCiphertext),
    /// Hybrid `draft-ietf-hpke-pq-05` `MLKEM1024-P384` (`0x0051`) challenge ciphertext.
    HybridMlKem1024P384(MlKem1024P384ChallengeCiphertext),
}

/// Constructor parameters for [`ScannedQr512BootstrapArtifact::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScannedQr512BootstrapArtifactConstructorParams {
    /// Non-zero `64`-byte (`512`-bit) out-of-band QR bootstrap commitment.
    pub qr_commitment: [u8; PAIRING_COMMITMENT_BYTES],
}

/// Two-arm constructor return alias for [`ScannedQr512BootstrapArtifact::try_new`].
pub type ScannedQr512BootstrapArtifactReturn =
    Result<ScannedQr512BootstrapArtifact, PairingPortValidationError>;

/// Validated non-zero `512`-bit out-of-band QR bootstrap commitment artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScannedQr512BootstrapArtifact {
    pub(super) qr_commitment: [u8; PAIRING_COMMITMENT_BYTES],
}

/// Move-only constructor parameters for [`CommitRevealBootstrapArtifact::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CommitRevealBootstrapArtifactConstructorParams {
    /// Non-zero `64`-byte `Q17g` pre-encapsulation commitment `cmt_R`.
    pub pre_commitment_cmt_r: [u8; PAIRING_COMMITMENT_BYTES],
    /// Move-only `32`-byte `Unscoped` `EphemeralPairingSecret` reveal token `r_R`.
    pub commit_reveal_token_r_r: SingleUseWrapper,
}

/// Two-arm constructor return alias for [`CommitRevealBootstrapArtifact::try_new`].
pub type CommitRevealBootstrapArtifactReturn =
    Result<CommitRevealBootstrapArtifact, PairingPortValidationError>;

/// Move-only owned decomposition returned by [`CommitRevealBootstrapArtifact::into_parts`].
pub struct CommitRevealBootstrapArtifactParts {
    /// Non-zero `64`-byte `Q17g` pre-encapsulation commitment `cmt_R`.
    pub pre_commitment_cmt_r: [u8; PAIRING_COMMITMENT_BYTES],
    /// Move-only `32`-byte `Unscoped` `EphemeralPairingSecret` reveal token `r_R`.
    pub commit_reveal_token_r_r: SingleUseWrapper,
}

/// Move-only validated `Q17g` pre-encapsulation commit-then-reveal bootstrap artifact pairing `cmt_R` with single-use `r_R`.
pub struct CommitRevealBootstrapArtifact {
    pub(super) pre_commitment_cmt_r: [u8; PAIRING_COMMITMENT_BYTES],
    pub(super) commit_reveal_token_r_r: SingleUseWrapper,
}

/// Move-only closed two-arm `Q17g` reader-bootstrap commitment artifact eliminating absent or stray `r_R` reveal tokens under the wrong bootstrap form.
pub enum PairingBootstrapCommitmentArtifact {
    /// `512`-bit out-of-band QR commitment with zero `r_R` reveal token.
    ScannedQr512(ScannedQr512BootstrapArtifact),
    /// Pre-encapsulation `cmt_R` commitment paired with move-only single-use `r_R` reveal token.
    PreEncapsulationCommitReveal(CommitRevealBootstrapArtifact),
}

/// Synced recipient-secret bundle entry pairing a [`ParameterSetDigest`], [`CredentialForm`], and [`EnvelopeSecretKeyProduct`] with independent zeroizing heap custody on clone.
#[derive(Clone)]
pub struct SyncedRecipientSecretEntry {
    /// Parameter-set digest identifying the recipient suite instance.
    pub parameter_set_digest: ParameterSetDigest,
    /// Credential form governed by `secret_key`.
    pub credential_form: CredentialForm,
    /// Recipient envelope secret-key product (validated as `CustodyProtected` on [`SyncedReaderSecretsOutput::try_new`]).
    pub secret_key: EnvelopeSecretKeyProduct,
}
