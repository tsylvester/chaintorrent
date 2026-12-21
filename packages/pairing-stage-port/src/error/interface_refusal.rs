//! Closed family-level pairing and SAS refusal details ([`PairingStageRefusalDetail`]), narrowed pre-effect and non-recoverable custody refusal sums, and [`PairingRefusalDetailNarrowing`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseFormDescriptor,
};
use protocol_products::compatibility_suite::{SuiteChainFormsIdentifier, SuiteKdfIdentifier};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
    ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    PairingCommitRevealFormDescriptor, PairingInputSlot, PairingKemSuite, PairingOutputSlot,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingStageIdentifier,
    RecipientDeliverySecretForm, VerifiedAdmissionSettlementTier,
};

/// Closed family-level reader-pairing and SAS mismatch refusal detail carrying zero concrete variants, zero text slot names, and zero raw secret bytes (`IW-05`, `XA-02`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-02, XA-04, BRANCH-REFUSAL-DETAIL-KIND-AND-XA04-PROJECTIONS, BRANCH-REFUSAL-DETAIL-NARROW-PRE-EFFECT-AND-WIDEN, BRANCH-REFUSAL-DETAIL-NARROW-NON-RECOVERABLE-AND-WIDEN
/// // Contract: PairingStageRefusalDetail projects its PairingRefusalKind and XA-04 capability/recovery identifiers and narrows losslessly into PreEffectRecoverable or NonRecoverableCustody.
/// // Arrange: a SasTranscriptMismatch refusal detail and an AlreadyClaimedSingleUseOutput refusal detail.
/// // Act: inspect kind(), failed_capability(), recovery_action(), admits_recoverable_single_use_inputs(), and into_narrowing() on both values.
/// // Assert: SasTranscriptMismatch admits recovery, maps to (SasTranscriptVerification, AbortAndStartFreshPairingSession), and widens back identically; AlreadyClaimedSingleUseOutput forbids recovery, maps to (IdempotencyCustodyGuard, InspectIdempotencyOutcomeOrAwaitLeaseExpiry), and widens back identically.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use pairing_stage_port::declaration::{
///     PairingCommitRevealFormDescriptor, PairingKemSuite, PairingOutputSlot,
///     PairingSasConfirmationFormDescriptor,
/// };
/// use pairing_stage_port::error::{
///     PairingFailedCapability, PairingRecoveryAction, PairingRefusalDetailNarrowing,
///     PairingRefusalKind, PairingStageRefusalDetail,
/// };
///
/// // Arrange
/// let sas_detail = PairingStageRefusalDetail::SasTranscriptMismatch {
///     sas_form: PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
///     commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
///     kem_suite: PairingKemSuite::PureMlKem1024,
/// };
/// let execution_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let claimed_detail = PairingStageRefusalDetail::AlreadyClaimedSingleUseOutput {
///     execution_key,
///     output_slot: PairingOutputSlot::SyncedReaderSecrets,
/// };
///
/// // Act
/// let sas_kind = sas_detail.kind();
/// let sas_cap = sas_detail.failed_capability();
/// let sas_action = sas_detail.recovery_action();
/// let sas_admits = sas_detail.admits_recoverable_single_use_inputs();
/// let sas_narrowed = sas_detail.clone().into_narrowing();
/// let claimed_kind = claimed_detail.kind();
/// let claimed_cap = claimed_detail.failed_capability();
/// let claimed_action = claimed_detail.recovery_action();
/// let claimed_admits = claimed_detail.admits_recoverable_single_use_inputs();
/// let claimed_narrowed = claimed_detail.clone().into_narrowing();
///
/// // Assert
/// assert_eq!(sas_kind, PairingRefusalKind::SasTranscriptMismatch);
/// assert_eq!(sas_cap, PairingFailedCapability::SasTranscriptVerification);
/// assert_eq!(
///     sas_action,
///     PairingRecoveryAction::AbortAndStartFreshPairingSession
/// );
/// assert!(sas_admits);
/// match sas_narrowed {
///     PairingRefusalDetailNarrowing::PreEffectRecoverable(pre) => {
///         assert_eq!(pre.into_refusal_detail(), sas_detail);
///     }
///     PairingRefusalDetailNarrowing::NonRecoverableCustody(_) => {
///         panic!("expected PreEffectRecoverable narrowing");
///     }
/// }
/// assert_eq!(
///     claimed_kind,
///     PairingRefusalKind::AlreadyClaimedSingleUseOutput
/// );
/// assert_eq!(claimed_cap, PairingFailedCapability::IdempotencyCustodyGuard);
/// assert_eq!(
///     claimed_action,
///     PairingRecoveryAction::InspectIdempotencyOutcomeOrAwaitLeaseExpiry
/// );
/// assert!(!claimed_admits);
/// match claimed_narrowed {
///     PairingRefusalDetailNarrowing::NonRecoverableCustody(non_rec) => {
///         assert_eq!(non_rec.into_refusal_detail(), claimed_detail);
///     }
///     PairingRefusalDetailNarrowing::PreEffectRecoverable(_) => {
///         panic!("expected NonRecoverableCustody narrowing");
///     }
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingStageRefusalDetail {
    /// Boundary receipt form refused on typed [`PairingInputSlot`].
    ReceiptFormRefusal {
        /// Typed [`PairingInputSlot`] whose receipt form failed validation.
        slot: PairingInputSlot,
    },
    /// Requested [`PairingStageIdentifier`] matched no wired member at the composition root.
    UnselectedIdentifier {
        /// Closed member identifier not selected by the active plan.
        identifier: PairingStageIdentifier,
    },
    /// Replayed data-only settled failure outcome record carrying zero stored error or error code.
    ReplayedFailure {
        /// Narrowed data-only [`ObservedSettlementOutcome`] recorded by durable idempotency custody.
        outcome: ObservedSettlementOutcome,
    },
    /// Active lease held by another caller prevented stage entry.
    LiveLeaseConflict {
        /// Non-`SagaRun` execution idempotency key subject to the live lease conflict.
        execution_key: ExecutionStageIdempotencyKey,
        /// Authoritative active [`FencingToken`] currently holding the lease.
        active_fencing_token: FencingToken,
    },
    /// Idempotency key reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch {
        /// Non-`SagaRun` execution idempotency key reused with divergent input material.
        execution_key: ExecutionStageIdempotencyKey,
        /// Recorded expected [`InputFingerprint`] bound to `execution_key`.
        expected_fingerprint: InputFingerprint,
        /// Observed [`InputFingerprint`] computed over the colliding input payload.
        observed_fingerprint: InputFingerprint,
    },
    /// Settled single-use output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput {
        /// Non-`SagaRun` execution idempotency key owning the claimed output.
        execution_key: ExecutionStageIdempotencyKey,
        /// Typed [`PairingOutputSlot`] whose single-use output was already claimed.
        output_slot: PairingOutputSlot,
    },
    /// `Q17g` commit-then-reveal `cmt_R` / `r_R` anti-grinding binding verification failed.
    CommitRevealBindingMismatch {
        /// Active commit-reveal bootstrap form descriptor.
        commit_reveal_form: PairingCommitRevealFormDescriptor,
        /// Active pairing session transform form descriptor.
        session_form: PairingSessionFormDescriptor,
        /// Reader ephemeral `ek_pair` public-key form descriptor bound to the rejected transcript.
        ephemeral_public_key_form: EnvelopePublicKeyFormDescriptor,
    },
    /// `Q17g` SAS transcript verification failed (omitting raw SAS digits so diagnostics never serve as a grinding oracle under `XA-04`).
    SasTranscriptMismatch {
        /// Active `XA-02` SAS confirmation form descriptor.
        sas_form: PairingSasConfirmationFormDescriptor,
        /// Active commit-reveal bootstrap form descriptor.
        commit_reveal_form: PairingCommitRevealFormDescriptor,
        /// Pairwise `ML-KEM` cipher suite bound to the mismatched transcript.
        kem_suite: PairingKemSuite,
    },
    /// Daemon-owned `XA-02` interactive local-presence confirmation nonce was absent or invalid.
    InteractivePresenceConfirmationMissing {
        /// Active `XA-02` SAS confirmation form descriptor requiring interactive confirmation.
        sas_form: PairingSasConfirmationFormDescriptor,
        /// Expected daemon-owned `PresenceConfirmationNonce` [`SingleUseFormDescriptor`].
        expected_nonce_form: SingleUseFormDescriptor,
        /// Required [`PublicSingleUseMaterialKind`] (`PresenceConfirmationNonce`).
        required_material: PublicSingleUseMaterialKind,
    },
    /// Root `holder_seed` or non-exportable custody material violated `IW-05` custody confinement.
    RootCustodyConfinementViolation {
        /// Typed [`PairingInputSlot`] where the custody confinement violation occurred.
        slot: PairingInputSlot,
        /// Forbidden [`SecretMaterialKind`] presented on `slot`.
        forbidden_material: SecretMaterialKind,
        /// Actual [`SecretCustodyClass`] of the forbidden secret material.
        actual_custody_class: SecretCustodyClass,
        /// Expected secret form descriptor admitted on `slot`.
        expected_form: SecretFormDescriptor,
    },
    /// Forbidden secret-key form (such as `MemoryOnly` pairwise `dk_pair`) appeared in a synced recipient `envelope_secrets` bundle (`IW-05`).
    ForbiddenSyncedSecretKeyForm {
        /// Refused [`EnvelopeSecretKeyFormDescriptor`] found inside the synced secret bundle.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// Attempted [`SingleUseCommitMode`] violated single-use custody rules on `slot` (`IW-05`).
    SingleUseCommitModeViolation {
        /// Typed [`PairingInputSlot`] whose single-use commit mode was refused.
        slot: PairingInputSlot,
        /// Attempted [`SingleUseCommitMode`] refused for `wrapper_form`.
        attempted_mode: SingleUseCommitMode,
        /// Single-use wrapper form descriptor rejecting `attempted_mode`.
        wrapper_form: SingleUseFormDescriptor,
    },
    /// Device-admission transaction had not reached the required verified settlement tier (`IW-05`).
    UnconfirmedDeviceAdmissionTier {
        /// Observed [`SettlementTierIdentifier`] on the device-admission transaction.
        observed_tier: SettlementTierIdentifier,
        /// Minimum required [`VerifiedAdmissionSettlementTier`] for admission.
        minimum_required_tier: VerifiedAdmissionSettlementTier,
    },
    /// Principal identity form disagreed with the governing chain profile or transcript context (`IW-05`).
    PrincipalBindingDisagreement {
        /// Expected [`PrincipalIdFormDescriptor`] required by the active chain profile.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] presented on the pairing request.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Device handshake commitment, `ML-DSA-87` anchor, or signer scheme binding failed (`IW-05`).
    DeviceIdentityBindingInvalid {
        /// Handshake key-commitment form descriptor bound to the rejected device identity.
        commitment_form: HandshakeKeyCommitmentFormDescriptor,
        /// Post-quantum `ML-DSA-87` anchor form descriptor bound to the rejected device identity.
        anchor_form: PqKeyCommitmentFormDescriptor,
        /// Actual [`SignatureSchemeId`] observed on the rejected device binding.
        actual_scheme: SignatureSchemeId,
    },
    /// Explicit session nonce failed monotonicity or floor enforcement (`X33`).
    SessionNonceReplayOrFloor {
        /// Replay keying mode governing the rejected session nonce.
        keying_mode: ReplayKeyingModeIdentifier,
        /// Presented explicit session nonce value.
        presented_session_nonce: u64,
        /// Minimum unspent session nonce required to admit a fresh session.
        minimum_unspent_nonce: u64,
    },
    /// Synced recipient delivery secret form was incompatible with the capability choice, credential form, or identity scope (`IW-05`).
    CredentialScopeSecretIncompatible {
        /// Recipient delivery secret form presented in the sync bundle.
        secret_form: RecipientDeliverySecretForm,
        /// Governing [`AlgebraicCapabilityChoice`] for the deployment.
        capability_choice: AlgebraicCapabilityChoice,
        /// Governing [`CredentialForm`] for the deployment.
        credential_form: CredentialForm,
        /// Governing [`IdentityScope`] for the deployment.
        identity_scope: IdentityScope,
    },
    /// Pairwise `ML-KEM` key validation, device-binding PoP, or sync-envelope AEAD authentication failed (`IW-05`, `X33`).
    PairwiseKeyOrCipherAuthenticationFailed {
        /// Active pairwise [`PairingKemSuite`].
        kem_suite: PairingKemSuite,
        /// Pairwise [`EnvelopeAlgebraIdentifier`] bound to the failed authentication.
        algebra: EnvelopeAlgebraIdentifier,
        /// Reader ephemeral public-key form descriptor involved in the failure.
        public_key_form: EnvelopePublicKeyFormDescriptor,
        /// Device-binding PoP statement form descriptor involved in the failure.
        pop_form: PopStatementFormDescriptor,
        /// Pairwise secret-sync envelope form descriptor involved in the failure.
        envelope_form: EnvelopeProductFormDescriptor,
    },
    /// Encapsulation wrap coins were unhedged or mismatched the active pairwise `ML-KEM` suite (`X33`).
    UnhedgedOrMismatchedWrapCoins {
        /// Active pairwise [`PairingKemSuite`].
        kem_suite: PairingKemSuite,
        /// Expected hedged [`WrapCoinsFormDescriptor`] for `kem_suite`.
        expected_coins_form: WrapCoinsFormDescriptor,
        /// Actual [`WrapCoinsFormDescriptor`] presented on the call.
        actual_coins_form: WrapCoinsFormDescriptor,
    },
    /// Chain-forms profile or session KDF violated post-quantum compatibility bounds (`IW-05`, `X33`).
    ChainOrSessionKdfIncompatible {
        /// Expected [`SuiteChainFormsIdentifier`] profile for the active deployment.
        expected_chain_forms: SuiteChainFormsIdentifier,
        /// Actual [`SuiteChainFormsIdentifier`] profile presented on the call.
        actual_chain_forms: SuiteChainFormsIdentifier,
        /// Attempted [`SuiteKdfIdentifier`] refused for pairing key derivation.
        attempted_kdf: SuiteKdfIdentifier,
    },
}

/// Narrowed pre-effect-recoverable subset of [`PairingStageRefusalDetail`] owning the `18` variants admitting move-only single-use input recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingPreEffectRefusalDetail {
    /// Boundary receipt form refused on typed [`PairingInputSlot`].
    ReceiptFormRefusal {
        /// Typed [`PairingInputSlot`] whose receipt form failed validation.
        slot: PairingInputSlot,
    },
    /// Requested [`PairingStageIdentifier`] matched no wired member at the composition root.
    UnselectedIdentifier {
        /// Closed member identifier not selected by the active plan.
        identifier: PairingStageIdentifier,
    },
    /// Active lease held by another caller prevented stage entry.
    LiveLeaseConflict {
        /// Non-`SagaRun` execution idempotency key subject to the live lease conflict.
        execution_key: ExecutionStageIdempotencyKey,
        /// Authoritative active [`FencingToken`] currently holding the lease.
        active_fencing_token: FencingToken,
    },
    /// Idempotency key reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch {
        /// Non-`SagaRun` execution idempotency key reused with divergent input material.
        execution_key: ExecutionStageIdempotencyKey,
        /// Recorded expected [`InputFingerprint`] bound to `execution_key`.
        expected_fingerprint: InputFingerprint,
        /// Observed [`InputFingerprint`] computed over the colliding input payload.
        observed_fingerprint: InputFingerprint,
    },
    /// `Q17g` commit-then-reveal `cmt_R` / `r_R` anti-grinding binding verification failed.
    CommitRevealBindingMismatch {
        /// Active commit-reveal bootstrap form descriptor.
        commit_reveal_form: PairingCommitRevealFormDescriptor,
        /// Active pairing session transform form descriptor.
        session_form: PairingSessionFormDescriptor,
        /// Reader ephemeral `ek_pair` public-key form descriptor bound to the rejected transcript.
        ephemeral_public_key_form: EnvelopePublicKeyFormDescriptor,
    },
    /// `Q17g` SAS transcript verification failed (omitting raw SAS digits under `XA-04`).
    SasTranscriptMismatch {
        /// Active `XA-02` SAS confirmation form descriptor.
        sas_form: PairingSasConfirmationFormDescriptor,
        /// Active commit-reveal bootstrap form descriptor.
        commit_reveal_form: PairingCommitRevealFormDescriptor,
        /// Pairwise `ML-KEM` cipher suite bound to the mismatched transcript.
        kem_suite: PairingKemSuite,
    },
    /// Daemon-owned `XA-02` interactive local-presence confirmation nonce was absent or invalid.
    InteractivePresenceConfirmationMissing {
        /// Active `XA-02` SAS confirmation form descriptor requiring interactive confirmation.
        sas_form: PairingSasConfirmationFormDescriptor,
        /// Expected daemon-owned `PresenceConfirmationNonce` [`SingleUseFormDescriptor`].
        expected_nonce_form: SingleUseFormDescriptor,
        /// Required [`PublicSingleUseMaterialKind`] (`PresenceConfirmationNonce`).
        required_material: PublicSingleUseMaterialKind,
    },
    /// Root `holder_seed` or non-exportable custody material violated `IW-05` custody confinement.
    RootCustodyConfinementViolation {
        /// Typed [`PairingInputSlot`] where the custody confinement violation occurred.
        slot: PairingInputSlot,
        /// Forbidden [`SecretMaterialKind`] presented on `slot`.
        forbidden_material: SecretMaterialKind,
        /// Actual [`SecretCustodyClass`] of the forbidden secret material.
        actual_custody_class: SecretCustodyClass,
        /// Expected secret form descriptor admitted on `slot`.
        expected_form: SecretFormDescriptor,
    },
    /// Forbidden secret-key form appeared in a synced recipient `envelope_secrets` bundle (`IW-05`).
    ForbiddenSyncedSecretKeyForm {
        /// Refused [`EnvelopeSecretKeyFormDescriptor`] found inside the synced secret bundle.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// Attempted [`SingleUseCommitMode`] violated single-use custody rules on `slot` (`IW-05`).
    SingleUseCommitModeViolation {
        /// Typed [`PairingInputSlot`] whose single-use commit mode was refused.
        slot: PairingInputSlot,
        /// Attempted [`SingleUseCommitMode`] refused for `wrapper_form`.
        attempted_mode: SingleUseCommitMode,
        /// Single-use wrapper form descriptor rejecting `attempted_mode`.
        wrapper_form: SingleUseFormDescriptor,
    },
    /// Device-admission transaction had not reached the required verified settlement tier (`IW-05`).
    UnconfirmedDeviceAdmissionTier {
        /// Observed [`SettlementTierIdentifier`] on the device-admission transaction.
        observed_tier: SettlementTierIdentifier,
        /// Minimum required [`VerifiedAdmissionSettlementTier`] for admission.
        minimum_required_tier: VerifiedAdmissionSettlementTier,
    },
    /// Principal identity form disagreed with the governing chain profile or transcript context (`IW-05`).
    PrincipalBindingDisagreement {
        /// Expected [`PrincipalIdFormDescriptor`] required by the active chain profile.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] presented on the pairing request.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Device handshake commitment, `ML-DSA-87` anchor, or signer scheme binding failed (`IW-05`).
    DeviceIdentityBindingInvalid {
        /// Handshake key-commitment form descriptor bound to the rejected device identity.
        commitment_form: HandshakeKeyCommitmentFormDescriptor,
        /// Post-quantum `ML-DSA-87` anchor form descriptor bound to the rejected device identity.
        anchor_form: PqKeyCommitmentFormDescriptor,
        /// Actual [`SignatureSchemeId`] observed on the rejected device binding.
        actual_scheme: SignatureSchemeId,
    },
    /// Explicit session nonce failed monotonicity or floor enforcement (`X33`).
    SessionNonceReplayOrFloor {
        /// Replay keying mode governing the rejected session nonce.
        keying_mode: ReplayKeyingModeIdentifier,
        /// Presented explicit session nonce value.
        presented_session_nonce: u64,
        /// Minimum unspent session nonce required to admit a fresh session.
        minimum_unspent_nonce: u64,
    },
    /// Synced recipient delivery secret form was incompatible with the capability choice, credential form, or identity scope (`IW-05`).
    CredentialScopeSecretIncompatible {
        /// Recipient delivery secret form presented in the sync bundle.
        secret_form: RecipientDeliverySecretForm,
        /// Governing [`AlgebraicCapabilityChoice`] for the deployment.
        capability_choice: AlgebraicCapabilityChoice,
        /// Governing [`CredentialForm`] for the deployment.
        credential_form: CredentialForm,
        /// Governing [`IdentityScope`] for the deployment.
        identity_scope: IdentityScope,
    },
    /// Pairwise `ML-KEM` key validation, device-binding PoP, or sync-envelope AEAD authentication failed (`IW-05`, `X33`).
    PairwiseKeyOrCipherAuthenticationFailed {
        /// Active pairwise [`PairingKemSuite`].
        kem_suite: PairingKemSuite,
        /// Pairwise [`EnvelopeAlgebraIdentifier`] bound to the failed authentication.
        algebra: EnvelopeAlgebraIdentifier,
        /// Reader ephemeral public-key form descriptor involved in the failure.
        public_key_form: EnvelopePublicKeyFormDescriptor,
        /// Device-binding PoP statement form descriptor involved in the failure.
        pop_form: PopStatementFormDescriptor,
        /// Pairwise secret-sync envelope form descriptor involved in the failure.
        envelope_form: EnvelopeProductFormDescriptor,
    },
    /// Encapsulation wrap coins were unhedged or mismatched the active pairwise `ML-KEM` suite (`X33`).
    UnhedgedOrMismatchedWrapCoins {
        /// Active pairwise [`PairingKemSuite`].
        kem_suite: PairingKemSuite,
        /// Expected hedged [`WrapCoinsFormDescriptor`] for `kem_suite`.
        expected_coins_form: WrapCoinsFormDescriptor,
        /// Actual [`WrapCoinsFormDescriptor`] presented on the call.
        actual_coins_form: WrapCoinsFormDescriptor,
    },
    /// Chain-forms profile or session KDF violated post-quantum compatibility bounds (`IW-05`, `X33`).
    ChainOrSessionKdfIncompatible {
        /// Expected [`SuiteChainFormsIdentifier`] profile for the active deployment.
        expected_chain_forms: SuiteChainFormsIdentifier,
        /// Actual [`SuiteChainFormsIdentifier`] profile presented on the call.
        actual_chain_forms: SuiteChainFormsIdentifier,
        /// Attempted [`SuiteKdfIdentifier`] refused for pairing key derivation.
        attempted_kdf: SuiteKdfIdentifier,
    },
}

/// Narrowed non-recoverable custody subset of [`PairingStageRefusalDetail`] owning `ReplayedFailure` and `AlreadyClaimedSingleUseOutput`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingNonRecoverableRefusalDetail {
    /// Replayed data-only settled failure outcome record carrying zero stored error or error code.
    ReplayedFailure {
        /// Narrowed data-only [`ObservedSettlementOutcome`] recorded by durable idempotency custody.
        outcome: ObservedSettlementOutcome,
    },
    /// Settled single-use output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput {
        /// Non-`SagaRun` execution idempotency key owning the claimed output.
        execution_key: ExecutionStageIdempotencyKey,
        /// Typed [`PairingOutputSlot`] whose single-use output was already claimed.
        output_slot: PairingOutputSlot,
    },
}

/// Closed consuming narrowing sum returned by [`PairingStageRefusalDetail::into_narrowing`] via one exhaustive `match`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingRefusalDetailNarrowing {
    /// Pre-effect-recoverable refusal detail admitting move-only single-use input recovery.
    PreEffectRecoverable(PairingPreEffectRefusalDetail),
    /// Non-recoverable custody refusal detail (`ReplayedFailure` or `AlreadyClaimedSingleUseOutput`) fixing recoverable inputs to `NoneSupplied`.
    NonRecoverableCustody(PairingNonRecoverableRefusalDetail),
}
