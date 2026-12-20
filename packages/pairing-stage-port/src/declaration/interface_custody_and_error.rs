//! Move-only single-use `dk_pair` custody carriers, pre-effect recovery sum, and secret-free typed declaration error for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperError,
};
use protocol_products::compatibility_suite::{SuiteChainFormsIdentifier, SuiteKdfIdentifier};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    WrapCoinsProduct,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    PairingCommitRevealFormDescriptor, PairingDeclarationDomain, PairingInnerCollaborator,
    PairingKemSuite, PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor,
    PairingSlotRelation, RecipientDeliverySecretForm,
};

/// Move-only constructor parameters for [`SingleUsePairingDecapsulationKey::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleUsePairingDecapsulationKeyConstructorParams {
    /// Pairwise KEM cipher suite governing `secret_key`.
    pub kem_suite: PairingKemSuite,
    /// `MemoryOnly` pairwise `dk_pair` [`EnvelopeSecretKeyProduct`] matching `kem_suite`.
    pub secret_key: EnvelopeSecretKeyProduct,
    /// Move-only `32`-byte `Unscoped` `EphemeralPairingSecret` [`SingleUseWrapper`] session guard.
    pub session_guard: SingleUseWrapper,
}

/// Two-arm constructor return alias for [`SingleUsePairingDecapsulationKey::try_new`].
pub type SingleUsePairingDecapsulationKeyReturn =
    Result<SingleUsePairingDecapsulationKey, PairingStageDeclarationError>;

/// Move-only single-use custody carrier binding pairwise `dk_pair` (`MemoryOnly`) to a single-use session guard (`IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, BRANCH-SINGLE-USE-DK-TRY-NEW-VALID, BRANCH-SINGLE-USE-DK-CONSUME-SUCCESS
/// // Contract: SingleUsePairingDecapsulationKey wraps aligned pairwise dk_pair and consumes once under OutputEmission.
/// // Arrange: PureMlKem1024 secret key product and 32-byte Unscoped EphemeralPairingSecret SingleUseWrapper.
/// // Act: construct via try_new and consume via consume_for_unwrap(OutputEmission).
/// // Assert: released ConsumedPairingDecapsulationKey carries PureMlKem1024 and OutputEmission commit receipt.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
/// use pairing_stage_port::declaration::{
///     PAIRING_RANDOMNESS_TOKEN_BYTES, PairingKemSuite, SingleUsePairingDecapsulationKey,
///     SingleUsePairingDecapsulationKeyConstructorParams,
/// };
/// use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
///     EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView,
///     FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES, MlKem1024PairwiseSecretKeyView,
/// };
/// use protocol_products::key_commitment::{
///     InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
///     PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
/// };
///
/// // Arrange
/// let anchor = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
///     form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///     view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let dk_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///         declared_byte_length: FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
///     },
///     secret_bytes: vec![0x2A_u8; FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES],
/// })?;
/// let secret_key = EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
///     form_descriptor: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///     view: EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(MlKem1024PairwiseSecretKeyView {
///         reader_pq_key_commitment: anchor,
///         decapsulation_key_dk: dk_secret,
///     }),
/// })?;
/// let guard_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::EphemeralPairingSecret {
///         declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
///     },
///     secret_bytes: vec![0x3B_u8; PAIRING_RANDOMNESS_TOKEN_BYTES],
/// })?;
/// let session_guard = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped {
///         secret_form: SecretFormDescriptor::EphemeralPairingSecret {
///             declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
///         },
///     },
///     material: SingleUseMaterial::Secret(guard_secret),
/// })?;
///
/// // Act
/// let key = SingleUsePairingDecapsulationKey::try_new(
///     SingleUsePairingDecapsulationKeyConstructorParams {
///         kem_suite: PairingKemSuite::PureMlKem1024,
///         secret_key,
///         session_guard,
///     },
/// )?;
/// let consumed = key.consume_for_unwrap(SingleUseCommitParams {
///     mode: SingleUseCommitMode::OutputEmission,
/// })?;
///
/// // Assert
/// assert_eq!(consumed.kem_suite, PairingKemSuite::PureMlKem1024);
/// assert_eq!(consumed.commit_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SingleUsePairingDecapsulationKey {
    pub(super) kem_suite: PairingKemSuite,
    pub(super) secret_key: EnvelopeSecretKeyProduct,
    pub(super) session_guard: SingleUseWrapper,
}

/// Consumed once-only pairwise `dk_pair` material released by [`SingleUsePairingDecapsulationKey::consume_for_unwrap`] for immediate post-unwrap erasure (`IW-05`).
#[derive(Debug)]
pub struct ConsumedPairingDecapsulationKey {
    /// Pairwise KEM cipher suite bound to `secret_key`.
    pub kem_suite: PairingKemSuite,
    /// Released `MemoryOnly` pairwise `dk_pair` [`EnvelopeSecretKeyProduct`].
    pub secret_key: EnvelopeSecretKeyProduct,
    /// Secret-free commit receipt proving single-use session-guard consumption.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Move-only pre-effect refusal error returned by [`SingleUsePairingDecapsulationKey::consume_for_unwrap`], preserving the unconsumed key intact by move.
pub struct SingleUsePairingDecapsulationKeyCommitError {
    pub(super) reason: Box<PairingStageDeclarationError>,
    pub(super) unconsumed: Box<SingleUsePairingDecapsulationKey>,
}

/// Two-arm consuming return alias for [`SingleUsePairingDecapsulationKey::consume_for_unwrap`].
pub type SingleUsePairingDecapsulationKeyConsumeReturn =
    Result<ConsumedPairingDecapsulationKey, SingleUsePairingDecapsulationKeyCommitError>;

/// Move-only pre-effect recovery payload carrying unconsumed hedged [`WrapCoinsProduct`] from `RootChallengeEncapsulate`.
pub struct HedgedCoinsRecovery {
    /// Unconsumed single-use hedged `ML-KEM` wrap coins (`X33`).
    pub hedged_wrap_coins: WrapCoinsProduct,
}

/// Move-only pre-effect recovery payload carrying unconsumed hedged [`WrapCoinsProduct`] and `XA-02` presence nonce from QR-512 `RootConfirmAndWrapSecrets`.
pub struct QrRootWrapRecovery {
    /// Unconsumed single-use hedged `ML-KEM` wrap coins (`X33`).
    pub hedged_wrap_coins: WrapCoinsProduct,
    /// Unconsumed daemon-owned `XA-02` interactive presence-confirmation nonce.
    pub local_presence_nonce: SingleUseWrapper,
}

/// Move-only pre-effect recovery payload carrying unconsumed session key, `r_R` reveal token, and `XA-02` presence nonce from commit-then-reveal `RootConfirmAndWrapSecrets`.
pub struct CommitRevealRootWrapRecovery {
    /// Unconsumed single-use pre-established session key.
    pub pre_established_session_key: SingleUseWrapper,
    /// Unconsumed single-use commit-then-reveal `r_R` token.
    pub commit_reveal_token: SingleUseWrapper,
    /// Unconsumed daemon-owned `XA-02` interactive presence-confirmation nonce.
    pub local_presence_nonce: SingleUseWrapper,
}

/// Move-only pre-effect recovery payload carrying unconsumed [`SingleUsePairingDecapsulationKey`] and `XA-02` presence nonce from `ReaderVerifyAndUnwrapSecrets`.
pub struct ReaderUnwrapRecovery {
    /// Unconsumed move-only single-use reader `dk_pair` (`IW-05`).
    pub ephemeral_decapsulation_key: SingleUsePairingDecapsulationKey,
    /// Unconsumed daemon-owned `XA-02` interactive presence-confirmation nonce.
    pub local_presence_nonce: SingleUseWrapper,
}

/// Closed 5-arm pre-effect single-use recovery sum eliminating invalid `Option` combinations on `ValueRefusal` and `PreEffectFailure`.
pub enum PairingRecoverableSingleUseInputs {
    /// No single-use inputs were supplied on the refused call (`ReaderBootstrapPrepare`).
    NoneSupplied,
    /// Unconsumed hedged wrap coins from `RootChallengeEncapsulate`.
    HedgedCoins(HedgedCoinsRecovery),
    /// Unconsumed hedged wrap coins and `XA-02` presence nonce from QR-512 `RootConfirmAndWrapSecrets`.
    QrRootWrap(QrRootWrapRecovery),
    /// Unconsumed session key, `r_R` reveal token, and `XA-02` presence nonce from commit-then-reveal `RootConfirmAndWrapSecrets`.
    CommitRevealRootWrap(CommitRevealRootWrapRecovery),
    /// Unconsumed `dk_pair` and `XA-02` presence nonce from `ReaderVerifyAndUnwrapSecrets`.
    ReaderUnwrap(ReaderUnwrapRecovery),
}

/// Uniquely owned secret-free typed validation, narrowing, custody, and declaration error for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingStageDeclarationError {
    /// Surfaced upstream [`SingleUseWrapperError`] intact.
    SingleUseWrapper(SingleUseWrapperError),
    /// Surfaced upstream [`IdempotencyPrimitiveError`] intact.
    IdempotencyPrimitives(IdempotencyPrimitiveError),
    /// Boundary spelling did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain whose spelling lookup failed.
        domain: PairingDeclarationDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Non-pairwise recipient-delivery [`EnvelopeAlgebraIdentifier`] was presented on the `Q17g` pairwise channel.
    NonPairwiseEnvelopeAlgebra {
        /// Refused recipient-delivery envelope algebra.
        actual_algebra: EnvelopeAlgebraIdentifier,
    },
    /// `MemoryOnly` pairwise `dk_pair` form was presented inside a synced recipient `envelope_secrets` bundle (`IW-04`, `IW-05`).
    PairwiseEphemeralKeyForbiddenInSyncBundle {
        /// Refused pairwise ephemeral secret-key form descriptor.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// Unconfirmed `SettlementTierIdentifier::Included` transaction was presented where verified settlement is required.
    UnverifiedAdmissionSettlementTier {
        /// Refused unconfirmed settlement tier.
        actual_tier: SettlementTierIdentifier,
    },
    /// All-zero `64`-byte parameter-set digest was presented to [`super::interface_forms::SyncedEnvelopeSecretSlotKey::try_new`].
    ZeroParameterSetDigest,
    /// All-zero `64`-byte device-admission transaction digest was presented to [`super::interface_forms::PairingTranscriptContext::try_new`].
    ZeroAdmissionTransactionDigest,
    /// Zero explicit session nonce (`0_u64`) was presented to [`super::interface_forms::PairingTranscriptContext::try_new`] (`X33`).
    ZeroExplicitSessionNonce,
    /// Supplied [`EnvelopeSecretKeyProduct`] form did not match `kem_suite.ephemeral_secret_key_form()`.
    EphemeralDecapsulationKeyFormMismatch {
        /// Expected pairwise ephemeral secret-key form descriptor.
        expected_form: EnvelopeSecretKeyFormDescriptor,
        /// Actual secret-key form descriptor carried by the supplied product.
        actual_form: EnvelopeSecretKeyFormDescriptor,
    },
    /// Supplied session-guard [`SingleUseWrapper`] did not match `32`-byte `Unscoped` `EphemeralPairingSecret`.
    DecapsulationSessionGuardFormMismatch {
        /// Expected `32`-byte `Unscoped` `EphemeralPairingSecret` descriptor.
        expected_form: SingleUseFormDescriptor,
        /// Actual single-use descriptor carried by the supplied guard.
        actual_form: SingleUseFormDescriptor,
    },
    /// Session transform form is incompatible with the selected commit-reveal bootstrap form.
    IncompatibleSessionAndCommitRevealForms {
        /// Selected pairing session transform form.
        session_form: PairingSessionFormDescriptor,
        /// Incompatible commit-reveal bootstrap form.
        commit_reveal_form: PairingCommitRevealFormDescriptor,
    },
    /// `XA-02` confirmation form is incompatible with the selected commit-reveal bootstrap form.
    IncompatibleSasAndCommitRevealForms {
        /// Selected `XA-02` confirmation form.
        sas_confirmation_form: PairingSasConfirmationFormDescriptor,
        /// Incompatible commit-reveal bootstrap form.
        commit_reveal_form: PairingCommitRevealFormDescriptor,
    },
    /// Plan supplied an empty `synced_recipient_secret_forms` set.
    EmptySyncedRecipientSecretForms,
    /// Synced or declared recipient secret form is disallowed on `chain_forms` (such as classical pairing suites on `ChainPq`).
    RecipientSecretFormDisallowedOnChain {
        /// Target chain family refusing `secret_form`.
        chain_forms: SuiteChainFormsIdentifier,
        /// Disallowed recipient delivery secret form.
        secret_form: RecipientDeliverySecretForm,
    },
    /// Declaration supplied an empty `accepted_kem_suites` set.
    EmptyAcceptedKemSuites,
    /// Declaration supplied an empty `accepted_commit_reveal_forms` set.
    EmptyAcceptedCommitRevealForms,
    /// Declaration supplied an empty `accepted_sas_confirmation_forms` set.
    EmptyAcceptedSasConfirmationForms,
    /// Declaration supplied an empty `accepted_session_forms` set.
    EmptyAcceptedSessionForms,
    /// Declaration supplied an empty `accepted_chain_forms` set.
    EmptyAcceptedChainForms,
    /// Declaration supplied an empty `accepted_pq_anchor_forms` set.
    EmptyAcceptedPqAnchorForms,
    /// Declaration supplied an empty `accepted_recipient_secret_forms` set.
    EmptyAcceptedRecipientSecretForms,
    /// Declaration specified a device signer scheme other than `SignatureSchemeId::MlDsa87`.
    NonMlDsa87DeviceSignerScheme {
        /// Refused non-`ML-DSA-87` signature scheme.
        actual_scheme: SignatureSchemeId,
    },
    /// Declaration specified a KDF other than post-quantum `SuiteKdfIdentifier::Kmac256`.
    NonPostQuantumPairingKdf {
        /// Refused non-`KMAC256` KDF identifier.
        actual_kdf: SuiteKdfIdentifier,
    },
    /// Declaration specified a replay-keying mode other than `ReplayKeyingModeIdentifier::IntentCounter` (`X33`).
    UnsupportedPairingReplayKeyingMode {
        /// Refused non-counter replay-keying mode.
        actual_mode: ReplayKeyingModeIdentifier,
    },
    /// Declaration omitted a mandatory [`PairingSlotRelation`].
    MissingRequiredPairingSlotRelation {
        /// Omitted mandatory cross-slot security relation.
        missing_relation: PairingSlotRelation,
    },
    /// Declaration omitted a mandatory [`PairingInnerCollaborator`].
    MissingRequiredInnerCollaborator {
        /// Omitted mandatory inner family collaborator.
        missing_collaborator: PairingInnerCollaborator,
    },
}
