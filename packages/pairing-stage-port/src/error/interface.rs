//! Public closed identifiers, narrowing sums, opaque member-source carriers, constructor parameter records, and [`PairingStageError`] for [`super`].

use crate::declaration::PairingRecoverableSingleUseInputs;

pub use super::interface_refusal::{
    PairingNonRecoverableRefusalDetail, PairingPreEffectRefusalDetail,
    PairingRefusalDetailNarrowing, PairingStageRefusalDetail,
};

/// Uniquely owned thread-safe opaque concrete member error carrying zero `Arc` or `Rc` handles.
pub type OpaquePairingMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed identifier naming every closed-set domain in [`super`] for typed unknown-spelling refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingErrorDomain {
    /// Closed domain identifier set itself (`"domain"`).
    Domain,
    /// Full [`PairingStageDisposition`] set (`"disposition"`).
    Disposition,
    /// Narrowed [`PairingPreEffectDisposition`] set (`"pre_effect_disposition"`).
    PreEffectDisposition,
    /// Narrowed [`PairingPostCustodyDisposition`] set (`"post_custody_disposition"`).
    PostCustodyDisposition,
    /// Closed [`PairingRefusalKind`] set (`"refusal_kind"`).
    RefusalKind,
    /// Closed `XA-04` [`PairingFailedCapability`] set (`"failed_capability"`).
    FailedCapability,
    /// Closed `XA-04` [`PairingRecoveryAction`] set (`"recovery_action"`).
    RecoveryAction,
    /// Secret-free [`PairingRecoverableInputsKind`] set (`"recoverable_inputs_kind"`).
    RecoverableInputsKind,
}

/// Two-arm boundary-spelling admission return alias for [`PairingErrorDomain::try_from_name`].
pub type PairingErrorDomainAdmissionReturn =
    Result<PairingErrorDomain, PairingUnknownIdentifierError>;

/// Closed concrete-independent failure disposition for `pairing-stage-port` (`IW-05`, `XA-02`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DISPOSITION-PRE-EFFECT-ADMITS-RECOVERY, BRANCH-DISPOSITION-POST-CUSTODY-FORBIDS-RECOVERY, BRANCH-DISPOSITION-NARROW-PRE-EFFECT-AND-WIDEN, BRANCH-DISPOSITION-NARROW-POST-CUSTODY-AND-WIDEN
/// // Contract: PairingStageDisposition::ALL is strictly ascending, round-trips through name() / try_from_name(), partitions pre-effect and post-custody recovery eligibility, and widens losslessly from PairingDispositionNarrowing.
/// // Arrange: PairingStageDisposition::ALL across all four closed variants.
/// // Act: inspect spellings, try_from_name() admission, admits_recoverable_single_use_inputs(), and into_narrowing() round-trips.
/// // Assert: ALL is strictly ascending, spellings round-trip identically, pre-effect variants admit recovery and widen back identically, and post-custody variants forbid recovery and widen back identically.
/// use pairing_stage_port::error::{PairingDispositionNarrowing, PairingStageDisposition};
///
/// // Arrange
/// let all = PairingStageDisposition::ALL;
///
/// // Act
/// let names = all.map(PairingStageDisposition::name);
/// let admitted = names.map(PairingStageDisposition::try_from_name);
/// let recovery_flags = all.map(PairingStageDisposition::admits_recoverable_single_use_inputs);
/// let widened = all.map(|disposition| match disposition.into_narrowing() {
///     PairingDispositionNarrowing::PreEffect(pre) => pre.into_disposition(),
///     PairingDispositionNarrowing::PostCustody(post) => post.into_disposition(),
/// });
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(admitted, all.map(Ok));
/// assert_eq!(recovery_flags, [true, true, false, false]);
/// assert_eq!(widened, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingStageDisposition {
    /// Payload, receipt, SAS, or policy refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary-spelling admission return alias for [`PairingStageDisposition::try_from_name`].
pub type PairingStageDispositionAdmissionReturn =
    Result<PairingStageDisposition, PairingUnknownIdentifierError>;

/// Narrowed pre-effect subset of [`PairingStageDisposition`] admitting move-only single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingPreEffectDisposition {
    /// Payload, receipt, SAS, or policy refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Two-arm boundary-spelling admission return alias for [`PairingPreEffectDisposition::try_from_name`].
pub type PairingPreEffectDispositionAdmissionReturn =
    Result<PairingPreEffectDisposition, PairingUnknownIdentifierError>;

/// Narrowed post-custody subset of [`PairingStageDisposition`] forbidding move-only single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingPostCustodyDisposition {
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Two-arm boundary-spelling admission return alias for [`PairingPostCustodyDisposition::try_from_name`].
pub type PairingPostCustodyDispositionAdmissionReturn =
    Result<PairingPostCustodyDisposition, PairingUnknownIdentifierError>;

/// Closed consuming narrowing sum returned by [`PairingStageDisposition::into_narrowing`] via one exhaustive `match`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingDispositionNarrowing {
    /// Narrowed pre-effect disposition admitting move-only single-use input recovery.
    PreEffect(PairingPreEffectDisposition),
    /// Narrowed post-custody disposition forbidding move-only single-use input recovery.
    PostCustody(PairingPostCustodyDisposition),
}

/// Closed discriminant matching every [`PairingStageRefusalDetail`] variant in declaration order (`IW-05`, `XA-02`, `XA-04`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingRefusalKind {
    /// Boundary receipt form refused (`"receipt_form_refusal"`).
    ReceiptFormRefusal,
    /// Requested member identifier unselected (`"unselected_identifier"`).
    UnselectedIdentifier,
    /// Replayed data-only settled failure outcome (`"replayed_failure"`).
    ReplayedFailure,
    /// Live lease conflict on execution key (`"live_lease_conflict"`).
    LiveLeaseConflict,
    /// Idempotency key reused with mismatched payload fingerprint (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// Single-use settled output already claimed and erased (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
    /// `Q17g` commit-then-reveal binding mismatch (`"commit_reveal_binding_mismatch"`).
    CommitRevealBindingMismatch,
    /// `Q17g` SAS transcript verification mismatch (`"sas_transcript_mismatch"`).
    SasTranscriptMismatch,
    /// Daemon-owned `XA-02` interactive presence confirmation missing (`"interactive_presence_confirmation_missing"`).
    InteractivePresenceConfirmationMissing,
    /// Root `holder_seed` custody confinement violation (`"root_custody_confinement_violation"`).
    RootCustodyConfinementViolation,
    /// Forbidden secret-key form in synced recipient bundle (`"forbidden_synced_secret_key_form"`).
    ForbiddenSyncedSecretKeyForm,
    /// Forbidden single-use commit mode attempted (`"single_use_commit_mode_violation"`).
    SingleUseCommitModeViolation,
    /// Unconfirmed device-admission settlement tier (`"unconfirmed_device_admission_tier"`).
    UnconfirmedDeviceAdmissionTier,
    /// Principal binding form disagreement (`"principal_binding_disagreement"`).
    PrincipalBindingDisagreement,
    /// Device identity commitment, anchor, or signer scheme invalid (`"device_identity_binding_invalid"`).
    DeviceIdentityBindingInvalid,
    /// Explicit session nonce replay or floor violation (`"session_nonce_replay_or_floor"`).
    SessionNonceReplayOrFloor,
    /// Synced recipient secret incompatible with credential scope or capability (`"credential_scope_secret_incompatible"`).
    CredentialScopeSecretIncompatible,
    /// Pairwise KEM key, PoP, or sync-envelope authentication failure (`"pairwise_key_or_cipher_authentication_failed"`).
    PairwiseKeyOrCipherAuthenticationFailed,
    /// Unhedged or suite-mismatched wrap coins (`"unhedged_or_mismatched_wrap_coins"`).
    UnhedgedOrMismatchedWrapCoins,
    /// Chain-forms profile or session KDF incompatible (`"chain_or_session_kdf_incompatible"`).
    ChainOrSessionKdfIncompatible,
}

/// Two-arm boundary-spelling admission return alias for [`PairingRefusalKind::try_from_name`].
pub type PairingRefusalKindAdmissionReturn =
    Result<PairingRefusalKind, PairingUnknownIdentifierError>;

/// Closed `XA-04` identifier naming the failed reader-pairing capability on every [`PairingStageError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingFailedCapability {
    /// Wiring or selecting the pairing-stage member at the composition root (`"stage_member_selection"`).
    StageMemberSelection,
    /// Validating boundary receipt slot forms (`"receipt_slot_form_validation"`).
    ReceiptSlotFormValidation,
    /// Idempotency lease, fingerprint, and claim-once custody guard (`"idempotency_custody_guard"`).
    IdempotencyCustodyGuard,
    /// `Q17g` commit-then-reveal `cmt_R` / `r_R` binding verification (`"commit_then_reveal_binding"`).
    CommitThenRevealBinding,
    /// `Q17g` SAS transcript verification (`"sas_transcript_verification"`).
    SasTranscriptVerification,
    /// Daemon-owned `XA-02` interactive local-presence confirmation (`"daemon_local_presence_confirmation"`).
    DaemonLocalPresenceConfirmation,
    /// Root `holder_seed` and `MemoryOnly` secret custody confinement (`"root_holder_seed_custody_confinement"`).
    RootHolderSeedCustodyConfinement,
    /// Verified device-admission settlement finality check (`"device_admission_finality_check"`).
    DeviceAdmissionFinalityCheck,
    /// Principal identity and `ML-DSA-87` device-anchor binding verification (`"principal_and_device_anchor_binding"`).
    PrincipalAndDeviceAnchorBinding,
    /// Explicit monotonic session-nonce replay guard (`"explicit_session_nonce_replay_guard"`).
    ExplicitSessionNonceReplayGuard,
    /// Hedged pairwise `ML-KEM` encapsulation and secret-sync wrapping (`"hedged_pairwise_kem_and_secret_wrap"`).
    HedgedPairwiseKemAndSecretWrap,
    /// Chain-forms, KDF, and synced recipient-bundle compatibility checks (`"suite_and_recipient_bundle_compatibility"`).
    SuiteAndRecipientBundleCompatibility,
}

/// Two-arm boundary-spelling admission return alias for [`PairingFailedCapability::try_from_name`].
pub type PairingFailedCapabilityAdmissionReturn =
    Result<PairingFailedCapability, PairingUnknownIdentifierError>;

/// Closed `XA-04` identifier naming only safe operator or caller recovery actions and excluding every insecure bypass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingRecoveryAction {
    /// Register and wire the pairing-stage member at the composition root (`"register_pairing_member_at_composition_root"`).
    RegisterPairingMemberAtCompositionRoot,
    /// Replan with compatible pairing, chain, KDF, and recipient-secret forms (`"replan_with_compatible_pairing_forms"`).
    ReplanWithCompatiblePairingForms,
    /// Abort the failed session, scrub ephemera, and start a fresh pairing session (`"abort_and_start_fresh_pairing_session"`).
    AbortAndStartFreshPairingSession,
    /// Complete interactive local-presence confirmation on the daemon surface (`"confirm_interactive_presence_on_daemon_surface"`).
    ConfirmInteractivePresenceOnDaemonSurface,
    /// Confine synced bundles exclusively to `CustodyProtected` recipient envelope secrets (`"confine_sync_bundle_to_recipient_envelope_secrets"`).
    ConfineSyncBundleToRecipientEnvelopeSecrets,
    /// Wait until the device-admission transaction reaches confirmed finality (`"await_confirmed_device_admission_finality"`).
    AwaitConfirmedDeviceAdmissionFinality,
    /// Advance the explicit session nonce with fresh hedged randomness (`"advance_explicit_session_nonce_with_hedged_randomness"`).
    AdvanceExplicitSessionNonceWithHedgedRandomness,
    /// Inspect the recorded idempotency outcome or wait for active lease expiry (`"inspect_idempotency_outcome_or_await_lease_expiry"`).
    InspectIdempotencyOutcomeOrAwaitLeaseExpiry,
}

/// Two-arm boundary-spelling admission return alias for [`PairingRecoveryAction::try_from_name`].
pub type PairingRecoveryActionAdmissionReturn =
    Result<PairingRecoveryAction, PairingUnknownIdentifierError>;

/// Secret-free classifier for the active arm of [`PairingRecoverableSingleUseInputs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PairingRecoverableInputsKind {
    /// No single-use inputs were carried (`"none_supplied"`).
    NoneSupplied,
    /// Hedged wrap coins from `RootChallengeEncapsulate` (`"hedged_coins"`).
    HedgedCoins,
    /// Hedged wrap coins and `XA-02` presence nonce from QR-512 `RootConfirmAndWrapSecrets` (`"qr_root_wrap"`).
    QrRootWrap,
    /// Pre-established session key, `r_R` reveal token, and `XA-02` presence nonce (`"commit_reveal_root_wrap"`).
    CommitRevealRootWrap,
    /// Reader `dk_pair` and `XA-02` presence nonce from `ReaderVerifyAndUnwrapSecrets` (`"reader_unwrap"`).
    ReaderUnwrap,
}

/// Two-arm boundary-spelling admission return alias for [`PairingRecoverableInputsKind::try_from_name`].
pub type PairingRecoverableInputsKindAdmissionReturn =
    Result<PairingRecoverableInputsKind, PairingUnknownIdentifierError>;

/// Constructor parameters for [`PairingUnknownIdentifierError::new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PairingUnknownIdentifierErrorParams {
    /// Closed [`PairingErrorDomain`] whose spelling lookup refused `unrecognized_name`.
    pub domain: PairingErrorDomain,
    /// Unrecognized boundary spelling text.
    pub unrecognized_name: String,
}

/// Secret-free uniquely owned boundary-spelling admission error for closed identifiers in [`super`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-UNKNOWN-IDENTIFIER-ERROR-CONSTRUCT-AND-INSPECT, BRANCH-UNKNOWN-IDENTIFIER-ERROR-DISPLAY-AND-SOURCE
/// // Contract: Unknown closed-set spellings fail closed with PairingUnknownIdentifierError carrying the typed domain, unrecognized spelling, secret-free Display text, and None error source.
/// // Arrange: an unrecognized disposition spelling "unknown_disposition".
/// // Act: admit via PairingStageDisposition::try_from_name, inspect domain(), unrecognized_name(), Display, and Error::source().
/// // Assert: Err matches PairingUnknownIdentifierError::new over PairingErrorDomain::Disposition and "unknown_disposition", Display cites both domain and spelling, and source() is None.
/// use std::error::Error;
///
/// use pairing_stage_port::error::{
///     PairingErrorDomain, PairingStageDisposition, PairingUnknownIdentifierError,
///     PairingUnknownIdentifierErrorParams,
/// };
///
/// // Arrange
/// let expected = PairingUnknownIdentifierError::new(PairingUnknownIdentifierErrorParams {
///     domain: PairingErrorDomain::Disposition,
///     unrecognized_name: "unknown_disposition".to_owned(),
/// });
///
/// // Act
/// let actual = PairingStageDisposition::try_from_name("unknown_disposition")
///     .expect_err("unknown disposition spelling must fail closed");
/// let display_text = format!("{actual}");
///
/// // Assert
/// assert_eq!(actual, expected);
/// assert_eq!(actual.domain(), PairingErrorDomain::Disposition);
/// assert_eq!(actual.unrecognized_name(), "unknown_disposition");
/// assert!(display_text.contains(PairingErrorDomain::Disposition.name()));
/// assert!(display_text.contains("unknown_disposition"));
/// assert!(actual.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingUnknownIdentifierError {
    pub(super) domain: PairingErrorDomain,
    pub(super) unrecognized_name: String,
}

/// Move-only closed two-arm family error cause carrying either an opaque concrete member error or a boxed [`PairingStageRefusalDetail`].
pub enum PairingStageCause {
    /// Uniquely owned thread-safe opaque concrete member error.
    MemberSource(OpaquePairingMemberError),
    /// Boxed closed family-level refusal detail with zero live member error source.
    RefusalDetail(Box<PairingStageRefusalDetail>),
}

/// Borrowed non-consuming view over [`PairingStageCause`].
#[derive(Clone, Copy)]
pub enum PairingStageCauseRef<'a> {
    /// Borrowed opaque concrete member error source.
    MemberSource(&'a (dyn std::error::Error + Send + Sync + 'static)),
    /// Borrowed closed family-level refusal detail.
    RefusalDetail(&'a PairingStageRefusalDetail),
}

/// Move-only constructor parameters for infallible [`PairingStageError::from_pre_effect_refusal`].
#[derive(Debug)]
pub struct PairingPreEffectRefusalParams {
    /// Narrowed pre-effect disposition admitting move-only single-use input recovery.
    pub disposition: PairingPreEffectDisposition,
    /// Narrowed pre-effect-recoverable refusal detail deriving `failed_capability` and `recovery_action`.
    pub detail: PairingPreEffectRefusalDetail,
    /// Unconsumed move-only single-use pairing inputs returned by move on pre-effect refusal.
    pub recoverable_inputs: PairingRecoverableSingleUseInputs,
}

/// Move-only constructor parameters for infallible [`PairingStageError::from_pre_effect_member_error`].
#[derive(Debug)]
pub struct PairingPreEffectMemberErrorParams {
    /// Narrowed pre-effect disposition admitting move-only single-use input recovery.
    pub disposition: PairingPreEffectDisposition,
    /// Closed `XA-04` failed capability identifier.
    pub failed_capability: PairingFailedCapability,
    /// Closed `XA-04` safe recovery action identifier.
    pub recovery_action: PairingRecoveryAction,
    /// Uniquely owned thread-safe opaque concrete member error.
    pub member_source: OpaquePairingMemberError,
    /// Unconsumed move-only single-use pairing inputs returned by move on pre-effect refusal.
    pub recoverable_inputs: PairingRecoverableSingleUseInputs,
}

/// Move-only constructor parameters for infallible [`PairingStageError::from_post_custody_member_error`].
#[derive(Debug)]
pub struct PairingPostCustodyMemberErrorParams {
    /// Narrowed post-custody disposition fixing recoverable single-use inputs to `NoneSupplied`.
    pub disposition: PairingPostCustodyDisposition,
    /// Closed `XA-04` failed capability identifier.
    pub failed_capability: PairingFailedCapability,
    /// Closed `XA-04` safe recovery action identifier.
    pub recovery_action: PairingRecoveryAction,
    /// Uniquely owned thread-safe opaque concrete member error.
    pub member_source: OpaquePairingMemberError,
}

/// Cloneable constructor parameters for infallible [`PairingStageError::from_settled_replay_or_claim_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingReplayOrClaimRefusalParams {
    /// Narrowed pre-effect disposition under which the replay or claimed-output refusal is surfaced.
    pub disposition: PairingPreEffectDisposition,
    /// Narrowed non-recoverable refusal detail fixing recoverable single-use inputs to `NoneSupplied`.
    pub detail: PairingNonRecoverableRefusalDetail,
}

/// Move-only owned decomposition returned by [`PairingStageError::into_parts`].
pub struct PairingStageErrorParts {
    /// Concrete-independent [`PairingStageDisposition`].
    pub disposition: PairingStageDisposition,
    /// Closed `XA-04` failed capability identifier.
    pub failed_capability: PairingFailedCapability,
    /// Closed `XA-04` safe recovery action identifier.
    pub recovery_action: PairingRecoveryAction,
    /// Owned two-arm [`PairingStageCause`].
    pub cause: PairingStageCause,
    /// Owned move-only [`PairingRecoverableSingleUseInputs`].
    pub recoverable_inputs: PairingRecoverableSingleUseInputs,
}

/// Uniquely owned move-only thread-safe secret-safe family error for `pairing-stage-port` (`IW-05`, `XA-02`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IW-05, XA-02, XA-04, X33, BRANCH-CONSTRUCT-PRE-EFFECT-MEMBER-ERROR, BRANCH-INSPECT-DISPOSITION-AND-XA04-METADATA, BRANCH-CAUSE-AND-DOWNCAST-MEMBER-SOURCE-MATCH, BRANCH-CAUSE-AND-DOWNCAST-MEMBER-SOURCE-WRONG-TYPE, BRANCH-RECOVER-SINGLE-USE-INPUTS-PRESENT, BRANCH-ERROR-DEBUG-AND-DISPLAY-MEMBER-SOURCE-SECRET-FREE, BRANCH-OUTER-EQUALITY-OMITS-OPAQUE-MEMBER-SOURCE
/// // Contract: PairingStageError preserves opaque concrete member errors for typed reference downcasting, compares outer metadata while omitting opaque sources, renders secret-free XA-04 diagnostics, and returns unconsumed single-use pairing inputs by move.
/// // Arrange: two distinct concrete member error instances and two HedgedCoins recovery payloads carrying an ASCII secret coin marker.
/// // Act: construct both errors via from_pre_effect_member_error, compare outer equality, inspect XA-04 metadata and Error::source, downcast for matching and unrelated types, format Debug/Display, and consume into_recoverable_single_use_inputs().
/// // Assert: outer equality holds despite distinct opaque payloads, metadata and recoverable kind match, matching downcast recovers the exact concrete error while mismatched downcast returns None, Debug/Display cite disposition/capability/action without leaking secret bytes, and move recovery returns HedgedCoins intact.
/// use std::error::Error;
/// use std::fmt::{self, Display, Formatter};
///
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use pairing_stage_port::declaration::{
///     HedgedCoinsRecovery, PAIRING_COMMITMENT_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
///     PairingRecoverableSingleUseInputs,
/// };
/// use pairing_stage_port::error::{
///     PairingFailedCapability, PairingPreEffectDisposition, PairingPreEffectMemberErrorParams,
///     PairingRecoverableInputsKind, PairingRecoveryAction, PairingStageDisposition,
///     PairingStageError,
/// };
/// use protocol_products::envelope_and_pop_forms::{
///     MlKem1024PairwiseWrapCoinsView, WrapCoinsFormDescriptor, WrapCoinsProduct,
///     WrapCoinsProductConstructorParams, WrapCoinsView,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ConcretePairingMemberError(u16);
/// impl Display for ConcretePairingMemberError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
///         write!(f, "concrete_pairing_member_error({})", self.0)
///     }
/// }
/// impl Error for ConcretePairingMemberError {}
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct UnrelatedConcreteError;
/// impl Display for UnrelatedConcreteError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
///         f.write_str("unrelated_concrete_error")
///     }
/// }
/// impl Error for UnrelatedConcreteError {}
///
/// // Arrange
/// let make_hedged_coins = || -> Result<PairingRecoverableSingleUseInputs, Box<dyn Error>> {
///     let secret_form = SecretFormDescriptor::EphemeralPairingSecret {
///         declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
///     };
///     let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: secret_form,
///         secret_bytes: b"SECRET_HEDGED_COIN_MARKER_32BYTE".to_vec(),
///     })?;
///     let coins = WrapCoinsProduct::try_new(WrapCoinsProductConstructorParams {
///         form_descriptor: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///         view: WrapCoinsView::MlKem1024PairwiseSecretSync(MlKem1024PairwiseWrapCoinsView {
///             transcript_digest: [0x44_u8; PAIRING_COMMITMENT_BYTES],
///             hedged_mlkem_coin_m: secret,
///         }),
///     })?;
///     Ok(PairingRecoverableSingleUseInputs::HedgedCoins(
///         HedgedCoinsRecovery {
///             hedged_wrap_coins: coins,
///         },
///     ))
/// };
/// let first_inputs = make_hedged_coins()?;
/// let second_inputs = make_hedged_coins()?;
///
/// // Act
/// let error = PairingStageError::from_pre_effect_member_error(PairingPreEffectMemberErrorParams {
///     disposition: PairingPreEffectDisposition::PreEffectFailure,
///     failed_capability: PairingFailedCapability::HedgedPairwiseKemAndSecretWrap,
///     recovery_action: PairingRecoveryAction::AbortAndStartFreshPairingSession,
///     member_source: Box::new(ConcretePairingMemberError(7)),
///     recoverable_inputs: first_inputs,
/// });
/// let equivalent_outer =
///     PairingStageError::from_pre_effect_member_error(PairingPreEffectMemberErrorParams {
///         disposition: PairingPreEffectDisposition::PreEffectFailure,
///         failed_capability: PairingFailedCapability::HedgedPairwiseKemAndSecretWrap,
///         recovery_action: PairingRecoveryAction::AbortAndStartFreshPairingSession,
///         member_source: Box::new(ConcretePairingMemberError(99)),
///         recoverable_inputs: second_inputs,
///     });
/// let debug_text = format!("{error:?}");
/// let display_text = format!("{error}");
/// let matched_source = error.downcast_member_ref::<ConcretePairingMemberError>();
/// let missed_source = error.downcast_member_ref::<UnrelatedConcreteError>();
///
/// // Assert
/// assert_eq!(error, equivalent_outer);
/// assert_eq!(error.disposition(), PairingStageDisposition::PreEffectFailure);
/// assert_eq!(
///     error.failed_capability(),
///     PairingFailedCapability::HedgedPairwiseKemAndSecretWrap
/// );
/// assert_eq!(
///     error.recovery_action(),
///     PairingRecoveryAction::AbortAndStartFreshPairingSession
/// );
/// assert!(error.has_recoverable_single_use_inputs());
/// assert_eq!(
///     error.recoverable_inputs_kind(),
///     PairingRecoverableInputsKind::HedgedCoins
/// );
/// assert!(error.source().is_some());
/// assert_eq!(matched_source, Some(&ConcretePairingMemberError(7)));
/// assert_eq!(missed_source, None);
/// assert!(display_text.contains(PairingStageDisposition::PreEffectFailure.name()));
/// assert!(display_text.contains(PairingFailedCapability::HedgedPairwiseKemAndSecretWrap.name()));
/// assert!(display_text.contains(PairingRecoveryAction::AbortAndStartFreshPairingSession.name()));
/// assert!(display_text.contains("opaque_member_source"));
/// assert!(!debug_text.contains("SECRET_HEDGED_COIN_MARKER_32BYTE"));
/// assert!(!display_text.contains("SECRET_HEDGED_COIN_MARKER_32BYTE"));
///
/// let recovered = error.into_recoverable_single_use_inputs();
/// match recovered {
///     PairingRecoverableSingleUseInputs::HedgedCoins(payload) => {
///         assert_eq!(
///             payload.hedged_wrap_coins.form_descriptor(),
///             WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
///         );
///     }
///     PairingRecoverableSingleUseInputs::NoneSupplied
///     | PairingRecoverableSingleUseInputs::QrRootWrap(_)
///     | PairingRecoverableSingleUseInputs::CommitRevealRootWrap(_)
///     | PairingRecoverableSingleUseInputs::ReaderUnwrap(_) => {
///         panic!("expected HedgedCoins recovery arm");
///     }
/// }
/// # Ok::<(), Box<dyn Error>>(())
/// ```
pub struct PairingStageError {
    pub(super) disposition: PairingStageDisposition,
    pub(super) failed_capability: PairingFailedCapability,
    pub(super) recovery_action: PairingRecoveryAction,
    pub(super) cause: PairingStageCause,
    pub(super) recoverable_inputs: PairingRecoverableSingleUseInputs,
}
