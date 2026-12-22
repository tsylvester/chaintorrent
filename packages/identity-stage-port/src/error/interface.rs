//! Closed failure-disposition, failed-capability, safe-recovery-action, refusal-detail, unconsumed-input form summary, and [`IdentityStageError`] type surface for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputSlot, IdentityStageOperationKind,
    IdentityStageUnconsumedInputs,
};

/// Closed boundary domain tagging unrecognized error-identifier spellings without text names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageErrorDomain {
    /// [`IdentityStageErrorDomain`] itself.
    Domain,
    /// [`IdentityStageDisposition`].
    Disposition,
    /// [`IdentityStagePreEffectDisposition`].
    PreEffectDisposition,
    /// [`IdentityStagePostEffectDisposition`].
    PostEffectDisposition,
    /// [`IdentityStageFailedCapability`].
    FailedCapability,
    /// [`IdentityStageRecoveryAction`].
    RecoveryAction,
    /// [`IdentityStagePreEffectRecoveryAction`].
    PreEffectRecoveryAction,
    /// [`IdentityStageSettledRecoveryAction`].
    SettledRecoveryAction,
    /// [`IdentityStageRefusalDetailKind`].
    RefusalDetailKind,
}

/// Two-arm boundary admission return alias for [`IdentityStageErrorDomain::try_from_name`].
pub type IdentityStageErrorDomainAdmissionReturn =
    Result<IdentityStageErrorDomain, IdentityStageErrorIdentifierError>;

/// Concrete-independent failure disposition shared across every `identity-stage-port` concrete and port entrypoint.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-05, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DISPOSITION-PRE-EFFECT-NARROWING, BRANCH-DISPOSITION-POST-EFFECT-NARROWING
/// // Contract: IdentityStageDisposition exposes strictly ascending ALL order, canonical snake-case name() spellings, try_from_name admission, single-use recovery eligibility, and lossless into_narrowing/into_disposition round-trips.
/// // Arrange: IdentityStageDisposition::ALL and canonical spellings "value_refusal" and "ambiguous_in_flight_failure".
/// // Act: check ALL ordering, admit both dispositions via try_from_name, read name() and permits_unconsumed_input_recovery(), narrow via into_narrowing(), and widen via into_disposition().
/// // Assert: ALL is strictly ascending; pre equals ValueRefusal with name "value_refusal", permits recovery, and narrows to BeforeCustody(ValueRefusal); post equals AmbiguousInFlightFailure with name "ambiguous_in_flight_failure", forbids recovery, and narrows to SettledOrInFlight(AmbiguousInFlight); both widen back identically.
/// use identity_stage_port::error::{
///     IdentityStageDisposition, IdentityStageDispositionNarrowing,
///     IdentityStageErrorIdentifierError, IdentityStagePostEffectDisposition,
///     IdentityStagePreEffectDisposition,
/// };
///
/// // Arrange
/// let pre_name = "value_refusal";
/// let post_name = "ambiguous_in_flight_failure";
///
/// // Act
/// let all_ascending = IdentityStageDisposition::ALL
///     .windows(2)
///     .all(|pair| pair[0] < pair[1]);
/// let pre = IdentityStageDisposition::try_from_name(pre_name)?;
/// let post = IdentityStageDisposition::try_from_name(post_name)?;
/// let pre_narrowed = pre.into_narrowing();
/// let post_narrowed = post.into_narrowing();
///
/// // Assert
/// assert!(all_ascending);
/// assert_eq!(pre, IdentityStageDisposition::ValueRefusal);
/// assert_eq!(pre.name(), "value_refusal");
/// assert!(pre.permits_unconsumed_input_recovery());
/// assert_eq!(
///     pre_narrowed,
///     IdentityStageDispositionNarrowing::BeforeCustody(
///         IdentityStagePreEffectDisposition::ValueRefusal
///     )
/// );
/// assert_eq!(pre_narrowed.into_disposition(), pre);
/// assert_eq!(post, IdentityStageDisposition::AmbiguousInFlightFailure);
/// assert_eq!(post.name(), "ambiguous_in_flight_failure");
/// assert!(!post.permits_unconsumed_input_recovery());
/// assert_eq!(
///     post_narrowed,
///     IdentityStageDispositionNarrowing::SettledOrInFlight(
///         IdentityStagePostEffectDisposition::AmbiguousInFlight
///     )
/// );
/// assert_eq!(post_narrowed.into_disposition(), post);
/// Ok::<(), IdentityStageErrorIdentifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageDisposition {
    /// Payload, form, or boundary refusal with zero irreversible effect performed.
    ValueRefusal,
    /// Failure occurring before an irreversible effect enters durable store custody.
    PreEffectFailure,
    /// Failure observed after an irreversible effect settled.
    SettledPostEffectFailure,
    /// Failure while an irreversible effect remains in flight and unsettled.
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return alias for [`IdentityStageDisposition::try_from_name`].
pub type IdentityStageDispositionAdmissionReturn =
    Result<IdentityStageDisposition, IdentityStageErrorIdentifierError>;

/// Narrowed pre-effect subset of [`IdentityStageDisposition`] permitting unconsumed single-use input recovery by move.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStagePreEffectDisposition {
    /// Payload, form, or boundary refusal prior to custody.
    ValueRefusal,
    /// Failure occurring before an irreversible effect enters durable store custody.
    PreEffectFailure,
}

/// Two-arm boundary admission return alias for [`IdentityStagePreEffectDisposition::try_from_name`].
pub type IdentityStagePreEffectDispositionAdmissionReturn =
    Result<IdentityStagePreEffectDisposition, IdentityStageErrorIdentifierError>;

/// Narrowed post-effect subset of [`IdentityStageDisposition`] holding zero unconsumed single-use inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStagePostEffectDisposition {
    /// Failure observed after an irreversible effect settled.
    SettledPostEffect,
    /// Failure while an irreversible effect remains in flight and unsettled.
    AmbiguousInFlight,
}

/// Two-arm boundary admission return alias for [`IdentityStagePostEffectDisposition::try_from_name`].
pub type IdentityStagePostEffectDispositionAdmissionReturn =
    Result<IdentityStagePostEffectDisposition, IdentityStageErrorIdentifierError>;

/// Closed consuming narrowing sum partitioning [`IdentityStageDisposition`] into pre-custody and settled/in-flight arms.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageDispositionNarrowing {
    /// Failure occurred before durable custody; unconsumed single-use inputs may be returned by move.
    BeforeCustody(IdentityStagePreEffectDisposition),
    /// Failure occurred after settlement or while in flight; zero unconsumed single-use inputs remain.
    SettledOrInFlight(IdentityStagePostEffectDisposition),
}

/// Closed concrete-independent capability identifier naming the failed `identity-stage-port` responsibility (`XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, XA-04, X33, BRANCH-CAPABILITY-FROM-OPERATION, BRANCH-RECOVERY-ACTION-GUIDANCE-AND-WIDENING
/// // Contract: IdentityStageFailedCapability::from_operation_kind maps operations deterministically and IdentityStageRecoveryAction::guidance exposes non-empty safe recovery text.
/// // Arrange: RotatePqKeyCommitment operation and PreEffectRecoveryAction::VerifyCustodyAndRollback.
/// // Act: map operation via from_operation_kind and widen recovery action to query guidance().
/// // Assert: capability equals PqKeyCommitmentRotation and widened recovery action equals VerifyCustodyAndRollback with non-empty guidance.
/// use identity_stage_port::declaration::IdentityStageOperationKind;
/// use identity_stage_port::error::{
///     IdentityStageFailedCapability, IdentityStagePreEffectRecoveryAction,
///     IdentityStageRecoveryAction,
/// };
///
/// // Arrange
/// let op = IdentityStageOperationKind::RotatePqKeyCommitment;
/// let narrowed_action = IdentityStagePreEffectRecoveryAction::VerifyCustodyAndRollback;
///
/// // Act
/// let capability = IdentityStageFailedCapability::from_operation_kind(op);
/// let action = narrowed_action.into_recovery_action();
/// let guidance = action.guidance();
///
/// // Assert
/// assert_eq!(
///     capability,
///     IdentityStageFailedCapability::PqKeyCommitmentRotation
/// );
/// assert_eq!(action, IdentityStageRecoveryAction::VerifyCustodyAndRollback);
/// assert!(!guidance.is_empty());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageFailedCapability {
    /// Family member lookup and dispatch selection.
    StageDispatch,
    /// Account handshake-key and DID identity binding (`IW-01`).
    IdentityBinding,
    /// Recipient-delivery envelope public-key registration (`IW-01`, `IW-03`).
    EnvelopeKeyRegistration,
    /// `ML-DSA-87` post-quantum key commitment rotation (`X33`).
    PqKeyCommitmentRotation,
    /// `Q17g` reader-device pairing and recipient envelope secret sync (`IW-05`, `X33`).
    Q17gReaderPairing,
    /// Device admission, rescoping, and revocation control mutations (`IW-05`, `LC-13`).
    DeviceRegistryControl,
    /// Local envelope and secret purge on a revoked device (`EC-04`).
    RevokedDeviceLocalPurge,
    /// In-place custody adapter schema migration (`IW-02`, `IW-04`).
    CustodyInPlaceUpgrade,
    /// Root-seed or chain-history identity recovery (`IW-05`).
    IdentityRecovery,
    /// Explicit-publisher authority transfer preserving parameter set and asset binding (`IW-06`).
    AuthorityRotation,
    /// External wallet (`EIP-1193` / `WalletConnect`) intent signing (`IW-07`).
    ExternalWalletSigning,
    /// Durable idempotency-store custody, fencing leases, and replay checks.
    IdempotencyCustody,
}

/// Two-arm boundary admission return alias for [`IdentityStageFailedCapability::try_from_name`].
pub type IdentityStageFailedCapabilityAdmissionReturn =
    Result<IdentityStageFailedCapability, IdentityStageErrorIdentifierError>;

/// Closed secret-free and bypass-free safe recovery action accompanying every [`IdentityStageError`] (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageRecoveryAction {
    /// Correct plan parameters, member selection, idempotency payload binding, or receipt forms before retrying.
    FixPlanOrReceiptForm,
    /// Resolve the underlying dependency or service failure and retry with intact pre-effect inputs.
    RetryAfterResolvingDependency,
    /// Verify custody adapter state and roll back any unfinalized local custody transition safely.
    VerifyCustodyAndRollback,
    /// Re-authenticate with root-device custody authority and user presence before repeating the operation.
    ReauthenticateOnRootDevice,
    /// Complete the verified local purge of persisted envelopes and recipient secrets on the revoked device.
    CompleteRevokedDevicePurge,
    /// Verify account principal, device commitment, and authority bindings against canonical state.
    VerifyPrincipalAndAuthorityBindings,
    /// Reconcile the in-flight execution using its execution-stage idempotency key before initiating new work.
    ReconcileInFlightStage,
    /// Inspect the recorded data-only settled outcome and replan with a fresh idempotency key if appropriate.
    InspectSettledOutcomeAndReplan,
    /// Use the previously claimed settled single-use output rather than attempting duplicate replay.
    UseExistingSettledOutput,
}

/// Two-arm boundary admission return alias for [`IdentityStageRecoveryAction::try_from_name`].
pub type IdentityStageRecoveryActionAdmissionReturn =
    Result<IdentityStageRecoveryAction, IdentityStageErrorIdentifierError>;

/// Narrowed pre-effect subset of [`IdentityStageRecoveryAction`] keeping pre-effect member recovery consistent by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStagePreEffectRecoveryAction {
    /// Correct plan parameters, member selection, or receipt forms before retrying.
    FixPlanOrReceiptForm,
    /// Resolve the underlying dependency or service failure and retry with intact pre-effect inputs.
    RetryAfterResolvingDependency,
    /// Verify custody adapter state and roll back any unfinalized local custody transition safely.
    VerifyCustodyAndRollback,
    /// Re-authenticate with root-device custody authority and user presence before repeating the operation.
    ReauthenticateOnRootDevice,
    /// Complete the verified local purge of persisted envelopes and recipient secrets on the revoked device.
    CompleteRevokedDevicePurge,
    /// Verify account principal, device commitment, and authority bindings against canonical state.
    VerifyPrincipalAndAuthorityBindings,
}

/// Two-arm boundary admission return alias for [`IdentityStagePreEffectRecoveryAction::try_from_name`].
pub type IdentityStagePreEffectRecoveryActionAdmissionReturn =
    Result<IdentityStagePreEffectRecoveryAction, IdentityStageErrorIdentifierError>;

/// Narrowed settled post-effect subset of [`IdentityStageRecoveryAction`] keeping settled member recovery consistent by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageSettledRecoveryAction {
    /// Verify custody adapter state and roll back any unfinalized local custody transition safely.
    VerifyCustodyAndRollback,
    /// Complete the verified local purge of persisted envelopes and recipient secrets on the revoked device.
    CompleteRevokedDevicePurge,
    /// Verify account principal, device commitment, and authority bindings against canonical state.
    VerifyPrincipalAndAuthorityBindings,
    /// Inspect the recorded data-only settled outcome and replan with a fresh idempotency key if appropriate.
    InspectSettledOutcomeAndReplan,
    /// Use the previously claimed settled single-use output rather than attempting duplicate replay.
    UseExistingSettledOutput,
}

/// Two-arm boundary admission return alias for [`IdentityStageSettledRecoveryAction::try_from_name`].
pub type IdentityStageSettledRecoveryActionAdmissionReturn =
    Result<IdentityStageSettledRecoveryAction, IdentityStageErrorIdentifierError>;

/// Closed discriminant identifying the active [`IdentityStageRefusalDetail`] variant without relying on `Debug` text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageRefusalDetailKind {
    /// Input product receipt failed pre-decode form acceptance.
    ReceiptFormRefusal,
    /// Selected [`IdentityStageIdentifier`] is absent from the wired member map.
    UnselectedIdentifier,
    /// Durable idempotency store replayed a previously settled failure observation.
    ReplayedFailure,
    /// Another execution currently holds an active lease on the idempotency key.
    LiveLeaseConflict,
    /// Presented payload fingerprint conflicted with the fingerprint bound to the idempotency key.
    KeyPayloadMismatch,
    /// Single-use settled output for the idempotency key was already claimed.
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return alias for [`IdentityStageRefusalDetailKind::try_from_name`].
pub type IdentityStageRefusalDetailKindAdmissionReturn =
    Result<IdentityStageRefusalDetailKind, IdentityStageErrorIdentifierError>;

/// Closed concrete-independent family-level refusal detail carried by [`IdentityStageError`] when no live member error exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStageRefusalDetail {
    /// Input slot receipt failed pre-decode form acceptance for the declared operation.
    ReceiptFormRefusal {
        /// Identity-stage operation whose receipt failed form acceptance.
        operation: IdentityStageOperationKind,
        /// Input slot whose received form was refused.
        expected_slot: IdentityStageInputSlot,
    },
    /// Selected family member identifier is not registered in the stage dispatch map.
    UnselectedIdentifier {
        /// Unregistered closed [`IdentityStageIdentifier`].
        identifier: IdentityStageIdentifier,
    },
    /// Replay of a settled failure carrying only narrowed data-only [`ObservedSettlementOutcome`].
    ReplayedFailure {
        /// Narrowed lease-fenced data-only settled-failure observation.
        outcome: ObservedSettlementOutcome,
    },
    /// Active lease held by another caller prevented acquiring custody.
    LiveLeaseConflict,
    /// Reused idempotency key was presented with a mismatched payload fingerprint.
    KeyPayloadMismatch,
    /// Settled single-use output was already claimed on an earlier call.
    AlreadyClaimedSingleUseOutput,
}

/// Narrowed pre-effect refusal detail admitted by [`IdentityStageError::pre_effect_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStagePreEffectRefusalDetail {
    /// Input slot receipt failed pre-decode form acceptance for the declared operation.
    ReceiptFormRefusal {
        /// Identity-stage operation whose receipt failed form acceptance.
        operation: IdentityStageOperationKind,
        /// Input slot whose received form was refused.
        expected_slot: IdentityStageInputSlot,
    },
    /// Selected family member identifier is not registered in the stage dispatch map.
    UnselectedIdentifier {
        /// Unregistered closed [`IdentityStageIdentifier`].
        identifier: IdentityStageIdentifier,
    },
    /// Reused idempotency key was presented with a mismatched payload fingerprint.
    KeyPayloadMismatch,
    /// Active lease conflict detected before store custody, returning unconsumed fresh single-use inputs.
    LiveLeaseConflictBeforeCustody,
}

/// Narrowed settled or in-flight refusal detail admitted by [`IdentityStageError::settled_or_in_flight_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStageSettledOrInFlightRefusalDetail {
    /// Replay of a settled failure carrying only narrowed data-only [`ObservedSettlementOutcome`].
    ReplayedFailure {
        /// Narrowed lease-fenced data-only settled-failure observation.
        outcome: ObservedSettlementOutcome,
    },
    /// Settled single-use output was already claimed on an earlier call.
    AlreadyClaimedSingleUseOutput,
    /// Active lease conflict observed during key-only resume or reconciliation with zero single-use inputs.
    LiveLeaseConflictInFlight,
}

/// Narrowed post-effect member failure outcome admitted by [`IdentityStageError::from_post_effect_member_source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStagePostEffectMemberOutcome {
    /// Member observed a settled post-effect failure with a narrowed settled recovery action.
    SettledPostEffect {
        /// Narrowed settled safe recovery action.
        recovery_action: IdentityStageSettledRecoveryAction,
    },
    /// Member failed while an irreversible effect remained in flight, fixing `ReconcileInFlightStage`.
    AmbiguousInFlight,
}

/// Secret-free closed form-descriptor summary of [`IdentityStageUnconsumedInputs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageUnconsumedInputForm {
    /// Zero unconsumed single-use wrappers are carried.
    None,
    /// One unconsumed single-use signed intent product of the recorded form descriptor.
    SignedIntent(SignedIntentFormDescriptor),
    /// Unconsumed `Q17g` pairwise wrap coins and presence confirmation nonce form descriptors.
    PairwisePairing {
        /// Form descriptor of the unconsumed pairwise wrap-coins product.
        pairwise_wrap_coins: WrapCoinsFormDescriptor,
        /// Form descriptor of the unconsumed presence confirmation single-use wrapper.
        presence_confirmation: SingleUseFormDescriptor,
    },
}

/// Constructor parameters for [`IdentityStageErrorIdentifierError::from_unknown_name`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownIdentityStageErrorIdentifierParams {
    /// Closed identifier domain that rejected `unrecognized_name`.
    pub domain: IdentityStageErrorDomain,
    /// Unrecognized boundary spelling that failed closed-set admission.
    pub unrecognized_name: String,
}

/// Typed boundary admission error returned when text matches no spelling in a closed error-identifier domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityStageErrorIdentifierError {
    pub(super) domain: IdentityStageErrorDomain,
    pub(super) unrecognized_name: String,
}

/// Internal generic return alias shared by `identifiers::admit_by_name`.
pub(super) type InternalAdmissionReturn<T> = Result<T, IdentityStageErrorIdentifierError>;

/// Move-only constructor parameters for [`IdentityStageError::pre_effect_refusal`].
pub struct IdentityStagePreEffectRefusalParams {
    /// Narrowed pre-effect refusal detail.
    pub detail: IdentityStagePreEffectRefusalDetail,
    /// Unconsumed move-only single-use inputs returned intact to the caller.
    pub unconsumed_inputs: IdentityStageUnconsumedInputs,
}

/// Constructor parameters for [`IdentityStageError::settled_or_in_flight_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityStageSettledOrInFlightRefusalParams {
    /// Narrowed settled or in-flight refusal detail.
    pub detail: IdentityStageSettledOrInFlightRefusalDetail,
    /// Closed capability under which the settled or in-flight refusal was observed.
    pub failed_capability: IdentityStageFailedCapability,
}

/// Move-only constructor parameters for [`IdentityStageError::from_pre_effect_member_source`].
pub struct IdentityStagePreEffectMemberErrorParams {
    /// Narrowed pre-effect failure disposition.
    pub disposition: IdentityStagePreEffectDisposition,
    /// Closed capability that failed.
    pub failed_capability: IdentityStageFailedCapability,
    /// Narrowed pre-effect safe recovery action.
    pub recovery_action: IdentityStagePreEffectRecoveryAction,
    /// Uniquely owned opaque concrete or adapter member error source.
    pub member_source: Box<dyn Error + Send + Sync + 'static>,
    /// Unconsumed move-only single-use inputs returned intact to the caller.
    pub unconsumed_inputs: IdentityStageUnconsumedInputs,
}

/// Move-only constructor parameters for [`IdentityStageError::from_post_effect_member_source`].
pub struct IdentityStagePostEffectMemberErrorParams {
    /// Narrowed settled or ambiguous post-effect member failure outcome.
    pub outcome: IdentityStagePostEffectMemberOutcome,
    /// Closed capability that failed.
    pub failed_capability: IdentityStageFailedCapability,
    /// Uniquely owned opaque concrete or adapter member error source.
    pub member_source: Box<dyn Error + Send + Sync + 'static>,
}

/// Private closed two-arm cause owned inside [`IdentityStageError`].
pub(super) enum IdentityStageErrorCause {
    RefusalDetail(Box<IdentityStageRefusalDetail>),
    MemberSource(Box<dyn Error + Send + Sync + 'static>),
}

/// Uniquely owned, thread-safe, concrete-independent family error shared across every `identity-stage-port` concrete and port entrypoint.
///
/// # Examples
///
/// ```
/// // Covers: IW-01, IW-04, IW-05, XA-04, X33, BRANCH-ERROR-PRE-EFFECT-RECEIPT-FORM-REFUSAL, BRANCH-ERROR-PRE-EFFECT-MEMBER-SOURCE, BRANCH-ERROR-SOURCE-MEMBER-DOWNCAST-MATCH, BRANCH-ERROR-SOURCE-NONE-ON-REFUSAL-DETAIL, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-NONE
/// // Contract: IdentityStageError::pre_effect_refusal fixes ValueRefusal and RefusalDetail with None source, and from_pre_effect_member_source preserves opaque member sources for typed reference downcasting alongside unconsumed inputs.
/// // Arrange: pre-effect ReceiptFormRefusal params and a local member error wrapped via from_pre_effect_member_source with IdentityStageUnconsumedInputs::None.
/// // Act: construct both errors, inspect disposition/capability/recovery_action/refusal_detail/source/unconsumed_input_form, downcast the opaque member source, and consume unconsumed inputs.
/// // Assert: refusal error exposes ValueRefusal, IdentityBinding, FixPlanOrReceiptForm, ReceiptFormRefusal, None source, and None unconsumed_input_form; member error exposes PreEffectFailure, downcasts intact to LocalMemberError, and returns empty IdentityStageUnconsumedInputs::None.
/// use std::error::Error;
/// use std::fmt::{self, Display, Formatter};
///
/// use identity_stage_port::declaration::{
///     IdentityStageInputSlot, IdentityStageOperationKind, IdentityStageUnconsumedInputs,
/// };
/// use identity_stage_port::error::{
///     IdentityStageDisposition, IdentityStageError, IdentityStageFailedCapability,
///     IdentityStagePreEffectDisposition, IdentityStagePreEffectMemberErrorParams,
///     IdentityStagePreEffectRecoveryAction, IdentityStagePreEffectRefusalDetail,
///     IdentityStagePreEffectRefusalParams, IdentityStageRecoveryAction,
///     IdentityStageRefusalDetail, IdentityStageUnconsumedInputForm,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct LocalMemberError(u16);
///
/// impl Display for LocalMemberError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
///         write!(f, "local_member_error({})", self.0)
///     }
/// }
///
/// impl Error for LocalMemberError {}
///
/// // Arrange
/// let refusal_params = IdentityStagePreEffectRefusalParams {
///     detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
///         operation: IdentityStageOperationKind::BindIdentity,
///         expected_slot: IdentityStageInputSlot::SignedIntent,
///     },
///     unconsumed_inputs: IdentityStageUnconsumedInputs::None,
/// };
/// let member_params = IdentityStagePreEffectMemberErrorParams {
///     disposition: IdentityStagePreEffectDisposition::PreEffectFailure,
///     failed_capability: IdentityStageFailedCapability::Q17gReaderPairing,
///     recovery_action: IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
///     member_source: Box::new(LocalMemberError(7)),
///     unconsumed_inputs: IdentityStageUnconsumedInputs::None,
/// };
///
/// // Act
/// let refusal_err = IdentityStageError::pre_effect_refusal(refusal_params);
/// let member_err = IdentityStageError::from_pre_effect_member_source(member_params);
///
/// // Assert
/// assert_eq!(refusal_err.disposition(), IdentityStageDisposition::ValueRefusal);
/// assert_eq!(refusal_err.failed_capability(), IdentityStageFailedCapability::IdentityBinding);
/// assert_eq!(refusal_err.recovery_action(), IdentityStageRecoveryAction::FixPlanOrReceiptForm);
/// assert_eq!(
///     refusal_err.refusal_detail(),
///     Some(&IdentityStageRefusalDetail::ReceiptFormRefusal {
///         operation: IdentityStageOperationKind::BindIdentity,
///         expected_slot: IdentityStageInputSlot::SignedIntent,
///     })
/// );
/// assert!(refusal_err.source().is_none());
/// assert_eq!(refusal_err.unconsumed_input_form(), IdentityStageUnconsumedInputForm::None);
/// assert_eq!(member_err.disposition(), IdentityStageDisposition::PreEffectFailure);
/// assert_eq!(
///     member_err.downcast_member_source_ref::<LocalMemberError>(),
///     Some(&LocalMemberError(7))
/// );
/// assert!(member_err.into_unconsumed_inputs().is_empty());
/// ```
pub struct IdentityStageError {
    pub(super) disposition: IdentityStageDisposition,
    pub(super) failed_capability: IdentityStageFailedCapability,
    pub(super) recovery_action: IdentityStageRecoveryAction,
    pub(super) cause: IdentityStageErrorCause,
    pub(super) unconsumed_inputs: IdentityStageUnconsumedInputs,
}
