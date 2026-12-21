//! Public closed failure-disposition identifiers, receipt-slot mismatch and refusal details, move-only unconsumed wrapper bundle, opaque member-source aliases, thread-safe [`CredentialStoreError`], constructor parameters, and validation error for [`super`].

use boundary_wrappers::idempotency_primitives::{ObservedSettlementOutcome, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreInputSlot, CredentialStoreOperationKind,
    CredentialStoreOutputSlot,
};

/// Closed concrete-independent failure disposition for `credential-store-port` operations (`IW-04`, `CR-07`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-DISPOSITION-PRESERVES-PRE-EFFECT-TRUE, BRANCH-DISPOSITION-PRESERVES-PRE-EFFECT-FALSE, BRANCH-DISPOSITION-NARROW-PRE-EFFECT, BRANCH-DISPOSITION-NARROW-POST-CUSTODY, BRANCH-DISPOSITION-WIDENING
/// // Contract: CredentialStoreDisposition orders four closed variants with nonzero tags 1..=4, exposes canonical spellings, classifies pre-effect wrapper preservation, and narrows/widens losslessly.
/// // Arrange: CredentialStoreDisposition::ValueRefusal and CredentialStoreDisposition::AmbiguousInFlightFailure.
/// // Act: inspect ALL tags, Ord comparison, name(), preserves_pre_effect_inputs(), narrow via into_narrowing(), and widen back via into_disposition().
/// // Assert: pre orders before post with tags [1, 2, 3, 4] and name "value_refusal", ValueRefusal preserves inputs and narrows/widens losslessly, and AmbiguousInFlightFailure forbids inputs and narrows to PostCustody.
/// use credential_store_port::error::{
///     CredentialStoreDisposition, CredentialStoreDispositionNarrowing,
///     PostCustodyCredentialStoreDisposition, PreEffectCredentialStoreDisposition,
/// };
///
/// // Arrange
/// let pre = CredentialStoreDisposition::ValueRefusal;
/// let post = CredentialStoreDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let tags = CredentialStoreDisposition::ALL.map(CredentialStoreDisposition::tag);
/// let pre_name = pre.name();
/// let pre_narrowed = pre.into_narrowing();
/// let post_narrowed = post.into_narrowing();
/// let pre_widened = PreEffectCredentialStoreDisposition::ValueRefusal.into_disposition();
///
/// // Assert
/// assert!(pre < post);
/// assert_eq!(tags, [1_u8, 2_u8, 3_u8, 4_u8]);
/// assert_eq!(pre_name, "value_refusal");
/// assert!(pre.preserves_pre_effect_inputs());
/// assert!(!post.preserves_pre_effect_inputs());
/// assert_eq!(
///     pre_narrowed,
///     CredentialStoreDispositionNarrowing::PreEffect(
///         PreEffectCredentialStoreDisposition::ValueRefusal
///     )
/// );
/// assert_eq!(
///     post_narrowed,
///     CredentialStoreDispositionNarrowing::PostCustody(
///         PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure
///     )
/// );
/// assert_eq!(pre_widened, CredentialStoreDisposition::ValueRefusal);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreDisposition {
    /// Payload or declaration value refusal with zero irreversible keystore effect (`"value_refusal"`, tag `1_u8`).
    ValueRefusal,
    /// Failure before any irreversible keystore effect enters durable store custody (`"pre_effect_failure"`, tag `2_u8`).
    PreEffectFailure,
    /// Observed failure recorded after an irreversible keystore effect settled (`"settled_post_effect_failure"`, tag `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible keystore effect remains in flight and unsettled (`"ambiguous_in_flight_failure"`, tag `4_u8`).
    AmbiguousInFlightFailure,
}

/// Closed pre-effect subset of [`CredentialStoreDisposition`] eligible to return unconsumed secret and single-use wrappers by move.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectCredentialStoreDisposition {
    /// Payload or declaration value refusal with zero irreversible keystore effect (`"value_refusal"`, tag `1_u8`).
    ValueRefusal,
    /// Failure before any irreversible keystore effect enters durable store custody (`"pre_effect_failure"`, tag `2_u8`).
    PreEffectFailure,
}

/// Closed post-custody and in-flight subset of [`CredentialStoreDisposition`] forbidding unconsumed wrapper retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostCustodyCredentialStoreDisposition {
    /// Observed failure recorded after an irreversible keystore effect settled (`"settled_post_effect_failure"`, tag `1_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible keystore effect remains in flight and unsettled (`"ambiguous_in_flight_failure"`, tag `2_u8`).
    AmbiguousInFlightFailure,
}

/// Closed partition of [`CredentialStoreDisposition`] into pre-effect and post-custody dispositions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreDispositionNarrowing {
    /// Pre-effect disposition admitting unconsumed wrapper move recovery.
    PreEffect(PreEffectCredentialStoreDisposition),
    /// Post-custody or unsettled in-flight disposition forbidding unconsumed wrapper retention.
    PostCustody(PostCustodyCredentialStoreDisposition),
}

/// Closed settled subset of [`CredentialStoreDisposition`] carried on replayed [`ObservedSettlementOutcome`] failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettledCredentialStoreDisposition {
    /// Settled value refusal (`"value_refusal"`, tag `1_u8`).
    ValueRefusal,
    /// Settled pre-effect failure (`"pre_effect_failure"`, tag `2_u8`).
    PreEffectFailure,
    /// Settled post-effect failure (`"settled_post_effect_failure"`, tag `3_u8`).
    SettledPostEffectFailure,
}

/// Closed safe operator or caller recovery action for `XA-04` diagnostics without insecure bypasses (`IW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreRecoveryAction {
    /// Inspect stage inputs and receipts without repeating any keystore side effect (`"inspect_inputs_without_side_effect"`, tag `1_u8`).
    InspectInputsWithoutSideEffect,
    /// Verify operating-system keystore availability, unlock state, and adapter selection (`"verify_keystore_availability"`, tag `2_u8`).
    VerifyKeystoreAvailability,
    /// Inspect the settled idempotency record or run saga compensation (`"inspect_settlement_or_compensate_saga"`, tag `3_u8`).
    InspectSettlementOrCompensateSaga,
    /// Reconcile the lapsed lease against keystore state before retrying (`"reconcile_lapsed_lease"`, tag `4_u8`).
    ReconcileLapsedLease,
}

/// Closed boundary slot identifier partitioning input and output slots of `credential-store-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreReceiptSlot {
    /// Input slot declared in [`crate::declaration::CredentialStoreInputSlot`].
    Input(CredentialStoreInputSlot),
    /// Output slot declared in [`crate::declaration::CredentialStoreOutputSlot`].
    Output(CredentialStoreOutputSlot),
}

/// Closed slot-specific descriptor mismatch partitioning receipt form refusals without invalid cross-slot combinations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreReceiptFormMismatch {
    /// Holder principal input carried an unadmitted [`PrincipalIdFormDescriptor`].
    HolderPrincipalInput {
        /// Actual non-secret holder-principal form descriptor received at the boundary.
        received_form: PrincipalIdFormDescriptor,
    },
    /// Single-use wrapping-key input form disagreed with the stage plan's expected [`SingleUseFormDescriptor`].
    SingleUseWrappingKeyInput {
        /// Expected single-use wrapping-key form descriptor, or `None` when the operation takes no single-use key.
        expected_form: Option<SingleUseFormDescriptor>,
        /// Received single-use wrapping-key form descriptor, or `None` when absent.
        received_form: Option<SingleUseFormDescriptor>,
    },
    /// Non-secret slot receipt output custody mode disagreed with the declared [`OutputSlotCustodyMode`].
    SlotReceiptOutput {
        /// Expected output slot custody mode.
        expected_custody_mode: OutputSlotCustodyMode,
        /// Received output slot custody mode.
        received_custody_mode: OutputSlotCustodyMode,
    },
    /// Loaded wrapping-key output secret form disagreed with the declared [`SecretFormDescriptor`].
    LoadedWrappingKeyOutput {
        /// Expected loaded wrapping-key secret form descriptor, or `None` when no secret output is declared.
        expected_form: Option<SecretFormDescriptor>,
        /// Received loaded wrapping-key secret form descriptor, or `None` when absent.
        received_form: Option<SecretFormDescriptor>,
    },
}

/// Closed pre-effect family-level refusal detail where no live member error exists and custody has not begun.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectCredentialStoreRefusalDetail {
    /// Input or output receipt form descriptor mismatch.
    ReceiptFormRefusal {
        /// Structured slot-specific mismatch descriptor.
        mismatch: CredentialStoreReceiptFormMismatch,
    },
    /// Requested operating-system keystore adapter member is not selected for this call.
    UnselectedIdentifier {
        /// Closed identifier of the unselected member.
        identifier: CredentialStoreIdentifier,
    },
    /// Another active lease currently owns the stage idempotency record.
    LiveLeaseConflict,
    /// Presented stage payload fingerprint disagreed with the previously recorded fingerprint for the same key.
    KeyPayloadMismatch,
    /// Single-use claim-once output slot was already delivered and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Closed family-level refusal detail covering both pre-effect refusals and settled replayed failures.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, XA-04@v2, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-RECEIPT-MISMATCH-SLOT-PROJECTION, BRANCH-REFUSAL-DETAIL-WIDENING-AND-NARROWING, BRANCH-REFUSAL-DETAIL-DISPLAY-SECRET-FREE
/// // Contract: PreEffectCredentialStoreRefusalDetail widens into CredentialStoreRefusalDetail, exposes canonical slot_name, kind_name, and secret-free Display, and narrows back losslessly.
/// // Arrange: a HolderPrincipalInput receipt mismatch wrapped in PreEffectCredentialStoreRefusalDetail.
/// // Act: project expected_slot().slot_name(), widen via into_refusal_detail(), read kind_name(), format via Display, and narrow via into_narrowing().
/// // Assert: slot_name is "holder_principal", kind_name is "receipt_form_refusal", Display renders the slot and descriptor summary, and narrowing recovers the exact pre-effect detail.
/// use credential_store_port::error::{
///     CredentialStoreReceiptFormMismatch, CredentialStoreRefusalDetailNarrowing,
///     PreEffectCredentialStoreRefusalDetail,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let mismatch = CredentialStoreReceiptFormMismatch::HolderPrincipalInput {
///     received_form: PrincipalIdFormDescriptor::ProtocolBytes64,
/// };
/// let pre = PreEffectCredentialStoreRefusalDetail::ReceiptFormRefusal { mismatch };
///
/// // Act
/// let slot_name = mismatch.expected_slot().slot_name();
/// let wide = pre.into_refusal_detail();
/// let kind_name = wide.kind_name();
/// let rendered = format!("{wide}");
/// let narrowed = wide.into_narrowing();
///
/// // Assert
/// assert_eq!(slot_name, "holder_principal");
/// assert_eq!(kind_name, "receipt_form_refusal");
/// assert_eq!(
///     rendered,
///     "receipt_form_refusal: slot=holder_principal received_form=principal_id_protocol_bytes64"
/// );
/// assert_eq!(
///     narrowed,
///     CredentialStoreRefusalDetailNarrowing::PreEffect(pre)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialStoreRefusalDetail {
    /// Input or output receipt form descriptor mismatch.
    ReceiptFormRefusal {
        /// Structured slot-specific mismatch descriptor.
        mismatch: CredentialStoreReceiptFormMismatch,
    },
    /// Requested operating-system keystore adapter member is not selected for this call.
    UnselectedIdentifier {
        /// Closed identifier of the unselected member.
        identifier: CredentialStoreIdentifier,
    },
    /// Previously settled failure replayed from a data-only [`ObservedSettlementOutcome`] record.
    ReplayedFailure {
        /// Data-only settled observation record carrying zero error objects or raw secrets.
        outcome: ObservedSettlementOutcome,
    },
    /// Another active lease currently owns the stage idempotency record.
    LiveLeaseConflict,
    /// Presented stage payload fingerprint disagreed with the previously recorded fingerprint for the same key.
    KeyPayloadMismatch,
    /// Single-use claim-once output slot was already delivered and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Closed partition of [`CredentialStoreRefusalDetail`] into pre-effect refusals and replayed settled outcomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialStoreRefusalDetailNarrowing {
    /// Pre-effect family-level refusal detail.
    PreEffect(PreEffectCredentialStoreRefusalDetail),
    /// Settled failure replayed from a durable [`ObservedSettlementOutcome`].
    Replayed(ObservedSettlementOutcome),
}

/// Move-only bundle returning unconsumed single-use and secret wrappers on pre-effect refusal (`IW-04`, `CR-07`).
pub struct CredentialStoreUnconsumedInputs {
    /// Unconsumed single-use wrapping-key input returned by move on pre-effect refusal.
    pub single_use_wrapping_key: Option<SingleUseWrapper>,
    /// Unconsumed secret material returned by move on pre-effect refusal.
    pub secret_material: Option<SecretWrapper>,
}

/// Uniquely owned thread-safe opaque concrete or adapter member error source.
pub type OpaqueCredentialStoreMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Borrowed thread-safe opaque concrete or adapter member error source.
pub type BorrowedCredentialStoreMemberError<'a> =
    &'a (dyn std::error::Error + Send + Sync + 'static);

/// Move-only boundary constructor cause sum pairing either an opaque member error or a family-level refusal detail.
pub enum CredentialStoreCauseInput {
    /// Opaque member error raised by an operating-system native keystore adapter.
    MemberSource {
        /// Closed identifier of the adapter member that raised `source`.
        member_identifier: CredentialStoreIdentifier,
        /// Uniquely owned opaque adapter error source.
        source: OpaqueCredentialStoreMemberError,
    },
    /// Family-level refusal detail raised without a live adapter member error.
    RefusalDetail(CredentialStoreRefusalDetail),
}

/// Borrowed inspection view of a [`CredentialStoreError`] cause.
#[derive(Clone, Copy, Debug)]
pub enum CredentialStoreCauseView<'a> {
    /// Borrowed opaque member error source and its closed member identifier.
    MemberSource {
        /// Closed identifier of the adapter member that raised `source`.
        member_identifier: CredentialStoreIdentifier,
        /// Borrowed opaque adapter error source.
        source: BorrowedCredentialStoreMemberError<'a>,
    },
    /// Borrowed family-level refusal detail.
    RefusalDetail(&'a CredentialStoreRefusalDetail),
}

/// Typed constructor parameters for [`CredentialStoreError::new_pre_effect_member_source`].
#[derive(Debug)]
pub struct PreEffectMemberErrorParams {
    /// Narrowed pre-effect disposition admitting unconsumed wrapper return.
    pub disposition: PreEffectCredentialStoreDisposition,
    /// Operation being executed when the pre-effect member error occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Closed identifier of the adapter member that raised `source`.
    pub member_identifier: CredentialStoreIdentifier,
    /// Uniquely owned opaque adapter member error source.
    pub source: OpaqueCredentialStoreMemberError,
    /// Unconsumed single-use and secret wrappers returned intact by move.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Typed constructor parameters for [`CredentialStoreError::new_post_custody_member_source`].
#[derive(Debug)]
pub struct PostCustodyMemberErrorParams {
    /// Narrowed post-custody or unsettled in-flight disposition.
    pub disposition: PostCustodyCredentialStoreDisposition,
    /// Operation being executed when the post-custody member error occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Closed identifier of the adapter member that raised `source`.
    pub member_identifier: CredentialStoreIdentifier,
    /// Uniquely owned opaque adapter member error source.
    pub source: OpaqueCredentialStoreMemberError,
}

/// Typed constructor parameters for [`CredentialStoreError::new_pre_effect_refusal`].
#[derive(Debug)]
pub struct PreEffectRefusalErrorParams {
    /// Narrowed pre-effect disposition admitting unconsumed wrapper return.
    pub disposition: PreEffectCredentialStoreDisposition,
    /// Operation refused before entering durable store custody.
    pub operation_kind: CredentialStoreOperationKind,
    /// Narrowed pre-effect family-level refusal detail.
    pub detail: PreEffectCredentialStoreRefusalDetail,
    /// Unconsumed single-use and secret wrappers returned intact by move.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Typed constructor parameters for [`CredentialStoreError::new_replayed_failure`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedFailureErrorParams {
    /// Narrowed settled disposition (omitting `AmbiguousInFlightFailure`).
    pub disposition: SettledCredentialStoreDisposition,
    /// Operation whose settled failure outcome is being replayed.
    pub operation_kind: CredentialStoreOperationKind,
    /// Data-only settled observation record replayed from durable idempotency storage.
    pub outcome: ObservedSettlementOutcome,
}

/// Unvalidated boundary constructor parameters for [`CredentialStoreError::try_new`].
#[derive(Debug)]
pub struct CredentialStoreErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: CredentialStoreDisposition,
    /// Operation during which the failure occurred.
    pub operation_kind: CredentialStoreOperationKind,
    /// Opaque member error source or family-level refusal detail.
    pub cause: CredentialStoreCauseInput,
    /// Candidate unconsumed wrapper bundle; must be empty on post-custody and replayed arms.
    pub unconsumed_inputs: CredentialStoreUnconsumedInputs,
}

/// Two-arm return type for [`CredentialStoreError::try_new`].
pub type CredentialStoreErrorReturn =
    Result<CredentialStoreError, CredentialStoreErrorValidationError>;

pub(super) enum CredentialStoreErrorState {
    PreEffectMemberSource {
        disposition: PreEffectCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        member_identifier: CredentialStoreIdentifier,
        source: OpaqueCredentialStoreMemberError,
        unconsumed_inputs: CredentialStoreUnconsumedInputs,
    },
    PostCustodyMemberSource {
        disposition: PostCustodyCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        member_identifier: CredentialStoreIdentifier,
        source: OpaqueCredentialStoreMemberError,
    },
    PreEffectRefusal {
        disposition: PreEffectCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        detail: CredentialStoreRefusalDetail,
        unconsumed_inputs: CredentialStoreUnconsumedInputs,
    },
    ReplayedFailure {
        disposition: SettledCredentialStoreDisposition,
        operation_kind: CredentialStoreOperationKind,
        detail: CredentialStoreRefusalDetail,
    },
}

/// Uniquely owned thread-safe family error for `credential-store-port` (`IW-04`, `CR-07`, `XA-04@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, XA-04@v2, BRANCH-ERROR-NEW-PRE-EFFECT-REFUSAL@v2, BRANCH-ERROR-INSPECT-CAUSE-AND-CONTEXT@v2, BRANCH-ERROR-RECOVERY-ACTION-MAPPING, BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT@v2, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: CredentialStoreError::new_pre_effect_refusal seals boxed state in a pointer-sized (< 128 bytes) CredentialStoreError, projects disposition, refusal_detail, unconsumed-input presence, recovery_action, and secret-free Debug/Display, and moves unconsumed wrappers out intact via into_unconsumed_inputs.
/// // Arrange: a 256-bit wrapping-key SecretWrapper placed inside CredentialStoreUnconsumedInputs for a LiveLeaseConflict refusal.
/// // Act: construct CredentialStoreError via new_pre_effect_refusal, measure size_of::<CredentialStoreError>(), inspect disposition(), refusal_detail(), has_unconsumed_inputs(), recovery_action(), Display, and Debug, then extract unconsumed wrappers via into_unconsumed_inputs().
/// // Assert: size_of::<CredentialStoreError>() equals size_of::<usize>() and is strictly < 128 bytes, disposition is PreEffectFailure, refusal_detail is LiveLeaseConflict, has_unconsumed_inputs is true, recovery_action is VerifyKeystoreAvailability, Display and Debug omit secret bytes, and into_unconsumed_inputs returns the secret bytes intact.
/// use boundary_wrappers::secret_wrapper::{
///     SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
/// };
/// use credential_store_port::declaration::{
///     CredentialStoreOperationKind, WrappingKeyWidthClass,
/// };
/// use credential_store_port::error::{
///     CredentialStoreDisposition, CredentialStoreError, CredentialStoreRecoveryAction,
///     CredentialStoreRefusalDetail, CredentialStoreUnconsumedInputs,
///     PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
///     PreEffectRefusalErrorParams,
/// };
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
///     secret_bytes: b"DOCTEST_WRAPPING_KEY_BYTES_00001".to_vec(),
/// })?;
/// let unconsumed_inputs = CredentialStoreUnconsumedInputs {
///     single_use_wrapping_key: None,
///     secret_material: Some(secret),
/// };
///
/// // Act
/// let err = CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
///     disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
///     operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
///     detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
///     unconsumed_inputs,
/// });
/// let error_size = std::mem::size_of::<CredentialStoreError>();
/// let disposition = err.disposition();
/// let is_live_lease = err.refusal_detail() == Some(&CredentialStoreRefusalDetail::LiveLeaseConflict);
/// let has_inputs = err.has_unconsumed_inputs();
/// let action = err.recovery_action();
/// let rendered = format!("{err}");
/// let debug_rendered = format!("{err:?}");
/// let recovered = err.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size < 128);
/// assert_eq!(disposition, CredentialStoreDisposition::PreEffectFailure);
/// assert!(is_live_lease);
/// assert!(has_inputs);
/// assert_eq!(action, CredentialStoreRecoveryAction::VerifyKeystoreAvailability);
/// assert!(rendered.contains("credential_store_port"));
/// assert!(!rendered.contains("DOCTEST_WRAPPING_KEY_BYTES_00001"));
/// assert!(!debug_rendered.contains("DOCTEST_WRAPPING_KEY_BYTES_00001"));
/// assert_eq!(
///     recovered
///         .secret_material
///         .as_ref()
///         .map(SecretWrapper::expose_secret_bytes),
///     Some(b"DOCTEST_WRAPPING_KEY_BYTES_00001".as_slice())
/// );
/// Ok::<(), SecretWrapperError>(())
/// ```
pub struct CredentialStoreError {
    pub(super) state: Box<CredentialStoreErrorState>,
}

/// Secret-free uniquely owned boundary validation error returned by [`CredentialStoreError::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialStoreErrorValidationError {
    /// Unconsumed wrappers were supplied alongside a post-custody or unsettled in-flight disposition.
    UnconsumedInputsOnPostCustodyDisposition {
        /// The post-custody disposition that refused unconsumed wrappers.
        disposition: CredentialStoreDisposition,
    },
    /// Unconsumed wrappers were supplied alongside a `ReplayedFailure` refusal detail.
    UnconsumedInputsOnReplayedFailure,
    /// Unsettled `AmbiguousInFlightFailure` disposition was paired with a settled `ReplayedFailure` record.
    AmbiguousDispositionOnReplayedFailure,
    /// Post-custody disposition was paired with a pre-effect family-level refusal detail.
    PostCustodyDispositionOnPreEffectRefusal {
        /// The post-custody disposition that refused the pre-effect refusal detail.
        disposition: CredentialStoreDisposition,
    },
}

/// Deterministic vendor-free synthetic member error for `test-support` opaque-source downcasting tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticCredentialStoreMemberError {
    /// Static non-secret diagnostic label distinguishing synthetic member failures.
    pub label: &'static str,
}
