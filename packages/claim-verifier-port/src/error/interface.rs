//! Public concrete-independent disposition, member-refusal category, recovery-action, unconsumed-input, refusal-detail, constructor-parameter, and thread-safe [`ClaimVerifierError`] types for [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherProduct, IntentAndVoucherFormsError,
};

use crate::declaration::{
    ClaimVerifierDeclarationError, ClaimVerifierDeclarationSetSlot, ClaimVerifierIdentifier,
    ClaimVerifierSlotRelation,
};

/// Closed concrete-independent failure disposition shared across every family error.
///
/// Constructors on [`ClaimVerifierError`] yield [`Self::ValueRefusal`] and
/// [`Self::PreEffectFailure`] alone because every `claim-verifier-port` member is non-irreversible.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, BRANCH-CLOSED-SET-ORDER@v2, BRANCH-IDENTIFIER-SPELLING@v2
/// // Contract: ClaimVerifierDisposition::ALL is strictly ascending under Ord and name() returns distinct lowercase snake-case spellings.
/// // Arrange: ClaimVerifierDisposition::ALL and a BTreeSet collected from reversed order.
/// // Act: collect BTreeSet iteration order and map every variant through name().
/// // Assert: BTreeSet iteration matches ALL and spellings match the four declared strings.
/// use std::collections::BTreeSet;
/// use claim_verifier_port::error::ClaimVerifierDisposition;
///
/// // Arrange
/// let ordered: BTreeSet<ClaimVerifierDisposition> =
///     ClaimVerifierDisposition::ALL.into_iter().rev().collect();
///
/// // Act
/// let collected: Vec<ClaimVerifierDisposition> = ordered.into_iter().collect();
/// let names: Vec<&'static str> = ClaimVerifierDisposition::ALL
///     .into_iter()
///     .map(ClaimVerifierDisposition::name)
///     .collect();
///
/// // Assert
/// assert_eq!(collected.as_slice(), &ClaimVerifierDisposition::ALL);
/// assert_eq!(
///     names,
///     vec![
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierDisposition {
    /// Payload or verifier-service refusal with no irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an effect enters in-flight custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an irreversible effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect remains unsettled in flight (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Closed concrete-independent protocol-domain refusal category paired with the opaque member error source on [`ClaimVerifierError::value_refusal`] (`PC-04`, `PC-06`, `XA-04`, `XA-11`).
///
/// Distinguishes request-envelope or `XA-11` TLS-profile refusals, rejected raw proof material,
/// rejected or replayed claim vouchers, and verifier-side issuance unavailability without naming
/// concrete or vendor error types.
///
/// # Examples
///
/// ```
/// // Covers: PC-04@v2, PC-06@v2, XA-04@v2, XA-11@v2, BRANCH-CLOSED-SET-ORDER@v2, BRANCH-IDENTIFIER-SPELLING@v2
/// // Contract: ClaimVerifierMemberRefusalCategory::ALL is strictly ascending under Ord and name() returns each variant's distinct lowercase snake-case spelling.
/// // Arrange: ClaimVerifierMemberRefusalCategory::ALL and a BTreeSet collected from reversed order.
/// // Act: collect BTreeSet iteration order and map every variant through name().
/// // Assert: BTreeSet iteration matches ALL and spellings match all four declared strings.
/// use std::collections::BTreeSet;
/// use claim_verifier_port::error::ClaimVerifierMemberRefusalCategory;
///
/// // Arrange
/// let ordered: BTreeSet<ClaimVerifierMemberRefusalCategory> =
///     ClaimVerifierMemberRefusalCategory::ALL.into_iter().rev().collect();
///
/// // Act
/// let collected: Vec<ClaimVerifierMemberRefusalCategory> = ordered.into_iter().collect();
/// let names: Vec<&'static str> = ClaimVerifierMemberRefusalCategory::ALL
///     .into_iter()
///     .map(ClaimVerifierMemberRefusalCategory::name)
///     .collect();
///
/// // Assert
/// assert_eq!(collected.as_slice(), &ClaimVerifierMemberRefusalCategory::ALL);
/// assert_eq!(
///     names,
///     vec![
///         "request_refused",
///         "proof_refused",
///         "voucher_refused",
///         "verifier_issuance_unavailable",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierMemberRefusalCategory {
    /// Request-envelope, `XA-11` TLS-profile receipt-decode, or empty-query refusal (`"request_refused"`).
    RequestRefused,
    /// Rejected or wrapper-refused raw proof material (`"proof_refused"`).
    ProofRefused,
    /// Rejected, out-of-window, revoked-key, rotated-key, commitment-mismatched, or nonce-replayed claim voucher (`"voucher_refused"`).
    VoucherRefused,
    /// Verifier-side issuance unavailability such as missing active signing keys or exhausted `VoucherNonce` capacity (`"verifier_issuance_unavailable"`).
    VerifierIssuanceUnavailable,
}

/// Closed safe recovery actions for `claim-verifier-port` failures (`XA-04`, `PC-04`, `PC-07`, `XA-11`).
///
/// Every action states what the caller does next without weakening `XA-11` TLS requirements,
/// accepting a revoked or rotated key, skipping verification, or instructing an automatic retry.
///
/// # Examples
///
/// ```
/// // Covers: PC-04@v2, PC-07, XA-04@v2, XA-11@v2, BRANCH-CLOSED-SET-ORDER@v2, BRANCH-IDENTIFIER-SPELLING@v2
/// // Contract: ClaimVerifierRecoveryAction::ALL is strictly ascending under Ord and name() returns each variant's declared spelling.
/// // Arrange: ClaimVerifierRecoveryAction::ALL and a BTreeSet built from reversed order.
/// // Act: collect BTreeSet iteration order and map every variant through name().
/// // Assert: BTreeSet iteration matches ALL and spellings match all five declared strings.
/// use std::collections::BTreeSet;
/// use claim_verifier_port::error::ClaimVerifierRecoveryAction;
///
/// // Arrange
/// let ordered: BTreeSet<ClaimVerifierRecoveryAction> =
///     ClaimVerifierRecoveryAction::ALL.into_iter().rev().collect();
///
/// // Act
/// let collected: Vec<ClaimVerifierRecoveryAction> = ordered.into_iter().collect();
/// let names: Vec<&'static str> = ClaimVerifierRecoveryAction::ALL
///     .into_iter()
///     .map(ClaimVerifierRecoveryAction::name)
///     .collect();
///
/// // Assert
/// assert_eq!(collected.as_slice(), &ClaimVerifierRecoveryAction::ALL);
/// assert_eq!(
///     names,
///     vec![
///         "select_configured_member",
///         "correct_request",
///         "supply_new_proof",
///         "request_new_voucher",
///         "restore_verifier_and_resubmit",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierRecoveryAction {
    /// Supply a configured member matching the requested identifier (`"select_configured_member"`).
    SelectConfiguredMember,
    /// Correct the request or declaration parameters before resubmitting (`"correct_request"`).
    CorrectRequest,
    /// Establish fresh upstream proof material before requesting a voucher (`"supply_new_proof"`).
    SupplyNewProof,
    /// Obtain a freshly issued claim voucher under an admissible key (`"request_new_voucher"`).
    RequestNewVoucher,
    /// Restore verifier health and its `XA-11` TLS profile before resubmitting the intact input (`"restore_verifier_and_resubmit"`).
    RestoreVerifierAndResubmit,
}

/// Move-only per-operation recovery payload carried by [`ClaimVerifierError`] (`PC-03`, `PC-06`).
///
/// The variant is the sole record of the failed operation; `Some` returns the unconsumed
/// single-use product by move and `None` states that it was consumed or destroyed.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum ClaimVerifierUnconsumedInput {
    /// Failed voucher-issuance request returning optional unconsumed raw proof material (`PC-06`).
    VoucherRequest(Option<SingleUseWrapper>),
    /// Failed verifier-key query (rebuilt freely with no single-use product).
    KeyQuery,
    /// Failed voucher verification returning optional unconsumed `CT-CLAIM-VOUCHER-V1` voucher (`PC-03`, `PC-06`).
    VoucherVerification(Option<Box<ClaimVoucherProduct>>),
}

/// Family-level refusal detail raised where no live member error exists (`PC-03`, `PC-07`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimVerifierRefusalDetail {
    /// Call member map held no entry for the error's `member_id`.
    UnselectedIdentifier,
    /// Received or requested form fell outside what the declaration or plan params accept in `slot`.
    ReceiptFormRefusal {
        /// Closed declaration set slot whose form acceptance check failed.
        slot: ClaimVerifierDeclarationSetSlot,
    },
    /// Named cross-slot invariant did not hold (`PC-03`, `PC-07`, `X33`).
    SlotRelationRefusal {
        /// Closed cross-slot invariant that failed.
        relation: ClaimVerifierSlotRelation,
    },
    /// Family-level [`ClaimVerifierDeclarationError`] carried unchanged.
    Declaration(ClaimVerifierDeclarationError),
    /// Family-level [`IntentAndVoucherFormsError`] carried unchanged.
    VoucherForms(IntentAndVoucherFormsError),
}

/// Move-only constructor parameters for [`ClaimVerifierError::value_refusal`] (`PC-04`, `PC-06`, `XA-04`, `XA-11`).
#[derive(Debug)]
pub struct ClaimVerifierMemberValueRefusalConstructorParams {
    /// Closed family member identifier that observed the refusal.
    pub member_id: ClaimVerifierIdentifier,
    /// Move-only per-operation recovery payload carrying any unconsumed single-use input.
    pub unconsumed: ClaimVerifierUnconsumedInput,
    /// Concrete-independent protocol-domain refusal category paired with `source`.
    pub category: ClaimVerifierMemberRefusalCategory,
    /// Uniquely owned opaque thread-safe member error source carried unchanged.
    pub source: Box<dyn Error + Send + Sync + 'static>,
}

/// Move-only constructor parameters strictly for [`ClaimVerifierError::pre_effect_failure`] (`PC-06`, `XA-11`).
#[derive(Debug)]
pub struct ClaimVerifierMemberErrorConstructorParams {
    /// Closed family member identifier that failed.
    pub member_id: ClaimVerifierIdentifier,
    /// Move-only per-operation recovery payload carrying any unconsumed single-use input.
    pub unconsumed: ClaimVerifierUnconsumedInput,
    /// Uniquely owned opaque thread-safe member error source carried unchanged.
    pub source: Box<dyn Error + Send + Sync + 'static>,
}

/// Move-only constructor parameters for family-level [`ClaimVerifierError`] refusals (`PC-06`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ClaimVerifierRefusalConstructorParams {
    /// Closed family member identifier associated with the refusal.
    pub member_id: ClaimVerifierIdentifier,
    /// Move-only per-operation recovery payload carrying any unconsumed single-use input.
    pub unconsumed: ClaimVerifierUnconsumedInput,
    /// Closed family-level refusal detail where no live member error exists.
    pub detail: ClaimVerifierRefusalDetail,
}

/// Closed internal failure cause stored inside [`ClaimVerifierErrorInner`].
#[derive(Debug)]
pub(super) enum ClaimVerifierErrorCause {
    /// Member-observed value refusal carrying the concrete-independent refusal category and opaque member error source.
    MemberValueRefusal {
        /// Closed protocol-domain refusal category classifying the member refusal.
        category: ClaimVerifierMemberRefusalCategory,
        /// Uniquely owned opaque thread-safe member error source.
        source: Box<dyn Error + Send + Sync + 'static>,
    },
    /// Member-observed pre-effect failure carrying the member's opaque error source.
    MemberPreEffectFailure(Box<dyn Error + Send + Sync + 'static>),
    /// Family-level refusal detail with no live member error.
    FamilyRefusal(ClaimVerifierRefusalDetail),
}

/// Boxed internal representation keeping [`ClaimVerifierError`] pointer-sized across `Result` boundaries.
#[derive(Debug)]
pub(super) struct ClaimVerifierErrorInner {
    /// Failing family member identifier.
    pub(super) member_id: ClaimVerifierIdentifier,
    /// Per-operation move-only unconsumed recovery payload.
    pub(super) unconsumed: ClaimVerifierUnconsumedInput,
    /// Closed cause determining disposition, error source, and safe recovery action.
    pub(super) cause: ClaimVerifierErrorCause,
}

/// Move-only thread-safe concrete-independent family error for `claim-verifier-port` (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-04`, `XA-11`, `X33`).
///
/// Uniquely owns its boxed internal state (never reference-shared via `Arc` or `Rc`),
/// projects disposition and safe recovery action directly from cause and unconsumed input,
/// and returns unconsumed single-use products by move via [`Self::into_unconsumed`].
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-06@v2, PC-07, XA-04@v2, X33, BRANCH-FAMILY-REFUSAL, BRANCH-DISPOSITION-PROJECTION, BRANCH-OPERATION-PROJECTION, BRANCH-MEMBER-REFUSAL-CATEGORY, BRANCH-RECOVERY-REQUEST-NEW-VOUCHER@v2, BRANCH-INTO-UNCONSUMED, BRANCH-ERROR-DISPLAY@v2, BRANCH-ERROR-SOURCE-NONE
/// // Contract: family_refusal on SlotRelationRefusal(ExplicitNonceDeduplication) yields ValueRefusal, None member_refusal_category, RequestNewVoucher, secret-free Display, None source, and recovers the unconsumed voucher by move.
/// // Arrange: a ClaimVoucherProduct wrapped in VoucherVerification(Some) and SlotRelationRefusal(ExplicitNonceDeduplication).
/// // Act: construct ClaimVerifierError::family_refusal, inspect accessors and Display, then consume via into_unconsumed.
/// // Assert: disposition is ValueRefusal, operation is VerifyVoucher, member_refusal_category is None, recovery_action is RequestNewVoucher, source is None, Display names the relation and recovery action, and into_unconsumed returns Some(voucher).
/// use std::error::Error;
/// use claim_verifier_port::declaration::{
///     ClaimVerifierIdentifier, ClaimVerifierOperationKind, ClaimVerifierSlotRelation,
/// };
/// use claim_verifier_port::error::{
///     ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierRecoveryAction,
///     ClaimVerifierRefusalConstructorParams, ClaimVerifierRefusalDetail,
///     ClaimVerifierUnconsumedInput,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     ClaimVoucherConstructorParamsOverrides, build_claim_voucher_product,
/// };
///
/// // Arrange
/// let voucher = build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides::default());
/// let expected_form = voucher.form_descriptor();
/// let params = ClaimVerifierRefusalConstructorParams {
///     member_id: ClaimVerifierIdentifier::Attestor,
///     unconsumed: ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(voucher))),
///     detail: ClaimVerifierRefusalDetail::SlotRelationRefusal {
///         relation: ClaimVerifierSlotRelation::ExplicitNonceDeduplication,
///     },
/// };
///
/// // Act
/// let error = ClaimVerifierError::family_refusal(params);
/// let rendered = error.to_string();
/// let disposition = error.disposition();
/// let operation = error.operation_kind();
/// let category = error.member_refusal_category();
/// let recovery = error.recovery_action();
/// let has_source = error.source().is_some();
/// let unconsumed = error.into_unconsumed();
///
/// // Assert
/// assert_eq!(disposition, ClaimVerifierDisposition::ValueRefusal);
/// assert_eq!(operation, ClaimVerifierOperationKind::VerifyVoucher);
/// assert_eq!(category, None);
/// assert_eq!(recovery, ClaimVerifierRecoveryAction::RequestNewVoucher);
/// assert!(!has_source);
/// assert!(rendered.contains("explicit_nonce_deduplication"));
/// assert!(rendered.contains("request_new_voucher"));
/// assert!(matches!(
///     unconsumed,
///     ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered))
///         if recovered.form_descriptor() == expected_form
/// ));
/// ```
///
/// ```
/// // Covers: PC-04@v2, PC-06@v2, XA-04@v2, XA-11@v2, BRANCH-MEMBER-VALUE-REFUSAL@v2, BRANCH-MEMBER-REFUSAL-CATEGORY, BRANCH-CAUSE-MEMBER, BRANCH-RECOVERY-CORRECT-REQUEST@v2, BRANCH-INTO-UNCONSUMED, BRANCH-ERROR-DISPLAY@v2, BRANCH-ERROR-SOURCE-MEMBER
/// // Contract: value_refusal carrying RequestRefused and an unconsumed SingleUseWrapper yields ValueRefusal, Some(RequestRefused), CorrectRequest, secret-free Display naming the category without member text, downcastable member_source and Error::source, and by-value proof recovery.
/// // Arrange: a SingleUseWrapper proof payload, ClaimVerifierMemberRefusalCategory::RequestRefused, and a typed Send + Sync member error.
/// // Act: construct ClaimVerifierError::value_refusal, inspect accessors and Display, downcast member_source and Error::source, and extract into_unconsumed.
/// // Assert: disposition is ValueRefusal, operation is RequestVoucher, member_refusal_category is Some(RequestRefused), recovery_action is CorrectRequest, refusal_detail is None, Display contains cause=member_value_refusal(category=request_refused) and omits member error text, member_source and Error::source downcast to the typed error, and into_unconsumed returns Some(proof).
/// use std::error::Error;
/// use std::fmt;
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
/// };
/// use claim_verifier_port::declaration::{ClaimVerifierIdentifier, ClaimVerifierOperationKind};
/// use claim_verifier_port::error::{
///     ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberRefusalCategory,
///     ClaimVerifierMemberValueRefusalConstructorParams, ClaimVerifierRecoveryAction,
///     ClaimVerifierUnconsumedInput,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ExampleRefusalError(u16);
/// impl fmt::Display for ExampleRefusalError {
///     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
///         write!(f, "private member refusal {}", self.0)
///     }
/// }
/// impl std::error::Error for ExampleRefusalError {}
///
/// // Arrange
/// let proof = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
/// let expected_form = proof.form_descriptor();
/// let params = ClaimVerifierMemberValueRefusalConstructorParams {
///     member_id: ClaimVerifierIdentifier::Attestor,
///     unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(proof)),
///     category: ClaimVerifierMemberRefusalCategory::RequestRefused,
///     source: Box::new(ExampleRefusalError(422)),
/// };
///
/// // Act
/// let error = ClaimVerifierError::value_refusal(params);
/// let rendered = error.to_string();
/// let member_downcast = error
///     .member_source()
///     .and_then(|src| src.downcast_ref::<ExampleRefusalError>());
/// let source_downcast = error
///     .source()
///     .and_then(|src| src.downcast_ref::<ExampleRefusalError>());
/// let has_detail = error.refusal_detail().is_some();
/// let disposition = error.disposition();
/// let operation = error.operation_kind();
/// let category = error.member_refusal_category();
/// let recovery = error.recovery_action();
///
/// // Assert
/// assert_eq!(disposition, ClaimVerifierDisposition::ValueRefusal);
/// assert_eq!(operation, ClaimVerifierOperationKind::RequestVoucher);
/// assert_eq!(category, Some(ClaimVerifierMemberRefusalCategory::RequestRefused));
/// assert_eq!(recovery, ClaimVerifierRecoveryAction::CorrectRequest);
/// assert!(!has_detail);
/// assert!(rendered.contains("cause=member_value_refusal(category=request_refused)"));
/// assert!(rendered.contains("recovery_action=correct_request"));
/// assert!(!rendered.contains("private member refusal"));
/// assert_eq!(member_downcast, Some(&ExampleRefusalError(422)));
/// assert_eq!(source_downcast, Some(&ExampleRefusalError(422)));
/// assert!(matches!(
///     error.into_unconsumed(),
///     ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered))
///         if recovered.form_descriptor() == expected_form
/// ));
/// ```
///
/// ```
/// // Covers: PC-04@v2, PC-06@v2, XA-04@v2, XA-11@v2, BRANCH-MEMBER-PRE-EFFECT-FAILURE, BRANCH-MEMBER-REFUSAL-CATEGORY, BRANCH-CAUSE-MEMBER, BRANCH-RECOVERY-RESTORE-AND-RESUBMIT@v2, BRANCH-INTO-UNCONSUMED, BRANCH-ERROR-SOURCE-MEMBER
/// // Contract: pre_effect_failure carrying an unconsumed SingleUseWrapper yields PreEffectFailure, RequestVoucher, None member_refusal_category, RestoreVerifierAndResubmit, None refusal_detail, downcastable member_source and Error::source, and by-value proof recovery.
/// // Arrange: a SingleUseWrapper proof payload and a typed Send + Sync member error.
/// // Act: construct ClaimVerifierError::pre_effect_failure, inspect accessors, downcast member_source and Error::source, and extract into_unconsumed.
/// // Assert: disposition is PreEffectFailure, operation is RequestVoucher, member_refusal_category is None, recovery is RestoreVerifierAndResubmit, refusal_detail is None, member_source and Error::source downcast to the typed error, and into_unconsumed returns Some(proof).
/// use std::error::Error;
/// use std::fmt;
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
/// };
/// use claim_verifier_port::declaration::{ClaimVerifierIdentifier, ClaimVerifierOperationKind};
/// use claim_verifier_port::error::{
///     ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierMemberErrorConstructorParams,
///     ClaimVerifierRecoveryAction, ClaimVerifierUnconsumedInput,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct ExampleMemberError(u16);
/// impl fmt::Display for ExampleMemberError {
///     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
///         write!(f, "example member error {}", self.0)
///     }
/// }
/// impl std::error::Error for ExampleMemberError {}
///
/// // Arrange
/// let proof = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
/// let expected_form = proof.form_descriptor();
/// let params = ClaimVerifierMemberErrorConstructorParams {
///     member_id: ClaimVerifierIdentifier::Attestor,
///     unconsumed: ClaimVerifierUnconsumedInput::VoucherRequest(Some(proof)),
///     source: Box::new(ExampleMemberError(503)),
/// };
///
/// // Act
/// let error = ClaimVerifierError::pre_effect_failure(params);
/// let member_downcast = error
///     .member_source()
///     .and_then(|src| src.downcast_ref::<ExampleMemberError>());
/// let source_downcast = error
///     .source()
///     .and_then(|src| src.downcast_ref::<ExampleMemberError>());
/// let has_detail = error.refusal_detail().is_some();
/// let disposition = error.disposition();
/// let operation = error.operation_kind();
/// let category = error.member_refusal_category();
/// let recovery = error.recovery_action();
///
/// // Assert
/// assert_eq!(disposition, ClaimVerifierDisposition::PreEffectFailure);
/// assert_eq!(operation, ClaimVerifierOperationKind::RequestVoucher);
/// assert_eq!(category, None);
/// assert_eq!(recovery, ClaimVerifierRecoveryAction::RestoreVerifierAndResubmit);
/// assert!(!has_detail);
/// assert_eq!(member_downcast, Some(&ExampleMemberError(503)));
/// assert_eq!(source_downcast, Some(&ExampleMemberError(503)));
/// assert!(matches!(
///     error.into_unconsumed(),
///     ClaimVerifierUnconsumedInput::VoucherRequest(Some(recovered))
///         if recovered.form_descriptor() == expected_form
/// ));
/// ```
pub struct ClaimVerifierError {
    /// Uniquely owned boxed state keeping `Result<_, ClaimVerifierError>` pointer-sized.
    pub(super) inner: Box<ClaimVerifierErrorInner>,
}
