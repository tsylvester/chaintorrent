//! Closed refusal details, opaque member-source alias, constructor parameter structs, infallible typed-state sums, construction errors, and thread-safe [`SubmissionError`] for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::intent_and_voucher_forms::{IntentActionKind, SignedIntentProduct};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionPaymentClassForm, SubmissionSlotIdentifier,
};

use super::interface_identifiers::{
    AmbiguousInFlightRecoveryAction, NonIntentCounterReplayMode, NonzeroPaidPaymentClassForm,
    PreEffectRecoveryAction, PreEffectSubmissionDisposition, SettledPostEffectRecoveryAction,
    SponsoredSubmissionFundingMode, SubmissionDisposition, SubmissionErrorDomain,
    SubmissionRecoveryAction, UnselectedIdentifierAttribution, UnsponsorableIntentAction,
    ValueRefusalRecoveryAction,
};

/// Uniquely owned opaque adapter or concrete error carried unchanged inside [`SubmissionError`].
pub type OpaqueSubmissionMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Closed concrete-independent family-level refusal detail carried by [`SubmissionError`] when no live member error exists (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-04`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-REFUSAL-DETAIL-DISPOSITION-MATRIX, BRANCH-REFUSAL-DETAIL-RECOVERY-ACTION, BRANCH-REFUSAL-DETAIL-PAYMENT-ASSET-FORM
/// // Contract: SubmissionRefusalDetail maps RO-02 nonzero paid refusals to FundSelfFundedRoute with PaymentAssetIdFormDescriptor, RO-01/LC07 budget refusals to QueueUntilSponsorshipReturns, and LC-13/X33 replay and XA-11 TLS refusals to CorrectInputAndRetry while admitting only pre-effect dispositions.
/// // Arrange: NonzeroPaidSponsorshipRefused, SponsorshipBudgetOrQuotaRefused, ReplayPolicyRefused, and TlsProfileRefused.
/// // Act: query admits_disposition, recovery_action, and required_payment_asset_form across all four details.
/// // Assert: ValueRefusal is admitted, SettledPostEffectFailure is refused, recovery actions match policy, and payment asset form projects Caip19Native solely for NonzeroPaidSponsorshipRefused.
/// use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
/// use protocol_products::key_commitment::{
///     ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
/// };
/// use submission_port::declaration::{SubmissionFundingMode, SubmissionPaymentClassForm};
/// use submission_port::error::{
///     SubmissionDisposition, SubmissionRecoveryAction, SubmissionRefusalDetail,
/// };
///
/// // Arrange
/// let details = [
///     SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
///         funding_mode: SubmissionFundingMode::Sponsored,
///         payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     },
///     SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
///         funding_mode: SubmissionFundingMode::Sponsored,
///     },
///     SubmissionRefusalDetail::ReplayPolicyRefused {
///         replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
///     },
///     SubmissionRefusalDetail::TlsProfileRefused {
///         form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     },
/// ];
///
/// // Act
/// let admits_value: Vec<bool> = details
///     .iter()
///     .map(|detail| detail.admits_disposition(SubmissionDisposition::ValueRefusal))
///     .collect();
/// let admits_settled: Vec<bool> = details
///     .iter()
///     .map(|detail| detail.admits_disposition(SubmissionDisposition::SettledPostEffectFailure))
///     .collect();
/// let actions: Vec<SubmissionRecoveryAction> = details
///     .iter()
///     .map(SubmissionRefusalDetail::recovery_action)
///     .collect();
/// let assets: Vec<Option<PaymentAssetIdFormDescriptor>> = details
///     .iter()
///     .map(SubmissionRefusalDetail::required_payment_asset_form)
///     .collect();
///
/// // Assert
/// assert_eq!(admits_value, vec![true, true, true, true]);
/// assert_eq!(admits_settled, vec![false, false, false, false]);
/// assert_eq!(
///     actions,
///     vec![
///         SubmissionRecoveryAction::FundSelfFundedRoute,
///         SubmissionRecoveryAction::QueueUntilSponsorshipReturns,
///         SubmissionRecoveryAction::CorrectInputAndRetry,
///         SubmissionRecoveryAction::CorrectInputAndRetry,
///     ]
/// );
/// assert_eq!(
///     assets,
///     vec![
///         Some(PaymentAssetIdFormDescriptor::Caip19Native),
///         None,
///         None,
///         None,
///     ]
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionRefusalDetail {
    /// Input slot form descriptor or receipt validation refused ahead of custody (`X33`).
    ReceiptFormRefusal {
        /// Closed submission call input slot that failed receipt or form validation.
        slot: SubmissionSlotIdentifier,
    },
    /// Selected route identifier was absent from the bound call dependencies or active plan.
    UnselectedIdentifier {
        /// Unselected submission route identifier.
        identifier: SubmissionIdentifier,
    },
    /// Narrowed data-only external-service settlement observation replayed on a settled-failure idempotency record.
    ReplayedFailure {
        /// Boxed strictly data-only [`ObservedSettlementOutcome`] carrying zero stored error objects.
        outcome: Box<ObservedSettlementOutcome>,
    },
    /// Another active lease holder currently owns the stage idempotency key.
    LiveLeaseConflict,
    /// Retry reused an existing idempotency key with a different payload fingerprint.
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once and erased from durable custody.
    AlreadyClaimedSingleUseOutput,
    /// Nonzero paid intent was presented to a sponsored route instead of direct `self_funded` routing (`RO-02`).
    NonzeroPaidSponsorshipRefused {
        /// Sponsored funding mode that refused the nonzero paid intent.
        funding_mode: SubmissionFundingMode,
        /// Nonzero paid payment class requiring direct `self_funded` routing.
        payment_class: SubmissionPaymentClassForm,
    },
    /// Paid-escrow `IntentActionKind::Lock` was presented on a free-path sponsored route (`RO-02`, `LC07`).
    UnsponsorableActionRefused {
        /// Unsponsorable intent action kind (`IntentActionKind::Lock`).
        action_kind: IntentActionKind,
    },
    /// Sponsored route refused submission because sponsorship budget or quota was exhausted or denied (`RO-01`, `LC07`).
    SponsorshipBudgetOrQuotaRefused {
        /// Sponsored funding mode whose budget or quota refused subsidy.
        funding_mode: SubmissionFundingMode,
    },
    /// Explicit monotonic `IntentNonce` replay policy refused a non-`IntentCounter` replay mode (`X33`, `LC-13`).
    ReplayPolicyRefused {
        /// Non-`IntentCounter` replay keying mode refused by policy.
        replay_mode: ReplayKeyingModeIdentifier,
    },
    /// `0-RTT`-rejecting `XA-11` TLS 1.3 profile policy refused the presented profile form descriptor.
    TlsProfileRefused {
        /// Refused [`TlsProfileDescriptorFormDescriptor`].
        form_descriptor: TlsProfileDescriptorFormDescriptor,
    },
    /// Upstream [`SubmissionDeclarationError`] surfaced intact on declaration, plan, or product validation refusal.
    DeclarationValidation(Box<SubmissionDeclarationError>),
}

/// Compile-time narrowed pre-effect / value-refusal subset of [`SubmissionRefusalDetail`] whose policy invariants hold by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreEffectSubmissionRefusalDetail {
    /// Narrowed [`SubmissionRefusalDetail::ReceiptFormRefusal`].
    ReceiptFormRefusal {
        /// Closed submission call input slot that failed receipt or form validation.
        slot: SubmissionSlotIdentifier,
    },
    /// Narrowed [`SubmissionRefusalDetail::KeyPayloadMismatch`].
    KeyPayloadMismatch,
    /// Narrowed [`SubmissionRefusalDetail::TlsProfileRefused`].
    TlsProfileRefused {
        /// Refused [`TlsProfileDescriptorFormDescriptor`].
        form_descriptor: TlsProfileDescriptorFormDescriptor,
    },
    /// Narrowed [`SubmissionRefusalDetail::DeclarationValidation`].
    DeclarationValidation(Box<SubmissionDeclarationError>),
    /// Narrowed [`SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused`] guaranteeing sponsored mode and nonzero paid class.
    NonzeroPaidSponsorshipRefused {
        /// Compile-time sponsored funding mode.
        funding_mode: SponsoredSubmissionFundingMode,
        /// Compile-time nonzero paid payment class.
        payment_class: NonzeroPaidPaymentClassForm,
    },
    /// Narrowed [`SubmissionRefusalDetail::UnsponsorableActionRefused`] guaranteeing unsponsorable `Lock` action.
    UnsponsorableActionRefused {
        /// Compile-time unsponsorable action (`Lock`).
        action_kind: UnsponsorableIntentAction,
    },
    /// Narrowed [`SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused`] guaranteeing sponsored funding mode.
    SponsorshipBudgetOrQuotaRefused {
        /// Compile-time sponsored funding mode.
        funding_mode: SponsoredSubmissionFundingMode,
    },
    /// Narrowed [`SubmissionRefusalDetail::ReplayPolicyRefused`] guaranteeing non-`IntentCounter` replay mode.
    ReplayPolicyRefused {
        /// Compile-time non-`IntentCounter` replay mode.
        replay_mode: NonIntentCounterReplayMode,
    },
}

/// Boundary fallible constructor parameters for [`SubmissionError::from_member_source`].
pub struct SubmissionMemberErrorParams {
    /// Concrete-independent failure disposition.
    pub disposition: SubmissionDisposition,
    /// Selected submission route identifier whose member produced `member_source`.
    pub identifier: SubmissionIdentifier,
    /// Actionable `XA-04` recovery classification admitted by `disposition`.
    pub recovery_action: SubmissionRecoveryAction,
    /// Uniquely owned opaque adapter or concrete error source.
    pub member_source: OpaqueSubmissionMemberError,
    /// Optional move-only unconsumed [`SignedIntentProduct`] permitted solely on `ValueRefusal` and `PreEffectFailure`.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Boundary fallible constructor parameters for [`SubmissionError::from_refusal_detail`].
pub struct SubmissionRefusalErrorParams {
    /// Concrete-independent failure disposition admitted by `refusal_detail`.
    pub disposition: SubmissionDisposition,
    /// Optional attributed submission route identifier.
    pub identifier: Option<SubmissionIdentifier>,
    /// Closed family-level refusal detail.
    pub refusal_detail: SubmissionRefusalDetail,
    /// Optional move-only unconsumed [`SignedIntentProduct`] permitted solely on `ValueRefusal` and `PreEffectFailure`.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Move-only compile-time typed-state outcome arm for [`TypedSubmissionMemberErrorParams`] with zero illegal states representable.
pub enum SubmissionMemberErrorOutcome {
    /// Member-originated `ValueRefusal` with admitted recovery action and optional unconsumed single-use signed intent.
    ValueRefusal {
        /// Narrowed `ValueRefusal` recovery action.
        recovery_action: ValueRefusalRecoveryAction,
        /// Optional move-only unconsumed [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Member-originated `PreEffectFailure` with admitted recovery action and optional unconsumed single-use signed intent.
    PreEffectFailure {
        /// Narrowed `PreEffectFailure` recovery action.
        recovery_action: PreEffectRecoveryAction,
        /// Optional move-only unconsumed [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Member-originated `SettledPostEffectFailure` carrying zero unconsumed single-use signed intent.
    SettledPostEffectFailure {
        /// Narrowed `SettledPostEffectFailure` recovery action.
        recovery_action: SettledPostEffectRecoveryAction,
    },
    /// Member-originated `AmbiguousInFlightFailure` carrying zero unconsumed single-use signed intent.
    AmbiguousInFlightFailure {
        /// Narrowed `AmbiguousInFlightFailure` recovery action.
        recovery_action: AmbiguousInFlightRecoveryAction,
    },
}

/// Infallible typed-state constructor parameters for [`SubmissionError::from_typed_member_source`].
pub struct TypedSubmissionMemberErrorParams {
    /// Selected submission route identifier whose member produced `member_source`.
    pub identifier: SubmissionIdentifier,
    /// Uniquely owned opaque adapter or concrete error source.
    pub member_source: OpaqueSubmissionMemberError,
    /// Typed-state disposition, narrowed recovery action, and pre-effect single-use recovery payload.
    pub outcome: SubmissionMemberErrorOutcome,
}

/// Move-only compile-time typed-state family refusal sum for [`TypedSubmissionRefusalErrorParams`] with zero illegal states representable.
pub enum TypedSubmissionRefusal {
    /// Pre-effect or value refusal over any policy-valid [`PreEffectSubmissionRefusalDetail`].
    PreEffect {
        /// Narrowed pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: PreEffectSubmissionDisposition,
        /// Optional attributed route identifier.
        identifier: Option<SubmissionIdentifier>,
        /// Policy-valid pre-effect refusal detail.
        detail: PreEffectSubmissionRefusalDetail,
        /// Optional move-only unconsumed [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Pre-effect or value refusal for an unselected route identifier with compile-time non-contradictory attribution.
    UnselectedIdentifier {
        /// Narrowed pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: PreEffectSubmissionDisposition,
        /// Unselected submission route identifier.
        identifier: SubmissionIdentifier,
        /// Outer route attribution rule (`Unattributed` or `Matched`).
        attribution: UnselectedIdentifierAttribution,
        /// Optional move-only unconsumed [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Pre-effect `LiveLeaseConflict` permitting optional single-use intent recovery.
    PreEffectLiveLeaseConflict {
        /// Optional attributed route identifier.
        identifier: Option<SubmissionIdentifier>,
        /// Optional move-only unconsumed [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Ambiguous in-flight `LiveLeaseConflict` carrying zero unconsumed single-use intent.
    AmbiguousLiveLeaseConflict {
        /// Optional attributed route identifier.
        identifier: Option<SubmissionIdentifier>,
    },
    /// Settled post-effect `ReplayedFailure` carrying narrowed data-only [`ObservedSettlementOutcome`] and zero single-use intent.
    ReplayedFailure {
        /// Optional attributed route identifier.
        identifier: Option<SubmissionIdentifier>,
        /// Boxed strictly data-only [`ObservedSettlementOutcome`].
        outcome: Box<ObservedSettlementOutcome>,
    },
    /// Settled post-effect `AlreadyClaimedSingleUseOutput` carrying zero unconsumed single-use intent.
    AlreadyClaimedSingleUseOutput {
        /// Optional attributed route identifier.
        identifier: Option<SubmissionIdentifier>,
    },
}

/// Infallible typed-state constructor parameters for [`SubmissionError::from_typed_refusal`].
pub struct TypedSubmissionRefusalErrorParams {
    /// Valid-by-construction typed family refusal payload.
    pub refusal: TypedSubmissionRefusal,
}

/// Move-only consuming split returned by [`SubmissionError::into_recovery_split`] separating the diagnostic error from any recovered [`SignedIntentProduct`].
pub struct SubmissionErrorRecoverySplit {
    /// Preserved [`SubmissionError`] with `unconsumed_signed_intent` cleared to `None`.
    pub error_without_input: SubmissionError,
    /// Moved unconsumed single-use [`SignedIntentProduct`] if one was held prior to splitting.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Secret-free closed validation reason explaining why boundary admission or [`SubmissionError`] construction was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionErrorConstructionReason {
    /// Boundary string did not match any closed variant in `domain`.
    UnknownIdentifierName {
        /// Closed domain whose spelling table refused the input.
        domain: SubmissionErrorDomain,
        /// Unrecognized boundary string.
        unrecognized_name: String,
    },
    /// Caller attached an unconsumed move-only [`SignedIntentProduct`] to a settled or ambiguous disposition.
    SingleUseInputDisallowedForDisposition {
        /// Disallowed settled or ambiguous disposition.
        disposition: SubmissionDisposition,
    },
    /// Caller paired a [`SubmissionRefusalDetail`] with a [`SubmissionDisposition`] it does not admit.
    RefusalDetailDispositionMismatch {
        /// Boxed family-level refusal detail that refused `disposition`.
        detail: Box<SubmissionRefusalDetail>,
        /// Disallowed disposition.
        disposition: SubmissionDisposition,
    },
    /// Caller paired a [`SubmissionRecoveryAction`] with a [`SubmissionDisposition`] it does not admit.
    RecoveryActionDispositionMismatch {
        /// Recovery action incompatible with `disposition`.
        recovery_action: SubmissionRecoveryAction,
        /// Disallowed disposition.
        disposition: SubmissionDisposition,
    },
    /// Outer attributed identifier disagreed with [`SubmissionRefusalDetail::UnselectedIdentifier`].
    UnselectedIdentifierContextMismatch {
        /// Identifier declared inside `SubmissionRefusalDetail::UnselectedIdentifier`.
        expected_identifier: SubmissionIdentifier,
        /// Conflicting outer `identifier` context supplied by caller.
        actual_identifier: SubmissionIdentifier,
    },
    /// `NonzeroPaidSponsorshipRefused` carried a zero-priced payment class or `SelfFunded` funding mode (`RO-02`).
    NonzeroPaidRefusalPolicyInvalid {
        /// Supplied funding mode.
        funding_mode: SubmissionFundingMode,
        /// Supplied payment class form.
        payment_class: SubmissionPaymentClassForm,
    },
    /// `UnsponsorableActionRefused` carried a free-path sponsorable [`IntentActionKind`] (`RO-02`, `LC07`).
    UnsponsorableActionIsSponsorable {
        /// Sponsorable action kind erroneously passed as unsponsorable.
        action_kind: IntentActionKind,
    },
    /// `SponsorshipBudgetOrQuotaRefused` carried a non-sponsored [`SubmissionFundingMode`] (`RO-01`, `LC07`).
    SponsorshipBudgetRefusalRequiresSponsoredMode {
        /// Non-sponsored funding mode supplied to budget/quota refusal.
        funding_mode: SubmissionFundingMode,
    },
    /// `ReplayPolicyRefused` carried admitted [`ReplayKeyingModeIdentifier::IntentCounter`] (`X33`, `LC-13`).
    ReplayPolicyRefusalDisallowsIntentCounter {
        /// Admitted `IntentCounter` replay mode erroneously passed as refused.
        replay_mode: ReplayKeyingModeIdentifier,
    },
}

/// Move-only construction error preserving any caller-supplied unconsumed [`SignedIntentProduct`] when [`SubmissionError`] boundary validation fails.
pub struct SubmissionErrorConstructionError {
    pub(super) reason: SubmissionErrorConstructionReason,
    pub(super) unconsumed_signed_intent: Option<Box<SignedIntentProduct>>,
}

/// Two-arm boundary construction return type for [`SubmissionError::from_member_source`] and [`SubmissionError::from_refusal_detail`].
pub type SubmissionErrorTryNewReturn = Result<SubmissionError, SubmissionErrorConstructionError>;

pub(super) enum SubmissionErrorCause {
    MemberSource(OpaqueSubmissionMemberError),
    RefusalDetail(SubmissionRefusalDetail),
}

/// Concrete-independent, move-only, thread-safe (`Send + Sync + 'static`) submission-family error returning any unconsumed single-use [`SignedIntentProduct`] on pre-effect refusal (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-04`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, RO-02, XA-04, X33, BRANCH-TYPED-REFUSAL-PRE-EFFECT-AND-UNSELECTED, BRANCH-SINGLE-USE-FORM-INSPECTION, BRANCH-SINGLE-USE-RECOVERY-EXTRACTION
/// // Contract: SubmissionError::from_typed_refusal constructs a pre-effect RO-02 refusal infallibly, inspects its SignedIntentFormDescriptor without consuming, and moves the intact SignedIntentProduct out via into_recovery_split.
/// // Arrange: a valid EvmEip712 SignedIntentProduct and TypedSubmissionRefusal::PreEffect for NonzeroPaidSponsorshipRefused.
/// // Act: construct SubmissionError via from_typed_refusal, inspect its single-use form, and split via into_recovery_split.
/// // Assert: disposition is ValueRefusal, recovery_action is FundSelfFundedRoute, single-use form matches signed_intent_single_use_form_descriptor, and split clears the error while returning the SignedIntentProduct.
/// use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
/// use protocol_products::intent_and_voucher_forms::{
///     EIP712_HASH_BYTES, EvmSignedIntentView, IntentActionKind, IntentNonce,
///     IntentNonceConstructorParams, MAX_SECP256K1_SIGNATURE_BYTES, SignedIntentConstructorParams,
///     SignedIntentFormDescriptor, SignedIntentProduct, SignedIntentView,
/// };
/// use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
/// use submission_port::declaration::{
///     SubmissionIdentifier, signed_intent_single_use_form_descriptor,
/// };
/// use submission_port::error::{
///     NonzeroPaidPaymentClassForm, PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
///     SponsoredSubmissionFundingMode, SubmissionDisposition, SubmissionError,
///     SubmissionRecoveryAction, TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams,
/// };
///
/// // Arrange
/// let intent_nonce = IntentNonce::try_new(IntentNonceConstructorParams {
///     replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     counter: 1,
/// })?;
/// let intent = SignedIntentProduct::try_new(SignedIntentConstructorParams {
///     form_descriptor: SignedIntentFormDescriptor::EvmEip712,
///     view: SignedIntentView::EvmEip712(EvmSignedIntentView {
///         chain_id: 8_453,
///         target_contract: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///         acting_identity: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///         action_kind: IntentActionKind::Lock,
///         intent_nonce,
///         expires_at_unix_seconds: 1_900_000_600,
///         eip712_domain_separator: [0x33_u8; EIP712_HASH_BYTES],
///         eip712_struct_hash: [0x44_u8; EIP712_HASH_BYTES],
///         call_payload: vec![0xAA, 0xBB],
///         signer_scheme: SignatureSchemeId::Secp256k1,
///         signer_key_commitment: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         signature_bytes: vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES],
///     }),
/// })?;
///
/// // Act
/// let err = SubmissionError::from_typed_refusal(TypedSubmissionRefusalErrorParams {
///     refusal: TypedSubmissionRefusal::PreEffect {
///         disposition: PreEffectSubmissionDisposition::ValueRefusal,
///         identifier: Some(SubmissionIdentifier::Paymaster),
///         detail: PreEffectSubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
///             funding_mode: SponsoredSubmissionFundingMode::Sponsored,
///             payment_class: NonzeroPaidPaymentClassForm::Native,
///         },
///         unconsumed_signed_intent: Some(intent),
///     },
/// });
/// let single_use_form = err.unconsumed_single_use_form();
/// let split = err.into_recovery_split();
///
/// // Assert
/// assert_eq!(
///     split.error_without_input.disposition(),
///     SubmissionDisposition::ValueRefusal
/// );
/// assert_eq!(
///     split.error_without_input.recovery_action(),
///     SubmissionRecoveryAction::FundSelfFundedRoute
/// );
/// assert_eq!(
///     single_use_form,
///     Some(signed_intent_single_use_form_descriptor(
///         SignedIntentFormDescriptor::EvmEip712
///     ))
/// );
/// assert!(!split.error_without_input.has_unconsumed_signed_intent());
/// assert_eq!(
///     split.unconsumed_signed_intent.map(|i| i.form_descriptor()),
///     Some(SignedIntentFormDescriptor::EvmEip712)
/// );
/// # Ok::<(), protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError>(())
/// ```
pub struct SubmissionError {
    pub(super) disposition: SubmissionDisposition,
    pub(super) identifier: Option<SubmissionIdentifier>,
    pub(super) cause: SubmissionErrorCause,
    pub(super) recovery_action: SubmissionRecoveryAction,
    pub(super) unconsumed_signed_intent: Option<Box<SignedIntentProduct>>,
}
