//! Public closed-set identifiers, member-error causes, compile-time narrowed outcomes, constructor/lift parameter structs, recovery split, build errors, and thread-safe [`PaymasterSubmissionError`] for [`super`].

use chain_forms_port::error::ChainFormsError;
use chain_port::error::ChainError;
use clock_port::error::ClockError;
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentProduct,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use signature_port::error::SignatureError;
use submission_port::declaration::{
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPaymentClassForm,
};
use submission_port::error::{
    AmbiguousInFlightRecoveryAction, PreEffectRecoveryAction, SettledPostEffectRecoveryAction,
    SubmissionDisposition, SubmissionRecoveryAction, ValueRefusalRecoveryAction,
};

use crate::declaration::PaymasterDeclarationError;

/// Closed identifier typing unknown-spelling boundary refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterErrorDomain {
    /// Domain of [`PaymasterErrorDomain`] itself (`"domain"`).
    Domain,
    /// Domain of [`PaymasterFailureCategory`] (`"failure_category"`).
    FailureCategory,
    /// Domain of [`PaymasterWireFaultKind`] (`"wire_fault"`).
    WireFault,
    /// Domain of [`PaymasterSponsorshipPolicyFault`] (`"sponsorship_policy_fault"`).
    SponsorshipPolicyFault,
    /// Domain of [`PaymasterInnerFamily`] (`"inner_family"`).
    InnerFamily,
}

/// Two-arm boundary admission return type for [`PaymasterErrorDomain`].
pub type PaymasterErrorDomainAdmissionReturn =
    Result<PaymasterErrorDomain, PaymasterErrorBuildReason>;

/// Top-level failure category classifying [`PaymasterSubmissionErrorKind`] without inspecting opaque inner error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterFailureCategory {
    /// Static member-declaration validation refusal (`"declaration"`).
    Declaration,
    /// Paymaster sponsorship, funding, action, nonce, or namespace policy refusal (`"sponsorship_policy"`).
    SponsorshipPolicy,
    /// `0-RTT`-rejecting `XA-11` TLS 1.3 channel refusal (`"tls_channel"`).
    TlsChannel,
    /// Private HTTP/`rustls` wire transport or framing fault (`"wire_transport"`).
    WireTransport,
    /// Preserved failure from a declared inner family port (`"inner_family"`).
    InnerFamily,
}

/// Two-arm boundary admission return type for [`PaymasterFailureCategory`].
pub type PaymasterFailureCategoryAdmissionReturn =
    Result<PaymasterFailureCategory, PaymasterErrorBuildReason>;

/// Closed secret-free descriptor confining private HTTP and `rustls` transport, handshake, `0-RTT` (`XA-11`), framing, status, timeout, and broadcast-ambiguity faults.
///
/// # Examples
///
/// ```
/// // Covers: XA-11, BRANCH-PAYMASTER-ERROR-CLOSED-SET-ORDER, BRANCH-PAYMASTER-ERROR-IDENTIFIER-SPELLING-AND-DISPLAY, BRANCH-PAYMASTER-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-PAYMASTER-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: PaymasterWireFaultKind orders ALL canonically, round-trips canonical snake-case names, and refuses unrecognized boundary text fail-closed.
/// // Arrange: PaymasterWireFaultKind::ALL, PaymasterWireFaultKind::ZeroRttAttempted, and an unrecognized boundary spelling "http_200".
/// // Act: check strict ascending order of ALL, read name(), admit via try_from_name, and attempt admission of "http_200".
/// // Assert: ALL is strictly ascending, ZeroRttAttempted renders "zero_rtt_attempted" and round-trips, and "http_200" fails with UnknownIdentifierName under PaymasterErrorDomain::WireFault.
/// use adapter_submission_paymaster::error::{
///     PaymasterErrorBuildReason, PaymasterErrorDomain, PaymasterWireFaultKind,
/// };
///
/// // Arrange
/// let all = PaymasterWireFaultKind::ALL;
/// let fault = PaymasterWireFaultKind::ZeroRttAttempted;
///
/// // Act
/// let all_ordered = all.windows(2).all(|w| w[0] < w[1]);
/// let name = fault.name();
/// let admitted = PaymasterWireFaultKind::try_from_name(name);
/// let refused = PaymasterWireFaultKind::try_from_name("http_200");
///
/// // Assert
/// assert!(all_ordered);
/// assert_eq!(name, "zero_rtt_attempted");
/// assert_eq!(admitted, Ok(PaymasterWireFaultKind::ZeroRttAttempted));
/// assert_eq!(
///     refused,
///     Err(PaymasterErrorBuildReason::UnknownIdentifierName {
///         domain: PaymasterErrorDomain::WireFault,
///         unrecognized_name: "http_200".to_owned(),
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterWireFaultKind {
    /// Remote paymaster endpoint refused TCP connection (`"connection_refused"`).
    ConnectionRefused,
    /// TLS 1.3 handshake failed verification (`"tls_handshake_failed"`).
    TlsHandshakeFailed,
    /// Endpoint attempted `0-RTT` early data rejected under `XA-11` (`"zero_rtt_attempted"`).
    ZeroRttAttempted,
    /// Paymaster HTTP response exceeded the configured byte ceiling (`"response_exceeds_byte_limit"`).
    ResponseExceedsByteLimit,
    /// Paymaster wire response frame failed structural decoding (`"malformed_wire_frame"`).
    MalformedWireFrame,
    /// Paymaster endpoint returned a non-success HTTP status (`"http_status_rejected"`).
    HttpStatusRejected,
    /// Bounded paymaster HTTP request timed out prior to broadcast confirmation (`"request_timed_out"`).
    RequestTimedOut,
    /// Network or framing fault occurred after broadcast left settlement ambiguous (`"ambiguous_broadcast_outcome"`).
    AmbiguousBroadcastOutcome,
}

/// Two-arm boundary admission return type for [`PaymasterWireFaultKind`].
pub type PaymasterWireFaultKindAdmissionReturn =
    Result<PaymasterWireFaultKind, PaymasterErrorBuildReason>;

/// Closed sponsorship and replay policy refusal descriptor covering `RO-01`, `RO-02`, `LC07`, `LC-13`, and `X33`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterSponsorshipPolicyFault {
    /// Nonzero paid intent refused on sponsored free-path route (`RO-02`, `"nonzero_paid_intent"`).
    NonzeroPaidIntent,
    /// Paid-escrow `IntentActionKind::Lock` refused on sponsored free-path route (`RO-02`, `LC07`, `"unsponsorable_lock_action"`).
    UnsponsorableLockAction,
    /// Sponsorship liability budget exceeded (`RO-01`, `LC07`, `"sponsor_budget_exceeded"`).
    SponsorBudgetExceeded,
    /// Quota allowance exhausted or denied (`RO-01`, `LC07`, `"quota_allowance_exhausted"`).
    QuotaAllowanceExhausted,
    /// Sponsor signature failed verification (`LC-13`, `"sponsor_signature_invalid"`).
    SponsorSignatureInvalid,
    /// Explicit monotonic `IntentNonce` was already consumed (`X33`, `"intent_nonce_replayed"`).
    IntentNonceReplayed,
    /// Target `CAIP-2` chain namespace is not admitted by this paymaster instance (`"chain_namespace_unsupported"`).
    ChainNamespaceUnsupported,
}

/// Two-arm boundary admission return type for [`PaymasterSponsorshipPolicyFault`].
pub type PaymasterSponsorshipPolicyFaultAdmissionReturn =
    Result<PaymasterSponsorshipPolicyFault, PaymasterErrorBuildReason>;

/// Closed identifier naming which declared inner family port produced a preserved inner error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterInnerFamily {
    /// `clock-port` inner family (`"clock"`).
    Clock,
    /// `idempotency-store-port` inner family (`"idempotency_store"`).
    IdempotencyStore,
    /// `signature-port` inner family (`"signature"`).
    Signature,
    /// `chain-forms-port` inner family (`"chain_forms"`).
    ChainForms,
    /// `chain-port` inner family (`"chain"`).
    Chain,
}

/// Two-arm boundary admission return type for [`PaymasterInnerFamily`].
pub type PaymasterInnerFamilyAdmissionReturn =
    Result<PaymasterInnerFamily, PaymasterErrorBuildReason>;

/// Move-only closed member-error cause carried inside [`PaymasterSubmissionError`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
pub enum PaymasterSubmissionErrorKind {
    /// Static member-declaration validation failure from [`crate::declaration`].
    Declaration(PaymasterDeclarationError),
    /// Sponsorship or replay policy refusal (`RO-01`, `RO-02`, `LC07`, `LC-13`, `X33`).
    SponsorshipPolicy {
        /// Closed sponsorship policy fault classification.
        fault: PaymasterSponsorshipPolicyFault,
        /// Funding mode evaluated by the paymaster route.
        funding_mode: SubmissionFundingMode,
        /// Optional payment class descriptor that triggered refusal.
        payment_class: Option<SubmissionPaymentClassForm>,
        /// Optional intent action kind that triggered refusal.
        action_kind: Option<IntentActionKind>,
        /// Optional `CAIP-2` chain namespace that triggered refusal.
        chain_namespace: Option<Caip2ChainNamespace>,
    },
    /// `0-RTT`-rejecting `XA-11` TLS 1.3 channel refusal.
    TlsChannelRejected {
        /// Expected `XA-11` TLS 1.3 profile form descriptor.
        expected_profile_form: TlsProfileDescriptorFormDescriptor,
        /// Whether `0-RTT` early data was detected and rejected.
        zero_rtt_detected: bool,
    },
    /// Secret-free HTTP/`rustls` transport or wire-framing fault with zero vendor handles or raw body bytes.
    WireTransport {
        /// Closed wire transport fault kind.
        fault: PaymasterWireFaultKind,
        /// Optional rejected HTTP status code.
        http_status: Option<u16>,
        /// Optional observed response byte count.
        response_bytes: Option<usize>,
    },
    /// Preserved [`ClockError`] from [`clock_port::error`].
    Clock(Box<ClockError>),
    /// Preserved [`IdempotencyStoreError`] from [`idempotency_store_port::error`].
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Preserved [`SignatureError`] from [`signature_port::error`].
    Signature(Box<SignatureError>),
    /// Preserved [`ChainFormsError`] from [`chain_forms_port::error`].
    ChainForms(Box<ChainFormsError>),
    /// Preserved [`ChainError`] from [`chain_port::error`].
    Chain(Box<ChainError>),
}

/// Compile-time narrowed outcome mirroring `SubmissionMemberErrorOutcome` 1-to-1 so illegal `(disposition, recovery_action, unconsumed_signed_intent)` states are unrepresentable.
pub enum PaymasterErrorOutcome {
    /// Pre-effect `ValueRefusal` with admitted recovery action and optional unconsumed single-use signed intent.
    ValueRefusal {
        /// Narrowed `ValueRefusal` recovery action.
        recovery_action: ValueRefusalRecoveryAction,
        /// Optional move-only unconsumed [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Pre-effect `PreEffectFailure` with admitted recovery action and optional unconsumed single-use signed intent.
    PreEffectFailure {
        /// Narrowed `PreEffectFailure` recovery action.
        recovery_action: PreEffectRecoveryAction,
        /// Optional move-only unconsumed [`SignedIntentProduct`].
        unconsumed_signed_intent: Option<SignedIntentProduct>,
    },
    /// Post-effect `SettledPostEffectFailure` carrying zero unconsumed single-use signed intent.
    SettledPostEffectFailure {
        /// Narrowed `SettledPostEffectFailure` recovery action.
        recovery_action: SettledPostEffectRecoveryAction,
    },
    /// Unsettled `AmbiguousInFlightFailure` carrying zero unconsumed single-use signed intent.
    AmbiguousInFlightFailure {
        /// Narrowed `AmbiguousInFlightFailure` recovery action.
        recovery_action: AmbiguousInFlightRecoveryAction,
    },
}

/// Private boxed-intent outcome storage inside [`PaymasterSubmissionError`] keeping stack size bounded.
pub(super) enum PaymasterStoredOutcome {
    ValueRefusal {
        recovery_action: ValueRefusalRecoveryAction,
        unconsumed_signed_intent: Option<Box<SignedIntentProduct>>,
    },
    PreEffectFailure {
        recovery_action: PreEffectRecoveryAction,
        unconsumed_signed_intent: Option<Box<SignedIntentProduct>>,
    },
    SettledPostEffectFailure {
        recovery_action: SettledPostEffectRecoveryAction,
    },
    AmbiguousInFlightFailure {
        recovery_action: AmbiguousInFlightRecoveryAction,
    },
}

/// Infallible typed-state constructor parameters for [`PaymasterSubmissionError::from_typed`].
pub struct TypedPaymasterSubmissionErrorParams {
    /// Submission operation during which the failure occurred.
    pub operation: SubmissionOperationKind,
    /// Closed paymaster member error cause.
    pub kind: PaymasterSubmissionErrorKind,
    /// Compile-time narrowed disposition, recovery action, and optional pre-effect single-use input.
    pub outcome: PaymasterErrorOutcome,
}

/// Boundary fallible constructor parameters for [`PaymasterSubmissionError::try_new`].
pub struct PaymasterSubmissionErrorParams {
    /// Submission operation during which the failure occurred.
    pub operation: SubmissionOperationKind,
    /// Concrete-independent failure disposition.
    pub disposition: SubmissionDisposition,
    /// Actionable `XA-04` recovery action admitted by `disposition`.
    pub recovery_action: SubmissionRecoveryAction,
    /// Closed paymaster member error cause.
    pub kind: PaymasterSubmissionErrorKind,
    /// Optional move-only unconsumed [`SignedIntentProduct`] permitted solely on `ValueRefusal` and `PreEffectFailure`.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Explicit lift parameters for [`PaymasterSubmissionError::from_clock_error`].
pub struct PaymasterFromClockErrorParams {
    /// Submission operation during which the inner clock call failed.
    pub operation: SubmissionOperationKind,
    /// Preserved inner [`ClockError`].
    pub source: ClockError,
    /// Optional move-only unconsumed [`SignedIntentProduct`] permitted solely on pre-effect dispositions.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Explicit lift parameters for [`PaymasterSubmissionError::from_idempotency_store_error`].
pub struct PaymasterFromIdempotencyStoreErrorParams {
    /// Submission operation during which the inner idempotency-store call failed.
    pub operation: SubmissionOperationKind,
    /// Preserved inner [`IdempotencyStoreError`].
    pub source: IdempotencyStoreError,
    /// Optional move-only unconsumed [`SignedIntentProduct`] permitted solely on pre-effect dispositions.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Explicit lift parameters for [`PaymasterSubmissionError::from_signature_error`].
pub struct PaymasterFromSignatureErrorParams {
    /// Submission operation during which the inner signature call failed.
    pub operation: SubmissionOperationKind,
    /// Preserved inner [`SignatureError`].
    pub source: SignatureError,
    /// Optional move-only unconsumed [`SignedIntentProduct`] permitted solely on pre-effect dispositions.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Explicit lift parameters for [`PaymasterSubmissionError::from_chain_forms_error`].
pub struct PaymasterFromChainFormsErrorParams {
    /// Submission operation during which the inner chain-forms call failed.
    pub operation: SubmissionOperationKind,
    /// Preserved inner [`ChainFormsError`].
    pub source: ChainFormsError,
    /// Optional move-only unconsumed [`SignedIntentProduct`] permitted solely on pre-effect dispositions.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Explicit lift parameters for [`PaymasterSubmissionError::from_chain_error`].
pub struct PaymasterFromChainErrorParams {
    /// Submission operation during which the inner chain call failed.
    pub operation: SubmissionOperationKind,
    /// Preserved inner [`ChainError`].
    pub source: ChainError,
    /// Optional move-only unconsumed [`SignedIntentProduct`] permitted solely on pre-effect dispositions.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Consuming recovery split returned by [`PaymasterSubmissionError::into_recovery_split`].
pub struct PaymasterErrorRecoverySplit {
    /// Input-free [`PaymasterSubmissionError`] preserving operation, disposition, recovery action, and cause.
    pub error_without_input: PaymasterSubmissionError,
    /// Extracted move-only unconsumed [`SignedIntentProduct`], if one was carried.
    pub unconsumed_signed_intent: Option<SignedIntentProduct>,
}

/// Secret-free boundary identifier-admission and error-construction refusal reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymasterErrorBuildReason {
    /// Boundary text matched no declared spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: PaymasterErrorDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Caller supplied `Some(SignedIntentProduct)` with a settled or ambiguous-in-flight disposition.
    SingleUseInputDisallowedForDisposition {
        /// Non-recoverable failure disposition rejecting single-use input.
        disposition: SubmissionDisposition,
    },
    /// Caller supplied a `SubmissionRecoveryAction` not admitted by `disposition`.
    RecoveryActionDispositionMismatch {
        /// Rejected recovery action.
        recovery_action: SubmissionRecoveryAction,
        /// Target failure disposition.
        disposition: SubmissionDisposition,
    },
}

/// Move-preserving error returned when [`PaymasterSubmissionError::try_new`] or an inner-family lift rejects invalid parameters.
pub struct PaymasterErrorBuildError {
    pub(super) reason: PaymasterErrorBuildReason,
    pub(super) unconsumed_signed_intent: Option<Box<SignedIntentProduct>>,
}

/// Two-arm return type for [`PaymasterSubmissionError::try_new`] and explicit inner-family lifts.
pub type PaymasterSubmissionErrorTryNewReturn =
    Result<PaymasterSubmissionError, PaymasterErrorBuildError>;

/// Secret-free uniquely owned thread-safe member error for `adapter-submission-paymaster` (`Send + Sync + 'static`, zero `Arc`/`Rc`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-PAYMASTER-ERROR-FROM-TYPED-INFALLIBLE, BRANCH-PAYMASTER-ERROR-LIFT-TO-SUBMISSION-ERROR, BRANCH-PAYMASTER-ERROR-ACCESSORS-AND-INNER-BORROWS, BRANCH-PAYMASTER-ERROR-DEBUG-DISPLAY-AND-SOURCE
/// // Contract: PaymasterSubmissionError::from_typed constructs a secret-free paymaster error that lifts infallibly into SubmissionError under SubmissionIdentifier::Paymaster with intact typed downcasting.
/// // Arrange: a SponsorshipPolicy NonzeroPaidIntent cause under ValueRefusal with FundSelfFundedRoute.
/// // Act: construct PaymasterSubmissionError::from_typed, inspect category and Display text, and lift via into_submission_error.
/// // Assert: category equals SponsorshipPolicy, Display names "paymaster" and "nonzero_paid_intent", and SubmissionError downcasts back to PaymasterSubmissionError under SubmissionIdentifier::Paymaster.
/// use adapter_submission_paymaster::error::{
///     PaymasterErrorOutcome, PaymasterFailureCategory, PaymasterSponsorshipPolicyFault,
///     PaymasterSubmissionError, PaymasterSubmissionErrorKind,
///     TypedPaymasterSubmissionErrorParams,
/// };
/// use submission_port::declaration::{
///     SubmissionFundingMode, SubmissionIdentifier, SubmissionOperationKind,
///     SubmissionPaymentClassForm,
/// };
/// use submission_port::error::{
///     SubmissionDisposition, SubmissionRecoveryAction, ValueRefusalRecoveryAction,
/// };
///
/// // Arrange
/// let error = PaymasterSubmissionError::from_typed(TypedPaymasterSubmissionErrorParams {
///     operation: SubmissionOperationKind::SubmitIntent,
///     kind: PaymasterSubmissionErrorKind::SponsorshipPolicy {
///         fault: PaymasterSponsorshipPolicyFault::NonzeroPaidIntent,
///         funding_mode: SubmissionFundingMode::Sponsored,
///         payment_class: Some(SubmissionPaymentClassForm::NonzeroPaidNative),
///         action_kind: None,
///         chain_namespace: None,
///     },
///     outcome: PaymasterErrorOutcome::ValueRefusal {
///         recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
///         unconsumed_signed_intent: None,
///     },
/// });
///
/// // Act
/// let category = error.category();
/// let rendered = error.to_string();
/// let lifted = error.into_submission_error();
/// let downcast = lifted.downcast_member_source::<PaymasterSubmissionError>();
///
/// // Assert
/// assert_eq!(category, PaymasterFailureCategory::SponsorshipPolicy);
/// assert!(rendered.contains("paymaster"));
/// assert!(rendered.contains("nonzero_paid_intent"));
/// assert_eq!(lifted.identifier(), Some(SubmissionIdentifier::Paymaster));
/// assert_eq!(lifted.disposition(), SubmissionDisposition::ValueRefusal);
/// assert_eq!(
///     lifted.recovery_action(),
///     SubmissionRecoveryAction::FundSelfFundedRoute
/// );
/// assert!(downcast.is_some());
/// ```
pub struct PaymasterSubmissionError {
    pub(super) operation: SubmissionOperationKind,
    pub(super) kind: PaymasterSubmissionErrorKind,
    pub(super) outcome: PaymasterStoredOutcome,
}
