//! Public `test-support` reusable producer-contract and consumer-contract test runner types, bounds, regression fixtures, errors, and signature aliases for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseFormDescriptor};
use protocol_products::intent_and_voucher_forms::{IntentAndVoucherFormsError, IntentNonce};
use protocol_products::key_commitment::{HandshakeKeyCommitment, PqKeyCommitment};

use crate::declaration::{
    WalletDeclarationError, WalletExecutionContext, WalletIdentifier, WalletOperationKind,
    WalletOutputForms, WalletSessionBinding, WalletSigningRequest, WalletStagePlanParams,
};
use crate::error::{WalletDisposition, WalletFailedCapability};

use super::interface::WalletCallDeps;

/// Inclusive minimum seeded `proptest` case count accepted by [`super::run_wallet_producer_contract`] and [`super::run_wallet_consumer_contract`] (`1`).
pub const MIN_WALLET_CONTRACT_PROPTEST_CASES: u32 = 1_u32;

/// Inclusive maximum seeded `proptest` case count accepted by [`super::run_wallet_producer_contract`] and [`super::run_wallet_consumer_contract`] (`256`).
pub const MAX_WALLET_CONTRACT_PROPTEST_CASES: u32 = 256_u32;

/// Closed producer-contract check identifier in strictly ascending `Ord` and [`Self::ALL`] order (`IW-07@v2`, `BS32@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v4, BS32@v4, BRANCH-CLOSED-SET-AND-PARAMS-ORDER, BRANCH-CONTRACT-CHECK-SPELLING
/// // Contract: WalletProducerContractCheck::ALL ascends strictly in Ord, matches BTreeSet iteration order, and maps every variant to its canonical snake-case spelling.
/// // Arrange: WalletProducerContractCheck::ALL.
/// // Act: collect reversed ALL into a BTreeSet and project name() across all four variants.
/// // Assert: BTreeSet iteration order equals ALL and spellings match the four declared strings.
/// use std::collections::BTreeSet;
///
/// use wallet_port::call::WalletProducerContractCheck;
///
/// // Arrange
/// let all = WalletProducerContractCheck::ALL;
///
/// // Act
/// let ordered: Vec<WalletProducerContractCheck> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let names = all.map(WalletProducerContractCheck::name);
///
/// // Assert
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     names,
///     [
///         "inspect_active_session_output",
///         "sign_explicit_nonce_intent_output",
///         "unsigned_intent_transcript_invariance",
///         "presence_ticket_output_commit_receipt",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletProducerContractCheck {
    /// Active session inspection output form and receipt conformance (`"inspect_active_session_output"`).
    InspectActiveSessionOutput,
    /// Explicit-`IntentNonce` signed-intent output form and receipt conformance (`"sign_explicit_nonce_intent_output"`).
    SignExplicitNonceIntentOutput,
    /// Byte-for-byte unsigned intent field and unsigned-frame transcript invariance (`"unsigned_intent_transcript_invariance"`).
    UnsignedIntentTranscriptInvariance,
    /// `SingleUseCommitMode::OutputEmission` presence-ticket commit receipt parity (`"presence_ticket_output_commit_receipt"`).
    PresenceTicketOutputCommitReceipt,
}

/// Cloneable persisted producer-contract regression fixture replayed ahead of seeded generation (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletProducerRegressionCase {
    /// Closed producer check exercised by this regression case.
    pub check: WalletProducerContractCheck,
    /// Fold-admitted stage plan parameters for replay.
    pub plan_params: WalletStagePlanParams,
    /// Narrowed execution context for replay.
    pub execution_context: WalletExecutionContext,
    /// Active external wallet session binding.
    pub session_binding: WalletSessionBinding,
    /// Optional unsigned signing request (`Some` on `SignExplicitNonceIntent`).
    pub signing_request: Option<WalletSigningRequest>,
    /// Optional signer handshake key commitment.
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional post-quantum anchor commitment.
    pub pq_rotation_anchor: Option<PqKeyCommitment>,
    /// Optional raw public `PresenceConfirmationNonce` bytes materialized into a fresh move-only `SingleUseWrapper`.
    pub presence_ticket_bytes: Option<Vec<u8>>,
    /// Optional raw memory-only `VerificationSecret` bytes materialized into a fresh `SecretWrapper`.
    pub session_auth_bytes: Option<Vec<u8>>,
}

/// Four-slot dependency bundle for [`super::run_wallet_producer_contract`].
#[derive(Clone, Debug)]
pub struct WalletProducerContractDeps {
    /// Registered `wallet-port` call dependency table hosting the target member under verification.
    pub call_deps: WalletCallDeps,
}

/// Four-slot parameters selecting the target [`WalletIdentifier`], bounded seeded case count, and deterministic seed for [`super::run_wallet_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletProducerContractParams {
    /// Target external wallet member identifier registered inside [`WalletProducerContractDeps::call_deps`].
    pub identifier: WalletIdentifier,
    /// Bounded seeded sample count in `MIN_WALLET_CONTRACT_PROPTEST_CASES..=MAX_WALLET_CONTRACT_PROPTEST_CASES`.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed controlling sample generation.
    pub seed: [u8; 32],
}

/// Four-slot payload carrying optional live [`WalletSessionBinding`] pinning and persisted [`WalletProducerRegressionCase`] fixtures replayed ahead of seeded generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletProducerContractPayload {
    /// Optional connected session binding pinning seeded producer cases to a stateful `IWalletPort`'s active session (`None` synthesizes sessions across every accepted form).
    pub active_session: Option<WalletSessionBinding>,
    /// Persisted regression cases replayed in deterministic sequence order before seeded generation.
    pub regression_cases: Vec<WalletProducerRegressionCase>,
}

/// Success summary returned by [`super::run_wallet_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletProducerContractSuccessReturn {
    /// Total verified regression and seeded producer cases counted via `u32::checked_add`.
    pub cases_verified: u32,
}

/// Compact uniquely owned thread-safe failure error returned by [`super::run_wallet_producer_contract`] (`IW-07@v2`, `BS32@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v4, BS32@v4, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE@v2
/// // Contract: WalletProducerContractError renders secret-free diagnostics via Display and returns Some on VerifiedSessionConformanceFailed / SignedIntentConformanceFailed while returning None on local variants including InvalidActiveSession.
/// // Arrange: local InvalidProptestCaseCount and InvalidActiveSession errors alongside a VerifiedSessionConformanceFailed error wrapping WalletDeclarationError::EmptyProductEncoding.
/// // Act: format all three via Display and inspect std::error::Error::source().
/// // Assert: Display includes canonical check/member/reason text, local and InvalidActiveSession source() are None, and VerifiedSessionConformanceFailed source() downcasts to WalletDeclarationError.
/// use std::error::Error;
///
/// use wallet_port::call::{
///     MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES,
///     WalletProducerContractCheck, WalletProducerContractError,
/// };
/// use wallet_port::declaration::WalletDeclarationError;
///
/// // Arrange
/// let local = WalletProducerContractError::InvalidProptestCaseCount {
///     min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
///     max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
///     actual_cases: 0,
/// };
/// let active_err = WalletProducerContractError::InvalidActiveSession {
///     reason: "active_session form walletconnect_base_eip712 disagrees with eip1193".to_owned(),
/// };
/// let wrapped = WalletProducerContractError::VerifiedSessionConformanceFailed {
///     check: WalletProducerContractCheck::InspectActiveSessionOutput,
///     error: Box::new(WalletDeclarationError::EmptyProductEncoding),
/// };
///
/// // Act
/// let local_text = local.to_string();
/// let active_text = active_err.to_string();
/// let wrapped_text = wrapped.to_string();
///
/// // Assert
/// assert!(local_text.contains("proptest_cases"));
/// assert!(local.source().is_none());
/// assert!(active_text.contains("walletconnect_base_eip712"));
/// assert!(active_err.source().is_none());
/// assert!(wrapped_text.contains("inspect_active_session_output"));
/// assert_eq!(
///     wrapped
///         .source()
///         .and_then(|s| s.downcast_ref::<WalletDeclarationError>()),
///     Some(&WalletDeclarationError::EmptyProductEncoding)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletProducerContractError {
    /// `params.proptest_cases` fell outside `MIN_WALLET_CONTRACT_PROPTEST_CASES..=MAX_WALLET_CONTRACT_PROPTEST_CASES`.
    InvalidProptestCaseCount {
        /// Inclusive minimum allowed case count.
        min_cases: u32,
        /// Inclusive maximum allowed case count.
        max_cases: u32,
        /// Rejected case count supplied by the caller.
        actual_cases: u32,
    },
    /// Target `identifier` was absent from `deps.call_deps.members`.
    UnregisteredTargetMember {
        /// Unregistered external wallet member identifier.
        identifier: WalletIdentifier,
    },
    /// Registered declaration's `member_id()` disagreed with the map key `key`.
    DeclarationKeyMismatch {
        /// Map key looked up in `deps.call_deps.members`.
        key: WalletIdentifier,
        /// Member identifier declared inside the registered [`crate::declaration::WalletMemberDeclaration`].
        declared_member: WalletIdentifier,
    },
    /// Caller-supplied `payload.active_session` violated one or more declaration admission invariants.
    InvalidActiveSession {
        /// Secret-free diagnostic text built from closed identifiers, form descriptors, and `WalletDeclarationError` `Display` text alone.
        reason: String,
    },
    /// Materializing a regression or deterministic seeded producer fixture failed.
    SeedGenerationFailed {
        /// Closed producer check whose fixture failed to materialize.
        check: WalletProducerContractCheck,
        /// Secret-free diagnostic reason.
        reason: String,
    },
    /// Checked `u32::checked_add` case counter overflowed.
    CaseCounterOverflow,
    /// An accepted producer call was unexpectedly refused by `call_wallet`.
    AcceptedCallRefused {
        /// Closed producer check whose admitted call was refused.
        check: WalletProducerContractCheck,
        /// Returned concrete-independent failure disposition.
        disposition: WalletDisposition,
        /// Returned failed capability.
        failed_capability: WalletFailedCapability,
    },
    /// Emitted [`WalletOutputForms`] disagreed with the plan's expected output forms.
    OutputFormMismatch {
        /// Closed producer check observing the mismatch.
        check: WalletProducerContractCheck,
        /// Boxed expected output forms.
        expected_forms: Box<WalletOutputForms>,
        /// Boxed actual output forms emitted by the member.
        actual_forms: Box<WalletOutputForms>,
    },
    /// Emitted `verified_session` failed `WalletSessionBinding::decode_receipt`.
    VerifiedSessionConformanceFailed {
        /// Closed producer check observing the decode failure.
        check: WalletProducerContractCheck,
        /// Boxed upstream [`WalletDeclarationError`] exposed via `Error::source`.
        error: Box<WalletDeclarationError>,
    },
    /// Emitted `signed_intent` failed `SignedIntentProduct::decode_receipt` or `encode_unsigned_frame`.
    SignedIntentConformanceFailed {
        /// Closed producer check observing the decode failure.
        check: WalletProducerContractCheck,
        /// Boxed upstream [`IntentAndVoucherFormsError`] exposed via `Error::source`.
        error: Box<IntentAndVoucherFormsError>,
    },
    /// Emitted `SignedIntentProduct` altered one or more unsigned signing-request fields or its unsigned frame.
    UnsignedFieldsAltered {
        /// Closed producer check observing unsigned-field mutation.
        check: WalletProducerContractCheck,
        /// Expected explicit `IntentNonce` from the unsigned request.
        expected_nonce: IntentNonce,
        /// Actual `IntentNonce` decoded from the emitted signed intent.
        actual_nonce: IntentNonce,
    },
    /// Emitted `presence_commit_receipt` disagreed with the expected `SingleUseCommitMode::OutputEmission` receipt.
    PresenceCommitReceiptMismatch {
        /// Closed producer check observing commit-receipt mismatch.
        check: WalletProducerContractCheck,
        /// Expected optional presence-ticket commit receipt.
        expected: Option<SingleUseCommitReceipt>,
        /// Actual optional presence-ticket commit receipt emitted by the member.
        actual: Option<SingleUseCommitReceipt>,
    },
}

/// Direct two-arm return alias for [`super::run_wallet_producer_contract`].
pub type WalletProducerContractReturn =
    Result<WalletProducerContractSuccessReturn, WalletProducerContractError>;

/// Heap-allocated [`Send`] future returned by [`super::run_wallet_producer_contract`].
pub type WalletProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = WalletProducerContractReturn> + Send + 'a>>;

/// Four-slot function pointer signature implemented by [`super::run_wallet_producer_contract`].
pub type WalletProducerContractFn = for<'a> fn(
    &'a WalletProducerContractDeps,
    WalletProducerContractParams,
    WalletProducerContractPayload,
) -> WalletProducerContractFuture<'a>;

/// Closed consumer-contract check identifier in strictly ascending `Ord` and [`Self::ALL`] order (`IW-07@v2`, `BS32@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v4, BS32@v4, BRANCH-CLOSED-SET-AND-PARAMS-ORDER, BRANCH-CONTRACT-CHECK-SPELLING
/// // Contract: WalletConsumerContractCheck::ALL ascends strictly in Ord, matches BTreeSet iteration order, and maps every variant to its canonical snake-case spelling.
/// // Arrange: WalletConsumerContractCheck::ALL.
/// // Act: collect reversed ALL into a BTreeSet and project name() across all four variants.
/// // Assert: BTreeSet iteration order equals ALL and spellings match the four declared strings.
/// use std::collections::BTreeSet;
///
/// use wallet_port::call::WalletConsumerContractCheck;
///
/// // Arrange
/// let all = WalletConsumerContractCheck::ALL;
///
/// // Act
/// let ordered: Vec<WalletConsumerContractCheck> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
/// let names = all.map(WalletConsumerContractCheck::name);
///
/// // Assert
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(
///     names,
///     [
///         "accepted_forms_and_bounds_succeed",
///         "unaccepted_descriptor_variants_refused",
///         "just_outside_declared_bounds_refused",
///         "malformed_encodings_refused_with_ticket_recovery",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletConsumerContractCheck {
    /// Accepted form combinations and declared bound extremes succeed (`"accepted_forms_and_bounds_succeed"`).
    AcceptedFormsAndBoundsSucceed,
    /// Unaccepted closed descriptor variants, `BS32` cross-namespace pairs, and `IW-07` forbidden secrets fail closed (`"unaccepted_descriptor_variants_refused"`).
    UnacceptedDescriptorVariantsRefused,
    /// Inputs and plans just outside declared bounds, scope, or scheme authority fail closed (`"just_outside_declared_bounds_refused"`).
    JustOutsideDeclaredBoundsRefused,
    /// Malformed product encodings under valid form descriptors fail with `ValueRefusal` and intact move-only ticket recovery (`"malformed_encodings_refused_with_ticket_recovery"`).
    MalformedEncodingsRefusedWithTicketRecovery,
}

/// Cloneable single-use presence-ticket fixture materialized into a fresh move-only `SingleUseWrapper` on replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletConsumerTicketFixture {
    /// Closed single-use form descriptor (valid public nonce or forbidden secret/public form).
    pub form_descriptor: SingleUseFormDescriptor,
    /// Raw payload bytes materialized into `SingleUseWrapper::try_new`.
    pub payload_bytes: Vec<u8>,
}

/// Cloneable transport/session secret fixture materialized into a fresh `SecretWrapper` on replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletConsumerSecretFixture {
    /// Closed secret form descriptor (`VerificationSecret` or forbidden custody/runtime secret).
    pub form_descriptor: SecretFormDescriptor,
    /// Raw secret bytes materialized into `SecretWrapper::try_new`.
    pub secret_bytes: Vec<u8>,
}

/// Cloneable admitted boundary case expected to succeed through [`super::call_wallet`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletConsumerAdmittedCase {
    /// Fold-admitted stage plan parameters.
    pub plan_params: WalletStagePlanParams,
    /// Valid active external wallet session binding.
    pub session_binding: WalletSessionBinding,
    /// Optional valid unsigned signing request.
    pub signing_request: Option<WalletSigningRequest>,
    /// Optional valid signer handshake key commitment.
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional valid post-quantum anchor commitment.
    pub pq_rotation_anchor: Option<PqKeyCommitment>,
    /// Optional raw `PresenceConfirmationNonce` bytes materialized into a valid `SingleUseWrapper`.
    pub presence_ticket_bytes: Option<Vec<u8>>,
    /// Optional raw `VerificationSecret` bytes materialized into a valid `SecretWrapper`.
    pub session_auth_bytes: Option<Vec<u8>>,
}

/// Cloneable refusal case expected to fail with `WalletDisposition::ValueRefusal` and intact presence-ticket recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletConsumerRefusalCase {
    /// Stage plan parameters presented to `call_wallet`.
    pub plan_params: WalletStagePlanParams,
    /// Operation carried inside `WalletInput::operation` (may intentionally differ from `plan_params.operation()`).
    pub operation: WalletOperationKind,
    /// Session binding (valid, mismatched, or malformed).
    pub session_binding: WalletSessionBinding,
    /// Optional signing request (absent, unexpected, mismatched, or malformed).
    pub signing_request: Option<WalletSigningRequest>,
    /// Optional signer handshake key commitment (unaccepted, disjoint, or malformed).
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional post-quantum anchor commitment (unaccepted or malformed).
    pub pq_rotation_anchor: Option<PqKeyCommitment>,
    /// Optional presence-ticket fixture (valid for recovery verification or forbidden for isolation refusal).
    pub presence_ticket: Option<WalletConsumerTicketFixture>,
    /// Optional secret fixture (forbidden custody/runtime secret or policy-disallowed verification token).
    pub session_auth: Option<WalletConsumerSecretFixture>,
}

/// Closed consumer-contract sample partitioning admitted boundary cases from expected `ValueRefusal` cases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletConsumerSample {
    /// Valid admitted boundary case expected to succeed through `call_wallet`.
    AdmittedBoundaryCase(Box<WalletConsumerAdmittedCase>),
    /// Invalid, unaccepted, out-of-bounds, or malformed case expected to fail with `ValueRefusal`.
    ExpectedValueRefusal(Box<WalletConsumerRefusalCase>),
}

/// Cloneable persisted consumer-contract regression fixture replayed ahead of seeded generation (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletConsumerRegressionCase {
    /// Closed consumer check exercised by this regression case.
    pub check: WalletConsumerContractCheck,
    /// Narrowed execution context for replay.
    pub execution_context: WalletExecutionContext,
    /// Partitioned admitted or expected-refusal sample.
    pub sample: WalletConsumerSample,
}

/// Four-slot dependency bundle for [`super::run_wallet_consumer_contract`].
#[derive(Clone, Debug)]
pub struct WalletConsumerContractDeps {
    /// Registered `wallet-port` call dependency table hosting the target member under verification.
    pub call_deps: WalletCallDeps,
}

/// Four-slot parameters selecting the target [`WalletIdentifier`], bounded seeded case count, and deterministic seed for [`super::run_wallet_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletConsumerContractParams {
    /// Target external wallet member identifier registered inside [`WalletConsumerContractDeps::call_deps`].
    pub identifier: WalletIdentifier,
    /// Bounded seeded sample count in `MIN_WALLET_CONTRACT_PROPTEST_CASES..=MAX_WALLET_CONTRACT_PROPTEST_CASES`.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed controlling sample generation.
    pub seed: [u8; 32],
}

/// Four-slot payload carrying optional live [`WalletSessionBinding`] pinning and persisted [`WalletConsumerRegressionCase`] fixtures replayed ahead of seeded generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletConsumerContractPayload {
    /// Optional connected session binding pinning seeded admitted cases and baseline refusal sessions to a stateful `IWalletPort`'s active session (`None` synthesizes sessions across every accepted form).
    pub active_session: Option<WalletSessionBinding>,
    /// Persisted regression cases replayed in deterministic sequence order before seeded generation.
    pub regression_cases: Vec<WalletConsumerRegressionCase>,
}

/// Success summary returned by [`super::run_wallet_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WalletConsumerContractSuccessReturn {
    /// Total verified regression and seeded consumer cases counted via `u32::checked_add`.
    pub cases_verified: u32,
}

/// Compact uniquely owned thread-safe failure error returned by [`super::run_wallet_consumer_contract`] (`IW-07@v2`, `BS32@v2`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07@v4, BS32@v4, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE@v2
/// // Contract: WalletConsumerContractError renders secret-free diagnostics from canonical check, disposition, and active-session reason text via Display and returns None from std::error::Error::source across all variants including InvalidActiveSession.
/// // Arrange: WalletConsumerContractError::UnexpectedRefusalDisposition carrying PreEffectFailure and WalletConsumerContractError::InvalidActiveSession carrying secret-free form diagnostic text.
/// // Act: format Display and inspect std::error::Error::source() on both variants.
/// // Assert: Display contains canonical check, disposition, and form spellings and Error::source() is None on both.
/// use std::error::Error;
///
/// use wallet_port::call::{WalletConsumerContractCheck, WalletConsumerContractError};
/// use wallet_port::error::WalletDisposition;
///
/// // Arrange
/// let err = WalletConsumerContractError::UnexpectedRefusalDisposition {
///     check: WalletConsumerContractCheck::MalformedEncodingsRefusedWithTicketRecovery,
///     actual_disposition: WalletDisposition::PreEffectFailure,
/// };
/// let active_err = WalletConsumerContractError::InvalidActiveSession {
///     reason: "active_session form eip1193_base_eip712 is outside member scope".to_owned(),
/// };
///
/// // Act
/// let rendered = err.to_string();
/// let active_rendered = active_err.to_string();
///
/// // Assert
/// assert!(rendered.contains("malformed_encodings_refused_with_ticket_recovery"));
/// assert!(rendered.contains("pre_effect_failure"));
/// assert!(err.source().is_none());
/// assert!(active_rendered.contains("eip1193_base_eip712"));
/// assert!(active_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletConsumerContractError {
    /// `params.proptest_cases` fell outside `MIN_WALLET_CONTRACT_PROPTEST_CASES..=MAX_WALLET_CONTRACT_PROPTEST_CASES`.
    InvalidProptestCaseCount {
        /// Inclusive minimum allowed case count.
        min_cases: u32,
        /// Inclusive maximum allowed case count.
        max_cases: u32,
        /// Rejected case count supplied by the caller.
        actual_cases: u32,
    },
    /// Target `identifier` was absent from `deps.call_deps.members`.
    UnregisteredTargetMember {
        /// Unregistered external wallet member identifier.
        identifier: WalletIdentifier,
    },
    /// Registered declaration's `member_id()` disagreed with the map key `key`.
    DeclarationKeyMismatch {
        /// Map key looked up in `deps.call_deps.members`.
        key: WalletIdentifier,
        /// Member identifier declared inside the registered [`crate::declaration::WalletMemberDeclaration`].
        declared_member: WalletIdentifier,
    },
    /// Caller-supplied `payload.active_session` violated one or more declaration admission invariants.
    InvalidActiveSession {
        /// Secret-free diagnostic text built from closed identifiers, form descriptors, and `WalletDeclarationError` `Display` text alone.
        reason: String,
    },
    /// Materializing a regression or deterministic seeded consumer fixture failed.
    FixtureConstructionFailed {
        /// Closed consumer check whose fixture failed to materialize.
        check: WalletConsumerContractCheck,
        /// Secret-free diagnostic reason.
        reason: String,
    },
    /// An admitted form or declared bound extreme was unexpectedly refused.
    AcceptedBoundOrFormRefused {
        /// Closed consumer check whose admitted case was refused.
        check: WalletConsumerContractCheck,
        /// Returned concrete-independent failure disposition.
        disposition: WalletDisposition,
        /// Returned failed capability.
        failed_capability: WalletFailedCapability,
    },
    /// An unaccepted descriptor, out-of-bounds input, or malformed encoding unexpectedly succeeded.
    UnacceptedOrMalformedSucceeded {
        /// Closed consumer check whose invalid case unexpectedly succeeded.
        check: WalletConsumerContractCheck,
        /// Wallet operation that unexpectedly succeeded.
        operation: WalletOperationKind,
    },
    /// A refusal case returned a disposition other than `WalletDisposition::ValueRefusal`.
    UnexpectedRefusalDisposition {
        /// Closed consumer check observing the wrong refusal disposition.
        check: WalletConsumerContractCheck,
        /// Actual failure disposition returned by `call_wallet`.
        actual_disposition: WalletDisposition,
    },
    /// A refusal case failed to return the inbound `SingleUseWrapper` presence ticket intact by move.
    UnconsumedPresenceTicketLostOrAltered {
        /// Closed consumer check observing ticket loss or mutation.
        check: WalletConsumerContractCheck,
        /// Expected closed single-use form descriptor of the supplied ticket.
        expected_form: SingleUseFormDescriptor,
        /// Actual recovered single-use form descriptor, or `None` when omitted.
        actual_form: Option<SingleUseFormDescriptor>,
    },
    /// Checked `u32::checked_add` case counter overflowed.
    CaseCounterOverflow,
}

/// Direct two-arm return alias for [`super::run_wallet_consumer_contract`].
pub type WalletConsumerContractReturn =
    Result<WalletConsumerContractSuccessReturn, WalletConsumerContractError>;

/// Heap-allocated [`Send`] future returned by [`super::run_wallet_consumer_contract`].
pub type WalletConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = WalletConsumerContractReturn> + Send + 'a>>;

/// Four-slot function pointer signature implemented by [`super::run_wallet_consumer_contract`].
pub type WalletConsumerContractFn = for<'a> fn(
    &'a WalletConsumerContractDeps,
    WalletConsumerContractParams,
    WalletConsumerContractPayload,
) -> WalletConsumerContractFuture<'a>;
