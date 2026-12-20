//! Secret-free thread-safe error surface, internal named return aliases, and `test-support` conformance/generator types for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
#[cfg(any(test, feature = "test-support"))]
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{KeyCommitmentError, SignatureSchemeId};

use super::interface::{
    WalletDeclarationDomain, WalletIdentifier, WalletOperationKind, WalletPqAnchorRequirement,
    WalletRequiredDeclarationSet, WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::Caip10AccountId;
#[cfg(any(test, feature = "test-support"))]
use super::interface_products::{WalletSessionBinding, WalletSigningRequest};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type InternalTranscriptDimensionsReturn =
    Result<TranscriptDimensions, WalletDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, WalletDeclarationError>;
pub(super) type InternalU64Return = Result<u64, WalletDeclarationError>;
pub(super) type InternalU32Return = Result<u32, WalletDeclarationError>;
pub(super) type InternalU16Return = Result<u16, WalletDeclarationError>;
pub(super) type InternalSliceReturn<'a> = Result<&'a [u8], WalletDeclarationError>;

/// Uniquely owned secret-free thread-safe error surface for [`super`] (`IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletDeclarationError {
    /// Upstream [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Upstream [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream [`KeyCommitmentError`] surfaced unchanged.
    KeyCommitment(KeyCommitmentError),
    /// Upstream [`IntentAndVoucherFormsError`] surfaced unchanged.
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Wrapped or untrusted product encoding slice was empty.
    EmptyProductEncoding,
    /// Wrapped or untrusted product encoding exceeded its closed form ceiling.
    ProductEncodingExceedsMaximum {
        /// Maximum permitted encoded byte length.
        max_bytes: usize,
        /// Actual encoded byte length encountered.
        actual_bytes: usize,
    },
    /// Wrapped or untrusted product encoding was shorter than its required header or declared payload length.
    TruncatedEncodingFrame {
        /// Minimum expected byte length.
        expected_min_bytes: usize,
        /// Actual byte length encountered.
        actual_bytes: usize,
    },
    /// Fixed-width product encoding length disagreed with its declared closed form width.
    InvalidFixedEncodingLength {
        /// Exact required byte length.
        expected_bytes: usize,
        /// Actual byte length encountered.
        actual_bytes: usize,
    },
    /// Variable-width signing-request encoding carried trailing bytes beyond its declared payload length.
    TrailingEncodingBytes {
        /// Exact expected byte length.
        expected_bytes: usize,
        /// Actual byte length encountered.
        actual_bytes: usize,
    },
    /// Checked integer arithmetic overflowed while computing canonical encoding dimensions.
    EncodingLengthOverflow,
    /// Leading canonical encoding version byte was unrecognized or unsupported.
    UnsupportedEncodingVersion {
        /// Unrecognized leading `u8` version wire code.
        wire_code: u8,
    },
    /// Decoded product view did not re-encode byte-for-byte to the supplied canonical bytes.
    NonCanonicalReencoding,
    /// Boundary text spelling matched no variant in `domain`.
    UnknownIdentifierName {
        /// Closed domain that rejected the unrecognized text spelling.
        domain: WalletDeclarationDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no variant in `domain`.
    UnknownWireCode {
        /// Closed domain that rejected the unrecognized `u8` wire code.
        domain: WalletDeclarationDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// Caller transcript `context` exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Actual byte length of the rejected context slice.
        actual_bytes: usize,
        /// Maximum permitted context byte length.
        max_bytes: usize,
    },
    /// Checked arithmetic overflowed while sizing a keyed-digest transcript.
    DigestTranscriptLengthOverflow {
        /// Context byte length supplied by the caller.
        context_bytes: usize,
        /// Product encoding byte length being fingerprinted.
        encoding_bytes: usize,
    },
    /// Custody-protected secret material is forbidden from external wallet slots (`IW-07`).
    CustodySecretForbiddenInExternalWallet {
        /// Rejected custody-protected secret material kind.
        material_kind: SecretMaterialKind,
    },
    /// Non-verification cryptographic runtime secret is forbidden from external wallet slots (`IW-07`).
    CryptographicRuntimeSecretForbiddenInExternalWallet {
        /// Rejected memory-only cryptographic runtime secret kind.
        material_kind: SecretMaterialKind,
    },
    /// Secret-backed single-use wrapper is forbidden in external wallet presence-ticket slots (`IW-07`).
    SecretSingleUseTicketForbiddenInExternalWallet,
    /// Public single-use presence-ticket carried a form other than `PublicUnscoped` `PresenceConfirmationNonce` (`IW-07`).
    InvalidPresenceTicketForm {
        /// Rejected single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Transport session authentication secret supplied when policy requires `NoTransportAuthSecret` (`IW-07`).
    UnexpectedTransportAuthSecret,
    /// Top-level `SagaRun` idempotency key refused at a `wallet-port` stage execution boundary.
    SagaRunScopeKeyRefused,
    /// Untrusted `CAIP-10` account string length fell outside `MIN_CAIP10_ACCOUNT_ID_BYTES..=MAX_CAIP10_ACCOUNT_ID_BYTES`.
    Caip10LengthOutOfBounds {
        /// Minimum permitted `CAIP-10` byte length.
        min_bytes: usize,
        /// Maximum permitted `CAIP-10` byte length.
        max_bytes: usize,
        /// Actual byte length of the rejected string.
        actual_bytes: usize,
    },
    /// Untrusted `CAIP-10` account string violated `<namespace>:<reference>:0x<lowercase_hex>` syntax.
    InvalidCaip10AccountSyntax {
        /// Byte length of the rejected string.
        byte_length: usize,
    },
    /// `PrincipalId` width disagreed with the `CAIP-2` chain namespace (`EvmBytes20` vs `ProtocolBytes64`).
    Caip10PrincipalNamespaceMismatch {
        /// `CAIP-2` chain namespace governing principal width.
        namespace: Caip2ChainNamespace,
        /// Actual principal form descriptor supplied.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// External wallet member does not support the requested `CAIP-2` chain namespace (`Eip1193` on `ChainPq`, `BS32`).
    NamespaceUnsupportedByWalletMember {
        /// External wallet member rejecting the namespace.
        wallet_identifier: WalletIdentifier,
        /// Unsupported `CAIP-2` namespace.
        namespace: Caip2ChainNamespace,
    },
    /// Session or plan signing protocol disagreed with the `CAIP-2` namespace or session form descriptor.
    SessionProtocolMismatch {
        /// Required signing protocol for the namespace/form.
        expected_protocol: WalletSigningProtocol,
        /// Actual signing protocol supplied.
        actual_protocol: WalletSigningProtocol,
    },
    /// Session binding form descriptor disagreed with the consumer's accepted form descriptor.
    SessionFormMismatch {
        /// Accepted session form descriptor.
        expected_form: WalletSessionFormDescriptor,
        /// Actual session form descriptor carried by the wrapper.
        actual_form: WalletSessionFormDescriptor,
    },
    /// Signing-request form descriptor disagreed with the view variant or accepted form descriptor.
    SigningRequestFormMismatch {
        /// Expected signing-request form descriptor.
        expected_form: WalletSigningRequestFormDescriptor,
        /// Actual signing-request form descriptor encountered.
        actual_form: WalletSigningRequestFormDescriptor,
    },
    /// Session view wallet member disagreed with the session form descriptor's owning member.
    SessionWalletMemberMismatch {
        /// Wallet member owned by the session form descriptor.
        expected_member: WalletIdentifier,
        /// Wallet member carried by the view.
        actual_member: WalletIdentifier,
    },
    /// `CAIP-10` account chain ID disagreed with the session, signing request, or plan target chain ID.
    AccountChainIdMismatch {
        /// Expected `CAIP-2` chain ID.
        expected_chain_id: Box<Caip2ChainId>,
        /// Actual `CAIP-2` chain ID carried by the account.
        actual_chain_id: Box<Caip2ChainId>,
    },
    /// Signer scheme is not admitted for the signing protocol or intent action (`ML-DSA-87` required on `Chain_PQ` and rotation, `BS32`).
    DisallowedSignerSchemeForProtocolOrAction {
        /// Signing protocol evaluated.
        protocol: WalletSigningProtocol,
        /// Intent action evaluated.
        action_kind: IntentActionKind,
        /// Disallowed signature scheme supplied.
        actual_scheme: SignatureSchemeId,
    },
    /// Target contract principal bytes were all-zero.
    ZeroTargetContract,
    /// Acting identity principal bytes were all-zero.
    ZeroActingIdentity,
    /// Intent expiration timestamp was zero.
    ZeroIntentExpiry,
    /// `EIP-712` domain separator digest was all-zero.
    ZeroEip712DomainSeparator,
    /// `EIP-712` struct hash digest was all-zero.
    ZeroEip712StructHash,
    /// `Chain_PQ` unsigned intent digest was all-zero.
    ZeroUnsignedIntentDigest,
    /// Signer `64`-byte public-key commitment was all-zero.
    ZeroSignerKeyCommitment,
    /// Signing-request `call_payload` byte length fell outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`.
    CallPayloadLengthOutOfBounds {
        /// Minimum permitted call-payload byte length.
        min_bytes: usize,
        /// Maximum permitted call-payload byte length.
        max_bytes: usize,
        /// Actual call-payload byte length supplied.
        actual_bytes: usize,
    },
    /// Interactive signing deadline fell outside `MIN_WALLET_SIGNING_DEADLINE_MILLIS..=MAX_WALLET_SIGNING_DEADLINE_MILLIS`.
    SigningDeadlineOutOfBounds {
        /// Minimum permitted signing deadline in milliseconds.
        min_millis: u64,
        /// Maximum permitted signing deadline in milliseconds.
        max_millis: u64,
        /// Actual deadline supplied.
        actual_millis: u64,
    },
    /// Pre-parse RPC response ceiling fell outside `MIN_WALLET_RPC_RESPONSE_CEILING_BYTES..=MAX_WALLET_RPC_RESPONSE_CEILING_BYTES`.
    RpcResponseCeilingOutOfBounds {
        /// Minimum permitted response ceiling in bytes.
        min_bytes: u32,
        /// Maximum permitted response ceiling in bytes.
        max_bytes: u32,
        /// Actual ceiling supplied.
        actual_bytes: u32,
    },
    /// `Chain_PQ` plan or declaration configured an RPC response ceiling below `MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES`.
    ChainPqRpcResponseCeilingBelowFloor {
        /// Minimum required `Chain_PQ` RPC response ceiling (`12_288`).
        min_chain_pq_bytes: u32,
        /// Actual configured ceiling.
        actual_bytes: u32,
    },
    /// Untrusted external-wallet RPC response buffer was empty.
    EmptyWalletRpcResponse,
    /// Untrusted external-wallet RPC response buffer exceeded `WalletCallBounds::max_rpc_response_bytes`.
    WalletRpcResponseExceedsCeiling {
        /// Configured pre-parse response ceiling in bytes.
        ceiling_bytes: u32,
        /// Actual untrusted response byte length.
        actual_bytes: usize,
    },
    /// Configured transient retry attempts exceeded `MAX_WALLET_TRANSIENT_RETRY_ATTEMPTS`.
    TransientRetryAttemptsExceedMaximum {
        /// Maximum permitted retry attempts.
        max_attempts: u8,
        /// Actual retry attempts supplied.
        actual_attempts: u8,
    },
    /// Retry backoff window was supplied while `max_transient_retries == 0`.
    UnexpectedBackoffWithoutRetries,
    /// Retry backoff window was omitted while `max_transient_retries >= 1`.
    MissingBackoffForRetries,
    /// Retry backoff bounds violated `MIN_WALLET_RETRY_BACKOFF_MILLIS <= initial <= max <= min(MAX_WALLET_RETRY_BACKOFF_MILLIS, deadline)`.
    RetryBackoffOutOfBounds {
        /// Minimum permitted backoff in milliseconds.
        min_millis: u64,
        /// Maximum permitted backoff in milliseconds.
        max_millis: u64,
        /// Supplied initial backoff in milliseconds.
        initial_millis: u64,
        /// Supplied maximum backoff in milliseconds.
        max_backoff_millis: u64,
        /// Configured signing deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Holder access scope or plan collection exceeded its declared maximum item count.
    ScopeCollectionExceedsMaximum {
        /// Domain naming the bounded collection that overflowed.
        domain: WalletDeclarationDomain,
        /// Maximum permitted number of elements.
        max_items: usize,
        /// Actual number of elements supplied.
        actual_items: usize,
    },
    /// `CAIP-10` signer account belonged to a chain absent from `allowed_chains`.
    ScopeAccountOutsideAllowedChains {
        /// Orphaned `CAIP-10` signer account.
        account: Box<Caip10AccountId>,
    },
    /// Target contract principal form matched no allowed chain namespace in scope or stage plan.
    ScopeContractPrincipalFormUnsupported {
        /// Unsupported target contract principal form descriptor.
        contract_form: PrincipalIdFormDescriptor,
    },
    /// A required declaration, scope, or stage-plan set was empty.
    EmptyRequiredDeclarationSet {
        /// Closed identifier naming the empty required set.
        required_set: WalletRequiredDeclarationSet,
    },
    /// Planned operation disagreed with presence or absence of `expected_signing_request_form`.
    PlanOperationRequestFormInconsistent {
        /// Planned wallet operation.
        operation: WalletOperationKind,
        /// Whether `expected_signing_request_form` was `Some`.
        has_request_form: bool,
    },
    /// Planned `pq_anchor_requirement` fell below the minimum required for `Chain_PQ` or `RotatePqKeyCommitment`.
    PlanPqAnchorPolicyInsufficient {
        /// Minimum required post-quantum anchor policy.
        required_minimum: WalletPqAnchorRequirement,
        /// Actual configured post-quantum anchor policy.
        actual_policy: WalletPqAnchorRequirement,
    },
    /// Declaration `access_scope.wallet_identifier()` disagreed with `member_id`.
    DeclarationScopeMemberMismatch {
        /// Declared wallet member identifier.
        declared_member: WalletIdentifier,
        /// Wallet member owned by `access_scope`.
        scope_member: WalletIdentifier,
    },
    /// Declaration `accepted_session_forms` included a session form belonging to another wallet member (`BS32`).
    DeclarationSessionFormBelongsToDifferentMember {
        /// Declared wallet member identifier.
        declared_member: WalletIdentifier,
        /// Session form belonging to another member.
        session_form: WalletSessionFormDescriptor,
    },
    /// Declaration `accepted_signing_request_forms` did not match the exact image of `accepted_session_forms`.
    DeclarationRequestFormsMismatchSessionForms,
    /// Declaration `emitted_signed_intent_forms` did not match the exact image of `accepted_signing_request_forms`.
    DeclarationEmittedFormsMismatchRequestForms,
    /// Declaration admitted `Chain_PQ` or `RotatePqKeyCommitment` without `SignatureSchemeId::MlDsa87`.
    DeclarationMissingMlDsa87ForPqOrRotation,
    /// Declaration admitted `Chain_PQ` or `RotatePqKeyCommitment` without required `PqKeyCommitmentFormDescriptor` coverage.
    DeclarationMissingRequiredPqAnchorForms,
}

/// Named `proptest` strategy alias emitting valid [`Caip10AccountId`] samples.
#[cfg(any(test, feature = "test-support"))]
pub type Caip10AccountIdStrategy = BoxedStrategy<Caip10AccountId>;

/// Named `proptest` strategy alias emitting valid [`WalletSessionBinding`] samples.
#[cfg(any(test, feature = "test-support"))]
pub type WalletSessionBindingStrategy = BoxedStrategy<WalletSessionBinding>;

/// Named `proptest` strategy alias emitting valid [`WalletSigningRequest`] samples.
#[cfg(any(test, feature = "test-support"))]
pub type WalletSigningRequestStrategy = BoxedStrategy<WalletSigningRequest>;

/// Named `proptest` strategy alias emitting raw or malformed product byte frames.
#[cfg(any(test, feature = "test-support"))]
pub type RawWalletProductBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Named `proptest` strategy alias emitting malformed `CAIP-10` account strings.
#[cfg(any(test, feature = "test-support"))]
pub type MalformedCaip10TextStrategy = BoxedStrategy<String>;

/// Parameters wrapping malformed raw bytes under a valid [`WalletSessionFormDescriptor`] for receipt-decoder tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MalformedWalletSessionBindingParams {
    /// Valid closed session form descriptor wrapping the corrupt bytes.
    pub form_descriptor: WalletSessionFormDescriptor,
    /// Corrupt raw bytes placed into the wrapper's private encoding.
    pub raw_bytes: Vec<u8>,
}

/// Parameters wrapping malformed raw bytes under a valid [`WalletSigningRequestFormDescriptor`] for receipt-decoder tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MalformedWalletSigningRequestParams {
    /// Valid closed signing-request form descriptor wrapping the corrupt bytes.
    pub form_descriptor: WalletSigningRequestFormDescriptor,
    /// Corrupt raw bytes placed into the wrapper's private encoding.
    pub raw_bytes: Vec<u8>,
}

/// Closed invariant identifier verified by [`super::run_wallet_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletDeclarationConformanceCheck {
    /// Valid `CAIP-10` text parses, projects, narrows, and round-trips deterministically.
    Caip10ValidRoundTrip,
    /// Malformed `CAIP-10` text fails closed at `Caip10AccountId::try_from_caip10_text`.
    Caip10MalformedRejected,
    /// Valid `WalletSessionBinding` round-trips through `decode_receipt` and `decode_untrusted_bytes`.
    SessionBindingValidRoundTrip,
    /// Malformed session binding bytes and wrappers fail closed on both decode entrypoints.
    SessionBindingMalformedRejected,
    /// Valid `WalletSigningRequest` round-trips through `decode_receipt` and `decode_untrusted_bytes`.
    SigningRequestValidRoundTrip,
    /// `WalletSigningRequestView::assemble_signed_intent` preserves every unsigned field unchanged.
    SigningRequestSignedIntentPreservation,
    /// Malformed signing-request bytes and wrappers fail closed on both decode entrypoints.
    SigningRequestMalformedRejected,
    /// `WalletCustodyIsolationPosture::verify_secret_isolation` refuses all custody and non-verification runtime secrets.
    SigningOnlySecretIsolation,
    /// `WalletSessionFormDescriptor::resolve` refuses `Eip1193` on `Chain_PQ` (`BS32`).
    Eip1193BaseOnlyNamespaceScoping,
}

/// Cloneable sample input carried by [`WalletDeclarationRegressionCase`] and [`WalletDeclarationConformanceError`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletDeclarationSample {
    /// Candidate `CAIP-10` account text sample.
    Caip10Text(String),
    /// Candidate `WalletSessionBinding` form descriptor and raw byte frame.
    SessionBindingFrame {
        /// Target closed session form descriptor.
        form_descriptor: WalletSessionFormDescriptor,
        /// Candidate raw byte frame.
        raw_bytes: Vec<u8>,
    },
    /// Candidate `WalletSigningRequest` form descriptor and raw byte frame.
    SigningRequestFrame {
        /// Target closed signing-request form descriptor.
        form_descriptor: WalletSigningRequestFormDescriptor,
        /// Candidate raw byte frame.
        raw_bytes: Vec<u8>,
    },
    /// Candidate `SecretFormDescriptor` tested against `verify_secret_isolation`.
    SecretForm(SecretFormDescriptor),
    /// Candidate `(WalletIdentifier, Caip2ChainNamespace)` pair tested against `WalletSessionFormDescriptor::resolve`.
    MemberNamespacePair {
        /// External wallet member under test.
        wallet_identifier: WalletIdentifier,
        /// Target `CAIP-2` namespace under test.
        namespace: Caip2ChainNamespace,
    },
}

/// Persisted reduced regression fixture replayed ahead of seeded `proptest` generation in [`super::run_wallet_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletDeclarationRegressionCase {
    /// Human-readable regression fixture label.
    pub label: String,
    /// Conformance invariant verified against `sample`.
    pub check: WalletDeclarationConformanceCheck,
    /// Reduced sample input replayed on every conformance run.
    pub sample: WalletDeclarationSample,
}

/// Fieldless collaborator slot for [`super::run_wallet_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WalletDeclarationConformanceDeps;

/// Execution parameters controlling seeded sample count and deterministic RNG seed for [`super::run_wallet_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WalletDeclarationConformanceParams {
    /// Number of seeded `proptest` samples evaluated per invariant check after replaying regression cases.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` strategy generation.
    pub seed: [u8; 32],
}

/// Payload supplying persisted regression fixtures replayed ahead of seeded generation in [`super::run_wallet_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletDeclarationConformancePayload {
    /// Persisted reduced regression cases replayed before seeded generation.
    pub regression_cases: Vec<WalletDeclarationRegressionCase>,
}

/// Success outcome returned by [`super::run_wallet_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WalletDeclarationConformanceSuccessReturn {
    /// Total count of regression and seeded invariant evaluations that passed.
    pub cases_verified: u64,
}

/// Typed failure returned by [`super::run_wallet_declaration_conformance`] identifying the failing invariant and reduced sample.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletDeclarationConformanceError {
    /// Closed conformance invariant that failed.
    pub check: WalletDeclarationConformanceCheck,
    /// Reduced sample that triggered the failure.
    pub sample: WalletDeclarationSample,
    /// Secret-free failure detail describing the violated invariant.
    pub detail: String,
}

/// Two-arm return type for [`super::run_wallet_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type WalletDeclarationConformanceReturn =
    Result<WalletDeclarationConformanceSuccessReturn, WalletDeclarationConformanceError>;

/// Standalone four-slot function type for [`super::run_wallet_declaration_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type WalletDeclarationConformanceFn = fn(
    &WalletDeclarationConformanceDeps,
    WalletDeclarationConformanceParams,
    WalletDeclarationConformancePayload,
) -> WalletDeclarationConformanceReturn;
