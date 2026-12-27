//! Public closed-set identifiers, validated [`BaseHttpStatusCode`], closed [`BaseChainErrorDetail`], pointer-sized uniquely owned [`BaseChainError`], and recovery-preserving [`BaseSingleUseRecoveryDisallowedError`] surface for [`super`].

use chain_port::declaration::ChainOperation;
use chain_port::error::{
    ChainDisposition, ChainError, ChainReceiptSlot, ChainRecoveredSingleUseInput,
};
use chain_port::ledger_views::ChainReadObservationContext;
use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;
use envelope_port::error::EnvelopeError;
use hashing_port::error::HashingError;
use proof_port::error::DeliveryProofError;
use signature_port::error::SignatureError;

use crate::service_declaration::BaseCapabilityCheckKind;
use crate::settings::BaseEndpointRole;

/// Closed identifier naming every closed-set domain in [`super`] for typed boundary refusals (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseErrorDomain {
    /// Domain of [`BaseErrorDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`BaseChainErrorKind`] (`"failure_kind"`, wire code `2_u8`).
    FailureKind,
    /// Domain of [`BaseTlsRefusalReason`] (`"tls_refusal_reason"`, wire code `3_u8`).
    TlsRefusalReason,
    /// Domain of [`BaseRpcTransportReason`] (`"rpc_transport_reason"`, wire code `4_u8`).
    RpcTransportReason,
    /// Domain of [`BaseAbiDecodeReason`] (`"abi_decode_reason"`, wire code `5_u8`).
    AbiDecodeReason,
    /// Domain of [`BaseArchiveRecoveryReason`] (`"archive_recovery_reason"`, wire code `6_u8`).
    ArchiveRecoveryReason,
}

/// Two-arm boundary admission return type for [`BaseErrorDomain`].
pub type BaseErrorDomainAdmissionReturn = Result<BaseErrorDomain, BaseErrorDomainAdmissionError>;

/// Secret-free boundary text, wire-code, and HTTP status-code admission error for [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseErrorDomainAdmissionError {
    /// Candidate spelling matched no canonical name in `domain`.
    UnknownName {
        /// Closed domain that refused the candidate spelling.
        domain: BaseErrorDomain,
    },
    /// Candidate wire code was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnrecognizedWireCode {
        /// Closed domain that refused `wire_code`.
        domain: BaseErrorDomain,
        /// Reserved `0_u8` or out-of-range wire code.
        wire_code: u8,
    },
    /// Candidate HTTP status code lay outside `100_u16..=599_u16`.
    InvalidHttpStatusCode {
        /// Rejected HTTP status code (`0` or outside `100_u16..=599_u16`).
        status_code: u16,
    },
}

/// Closed identifier classifying every [`BaseChainErrorDetail`] arm for structured diagnostics (`1_u8..=12_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, XA-11@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: BaseChainErrorKind maps each variant to its canonical snake-case name and nonzero wire code and round-trips boundary admission.
/// // Arrange: BaseChainErrorKind::TlsHandshakeRefused and BaseChainErrorKind::InnerChain.
/// // Act: inspect name() and wire_code() and round-trip through try_from_name and try_from_wire_code.
/// // Assert: spellings and wire codes match and boundary admissions return Ok(variant).
/// use adapter_chain_base::error::{BaseChainErrorKind, BaseErrorDomainAdmissionError};
///
/// // Arrange
/// let tls_kind = BaseChainErrorKind::TlsHandshakeRefused;
/// let chain_kind = BaseChainErrorKind::InnerChain;
///
/// // Act
/// let admitted_by_name = BaseChainErrorKind::try_from_name(tls_kind.name())?;
/// let admitted_by_code = BaseChainErrorKind::try_from_wire_code(chain_kind.wire_code())?;
///
/// // Assert
/// assert_eq!(tls_kind.name(), "tls_handshake_refused");
/// assert_eq!(tls_kind.wire_code(), 1_u8);
/// assert_eq!(chain_kind.name(), "inner_chain");
/// assert_eq!(chain_kind.wire_code(), 12_u8);
/// assert_eq!(admitted_by_name, tls_kind);
/// assert_eq!(admitted_by_code, chain_kind);
/// # Ok::<(), BaseErrorDomainAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseChainErrorKind {
    /// `0-RTT`-rejecting `XA-11@v2` TLS 1.3 handshake refusal (`"tls_handshake_refused"`, wire code `1_u8`).
    TlsHandshakeRefused,
    /// JSON-RPC transport, HTTP status, deadline, or retry-budget failure (`"rpc_transport_failed"`, wire code `2_u8`).
    RpcTransportFailed,
    /// EVM ABI or pairing-precompile encode/decode refusal (`"abi_decode_refused"`, wire code `3_u8`).
    AbiDecodeRefused,
    /// Archive `E_n` calldata/event, rotation, or `B_freeze` recovery refusal (`"archive_recovery_refused"`, wire code `4_u8`).
    ArchiveRecoveryRefused,
    /// Holder access-scope or receipt-form refusal (`"access_scope_or_receipt_refused"`, wire code `5_u8`).
    AccessScopeOrReceiptRefused,
    /// Runtime Stage-1 `Base` capability invariant drift (`"runtime_capability_drift"`, wire code `6_u8`).
    RuntimeCapabilityDrift,
    /// Inner `clock-port` family error (`"inner_clock"`, wire code `7_u8`).
    InnerClock,
    /// Inner `hashing-port` family error (`"inner_hashing"`, wire code `8_u8`).
    InnerHashing,
    /// Inner `signature-port` family error (`"inner_signature"`, wire code `9_u8`).
    InnerSignature,
    /// Inner `envelope-port` family error (`"inner_envelope"`, wire code `10_u8`).
    InnerEnvelope,
    /// Inner `proof-port` family error (`"inner_delivery_proof"`, wire code `11_u8`).
    InnerDeliveryProof,
    /// Inner `chain-port` family error (`"inner_chain"`, wire code `12_u8`).
    InnerChain,
}

/// Two-arm boundary admission return type for [`BaseChainErrorKind`].
pub type BaseChainErrorKindAdmissionReturn =
    Result<BaseChainErrorKind, BaseErrorDomainAdmissionError>;

/// Closed classification for `XA-11@v2` TLS 1.3 handshake and `0-RTT` policy refusals (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseTlsRefusalReason {
    /// Peer offered or requested `0-RTT` early data (`"zero_rtt_early_data_offered"`, wire code `1_u8`).
    ZeroRttEarlyDataOffered,
    /// Peer negotiated a classical-only key-exchange group (`"classical_only_group_negotiated"`, wire code `2_u8`).
    ClassicalOnlyGroupNegotiated,
    /// Peer presented an invalid `FIPS 203` encapsulation key (`"fips203_encapsulation_key_invalid"`, wire code `3_u8`).
    Fips203EncapsulationKeyInvalid,
    /// Peer certificate or authentication verification failed (`"peer_authentication_rejected"`, wire code `4_u8`).
    PeerAuthenticationRejected,
    /// Peer violated TLS 1.3 handshake framing or protocol state (`"handshake_protocol_violation"`, wire code `5_u8`).
    HandshakeProtocolViolation,
}

/// Two-arm boundary admission return type for [`BaseTlsRefusalReason`].
pub type BaseTlsRefusalReasonAdmissionReturn =
    Result<BaseTlsRefusalReason, BaseErrorDomainAdmissionError>;

/// Closed classification for JSON-RPC transport, HTTP status, deadline, and `XA-10@v3` retry-exhaustion failures (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseRpcTransportReason {
    /// TCP or HTTPS connection to the endpoint was refused (`"connection_refused"`, wire code `1_u8`).
    ConnectionRefused,
    /// Per-call RPC deadline elapsed before completion (`"call_deadline_expired"`, wire code `2_u8`).
    CallDeadlineExpired,
    /// Bounded `XA-10@v3` retry budget was exhausted (`"retry_budget_exhausted"`, wire code `3_u8`).
    RetryBudgetExhausted,
    /// Endpoint returned a non-success HTTP status code (`"http_status_rejected"`, wire code `4_u8`).
    HttpStatusRejected,
    /// Endpoint returned a JSON-RPC protocol-level error object (`"json_rpc_protocol_error"`, wire code `5_u8`).
    JsonRpcProtocolError,
    /// Endpoint response body exceeded configured byte bounds (`"response_payload_oversized"`, wire code `6_u8`).
    ResponsePayloadOversized,
}

/// Two-arm boundary admission return type for [`BaseRpcTransportReason`].
pub type BaseRpcTransportReasonAdmissionReturn =
    Result<BaseRpcTransportReason, BaseErrorDomainAdmissionError>;

/// Closed classification for EVM ABI and pairing-precompile encode/decode refusals (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseAbiDecodeReason {
    /// Raw ABI byte payload was truncated or structurally malformed (`"malformed_abi_payload"`, wire code `1_u8`).
    MalformedAbiPayload,
    /// Function selector or tuple layout disagreed with expected ABI signature (`"unexpected_selector_or_tuple"`, wire code `2_u8`).
    UnexpectedSelectorOrTuple,
    /// Pairing-precompile input or output encoding failed validation (`"pairing_precompile_encoding_invalid"`, wire code `3_u8`).
    PairingPrecompileEncodingInvalid,
    /// Decoded `256`-bit EVM word lay outside the target Rust integer bounds (`"out_of_range_word_value"`, wire code `4_u8`).
    OutOfRangeWordValue,
}

/// Two-arm boundary admission return type for [`BaseAbiDecodeReason`].
pub type BaseAbiDecodeReasonAdmissionReturn =
    Result<BaseAbiDecodeReason, BaseErrorDomainAdmissionError>;

/// Closed classification for archive `E_n` calldata/event, `ML-DSA-87` rotation calldata, and `B_freeze` export refusals (`1_u8..=4_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseArchiveRecoveryReason {
    /// Expected recipient-delivery `E_n` envelope event was absent (`"envelope_event_missing"`, wire code `1_u8`).
    EnvelopeEventMissing,
    /// Transaction calldata frame was truncated or corrupted (`"calldata_frame_corrupted"`, wire code `2_u8`).
    CalldataFrameCorrupted,
    /// `ML-DSA-87` rotation self-signature inside archive calldata failed verification (`"rotation_self_signature_rejected"`, wire code `3_u8`).
    RotationSelfSignatureRejected,
    /// Exported `B_freeze` snapshot state was internally inconsistent (`"freeze_snapshot_state_inconsistent"`, wire code `4_u8`).
    FreezeSnapshotStateInconsistent,
}

/// Two-arm boundary admission return type for [`BaseArchiveRecoveryReason`].
pub type BaseArchiveRecoveryReasonAdmissionReturn =
    Result<BaseArchiveRecoveryReason, BaseErrorDomainAdmissionError>;

/// Two-arm boundary constructor return type for [`BaseHttpStatusCode::try_new`].
pub type BaseHttpStatusCodeReturn = Result<BaseHttpStatusCode, BaseErrorDomainAdmissionError>;

/// Validated HTTP status-code witness admitting strictly `100_u16..=599_u16` (`XA-10@v3`).
///
/// # Examples
///
/// ```
/// // Covers: XA-10@v3, BRANCH-HTTP-STATUS-CODE-VALID, BRANCH-HTTP-STATUS-CODE-OUT-OF-RANGE
/// // Contract: BaseHttpStatusCode::try_new admits 100..=599 and refuses out-of-range codes with InvalidHttpStatusCode.
/// // Arrange: valid status code 503 and out-of-range status code 0.
/// // Act: call BaseHttpStatusCode::try_new on both codes and read as_u16() on the valid witness.
/// // Assert: 503 returns Ok with as_u16() == 503; 0 returns Err(InvalidHttpStatusCode { status_code: 0 }).
/// use adapter_chain_base::error::{BaseErrorDomainAdmissionError, BaseHttpStatusCode};
///
/// // Arrange
/// let valid_code = 503_u16;
/// let invalid_code = 0_u16;
///
/// // Act
/// let admitted = BaseHttpStatusCode::try_new(valid_code)?;
/// let rejected = BaseHttpStatusCode::try_new(invalid_code);
///
/// // Assert
/// assert_eq!(admitted.as_u16(), 503_u16);
/// assert_eq!(
///     rejected,
///     Err(BaseErrorDomainAdmissionError::InvalidHttpStatusCode { status_code: 0_u16 })
/// );
/// # Ok::<(), BaseErrorDomainAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseHttpStatusCode {
    pub(super) status_code: u16,
}

/// Closed move-only adapter failure detail covering local `Base` transport/ABI/archive failures and unchanged inner family-port errors (`XA-04`, `XA-10@v3`, `XA-11@v2`).
#[derive(Debug, PartialEq, Eq)]
pub enum BaseChainErrorDetail {
    /// `0-RTT`-rejecting `XA-11@v2` TLS 1.3 handshake refusal.
    TlsHandshake {
        /// Role of the endpoint whose TLS handshake was refused.
        endpoint_role: BaseEndpointRole,
        /// Closed TLS 1.3 refusal reason.
        reason: BaseTlsRefusalReason,
    },
    /// JSON-RPC transport, HTTP status, deadline, or `XA-10@v3` retry-budget failure.
    RpcTransport {
        /// Role of the endpoint that experienced the transport failure.
        endpoint_role: BaseEndpointRole,
        /// Closed JSON-RPC transport failure reason.
        reason: BaseRpcTransportReason,
        /// Number of bounded attempts made before failing.
        attempts_made: u8,
        /// Optional validated HTTP status code (`100_u16..=599_u16`).
        http_status_code: Option<BaseHttpStatusCode>,
        /// Optional JSON-RPC integer error code.
        json_rpc_code: Option<i64>,
    },
    /// EVM ABI or pairing-precompile encode/decode refusal.
    AbiDecode {
        /// Closed ABI decode refusal reason.
        reason: BaseAbiDecodeReason,
        /// Byte length of the offending ABI payload.
        payload_byte_length: usize,
    },
    /// Archive `E_n` calldata/event, rotation, or `B_freeze` recovery refusal.
    ArchiveRecovery {
        /// Closed archive recovery refusal reason.
        reason: BaseArchiveRecoveryReason,
    },
    /// Holder access-scope or boundary receipt-form refusal.
    AccessScopeOrReceipt {
        /// Optional offending `chain-port` receipt slot.
        slot: Option<ChainReceiptSlot>,
    },
    /// Runtime Stage-1 `Base` capability invariant drift.
    CapabilityDrift {
        /// Stage-1 `Base` capability check that drifted.
        check: BaseCapabilityCheckKind,
    },
    /// Unchanged inner `clock-port` family error.
    Clock {
        /// Clock operation during which the inner error occurred.
        operation: ClockOperationKind,
        /// Unchanged inner `ClockError`.
        source: ClockError,
    },
    /// Unchanged inner `hashing-port` family error.
    Hashing(HashingError),
    /// Unchanged inner `signature-port` family error.
    Signature(SignatureError),
    /// Unchanged inner `envelope-port` family error.
    Envelope(EnvelopeError),
    /// Unchanged inner `proof-port` family error.
    DeliveryProof(DeliveryProofError),
    /// Unchanged inner `chain-port` family error (boxed to bound variant stack delta).
    Chain(Box<ChainError>),
}

/// Constructor parameters consumed by infallible [`BaseChainError::new`].
#[derive(Debug, PartialEq, Eq)]
pub struct BaseChainErrorConstructorParams {
    /// Target `IChainPort` operation during which the adapter error occurred.
    pub operation: ChainOperation,
    /// Closed local adapter or inner family-port failure detail.
    pub detail: BaseChainErrorDetail,
}

/// Heap-allocated inner storage keeping [`BaseChainError`] pointer-sized (`size_of::<usize>()`).
#[derive(Debug, PartialEq, Eq)]
pub(super) struct BaseChainErrorInner {
    pub(super) operation: ChainOperation,
    pub(super) detail: BaseChainErrorDetail,
}

/// Pointer-sized, uniquely owned, thread-safe, secret-free `adapter-chain-base` runtime member error (`XA-04`, `XA-10@v3`, `XA-11@v2`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, XA-11@v2, BRANCH-ERROR-NEW-AND-ACCESSORS, BRANCH-DISPOSITION-LOCAL-ADAPTER-VARIANTS, BRANCH-INTO-CHAIN-ERROR-PRE-EFFECT, BRANCH-ERROR-SOURCE-LOCAL-NONE
/// // Contract: BaseChainError::new boxes the failure detail into a pointer-sized error, recommends PreEffectFailure on TlsHandshake, and wraps into ChainError with downcastable BaseChainError source.
/// // Arrange: a TlsHandshake detail rejecting 0-RTT early data on a QuorumRpc endpoint during EvaluateAuthorization.
/// // Act: construct BaseChainError::new, check size_of, kind, recommended_chain_disposition, Error::source, and convert via into_chain_error.
/// // Assert: BaseChainError is pointer-sized, maps to PreEffectFailure with None source, and ChainError::downcast_member_source_ref recovers the exact BaseChainError.
/// use std::error::Error;
/// use adapter_chain_base::error::{
///     BaseChainError, BaseChainErrorConstructorParams, BaseChainErrorDetail, BaseChainErrorKind,
///     BaseIntoChainErrorParams, BaseTlsRefusalReason,
/// };
/// use adapter_chain_base::settings::BaseEndpointRole;
/// use chain_port::declaration::ChainOperation;
/// use chain_port::error::ChainDisposition;
/// use chain_port::ledger_views::ChainIdentifier;
///
/// // Arrange
/// let error = BaseChainError::new(BaseChainErrorConstructorParams {
///     operation: ChainOperation::EvaluateAuthorization,
///     detail: BaseChainErrorDetail::TlsHandshake {
///         endpoint_role: BaseEndpointRole::QuorumRpc,
///         reason: BaseTlsRefusalReason::ZeroRttEarlyDataOffered,
///     },
/// });
///
/// // Act
/// let kind = error.kind();
/// let disposition = error.recommended_chain_disposition();
/// let has_local_source = error.source().is_some();
/// let chain_error = error.into_chain_error(BaseIntoChainErrorParams {
///     observation_context: None,
/// });
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<BaseChainError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert_eq!(kind, BaseChainErrorKind::TlsHandshakeRefused);
/// assert_eq!(disposition, ChainDisposition::PreEffectFailure);
/// assert!(!has_local_source);
/// assert_eq!(chain_error.member(), Some(ChainIdentifier::Base));
/// assert_eq!(chain_error.disposition(), ChainDisposition::PreEffectFailure);
/// let recovered = chain_error.downcast_member_source_ref::<BaseChainError>();
/// assert_eq!(
///     recovered.map(BaseChainError::kind),
///     Some(BaseChainErrorKind::TlsHandshakeRefused)
/// );
/// ```
pub struct BaseChainError {
    pub(super) inner: Box<BaseChainErrorInner>,
}

/// Parameters consumed by infallible [`BaseChainError::into_chain_error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseIntoChainErrorParams {
    /// Optional read-path observation context attached to the resulting [`ChainError`].
    pub observation_context: Option<ChainReadObservationContext>,
}

/// Parameters consumed by recovery-preserving [`BaseChainError::into_chain_error_with_recovered_input`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct BaseIntoChainErrorWithRecoveryParams {
    /// Optional read-path observation context attached to the resulting [`ChainError`].
    pub observation_context: Option<ChainReadObservationContext>,
    /// Move-only unconsumed single-use input to attach when the disposition is pre-effect.
    pub recovered_input: ChainRecoveredSingleUseInput,
}

/// Two-arm return type of [`BaseChainError::into_chain_error_with_recovered_input`].
pub type BaseIntoChainErrorWithRecoveryReturn =
    Result<ChainError, BaseSingleUseRecoveryDisallowedError>;

/// Decomposed owned parts returned by [`BaseSingleUseRecoveryDisallowedError::into_parts`].
#[derive(Debug)]
pub struct BaseSingleUseRecoveryDisallowedParts {
    /// Post-effect or ambiguous in-flight disposition that forbade single-use recovery.
    pub disposition: ChainDisposition,
    /// Preserved [`BaseChainError`] returned unconsumed by move.
    pub error: BaseChainError,
    /// Preserved move-only [`ChainRecoveredSingleUseInput`] returned unconsumed by move.
    pub recovered_input: ChainRecoveredSingleUseInput,
}

/// Move-only fail-closed refusal returned when attaching single-use recovery to a post-effect or ambiguous in-flight [`BaseChainError`] (`XA-04`).
pub struct BaseSingleUseRecoveryDisallowedError {
    pub(super) disposition: ChainDisposition,
    pub(super) error: BaseChainError,
    pub(super) recovered_input: ChainRecoveredSingleUseInput,
}
