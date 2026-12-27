//! Constants, closed-set identifiers, domain refusal error, validated request/response/TLS/config types, wire-exchange seam, and four-slot transport surface for [`super`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use clock_port::call::{CallClockDeps, CallClockPayload};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, FreshnessWindowBounds, RetryBackoffBounds,
};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::key_commitment::{
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView,
};
use serde_json::Value;

use crate::error::{BaseChainErrorDetail, BaseHttpStatusCode};
use crate::settings::{BaseChainAdapterSettings, BaseEndpointRole, HttpsRpcEndpointUrl};

/// Exact JSON-RPC protocol version tag required on every request and response (`"2.0"`).
pub const JSON_RPC_VERSION_LITERAL: &str = "2.0";
/// Pre-parse raw JSON-RPC response byte ceiling (`2 MiB`, `XA-01@v2`).
pub const MAX_RPC_RESPONSE_BYTES: usize = 2_097_152;
/// Maximum JSON nesting depth allowed in untrusted JSON-RPC responses (`16`, `XA-01@v2`).
pub const MAX_RPC_RESPONSE_JSON_DEPTH: usize = 16;
/// Maximum keys in any single JSON object inside an untrusted JSON-RPC response (`64`, `XA-01@v2`).
pub const MAX_RPC_RESPONSE_OBJECT_KEYS: usize = 64;
/// Maximum byte length of any single JSON string value inside a JSON-RPC response (`1.5 MiB`, `XA-01@v2`).
pub const MAX_RPC_RESPONSE_STRING_BYTES: usize = 1_572_864;
/// Maximum byte length of serialized outbound JSON-RPC `params` array (`1.5 MiB`, `XA-01@v2`).
pub const MAX_RPC_REQUEST_PARAMS_BYTES: usize = 1_572_864;
/// Coverage-guided fuzz target input length bound (`MAX_RPC_RESPONSE_BYTES + 64`, `2_097_216`).
pub const MAX_FUZZ_INPUT_BYTES: usize = 2_097_216;

/// Closed identifier naming every closed-set domain in [`super`] for typed boundary refusals (`1_u8..=5_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseRpcTransportDomain {
    /// Domain of [`BaseRpcTransportDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`BaseJsonRpcMethod`] (`"rpc_method"`, wire code `2_u8`).
    RpcMethod,
    /// Domain of [`BaseRpcBlockTag`] (`"block_tag"`, wire code `3_u8`).
    BlockTag,
    /// Domain of [`BaseHttpRetryDisposition`] (`"http_retry_class"`, wire code `4_u8`).
    HttpRetryClass,
    /// Domain of [`BaseTlsNegotiationVerdict`] (`"tls_negotiation_outcome"`, wire code `5_u8`).
    TlsNegotiationOutcome,
}

/// Two-arm boundary admission return type for [`BaseRpcTransportDomain`].
pub type BaseRpcTransportDomainAdmissionReturn =
    Result<BaseRpcTransportDomain, BaseRpcTransportDomainError>;

/// Closed read-only Ethereum JSON-RPC method identifier admitted by Stage-1 `Base` (`1_u8..=12_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseJsonRpcMethod {
    /// `"eth_chainId"` (`1_u8`).
    ChainId,
    /// `"eth_blockNumber"` (`2_u8`).
    BlockNumber,
    /// `"eth_getBlockByNumber"` (`3_u8`).
    GetBlockByNumber,
    /// `"eth_getBlockByHash"` (`4_u8`).
    GetBlockByHash,
    /// `"eth_call"` (`5_u8`).
    Call,
    /// `"eth_getLogs"` (`6_u8`).
    GetLogs,
    /// `"eth_getTransactionByHash"` (`7_u8`).
    GetTransactionByHash,
    /// `"eth_getTransactionReceipt"` (`8_u8`).
    GetTransactionReceipt,
    /// `"eth_feeHistory"` (`9_u8`).
    FeeHistory,
    /// `"eth_maxPriorityFeePerGas"` (`10_u8`).
    MaxPriorityFeePerGas,
    /// `"eth_estimateGas"` (`11_u8`).
    EstimateGas,
    /// `"eth_getCode"` (`12_u8`).
    GetCode,
}

/// Two-arm boundary admission return type for [`BaseJsonRpcMethod`].
pub type BaseJsonRpcMethodAdmissionReturn = Result<BaseJsonRpcMethod, BaseRpcTransportDomainError>;

/// Closed Ethereum JSON-RPC block-tag identifier aligned with `XA-06@v3` settlement finality tiers (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseRpcBlockTag {
    /// `"latest"` (`1_u8`).
    Latest,
    /// `"safe"` (`2_u8`).
    Safe,
    /// `"finalized"` (`3_u8`).
    Finalized,
}

/// Two-arm boundary admission return type for [`BaseRpcBlockTag`].
pub type BaseRpcBlockTagAdmissionReturn = Result<BaseRpcBlockTag, BaseRpcTransportDomainError>;

/// Closed HTTP status-code retry classification (`1_u8..=3_u8`, `XA-10@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseHttpRetryDisposition {
    /// HTTP `200..=299` success (`"accepted_success"`, wire code `1_u8`).
    AcceptedSuccess,
    /// HTTP `408`/`425`/`429`/`500..=599` retryable failure (`"transient_retryable"`, wire code `2_u8`).
    TransientRetryable,
    /// Remaining HTTP `100..=599` terminal rejection (`"terminal_client_rejection"`, wire code `3_u8`).
    TerminalClientRejection,
}

/// Two-arm boundary admission return type for [`BaseHttpRetryDisposition`].
pub type BaseHttpRetryDispositionAdmissionReturn =
    Result<BaseHttpRetryDisposition, BaseRpcTransportDomainError>;

/// Closed TLS 1.3 handshake negotiation outcome mapping 1-to-1 into [`crate::error::BaseTlsRefusalReason`] (`1_u8..=6_u8`, `XA-11@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseTlsNegotiationVerdict {
    /// Post-quantum hybrid `0-RTT`-disabled `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 admitted (`"admitted_pq_hybrid"`, wire code `1_u8`).
    AdmittedPqHybrid,
    /// Peer offered or requested `0-RTT` early data (`"rejected_zero_rtt"`, wire code `2_u8`).
    RejectedZeroRtt,
    /// Peer negotiated a classical-only key-exchange group (`"rejected_classical_only_group"`, wire code `3_u8`).
    RejectedClassicalOnlyGroup,
    /// Peer presented an invalid `FIPS 203` encapsulation key (`"rejected_fips203_ek"`, wire code `4_u8`).
    RejectedFips203Ek,
    /// Peer certificate or authentication verification failed (`"rejected_peer_auth"`, wire code `5_u8`).
    RejectedPeerAuth,
    /// Peer violated TLS 1.3 handshake framing or protocol state (`"rejected_protocol_violation"`, wire code `6_u8`).
    RejectedProtocolViolation,
}

/// Two-arm boundary admission return type for [`BaseTlsNegotiationVerdict`].
pub type BaseTlsNegotiationVerdictAdmissionReturn =
    Result<BaseTlsNegotiationVerdict, BaseRpcTransportDomainError>;

/// Secret-free owned transport domain refusal error (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseRpcTransportDomainError {
    /// Candidate text spelling matched no canonical name in `domain`.
    UnknownName {
        /// Closed domain that refused the candidate spelling.
        domain: BaseRpcTransportDomain,
    },
    /// Candidate wire code was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnrecognizedWireCode {
        /// Closed domain that refused `wire_code`.
        domain: BaseRpcTransportDomain,
        /// Reserved `0_u8` or out-of-range wire code.
        wire_code: u8,
    },
    /// JSON-RPC request correlation identifier was zero.
    ZeroRequestId,
    /// JSON-RPC request `params_json` was not a JSON array.
    NonArrayRequestParams,
    /// Serialized JSON-RPC request `params_json` exceeded `MAX_RPC_REQUEST_PARAMS_BYTES`.
    RequestParamsExceedMaximum {
        /// Actual serialized byte length.
        actual_bytes: usize,
        /// Inclusive maximum permitted byte length.
        max_bytes: usize,
    },
    /// Caller supplied a zero or oversized response byte ceiling.
    InvalidResponseByteCeiling {
        /// Rejected response byte ceiling.
        actual_bytes: usize,
        /// Inclusive maximum permitted byte ceiling.
        max_allowed_bytes: usize,
    },
    /// Caller supplied an out-of-bounds endpoint index for `role`.
    EndpointIndexOutOfBounds {
        /// Target endpoint role.
        role: BaseEndpointRole,
        /// Requested zero-based endpoint index.
        endpoint_index: usize,
        /// Configured endpoint count for `role`.
        endpoint_count: usize,
    },
}

/// Boundary constructor parameters for [`BaseJsonRpcRequest::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseJsonRpcRequestConstructorParams {
    /// Non-zero JSON-RPC correlation identifier (`>= 1`).
    pub request_id: u64,
    /// Closed read-only JSON-RPC method identifier.
    pub method: BaseJsonRpcMethod,
    /// Positional JSON-RPC `2.0` array parameters (`serde_json::Value::Array`).
    pub params_json: Value,
    /// Target endpoint role (`QuorumRpc` or `ArchiveHistory`).
    pub endpoint_role: BaseEndpointRole,
}

/// Two-arm boundary constructor return type for [`BaseJsonRpcRequest::try_new`].
pub type BaseJsonRpcRequestReturn = Result<BaseJsonRpcRequest, BaseRpcTransportDomainError>;

/// Validated outbound JSON-RPC `2.0` request value object (`XA-01@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseJsonRpcRequest {
    pub(super) request_id: u64,
    pub(super) method: BaseJsonRpcMethod,
    pub(super) params_json: Value,
    pub(super) endpoint_role: BaseEndpointRole,
}

/// Validated decoded JSON-RPC `2.0` response value object (`XA-01@v2`, `XA-06@v3`, `XA-10@v3`, `XA-11@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseJsonRpcResponse {
    pub(super) request_id: u64,
    pub(super) result_json: Value,
    pub(super) observed_wall_clock_unix_millis: u64,
    pub(super) attempts_made: u8,
    pub(super) endpoint_role: BaseEndpointRole,
    pub(super) endpoint_index: usize,
}

/// Two-arm boundary constructor return type for [`BaseTlsChannelPolicy::try_from_settings`].
pub type BaseTlsChannelPolicyReturn = Result<BaseTlsChannelPolicy, Box<BaseChainErrorDetail>>;

/// Validated `0-RTT`-rejecting `XA-11@v2` TLS 1.3 channel policy derived from [`BaseChainAdapterSettings`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseTlsChannelPolicy {
    pub(super) profile_form: TlsProfileDescriptorFormDescriptor,
    pub(super) profile_view: TlsProfileDescriptorView,
}

/// Two-arm boundary constructor return type for [`BaseRpcTransportConfig::try_new`].
pub type BaseRpcTransportConfigReturn = Result<BaseRpcTransportConfig, Box<BaseChainErrorDetail>>;

/// Validated Stage-1 `Base` JSON-RPC transport configuration binding TLS policy, freshness bounds, and optional retry-backoff bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseRpcTransportConfig {
    pub(super) settings: BaseChainAdapterSettings,
    pub(super) tls_policy: BaseTlsChannelPolicy,
    pub(super) freshness_window_bounds: FreshnessWindowBounds,
    pub(super) retry_backoff_bounds: Option<RetryBackoffBounds>,
}

/// Parameters consumed by [`super::decode_json_rpc_response_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeJsonRpcResponseParams {
    /// Target endpoint role for structured transport error reporting.
    pub endpoint_role: BaseEndpointRole,
    /// Expected JSON-RPC correlation identifier matching the outbound request.
    pub expected_request_id: u64,
    /// Pre-parse byte ceiling (`1..=MAX_RPC_RESPONSE_BYTES`).
    pub max_response_bytes: usize,
    /// Number of bounded attempts made before decoding this response.
    pub attempts_made: u8,
    /// Optional validated HTTP status code returned alongside the body.
    pub http_status_code: Option<BaseHttpStatusCode>,
}

/// Two-arm return type of [`super::decode_json_rpc_response_bytes`].
pub type DecodeJsonRpcResponseReturn = Result<Value, Box<BaseChainErrorDetail>>;

/// Two-arm return type of [`super::classify_http_status`].
pub type ClassifyHttpStatusReturn =
    Result<(BaseHttpStatusCode, BaseHttpRetryDisposition), Box<BaseChainErrorDetail>>;

/// Two-arm return type of [`super::classify_tls_negotiation`].
pub type ClassifyTlsNegotiationReturn = Result<(), Box<BaseChainErrorDetail>>;

/// Parameters passed to [`IBaseRpcWireExchange::send_json_rpc_post`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseRpcWireRequestParams {
    /// Target endpoint role.
    pub endpoint_role: BaseEndpointRole,
    /// Validated HTTPS endpoint URL.
    pub endpoint_url: HttpsRpcEndpointUrl,
    /// Validated `0-RTT`-rejecting `XA-11@v2` TLS 1.3 channel policy.
    pub tls_policy: BaseTlsChannelPolicy,
    /// Per-call deadline in milliseconds.
    pub call_deadline_millis: u64,
    /// Pre-parse response byte ceiling.
    pub max_response_bytes: usize,
}

/// Raw wire response returned by [`IBaseRpcWireExchange::send_json_rpc_post`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseRpcWireResponse {
    /// Closed TLS 1.3 handshake negotiation outcome.
    pub tls_verdict: BaseTlsNegotiationVerdict,
    /// Raw HTTP status code returned by the peer.
    pub http_status_code: u16,
    /// Raw response body bytes subject to [`super::decode_json_rpc_response_bytes`].
    pub body_bytes: Vec<u8>,
}

/// Closed wire-level transport fault returned by [`IBaseRpcWireExchange::send_json_rpc_post`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseRpcWireFault {
    /// TLS 1.3 handshake refused by policy (`XA-11@v2`).
    TlsRefused(BaseTlsNegotiationVerdict),
    /// TCP or HTTPS connection refused.
    ConnectionRefused,
    /// Per-call deadline elapsed before response completion (`XA-06@v3`, `XA-10@v3`).
    CallDeadlineExpired,
    /// Response stream exceeded configured byte ceiling (`XA-01@v2`).
    ResponseOversized,
}

/// Two-arm return type of [`IBaseRpcWireExchange::send_json_rpc_post`].
pub type BaseRpcWireExchangeReturn = Result<BaseRpcWireResponse, BaseRpcWireFault>;

/// Heap-allocated, pinned, sendable future resolving to [`BaseRpcWireExchangeReturn`] for `'a`.
pub type BaseRpcWireExchangeFuture<'a> =
    Pin<Box<dyn Future<Output = BaseRpcWireExchangeReturn> + Send + 'a>>;

/// Dynamically dispatchable internal wire-exchange seam isolating private HTTPS/TLS 1.3 I/O from deterministic tests.
pub trait IBaseRpcWireExchange: Send + Sync {
    /// Sends a JSON-RPC `2.0` HTTPS POST request and resolves cancel-safely with zero lock guards across `.await`.
    fn send_json_rpc_post<'a>(
        &'a self,
        params: BaseRpcWireRequestParams,
        body_bytes: Vec<u8>,
    ) -> BaseRpcWireExchangeFuture<'a>;
}

/// Collaborator bag consumed by [`super::execute_base_json_rpc`].
pub struct BaseRpcTransportDeps {
    /// Split `clock-port` family call collaborator table (`read_clock` / `wait_clock_retry`).
    pub clock_deps: CallClockDeps,
    /// Uniquely owned dynamically dispatchable HTTPS/TLS wire-exchange seam.
    pub wire_exchange: Box<dyn IBaseRpcWireExchange>,
}

impl fmt::Debug for BaseRpcTransportDeps {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BaseRpcTransportDeps")
            .field("clock_deps", &self.clock_deps)
            .finish_non_exhaustive()
    }
}

/// Configuration and authority parameters consumed by [`super::execute_base_json_rpc`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseRpcTransportParams {
    /// Validated transport configuration binding TLS policy, freshness window, and optional retry backoff.
    pub config: BaseRpcTransportConfig,
    /// Selected `clock-port` member identifier.
    pub clock_identifier: ClockIdentifier,
    /// Least-authority clock scope for synchronous `read_clock` calls.
    pub clock_read_authority: ClockAuthorityScope,
    /// Least-authority clock scope for asynchronous `wait_clock_retry` calls.
    pub clock_wait_authority: ClockAuthorityScope,
    /// Zero-based endpoint index into the configured endpoint list for `payload.request.endpoint_role()`.
    pub endpoint_index: usize,
    /// Pre-parse response byte ceiling (`1..=MAX_RPC_RESPONSE_BYTES`).
    pub max_response_bytes: usize,
}

/// Per-invocation request and clock-correlation payload consumed by [`super::execute_base_json_rpc`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseRpcTransportPayload {
    /// Validated outbound JSON-RPC `2.0` request.
    pub request: BaseJsonRpcRequest,
    /// Template `CallClockPayload` supplying the `StageIdempotencyKey` correlation context.
    pub clock_invocation_template: CallClockPayload,
    /// Per-attempt additive jitter in milliseconds (`0..=retry_max_backoff_millis`) for `XA-10@v3` retry waits.
    pub retry_jitter_millis_per_attempt: Vec<u64>,
}

/// Direct two-arm return type of [`super::execute_base_json_rpc`].
pub type ExecuteBaseJsonRpcReturn = Result<BaseJsonRpcResponse, Box<BaseChainErrorDetail>>;

/// Heap-allocated, pinned, sendable future resolving to [`ExecuteBaseJsonRpcReturn`] for `'a`.
pub type ExecuteBaseJsonRpcFuture<'a> =
    Pin<Box<dyn Future<Output = ExecuteBaseJsonRpcReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature matching [`super::execute_base_json_rpc`].
pub type ExecuteBaseJsonRpcFn = for<'a> fn(
    &'a BaseRpcTransportDeps,
    BaseRpcTransportParams,
    BaseRpcTransportPayload,
) -> ExecuteBaseJsonRpcFuture<'a>;

/// Named `proptest` strategy alias generating raw JSON-RPC response byte slices.
#[cfg(any(test, feature = "test-support"))]
pub type BaseRpcResponseBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Persisted fuzz regression input replayed by unit tests and `fuzz/fuzz_targets/rpc_transport.rs` (`XA-01@v2`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseRpcTransportFuzzRegressionCase {
    /// Reduced untrusted raw response bytes that must be safely handled (and refused) without panicking.
    pub raw_input: Vec<u8>,
}
