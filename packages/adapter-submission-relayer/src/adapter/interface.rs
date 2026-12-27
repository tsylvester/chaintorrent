//! Public constants, closed wire-response status identifier, wire-decoder surface, inner-dependency bundle, adapter struct, and `test-support` transport injection types for [`super`].

use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::future::Future;
#[cfg(any(test, feature = "test-support"))]
use std::pin::Pin;
use std::sync::Mutex;

use chain_forms_port::call::ChainFormsCallDeps;
use chain_port::call::{ChainCallDeps, ChainEndpointOrdinal};
use chain_port::ledger_views::ChainIdentifier;
use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;
use protocol_products::deployment_identity::{PrincipalId, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace, IntentNonce};
use signature_port::call::SignatureCallDeps;
#[cfg(any(test, feature = "test-support"))]
use signature_port::declaration::VerifyingKeyProduct;
use submission_port::declaration::{
    SubmissionDeduplicationKey, SubmissionFinalityMode, SubmissionMemberDeclaration,
    SubmissionOperationKind, SubmissionReceipt,
};
use submission_port::port::{
    SubmissionAbsentStatus, SubmissionObservedRefusal, SubmissionPendingStatus,
};

use crate::error::RelayerSubmissionError;
#[cfg(any(test, feature = "test-support"))]
use crate::error::RelayerTransportStage;
use crate::settings::{MAX_RELAYER_RESPONSE_BODY_BYTES, RelayerSubmissionSettings};

/// Direct `tracing` target emitted by `adapter-submission-relayer/adapter` spans and events (`RO-05`).
pub const RELAYER_ADAPTER_TRACING_TARGET: &str = "adapter_submission_relayer::adapter";

/// Outer `tracing` span name wrapping every `ISubmissionPort::invoke` execution (`RO-05`).
pub const RELAYER_INVOKE_SPAN_NAME: &str = "adapter_submission_relayer.invoke";

/// Inner `tracing` span name wrapping declared inner family-port calls (`RO-05`).
pub const RELAYER_INNER_CALL_SPAN_NAME: &str = "adapter_submission_relayer.inner_call";

/// Maximum byte ceiling accepted by `fuzz/fuzz_targets/adapter.rs` (`263_168` bytes, `RO-04`).
pub const MAX_RELAYER_ADAPTER_FUZZ_INPUT_BYTES: usize = MAX_RELAYER_RESPONSE_BODY_BYTES + 1_024;

/// Additive relayer HTTP/JSON wire-response envelope schema version admitted by [`super::decode_relayer_wire_response`].
pub const RELAYER_WIRE_ENVELOPE_SCHEMA_VERSION_V1: &str = "v1";

/// Closed wire-response status identifier returned inside the relayer JSON response envelope (`LC-13@v3`, `LC07@v3`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: LC-13@v3, XA-04, BRANCH-ADAPTER-WIRE-STATUS-ORDER-SPELLING-AND-CODE, BRANCH-ADAPTER-WIRE-STATUS-ADMIT-OR-REFUSE
/// // Contract: RelayerWireResponseStatus enumerates all six statuses in ascending Ord and nonzero wire_code order, round-trips spellings and codes, and refuses unknown inputs.
/// // Arrange: RelayerWireResponseStatus::ALL, unknown name "unknown_status", and reserved wire code 0_u8.
/// // Act: inspect name(), wire_code(), Display, try_from_name, try_from_wire_code, and invalid admissions.
/// // Assert: wire codes are 1..=6, valid admissions round-trip, and invalid inputs return WireResponseRejected(UnknownFieldCode).
/// use adapter_submission_relayer::adapter::RelayerWireResponseStatus;
/// use adapter_submission_relayer::error::{
///     RelayerSubmissionCause, RelayerWireResponseRejection,
/// };
///
/// // Arrange
/// let all = RelayerWireResponseStatus::ALL;
///
/// // Act
/// let codes: Vec<u8> = all.iter().map(|s| s.wire_code()).collect();
/// let round_trip_name = RelayerWireResponseStatus::try_from_name("accepted_receipt")?;
/// let round_trip_code = RelayerWireResponseStatus::try_from_wire_code(6_u8)?;
/// let bad_name = RelayerWireResponseStatus::try_from_name("unknown_status");
/// let bad_code = RelayerWireResponseStatus::try_from_wire_code(0_u8);
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]);
/// assert_eq!(round_trip_name, RelayerWireResponseStatus::AcceptedReceipt);
/// assert_eq!(round_trip_name.to_string(), "accepted_receipt");
/// assert_eq!(round_trip_code, RelayerWireResponseStatus::TransientUnavailable);
/// assert!(matches!(
///     bad_name,
///     Err(ref err) if matches!(
///         err.cause(),
///         RelayerSubmissionCause::WireResponseRejected {
///             rejection: RelayerWireResponseRejection::UnknownFieldCode,
///             ..
///         }
///     )
/// ));
/// assert!(matches!(
///     bad_code,
///     Err(ref err) if matches!(
///         err.cause(),
///         RelayerSubmissionCause::WireResponseRejected {
///             rejection: RelayerWireResponseRejection::UnknownFieldCode,
///             ..
///         }
///     )
/// ));
/// # Ok::<(), adapter_submission_relayer::error::RelayerSubmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelayerWireResponseStatus {
    /// Positive receipt accepted by the relayer (`"accepted_receipt"`, `1_u8`).
    AcceptedReceipt,
    /// Submission is still pending confirmation (`"pending"`, `2_u8`).
    Pending,
    /// Submission is absent at the relayer (`"absent"`, `3_u8`).
    Absent,
    /// Objective data-only outside-service refusal (`"observed_refusal"`, `4_u8`).
    ObservedRefusal,
    /// Relayer policy refusal envelope (`"policy_refused"`, `5_u8`).
    PolicyRefused,
    /// Transient relayer unavailability (`"transient_unavailable"`, `6_u8`).
    TransientUnavailable,
}

/// Named two-arm return alias for [`RelayerWireResponseStatus`] boundary admission.
pub type RelayerWireResponseStatusAdmissionReturn =
    Result<RelayerWireResponseStatus, RelayerSubmissionError>;

/// Fieldless collaborator slot for [`super::decode_relayer_wire_response`] (pure bounded wire validation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayerWireDecodeDeps {}

/// Bounded validation parameters for [`super::decode_relayer_wire_response`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerWireDecodeParams {
    /// Submission operation whose wire response is being decoded.
    pub operation: SubmissionOperationKind,
    /// Declared finality mode governing the expected receipt form.
    pub finality_mode: SubmissionFinalityMode,
    /// Minimum confirmation tier enforced on `ConfirmedSettlement` receipts.
    pub minimum_confirmation_tier: SettlementTierIdentifier,
    /// Expected signature-independent explicit-`IntentNonce` deduplication key (`X33@v3`).
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Maximum admitted wire response body byte length (`1..=MAX_RELAYER_RESPONSE_BODY_BYTES`).
    pub max_response_body_bytes: usize,
    /// Maximum permitted sponsorship units consumed (`LC-10`, `LC07@v3`).
    pub max_sponsor_units: u64,
    /// Minimum observation timestamp in Unix milliseconds rejecting backdated responses.
    pub min_observed_at_unix_millis: u64,
}

/// Borrowed untrusted HTTP status and raw wire body payload for [`super::decode_relayer_wire_response`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayerWireDecodePayload<'a> {
    /// Observed HTTP status code from the relayer response.
    pub http_status_code: u16,
    /// Untrusted raw HTTP response body bytes bounded before UTF-8/JSON parsing (`RO-04`, `XA-04`).
    pub raw_body: &'a [u8],
}

/// Closed four-arm decoded relayer wire response matching [`submission_port::port::SubmissionOutput`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayerWireResponse {
    /// Validated positive [`SubmissionReceipt`].
    Receipt(SubmissionReceipt),
    /// Validated non-terminal [`SubmissionPendingStatus`].
    Pending(SubmissionPendingStatus),
    /// Validated absence [`SubmissionAbsentStatus`].
    Absent(SubmissionAbsentStatus),
    /// Validated data-only [`SubmissionObservedRefusal`].
    ObservedRefusal(SubmissionObservedRefusal),
}

/// Direct two-arm return alias for [`super::decode_relayer_wire_response`].
pub type RelayerWireDecodeReturn = Result<RelayerWireResponse, RelayerSubmissionError>;

/// Standalone four-slot function-pointer signature matching [`super::decode_relayer_wire_response`].
pub type DecodeRelayerWireResponseFn = fn(
    &RelayerWireDecodeDeps,
    RelayerWireDecodeParams,
    RelayerWireDecodePayload<'_>,
) -> RelayerWireDecodeReturn;

/// Pre-folded `chain-port` target endpoint binding for one admitted `CAIP-2` chain namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayerChainTargetBinding {
    /// Target chain member identifier (`Base` or `ChainPq`).
    pub identifier: ChainIdentifier,
    /// Validated zero-based endpoint ordinal registered inside `ChainCallDeps`.
    pub endpoint_ordinal: ChainEndpointOrdinal,
}

/// Declared inner family-port call tables wired by the composition root into [`RelayerSubmissionAdapter`].
pub struct RelayerSubmissionAdapterInnerDeps {
    /// Wired `clock-port/call` collaborator table (`read_clock`, `wait_clock_retry`).
    pub clock_deps: CallClockDeps,
    /// Selected `clock-port` member identifier.
    pub clock_identifier: ClockIdentifier,
    /// Granted least-authority clock scope.
    pub clock_authority_scope: ClockAuthorityScope,
    /// Wired `idempotency-store-port/call` collaborator table.
    pub idempotency_store_deps: IdempotencyStoreCallDeps,
    /// Holder-scoped `idempotency-store-port/call` parameters.
    pub idempotency_store_call_params: IdempotencyStoreCallParams,
    /// Wired `signature-port/call` collaborator table.
    pub signature_deps: SignatureCallDeps,
    /// Wired `chain-forms-port/call` collaborator table.
    pub chain_forms_deps: ChainFormsCallDeps,
    /// Wired `chain-port/call` collaborator table.
    pub chain_deps: ChainCallDeps,
    /// Pre-folded mapping from each admitted `CAIP-2` namespace to its `chain-port` endpoint binding.
    pub chain_targets: BTreeMap<Caip2ChainNamespace, RelayerChainTargetBinding>,
}

/// Constructor parameters for [`RelayerSubmissionAdapter::try_new`] and [`RelayerSubmissionAdapter::try_new_with_transport`].
pub struct RelayerSubmissionAdapterConstructorParams {
    /// Validated pre-fold relayer settings from [`crate::settings`].
    pub settings: RelayerSubmissionSettings,
    /// Requested submission finality mode (`Compensable` or `Resumable`; `Terminal` refused).
    pub finality_mode: SubmissionFinalityMode,
    /// Declared inner family-port call tables.
    pub inner_deps: RelayerSubmissionAdapterInnerDeps,
}

/// Direct two-arm return alias for [`RelayerSubmissionAdapter::try_new`] and [`RelayerSubmissionAdapter::try_new_with_transport`].
pub type RelayerSubmissionAdapterTryNewReturn =
    Result<RelayerSubmissionAdapter, RelayerSubmissionError>;

/// Private per-identity `LC-10` quota-window spend and intent counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RelayerIdentityWindowAccounting {
    pub(super) window_start_unix_seconds: u64,
    pub(super) units_spent: u64,
    pub(super) intents_submitted: u32,
}

/// Private provisional-reservation entry keyed by [`SubmissionDeduplicationKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RelayerProvisionalReservation {
    pub(super) reserved_units: u64,
    pub(super) committed: bool,
}

/// Private single-owner accounting state protected by `std::sync::Mutex` (never held across `.await`).
#[derive(Debug)]
pub(super) struct RelayerAccountingState {
    pub(super) nonce_floors: BTreeMap<(Caip2ChainId, PrincipalId), IntentNonce>,
    pub(super) global_window_start_unix_seconds: u64,
    pub(super) global_window_units_spent: u64,
    pub(super) per_identity_windows:
        BTreeMap<(Caip2ChainId, PrincipalId), RelayerIdentityWindowAccounting>,
    pub(super) provisional_reservations:
        BTreeMap<SubmissionDeduplicationKey, RelayerProvisionalReservation>,
}

/// Private transport backend dispatching either live `XA-11@v2` TLS 1.3 over `tokio::net` or a `test-support` [`IRelayerWireTransport`].
pub(super) enum RelayerTransportBackend {
    /// Production `XA-11@v2` `0-RTT`-rejecting TLS 1.3 + pinned pure `ML-DSA-87` transport over `tokio::net`/`tokio::io`.
    LiveTls13,
    /// Deterministic in-process `test-support` transport substitute (`zero Arc`).
    #[cfg(any(test, feature = "test-support"))]
    Injected(Box<dyn IRelayerWireTransport>),
}

/// Sponsored explicit-`IntentNonce` `ISubmissionPort` adapter (`SubmissionIdentifier::Relayer`, `SubmissionFundingMode::Sponsored`).
pub struct RelayerSubmissionAdapter {
    pub(super) declaration: SubmissionMemberDeclaration,
    pub(super) settings: RelayerSubmissionSettings,
    pub(super) inner_deps: RelayerSubmissionAdapterInnerDeps,
    pub(super) accounting: Mutex<RelayerAccountingState>,
    pub(super) transport: RelayerTransportBackend,
}

/// Private-vendor-free outbound wire request passed to [`IRelayerWireTransport::exchange`] under `test-support`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerWireTransportRequest {
    /// Target normalized `https://` relayer endpoint URL.
    pub endpoint_url: String,
    /// Target submission operation kind.
    pub operation: SubmissionOperationKind,
    /// Target declared finality mode.
    pub finality_mode: SubmissionFinalityMode,
    /// Expected signature-independent explicit-`IntentNonce` deduplication key.
    pub deduplication_key: SubmissionDeduplicationKey,
    /// Effective request deadline in milliseconds.
    pub deadline_millis: u64,
    /// Configured maximum response body bytes ceiling.
    pub max_response_body_bytes: usize,
    /// Canonical framed request body bytes (empty on read-only `QueryReceipt`).
    pub framed_request_bytes: Vec<u8>,
}

/// Private-vendor-free inbound wire response returned by [`IRelayerWireTransport::exchange`] under `test-support`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerWireTransportResponse {
    /// Observed HTTP status code.
    pub http_status_code: u16,
    /// Raw HTTP response body bytes passed directly to [`super::decode_relayer_wire_response`].
    pub raw_body: Vec<u8>,
}

/// Closed deterministic transport failure injected by [`IRelayerWireTransport::exchange`] under `test-support`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayerWireTransportFailure {
    /// `XA-11@v2` TLS 1.3 handshake or pinned pure `ML-DSA-87` verification rejection ahead of dispatch.
    TlsRejected {
        /// Transport stage that refused the TLS peer.
        stage: RelayerTransportStage,
    },
    /// Transport fault occurring strictly before irreversible outbound dispatch.
    PreDispatchFault {
        /// Transport stage at which the pre-dispatch fault occurred.
        stage: RelayerTransportStage,
        /// Optional HTTP status code.
        http_status_code: Option<u16>,
        /// Optional bounded retry-after seconds.
        retry_after_seconds: Option<u64>,
    },
    /// Transport fault or connection drop occurring after irreversible outbound dispatch.
    InFlightFault {
        /// Transport stage at which the in-flight fault occurred.
        stage: RelayerTransportStage,
    },
}

/// Direct two-arm return alias for [`IRelayerWireTransport::exchange`].
#[cfg(any(test, feature = "test-support"))]
pub type RelayerWireTransportReturn =
    Result<RelayerWireTransportResponse, RelayerWireTransportFailure>;

/// Heap-allocated `Send` future returned by [`IRelayerWireTransport::exchange`].
#[cfg(any(test, feature = "test-support"))]
pub type RelayerWireTransportFuture<'a> =
    Pin<Box<dyn Future<Output = RelayerWireTransportReturn> + Send + 'a>>;

/// Private-vendor-free deterministic in-process transport injection trait behind `test-support`.
#[cfg(any(test, feature = "test-support"))]
pub trait IRelayerWireTransport: Send + Sync {
    /// Executes one deterministic in-process wire exchange.
    fn exchange<'a>(
        &'a self,
        request: RelayerWireTransportRequest,
    ) -> RelayerWireTransportFuture<'a>;

    /// Whether `ISubmissionPort::invoke` enforces exact pinned key-commitment equality with `settings.tls_profile()`.
    ///
    /// Defaults to `true` (matching production behavior); contract runners supplying randomized valid TLS profiles may override to `false`.
    fn enforces_settings_tls_pin(&self) -> bool {
        true
    }

    /// Optional sponsor [`VerifyingKeyProduct`] lookup used to exercise live `call_signature` verification over `SponsorshipEnvelopeView::encode_unsigned_envelope_frame`.
    fn resolve_sponsor_verifying_key(
        &self,
        _sponsor_key_commitment: &[u8; 64],
    ) -> Option<VerifyingKeyProduct> {
        None
    }
}

/// Persisted reduced fuzz regression fixture replayed by `adapter` unit tests and `fuzz/fuzz_targets/adapter.rs`.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayerAdapterFuzzRegressionCase {
    /// Observed HTTP status code passed to [`super::decode_relayer_wire_response`].
    pub http_status_code: u16,
    /// Untrusted raw wire response body bytes passed to [`super::decode_relayer_wire_response`].
    pub raw_body: Vec<u8>,
}

/// Named `proptest` boxed strategy alias generating malformed `(http_status_code, raw_body)` wire pairs.
#[cfg(any(test, feature = "test-support"))]
pub type RelayerWireBytesStrategy = BoxedStrategy<(u16, Vec<u8>)>;
