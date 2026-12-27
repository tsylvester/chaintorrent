//! Public constants, pure BEP-11 `ut_pex` four-slot decoder types, cohesive `dyn`-compatible
//! [`IPexExchangeTransport`] port, private-socket [`TokioPexExchangeTransport`], and
//! [`PexDiscoveryAdapter`] surface for [`super`].

use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier, RetryBackoffBounds};
use discovery_port::declaration::DiscoveryDeclaration;
use protocol_products::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, CandidatePeerEndpoint, IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH,
};

use crate::error::PexDiscoveryError;
use crate::settings::PexDiscoverySettings;

/// Direct `tracing` target for structured spans and events emitted by [`super`] (`RO-04`, `RO-05@v2`).
pub const PEX_TELEMETRY_TARGET: &str = "adapter_discovery_pex::adapter";

/// Direct `tracing` span name wrapping each [`discovery_port::port::IDiscoveryPort::invoke`] call (`RO-04`, `RO-05@v2`).
pub const PEX_INVOKE_SPAN_NAME: &str = "discovery_pex_invoke";

/// BEP-10 extended BitTorrent wire-protocol message identifier (`20`).
pub const BEP10_EXTENDED_MESSAGE_ID: u8 = 20_u8;

/// BEP-10 extended handshake message ID (`0`, refused as a `ut_pex` peer-exchange payload).
pub const BEP10_HANDSHAKE_EXTENSION_ID: u8 = 0_u8;

/// Fixed byte length of the BEP-10 extended message header (`[20, ext_id]`).
pub const BEP10_EXTENSION_HEADER_BYTES: usize = 2;

/// Fixed compact IPv4 peer entry byte length (`4`-byte IPv4 octets + `2`-byte big-endian port).
pub const COMPACT_IPV4_PEER_BYTES: usize = IPV4_OCTET_LENGTH.saturating_add(2);

/// Fixed compact IPv6 peer entry byte length (`16`-byte IPv6 octets + `2`-byte big-endian port).
pub const COMPACT_IPV6_PEER_BYTES: usize = IPV6_OCTET_LENGTH.saturating_add(2);

/// Maximum admitted bencode container nesting depth for untrusted BEP-11 `ut_pex` frames.
pub const MAX_BENCODE_NESTING_DEPTH: usize = 16;

/// Fieldless collaborator slot for [`super::decode_ut_pex_message`] (pure frame decoding calls zero injected ports).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeUtPexMessageDeps {}

/// Caller parameters slot for [`super::decode_ut_pex_message`] carrying the admitted `max_pex_message_bytes` ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeUtPexMessageParams {
    /// Admitted per-message BEP-11 `ut_pex` payload byte ceiling (`512..=16_384`).
    pub max_pex_message_bytes: u16,
}

/// Borrowed untrusted BEP-10/BEP-11 `ut_pex` wire-frame payload slot for [`super::decode_ut_pex_message`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeUtPexMessagePayload<'a> {
    /// Raw untrusted wire-frame bytes beginning with the `2`-byte BEP-10 extension header.
    pub raw_frame: &'a [u8],
}

/// Direct two-arm return alias for [`super::decode_ut_pex_message`].
pub type DecodeUtPexMessageReturn = Result<Vec<CandidatePeerEndpoint>, PexDiscoveryError>;

/// Standalone four-slot function-pointer signature implemented by [`super::decode_ut_pex_message`].
pub type DecodeUtPexMessageFn = for<'a> fn(
    &DecodeUtPexMessageDeps,
    DecodeUtPexMessageParams,
    DecodeUtPexMessagePayload<'a>,
) -> DecodeUtPexMessageReturn;

/// Per-round operational bounds passed to [`IPexExchangeTransport::exchange_round`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexExchangeRoundParams {
    /// Maximum concurrent BEP-11 peer-exchange partner fan-out for this round.
    pub max_peer_fan_out: u8,
    /// Maximum admitted BEP-11 `ut_pex` payload byte length per frame.
    pub max_pex_message_bytes: u16,
    /// Zero-based sequential observation round index (`0..max_observation_rounds`).
    pub round_index: u8,
    /// Remaining per-call deadline budget in milliseconds ahead of this exchange round.
    pub remaining_deadline_millis: u64,
}

/// Swarm target payload passed to [`IPexExchangeTransport::exchange_round`] carrying the `20`-byte SHA-1 BitTorrent v1 infohash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexExchangeRoundPayload {
    /// Decoded `20`-byte BitTorrent v1 SHA-1 infohash from [`protocol_products::swarm_locators`].
    pub btih: [u8; BTIH_V1_BYTE_LENGTH],
}

/// Wire-ordered raw BEP-11 `ut_pex` frames and contacted partner count returned by [`IPexExchangeTransport::exchange_round`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PexExchangeRoundOutput {
    /// Raw BEP-11 `ut_pex` wire frames observed in partner-response order.
    pub raw_frames: Vec<Vec<u8>>,
    /// Count of BEP-11 exchange partners contacted during this round (`<= max_peer_fan_out`).
    pub contacted_partner_count: u8,
}

/// Direct two-arm return alias for [`IPexExchangeTransport::exchange_round`].
pub type PexExchangeRoundReturn = Result<PexExchangeRoundOutput, PexDiscoveryError>;

/// Heap-allocated, pinned, sendable future returned by [`IPexExchangeTransport::exchange_round`].
pub type PexExchangeRoundFuture<'a> =
    Pin<Box<dyn Future<Output = PexExchangeRoundReturn> + Send + 'a>>;

/// Cohesive `dyn`-compatible peer-exchange transport port confining OS sockets and `std::io::Error`
/// strictly inside `adapter-discovery-pex` (`SW-02@v3`, `XA-04@v4`).
pub trait IPexExchangeTransport: Send + Sync {
    /// Executes one bounded BEP-11 `ut_pex` observation round for `payload.btih` without leaking
    /// vendor socket types or holding lock guards across `.await`.
    fn exchange_round<'a>(
        &'a self,
        params: PexExchangeRoundParams,
        payload: PexExchangeRoundPayload,
    ) -> PexExchangeRoundFuture<'a>;
}

/// Uniquely owned thread-safe dynamically dispatchable [`IPexExchangeTransport`] handle (`zero Arc`, `zero Rc`).
pub type PexExchangeTransportHandle = Box<dyn IPexExchangeTransport>;

/// Pure configuration parameters constructing [`TokioPexExchangeTransport`] with zero live socket handles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokioPexExchangeTransportParams {
    /// Configured BEP-11 peer-exchange partner socket addresses.
    pub seed_peers: Vec<SocketAddr>,
}

/// Private-socket `tokio::net` implementation of [`IPexExchangeTransport`] (`Send + Sync + 'static`,
/// `!Clone`, zero `Default`, zero network side effects at construction).
#[derive(Debug)]
pub struct TokioPexExchangeTransport {
    pub(super) seed_peers: Vec<SocketAddr>,
}

/// Constructor parameters for [`PexDiscoveryAdapter::try_new`] (`!Clone`, zero `Default`).
pub struct PexDiscoveryAdapterConstructorParams {
    /// Admitted pre-fold PEX discovery settings.
    pub settings: PexDiscoverySettings,
    /// Selected production [`ClockIdentifier`] wired in `clock_deps`.
    pub clock_identifier: ClockIdentifier,
    /// Uniquely owned [`CallClockDeps`] carrying the least-authority `clock-port` handle.
    pub clock_deps: CallClockDeps,
    /// Uniquely owned [`PexExchangeTransportHandle`] executing bounded BEP-11 rounds.
    pub exchange_transport: PexExchangeTransportHandle,
}

impl Debug for PexDiscoveryAdapterConstructorParams {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PexDiscoveryAdapterConstructorParams")
            .field("settings", &self.settings)
            .field("clock_identifier", &self.clock_identifier)
            .finish_non_exhaustive()
    }
}

/// Direct two-arm constructor return alias for [`PexDiscoveryAdapter::try_new`].
pub type PexDiscoveryAdapterConstructReturn = Result<PexDiscoveryAdapter, PexDiscoveryError>;

/// Runtime process-boundary [`discovery_port::port::IDiscoveryPort`] adapter for
/// `DiscoveryIdentifier::Pex` (`Send + Sync + 'static`, `!Clone`, zero `Default`, zero `Arc`,
/// zero `Rc`, zero `unsafe`, zero network I/O or clock reads at construction).
pub struct PexDiscoveryAdapter {
    pub(super) settings: PexDiscoverySettings,
    pub(super) declaration: DiscoveryDeclaration,
    pub(super) clock_identifier: ClockIdentifier,
    pub(super) clock_deps: CallClockDeps,
    pub(super) retry_backoff_bounds: Option<RetryBackoffBounds>,
    pub(super) required_clock_scope: ClockAuthorityScope,
    pub(super) exchange_transport: PexExchangeTransportHandle,
}
