//! Public tracing and BEP-3 HTTP / BEP-15 UDP tracker wire-framing constants,
//! constructor parameters, return alias, and post-fold `IDiscoveryPort`
//! [`TrackerDiscoveryAdapter`] type for [`super`].

use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockIdentifier, RetryBackoffBounds};
use discovery_port::declaration::DiscoveryDeclaration;
use protocol_products::swarm_locators::BTIH_V1_BYTE_LENGTH;

use crate::error::TrackerDiscoveryError;
use crate::settings::TrackerDiscoverySettings;

/// Fixed `tracing` target used by all `adapter-discovery-tracker` spans and structured events (`RO-04`, `RO-05@v2`).
pub const TRACKER_DISCOVERY_TRACING_TARGET: &str = "adapter_discovery_tracker::adapter";

/// Fixed BitTorrent v1 SHA-1 infohash byte length (`20`, matching [`BTIH_V1_BYTE_LENGTH`]).
pub const TRACKER_BTIH_V1_BYTE_LENGTH: usize = 20_usize;

/// Fixed BEP-15 UDP tracker magic protocol identifier (`0x0000_0417_2710_1980`).
pub const TRACKER_BEP15_PROTOCOL_ID: u64 = 0x0000_0417_2710_1980_u64;

/// Fixed BEP-15 UDP tracker `connect` action code (`0`).
pub const TRACKER_BEP15_ACTION_CONNECT: u32 = 0_u32;

/// Fixed BEP-15 UDP tracker `announce` action code (`1`).
pub const TRACKER_BEP15_ACTION_ANNOUNCE: u32 = 1_u32;

/// Fixed BEP-15 UDP tracker `error` action code (`3`).
pub const TRACKER_BEP15_ACTION_ERROR: u32 = 3_u32;

/// Fixed BEP-23 / BEP-15 compact IPv4 peer record byte length (`6`: `4`-byte IPv4 + `2`-byte big-endian port).
pub const TRACKER_COMPACT_IPV4_PEER_BYTES: usize = 6_usize;

/// Fixed BEP-7 compact IPv6 peer record byte length (`18`: `16`-byte IPv6 + `2`-byte big-endian port).
pub const TRACKER_COMPACT_IPV6_PEER_BYTES: usize = 18_usize;

const _: () = assert!(TRACKER_BTIH_V1_BYTE_LENGTH == BTIH_V1_BYTE_LENGTH);

/// Constructor parameters for [`TrackerDiscoveryAdapter::try_new`] (omitting `Clone` and `Default`).
#[derive(Debug)]
pub struct TrackerDiscoveryAdapterConstructorParams {
    /// Admitted tracker discovery configuration bounds and `http://`/`udp://` endpoint URLs.
    pub settings: TrackerDiscoverySettings,
    /// Pre-wired split `clock-port` collaborator table uniquely owning `ClockPortHandle`.
    pub clock_deps: CallClockDeps,
    /// Selected [`ClockIdentifier`] wired inside `clock_deps`.
    pub clock_identifier: ClockIdentifier,
}

/// Two-arm return alias for [`TrackerDiscoveryAdapter::try_new`].
pub type TrackerDiscoveryAdapterReturn = Result<TrackerDiscoveryAdapter, TrackerDiscoveryError>;

/// Validated post-fold `IDiscoveryPort` process-boundary adapter for `DiscoveryIdentifier::Tracker`
/// (`Send + Sync + 'static`, `!Clone`, zero `Arc`/`Rc`, zero `unsafe`, zero production `Default`;
/// `SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, XA-04@v4, XA-10@v3, BRANCH-ADAPTER-TRY-NEW-VALID, BRANCH-ADAPTER-TRY-NEW-CLOCK-UNWIRED-OR-INSUFFICIENT
/// // Contract: TrackerDiscoveryAdapter::try_new constructs a zero-retry adapter under least-authority MonotonicReadOnly with retry_bounds == None, derives member_declaration matching settings, and refuses unwired clock identifiers fail-closed.
/// // Arrange: zero-retry admitted TrackerDiscoverySettings, a MonotonicReadOnly ClockPortSubstitute wired in CallClockDeps, and an empty unwired CallClockDeps.
/// // Act: construct TrackerDiscoveryAdapter with the wired clock and with the unwired clock.
/// // Assert: wired construction succeeds with retry_bounds() == None, clock_identifier() == OsClock, and member_declaration().max_candidates_per_query() == settings.max_candidates_per_query().get(); unwired construction fails with InnerClockFailure.
/// # #[cfg(feature = "test-support")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::{BTreeMap, BTreeSet};
/// use adapter_discovery_tracker::adapter::{
///     TrackerDiscoveryAdapter, TrackerDiscoveryAdapterConstructorParams,
/// };
/// use adapter_discovery_tracker::error::TrackerDiscoveryErrorKind;
/// use adapter_discovery_tracker::settings::{
///     AdmitTrackerDiscoverySettingsDeps, AdmitTrackerDiscoverySettingsParams,
///     admit_tracker_discovery_settings,
/// };
/// use clock_port::call::{
///     CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
///     build_wired_clock_member,
/// };
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
///     ClockRequestForm,
/// };
/// use clock_port::port_substitute::{
///     ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
///
/// // Arrange
/// let settings = admit_tracker_discovery_settings(
///     &AdmitTrackerDiscoverySettingsDeps {},
///     AdmitTrackerDiscoverySettingsParams {},
///     serde_json::json!({
///         "tracker_urls": ["http://127.0.0.1:6969/announce"],
///         "max_candidates_per_query": 24,
///         "max_retry_attempts": 0
///     }),
/// )?;
/// let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })?;
/// let sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
///     declaration: Some(clock_decl.clone()),
///     ..Default::default()
/// });
/// let wired_clock = build_call_clock_deps(
///     BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         build_wired_clock_member(
///             Box::new(sub),
///             WiredClockMemberOverrides {
///                 declaration: Some(clock_decl),
///             },
///         ),
///     )]),
///     CallClockDepsOverrides::default(),
/// );
/// let empty_clock = build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default());
///
/// // Act
/// let adapter = TrackerDiscoveryAdapter::try_new(TrackerDiscoveryAdapterConstructorParams {
///     settings: settings.clone(),
///     clock_deps: wired_clock,
///     clock_identifier: ClockIdentifier::OsClock,
/// })?;
/// let unwired_err = TrackerDiscoveryAdapter::try_new(TrackerDiscoveryAdapterConstructorParams {
///     settings: settings.clone(),
///     clock_deps: empty_clock,
///     clock_identifier: ClockIdentifier::OsClock,
/// })
/// .expect_err("unwired clock must be refused");
///
/// // Assert
/// assert_eq!(adapter.settings(), &settings);
/// assert_eq!(adapter.member_declaration().identifier(), DiscoveryIdentifier::Tracker);
/// assert_eq!(
///     adapter.member_declaration().max_candidates_per_query(),
///     settings.max_candidates_per_query().get()
/// );
/// assert_eq!(adapter.clock_identifier(), ClockIdentifier::OsClock);
/// assert_eq!(adapter.retry_bounds(), None);
/// assert_eq!(unwired_err.kind(), TrackerDiscoveryErrorKind::InnerClockFailure);
/// Ok(())
/// # }
/// # #[cfg(not(feature = "test-support"))]
/// # fn main() {}
/// ```
#[derive(Debug)]
pub struct TrackerDiscoveryAdapter {
    pub(super) settings: TrackerDiscoverySettings,
    pub(super) member_declaration: DiscoveryDeclaration,
    pub(super) clock_deps: CallClockDeps,
    pub(super) clock_identifier: ClockIdentifier,
    pub(super) retry_bounds: Option<RetryBackoffBounds>,
}
