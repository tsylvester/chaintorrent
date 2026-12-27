//! Public tracing/KRPC constants, validated [`DhtDiscoverySocketBinding`], and post-fold
//! `IDiscoveryPort` [`DhtDiscoveryAdapter`] types and return aliases for [`super`].

use std::net::SocketAddr;

use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockIdentifier, RetryBackoffBounds};
use protocol_products::swarm_locators::BTIH_V1_BYTE_LENGTH;

use crate::declaration::DhtDiscoveryDeclaration;
use crate::error::DhtDiscoveryError;
use crate::settings::DhtUdpBindScope;

/// Fixed `tracing` target used by all `adapter-discovery-dht` spans and structured events (`RO-04`, `RO-05@v2`).
pub const DHT_DISCOVERY_TRACING_TARGET: &str = "adapter_discovery_dht::adapter";

/// Fixed BEP 5 mainline DHT `get_peers` `info_hash` byte length (`20`, matching [`BTIH_V1_BYTE_LENGTH`]).
pub const DHT_KRPC_INFO_HASH_BYTES: usize = 20_usize;

/// Fixed BEP 5 mainline DHT KRPC transaction identifier byte length (`2`).
pub const DHT_KRPC_TRANSACTION_ID_BYTES: usize = 2_usize;

/// Fixed BEP 5 compact IPv4 peer record byte length (`6`: `4`-byte IPv4 + `2`-byte big-endian port).
pub const DHT_KRPC_COMPACT_IPV4_PEER_BYTES: usize = 6_usize;

/// Fixed BEP 32 compact IPv6 peer record byte length (`18`: `16`-byte IPv6 + `2`-byte big-endian port).
pub const DHT_KRPC_COMPACT_IPV6_PEER_BYTES: usize = 18_usize;

const _: () = assert!(DHT_KRPC_INFO_HASH_BYTES == BTIH_V1_BYTE_LENGTH);

/// Constructor parameters for [`DhtDiscoverySocketBinding::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtDiscoverySocketBindingParams {
    /// Least-authority local UDP bind scope governing permitted bind and bootstrap addresses.
    pub udp_bind_scope: DhtUdpBindScope,
    /// Local UDP socket address to bind for mainline DHT KRPC queries.
    pub bind_addr: SocketAddr,
    /// Bounded (`MIN_BOOTSTRAP_NODES..=MAX_BOOTSTRAP_NODES`) resolved mainline DHT bootstrap addresses.
    pub bootstrap_addrs: Vec<SocketAddr>,
}

/// Scope-derived constructor parameters for [`DhtDiscoverySocketBinding::for_bind_scope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtDiscoveryScopeBindingParams {
    /// Least-authority local UDP bind scope selecting the local bind IP address.
    pub udp_bind_scope: DhtUdpBindScope,
    /// Local UDP bind port (`0` for OS-assigned ephemeral or `MIN_EXPLICIT_UDP_BIND_PORT..=MAX_UDP_BIND_PORT`).
    pub udp_bind_port: u16,
    /// Bounded (`MIN_BOOTSTRAP_NODES..=MAX_BOOTSTRAP_NODES`) resolved mainline DHT bootstrap addresses.
    pub bootstrap_addrs: Vec<SocketAddr>,
}

/// Two-arm return alias for [`DhtDiscoverySocketBinding::try_new`] and [`DhtDiscoverySocketBinding::for_bind_scope`].
pub type DhtDiscoverySocketBindingReturn = Result<DhtDiscoverySocketBinding, DhtDiscoveryError>;

/// Validated local UDP bind address and resolved bootstrap address list carrying zero live OS socket handle (`SW-02@v3`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, XA-04@v4, BRANCH-SOCKET-BINDING-VALID, BRANCH-SOCKET-BINDING-SCOPE-VIOLATION
/// // Contract: DhtDiscoverySocketBinding::for_bind_scope derives 127.0.0.1:0 under LoopbackOnly, admits loopback bootstrap targets, and refuses non-loopback bootstrap targets fail-closed.
/// // Arrange: one loopback bootstrap SocketAddr 127.0.0.1:6881 and one public SocketAddr 1.1.1.1:6881 under DhtUdpBindScope::LoopbackOnly.
/// // Act: construct both bindings via DhtDiscoverySocketBinding::for_bind_scope.
/// // Assert: loopback binding succeeds with bind_addr 127.0.0.1:0 and bootstrap_addrs [127.0.0.1:6881], while non-loopback binding fails with UdpSocketIo / Bind / AddressNotAvailable.
/// use std::net::{IpAddr, Ipv4Addr, SocketAddr};
/// use adapter_discovery_dht::adapter::{
///     DhtDiscoveryScopeBindingParams, DhtDiscoverySocketBinding,
/// };
/// use adapter_discovery_dht::error::{
///     DhtDiscoveryError, DhtDiscoveryFailureKind, DhtSocketErrorKind, DhtSocketPhase,
/// };
/// use adapter_discovery_dht::settings::DhtUdpBindScope;
///
/// // Arrange
/// let loopback_bootstrap = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6_881);
/// let public_bootstrap = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 6_881);
///
/// // Act
/// let ok_binding = DhtDiscoverySocketBinding::for_bind_scope(DhtDiscoveryScopeBindingParams {
///     udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
///     udp_bind_port: 0,
///     bootstrap_addrs: vec![loopback_bootstrap],
/// })?;
/// let err_binding = DhtDiscoverySocketBinding::for_bind_scope(DhtDiscoveryScopeBindingParams {
///     udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
///     udp_bind_port: 0,
///     bootstrap_addrs: vec![public_bootstrap],
/// });
///
/// // Assert
/// assert_eq!(
///     ok_binding.bind_addr(),
///     SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
/// );
/// assert_eq!(ok_binding.bootstrap_addrs(), &[loopback_bootstrap]);
/// let err = err_binding.expect_err("non-loopback bootstrap refused under LoopbackOnly");
/// assert_eq!(err.kind(), DhtDiscoveryFailureKind::UdpSocketIo);
/// assert_eq!(err.socket_phase(), Some(DhtSocketPhase::Bind));
/// assert_eq!(err.socket_error_kind(), Some(DhtSocketErrorKind::AddressNotAvailable));
/// assert_eq!(err.raw_os_code(), None);
/// # Ok::<(), DhtDiscoveryError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DhtDiscoverySocketBinding {
    pub(super) bind_addr: SocketAddr,
    pub(super) bootstrap_addrs: Vec<SocketAddr>,
}

/// Constructor parameters for [`DhtDiscoveryAdapter::try_new`].
#[derive(Debug)]
pub struct DhtDiscoveryAdapterConstructorParams {
    /// Settings-scoped [`DhtDiscoveryDeclaration`] admitting runtime operational bounds.
    pub declaration: DhtDiscoveryDeclaration,
    /// Pre-wired split `clock-port` collaborator table uniquely owning `ClockPortHandle`.
    pub clock_deps: CallClockDeps,
    /// Selected [`ClockIdentifier`] wired inside `clock_deps`.
    pub clock_identifier: ClockIdentifier,
    /// Validated local UDP bind and bootstrap address binding satisfying `declaration.udp_bind_scope()`.
    pub socket_binding: DhtDiscoverySocketBinding,
}

/// Two-arm return alias for [`DhtDiscoveryAdapter::try_new`].
pub type DhtDiscoveryAdapterReturn = Result<DhtDiscoveryAdapter, DhtDiscoveryError>;

/// Validated post-fold `IDiscoveryPort` process-boundary adapter for `DiscoveryIdentifier::Dht`
/// (`Send + Sync + 'static`, `!Clone`, zero `Arc`/`Rc`, zero `unsafe`, zero production `Default`;
/// `SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, XA-04@v4, XA-10@v3, BRANCH-ADAPTER-TRY-NEW-VALID, BRANCH-ADAPTER-TRY-NEW-UNSCOPED-DECLARATION
/// // Contract: DhtDiscoveryAdapter::try_new constructs a zero-retry adapter under least-authority MonotonicReadOnly with retry_bounds == None, and refuses StaticFullCapability declarations fail-closed.
/// // Arrange: a zero-retry SettingsScoped declaration, a StaticFullCapability declaration, a MonotonicReadOnly ClockPortSubstitute wired in CallClockDeps, and a loopback DhtDiscoverySocketBinding.
/// // Act: construct DhtDiscoveryAdapter with the SettingsScoped declaration and with the StaticFullCapability declaration.
/// // Assert: SettingsScoped succeeds with retry_bounds() == None and clock_identifier() == OsClock, while StaticFullCapability fails with DeclarationInvariant(ScopeBoundsMismatch).
/// # #[cfg(feature = "test-support")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::net::{IpAddr, Ipv4Addr, SocketAddr};
/// use adapter_discovery_dht::adapter::{
///     DhtDiscoveryAdapter, DhtDiscoveryAdapterConstructorParams, DhtDiscoveryScopeBindingParams,
///     DhtDiscoverySocketBinding,
/// };
/// use adapter_discovery_dht::declaration::{
///     DeclareDhtDiscoveryDeps, DeclareDhtDiscoveryParams, DeclareDhtDiscoveryPayload,
///     DhtDiscoveryDeclarationError, DhtDiscoveryDeclarationScopeKind, declare_dht_discovery,
/// };
/// use adapter_discovery_dht::error::DhtDiscoveryFailureKind;
/// use adapter_discovery_dht::settings::{
///     AdmitDhtDiscoverySettingsDeps, AdmitDhtDiscoverySettingsParams, DhtUdpBindScope,
///     admit_dht_discovery_settings,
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
///
/// // Arrange
/// let settings = admit_dht_discovery_settings(
///     &AdmitDhtDiscoverySettingsDeps {},
///     AdmitDhtDiscoverySettingsParams {},
///     serde_json::json!({
///         "udp_bind_scope": "loopback_only",
///         "max_retry_attempts": 0
///     }),
/// )?;
/// let scoped_decl = declare_dht_discovery(
///     &DeclareDhtDiscoveryDeps {},
///     DeclareDhtDiscoveryParams {},
///     DeclareDhtDiscoveryPayload::SettingsScoped(settings),
/// )?
/// .declaration;
/// let static_decl = declare_dht_discovery(
///     &DeclareDhtDiscoveryDeps {},
///     DeclareDhtDiscoveryParams {},
///     DeclareDhtDiscoveryPayload::StaticFullCapability,
/// )?
/// .declaration;
/// let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })?;
/// let make_clock_deps = || {
///     let sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
///         declaration: Some(clock_decl.clone()),
///         ..Default::default()
///     });
///     build_call_clock_deps(
///         BTreeMap::from([(
///             ClockIdentifier::OsClock,
///             build_wired_clock_member(
///                 Box::new(sub),
///                 WiredClockMemberOverrides {
///                     declaration: Some(clock_decl.clone()),
///                 },
///             ),
///         )]),
///         CallClockDepsOverrides::default(),
///     )
/// };
/// let binding = DhtDiscoverySocketBinding::for_bind_scope(DhtDiscoveryScopeBindingParams {
///     udp_bind_scope: DhtUdpBindScope::LoopbackOnly,
///     udp_bind_port: 0,
///     bootstrap_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6_881)],
/// })?;
///
/// // Act
/// let adapter = DhtDiscoveryAdapter::try_new(DhtDiscoveryAdapterConstructorParams {
///     declaration: scoped_decl.clone(),
///     clock_deps: make_clock_deps(),
///     clock_identifier: ClockIdentifier::OsClock,
///     socket_binding: binding.clone(),
/// })?;
/// let unscoped_err = DhtDiscoveryAdapter::try_new(DhtDiscoveryAdapterConstructorParams {
///     declaration: static_decl,
///     clock_deps: make_clock_deps(),
///     clock_identifier: ClockIdentifier::OsClock,
///     socket_binding: binding.clone(),
/// })
/// .expect_err("StaticFullCapability must be refused");
///
/// // Assert
/// assert_eq!(adapter.declaration(), &scoped_decl);
/// assert_eq!(adapter.clock_identifier(), ClockIdentifier::OsClock);
/// assert_eq!(adapter.retry_bounds(), None);
/// assert_eq!(adapter.socket_binding(), &binding);
/// assert_eq!(unscoped_err.kind(), DhtDiscoveryFailureKind::DeclarationInvariant);
/// assert_eq!(
///     unscoped_err.declaration_error(),
///     Some(&DhtDiscoveryDeclarationError::ScopeBoundsMismatch {
///         scope_kind: DhtDiscoveryDeclarationScopeKind::StaticFullCapability,
///     })
/// );
/// Ok(())
/// # }
/// # #[cfg(not(feature = "test-support"))]
/// # fn main() {}
/// ```
#[derive(Debug)]
pub struct DhtDiscoveryAdapter {
    pub(super) declaration: DhtDiscoveryDeclaration,
    pub(super) clock_deps: CallClockDeps,
    pub(super) clock_identifier: ClockIdentifier,
    pub(super) retry_bounds: Option<RetryBackoffBounds>,
    pub(super) socket_binding: DhtDiscoverySocketBinding,
}
