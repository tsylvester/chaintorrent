//! Public tracing target, bounded UDP wire-framing constants, [`LocalDiscoverySocketBinding`],
//! [`LocalDiscoveryAdapter`], constructor parameter structs, and named return aliases for [`super`].

use std::net::SocketAddr;

use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockIdentifier, RetryBackoffBounds};

use crate::declaration::LocalDiscoveryDeclaration;
use crate::error::LocalDiscoveryError;
#[cfg(test)]
use crate::error::{LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase};
use crate::settings::LocalInterfaceScope;

/// Fixed `tracing` target used by all `adapter-discovery-local` spans and structured events (`RO-04`, `RO-05@v2`).
pub const LOCAL_DISCOVERY_TRACING_TARGET: &str = "adapter_discovery_local::adapter";

/// Default local LAN mDNS/broadcast UDP port (`5353_u16`, `SW-02@v3`).
pub const LOCAL_DISCOVERY_DEFAULT_MDNS_PORT: u16 = 5353_u16;

/// Four-byte ASCII magic framing private local LAN discovery UDP datagrams (`*b"CTLD"`, `SW-02@v3`).
pub const LOCAL_DISCOVERY_UDP_PROTOCOL_MAGIC: [u8; 4] = *b"CTLD";

/// Version tag framing private local LAN discovery UDP datagrams (`1_u8`, `SW-02@v3`).
pub const LOCAL_DISCOVERY_UDP_PROTOCOL_VERSION: u8 = 1_u8;

/// Maximum local LAN discovery UDP datagram payload size in bytes (`1_472_usize`, one Ethernet MTU payload, `SW-02@v3`).
pub const MAX_LOCAL_DISCOVERY_DATAGRAM_BYTES: usize = 1_472_usize;

/// Constructor parameters for [`LocalDiscoverySocketBinding::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalDiscoverySocketBindingParams {
    /// Admitted LAN interface scope enforcing loopback confinement when `LoopbackOnly`.
    pub interface_scope: LocalInterfaceScope,
    /// Local UDP bind address (pure address value with zero live OS socket handle).
    pub bind_addr: SocketAddr,
    /// Target LAN broadcast, multicast, or loopback UDP address (`port != 0`).
    pub target_addr: SocketAddr,
}

/// Direct two-arm return alias for [`LocalDiscoverySocketBinding::try_new`].
pub type LocalDiscoverySocketBindingReturn =
    Result<LocalDiscoverySocketBinding, LocalDiscoveryError>;

/// Validated local-socket address binding value object holding pure socket addresses with zero live OS handle (`SW-02@v3`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, XA-04@v4, BRANCH-SOCKET-BINDING-VALID-AND-DEFAULT, BRANCH-SOCKET-BINDING-SCOPE-VIOLATION
/// // Contract: LocalDiscoverySocketBinding::for_interface_scope produces canonical loopback and LAN bindings while try_new refuses non-loopback addresses under LoopbackOnly.
/// // Arrange: canonical LoopbackOnly binding and a non-loopback LocalDiscoverySocketBindingParams under LoopbackOnly.
/// // Act: construct via for_interface_scope and attempt try_new on the non-loopback params.
/// // Assert: canonical binding targets 127.0.0.1:5353 and non-loopback try_new fails with SocketIo AddressNotAvailable.
/// use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
/// use adapter_discovery_local::adapter::{
///     LOCAL_DISCOVERY_DEFAULT_MDNS_PORT, LocalDiscoverySocketBinding,
///     LocalDiscoverySocketBindingParams,
/// };
/// use adapter_discovery_local::error::{
///     LocalDiscoveryFailureKind, LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase,
/// };
/// use adapter_discovery_local::settings::LocalInterfaceScope;
///
/// // Arrange
/// let invalid_params = LocalDiscoverySocketBindingParams {
///     interface_scope: LocalInterfaceScope::LoopbackOnly,
///     bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
///     target_addr: SocketAddr::V4(SocketAddrV4::new(
///         Ipv4Addr::new(224, 0, 0, 251),
///         LOCAL_DISCOVERY_DEFAULT_MDNS_PORT,
///     )),
/// };
///
/// // Act
/// let canonical = LocalDiscoverySocketBinding::for_interface_scope(LocalInterfaceScope::LoopbackOnly);
/// let refused = LocalDiscoverySocketBinding::try_new(invalid_params)
///     .expect_err("non-loopback target under LoopbackOnly must fail closed");
///
/// // Assert
/// assert_eq!(
///     canonical.bind_addr(),
///     SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
/// );
/// assert_eq!(
///     canonical.target_addr(),
///     SocketAddr::V4(SocketAddrV4::new(
///         Ipv4Addr::LOCALHOST,
///         LOCAL_DISCOVERY_DEFAULT_MDNS_PORT,
///     ))
/// );
/// assert_eq!(refused.kind(), LocalDiscoveryFailureKind::SocketIo);
/// assert_eq!(refused.socket_phase(), Some(LocalDiscoverySocketPhase::Bind));
/// assert_eq!(
///     refused.socket_error_kind(),
///     Some(LocalDiscoverySocketErrorKind::AddressNotAvailable)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalDiscoverySocketBinding {
    pub(super) bind_addr: SocketAddr,
    pub(super) target_addr: SocketAddr,
}

/// Constructor parameters for [`LocalDiscoveryAdapter::try_new`].
#[derive(Debug)]
pub struct LocalDiscoveryAdapterConstructorParams {
    /// Settings-narrowed [`LocalDiscoveryDeclaration`] (`LocalDiscoveryDeclarationScopeKind::SettingsScoped`).
    pub declaration: LocalDiscoveryDeclaration,
    /// Pre-wired [`CallClockDeps`] collaborator table granting least-authority `clock-port` access.
    pub clock_deps: CallClockDeps,
    /// Selected [`ClockIdentifier`] wired inside `clock_deps`.
    pub clock_identifier: ClockIdentifier,
    /// Validated [`LocalDiscoverySocketBinding`] matching `declaration.interface_scope()`.
    pub socket_binding: LocalDiscoverySocketBinding,
}

/// Direct two-arm return alias for [`LocalDiscoveryAdapter::try_new`].
pub type LocalDiscoveryAdapterReturn = Result<LocalDiscoveryAdapter, LocalDiscoveryError>;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestSocketFaultMode {
    SendIo {
        phase: LocalDiscoverySocketPhase,
        io_kind: LocalDiscoverySocketErrorKind,
        remaining_failures: u8,
    },
    MalformedDatagram {
        datagram_byte_length: usize,
    },
    CallDeadlineExpired,
}

/// Validated post-fold `IDiscoveryPort` adapter for `DiscoveryIdentifier::Local` over non-blocking
/// local UDP sockets and split `clock-port/call` operations (`SW-02@v3`, `XA-04@v4`, `XA-10@v3`, `RO-04`, `RO-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v3, XA-04@v4, XA-10@v3, BRANCH-ADAPTER-TRY-NEW-VALID
/// // Contract: LocalDiscoveryAdapter::try_new admits a SettingsScoped declaration wired with least-authority MonotonicReadOnly clock authority when max_retry_attempts is 0.
/// // Arrange: admitted single-shot LoopbackOnly settings (max_retry_attempts = 0), SettingsScoped declaration, MonotonicReadOnly ClockPortSubstitute, and canonical LoopbackOnly socket binding.
/// // Act: construct LocalDiscoveryAdapter via try_new and inspect read-only accessors.
/// // Assert: construction succeeds and accessors return the admitted declaration, DiscoveryIdentifier::Local member declaration, OsClock identifier, and loopback socket binding.
/// use std::collections::{BTreeMap, BTreeSet};
/// use adapter_discovery_local::adapter::{
///     LocalDiscoveryAdapter, LocalDiscoveryAdapterConstructorParams, LocalDiscoverySocketBinding,
/// };
/// use adapter_discovery_local::declaration::{
///     DeclareLocalDiscoveryDeps, DeclareLocalDiscoveryParams, DeclareLocalDiscoveryPayload,
///     declare_local_discovery,
/// };
/// use adapter_discovery_local::settings::{
///     AdmitLocalDiscoverySettingsDeps, AdmitLocalDiscoverySettingsParams, LocalInterfaceScope,
///     admit_local_discovery_settings,
/// };
/// use clock_port::call::{CallClockDeps, WiredClockMember};
/// use clock_port::declaration::{
///     ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
///     ClockRequestForm,
/// };
/// use clock_port::port_substitute::{
///     ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
///     DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
///     DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
///
/// // Arrange
/// let settings = admit_local_discovery_settings(
///     &AdmitLocalDiscoverySettingsDeps {},
///     AdmitLocalDiscoverySettingsParams {},
///     serde_json::json!({
///         "interface_scope": "loopback_only",
///         "max_retry_attempts": 0
///     }),
/// )
/// .expect("valid single-shot settings must admit");
/// let declaration = declare_local_discovery(
///     &DeclareLocalDiscoveryDeps {},
///     DeclareLocalDiscoveryParams {},
///     DeclareLocalDiscoveryPayload::SettingsScoped(settings),
/// )
/// .expect("settings-scoped declaration must build")
/// .declaration;
/// let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
///     identifier: ClockIdentifier::OsClock,
///     granted_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
///     accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample]),
///     can_raise_post_admission_refusal_or_failure: true,
/// })
/// .expect("read-only monotonic clock declaration must build");
/// let clock_sub = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
///     declaration: clock_decl.clone(),
///     initial_service_state: ClockSubstituteServiceState::Operational,
///     initial_wall_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
///     initial_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
///     auto_step_millis: DEFAULT_SUBSTITUTE_AUTO_STEP_MILLIS,
///     couple_retry_wait_to_wall_clock: true,
///     queued_faults: Vec::new(),
/// })
/// .expect("clock substitute must build");
/// let clock_deps = CallClockDeps {
///     members: BTreeMap::from([(
///         ClockIdentifier::OsClock,
///         WiredClockMember {
///             declaration: clock_decl,
///             port: Box::new(clock_sub),
///         },
///     )]),
/// };
/// let binding = LocalDiscoverySocketBinding::for_interface_scope(LocalInterfaceScope::LoopbackOnly);
///
/// // Act
/// let adapter = LocalDiscoveryAdapter::try_new(LocalDiscoveryAdapterConstructorParams {
///     declaration: declaration.clone(),
///     clock_deps,
///     clock_identifier: ClockIdentifier::OsClock,
///     socket_binding: binding,
/// })
/// .expect("single-shot adapter with MonotonicReadOnly clock must construct");
///
/// // Assert
/// assert_eq!(adapter.declaration(), &declaration);
/// assert_eq!(
///     adapter.member_declaration().identifier(),
///     DiscoveryIdentifier::Local
/// );
/// assert_eq!(adapter.clock_identifier(), ClockIdentifier::OsClock);
/// assert_eq!(adapter.socket_binding(), binding);
/// ```
#[derive(Debug)]
pub struct LocalDiscoveryAdapter {
    pub(super) declaration: LocalDiscoveryDeclaration,
    pub(super) clock_deps: CallClockDeps,
    pub(super) clock_identifier: ClockIdentifier,
    pub(super) retry_bounds: Option<RetryBackoffBounds>,
    pub(super) socket_binding: LocalDiscoverySocketBinding,
    #[cfg(test)]
    pub(super) test_socket_fault: std::sync::Mutex<Option<TestSocketFaultMode>>,
}
