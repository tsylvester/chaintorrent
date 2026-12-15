//! Public constants, closed identifiers, peer-address value objects, return type aliases, and secret-free error surface
//! for [`super`].

use canonical_codec::field_frame::{CanonicalCodecError, FieldFrame, FieldFrameSchema};

use crate::deployment_identity::DeploymentIdentityError;
use crate::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError, MerkleRoot};

use super::interface_products::{CandidatePeerForm, SwarmLocatorForm};

/// Canonical byte width of the leading `u8` additive encoding-version discriminant (`1`).
pub const ENCODING_VERSION_TAG_BYTES: usize = 1;

/// Canonical byte width of a BitTorrent v1 `20`-byte SHA-1 infohash (`20`).
pub const BTIH_V1_BYTE_LENGTH: usize = 20;

/// Canonical lowercase hexadecimal character width of a BitTorrent v1 SHA-1 infohash (`40`).
pub const BTIH_V1_HEX_LENGTH: usize = 40;

/// Canonical byte width of an IPv4 socket address (`4`).
pub const IPV4_OCTET_LENGTH: usize = 4;

/// Canonical byte width of an IPv6 socket address (`16`).
pub const IPV6_OCTET_LENGTH: usize = 16;

/// Canonical byte width of an overlay relay peer endpoint commitment (`64`).
pub const OVERLAY_ENDPOINT_ID_BYTES: usize = 64;

/// Canonical BitTorrent v1 magnet URI exact prefix (`"magnet:?xt=urn:btih:"`).
pub const MAGNET_BTIH_PREFIX: &str = "magnet:?xt=urn:btih:";

/// Minimum permitted byte length of a canonical BitTorrent v1 magnet URI (`60`).
pub const MIN_MAGNET_URI_BYTES: usize = 60;

/// Maximum permitted byte length of a canonical BitTorrent v1 magnet URI (`2_048`).
pub const MAX_MAGNET_URI_BYTES: usize = 2_048;

/// Minimum permitted byte length of a trackerless relay hint or overlay relay URI (`10`).
pub const MIN_RELAY_HINT_URI_BYTES: usize = 10;

/// Maximum permitted byte length of a trackerless relay hint or overlay relay URI (`1_024`).
pub const MAX_RELAY_HINT_URI_BYTES: usize = 1_024;

/// Minimum permitted byte length of an encoded candidate peer endpoint payload (`4`).
pub const MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES: usize = 4;

/// Maximum permitted byte length of an encoded candidate peer endpoint payload (`1_088`).
pub const MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES: usize = 1_088;

/// Maximum canonical encoded frame byte length of a [`SwarmLocatorProduct`](super::SwarmLocatorProduct) (`4_096`).
pub const MAX_SWARM_LOCATOR_ENCODED_BYTES: usize = 4_096;

/// Maximum canonical encoded frame byte length of a [`CandidatePeerProduct`](super::CandidatePeerProduct) (`2_048`).
pub const MAX_CANDIDATE_PEER_ENCODED_BYTES: usize = 2_048;

pub(super) type InternalAdmissionReturn<T> = Result<T, SwarmLocatorsError>;
pub(super) type InternalUnitReturn = Result<(), SwarmLocatorsError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, SwarmLocatorsError>;
pub(super) type InternalBtihReturn = Result<[u8; BTIH_V1_BYTE_LENGTH], SwarmLocatorsError>;
pub(super) type InternalBytes64Return = Result<[u8; OVERLAY_ENDPOINT_ID_BYTES], SwarmLocatorsError>;
pub(super) type InternalU8Return = Result<u8, SwarmLocatorsError>;
pub(super) type InternalU16Return = Result<u16, SwarmLocatorsError>;
pub(super) type InternalBoolReturn = Result<bool, SwarmLocatorsError>;
pub(super) type InternalFrameReturn = Result<FieldFrame, SwarmLocatorsError>;

/// Closed identifier naming every identifier domain in [`super`] for typed unknown-name and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmLocatorDomain {
    /// Closed [`SwarmLocatorDomain`] domain (`"domain"`, wire code `1`).
    Domain,
    /// Closed [`SwarmLocatorEncodingVersion`] domain (`"encoding_version"`, wire code `2`).
    EncodingVersion,
    /// Closed [`SwarmCodecKind`] domain (`"codec_kind"`, wire code `3`).
    CodecKind,
    /// Closed [`SwarmLocatorKind`] domain (`"locator_kind"`, wire code `4`).
    LocatorKind,
    /// Closed [`SwarmLocatorScope`] domain (`"locator_scope"`, wire code `5`).
    LocatorScope,
    /// Closed [`DiscoverySourceId`] domain (`"discovery_source"`, wire code `6`).
    DiscoverySource,
    /// Closed [`CandidatePeerPolicy`] domain (`"candidate_peer_policy"`, wire code `7`).
    CandidatePeerPolicy,
    /// Closed [`CandidatePeerEndpointKind`] domain (`"candidate_peer_endpoint_kind"`, wire code `8`).
    CandidatePeerEndpointKind,
    /// Closed [`PeerIpReachability`] domain (`"peer_ip_reachability"`, wire code `9`).
    PeerIpReachability,
}

/// Two-arm boundary admission return type for [`SwarmLocatorDomain`].
pub type SwarmLocatorDomainAdmissionReturn = Result<SwarmLocatorDomain, SwarmLocatorsError>;

/// Closed additive private canonical encoding-version identifier prepended ahead of every product frame (`XA-01@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmLocatorEncodingVersion {
    /// Canonical version-1 framing (`"v1"`, wire code `1`).
    V1,
}

/// Two-arm boundary admission return type for [`SwarmLocatorEncodingVersion`].
pub type SwarmLocatorEncodingVersionAdmissionReturn =
    Result<SwarmLocatorEncodingVersion, SwarmLocatorsError>;

/// Closed canonical wire-codec selector choosing deterministic self-tagged byte framing or `32`-byte-word EVM ABI framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmCodecKind {
    /// Deterministic self-tagged byte framing ([`canonical_codec::field_frame::FieldFrameCodec`], `"field_frame"`, wire code `1`).
    FieldFrame,
    /// Deterministic `32`-byte-word canonical EVM ABI framing ([`canonical_codec::evm_abi::EvmAbiCodec`], `"evm_abi"`, wire code `2`).
    EvmAbi,
}

/// Two-arm boundary admission return type for [`SwarmCodecKind`].
pub type SwarmCodecKindAdmissionReturn = Result<SwarmCodecKind, SwarmLocatorsError>;

/// Closed swarm-object addressing family identifier (`SW-01@v2`, `BS20`).
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, XA-01@v2, BS20, BRANCH-IDENTIFIER-SPELLING@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-IDENTIFIER-WIRE-CODE@v2, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2
/// // Contract: SwarmLocatorEncodingVersion and SwarmLocatorKind map each closed variant to a distinct canonical spelling and nonzero wire code that round-trip boundary admission.
/// // Arrange: SwarmLocatorEncodingVersion::V1, SwarmLocatorKind::BitTorrentV1, and SwarmLocatorKind::MerkleStreamNative.
/// // Act: inspect name and wire_code, then admit back via try_from_name and try_from_wire_code.
/// // Assert: spellings are "v1", "bittorrent_v1", and "merkle_stream_native", wire codes are 1, 1, and 2, and admission returns Ok for every variant.
/// use protocol_products::swarm_locators::{
///     SwarmLocatorEncodingVersion, SwarmLocatorKind, SwarmLocatorsError,
/// };
///
/// // Arrange
/// let encoding_v1 = SwarmLocatorEncodingVersion::V1;
/// let bt_v1 = SwarmLocatorKind::BitTorrentV1;
/// let merkle_native = SwarmLocatorKind::MerkleStreamNative;
///
/// // Act
/// let v1_name = encoding_v1.name();
/// let v1_code = encoding_v1.wire_code();
/// let bt_name = bt_v1.name();
/// let merkle_name = merkle_native.name();
/// let bt_code = bt_v1.wire_code();
/// let merkle_code = merkle_native.wire_code();
/// let admitted_version = SwarmLocatorEncodingVersion::try_from_wire_code(v1_code)?;
/// let admitted_name = SwarmLocatorKind::try_from_name(bt_name)?;
/// let admitted_code = SwarmLocatorKind::try_from_wire_code(merkle_code)?;
///
/// // Assert
/// assert_eq!(v1_name, "v1");
/// assert_eq!(v1_code, 1_u8);
/// assert_eq!(admitted_version, SwarmLocatorEncodingVersion::V1);
/// assert_eq!(bt_name, "bittorrent_v1");
/// assert_eq!(merkle_name, "merkle_stream_native");
/// assert_eq!(bt_code, 1_u8);
/// assert_eq!(merkle_code, 2_u8);
/// assert_eq!(admitted_name, SwarmLocatorKind::BitTorrentV1);
/// assert_eq!(admitted_code, SwarmLocatorKind::MerkleStreamNative);
/// # Ok::<(), SwarmLocatorsError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmLocatorKind {
    /// BitTorrent v1 `20`-byte SHA-1 BTIH/magnet compatibility locator (`"bittorrent_v1"`, wire code `1`).
    BitTorrentV1,
    /// Reserved Merkle-streaming-native `64`-byte-root locator (`"merkle_stream_native"`, wire code `2`).
    MerkleStreamNative,
}

/// Two-arm boundary admission return type for [`SwarmLocatorKind`].
pub type SwarmLocatorKindAdmissionReturn = Result<SwarmLocatorKind, SwarmLocatorsError>;

/// Closed target-binding scope identifier for a [`SwarmLocatorProduct`](super::SwarmLocatorProduct).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmLocatorScope {
    /// Content-root-only swarm locator (`"root_only"`, wire code `1`).
    RootOnly,
    /// `DeploymentId`-bound deployment ciphertext swarm locator (`"deployment_ciphertext"`, wire code `2`).
    DeploymentCiphertext,
    /// `(DeploymentId, ParameterSetDigest)`-bound per-live-set header sidecar swarm locator (`"deployment_sidecar"`, wire code `3`).
    DeploymentSidecar,
}

/// Two-arm boundary admission return type for [`SwarmLocatorScope`].
pub type SwarmLocatorScopeAdmissionReturn = Result<SwarmLocatorScope, SwarmLocatorsError>;

/// Closed non-authoritative concurrent peer-discovery source identifier (`SW-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiscoverySourceId {
    /// Local network discovery (`"local"`, wire code `1`).
    Local,
    /// Distributed hash table discovery (`"dht"`, wire code `2`).
    Dht,
    /// Peer exchange discovery (`"pex"`, wire code `3`).
    Pex,
    /// Tracker announce discovery (`"tracker"`, wire code `4`).
    Tracker,
    /// Seeder-map discovery (`"seeder_map"`, wire code `5`).
    SeederMap,
}

/// Two-arm boundary admission return type for [`DiscoverySourceId`].
pub type DiscoverySourceIdAdmissionReturn = Result<DiscoverySourceId, SwarmLocatorsError>;

/// Closed peer-endpoint admission policy distinguishing raw observed discovery output from LAN/loopback and WAN global-unicast admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidatePeerPolicy {
    /// Raw discovery-adapter output prior to reachability filtering (`"observed_unfiltered"`, wire code `1`).
    ObservedUnfiltered,
    /// LAN, loopback, and global-unicast admitted peer endpoints (`"local_network_admitted"`, wire code `2`).
    LocalNetworkAdmitted,
    /// Public-WAN global-unicast admitted peer endpoints (`"global_unicast_admitted"`, wire code `3`).
    GlobalUnicastAdmitted,
}

/// Two-arm boundary admission return type for [`CandidatePeerPolicy`].
pub type CandidatePeerPolicyAdmissionReturn = Result<CandidatePeerPolicy, SwarmLocatorsError>;

/// Closed candidate peer endpoint transport-address family identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidatePeerEndpointKind {
    /// IPv4 socket peer endpoint (`"ipv4"`, wire code `1`).
    Ipv4,
    /// IPv6 socket peer endpoint (`"ipv6"`, wire code `2`).
    Ipv6,
    /// Overlay relay peer endpoint (`"overlay_relay"`, wire code `3`).
    OverlayRelay,
}

/// Two-arm boundary admission return type for [`CandidatePeerEndpointKind`].
pub type CandidatePeerEndpointKindAdmissionReturn =
    Result<CandidatePeerEndpointKind, SwarmLocatorsError>;

/// Closed IANA IPv4/IPv6 reachability and bogon classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerIpReachability {
    /// Publicly routable global unicast address (`"global_unicast"`, wire code `1`).
    GlobalUnicast,
    /// RFC 1918, RFC 3927, RFC 4193, or RFC 4291 private/link-local LAN address (`"private_or_lan"`, wire code `2`).
    PrivateOrLan,
    /// Loopback host address (`127.0.0.0/8` or `::1`, `"loopback"`, wire code `3`).
    Loopback,
    /// Unspecified, CGNAT, documentation, benchmarking, multicast, reserved, NAT64, IPv4-mapped/translated, or unallocated bogon (`"bogon"`, wire code `4`).
    Bogon,
}

/// Two-arm boundary admission return type for [`PeerIpReachability`].
pub type PeerIpReachabilityAdmissionReturn = Result<PeerIpReachability, SwarmLocatorsError>;

/// Two-arm schema validation return type for [`SwarmLocatorForm::schema`] and [`CandidatePeerForm::schema`].
pub type SwarmFrameSchemaReturn = Result<FieldFrameSchema, SwarmLocatorsError>;

/// IPv4 socket peer endpoint pairing `4` big-endian IPv4 octets with a `16`-bit transport port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4PeerEndpoint {
    /// Four IPv4 address octets in network byte order.
    pub octets: [u8; IPV4_OCTET_LENGTH],
    /// TCP, UDP, or QUIC transport port (`1..=65_535` under admitted policies).
    pub port: u16,
}

/// IPv6 socket peer endpoint pairing `16` big-endian IPv6 octets with a `16`-bit transport port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6PeerEndpoint {
    /// Sixteen IPv6 address octets in network byte order.
    pub octets: [u8; IPV6_OCTET_LENGTH],
    /// TCP, UDP, or QUIC transport port (`1..=65_535` under admitted policies).
    pub port: u16,
}

/// Overlay relay peer endpoint pairing a `64`-byte endpoint commitment with a bounded relay URI.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OverlayRelayPeerEndpoint {
    /// Fixed `64`-byte overlay endpoint identifier (`!= [0_u8; 64]` under admitted policies).
    pub endpoint_id: [u8; OVERLAY_ENDPOINT_ID_BYTES],
    /// Canonical trackerless overlay relay URI (`MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES`).
    pub relay_uri: String,
}

/// Closed transport-address sum type for Layer-2 candidate peer endpoints (`SW-02@v2`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, BRANCH-IPV4-REACHABILITY-CLASSIFICATION, BRANCH-IPV6-REACHABILITY-CLASSIFICATION, BRANCH-ENDPOINT-KIND-PROJECTION, BRANCH-ENDPOINT-POLICY-ADMITTED, BRANCH-ENDPOINT-POLICY-DISALLOWED-IP-REACHABILITY
/// // Contract: CandidatePeerEndpoint classifies IANA IPv4/IPv6 reachability, projects endpoint kind, admits GlobalUnicast under GlobalUnicastAdmitted, and refuses private LAN addresses under GlobalUnicastAdmitted.
/// // Arrange: global unicast IPv4 1.1.1.1:6881, private LAN IPv4 192.168.1.10:6881, and documentation bogon IPv6 [2001:db8::1]:6881.
/// // Act: query reachability, kind, and satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted).
/// // Assert: 1.1.1.1 is GlobalUnicast and admitted as Ipv4, 192.168.1.10 is PrivateOrLan and refused with DisallowedPeerIpReachability, and 2001:db8::1 is Bogon.
/// use protocol_products::swarm_locators::{
///     CandidatePeerEndpoint, CandidatePeerEndpointKind, CandidatePeerPolicy, IPV6_OCTET_LENGTH,
///     Ipv4PeerEndpoint, Ipv6PeerEndpoint, PeerIpReachability, SwarmLocatorsError,
/// };
///
/// // Arrange
/// let wan_v4 = Ipv4PeerEndpoint { octets: [1, 1, 1, 1], port: 6_881 };
/// let lan_v4 = Ipv4PeerEndpoint { octets: [192, 168, 1, 10], port: 6_881 };
/// let mut doc_v6_octets = [0_u8; IPV6_OCTET_LENGTH];
/// doc_v6_octets[0] = 0x20;
/// doc_v6_octets[1] = 0x01;
/// doc_v6_octets[2] = 0x0D;
/// doc_v6_octets[3] = 0xB8;
/// doc_v6_octets[15] = 0x01;
/// let doc_v6 = Ipv6PeerEndpoint { octets: doc_v6_octets, port: 6_881 };
/// let wan_endpoint = CandidatePeerEndpoint::Ipv4(wan_v4);
/// let lan_endpoint = CandidatePeerEndpoint::Ipv4(lan_v4);
///
/// // Act
/// let wan_reachability = wan_v4.reachability();
/// let lan_reachability = lan_v4.reachability();
/// let doc_v6_reachability = doc_v6.reachability();
/// let wan_kind = wan_endpoint.kind();
/// let wan_check = wan_endpoint.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
/// let lan_check = lan_endpoint.satisfies_policy(CandidatePeerPolicy::GlobalUnicastAdmitted);
///
/// // Assert
/// assert_eq!(wan_reachability, PeerIpReachability::GlobalUnicast);
/// assert_eq!(lan_reachability, PeerIpReachability::PrivateOrLan);
/// assert_eq!(doc_v6_reachability, PeerIpReachability::Bogon);
/// assert_eq!(wan_kind, CandidatePeerEndpointKind::Ipv4);
/// assert_eq!(wan_check, Ok(CandidatePeerEndpointKind::Ipv4));
/// assert_eq!(
///     lan_check,
///     Err(SwarmLocatorsError::DisallowedPeerIpReachability {
///         policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
///         actual_reachability: PeerIpReachability::PrivateOrLan,
///     })
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidatePeerEndpoint {
    /// IPv4 socket peer endpoint.
    Ipv4(Ipv4PeerEndpoint),
    /// IPv6 socket peer endpoint.
    Ipv6(Ipv6PeerEndpoint),
    /// Overlay relay peer endpoint.
    OverlayRelay(OverlayRelayPeerEndpoint),
}

/// Two-arm return type for [`CandidatePeerEndpoint::satisfies_policy`].
pub type CandidatePeerPolicyCheckReturn = Result<CandidatePeerEndpointKind, SwarmLocatorsError>;

/// Source-independent first-arrival peer deduplication key pairing target [`MerkleRoot`] and [`CandidatePeerEndpoint`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CandidatePeerDeduplicationKey {
    /// Target `64`-byte verified-streaming Merkle object root.
    pub object_root: MerkleRoot,
    /// Candidate peer transport endpoint omitting non-authoritative [`DiscoverySourceId`].
    pub endpoint: CandidatePeerEndpoint,
}

pub(super) struct ParsedUriAuthority<'a> {
    pub(super) host: &'a str,
    pub(super) bracketed_ipv6: bool,
    pub(super) port: Option<u16>,
}

pub(super) type InternalParsedAuthorityReturn<'a> =
    Result<ParsedUriAuthority<'a>, SwarmLocatorsError>;

pub(super) struct EncodedCandidateEndpointFields {
    pub(super) port_or_zero: u16,
    pub(super) payload_bytes: Vec<u8>,
}

pub(super) type InternalEncodedCandidateEndpointReturn =
    Result<EncodedCandidateEndpointFields, SwarmLocatorsError>;

/// Uniquely owned thread-safe secret-free error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwarmLocatorsError {
    /// Underlying [`CanonicalCodecError`] surfaced from schema or frame serialization/decoding.
    CanonicalCodec(CanonicalCodecError),
    /// Underlying [`DeploymentIdentityError`] surfaced from `DeploymentId` or `ParameterSetDigest` validation.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`MerkleCommitmentError`] surfaced from `CommitmentSchemeId` or `MerkleRoot` validation.
    MerkleCommitment(MerkleCommitmentError),
    /// Canonical encoding buffer was `0` bytes and lacked the leading [`SwarmLocatorEncodingVersion`] wire byte.
    EmptyCanonicalEncoding,
    /// Leading encoding-version wire byte matched no supported [`SwarmLocatorEncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized or unsupported leading encoding-version wire code.
        wire_code: u8,
    },
    /// Boundary identifier spelling matched no closed variant in `domain`.
    UnknownIdentifierName {
        /// Identifier domain rejecting `unrecognized_name`.
        domain: SwarmLocatorDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Identifier domain rejecting `wire_code`.
        domain: SwarmLocatorDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// [`SwarmLocatorProduct`](super::SwarmLocatorProduct) form descriptor did not match `accepted_form`.
    LocatorFormMismatch {
        /// Expected form descriptor supplied by the consumer.
        expected_form: SwarmLocatorForm,
        /// Actual form descriptor carried by the wrapper.
        actual_form: SwarmLocatorForm,
    },
    /// [`SwarmLocatorView`](super::SwarmLocatorView) scope, locator kind, or `CommitmentSchemeId` disagreed with `form`.
    LocatorViewDoesNotMatchForm,
    /// Decoded frame header wire tags disagreed with the wrapper's `accepted_form`.
    EncodedHeaderTagMismatch,
    /// Canonical re-encoding of the decoded view differed byte-for-byte from the stored wire bytes.
    NonCanonicalReencoding,
    /// BitTorrent v1 `20`-byte SHA-1 infohash was all-zero (`[0_u8; 20]`).
    AllZeroBtih,
    /// BitTorrent v1 magnet URI violated length bounds, printable ASCII, prefix/hex grammar, or `&key=value` syntax.
    InvalidMagnetUri {
        /// Observed byte length of the rejected magnet URI.
        byte_length: usize,
    },
    /// Canonical `40`-hex `xt=urn:btih:` digest did not equal the `20`-byte `btih` field.
    MagnetBtihMismatch,
    /// Swarm locator carried a forbidden `x.pe=` query parameter or raw IPv4/IPv6 peer-endpoint host literal.
    ForbiddenPeerEndpointInLocator,
    /// `MerkleStreamNative` frame carried `Bool(false)` with non-empty relay-hint bytes.
    NonCanonicalEmptyRelayHint {
        /// Non-zero byte count observed under `Bool(false)`.
        actual_bytes: usize,
    },
    /// `MerkleStreamNative` relay hint URI violated length bounds, printable ASCII, allowed scheme, DNS host, or port rules.
    InvalidRelayHintUri {
        /// Observed byte length of the rejected relay hint URI.
        byte_length: usize,
    },
    /// [`CandidatePeerProduct`](super::CandidatePeerProduct) form descriptor did not match `accepted_form`.
    CandidatePeerFormMismatch {
        /// Expected form descriptor supplied by the consumer.
        expected_form: CandidatePeerForm,
        /// Actual form descriptor carried by the wrapper.
        actual_form: CandidatePeerForm,
    },
    /// [`CandidatePeerView`](super::CandidatePeerView) `object_root.scheme_id()` disagreed with `form.scheme_id()`.
    CandidatePeerSchemeMismatch {
        /// Expected commitment scheme declared by `CandidatePeerForm`.
        expected_scheme_id: CommitmentSchemeId,
        /// Actual commitment scheme carried by `object_root`.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// Admitted `Ipv4` or `Ipv6` candidate peer carried unusable transport port `0`.
    ZeroPeerPort,
    /// `Ipv4` or `Ipv6` reachability class was outside the set permitted by `policy`.
    DisallowedPeerIpReachability {
        /// Policy under which the endpoint was evaluated.
        policy: CandidatePeerPolicy,
        /// Classified reachability of the rejected IP address.
        actual_reachability: PeerIpReachability,
    },
    /// Decoded `OverlayRelay` frame carried a non-zero `Uint16` port sentinel.
    NonZeroOverlayRelayPort {
        /// Non-zero `u16` port observed in the encoded `OverlayRelay` frame.
        actual_port: u16,
    },
    /// Decoded candidate-peer endpoint payload byte length disagreed with `endpoint_kind`.
    InvalidEndpointPayloadLength {
        /// Decoded candidate peer endpoint kind.
        endpoint_kind: CandidatePeerEndpointKind,
        /// Actual byte count observed in the endpoint payload slot.
        actual_bytes: usize,
    },
    /// Admitted `OverlayRelay` candidate peer carried an all-zero `64`-byte `endpoint_id`.
    AllZeroOverlayEndpointId,
    /// `OverlayRelay` `relay_uri` violated UTF-8, byte-length bounds, printable ASCII, scheme, port, or policy-authority rules.
    InvalidOverlayRelayUri {
        /// Observed byte length of the rejected overlay relay URI.
        byte_length: usize,
    },
}
