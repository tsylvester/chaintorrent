//! Transport-independent swarm-locator and source-tagged candidate peer-address boundary product forms over [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`crate::deployment_identity`], and [`crate::merkle_commitment`].
//!
//! This shared-product folder sits in `protocol-products` with zero process-boundary dependencies and owns the canonical swarm-object locator and source-tagged Layer-2 candidate peer-address domain types, closed bounded form descriptors, private canonical encodings, fallible form-encoder constructors, receipt-decoder conformance checks, IANA IPv4/IPv6 reachability and bogon classifiers, and `#[cfg(any(test, feature = "test-support"))]` `proptest` multi-sample seeded form builders, shrinking malformed-encoding generators, and persisted-regression conformance runner exchanged across sibling `protocol-products` folders, `transport-port`, `discovery-port`, `chain-port`, `seed-host-port`, `storage-port`, and their concretes and adapters.
//!
//! Requirements:
//! - `SW-01`
//! - `SW-02`
//! - `XA-01`
//!
//! Architectural surface and owned types:
//! - Width, URI-bound, and frame-ceiling constants:
//!   - Address and identifier widths: `BTIH_V1_BYTE_LENGTH` (`20`), `BTIH_V1_HEX_LENGTH` (`40`), `IPV4_OCTET_LENGTH` (`4`), `IPV6_OCTET_LENGTH` (`16`), and `OVERLAY_ENDPOINT_ID_BYTES` (`64`).
//!   - URI and payload bounds: `MAGNET_BTIH_PREFIX` (`"magnet:?xt=urn:btih:"`), `MIN_MAGNET_URI_BYTES` (`60`), `MAX_MAGNET_URI_BYTES` (`2_048`), `MIN_RELAY_HINT_URI_BYTES` (`10`), `MAX_RELAY_HINT_URI_BYTES` (`1_024`), `MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES` (`4`), `MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES` (`1_088`), `MAX_SWARM_LOCATOR_ENCODED_BYTES` (`4_096`), and `MAX_CANDIDATE_PEER_ENCODED_BYTES` (`2_048`).
//! - Closed domain, codec, locator, discovery-source, reachability, and policy identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), each exposing `ALL`, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8`, and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias:
//!   - `SwarmLocatorDomain` (`Domain`, `CodecKind`, `LocatorKind`, `LocatorScope`, `DiscoverySource`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`, wire codes `1_u8..=8_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `SwarmCodecKind` (`FieldFrame`, `EvmAbi`, spellings `"field_frame"`, `"evm_abi"`, wire codes `1_u8`, `2_u8`) selecting deterministic self-tagged byte framing (`FieldFrameCodec` from [`canonical_codec::field_frame`]) or canonical `32`-byte-word EVM ABI framing (`EvmAbiCodec` from [`canonical_codec::evm_abi`]) via `ICanonicalWordCodec`.
//!   - `SwarmLocatorKind` (`BitTorrentV1`, `MerkleStreamNative`, spellings `"bittorrent_v1"`, `"merkle_stream_native"`, wire codes `1_u8`, `2_u8`) distinguishing BitTorrent v1 `20`-byte SHA-1 BTIH/magnet compatibility locators from reserved Merkle-streaming-native `64`-byte-root locators (`SW-01`).
//!   - `SwarmLocatorScope` (`RootOnly`, `DeploymentCiphertext`, `DeploymentSidecar`, spellings `"root_only"`, `"deployment_ciphertext"`, `"deployment_sidecar"`, wire codes `1_u8..=3_u8`) distinguishing content-root-only swarm locators from `DeploymentId`-bound deployment ciphertext locators and `(DeploymentId, ParameterSetDigest)`-bound per-live-set header sidecar locators over [`crate::deployment_identity`] and [`crate::merkle_commitment`].
//!   - `DiscoverySourceId` (`Local`, `Dht`, `Pex`, `Tracker`, `SeederMap`, spellings `"local"`, `"dht"`, `"pex"`, `"tracker"`, `"seeder_map"`, wire codes `1_u8..=5_u8`) tagging non-authoritative concurrent peer-discovery sources (`SW-02`).
//!   - `CandidatePeerPolicy` (`ObservedUnfiltered`, `LocalNetworkAdmitted`, `GlobalUnicastAdmitted`, spellings `"observed_unfiltered"`, `"local_network_admitted"`, `"global_unicast_admitted"`, wire codes `1_u8..=3_u8`) distinguishing raw discovery-adapter output from LAN/loopback-admitted and public-WAN global-unicast-admitted peer endpoints.
//!   - `CandidatePeerEndpointKind` (`Ipv4`, `Ipv6`, `OverlayRelay`, spellings `"ipv4"`, `"ipv6"`, `"overlay_relay"`, wire codes `1_u8..=3_u8`) and `PeerIpReachability` (`GlobalUnicast`, `PrivateOrLan`, `Loopback`, `Bogon`, spellings `"global_unicast"`, `"private_or_lan"`, `"loopback"`, `"bogon"`, wire codes `1_u8..=4_u8`).
//!   - Public named two-arm admission return aliases (`Result<<Identifier>, SwarmLocatorsError>`): `SwarmLocatorDomainAdmissionReturn`, `SwarmCodecKindAdmissionReturn`, `SwarmLocatorKindAdmissionReturn`, `SwarmLocatorScopeAdmissionReturn`, `DiscoverySourceIdAdmissionReturn`, `CandidatePeerPolicyAdmissionReturn`, `CandidatePeerEndpointKindAdmissionReturn`, and `PeerIpReachabilityAdmissionReturn`.
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), computable strictly from plan parameters and declarations with zero runtime payload values:
//!   - `SwarmLocatorForm` (`BitTorrentV1RootOnly { scheme_id, codec_kind }`, `BitTorrentV1DeploymentCiphertext { scheme_id, codec_kind }`, `BitTorrentV1DeploymentSidecar { scheme_id, codec_kind }`, `MerkleStreamRootOnly { scheme_id, codec_kind }`, `MerkleStreamDeploymentCiphertext { scheme_id, codec_kind }`, `MerkleStreamDeploymentSidecar { scheme_id, codec_kind }` over `CommitmentSchemeId` from [`crate::merkle_commitment`] and `SwarmCodecKind`; `ALL` of `24` variants, `const fn locator_kind(self) -> SwarmLocatorKind`, `const fn scope(self) -> SwarmLocatorScope`, `const fn scheme_id(self) -> CommitmentSchemeId`, `const fn codec_kind(self) -> SwarmCodecKind`, and `schema(self) -> SwarmFrameSchemaReturn`).
//!   - `CandidatePeerForm` (`ObservedUnfiltered { scheme_id, codec_kind }`, `LocalNetworkAdmitted { scheme_id, codec_kind }`, `GlobalUnicastAdmitted { scheme_id, codec_kind }` over `CommitmentSchemeId` from [`crate::merkle_commitment`] and `SwarmCodecKind`; `ALL` of `12` variants, `const fn policy(self) -> CandidatePeerPolicy`, `const fn scheme_id(self) -> CommitmentSchemeId`, `const fn codec_kind(self) -> SwarmCodecKind`, and `schema(self) -> SwarmFrameSchemaReturn`).
//! - Peer-address value objects, reachability classifiers, and deduplication keys (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `Ipv4PeerEndpoint { pub octets: [u8; IPV4_OCTET_LENGTH], pub port: u16 }` (`Copy`) with `const fn reachability(self) -> PeerIpReachability` classifying `127.0.0.0/8` as `Loopback`, `10.0.0.0/8` / `172.16.0.0/12` / `192.168.0.0/16` / `169.254.0.0/16` as `PrivateOrLan`, `0.0.0.0/8` / `100.64.0.0/10` / `192.0.0.0/24` / `192.0.2.0/24` / `192.88.99.0/24` / `198.18.0.0/15` / `198.51.100.0/24` / `203.0.113.0/24` / `224.0.0.0/4` / `240.0.0.0/4` (including `255.255.255.255`) as `Bogon`, and all remaining IPv4 addresses as `GlobalUnicast`.
//!   - `Ipv6PeerEndpoint { pub octets: [u8; IPV6_OCTET_LENGTH], pub port: u16 }` (`Copy`) with `const fn reachability(self) -> PeerIpReachability` classifying `::1` as `Loopback`, `fc00::/7` and `fe80::/10` as `PrivateOrLan`, allocated `2000::/3` outside special-purpose blocks (`2001::/23`, `2001:20::/28`, `2001:db8::/32`, `2002::/16`, `3fff::/20`, `5f00::/16`) as `GlobalUnicast`, and all remaining IPv6 addresses (including `::`, IPv4-compatible `::/96`, IPv4-mapped `::ffff:0:0/96`, IPv4-translated `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, discard `100::/64`, multicast `ff00::/8`, and unallocated IETF blocks) as `Bogon`.
//!   - `OverlayRelayPeerEndpoint { pub endpoint_id: [u8; OVERLAY_ENDPOINT_ID_BYTES], pub relay_uri: String }` and closed `CandidatePeerEndpoint` (`Ipv4(Ipv4PeerEndpoint)`, `Ipv6(Ipv6PeerEndpoint)`, `OverlayRelay(OverlayRelayPeerEndpoint)`) with `const fn kind(&self) -> CandidatePeerEndpointKind` and `satisfies_policy(&self, policy: CandidatePeerPolicy) -> CandidatePeerPolicyCheckReturn`, plus `CandidatePeerDeduplicationKey { pub object_root: MerkleRoot, pub endpoint: CandidatePeerEndpoint }` enabling source-independent first-arrival deduplication (`SW-02`).
//! - Typed views and owned boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), each wrapper keeping its closed form descriptor and canonical `FieldFrameCodec` or `EvmAbiCodec` byte vector private, constructed exclusively via `try_new` and read exclusively via `decode_receipt`:
//!   - `SwarmLocatorProduct`:
//!     - Target and addressing views: `SwarmLocatorView { pub target: SwarmLocatorTargetView, pub addressing: SwarmLocatorPayloadView }`, where `SwarmLocatorTargetView` (`RootOnly { object_root: MerkleRoot }`, `DeploymentCiphertext { deployment_id: DeploymentId, object_root: MerkleRoot }`, `DeploymentSidecar { deployment_id: DeploymentId, parameter_set_digest: ParameterSetDigest, object_root: MerkleRoot }` with `scope` and `object_root`) binds authenticated identities from [`crate::deployment_identity`] and [`crate::merkle_commitment`].
//!     - Payload variants and operations: `SwarmLocatorPayloadView` (`BitTorrentV1(BitTorrentV1LocatorView { pub btih: [u8; BTIH_V1_BYTE_LENGTH], pub magnet_uri: String })`, `MerkleStreamNative(MerkleStreamLocatorView { pub relay_hint_uri: Option<String> })` with `locator_kind`) enforces canonical `magnet:?xt=urn:btih:<40-lowercase-hex>` parity and zero embedded `x.pe=` or raw IP peer endpoints, via `SwarmLocatorProduct::try_new(params: SwarmLocatorProductConstructorParams) -> SwarmLocatorProductTryNewReturn`, `SwarmLocatorProduct::form(&self) -> SwarmLocatorForm`, and `SwarmLocatorProduct::decode_receipt(&self, params: DecodeSwarmLocatorParams) -> DecodeSwarmLocatorReturn` (`DecodeSwarmLocatorSuccessReturn { pub view: SwarmLocatorView }`).
//!   - `CandidatePeerProduct`:
//!     - Source-tagged view and deduplication: `CandidatePeerView { pub source_id: DiscoverySourceId, pub object_root: MerkleRoot, pub endpoint: CandidatePeerEndpoint }` exposing `deduplication_key(&self) -> CandidatePeerDeduplicationKey`.
//!     - Policy invariants and operations: enforces `CandidatePeerPolicy` reachability, port, non-zero `OverlayRelay` `endpoint_id`, and relay URI invariants identically on encode and receipt decode via `CandidatePeerProduct::try_new(params: CandidatePeerProductConstructorParams) -> CandidatePeerProductTryNewReturn`, `CandidatePeerProduct::form(&self) -> CandidatePeerForm`, and `CandidatePeerProduct::decode_receipt(&self, params: DecodeCandidatePeerParams) -> DecodeCandidatePeerReturn` (`DecodeCandidatePeerSuccessReturn { pub view: CandidatePeerView }`).
//! - Uniquely owned thread-safe error `SwarmLocatorsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw payload bytes):
//!   - Inner dependency and identifier refusals: `CanonicalCodec(CanonicalCodecError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)`, `UnknownIdentifierName { domain: SwarmLocatorDomain, unrecognized_name: String }`, and `UnknownWireCode { domain: SwarmLocatorDomain, wire_code: u8 }`.
//!   - Locator form, framing, and URI refusals: `LocatorFormMismatch { expected_form: SwarmLocatorForm, actual_form: SwarmLocatorForm }`, `LocatorViewDoesNotMatchForm`, `EncodedHeaderTagMismatch`, `NonCanonicalReencoding`, `AllZeroBtih`, `InvalidMagnetUri { byte_length: usize }`, `MagnetBtihMismatch`, `ForbiddenPeerEndpointInLocator`, `NonCanonicalEmptyRelayHint { actual_bytes: usize }`, and `InvalidRelayHintUri { byte_length: usize }`.
//!   - Candidate-peer form, port, reachability, and overlay-endpoint refusals: `CandidatePeerFormMismatch { expected_form: CandidatePeerForm, actual_form: CandidatePeerForm }`, `CandidatePeerSchemeMismatch { expected_scheme_id: CommitmentSchemeId, actual_scheme_id: CommitmentSchemeId }`, `ZeroPeerPort`, `DisallowedPeerIpReachability { policy: CandidatePeerPolicy, actual_reachability: PeerIpReachability }`, `NonZeroOverlayRelayPort { actual_port: u16 }`, `InvalidEndpointPayloadLength { endpoint_kind: CandidatePeerEndpointKind, actual_bytes: usize }`, `AllZeroOverlayEndpointId`, and `InvalidOverlayRelayUri { byte_length: usize }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every owned struct (`Ipv4PeerEndpoint`, `Ipv6PeerEndpoint`, `OverlayRelayPeerEndpoint`, `CandidatePeerDeduplicationKey`, `BitTorrentV1LocatorView` via `build_bit_torrent_v1_locator_view`, `MerkleStreamLocatorView`, `SwarmLocatorView`, `SwarmLocatorProductConstructorParams`, `DecodeSwarmLocatorParams`, `DecodeSwarmLocatorSuccessReturn`, `CandidatePeerView`, `CandidatePeerProductConstructorParams`, `DecodeCandidatePeerParams`, `DecodeCandidatePeerSuccessReturn`, `SwarmFormSampleParams`) plus `build_swarm_locator_product` and `build_candidate_peer_product`.
//!   - Multi-sample deterministic seeded `proptest` form builders and sample-batch emitters (`arb_swarm_locator_product_for_form`, `arb_swarm_locator_product`, `build_swarm_locator_form_samples`, `arb_candidate_peer_product_for_form`, `arb_candidate_peer_product`, `build_candidate_peer_form_samples`) covering all `24` `SwarmLocatorForm::ALL` variants and all `12` `CandidatePeerForm::ALL` variants across boundary extremes and seeded interior ranges.
//!   - Shrinking malformed-encoding `proptest` generators (`arb_malformed_swarm_locator_product_for_form`, `arb_malformed_swarm_locator_product`, `arb_malformed_candidate_peer_product_for_form`, `arb_malformed_candidate_peer_product`) composing `arb_malformed_frame_bytes` ([`canonical_codec::field_frame`]) and `arb_malformed_evm_abi_bytes` ([`canonical_codec::evm_abi`]) wire corruptions with domain-level header-tag, zero-identity/root/BTIH, magnet-hex, `x.pe=`/raw-IP, empty-hint, port-zero, bogon/private/loopback/IPv4-mapped-IPv6, and overlay-endpoint mutations wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_swarm_locators_form_conformance(deps: &SwarmLocatorsConformanceDeps, params: SwarmLocatorsConformanceParams, payload: SwarmLocatorsConformancePayload) -> SwarmLocatorsConformanceReturn` (`SwarmLocatorsConformanceFn`, `mock_run_swarm_locators_form_conformance`):
//!     - Persisted regression replay via `SwarmLocatorsRegressionCase` carrying closed regression subject `SwarmLocatorsConformanceCaseSubject` (`SwarmLocator { accepted_form, product }`, `CandidatePeer { accepted_form, product }`) and `FileFailurePersistence::SourceParallel("proptest-regressions")` replayed ahead of new seeded cases.
//!     - Closed check identifier `SwarmLocatorsConformanceCheck` (`ALL`, `name`), `SwarmLocatorsConformanceSuccessReturn`, `SwarmLocatorsConformanceError`, and `<Type>Overrides` plus `build_<type>` builders for all conformance structs.
//!
//! Branches (`SwarmLocatorDomain::name`, `SwarmCodecKind::name`, `SwarmLocatorKind::name`, `SwarmLocatorScope::name`, `DiscoverySourceId::name`, `CandidatePeerPolicy::name`, `CandidatePeerEndpointKind::name`, `PeerIpReachability::name`):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: any closed variant of an owned identifier enum is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its unique static lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical static spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on `SwarmLocatorDomain`, `SwarmCodecKind`, `SwarmLocatorKind`, `SwarmLocatorScope`, `DiscoverySourceId`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` equals one of the closed spellings in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` matches the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(SwarmLocatorsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` on `SwarmLocatorDomain`, `SwarmCodecKind`, `SwarmLocatorKind`, `SwarmLocatorScope`, `DiscoverySourceId`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of an owned identifier enum is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code.
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: boundary wire-code guard fails closed on unrecognized code.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(SwarmLocatorsError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`Ipv4PeerEndpoint::reachability`, `Ipv6PeerEndpoint::reachability`, `CandidatePeerEndpoint::kind`, `CandidatePeerEndpoint::satisfies_policy`):
//! - `BRANCH-IPV4-REACHABILITY-CLASSIFICATION`: Condition: `Ipv4PeerEndpoint::reachability(self)` evaluates `self.octets`.
//!   Decision: classifies `127.0.0.0/8` as `Loopback`, `10.0.0.0/8` / `172.16.0.0/12` / `192.168.0.0/16` / `169.254.0.0/16` as `PrivateOrLan`, `0.0.0.0/8` / `100.64.0.0/10` / `192.0.0.0/24` / `192.0.2.0/24` / `192.88.99.0/24` / `198.18.0.0/15` / `198.51.100.0/24` / `203.0.113.0/24` / `224.0.0.0/4` / `240.0.0.0/4` as `Bogon`, and every other `4`-octet address as `GlobalUnicast`.
//!   Dependency: none.
//!   Outcome: returns `PeerIpReachability`.
//! - `BRANCH-IPV6-REACHABILITY-CLASSIFICATION`: Condition: `Ipv6PeerEndpoint::reachability(self)` evaluates `self.octets`.
//!   Decision: classifies `::1` as `Loopback`, `fc00::/7` and `fe80::/10` as `PrivateOrLan`, `2000::/3` outside special-purpose ranges (`2001::/23`, `2001:20::/28`, `2001:db8::/32`, `2002::/16`, `3fff::/20`, `5f00::/16`) as `GlobalUnicast`, and all other `16`-octet addresses (including `::`, `::/96`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `ff00::/8`, and unallocated IETF blocks) as `Bogon`.
//!   Dependency: none.
//!   Outcome: returns `PeerIpReachability`.
//! - `BRANCH-ENDPOINT-KIND-PROJECTION`: Condition: `CandidatePeerEndpoint::kind(&self)` inspects `self`.
//!   Decision: exhaustive `match` projects `Ipv4` onto `CandidatePeerEndpointKind::Ipv4`, `Ipv6` onto `CandidatePeerEndpointKind::Ipv6`, and `OverlayRelay` onto `CandidatePeerEndpointKind::OverlayRelay`.
//!   Dependency: none.
//!   Outcome: returns `CandidatePeerEndpointKind`.
//! - `BRANCH-ENDPOINT-POLICY-OBSERVED-UNFILTERED`: Condition: `policy == CandidatePeerPolicy::ObservedUnfiltered` and `self` is `Ipv4`, `Ipv6`, or `OverlayRelay` with `relay_uri.len()` within `MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES` (or returns `InvalidOverlayRelayUri` if `OverlayRelay` `relay_uri.len()` lies outside that byte range).
//!   Decision: admits raw discovery-observed socket and syntactically bounded overlay endpoints so downstream `discovery-port/admit_peers` filters malicious or bogon candidates while refusing out-of-bounds `OverlayRelay` string widths.
//!   Dependency: `CandidatePeerEndpoint::kind`.
//!   Outcome: returns `Ok(self.kind())` or `Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length })`.
//! - `BRANCH-ENDPOINT-POLICY-SOCKET-ZERO-PORT-REFUSED`: Condition: `policy` is `LocalNetworkAdmitted` or `GlobalUnicastAdmitted` and `self` is `Ipv4` or `Ipv6` with `port == 0`.
//!   Decision: refuses unusable zero TCP/UDP/QUIC socket port before reachability admission.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::ZeroPeerPort)`.
//! - `BRANCH-ENDPOINT-POLICY-DISALLOWED-IP-REACHABILITY`: Condition: `policy` is `LocalNetworkAdmitted` (admitting `GlobalUnicast`, `PrivateOrLan`, `Loopback`) or `GlobalUnicastAdmitted` (admitting `GlobalUnicast` alone), `self` is `Ipv4` or `Ipv6` with `port >= 1`, and `actual_reachability` is outside the policy's admitted set.
//!   Decision: enforces IANA bogon and WAN/LAN scope separation via `Ipv4PeerEndpoint::reachability` or `Ipv6PeerEndpoint::reachability`.
//!   Dependency: `Ipv4PeerEndpoint::reachability`, `Ipv6PeerEndpoint::reachability`.
//!   Outcome: returns `Err(SwarmLocatorsError::DisallowedPeerIpReachability { policy, actual_reachability })`.
//! - `BRANCH-ENDPOINT-POLICY-OVERLAY-ALL-ZERO-ID-REFUSED`: Condition: `policy` is `LocalNetworkAdmitted` or `GlobalUnicastAdmitted` and `self` is `OverlayRelay` with `endpoint_id == [0_u8; OVERLAY_ENDPOINT_ID_BYTES]`.
//!   Decision: refuses all-zero `64`-byte overlay endpoint commitment under admitted policies.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::AllZeroOverlayEndpointId)`.
//! - `BRANCH-ENDPOINT-POLICY-OVERLAY-INVALID-URI-REFUSED`: Condition: `policy` is `LocalNetworkAdmitted` or `GlobalUnicastAdmitted`, `self` is `OverlayRelay` with non-zero `endpoint_id`, and `relay_uri` violates `MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES`, printable non-whitespace ASCII (`0x21..=0x7E`, no `#` fragment), lowercase `https://` / `quic://` / `iroh://` scheme, valid port `1..=65535` without leading zero, or policy-permitted authority (DNS hostname or `LocalNetworkAdmitted`-permitted IP under `LocalNetworkAdmitted`; non-`localhost`/non-`.local` multi-label DNS hostname or `GlobalUnicast` IP under `GlobalUnicastAdmitted`).
//!   Decision: rejects malformed or out-of-policy overlay relay URI.
//!   Dependency: `Ipv4PeerEndpoint::reachability`, `Ipv6PeerEndpoint::reachability`.
//!   Outcome: returns `Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length: relay_uri.len() })`.
//! - `BRANCH-ENDPOINT-POLICY-ADMITTED`: Condition: `policy` is `LocalNetworkAdmitted` or `GlobalUnicastAdmitted` and `self` satisfies non-zero socket port plus policy-admitted `PeerIpReachability` (for `Ipv4`/`Ipv6`) or non-zero `endpoint_id` plus policy-admitted relay URI (for `OverlayRelay`).
//!   Decision: admits the verified peer endpoint under `policy`.
//!   Dependency: `Ipv4PeerEndpoint::reachability`, `Ipv6PeerEndpoint::reachability`, `CandidatePeerEndpoint::kind`.
//!   Outcome: returns `Ok(self.kind())`.
//!
//! Branches (`SwarmLocatorForm` and `CandidatePeerForm` projections and `schema`, `SwarmLocatorTargetView::scope`, `SwarmLocatorTargetView::object_root`, `SwarmLocatorPayloadView::locator_kind`):
//! - `BRANCH-FORM-DESCRIPTOR-PROJECTIONS`: Condition: any closed `SwarmLocatorForm`, `CandidatePeerForm`, `SwarmLocatorTargetView`, or `SwarmLocatorPayloadView` variant is queried for `locator_kind`, `scope`, `policy`, `scheme_id`, `codec_kind`, or `object_root`.
//!   Decision: exhaustive `match` projects each variant onto its closed typed identifier or borrowed `MerkleRoot`.
//!   Dependency: none.
//!   Outcome: returns the declared `SwarmLocatorKind`, `SwarmLocatorScope`, `CandidatePeerPolicy`, `CommitmentSchemeId`, `SwarmCodecKind`, or `&MerkleRoot`.
//! - `BRANCH-SWARM-LOCATOR-FORM-SCHEMA`: Condition: any closed `SwarmLocatorForm` variant is queried via `schema(self)`.
//!   Decision: builds the exact validated `FieldFrameSchema` (`max_encoded_bytes: MAX_SWARM_LOCATOR_ENCODED_BYTES`) comprising `[Uint8, Uint8, Uint8]` header tags followed by `[Bytes64]` (`RootOnly`), `[Bytes64, Bytes64]` (`DeploymentCiphertext`), or `[Bytes64, Bytes64, Bytes64]` (`DeploymentSidecar`), and `[Bytes20, Bytes(MIN_MAGNET_URI_BYTES..=MAX_MAGNET_URI_BYTES)]` (`BitTorrentV1`) or `[Bool, Bytes(0..=MAX_RELAY_HINT_URI_BYTES)]` (`MerkleStreamNative`).
//!   Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`].
//!   Outcome: returns `Ok(FieldFrameSchema)` (or `Err(SwarmLocatorsError::CanonicalCodec(error))` if schema validation refuses).
//! - `BRANCH-CANDIDATE-PEER-FORM-SCHEMA`: Condition: any closed `CandidatePeerForm` variant is queried via `schema(self)`.
//!   Decision: builds the validated `FieldFrameSchema` (`max_encoded_bytes: MAX_CANDIDATE_PEER_ENCODED_BYTES`) with descriptors `[Uint8, Uint8, Uint8, Bytes64, Uint8, Uint16, Bytes(MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES..=MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES)]`.
//!   Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`].
//!   Outcome: returns `Ok(FieldFrameSchema)` (or `Err(SwarmLocatorsError::CanonicalCodec(error))` if schema validation refuses).
//!
//! Branches (`SwarmLocatorProduct::try_new`, `SwarmLocatorProduct::form`, and `SwarmLocatorProduct::decode_receipt`):
//! - `BRANCH-LOCATOR-ENCODE-VIEW-MISMATCH`: Condition: `params.view.target.scope() != params.form.scope()`, `params.view.addressing.locator_kind() != params.form.locator_kind()`, or `params.view.target.object_root().scheme_id() != params.form.scheme_id()`.
//!   Decision: rejects mismatched `(form, view)` scope, locator kind, or `CommitmentSchemeId` ahead of identity or byte serialization.
//!   Dependency: `SwarmLocatorTargetView::scope`, `SwarmLocatorTargetView::object_root`, `SwarmLocatorPayloadView::locator_kind`, `MerkleRoot::scheme_id` from [`crate::merkle_commitment`].
//!   Outcome: returns `Err(SwarmLocatorsError::LocatorViewDoesNotMatchForm)`.
//! - `BRANCH-LOCATOR-ENCODE-IDENTITY-REFUSAL`: Condition: `(form, view)` metadata matches, `params.view.target` is `DeploymentCiphertext` or `DeploymentSidecar`, and `deployment_id.decode_receipt` or `parameter_set_digest.decode_receipt` fails under `CanonicalBytes64`.
//!   Decision: delegates `64`-byte deployment and parameter-set identity conformance to [`crate::deployment_identity`] and propagates any refusal unchanged.
//!   Dependency: `DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt` from [`crate::deployment_identity`].
//!   Outcome: returns `Err(SwarmLocatorsError::DeploymentIdentity(error))`.
//! - `BRANCH-LOCATOR-ENCODE-ALL-ZERO-BTIH-REFUSED`: Condition: `(form, view)` and target identities validate, `params.view.addressing` is `BitTorrentV1`, and `btih == [0_u8; BTIH_V1_BYTE_LENGTH]`.
//!   Decision: refuses degenerate all-zero `20`-byte SHA-1 BitTorrent v1 infohash ahead of magnet inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::AllZeroBtih)`.
//! - `BRANCH-LOCATOR-ENCODE-INVALID-MAGNET-OR-BTIH-MISMATCH`: Condition: `params.view.addressing` is `BitTorrentV1` with non-zero `btih`, and `magnet_uri` violates `MIN_MAGNET_URI_BYTES..=MAX_MAGNET_URI_BYTES`, printable non-whitespace ASCII (`0x21..=0x7E`, zero `#` fragments), exact `"magnet:?xt=urn:btih:"` prefix plus `40` lowercase hexadecimal characters, `&<key>=<value>` query parameter syntax (`key` in `[a-zA-Z0-9._-]+`, non-empty `value`), or byte-for-byte equality between the `40`-hex `xt` digest and `btih`.
//!   Decision: rejects non-canonical magnet syntax with `InvalidMagnetUri` and mismatched `xt=urn:btih:` hex digest with `MagnetBtihMismatch`.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::InvalidMagnetUri { byte_length: magnet_uri.len() })` or `Err(SwarmLocatorsError::MagnetBtihMismatch)`.
//! - `BRANCH-LOCATOR-ENCODE-FORBIDDEN-PEER-ENDPOINT`: Condition: `BitTorrentV1` `magnet_uri` contains an `x.pe` query key (ASCII case-insensitive) or a `<scheme>://<authority>` query value whose host is a raw IPv4 or bracketed IPv6 literal, or `MerkleStreamNative` `Some(relay_hint_uri)` carries a `<scheme>://<authority>` host that is a raw IPv4 or bracketed IPv6 literal.
//!   Decision: refuses volatile `ip:port` peer endpoints embedded inside transport-independent swarm locators (`SW-01`, `SW-02`).
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator)`.
//! - `BRANCH-LOCATOR-ENCODE-INVALID-RELAY-HINT`: Condition: `params.view.addressing` is `MerkleStreamNative` with `Some(relay_hint_uri)` violating `MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES`, printable non-whitespace ASCII (`0x21..=0x7E`, zero `#` fragments), lowercase `https://` / `quic://` / `iroh://` scheme, non-empty DNS hostname authority (`[a-z0-9.-]` containing at least one alphabetic character), or optional `:port` in `1..=65535` without leading zero.
//!   Decision: refuses malformed trackerless relay hint URI ahead of frame serialization.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::InvalidRelayHintUri { byte_length: relay_hint_uri.len() })`.
//! - `BRANCH-LOCATOR-ENCODE-SUCCESS`: Condition: `params.view` matches `params.form` and passes all identity, `MerkleRoot`, BTIH/magnet, and relay-hint checks.
//!   Decision: constructs the schema-matched `FieldFrame` (`[Uint8(locator_kind), Uint8(scope), Uint8(scheme_id), ...target Bytes64 slots..., ...addressing slots...]`), serializes it via `FieldFrameCodec` ([`canonical_codec::field_frame`]) or `EvmAbiCodec` ([`canonical_codec::evm_abi`]) per `params.form.codec_kind()`, and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `SwarmLocatorForm::schema`, `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(SwarmLocatorProduct)` (or `Err(SwarmLocatorsError::CanonicalCodec(error))` if codec framing refuses).
//! - `BRANCH-LOCATOR-DECODE-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: refuses wrapper whose form descriptor does not equal `params.accepted_form` before byte decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::LocatorFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-LOCATOR-DECODE-CODEC-REFUSAL`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` fails `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()`.
//!   Decision: propagates the underlying `CanonicalCodecError` intact.
//!   Dependency: `SwarmLocatorForm::schema`, `ICanonicalWordCodec::decode_frame`.
//!   Outcome: returns `Err(SwarmLocatorsError::CanonicalCodec(error))`.
//! - `BRANCH-LOCATOR-DECODE-HEADER-IDENTITY-OR-DOMAIN-REFUSAL`:
//!   Condition: `self.canonical_bytes` decodes as a `FieldFrame`, and an owned `SwarmLocatorDomain` header wire code (`locator_kind` or `scope`) is unrecognized (`SwarmLocatorsError::UnknownWireCode`), an unrecognized `scheme_id` wire code fails `CommitmentSchemeId::try_from_wire_code` (`SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { .. })` propagated unchanged), any header tag disagrees with `params.accepted_form` (`EncodedHeaderTagMismatch`), `DeploymentId::try_new` or `ParameterSetDigest::try_new` rejects an all-zero `bytes64` slot (`DeploymentIdentity`), or `MerkleRoot::try_new` rejects an all-zero or non-canonically padded root (`MerkleCommitment`).
//!   Also triggers when `BitTorrentV1` fails `AllZeroBtih` / `InvalidMagnetUri` / `MagnetBtihMismatch` / `ForbiddenPeerEndpointInLocator`, `MerkleStreamNative` carries `Bool(false)` with non-empty hint bytes (`NonCanonicalEmptyRelayHint`) or `Bool(true)` failing `InvalidRelayHintUri` / `ForbiddenPeerEndpointInLocator`, or canonical re-encoding differs from `self.canonical_bytes` (`NonCanonicalReencoding`).
//!   Decision: validates owned `SwarmLocatorDomain` header wire codes (`SwarmLocatorsError::UnknownWireCode`), delegates `scheme_id` wire-code admission to `CommitmentSchemeId::try_from_wire_code` propagating `SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { .. })` unchanged, and enforces header-tag agreement, [`crate::deployment_identity`] wrappers, [`crate::merkle_commitment`] `MerkleRoot`, UTF-8 and URI/BTIH domain invariants, and canonical re-encoding byte equality.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `SwarmLocatorKind::try_from_wire_code`, `SwarmLocatorScope::try_from_wire_code`, `CommitmentSchemeId::try_from_wire_code`, `DeploymentId::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Err(SwarmLocatorsError)` naming the specific violated invariant.
//! - `BRANCH-LOCATOR-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes` decodes cleanly with matching header tags, valid target identities and `MerkleRoot`, and valid `BitTorrentV1` or `MerkleStreamNative` addressing, and canonical re-encoding equals `self.canonical_bytes`.
//!   Decision: projects the validated fields into `SwarmLocatorView` exposing solely the properties `params.accepted_form` declares.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `DeploymentId::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(DecodeSwarmLocatorSuccessReturn { view })`.
//!
//! Branches (`CandidatePeerView::deduplication_key`):
//! - `BRANCH-CANDIDATE-PEER-DEDUPLICATION-KEY`: Condition: `CandidatePeerView::deduplication_key(&self)` is called on a decoded or constructed `CandidatePeerView`.
//!   Decision: pairs `(self.object_root, self.endpoint.clone())` while omitting `self.source_id` so concurrent non-authoritative discovery union (`SW-02`) deduplicates identical object-bound endpoints in first-arrival order.
//!   Dependency: none.
//!   Outcome: returns `CandidatePeerDeduplicationKey { object_root: self.object_root, endpoint: self.endpoint.clone() }`.
//!
//! Branches (`CandidatePeerProduct::try_new`, `CandidatePeerProduct::form`, and `CandidatePeerProduct::decode_receipt`):
//! - `BRANCH-CANDIDATE-PEER-ENCODE-SCHEME-MISMATCH`: Condition: `params.view.object_root.scheme_id() != params.form.scheme_id()`.
//!   Decision: refuses `CommitmentSchemeId` disagreement between `params.form` and `params.view.object_root` ahead of endpoint policy checks or serialization.
//!   Dependency: `CandidatePeerForm::scheme_id`, `MerkleRoot::scheme_id` from [`crate::merkle_commitment`].
//!   Outcome: returns `Err(SwarmLocatorsError::CandidatePeerSchemeMismatch { expected_scheme_id: params.form.scheme_id(), actual_scheme_id: params.view.object_root.scheme_id() })`.
//! - `BRANCH-CANDIDATE-PEER-ENCODE-POLICY-REFUSAL`: Condition: `params.view.object_root.scheme_id() == params.form.scheme_id()` and `params.view.endpoint.satisfies_policy(params.form.policy())` fails.
//!   Decision: delegates port, IANA IPv4/IPv6 reachability, non-zero `OverlayRelay` `endpoint_id`, and relay-URI validation to `CandidatePeerEndpoint::satisfies_policy`.
//!   Dependency: `CandidatePeerForm::policy`, `CandidatePeerEndpoint::satisfies_policy`.
//!   Outcome: returns `Err(SwarmLocatorsError)` (`ZeroPeerPort`, `DisallowedPeerIpReachability`, `AllZeroOverlayEndpointId`, or `InvalidOverlayRelayUri`).
//! - `BRANCH-CANDIDATE-PEER-ENCODE-SUCCESS`: Condition: `params.view.object_root.scheme_id() == params.form.scheme_id()` and `params.view.endpoint.satisfies_policy(params.form.policy())` succeeds.
//!   Decision: encodes `[Uint8(policy.wire_code()), Uint8(scheme_id.wire_code()), Uint8(source_id.wire_code()), Bytes64(object_root.to_bytes()), Uint8(endpoint.kind().wire_code()), Uint16(port_or_zero), Bytes(endpoint_payload)]` (`4` octets for `Ipv4`, `16` octets for `Ipv6`, or `64`-byte `endpoint_id` concatenated with UTF-8 `relay_uri` bytes and `0_u16` port sentinel for `OverlayRelay`) via `FieldFrameCodec` ([`canonical_codec::field_frame`]) or `EvmAbiCodec` ([`canonical_codec::evm_abi`]) per `params.form.codec_kind()`, storing `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `CandidatePeerEndpoint::satisfies_policy`, `CandidatePeerForm::schema`, `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(CandidatePeerProduct)` (or `Err(SwarmLocatorsError::CanonicalCodec(error))` if codec framing refuses).
//! - `BRANCH-CANDIDATE-PEER-DECODE-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: refuses wrapper whose form descriptor does not equal `params.accepted_form` before byte decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::CandidatePeerFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-CANDIDATE-PEER-DECODE-CODEC-REFUSAL`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes` fails `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()`.
//!   Decision: propagates the underlying `CanonicalCodecError` intact.
//!   Dependency: `CandidatePeerForm::schema`, `ICanonicalWordCodec::decode_frame`.
//!   Outcome: returns `Err(SwarmLocatorsError::CanonicalCodec(error))`.
//! - `BRANCH-CANDIDATE-PEER-DECODE-HEADER-ENDPOINT-OR-POLICY-REFUSAL`:
//!   Condition: `self.canonical_bytes` decodes as a `FieldFrame`, and an owned `SwarmLocatorDomain` wire code (`policy`, `source_id`, or `endpoint_kind`) is unrecognized (`SwarmLocatorsError::UnknownWireCode`), an unrecognized `scheme_id` wire code fails `CommitmentSchemeId::try_from_wire_code` (`SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { .. })` propagated unchanged), `policy` or `scheme_id` wire code disagrees with `params.accepted_form` (`EncodedHeaderTagMismatch`), `MerkleRoot::try_new` rejects `object_root` (`MerkleCommitment`), or `OverlayRelay` carries a non-zero `Uint16` port (`NonZeroOverlayRelayPort`).
//!   Also triggers when endpoint payload byte length disagrees with `endpoint_kind` (`!= 4` for `Ipv4`, `!= 16` for `Ipv6`, or outside `(OVERLAY_ENDPOINT_ID_BYTES + MIN_RELAY_HINT_URI_BYTES)..=(OVERLAY_ENDPOINT_ID_BYTES + MAX_RELAY_HINT_URI_BYTES)` for `OverlayRelay`, yielding `InvalidEndpointPayloadLength`), `OverlayRelay` URI tail bytes are invalid UTF-8 (`InvalidOverlayRelayUri`), `endpoint.satisfies_policy(params.accepted_form.policy())` refuses, or canonical re-encoding differs from `self.canonical_bytes` (`NonCanonicalReencoding`).
//!   Decision: validates owned `SwarmLocatorDomain` wire codes (`SwarmLocatorsError::UnknownWireCode`), delegates `scheme_id` wire-code admission to `CommitmentSchemeId::try_from_wire_code` propagating `SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { .. })` unchanged, and enforces header-tag agreement, `MerkleRoot::try_new`, exact endpoint-kind width and port sentinel rules, UTF-8 validity, `CandidatePeerEndpoint::satisfies_policy`, and canonical re-encoding byte equality.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `CandidatePeerPolicy::try_from_wire_code`, `CommitmentSchemeId::try_from_wire_code`, `DiscoverySourceId::try_from_wire_code`, `CandidatePeerEndpointKind::try_from_wire_code`, `MerkleRoot::try_new`, `CandidatePeerEndpoint::satisfies_policy`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Err(SwarmLocatorsError)` naming the specific violated invariant.
//! - `BRANCH-CANDIDATE-PEER-DECODE-SUCCESS`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes` decodes cleanly with matching header tags, valid `DiscoverySourceId` and `MerkleRoot`, valid `CandidatePeerEndpoint` satisfying `params.accepted_form.policy()`, and canonical re-encoding equal to `self.canonical_bytes`.
//!   Decision: constructs `CandidatePeerView { source_id, object_root, endpoint }` for `params.accepted_form`.
//!   Dependency: `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `CandidatePeerEndpoint::satisfies_policy`, `ICanonicalWordCodec::encode_frame`.
//!   Outcome: returns `Ok(DecodeCandidatePeerSuccessReturn { view })`.
//!
//! Branches (`SwarmLocatorsError::fmt` for `std::fmt::Display`):
//! - `BRANCH-ERROR-DISPLAY-DIAGNOSTIC`: Condition: any `SwarmLocatorsError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`<Identifier>::name`, `CommitmentSchemeId::name`), wire codes, ports, byte lengths, or inner `CanonicalCodecError`, `DeploymentIdentityError`, and `MerkleCommitmentError` messages with zero raw untrusted payload bytes.
//!   Dependency: `<Identifier>::name`, `CommitmentSchemeId::name`, `CanonicalCodecError::fmt`, `DeploymentIdentityError::fmt`, `MerkleCommitmentError::fmt`.
//!   Outcome: writes a diagnostic message and returns `std::fmt::Result`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` product form builders, shrinking malformed-encoding generators, and `run_swarm_locators_form_conformance`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS`: Condition: caller requests `proptest` strategies or deterministic seeded sample batches across any variant in `SwarmLocatorForm::ALL` (`24` forms) or `CandidatePeerForm::ALL` (`12` forms).
//!   Decision: generates valid product instances encoded exclusively through `SwarmLocatorProduct::try_new` and `CandidatePeerProduct::try_new`, covering boundary extremes (`60`-byte minimal and `MAX_MAGNET_URI_BYTES` magnet URIs, `None` and `MIN_RELAY_HINT_URI_BYTES`/`MAX_RELAY_HINT_URI_BYTES` relay hints, all `DiscoverySourceId` tags, port `0` and bogons under `ObservedUnfiltered`, ports `1` and `65_535`, LAN/loopback/global IPv4 and IPv6 boundaries under `LocalNetworkAdmitted`, global unicast IPv4 and `2000::/3` IPv6 boundaries under `GlobalUnicastAdmitted`, and `OverlayRelay` extremes across `CtMerkle512_4kV1`/`Blake3Bao1k` and `FieldFrame`/`EvmAbi`) plus seeded interior samples.
//!   Dependency: `SwarmLocatorProduct::try_new`, `CandidatePeerProduct::try_new`.
//!   Outcome: returns `BoxedStrategy` or `Vec` of valid product instances that pass `decode_receipt`.
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS`: Condition: caller requests shrinking malformed-encoding `proptest` strategies under any valid `SwarmLocatorForm` or `CandidatePeerForm` descriptor.
//!   Decision: composes `arb_malformed_frame_bytes` ([`canonical_codec::field_frame`]) and `arb_malformed_evm_abi_bytes` ([`canonical_codec::evm_abi`]) wire corruptions with domain-level mutations (wrong or unknown header wire codes, all-zero `DeploymentId`/`ParameterSetDigest`/`MerkleRoot`/`btih`, non-canonical `Blake3Bao1k` root right-padding, uppercase/truncated/mismatched magnet hex, `x.pe=` or raw IPv4/IPv6 host literals inside locators, non-empty bytes under `Bool(false)` relay hints, port `0` or bogon/private/loopback/IPv4-mapped-IPv6 endpoints under admitted `CandidatePeerForm`s, non-zero port on `OverlayRelay`, wrong endpoint byte widths, all-zero `OverlayRelay` `endpoint_id`, and malformed `OverlayRelay` URIs) wrapped under the target valid form descriptor.
//!   Dependency: `arb_malformed_frame_bytes` from [`canonical_codec::field_frame`], `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `BoxedStrategy` emitting shrinking malformed product instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION`: Condition: persisted regression replay or seeded `proptest` execution in `run_swarm_locators_form_conformance` encounters a valid-form sample rejected by `decode_receipt`, a non-deterministic re-encoding, or a malformed-encoding sample accepted by `decode_receipt`.
//!   Decision: replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of new seeded cases, shrinks and persists the minimal failing case inside `protocol-products`, and halts at the violated `SwarmLocatorsConformanceCheck`.
//!   Dependency: `SwarmLocatorProduct::try_new`, `SwarmLocatorProduct::decode_receipt`, `CandidatePeerProduct::try_new`, `CandidatePeerProduct::decode_receipt`, `arb_*`, `arb_malformed_*`.
//!   Outcome: returns `Err(SwarmLocatorsConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS`: Condition: every replayed regression case, boundary sample, and seeded `proptest` sample across all `24` `SwarmLocatorForm::ALL` variants and all `12` `CandidatePeerForm::ALL` variants passes `decode_receipt` round-trip equality and every shrinking malformed-encoding sample fails `decode_receipt`.
//!   Decision: completes all conformance checks across both owned boundary product wrappers without discrepancy.
//!   Dependency: `SwarmLocatorProduct::try_new`, `SwarmLocatorProduct::decode_receipt`, `CandidatePeerProduct::try_new`, `CandidatePeerProduct::decode_receipt`, `arb_*`, `arb_malformed_*`.
//!   Outcome: returns `Ok(SwarmLocatorsConformanceSuccessReturn { cases_verified })`.

mod forms_and_error;
mod identifiers_and_forms;
mod interface;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_peers;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_peers;
mod products;
mod reachability_and_uris;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_candidate_peer_and_conformance;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_endpoint_policy;
#[cfg(test)]
mod test_locator_decode;
#[cfg(test)]
mod test_locator_product;
#[cfg(test)]
mod test_reachability_and_policy;

pub use self::interface::{
    BTIH_V1_BYTE_LENGTH, BTIH_V1_HEX_LENGTH, CandidatePeerDeduplicationKey, CandidatePeerEndpoint,
    CandidatePeerEndpointKind, CandidatePeerEndpointKindAdmissionReturn, CandidatePeerPolicy,
    CandidatePeerPolicyAdmissionReturn, CandidatePeerPolicyCheckReturn, DiscoverySourceId,
    DiscoverySourceIdAdmissionReturn, IPV4_OCTET_LENGTH, IPV6_OCTET_LENGTH, Ipv4PeerEndpoint,
    Ipv6PeerEndpoint, MAGNET_BTIH_PREFIX, MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES,
    MAX_CANDIDATE_PEER_ENCODED_BYTES, MAX_MAGNET_URI_BYTES, MAX_RELAY_HINT_URI_BYTES,
    MAX_SWARM_LOCATOR_ENCODED_BYTES, MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES, MIN_MAGNET_URI_BYTES,
    MIN_RELAY_HINT_URI_BYTES, OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpoint,
    PeerIpReachability, PeerIpReachabilityAdmissionReturn, SwarmCodecKind,
    SwarmCodecKindAdmissionReturn, SwarmFrameSchemaReturn, SwarmLocatorDomain,
    SwarmLocatorDomainAdmissionReturn, SwarmLocatorKind, SwarmLocatorKindAdmissionReturn,
    SwarmLocatorScope, SwarmLocatorScopeAdmissionReturn, SwarmLocatorsError,
};
pub use self::interface_products::{
    BitTorrentV1LocatorView, CandidatePeerForm, CandidatePeerProduct,
    CandidatePeerProductConstructorParams, CandidatePeerProductTryNewReturn, CandidatePeerView,
    DecodeCandidatePeerParams, DecodeCandidatePeerReturn, DecodeCandidatePeerSuccessReturn,
    DecodeSwarmLocatorParams, DecodeSwarmLocatorReturn, DecodeSwarmLocatorSuccessReturn,
    MerkleStreamLocatorView, SwarmLocatorForm, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorProductTryNewReturn, SwarmLocatorTargetView,
    SwarmLocatorView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    BitTorrentV1LocatorViewOverrides, CandidatePeerDeduplicationKeyOverrides,
    CandidatePeerProductConstructorParamsOverrides, CandidatePeerViewOverrides,
    DecodeCandidatePeerParamsOverrides, DecodeCandidatePeerSuccessReturnOverrides,
    DecodeSwarmLocatorParamsOverrides, DecodeSwarmLocatorSuccessReturnOverrides,
    Ipv4PeerEndpointOverrides, Ipv6PeerEndpointOverrides, MerkleStreamLocatorViewOverrides,
    OverlayRelayPeerEndpointOverrides, SwarmFormSampleParams, SwarmFormSampleParamsOverrides,
    SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorViewOverrides,
    build_bit_torrent_v1_locator_view, build_candidate_peer_deduplication_key,
    build_candidate_peer_product, build_candidate_peer_product_constructor_params,
    build_candidate_peer_view, build_decode_candidate_peer_params,
    build_decode_candidate_peer_success_return, build_decode_swarm_locator_params,
    build_decode_swarm_locator_success_return, build_ipv4_peer_endpoint, build_ipv6_peer_endpoint,
    build_merkle_stream_locator_view, build_overlay_relay_peer_endpoint,
    build_swarm_form_sample_params, build_swarm_locator_product,
    build_swarm_locator_product_constructor_params, build_swarm_locator_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    SwarmLocatorsConformanceCaseSubject, SwarmLocatorsConformanceCheck,
    SwarmLocatorsConformanceDeps, SwarmLocatorsConformanceDepsOverrides,
    SwarmLocatorsConformanceError, SwarmLocatorsConformanceErrorOverrides,
    SwarmLocatorsConformanceFn, SwarmLocatorsConformanceParams,
    SwarmLocatorsConformanceParamsOverrides, SwarmLocatorsConformancePayload,
    SwarmLocatorsConformancePayloadOverrides, SwarmLocatorsConformanceReturn,
    SwarmLocatorsConformanceSuccessReturn, SwarmLocatorsConformanceSuccessReturnOverrides,
    SwarmLocatorsRegressionCase, SwarmLocatorsRegressionCaseOverrides,
    build_swarm_locators_conformance_deps, build_swarm_locators_conformance_error,
    build_swarm_locators_conformance_params, build_swarm_locators_conformance_payload,
    build_swarm_locators_conformance_success_return, build_swarm_locators_regression_case,
    mock_run_swarm_locators_form_conformance, run_swarm_locators_form_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_swarm_locator_product, arb_malformed_swarm_locator_product_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed_peers::{
    arb_malformed_candidate_peer_product, arb_malformed_candidate_peer_product_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_swarm_locator_product, arb_swarm_locator_product_for_form, build_swarm_locator_form_samples,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_peers::{
    arb_candidate_peer_product, arb_candidate_peer_product_for_form,
    build_candidate_peer_form_samples,
};
