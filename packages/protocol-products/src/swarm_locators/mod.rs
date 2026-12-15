//! Transport-independent swarm-locator and source-tagged candidate peer-address boundary product forms over [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`crate::deployment_identity`], and [`crate::merkle_commitment`].
//!
//! This shared-product folder sits in `protocol-products` with zero process-boundary dependencies and owns the canonical magnet- and root-sufficient swarm-object locator (`BS20`) and source-tagged Layer-2 candidate peer-address (`BS16`) domain types, closed bounded form descriptors, additive-versioned private canonical encodings (`SwarmLocatorEncodingVersion`), fallible form-encoder constructors, receipt-decoder conformance checks, IANA IPv4/IPv6 reachability and bogon classifiers, `#[cfg(any(test, feature = "test-support"))]` `proptest` multi-sample seeded form builders, shrinking malformed-encoding generators, and persisted-regression conformance runner, and coverage-guided fuzz target `fuzz/fuzz_targets/swarm_locators.rs` exchanged across sibling `protocol-products` folders, `transport-port`, `discovery-port`, `chain-port`, `seed-host-port`, `storage-port`, and their concretes and adapters.
//!
//! Requirements:
//! - `SW-01@v2`
//! - `SW-02@v2`
//! - `XA-01@v2`
//! - `BS20`
//!
//! Architectural surface and owned types:
//! - Width, URI-bound, and frame-ceiling constants:
//!   - Framing, address, and identifier widths:
//!     - `ENCODING_VERSION_TAG_BYTES` (`1`, single leading `u8` encoding-version discriminant prepended ahead of every `FieldFrameCodec` or `EvmAbiCodec` product frame without multi-byte endian ambiguity).
//!     - `BTIH_V1_BYTE_LENGTH` (`20`, `160`-bit SHA-1 BitTorrent v1 infohash digest width) and `BTIH_V1_HEX_LENGTH` (`40`, canonical lowercase hexadecimal encoding width of a `20`-byte SHA-1 infohash).
//!     - `IPV4_OCTET_LENGTH` (`4`, IPv4 address octet width) and `IPV6_OCTET_LENGTH` (`16`, IPv6 address octet width).
//!     - `OVERLAY_ENDPOINT_ID_BYTES` (`64`, `512`-bit `BS16` post-quantum Layer-2 overlay endpoint commitment width matching `Chain_PQ` and `CT-MERKLE-512-4K-V1` `bytes64` digests without `256`-bit or `160`-bit truncation).
//!   - URI and payload bounds:
//!     - `MAGNET_BTIH_PREFIX` (`"magnet:?xt=urn:btih:"`, `20`-byte canonical BitTorrent v1 exact-topic magnet prefix), `MIN_MAGNET_URI_BYTES` (`60`, exact floor of the `20`-byte `MAGNET_BTIH_PREFIX` plus `40` lowercase hexadecimal BTIH digits required for a self-sufficient trackerless `BS20` magnet URI), and `MAX_MAGNET_URI_BYTES` (`2_048`, bounding pre-parse untrusted magnet query allocation to `2 KiB` while accommodating tracker, display-name, and exact-length parameters without unbounded URI inflation).
//!     - `MIN_RELAY_HINT_URI_BYTES` (`10`, exact floor for the shortest scheme-and-DNS-authority URI such as `iroh://a.b` or `quic://a.b`) and `MAX_RELAY_HINT_URI_BYTES` (`1_024`, bounding untrusted trackerless relay-hint and overlay-relay URI allocation to `1 KiB` while accommodating full `253`-character DNS authorities, `:port`, and routing paths).
//!     - `MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES` (`4`, matching the smallest valid endpoint payload width `IPV4_OCTET_LENGTH`) and `MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES` (`1_088`, exact checked upper bound `OVERLAY_ENDPOINT_ID_BYTES` (`64`) plus `MAX_RELAY_HINT_URI_BYTES` (`1_024`) enclosing a `64`-byte `OverlayRelay` `endpoint_id` concatenated with a `1_024`-byte `relay_uri`).
//!     - `MAX_SWARM_LOCATOR_ENCODED_BYTES` (`4_096`, bounding outer `1`-byte `SwarmLocatorEncodingVersion`-prefixed `SwarmLocatorProduct` buffers to `4 KiB` so the worst-case `8`-field `DeploymentSidecar` `BitTorrentV1` `32`-byte-word `EvmAbiCodec` frame of `2_432` bytes — `2_433` versioned bytes — fits with headroom for additive version fields while capping pre-parse untrusted allocation).
//!     - `MAX_CANDIDATE_PEER_ENCODED_BYTES` (`2_048`, bounding outer `1`-byte `SwarmLocatorEncodingVersion`-prefixed `CandidatePeerProduct` buffers to `2 KiB` so the worst-case `7`-field `OverlayRelay` `32`-byte-word `EvmAbiCodec` frame of `1_376` bytes — `1_377` versioned bytes — fits with headroom for additive version fields while capping pre-parse untrusted allocation).
//! - Closed domain, encoding-version, codec, locator, discovery-source, reachability, and policy identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total canonical lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized or cleared memory and padding bytes never alias a valid closed variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its public named two-arm admission return alias:
//!   - `SwarmLocatorDomain` (`Domain`, `EncodingVersion`, `CodecKind`, `LocatorKind`, `LocatorScope`, `DiscoverySource`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`, spellings `"domain"`, `"encoding_version"`, `"codec_kind"`, `"locator_kind"`, `"locator_scope"`, `"discovery_source"`, `"candidate_peer_policy"`, `"candidate_peer_endpoint_kind"`, `"peer_ip_reachability"`, wire codes `1_u8..=9_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set names as text.
//!   - `SwarmLocatorEncodingVersion` (`V1`, spelling `"v1"`, wire code `1_u8` under `SwarmLocatorDomain::EncodingVersion`) identifying the additive private canonical encoding version prepended ahead of every `SwarmLocatorProduct` and `CandidatePeerProduct` `FieldFrameCodec` or `EvmAbiCodec` frame (`XA-01@v2`).
//!   - `SwarmCodecKind` (`FieldFrame`, `EvmAbi`, spellings `"field_frame"`, `"evm_abi"`, wire codes `1_u8`, `2_u8`) selecting deterministic self-tagged byte framing (`FieldFrameCodec` from [`canonical_codec::field_frame`]) or canonical `32`-byte-word EVM ABI framing (`EvmAbiCodec` from [`canonical_codec::evm_abi`]) via `ICanonicalWordCodec`.
//!   - `SwarmLocatorKind` (`BitTorrentV1`, `MerkleStreamNative`, spellings `"bittorrent_v1"`, `"merkle_stream_native"`, wire codes `1_u8`, `2_u8`) distinguishing magnet-sufficient BitTorrent v1 `20`-byte SHA-1 BTIH compatibility locators (`BS20`) from reserved Merkle-streaming-native `64`-byte-root locators (`SW-01@v2`).
//!   - `SwarmLocatorScope` (`RootOnly`, `DeploymentCiphertext`, `DeploymentSidecar`, spellings `"root_only"`, `"deployment_ciphertext"`, `"deployment_sidecar"`, wire codes `1_u8..=3_u8`) distinguishing content-root-only swarm locators from `DeploymentId`-bound deployment ciphertext locators and `(DeploymentId, ParameterSetDigest)`-bound per-live-set header sidecar locators over [`crate::deployment_identity`] and [`crate::merkle_commitment`].
//!   - `DiscoverySourceId` (`Local`, `Dht`, `Pex`, `Tracker`, `SeederMap`, spellings `"local"`, `"dht"`, `"pex"`, `"tracker"`, `"seeder_map"`, wire codes `1_u8..=5_u8`) tagging non-authoritative concurrent Layer-2 peer-discovery sources (`SW-02@v2`), where `SeederMap` resolves dynamic Layer-2 seeder commitments (`BS16`) outside locators rather than embedding volatile Layer-1 `ip:port` endpoints (`BX09`) or static seeder snapshots (`BX12`).
//!   - `CandidatePeerPolicy` (`ObservedUnfiltered`, `LocalNetworkAdmitted`, `GlobalUnicastAdmitted`, spellings `"observed_unfiltered"`, `"local_network_admitted"`, `"global_unicast_admitted"`, wire codes `1_u8..=3_u8`) enforcing three-way reachability isolation across raw untrusted discovery observations (`ObservedUnfiltered`, preserving wire-decoded candidates for downstream `discovery-port` audit and scoring without aborting batch decodes), private/LAN/loopback-permissive local or test swarm dialing (`LocalNetworkAdmitted`, blocking IANA bogons while admitting `Loopback`, `PrivateOrLan`, and `GlobalUnicast`), and public-WAN swarm dialing (`GlobalUnicastAdmitted`, restricting dial targets strictly to `GlobalUnicast` IPs and non-local multi-label DNS relay authorities to prevent SSRF, link-local, and RFC1918 amplification).
//!   - `CandidatePeerEndpointKind` (`Ipv4`, `Ipv6`, `OverlayRelay`, spellings `"ipv4"`, `"ipv6"`, `"overlay_relay"`, wire codes `1_u8..=3_u8`) and `PeerIpReachability` (`GlobalUnicast`, `PrivateOrLan`, `Loopback`, `Bogon`, spellings `"global_unicast"`, `"private_or_lan"`, `"loopback"`, `"bogon"`, wire codes `1_u8..=4_u8`).
//!   - Public named two-arm admission return aliases (`Result<<Identifier>, SwarmLocatorsError>`): `SwarmLocatorDomainAdmissionReturn`, `SwarmLocatorEncodingVersionAdmissionReturn`, `SwarmCodecKindAdmissionReturn`, `SwarmLocatorKindAdmissionReturn`, `SwarmLocatorScopeAdmissionReturn`, `DiscoverySourceIdAdmissionReturn`, `CandidatePeerPolicyAdmissionReturn`, `CandidatePeerEndpointKindAdmissionReturn`, and `PeerIpReachabilityAdmissionReturn`.
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from plan parameters and declarations with zero runtime payload values:
//!   - `SwarmLocatorForm` (`BitTorrentV1RootOnly { scheme_id, codec_kind }`, `BitTorrentV1DeploymentCiphertext { scheme_id, codec_kind }`, `BitTorrentV1DeploymentSidecar { scheme_id, codec_kind }`, `MerkleStreamRootOnly { scheme_id, codec_kind }`, `MerkleStreamDeploymentCiphertext { scheme_id, codec_kind }`, `MerkleStreamDeploymentSidecar { scheme_id, codec_kind }` over `CommitmentSchemeId` from [`crate::merkle_commitment`] and `SwarmCodecKind`; `ALL` of `24` variants, `const fn locator_kind(self) -> SwarmLocatorKind`, `const fn scope(self) -> SwarmLocatorScope`, `const fn scheme_id(self) -> CommitmentSchemeId`, `const fn codec_kind(self) -> SwarmCodecKind`, and `schema(self) -> SwarmFrameSchemaReturn` sizing the inner `FieldFrameSchema` ceiling via `MAX_SWARM_LOCATOR_ENCODED_BYTES.checked_sub(ENCODING_VERSION_TAG_BYTES)`).
//!   - `CandidatePeerForm` (`ObservedUnfiltered { scheme_id, codec_kind }`, `LocalNetworkAdmitted { scheme_id, codec_kind }`, `GlobalUnicastAdmitted { scheme_id, codec_kind }` over `CommitmentSchemeId` from [`crate::merkle_commitment`] and `SwarmCodecKind`; `ALL` of `12` variants, `const fn policy(self) -> CandidatePeerPolicy`, `const fn scheme_id(self) -> CommitmentSchemeId`, `const fn codec_kind(self) -> SwarmCodecKind`, and `schema(self) -> SwarmFrameSchemaReturn` sizing the inner `FieldFrameSchema` ceiling via `MAX_CANDIDATE_PEER_ENCODED_BYTES.checked_sub(ENCODING_VERSION_TAG_BYTES)`).
//! - Peer-address value objects, reachability classifiers, and deduplication keys (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `Ipv4PeerEndpoint { pub octets: [u8; IPV4_OCTET_LENGTH], pub port: u16 }` (`Copy`) with `const fn reachability(self) -> PeerIpReachability` classifying `127.0.0.0/8` as `Loopback`, `10.0.0.0/8` / `172.16.0.0/12` / `192.168.0.0/16` / `169.254.0.0/16` as `PrivateOrLan`, `0.0.0.0/8` / `100.64.0.0/10` / `192.0.0.0/24` / `192.0.2.0/24` / `192.88.99.0/24` / `198.18.0.0/15` / `198.51.100.0/24` / `203.0.113.0/24` / `224.0.0.0/4` / `240.0.0.0/4` (including `255.255.255.255`) as `Bogon`, and all remaining IPv4 addresses as `GlobalUnicast`.
//!   - `Ipv6PeerEndpoint { pub octets: [u8; IPV6_OCTET_LENGTH], pub port: u16 }` (`Copy`) with `const fn reachability(self) -> PeerIpReachability` classifying `::1` as `Loopback`, `fc00::/7` and `fe80::/10` as `PrivateOrLan`, allocated `2000::/3` outside special-purpose blocks (`2001::/23`, `2001:20::/28`, `2001:db8::/32`, `2002::/16`, `3fff::/20`, `5f00::/16`) as `GlobalUnicast`, and all remaining IPv6 addresses (including `::`, IPv4-compatible `::/96`, IPv4-mapped `::ffff:0:0/96`, IPv4-translated `::ffff:0:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, discard `100::/64`, multicast `ff00::/8`, and unallocated IETF blocks) as `Bogon`.
//!   - `OverlayRelayPeerEndpoint { pub endpoint_id: [u8; OVERLAY_ENDPOINT_ID_BYTES], pub relay_uri: String }` (pairing a `64`-byte `512`-bit `BS16` cryptographic `EndpointId` commitment with a DNS-authority relay URI for dynamic Layer-2 peer resolution without committing volatile Layer-1 `ip:port` sockets `BX09` or static seeder snapshots `BX12`) and closed `CandidatePeerEndpoint` (`Ipv4(Ipv4PeerEndpoint)`, `Ipv6(Ipv6PeerEndpoint)`, `OverlayRelay(OverlayRelayPeerEndpoint)`) with `const fn kind(&self) -> CandidatePeerEndpointKind` and `satisfies_policy(&self, policy: CandidatePeerPolicy) -> CandidatePeerPolicyCheckReturn`, plus `CandidatePeerDeduplicationKey { pub object_root: MerkleRoot, pub endpoint: CandidatePeerEndpoint }` enabling source-independent first-arrival deduplication (`SW-02@v2`).
//! - Typed views and owned boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), each wrapper keeping its closed form descriptor and additive-versioned private canonical encoding (`[SwarmLocatorEncodingVersion::V1.wire_code(), ..codec_frame_bytes]` serialized via `FieldFrameCodec` or `EvmAbiCodec`) private, constructed exclusively via `try_new` and read exclusively via `decode_receipt` (refusing empty buffers with `EmptyCanonicalEncoding` and unrecognized or unsupported leading version bytes with `UnsupportedEncodingVersion { wire_code }` as value refusals ahead of codec frame decoding; `XA-01@v2`):
//!   - `SwarmLocatorProduct`:
//!     - Target and addressing views: `SwarmLocatorView { pub target: SwarmLocatorTargetView, pub addressing: SwarmLocatorPayloadView }`, where `SwarmLocatorTargetView` (`RootOnly { object_root: MerkleRoot }`, `DeploymentCiphertext { deployment_id: DeploymentId, object_root: MerkleRoot }`, `DeploymentSidecar { deployment_id: DeploymentId, parameter_set_digest: ParameterSetDigest, object_root: MerkleRoot }` with `scope` and `object_root`) binds authenticated identities from [`crate::deployment_identity`] and [`crate::merkle_commitment`].
//!     - Payload variants and invariants: magnet- and content-root-sufficient `SwarmLocatorPayloadView` (`BitTorrentV1(BitTorrentV1LocatorView { pub btih: [u8; BTIH_V1_BYTE_LENGTH], pub magnet_uri: String })`, `MerkleStreamNative(MerkleStreamLocatorView { pub relay_hint_uri: Option<String> })` with `locator_kind`; `BS20`, `SW-01@v2`) refuses degenerate all-zero `BTIH` (`AllZeroBtih`, preventing uninitialized buffers or placeholder digests from passing as addressable infohashes), enforces canonical `magnet:?xt=urn:btih:<40-lowercase-hex>` parity, and excludes embedded `x.pe=`, raw Layer-1 `ip:port` peer endpoints (`BX09`), and static seeder snapshots (`BX12`) so content locators remain invariant across peer churn and NAT rebinding.
//!     - Operations: `SwarmLocatorProduct::try_new(params: SwarmLocatorProductConstructorParams) -> SwarmLocatorProductTryNewReturn`, `SwarmLocatorProduct::form(&self) -> SwarmLocatorForm`, and `SwarmLocatorProduct::decode_receipt(&self, params: DecodeSwarmLocatorParams) -> DecodeSwarmLocatorReturn` (`DecodeSwarmLocatorSuccessReturn { pub view: SwarmLocatorView }`).
//!   - `CandidatePeerProduct`:
//!     - Source-tagged view and deduplication: `CandidatePeerView { pub source_id: DiscoverySourceId, pub object_root: MerkleRoot, pub endpoint: CandidatePeerEndpoint }` exposing `deduplication_key(&self) -> CandidatePeerDeduplicationKey` (`SW-02@v2`, `BS16`).
//!     - Policy invariants: enforces `CandidatePeerPolicy` reachability, port-`0` refusal on admitted `Ipv4`/`Ipv6` sockets (`ZeroPeerPort`, because port `0` is an OS wildcard bind sentinel rather than a dialable remote peer socket) paired with mandatory `0_u16` wire-port sentinel on `OverlayRelay` frames (`NonZeroOverlayRelayPort`, eliminating redundant or conflicting out-of-URI port state because `OverlayRelay` carries any optional port inside `relay_uri`), non-zero `64`-byte `OverlayRelay` `endpoint_id` (`AllZeroOverlayEndpointId`, preventing uninitialized buffers from aliasing a live `BS16` overlay endpoint commitment), and relay URI invariants identically on encode and receipt decode.
//!     - Operations: `CandidatePeerProduct::try_new(params: CandidatePeerProductConstructorParams) -> CandidatePeerProductTryNewReturn`, `CandidatePeerProduct::form(&self) -> CandidatePeerForm`, and `CandidatePeerProduct::decode_receipt(&self, params: DecodeCandidatePeerParams) -> DecodeCandidatePeerReturn` (`DecodeCandidatePeerSuccessReturn { pub view: CandidatePeerView }`).
//! - Uniquely owned thread-safe error `SwarmLocatorsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw payload bytes, delegating `std::error::Error::source` to `Some(inner)` on `CanonicalCodec`, `DeploymentIdentity`, and `MerkleCommitment` and returning `None` on all variants originating in `swarm_locators`):
//!   - Inner dependency, versioned-encoding, and identifier refusals: `CanonicalCodec(CanonicalCodecError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)` (each surfaced unchanged via `std::error::Error::source`), `EmptyCanonicalEncoding`, `UnsupportedEncodingVersion { wire_code: u8 }`, `UnknownIdentifierName { domain: SwarmLocatorDomain, unrecognized_name: String }`, and `UnknownWireCode { domain: SwarmLocatorDomain, wire_code: u8 }`.
//!   - Locator form, framing, and URI refusals: `LocatorFormMismatch { expected_form: SwarmLocatorForm, actual_form: SwarmLocatorForm }`, `LocatorViewDoesNotMatchForm`, `EncodedHeaderTagMismatch`, `NonCanonicalReencoding`, `AllZeroBtih`, `InvalidMagnetUri { byte_length: usize }`, `MagnetBtihMismatch`, `ForbiddenPeerEndpointInLocator`, `NonCanonicalEmptyRelayHint { actual_bytes: usize }`, and `InvalidRelayHintUri { byte_length: usize }`.
//!   - Candidate-peer form, port, reachability, and overlay-endpoint refusals: `CandidatePeerFormMismatch { expected_form: CandidatePeerForm, actual_form: CandidatePeerForm }`, `CandidatePeerSchemeMismatch { expected_scheme_id: CommitmentSchemeId, actual_scheme_id: CommitmentSchemeId }`, `ZeroPeerPort`, `DisallowedPeerIpReachability { policy: CandidatePeerPolicy, actual_reachability: PeerIpReachability }`, `NonZeroOverlayRelayPort { actual_port: u16 }`, `InvalidEndpointPayloadLength { endpoint_kind: CandidatePeerEndpointKind, actual_bytes: usize }`, `AllZeroOverlayEndpointId`, and `InvalidOverlayRelayUri { byte_length: usize }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every owned struct (`Ipv4PeerEndpoint`, `Ipv6PeerEndpoint`, `OverlayRelayPeerEndpoint`, `CandidatePeerDeduplicationKey`, `BitTorrentV1LocatorView` via `build_bit_torrent_v1_locator_view`, `MerkleStreamLocatorView`, `SwarmLocatorView`, `SwarmLocatorProductConstructorParams`, `DecodeSwarmLocatorParams`, `DecodeSwarmLocatorSuccessReturn`, `CandidatePeerView`, `CandidatePeerProductConstructorParams`, `DecodeCandidatePeerParams`, `DecodeCandidatePeerSuccessReturn`, `SwarmFormSampleParams`) plus `build_swarm_locator_product` and `build_candidate_peer_product`.
//!   - Multi-sample deterministic seeded `proptest` form builders and sample-batch emitters (`arb_swarm_locator_product_for_form`, `arb_swarm_locator_product`, `build_swarm_locator_form_samples`, `arb_candidate_peer_product_for_form`, `arb_candidate_peer_product`, `build_candidate_peer_form_samples`) covering all `24` `SwarmLocatorForm::ALL` variants and all `12` `CandidatePeerForm::ALL` variants across boundary extremes and seeded interior ranges with `SwarmLocatorEncodingVersion::V1` framing.
//!   - Shrinking malformed-encoding `proptest` generators (`arb_malformed_swarm_locator_product_for_form`, `arb_malformed_swarm_locator_product`, `arb_malformed_candidate_peer_product_for_form`, `arb_malformed_candidate_peer_product`) composing empty canonical byte encodings, unsupported `SwarmLocatorEncodingVersion` wire codes (`0_u8` and `2_u8..=u8::MAX`), `V1`-prefixed `arb_malformed_frame_bytes` ([`canonical_codec::field_frame`]) and `arb_malformed_evm_abi_bytes` ([`canonical_codec::evm_abi`]) wire corruptions, and `V1`-prefixed domain-level header-tag, zero-identity/root/BTIH, magnet-hex, `x.pe=`/raw-IP, empty-hint, port-zero, bogon/private/loopback/IPv4-mapped-IPv6, and overlay-endpoint mutations wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_swarm_locators_form_conformance(deps: &SwarmLocatorsConformanceDeps, params: SwarmLocatorsConformanceParams, payload: SwarmLocatorsConformancePayload) -> SwarmLocatorsConformanceReturn` (`SwarmLocatorsConformanceFn`, `mock_run_swarm_locators_form_conformance`):
//!     - Persisted regression replay via `SwarmLocatorsRegressionCase` carrying closed regression subject `SwarmLocatorsConformanceCaseSubject` (`SwarmLocator { accepted_form, product }`, `CandidatePeer { accepted_form, product }`) and `FileFailurePersistence::SourceParallel("proptest-regressions")` replayed ahead of new seeded cases.
//!     - Closed check identifier `SwarmLocatorsConformanceCheck` (`ValidRoundTrip`, `DeterministicReencode`, `EmptyEncodingRefused`, `UnsupportedVersionRefused`, `MalformedRejected`; exposing `ALL` and canonical lowercase snake-case `name` spellings `"valid_round_trip"`, `"deterministic_reencode"`, `"empty_encoding_refused"`, `"unsupported_version_refused"`, and `"malformed_rejected"` with zero shared prefix or suffix across variants), `SwarmLocatorsConformanceSuccessReturn`, `SwarmLocatorsConformanceError`, and `<Type>Overrides` plus `build_<type>` builders for all conformance structs.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/swarm_locators.rs` in `packages/protocol-products/fuzz` (`SW-01@v2`, `SW-02@v2`, `XA-01@v2`, `BS20`):
//!   - Untrusted receipt decoders and boundary admissions exercised through the public and `test-support` surface alone: `SwarmLocatorProduct::decode_receipt`, `CandidatePeerProduct::decode_receipt`, and all closed identifier `try_from_name` and `try_from_wire_code` admissions (`SwarmLocatorDomain`, `SwarmLocatorEncodingVersion`, `SwarmCodecKind`, `SwarmLocatorKind`, `SwarmLocatorScope`, `DiscoverySourceId`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`).
//!   - Seeding and regression replay: seeded from `arb_malformed_swarm_locator_product_for_form`, `arb_malformed_swarm_locator_product`, `arb_malformed_candidate_peer_product_for_form`, and `arb_malformed_candidate_peer_product`, with reduced failing inputs persisted as `SwarmLocatorsRegressionCase` fixtures replayed by the unit tests.
//!
//! Branches (`SwarmLocatorDomain::name`, `SwarmLocatorEncodingVersion::name`, `SwarmCodecKind::name`, `SwarmLocatorKind::name`, `SwarmLocatorScope::name`, `DiscoverySourceId::name`, `CandidatePeerPolicy::name`, `CandidatePeerEndpointKind::name`, `PeerIpReachability::name`):
//! - `BRANCH-IDENTIFIER-SPELLING@v2`: Condition: any closed variant of an owned identifier enum (including `SwarmLocatorEncodingVersion` and `SwarmLocatorDomain::EncodingVersion`) is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its unique static lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical static spelling.
//!
//! Branches (`try_from_name` and `TryFrom<&str>` on `SwarmLocatorDomain`, `SwarmLocatorEncodingVersion`, `SwarmCodecKind`, `SwarmLocatorKind`, `SwarmLocatorScope`, `DiscoverySourceId`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`):
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2`: Condition: boundary `name` equals one of the closed spellings in the target identifier's `ALL` slice.
//!   Decision: total spelling comparison across `ALL` matches the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without a match.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(SwarmLocatorsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`wire_code`, `try_from_wire_code`, and `TryFrom<u8>` on `SwarmLocatorDomain`, `SwarmLocatorEncodingVersion`, `SwarmCodecKind`, `SwarmLocatorKind`, `SwarmLocatorScope`, `DiscoverySourceId`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`):
//! - `BRANCH-IDENTIFIER-WIRE-CODE@v2`: Condition: any closed variant of an owned identifier enum (including `SwarmLocatorEncodingVersion::V1` and the nine `SwarmLocatorDomain` variants `1_u8..=9_u8`) is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` wire code (`0_u8` reserved so zero-filled bytes never alias a valid closed variant).
//!   Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code comparison across `ALL` selects the owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2`: Condition: boundary `wire_code` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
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
//!   Decision: admits raw discovery-observed socket and syntactically bounded overlay endpoints so downstream `discovery-port` peer-admission stages audit and filter malicious or bogon candidates while refusing out-of-bounds `OverlayRelay` string widths.
//!   Dependency: `CandidatePeerEndpoint::kind`.
//!   Outcome: returns `Ok(self.kind())` or `Err(SwarmLocatorsError::InvalidOverlayRelayUri { byte_length })`.
//! - `BRANCH-ENDPOINT-POLICY-SOCKET-ZERO-PORT-REFUSED`: Condition: `policy` is `LocalNetworkAdmitted` or `GlobalUnicastAdmitted` and `self` is `Ipv4` or `Ipv6` with `port == 0`.
//!   Decision: refuses unusable zero TCP/UDP/QUIC socket port (an OS wildcard bind sentinel rather than a dialable remote peer port) before reachability admission.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::ZeroPeerPort)`.
//! - `BRANCH-ENDPOINT-POLICY-DISALLOWED-IP-REACHABILITY`: Condition: `policy` is `LocalNetworkAdmitted` (admitting `GlobalUnicast`, `PrivateOrLan`, `Loopback`) or `GlobalUnicastAdmitted` (admitting `GlobalUnicast` alone), `self` is `Ipv4` or `Ipv6` with `port >= 1`, and `actual_reachability` is outside the policy's admitted set.
//!   Decision: enforces IANA bogon and WAN/LAN scope separation via `Ipv4PeerEndpoint::reachability` or `Ipv6PeerEndpoint::reachability`.
//!   Dependency: `Ipv4PeerEndpoint::reachability`, `Ipv6PeerEndpoint::reachability`.
//!   Outcome: returns `Err(SwarmLocatorsError::DisallowedPeerIpReachability { policy, actual_reachability })`.
//! - `BRANCH-ENDPOINT-POLICY-OVERLAY-ALL-ZERO-ID-REFUSED`: Condition: `policy` is `LocalNetworkAdmitted` or `GlobalUnicastAdmitted` and `self` is `OverlayRelay` with `endpoint_id == [0_u8; OVERLAY_ENDPOINT_ID_BYTES]`.
//!   Decision: refuses uninitialized all-zero `64`-byte `512`-bit `BS16` overlay endpoint commitment under admitted policies.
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
//! - `BRANCH-SWARM-LOCATOR-FORM-SCHEMA@v2`: Condition: any closed `SwarmLocatorForm` variant is queried via `schema(self)`.
//!   Decision: computes checked inner frame byte ceiling `MAX_SWARM_LOCATOR_ENCODED_BYTES.checked_sub(ENCODING_VERSION_TAG_BYTES)` (`4_095`, reserving `ENCODING_VERSION_TAG_BYTES` for the leading `SwarmLocatorEncodingVersion` wire byte within `MAX_SWARM_LOCATOR_ENCODED_BYTES`) and builds the exact validated `FieldFrameSchema` comprising `[Uint8, Uint8, Uint8]` header tags followed by `[Bytes64]` (`RootOnly`), `[Bytes64, Bytes64]` (`DeploymentCiphertext`), or `[Bytes64, Bytes64, Bytes64]` (`DeploymentSidecar`), and `[Bytes20, Bytes(MIN_MAGNET_URI_BYTES..=MAX_MAGNET_URI_BYTES)]` (`BitTorrentV1`) or `[Bool, Bytes(0..=MAX_RELAY_HINT_URI_BYTES)]` (`MerkleStreamNative`).
//!   Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`].
//!   Outcome: returns `Ok(FieldFrameSchema)` (or `Err(SwarmLocatorsError::CanonicalCodec(error))` if checked ceiling subtraction underflows or `FieldFrameSchema::try_new` refuses).
//! - `BRANCH-CANDIDATE-PEER-FORM-SCHEMA@v2`: Condition: any closed `CandidatePeerForm` variant is queried via `schema(self)`.
//!   Decision: computes checked inner frame byte ceiling `MAX_CANDIDATE_PEER_ENCODED_BYTES.checked_sub(ENCODING_VERSION_TAG_BYTES)` (`2_047`, reserving `ENCODING_VERSION_TAG_BYTES` for the leading `SwarmLocatorEncodingVersion` wire byte within `MAX_CANDIDATE_PEER_ENCODED_BYTES`) and builds the validated `FieldFrameSchema` with descriptors `[Uint8, Uint8, Uint8, Bytes64, Uint8, Uint16, Bytes(MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES..=MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES)]`.
//!   Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`].
//!   Outcome: returns `Ok(FieldFrameSchema)` (or `Err(SwarmLocatorsError::CanonicalCodec(error))` if checked ceiling subtraction underflows or `FieldFrameSchema::try_new` refuses).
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
//!   Decision: refuses degenerate all-zero `20`-byte SHA-1 BitTorrent v1 infohash (preventing uninitialized buffers or placeholder digests from passing as addressable swarm infohashes) ahead of magnet inspection.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::AllZeroBtih)`.
//! - `BRANCH-LOCATOR-ENCODE-INVALID-MAGNET-OR-BTIH-MISMATCH`: Condition: `params.view.addressing` is `BitTorrentV1` with non-zero `btih`, and `magnet_uri` violates `MIN_MAGNET_URI_BYTES..=MAX_MAGNET_URI_BYTES`, printable non-whitespace ASCII (`0x21..=0x7E`, zero `#` fragments), exact `"magnet:?xt=urn:btih:"` prefix plus `40` lowercase hexadecimal characters, `&<key>=<value>` query parameter syntax (`key` in `[a-zA-Z0-9._-]+`, non-empty `value`), or byte-for-byte equality between the `40`-hex `xt` digest and `btih`.
//!   Decision: rejects non-canonical magnet syntax with `InvalidMagnetUri` and mismatched `xt=urn:btih:` hex digest with `MagnetBtihMismatch`.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::InvalidMagnetUri { byte_length: magnet_uri.len() })` or `Err(SwarmLocatorsError::MagnetBtihMismatch)`.
//! - `BRANCH-LOCATOR-ENCODE-FORBIDDEN-PEER-ENDPOINT`: Condition: `BitTorrentV1` `magnet_uri` contains an `x.pe` query key (ASCII case-insensitive) or a `<scheme>://<authority>` query value whose host is a raw IPv4 or bracketed IPv6 literal, or `MerkleStreamNative` `Some(relay_hint_uri)` carries a `<scheme>://<authority>` host that is a raw IPv4 or bracketed IPv6 literal.
//!   Decision: refuses volatile Layer-1 `ip:port` peer endpoints (`BX09`) and static seeder snapshots (`BX12`) embedded inside magnet-sufficient transport-independent swarm locators (`BS20`, `SW-01@v2`, `SW-02@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::ForbiddenPeerEndpointInLocator)`.
//! - `BRANCH-LOCATOR-ENCODE-INVALID-RELAY-HINT`: Condition: `params.view.addressing` is `MerkleStreamNative` with `Some(relay_hint_uri)` violating `MIN_RELAY_HINT_URI_BYTES..=MAX_RELAY_HINT_URI_BYTES`, printable non-whitespace ASCII (`0x21..=0x7E`, zero `#` fragments), lowercase `https://` / `quic://` / `iroh://` scheme, non-empty DNS hostname authority (`[a-z0-9.-]` containing at least one alphabetic character), or optional `:port` in `1..=65535` without leading zero.
//!   Decision: refuses malformed trackerless relay hint URI ahead of frame serialization.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::InvalidRelayHintUri { byte_length: relay_hint_uri.len() })`.
//! - `BRANCH-LOCATOR-ENCODE-SUCCESS@v2`: Condition: `params.view` matches `params.form` and passes all identity, `MerkleRoot`, BTIH/magnet, and relay-hint checks.
//!   Decision: constructs the schema-matched `FieldFrame` (`[Uint8(locator_kind), Uint8(scope), Uint8(scheme_id), ...target Bytes64 slots..., ...addressing slots...]`), serializes `frame_bytes` via `FieldFrameCodec` ([`canonical_codec::field_frame`]) or `EvmAbiCodec` ([`canonical_codec::evm_abi`]) per `params.form.codec_kind()`, sizes the versioned buffer via `ENCODING_VERSION_TAG_BYTES.checked_add(frame_bytes.len())` within `MAX_SWARM_LOCATOR_ENCODED_BYTES`, prepends `SwarmLocatorEncodingVersion::V1.wire_code()` (`1_u8`) ahead of `frame_bytes`, and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `SwarmLocatorForm::schema`, `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame`, `SwarmLocatorEncodingVersion::wire_code`.
//!   Outcome: returns `Ok(SwarmLocatorProduct)` (or `Err(SwarmLocatorsError::CanonicalCodec(error))` if `checked_add` capacity sizing overflows or codec framing refuses).
//! - `BRANCH-LOCATOR-DECODE-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: refuses wrapper whose form descriptor does not equal `params.accepted_form` before byte decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::LocatorFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-LOCATOR-DECODE-EMPTY-ENCODING`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes.is_empty()`.
//!   Decision: refuses `0`-byte canonical encoding lacking the leading `SwarmLocatorEncodingVersion` wire byte as a value refusal ahead of codec frame decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::EmptyCanonicalEncoding)`.
//! - `BRANCH-LOCATOR-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form == params.accepted_form`, `!self.canonical_bytes.is_empty()`, and `SwarmLocatorEncodingVersion::try_from_wire_code(self.canonical_bytes[0])` fails (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: refuses unrecognized or unsupported leading encoding-version wire byte as a value refusal ahead of codec frame decoding.
//!   Dependency: `SwarmLocatorEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(SwarmLocatorsError::UnsupportedEncodingVersion { wire_code: self.canonical_bytes[0] })`.
//! - `BRANCH-LOCATOR-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes[0]` admits `SwarmLocatorEncodingVersion::V1` (`1_u8`), and `&self.canonical_bytes[ENCODING_VERSION_TAG_BYTES..]` fails `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()`.
//!   Decision: propagates the underlying `CanonicalCodecError` intact.
//!   Dependency: `SwarmLocatorEncodingVersion::try_from_wire_code`, `SwarmLocatorForm::schema`, `ICanonicalWordCodec::decode_frame`.
//!   Outcome: returns `Err(SwarmLocatorsError::CanonicalCodec(error))`.
//! - `BRANCH-LOCATOR-DECODE-HEADER-IDENTITY-OR-DOMAIN-REFUSAL@v2`:
//!   Condition: `self.canonical_bytes[0]` admits `SwarmLocatorEncodingVersion::V1`, `&self.canonical_bytes[ENCODING_VERSION_TAG_BYTES..]` decodes as a `FieldFrame`, and an owned `SwarmLocatorDomain` header wire code (`locator_kind` or `scope`) is unrecognized (`SwarmLocatorsError::UnknownWireCode`), an unrecognized `scheme_id` wire code fails `CommitmentSchemeId::try_from_wire_code` (`SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { .. })` propagated unchanged), any header tag disagrees with `params.accepted_form` (`EncodedHeaderTagMismatch`), `DeploymentId::try_new` or `ParameterSetDigest::try_new` rejects an all-zero `bytes64` slot (`DeploymentIdentity`), or `MerkleRoot::try_new` rejects an all-zero or non-canonically padded root (`MerkleCommitment`).
//!   Also triggers when `BitTorrentV1` fails `AllZeroBtih` / `InvalidMagnetUri` / `MagnetBtihMismatch` / `ForbiddenPeerEndpointInLocator`, `MerkleStreamNative` carries `Bool(false)` with non-empty hint bytes (`NonCanonicalEmptyRelayHint`) or `Bool(true)` failing `InvalidRelayHintUri` / `ForbiddenPeerEndpointInLocator`, or canonical `SwarmLocatorEncodingVersion::V1`-prefixed re-encoding differs from `self.canonical_bytes` (`NonCanonicalReencoding`).
//!   Decision: validates owned `SwarmLocatorDomain` header wire codes (`SwarmLocatorsError::UnknownWireCode`), delegates `scheme_id` wire-code admission to `CommitmentSchemeId::try_from_wire_code` propagating `SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { .. })` unchanged, and enforces header-tag agreement, [`crate::deployment_identity`] wrappers, [`crate::merkle_commitment`] `MerkleRoot`, UTF-8 and URI/BTIH domain invariants, and canonical `V1`-prefixed re-encoding byte equality.
//!   Dependency: `SwarmLocatorEncodingVersion::try_from_wire_code`, `ICanonicalWordCodec::decode_frame`, `SwarmLocatorKind::try_from_wire_code`, `SwarmLocatorScope::try_from_wire_code`, `CommitmentSchemeId::try_from_wire_code`, `DeploymentId::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new`, `ICanonicalWordCodec::encode_frame`, `SwarmLocatorEncodingVersion::wire_code`.
//!   Outcome: returns `Err(SwarmLocatorsError)` naming the specific violated invariant.
//! - `BRANCH-LOCATOR-DECODE-SUCCESS@v2`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes` carries `SwarmLocatorEncodingVersion::V1`, `&self.canonical_bytes[ENCODING_VERSION_TAG_BYTES..]` decodes cleanly with matching header tags, valid target identities and `MerkleRoot`, and valid `BitTorrentV1` or `MerkleStreamNative` addressing, and canonical `V1`-prefixed re-encoding equals `self.canonical_bytes`.
//!   Decision: projects the validated fields into `SwarmLocatorView` exposing solely the properties `params.accepted_form` declares.
//!   Dependency: `SwarmLocatorEncodingVersion::try_from_wire_code`, `ICanonicalWordCodec::decode_frame`, `DeploymentId::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new`, `ICanonicalWordCodec::encode_frame`, `SwarmLocatorEncodingVersion::wire_code`.
//!   Outcome: returns `Ok(DecodeSwarmLocatorSuccessReturn { view })`.
//!
//! Branches (`CandidatePeerView::deduplication_key`):
//! - `BRANCH-CANDIDATE-PEER-DEDUPLICATION-KEY`: Condition: `CandidatePeerView::deduplication_key(&self)` is called on a decoded or constructed `CandidatePeerView`.
//!   Decision: pairs `(self.object_root, self.endpoint.clone())` while omitting `self.source_id` so concurrent non-authoritative Layer-2 discovery union (`SW-02@v2`, `BS16`) deduplicates identical object-bound endpoints in first-arrival order.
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
//! - `BRANCH-CANDIDATE-PEER-ENCODE-SUCCESS@v2`: Condition: `params.view.object_root.scheme_id() == params.form.scheme_id()` and `params.view.endpoint.satisfies_policy(params.form.policy())` succeeds.
//!   Decision: encodes `[Uint8(policy.wire_code()), Uint8(scheme_id.wire_code()), Uint8(source_id.wire_code()), Bytes64(object_root.to_bytes()), Uint8(endpoint.kind().wire_code()), Uint16(port_or_zero), Bytes(endpoint_payload)]` (`4` octets for `Ipv4`, `16` octets for `Ipv6`, or `64`-byte `endpoint_id` concatenated with UTF-8 `relay_uri` bytes via `OVERLAY_ENDPOINT_ID_BYTES.checked_add(relay_uri.len())` capacity sizing and `0_u16` port sentinel for `OverlayRelay` eliminating redundant out-of-URI port state) into `frame_bytes` via `FieldFrameCodec` ([`canonical_codec::field_frame`]) or `EvmAbiCodec` ([`canonical_codec::evm_abi`]) per `params.form.codec_kind()`, sizes the versioned buffer via `ENCODING_VERSION_TAG_BYTES.checked_add(frame_bytes.len())` within `MAX_CANDIDATE_PEER_ENCODED_BYTES`, prepends `SwarmLocatorEncodingVersion::V1.wire_code()` (`1_u8`) ahead of `frame_bytes`, and stores `(params.form, canonical_bytes)` privately (`form(&self)` returning `self.form`).
//!   Dependency: `CandidatePeerEndpoint::satisfies_policy`, `CandidatePeerForm::schema`, `FieldFrame::try_new`, `ICanonicalWordCodec::encode_frame`, `SwarmLocatorEncodingVersion::wire_code`.
//!   Outcome: returns `Ok(CandidatePeerProduct)` (or `Err(SwarmLocatorsError::CanonicalCodec(error))` if `checked_add` capacity sizing overflows or codec framing refuses).
//! - `BRANCH-CANDIDATE-PEER-DECODE-FORM-MISMATCH`: Condition: `self.form != params.accepted_form`.
//!   Decision: refuses wrapper whose form descriptor does not equal `params.accepted_form` before byte decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::CandidatePeerFormMismatch { expected_form: params.accepted_form, actual_form: self.form })`.
//! - `BRANCH-CANDIDATE-PEER-DECODE-EMPTY-ENCODING`: Condition: `self.form == params.accepted_form` and `self.canonical_bytes.is_empty()`.
//!   Decision: refuses `0`-byte canonical encoding lacking the leading `SwarmLocatorEncodingVersion` wire byte as a value refusal ahead of codec frame decoding.
//!   Dependency: none.
//!   Outcome: returns `Err(SwarmLocatorsError::EmptyCanonicalEncoding)`.
//! - `BRANCH-CANDIDATE-PEER-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form == params.accepted_form`, `!self.canonical_bytes.is_empty()`, and `SwarmLocatorEncodingVersion::try_from_wire_code(self.canonical_bytes[0])` fails (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: refuses unrecognized or unsupported leading encoding-version wire byte as a value refusal ahead of codec frame decoding.
//!   Dependency: `SwarmLocatorEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(SwarmLocatorsError::UnsupportedEncodingVersion { wire_code: self.canonical_bytes[0] })`.
//! - `BRANCH-CANDIDATE-PEER-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes[0]` admits `SwarmLocatorEncodingVersion::V1` (`1_u8`), and `&self.canonical_bytes[ENCODING_VERSION_TAG_BYTES..]` fails `FieldFrameCodec::decode_frame` or `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()`.
//!   Decision: propagates the underlying `CanonicalCodecError` intact.
//!   Dependency: `SwarmLocatorEncodingVersion::try_from_wire_code`, `CandidatePeerForm::schema`, `ICanonicalWordCodec::decode_frame`.
//!   Outcome: returns `Err(SwarmLocatorsError::CanonicalCodec(error))`.
//! - `BRANCH-CANDIDATE-PEER-DECODE-HEADER-ENDPOINT-OR-POLICY-REFUSAL@v2`:
//!   Condition: `self.canonical_bytes[0]` admits `SwarmLocatorEncodingVersion::V1`, `&self.canonical_bytes[ENCODING_VERSION_TAG_BYTES..]` decodes as a `FieldFrame`, and an owned `SwarmLocatorDomain` wire code (`policy`, `source_id`, or `endpoint_kind`) is unrecognized (`SwarmLocatorsError::UnknownWireCode`), an unrecognized `scheme_id` wire code fails `CommitmentSchemeId::try_from_wire_code` (`SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { .. })` propagated unchanged), `policy` or `scheme_id` wire code disagrees with `params.accepted_form` (`EncodedHeaderTagMismatch`), `MerkleRoot::try_new` rejects `object_root` (`MerkleCommitment`), or `OverlayRelay` carries a non-zero `Uint16` port (`NonZeroOverlayRelayPort`, refusing redundant out-of-URI port state).
//!   Also triggers when endpoint payload byte length disagrees with `endpoint_kind` (`!= IPV4_OCTET_LENGTH` (`4`) for `Ipv4`, `!= IPV6_OCTET_LENGTH` (`16`) for `Ipv6`, or checked `OVERLAY_ENDPOINT_ID_BYTES.checked_add(MIN_RELAY_HINT_URI_BYTES)` / `OVERLAY_ENDPOINT_ID_BYTES.checked_add(MAX_RELAY_HINT_URI_BYTES)` overflows or `actual_bytes` lies outside that checked inclusive range `74..=1_088` for `OverlayRelay`, yielding `InvalidEndpointPayloadLength`), `OverlayRelay` URI tail bytes are invalid UTF-8 (`InvalidOverlayRelayUri`), `endpoint.satisfies_policy(params.accepted_form.policy())` refuses, or canonical `SwarmLocatorEncodingVersion::V1`-prefixed re-encoding differs from `self.canonical_bytes` (`NonCanonicalReencoding`).
//!   Decision: validates owned `SwarmLocatorDomain` wire codes (`SwarmLocatorsError::UnknownWireCode`), delegates `scheme_id` wire-code admission to `CommitmentSchemeId::try_from_wire_code` propagating `SwarmLocatorsError::MerkleCommitment(MerkleCommitmentError::UnknownCommitmentSchemeWireCode { .. })` unchanged, and enforces header-tag agreement, `MerkleRoot::try_new`, checked endpoint-kind byte-width bounds (`OVERLAY_ENDPOINT_ID_BYTES.checked_add(MIN_RELAY_HINT_URI_BYTES)` and `OVERLAY_ENDPOINT_ID_BYTES.checked_add(MAX_RELAY_HINT_URI_BYTES)`), `0_u16` `OverlayRelay` port-sentinel enforcement, UTF-8 validity, `CandidatePeerEndpoint::satisfies_policy`, and canonical `V1`-prefixed re-encoding byte equality.
//!   Dependency: `SwarmLocatorEncodingVersion::try_from_wire_code`, `ICanonicalWordCodec::decode_frame`, `CandidatePeerPolicy::try_from_wire_code`, `CommitmentSchemeId::try_from_wire_code`, `DiscoverySourceId::try_from_wire_code`, `CandidatePeerEndpointKind::try_from_wire_code`, `MerkleRoot::try_new`, `CandidatePeerEndpoint::satisfies_policy`, `ICanonicalWordCodec::encode_frame`, `SwarmLocatorEncodingVersion::wire_code`.
//!   Outcome: returns `Err(SwarmLocatorsError)` naming the specific violated invariant.
//! - `BRANCH-CANDIDATE-PEER-DECODE-SUCCESS@v2`: Condition: `self.form == params.accepted_form`, `self.canonical_bytes` carries `SwarmLocatorEncodingVersion::V1`, `&self.canonical_bytes[ENCODING_VERSION_TAG_BYTES..]` decodes cleanly with matching header tags, valid `DiscoverySourceId` and `MerkleRoot`, valid `CandidatePeerEndpoint` satisfying `params.accepted_form.policy()`, and canonical `V1`-prefixed re-encoding equal to `self.canonical_bytes`.
//!   Decision: constructs `CandidatePeerView { source_id, object_root, endpoint }` for `params.accepted_form`.
//!   Dependency: `SwarmLocatorEncodingVersion::try_from_wire_code`, `ICanonicalWordCodec::decode_frame`, `MerkleRoot::try_new`, `CandidatePeerEndpoint::satisfies_policy`, `ICanonicalWordCodec::encode_frame`, `SwarmLocatorEncodingVersion::wire_code`.
//!   Outcome: returns `Ok(DecodeCandidatePeerSuccessReturn { view })`.
//!
//! Branches (`SwarmLocatorsError::fmt` for `std::fmt::Display` and `SwarmLocatorsError::source` for `std::error::Error`):
//! - `BRANCH-ERROR-DISPLAY-DIAGNOSTIC@v2`: Condition: any `SwarmLocatorsError` variant (including `EmptyCanonicalEncoding` and `UnsupportedEncodingVersion { wire_code }`) is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`<Identifier>::name`, `CommitmentSchemeId::name`), wire codes, encoding-version bytes, ports, byte lengths, or inner `CanonicalCodecError`, `DeploymentIdentityError`, and `MerkleCommitmentError` messages with zero raw untrusted payload bytes.
//!   Dependency: `<Identifier>::name`, `CommitmentSchemeId::name`, `CanonicalCodecError::fmt`, `DeploymentIdentityError::fmt`, `MerkleCommitmentError::fmt`.
//!   Outcome: writes a diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `SwarmLocatorsError::CanonicalCodec(inner)`, `SwarmLocatorsError::DeploymentIdentity(inner)`, or `SwarmLocatorsError::MerkleCommitment(inner)`.
//!   Decision: exhaustive `match` surfaces the carried callee error reference unchanged as `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any versioned-encoding, identifier, locator, reachability, or candidate-peer `SwarmLocatorsError` variant originating directly in `swarm_locators`.
//!   Decision: exhaustive `match` identifies zero underlying callee error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` product form builders, shrinking malformed-encoding generators, and `run_swarm_locators_form_conformance`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS@v2`: Condition: caller requests `proptest` strategies or deterministic seeded sample batches across any variant in `SwarmLocatorForm::ALL` (`24` forms) or `CandidatePeerForm::ALL` (`12` forms).
//!   Decision: generates valid `SwarmLocatorEncodingVersion::V1`-prefixed product instances encoded exclusively through `SwarmLocatorProduct::try_new` and `CandidatePeerProduct::try_new`, covering boundary extremes (`60`-byte minimal and `MAX_MAGNET_URI_BYTES` magnet URIs, `None` and `MIN_RELAY_HINT_URI_BYTES`/`MAX_RELAY_HINT_URI_BYTES` relay hints, all `DiscoverySourceId` tags, port `0` and bogons under `ObservedUnfiltered`, ports `1` and `65_535`, LAN/loopback/global IPv4 and IPv6 boundaries under `LocalNetworkAdmitted`, global unicast IPv4 and `2000::/3` IPv6 boundaries under `GlobalUnicastAdmitted`, and `OverlayRelay` extremes across `CtMerkle512_4kV1`/`Blake3Bao1k` and `FieldFrame`/`EvmAbi`) plus seeded interior samples.
//!   Dependency: `SwarmLocatorProduct::try_new`, `CandidatePeerProduct::try_new`.
//!   Outcome: returns `BoxedStrategy` or `Vec` of valid product instances that pass `decode_receipt`.
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2`: Condition: caller requests shrinking malformed-encoding `proptest` strategies under any valid `SwarmLocatorForm` or `CandidatePeerForm` descriptor.
//!   Decision: composes empty canonical byte encodings, unsupported `SwarmLocatorEncodingVersion` wire codes (`0_u8` and `2_u8..=u8::MAX`), `V1`-prefixed `arb_malformed_frame_bytes` ([`canonical_codec::field_frame`]) and `arb_malformed_evm_abi_bytes` ([`canonical_codec::evm_abi`]) wire corruptions, and `V1`-prefixed domain-level mutations (wrong or unknown header wire codes, all-zero `DeploymentId`/`ParameterSetDigest`/`MerkleRoot`/`btih`, non-canonical `Blake3Bao1k` root right-padding, uppercase/truncated/mismatched magnet hex, `x.pe=` or raw IPv4/IPv6 host literals inside locators, non-empty bytes under `Bool(false)` relay hints, port `0` or bogon/private/loopback/IPv4-mapped-IPv6 endpoints under admitted `CandidatePeerForm`s, non-zero port on `OverlayRelay`, wrong endpoint byte widths, all-zero `OverlayRelay` `endpoint_id`, and malformed `OverlayRelay` URIs) wrapped under the target valid form descriptor.
//!   Dependency: `arb_malformed_frame_bytes` from [`canonical_codec::field_frame`], `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `BoxedStrategy` emitting shrinking malformed product instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION@v2`: Condition: persisted regression replay, explicit empty-encoding or unsupported-version check, or seeded `proptest` execution in `run_swarm_locators_form_conformance` encounters a valid-form sample rejected by `decode_receipt` (`ValidRoundTrip`), a non-deterministic re-encoding (`DeterministicReencode`), an empty encoding not refused with `EmptyCanonicalEncoding` (`EmptyEncodingRefused`), an unsupported version byte not refused with `UnsupportedEncodingVersion` (`UnsupportedVersionRefused`), or a malformed-encoding sample accepted by `decode_receipt` (`MalformedRejected`).
//!   Decision: replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of explicit empty-encoding and unsupported-version checks and new seeded cases, shrinks and persists the minimal failing case inside `protocol-products`, and halts at the violated `SwarmLocatorsConformanceCheck`.
//!   Dependency: `SwarmLocatorProduct::try_new`, `SwarmLocatorProduct::decode_receipt`, `CandidatePeerProduct::try_new`, `CandidatePeerProduct::decode_receipt`, `arb_*`, `arb_malformed_*`.
//!   Outcome: returns `Err(SwarmLocatorsConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS@v2`: Condition: every replayed regression case, boundary sample, and seeded `proptest` sample across all `24` `SwarmLocatorForm::ALL` variants and all `12` `CandidatePeerForm::ALL` variants passes `ValidRoundTrip` and `DeterministicReencode`, every explicit empty-encoding and unsupported-version case refuses with `EmptyCanonicalEncoding` (`EmptyEncodingRefused`) or `UnsupportedEncodingVersion` (`UnsupportedVersionRefused`), and every shrinking malformed-encoding sample fails `decode_receipt` (`MalformedRejected`).
//!   Decision: completes all five `SwarmLocatorsConformanceCheck` variants across both owned boundary product wrappers without discrepancy.
//!   Dependency: `SwarmLocatorProduct::try_new`, `SwarmLocatorProduct::decode_receipt`, `CandidatePeerProduct::try_new`, `CandidatePeerProduct::decode_receipt`, `arb_*`, `arb_malformed_*`.
//!   Outcome: returns `Ok(SwarmLocatorsConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across all swarm-locator identifiers, form descriptors, and conformance checks):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `SwarmLocatorDomain`, `SwarmLocatorEncodingVersion`, `SwarmCodecKind`, `SwarmLocatorKind`, `SwarmLocatorScope`, `DiscoverySourceId`, `CandidatePeerPolicy`, `CandidatePeerEndpointKind`, `PeerIpReachability`, `SwarmLocatorForm`, `CandidatePeerForm`, or `#[cfg(any(test, feature = "test-support"))]` `SwarmLocatorsConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `wire_code` where present) order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod forms_and_error;
mod identifiers_and_forms;
mod interface;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_peers;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_peers;
mod products;
mod products_peers;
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
mod test_error;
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
    DiscoverySourceIdAdmissionReturn, ENCODING_VERSION_TAG_BYTES, IPV4_OCTET_LENGTH,
    IPV6_OCTET_LENGTH, Ipv4PeerEndpoint, Ipv6PeerEndpoint, MAGNET_BTIH_PREFIX,
    MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES, MAX_CANDIDATE_PEER_ENCODED_BYTES, MAX_MAGNET_URI_BYTES,
    MAX_RELAY_HINT_URI_BYTES, MAX_SWARM_LOCATOR_ENCODED_BYTES,
    MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES, MIN_MAGNET_URI_BYTES, MIN_RELAY_HINT_URI_BYTES,
    OVERLAY_ENDPOINT_ID_BYTES, OverlayRelayPeerEndpoint, PeerIpReachability,
    PeerIpReachabilityAdmissionReturn, SwarmCodecKind, SwarmCodecKindAdmissionReturn,
    SwarmFrameSchemaReturn, SwarmLocatorDomain, SwarmLocatorDomainAdmissionReturn,
    SwarmLocatorEncodingVersion, SwarmLocatorEncodingVersionAdmissionReturn, SwarmLocatorKind,
    SwarmLocatorKindAdmissionReturn, SwarmLocatorScope, SwarmLocatorScopeAdmissionReturn,
    SwarmLocatorsError,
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
    mock_run_swarm_locators_form_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_runner::run_swarm_locators_form_conformance;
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
