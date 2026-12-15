//! Closed bounded form descriptors, typed target/addressing/candidate views, constructor/decode parameter objects,
//! and owned boundary product wrappers for [`super`].

use crate::deployment_identity::{DeploymentId, ParameterSetDigest};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use super::interface::{
    BTIH_V1_BYTE_LENGTH, CandidatePeerEndpoint, DiscoverySourceId, SwarmCodecKind,
    SwarmLocatorsError,
};

/// Closed bounded form descriptor for [`SwarmLocatorProduct`] (`24` total variants across `SwarmLocatorKind`,
/// `SwarmLocatorScope`, [`CommitmentSchemeId`], and [`SwarmCodecKind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmLocatorForm {
    /// BitTorrent v1 root-only swarm locator form.
    BitTorrentV1RootOnly {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
    /// BitTorrent v1 `DeploymentId`-bound deployment ciphertext swarm locator form.
    BitTorrentV1DeploymentCiphertext {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
    /// BitTorrent v1 `(DeploymentId, ParameterSetDigest)`-bound deployment sidecar swarm locator form.
    BitTorrentV1DeploymentSidecar {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
    /// Reserved Merkle-streaming-native root-only swarm locator form.
    MerkleStreamRootOnly {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
    /// Reserved Merkle-streaming-native `DeploymentId`-bound deployment ciphertext swarm locator form.
    MerkleStreamDeploymentCiphertext {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
    /// Reserved Merkle-streaming-native `(DeploymentId, ParameterSetDigest)`-bound deployment sidecar swarm locator form.
    MerkleStreamDeploymentSidecar {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
}

/// Closed bounded form descriptor for [`CandidatePeerProduct`] (`12` total variants across `CandidatePeerPolicy`,
/// [`CommitmentSchemeId`], and [`SwarmCodecKind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandidatePeerForm {
    /// Raw discovery-observed unfiltered candidate-peer form.
    ObservedUnfiltered {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
    /// LAN, loopback, and global-unicast admitted candidate-peer form.
    LocalNetworkAdmitted {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
    /// Public-WAN global-unicast admitted candidate-peer form.
    GlobalUnicastAdmitted {
        /// Commitment scheme of `object_root`.
        scheme_id: CommitmentSchemeId,
        /// Canonical wire framing codec.
        codec_kind: SwarmCodecKind,
    },
}

/// Target identity binding view projected from or encoded into a [`SwarmLocatorProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SwarmLocatorTargetView {
    /// Content-root-only target binding.
    RootOnly {
        /// Authenticated `64`-byte object Merkle root.
        object_root: MerkleRoot,
    },
    /// Deployment ciphertext target binding `(deployment_id, object_root)`.
    DeploymentCiphertext {
        /// Authenticated `64`-byte deployment identifier.
        deployment_id: DeploymentId,
        /// Authenticated `64`-byte ciphertext object Merkle root.
        object_root: MerkleRoot,
    },
    /// Per-live-set header sidecar target binding `(deployment_id, parameter_set_digest, object_root)`.
    DeploymentSidecar {
        /// Authenticated `64`-byte deployment identifier.
        deployment_id: DeploymentId,
        /// Authenticated `64`-byte parameter-set digest.
        parameter_set_digest: ParameterSetDigest,
        /// Authenticated `64`-byte sidecar object Merkle root.
        object_root: MerkleRoot,
    },
}

/// BitTorrent v1 `20`-byte BTIH and canonical magnet URI addressing view (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BitTorrentV1LocatorView {
    /// Non-zero `20`-byte SHA-1 BitTorrent v1 infohash.
    pub btih: [u8; BTIH_V1_BYTE_LENGTH],
    /// Canonical `magnet:?xt=urn:btih:<40-lowercase-hex>` URI carrying zero `x.pe=` or raw IP endpoints.
    pub magnet_uri: String,
}

/// Reserved Merkle-streaming-native `64`-byte-root addressing view (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MerkleStreamLocatorView {
    /// Optional trackerless DNS relay hint URI carrying zero raw IPv4/IPv6 peer endpoints.
    pub relay_hint_uri: Option<String>,
}

/// Closed addressing payload sum type carried by [`SwarmLocatorView`] (`SW-01`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SwarmLocatorPayloadView {
    /// BitTorrent v1 `20`-byte BTIH + canonical magnet addressing payload.
    BitTorrentV1(BitTorrentV1LocatorView),
    /// Reserved Merkle-streaming-native addressing payload.
    MerkleStreamNative(MerkleStreamLocatorView),
}

/// Decoded typed view for [`SwarmLocatorProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SwarmLocatorView {
    /// Target identity and `MerkleRoot` binding matching `form.scope()` and `form.scheme_id()`.
    pub target: SwarmLocatorTargetView,
    /// Transport-independent swarm addressing payload matching `form.locator_kind()`.
    pub addressing: SwarmLocatorPayloadView,
}

/// Constructor parameters for [`SwarmLocatorProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SwarmLocatorProductConstructorParams {
    /// Emitted closed swarm-locator form descriptor.
    pub form: SwarmLocatorForm,
    /// Typed swarm-locator view matching `form`.
    pub view: SwarmLocatorView,
}

/// Receipt-decoder conformance parameters for [`SwarmLocatorProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeSwarmLocatorParams {
    /// Expected closed swarm-locator form descriptor accepted by the consumer.
    pub accepted_form: SwarmLocatorForm,
}

/// Success return carrying the validated [`SwarmLocatorView`] decoded from [`SwarmLocatorProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DecodeSwarmLocatorSuccessReturn {
    /// Decoded typed view matching `accepted_form`.
    pub view: SwarmLocatorView,
}

/// Two-arm form-encoder return type for [`SwarmLocatorProduct::try_new`].
pub type SwarmLocatorProductTryNewReturn = Result<SwarmLocatorProduct, SwarmLocatorsError>;

/// Two-arm receipt-decoder return type for [`SwarmLocatorProduct::decode_receipt`].
pub type DecodeSwarmLocatorReturn = Result<DecodeSwarmLocatorSuccessReturn, SwarmLocatorsError>;

/// Owned boundary product wrapper holding a [`SwarmLocatorForm`] and private canonical wire encoding.
///
/// # Examples
///
/// ```
/// // Covers: SW-01@v2, XA-01@v2, BS20, BRANCH-FORM-DESCRIPTOR-PROJECTIONS, BRANCH-SWARM-LOCATOR-FORM-SCHEMA@v2, BRANCH-LOCATOR-ENCODE-SUCCESS@v2, BRANCH-LOCATOR-DECODE-SUCCESS@v2
/// // Contract: SwarmLocatorProduct canonically encodes and decodes a transport-independent BitTorrentV1 root-only swarm locator round-trip under V1-prefixed EvmAbi framing.
/// // Arrange: CtMerkle512_4kV1 MerkleRoot, BitTorrentV1RootOnly (EvmAbi) form, and matching canonical 20-byte BTIH + 60-byte magnet view.
/// // Act: inspect form projections and schema, encode SwarmLocatorProduct via try_new, and decode via decode_receipt.
/// // Assert: form projections match BitTorrentV1/RootOnly/CtMerkle512_4kV1/EvmAbi, schema has 6 fields and 4095-byte inner ceiling, and decoded view equals the input view.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, DecodeSwarmLocatorParams,
///     ENCODING_VERSION_TAG_BYTES, MAX_SWARM_LOCATOR_ENCODED_BYTES, SwarmCodecKind,
///     SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorPayloadView, SwarmLocatorProduct,
///     SwarmLocatorProductConstructorParams, SwarmLocatorScope, SwarmLocatorTargetView,
///     SwarmLocatorView, SwarmLocatorsError,
/// };
///
/// // Arrange
/// let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x44_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(SwarmLocatorsError::MerkleCommitment)?;
/// let form = SwarmLocatorForm::BitTorrentV1RootOnly {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::EvmAbi,
/// };
/// let view = SwarmLocatorView {
///     target: SwarmLocatorTargetView::RootOnly { object_root },
///     addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
///         btih: [0x1a_u8; BTIH_V1_BYTE_LENGTH],
///         magnet_uri: format!("magnet:?xt=urn:btih:{}", "1a".repeat(BTIH_V1_BYTE_LENGTH)),
///     }),
/// };
///
/// // Act
/// let schema = form.schema()?;
/// let product = SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
///     form,
///     view: view.clone(),
/// })?;
/// let decoded = product.decode_receipt(DecodeSwarmLocatorParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(form.locator_kind(), SwarmLocatorKind::BitTorrentV1);
/// assert_eq!(form.scope(), SwarmLocatorScope::RootOnly);
/// assert_eq!(form.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(form.codec_kind(), SwarmCodecKind::EvmAbi);
/// assert_eq!(schema.field_count(), 6);
/// assert_eq!(
///     MAX_SWARM_LOCATOR_ENCODED_BYTES.checked_sub(ENCODING_VERSION_TAG_BYTES),
///     Some(schema.max_encoded_bytes())
/// );
/// assert_eq!(product.form(), form);
/// assert_eq!(decoded.view, view);
/// # Ok::<(), SwarmLocatorsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SwarmLocatorProduct {
    pub(super) form: SwarmLocatorForm,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Decoded source-tagged candidate peer-address view for [`CandidatePeerProduct`] (`SW-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CandidatePeerView {
    /// Non-authoritative peer-discovery source tag (`SW-02`).
    pub source_id: DiscoverySourceId,
    /// Target `64`-byte verified-streaming Merkle object root.
    pub object_root: MerkleRoot,
    /// Candidate peer transport endpoint validated against `form.policy()`.
    pub endpoint: CandidatePeerEndpoint,
}

/// Constructor parameters for [`CandidatePeerProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CandidatePeerProductConstructorParams {
    /// Emitted closed candidate-peer form descriptor.
    pub form: CandidatePeerForm,
    /// Typed source-tagged candidate-peer view matching `form`.
    pub view: CandidatePeerView,
}

/// Receipt-decoder conformance parameters for [`CandidatePeerProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeCandidatePeerParams {
    /// Expected closed candidate-peer form descriptor accepted by the consumer.
    pub accepted_form: CandidatePeerForm,
}

/// Success return carrying the validated [`CandidatePeerView`] decoded from [`CandidatePeerProduct`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DecodeCandidatePeerSuccessReturn {
    /// Decoded typed view matching `accepted_form`.
    pub view: CandidatePeerView,
}

/// Two-arm form-encoder return type for [`CandidatePeerProduct::try_new`].
pub type CandidatePeerProductTryNewReturn = Result<CandidatePeerProduct, SwarmLocatorsError>;

/// Two-arm receipt-decoder return type for [`CandidatePeerProduct::decode_receipt`].
pub type DecodeCandidatePeerReturn = Result<DecodeCandidatePeerSuccessReturn, SwarmLocatorsError>;

/// Owned boundary product wrapper holding a [`CandidatePeerForm`] and private canonical wire encoding.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-01@v2, BRANCH-CANDIDATE-PEER-FORM-SCHEMA@v2, BRANCH-CANDIDATE-PEER-DEDUPLICATION-KEY, BRANCH-CANDIDATE-PEER-ENCODE-SUCCESS@v2, BRANCH-CANDIDATE-PEER-DECODE-SUCCESS@v2
/// // Contract: CandidatePeerProduct round-trips source-tagged candidate peer views under V1-prefixed framing and deduplication_key omits DiscoverySourceId for first-arrival union.
/// // Arrange: shared CtMerkle512_4kV1 MerkleRoot and 1.1.1.1:6881 endpoint tagged under Dht and Pex with GlobalUnicastAdmitted (FieldFrame).
/// // Act: inspect CandidatePeerForm::schema, encode and decode both products, and compare deduplication_key values.
/// // Assert: schema has 7 fields and 2047-byte inner ceiling, both products round-trip their distinct source_id tags, and both decoded views yield identical deduplication keys.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
/// };
/// use protocol_products::swarm_locators::{
///     CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerProduct,
///     CandidatePeerProductConstructorParams, CandidatePeerView, DecodeCandidatePeerParams,
///     DiscoverySourceId, ENCODING_VERSION_TAG_BYTES, Ipv4PeerEndpoint,
///     MAX_CANDIDATE_PEER_ENCODED_BYTES, SwarmCodecKind, SwarmLocatorsError,
/// };
///
/// // Arrange
/// let object_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x7B_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })
/// .map_err(SwarmLocatorsError::MerkleCommitment)?;
/// let endpoint = CandidatePeerEndpoint::Ipv4(Ipv4PeerEndpoint {
///     octets: [1, 1, 1, 1],
///     port: 6_881,
/// });
/// let form = CandidatePeerForm::GlobalUnicastAdmitted {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     codec_kind: SwarmCodecKind::FieldFrame,
/// };
/// let dht_view = CandidatePeerView {
///     source_id: DiscoverySourceId::Dht,
///     object_root,
///     endpoint: endpoint.clone(),
/// };
/// let pex_view = CandidatePeerView {
///     source_id: DiscoverySourceId::Pex,
///     object_root,
///     endpoint,
/// };
///
/// // Act
/// let schema = form.schema()?;
/// let dht_product = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form,
///     view: dht_view.clone(),
/// })?;
/// let pex_product = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
///     form,
///     view: pex_view.clone(),
/// })?;
/// let dht_decoded = dht_product.decode_receipt(DecodeCandidatePeerParams {
///     accepted_form: form,
/// })?;
/// let pex_decoded = pex_product.decode_receipt(DecodeCandidatePeerParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(schema.field_count(), 7);
/// assert_eq!(
///     MAX_CANDIDATE_PEER_ENCODED_BYTES.checked_sub(ENCODING_VERSION_TAG_BYTES),
///     Some(schema.max_encoded_bytes())
/// );
/// assert_eq!(dht_product.form(), form);
/// assert_eq!(dht_decoded.view, dht_view);
/// assert_eq!(pex_decoded.view, pex_view);
/// assert_eq!(dht_decoded.view.deduplication_key(), pex_decoded.view.deduplication_key());
/// # Ok::<(), SwarmLocatorsError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CandidatePeerProduct {
    pub(super) form: CandidatePeerForm,
    pub(super) canonical_bytes: Vec<u8>,
}

pub(super) struct DecodedLocatorTargetWithNextIndex {
    pub(super) target: SwarmLocatorTargetView,
    pub(super) addressing_start_index: usize,
}

pub(super) type InternalDecodedTargetReturn =
    Result<DecodedLocatorTargetWithNextIndex, SwarmLocatorsError>;
pub(super) type InternalPayloadViewReturn = Result<SwarmLocatorPayloadView, SwarmLocatorsError>;
pub(super) type InternalCandidateEndpointReturn = Result<CandidatePeerEndpoint, SwarmLocatorsError>;
