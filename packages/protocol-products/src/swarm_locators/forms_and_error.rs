//! Closed bounded form-descriptor projections and `FieldFrameSchema` builders, target/payload view projections,
//! `CandidatePeerView::deduplication_key`, and secret-free `Display` / `Error` implementations for
//! [`SwarmLocatorsError`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, FieldDescriptor, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, MAX_FIELD_FRAME_BYTES,
};

use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use super::interface::{
    CandidatePeerDeduplicationKey, CandidatePeerPolicy, ENCODING_VERSION_TAG_BYTES,
    MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES, MAX_CANDIDATE_PEER_ENCODED_BYTES, MAX_MAGNET_URI_BYTES,
    MAX_RELAY_HINT_URI_BYTES, MAX_SWARM_LOCATOR_ENCODED_BYTES,
    MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES, MIN_MAGNET_URI_BYTES, SwarmCodecKind,
    SwarmFrameSchemaReturn, SwarmLocatorKind, SwarmLocatorScope, SwarmLocatorsError,
};
use super::interface_products::{
    CandidatePeerForm, CandidatePeerView, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorTargetView,
};

impl SwarmLocatorForm {
    /// Complete ordered array of all `24` closed [`SwarmLocatorForm`] variants.
    pub const ALL: [Self; 24] = [
        Self::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::BitTorrentV1RootOnly {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
    ];

    /// Projects the [`SwarmLocatorKind`] declared by this form descriptor.
    #[must_use]
    pub const fn locator_kind(self) -> SwarmLocatorKind {
        match self {
            Self::BitTorrentV1RootOnly { .. }
            | Self::BitTorrentV1DeploymentCiphertext { .. }
            | Self::BitTorrentV1DeploymentSidecar { .. } => SwarmLocatorKind::BitTorrentV1,
            Self::MerkleStreamRootOnly { .. }
            | Self::MerkleStreamDeploymentCiphertext { .. }
            | Self::MerkleStreamDeploymentSidecar { .. } => SwarmLocatorKind::MerkleStreamNative,
        }
    }

    /// Projects the [`SwarmLocatorScope`] declared by this form descriptor.
    #[must_use]
    pub const fn scope(self) -> SwarmLocatorScope {
        match self {
            Self::BitTorrentV1RootOnly { .. } | Self::MerkleStreamRootOnly { .. } => {
                SwarmLocatorScope::RootOnly
            }
            Self::BitTorrentV1DeploymentCiphertext { .. }
            | Self::MerkleStreamDeploymentCiphertext { .. } => {
                SwarmLocatorScope::DeploymentCiphertext
            }
            Self::BitTorrentV1DeploymentSidecar { .. }
            | Self::MerkleStreamDeploymentSidecar { .. } => SwarmLocatorScope::DeploymentSidecar,
        }
    }

    /// Projects the [`CommitmentSchemeId`] declared by this form descriptor.
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::BitTorrentV1RootOnly { scheme_id, .. }
            | Self::BitTorrentV1DeploymentCiphertext { scheme_id, .. }
            | Self::BitTorrentV1DeploymentSidecar { scheme_id, .. }
            | Self::MerkleStreamRootOnly { scheme_id, .. }
            | Self::MerkleStreamDeploymentCiphertext { scheme_id, .. }
            | Self::MerkleStreamDeploymentSidecar { scheme_id, .. } => scheme_id,
        }
    }

    /// Projects the [`SwarmCodecKind`] declared by this form descriptor.
    #[must_use]
    pub const fn codec_kind(self) -> SwarmCodecKind {
        match self {
            Self::BitTorrentV1RootOnly { codec_kind, .. }
            | Self::BitTorrentV1DeploymentCiphertext { codec_kind, .. }
            | Self::BitTorrentV1DeploymentSidecar { codec_kind, .. }
            | Self::MerkleStreamRootOnly { codec_kind, .. }
            | Self::MerkleStreamDeploymentCiphertext { codec_kind, .. }
            | Self::MerkleStreamDeploymentSidecar { codec_kind, .. } => codec_kind,
        }
    }

    /// Builds the validated [`FieldFrameSchema`] governing this swarm-locator form.
    pub fn schema(self) -> SwarmFrameSchemaReturn {
        let mut descriptors = vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
        ];
        match self.scope() {
            SwarmLocatorScope::RootOnly => descriptors.push(FieldDescriptor::Bytes64),
            SwarmLocatorScope::DeploymentCiphertext => {
                descriptors.push(FieldDescriptor::Bytes64);
                descriptors.push(FieldDescriptor::Bytes64);
            }
            SwarmLocatorScope::DeploymentSidecar => {
                descriptors.push(FieldDescriptor::Bytes64);
                descriptors.push(FieldDescriptor::Bytes64);
                descriptors.push(FieldDescriptor::Bytes64);
            }
        }
        match self.locator_kind() {
            SwarmLocatorKind::BitTorrentV1 => {
                descriptors.push(FieldDescriptor::Bytes20);
                descriptors.push(FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: MIN_MAGNET_URI_BYTES,
                    max_bytes: MAX_MAGNET_URI_BYTES,
                }));
            }
            SwarmLocatorKind::MerkleStreamNative => {
                descriptors.push(FieldDescriptor::Bool);
                descriptors.push(FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: 0,
                    max_bytes: MAX_RELAY_HINT_URI_BYTES,
                }));
            }
        }
        let Some(max_encoded_bytes) =
            MAX_SWARM_LOCATOR_ENCODED_BYTES.checked_sub(ENCODING_VERSION_TAG_BYTES)
        else {
            return Err(SwarmLocatorsError::CanonicalCodec(
                CanonicalCodecError::SchemaByteLimitOutOfBounds {
                    min_bytes: 1,
                    max_bytes: MAX_FIELD_FRAME_BYTES,
                    actual_bytes: 0,
                },
            ));
        };
        FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
            descriptors,
            max_encoded_bytes,
        })
        .map_err(SwarmLocatorsError::CanonicalCodec)
    }
}

impl CandidatePeerForm {
    /// Complete ordered array of all `12` closed [`CandidatePeerForm`] variants.
    pub const ALL: [Self; 12] = [
        Self::ObservedUnfiltered {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::ObservedUnfiltered {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::ObservedUnfiltered {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::ObservedUnfiltered {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::LocalNetworkAdmitted {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::LocalNetworkAdmitted {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::LocalNetworkAdmitted {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::LocalNetworkAdmitted {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::GlobalUnicastAdmitted {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::GlobalUnicastAdmitted {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::GlobalUnicastAdmitted {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::GlobalUnicastAdmitted {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
    ];

    /// Projects the [`CandidatePeerPolicy`] declared by this form descriptor.
    #[must_use]
    pub const fn policy(self) -> CandidatePeerPolicy {
        match self {
            Self::ObservedUnfiltered { .. } => CandidatePeerPolicy::ObservedUnfiltered,
            Self::LocalNetworkAdmitted { .. } => CandidatePeerPolicy::LocalNetworkAdmitted,
            Self::GlobalUnicastAdmitted { .. } => CandidatePeerPolicy::GlobalUnicastAdmitted,
        }
    }

    /// Projects the [`CommitmentSchemeId`] declared by this form descriptor.
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::ObservedUnfiltered { scheme_id, .. }
            | Self::LocalNetworkAdmitted { scheme_id, .. }
            | Self::GlobalUnicastAdmitted { scheme_id, .. } => scheme_id,
        }
    }

    /// Projects the [`SwarmCodecKind`] declared by this form descriptor.
    #[must_use]
    pub const fn codec_kind(self) -> SwarmCodecKind {
        match self {
            Self::ObservedUnfiltered { codec_kind, .. }
            | Self::LocalNetworkAdmitted { codec_kind, .. }
            | Self::GlobalUnicastAdmitted { codec_kind, .. } => codec_kind,
        }
    }

    /// Builds the validated [`FieldFrameSchema`] governing this candidate-peer form.
    pub fn schema(self) -> SwarmFrameSchemaReturn {
        let Some(max_encoded_bytes) =
            MAX_CANDIDATE_PEER_ENCODED_BYTES.checked_sub(ENCODING_VERSION_TAG_BYTES)
        else {
            return Err(SwarmLocatorsError::CanonicalCodec(
                CanonicalCodecError::SchemaByteLimitOutOfBounds {
                    min_bytes: 1,
                    max_bytes: MAX_FIELD_FRAME_BYTES,
                    actual_bytes: 0,
                },
            ));
        };
        FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
            descriptors: vec![
                FieldDescriptor::Uint8,
                FieldDescriptor::Uint8,
                FieldDescriptor::Uint8,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Uint8,
                FieldDescriptor::Uint16,
                FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: MIN_CANDIDATE_ENDPOINT_PAYLOAD_BYTES,
                    max_bytes: MAX_CANDIDATE_ENDPOINT_PAYLOAD_BYTES,
                }),
            ],
            max_encoded_bytes,
        })
        .map_err(SwarmLocatorsError::CanonicalCodec)
    }
}

impl SwarmLocatorTargetView {
    /// Projects the [`SwarmLocatorScope`] of this target binding view.
    #[must_use]
    pub const fn scope(&self) -> SwarmLocatorScope {
        match self {
            Self::RootOnly { .. } => SwarmLocatorScope::RootOnly,
            Self::DeploymentCiphertext { .. } => SwarmLocatorScope::DeploymentCiphertext,
            Self::DeploymentSidecar { .. } => SwarmLocatorScope::DeploymentSidecar,
        }
    }

    /// Borrows the authenticated `64`-byte target [`MerkleRoot`].
    #[must_use]
    pub const fn object_root(&self) -> &MerkleRoot {
        match self {
            Self::RootOnly { object_root }
            | Self::DeploymentCiphertext { object_root, .. }
            | Self::DeploymentSidecar { object_root, .. } => object_root,
        }
    }
}

impl SwarmLocatorPayloadView {
    /// Projects the [`SwarmLocatorKind`] of this addressing payload view.
    #[must_use]
    pub const fn locator_kind(&self) -> SwarmLocatorKind {
        match self {
            Self::BitTorrentV1(_) => SwarmLocatorKind::BitTorrentV1,
            Self::MerkleStreamNative(_) => SwarmLocatorKind::MerkleStreamNative,
        }
    }
}

impl CandidatePeerView {
    /// Projects the source-independent [`CandidatePeerDeduplicationKey`] pairing `(self.object_root, self.endpoint)` (`SW-02`).
    #[must_use]
    pub fn deduplication_key(&self) -> CandidatePeerDeduplicationKey {
        CandidatePeerDeduplicationKey {
            object_root: self.object_root,
            endpoint: self.endpoint.clone(),
        }
    }
}

impl Display for SwarmLocatorsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CanonicalCodec(err) => write!(f, "canonical codec refusal: {err}"),
            Self::DeploymentIdentity(err) => write!(f, "deployment identity refusal: {err}"),
            Self::MerkleCommitment(err) => write!(f, "merkle commitment refusal: {err}"),
            Self::EmptyCanonicalEncoding => {
                write!(
                    f,
                    "empty 0-byte canonical encoding lacks leading encoding version byte"
                )
            }
            Self::UnsupportedEncodingVersion { wire_code } => {
                write!(
                    f,
                    "unsupported swarm locators encoding version wire code {wire_code}"
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized {} identifier spelling ({} bytes)",
                domain.name(),
                unrecognized_name.len()
            ),
            Self::UnknownWireCode { domain, wire_code } => {
                write!(f, "unrecognized {} wire code {wire_code}", domain.name())
            }
            Self::LocatorFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "swarm locator form mismatch (expected {}/{}/{}/{}, actual {}/{}/{}/{})",
                expected_form.locator_kind().name(),
                expected_form.scope().name(),
                expected_form.scheme_id().name(),
                expected_form.codec_kind().name(),
                actual_form.locator_kind().name(),
                actual_form.scope().name(),
                actual_form.scheme_id().name(),
                actual_form.codec_kind().name()
            ),
            Self::LocatorViewDoesNotMatchForm => {
                write!(
                    f,
                    "swarm locator view does not match declared form descriptor"
                )
            }
            Self::EncodedHeaderTagMismatch => {
                write!(
                    f,
                    "encoded frame header wire tag disagreed with accepted form"
                )
            }
            Self::NonCanonicalReencoding => {
                write!(
                    f,
                    "decoded view re-encoding differed from canonical wire bytes"
                )
            }
            Self::AllZeroBtih => {
                write!(f, "all-zero 20-byte BitTorrent v1 SHA-1 infohash refused")
            }
            Self::InvalidMagnetUri { byte_length } => {
                write!(f, "invalid BitTorrent v1 magnet URI ({byte_length} bytes)")
            }
            Self::MagnetBtihMismatch => {
                write!(
                    f,
                    "magnet xt=urn:btih: 40-hex digest disagreed with 20-byte btih"
                )
            }
            Self::ForbiddenPeerEndpointInLocator => {
                write!(
                    f,
                    "forbidden x.pe= or raw IP peer endpoint embedded in swarm locator"
                )
            }
            Self::NonCanonicalEmptyRelayHint { actual_bytes } => write!(
                f,
                "non-canonical MerkleStreamNative absent relay hint carried {actual_bytes} bytes"
            ),
            Self::InvalidRelayHintUri { byte_length } => {
                write!(
                    f,
                    "invalid MerkleStreamNative relay hint URI ({byte_length} bytes)"
                )
            }
            Self::CandidatePeerFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "candidate peer form mismatch (expected {}/{}/{}, actual {}/{}/{})",
                expected_form.policy().name(),
                expected_form.scheme_id().name(),
                expected_form.codec_kind().name(),
                actual_form.policy().name(),
                actual_form.scheme_id().name(),
                actual_form.codec_kind().name()
            ),
            Self::CandidatePeerSchemeMismatch {
                expected_scheme_id,
                actual_scheme_id,
            } => write!(
                f,
                "candidate peer commitment scheme mismatch (expected {}, actual {})",
                expected_scheme_id.name(),
                actual_scheme_id.name()
            ),
            Self::ZeroPeerPort => {
                write!(f, "admitted socket candidate peer refused zero port")
            }
            Self::DisallowedPeerIpReachability {
                policy,
                actual_reachability,
            } => write!(
                f,
                "candidate peer IP reachability {} disallowed under policy {}",
                actual_reachability.name(),
                policy.name()
            ),
            Self::NonZeroOverlayRelayPort { actual_port } => write!(
                f,
                "overlay relay candidate peer carried non-zero port {actual_port}"
            ),
            Self::InvalidEndpointPayloadLength {
                endpoint_kind,
                actual_bytes,
            } => write!(
                f,
                "invalid {} endpoint payload length ({actual_bytes} bytes)",
                endpoint_kind.name()
            ),
            Self::AllZeroOverlayEndpointId => {
                write!(
                    f,
                    "admitted overlay relay candidate peer refused all-zero 64-byte endpoint_id"
                )
            }
            Self::InvalidOverlayRelayUri { byte_length } => {
                write!(f, "invalid overlay relay URI ({byte_length} bytes)")
            }
        }
    }
}

impl Error for SwarmLocatorsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CanonicalCodec(err) => Some(err),
            Self::DeploymentIdentity(err) => Some(err),
            Self::MerkleCommitment(err) => Some(err),
            Self::EmptyCanonicalEncoding
            | Self::UnsupportedEncodingVersion { .. }
            | Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::LocatorFormMismatch { .. }
            | Self::LocatorViewDoesNotMatchForm
            | Self::EncodedHeaderTagMismatch
            | Self::NonCanonicalReencoding
            | Self::AllZeroBtih
            | Self::InvalidMagnetUri { .. }
            | Self::MagnetBtihMismatch
            | Self::ForbiddenPeerEndpointInLocator
            | Self::NonCanonicalEmptyRelayHint { .. }
            | Self::InvalidRelayHintUri { .. }
            | Self::CandidatePeerFormMismatch { .. }
            | Self::CandidatePeerSchemeMismatch { .. }
            | Self::ZeroPeerPort
            | Self::DisallowedPeerIpReachability { .. }
            | Self::NonZeroOverlayRelayPort { .. }
            | Self::InvalidEndpointPayloadLength { .. }
            | Self::AllZeroOverlayEndpointId
            | Self::InvalidOverlayRelayUri { .. } => None,
        }
    }
}
