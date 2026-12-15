//! [`MerkleRoot`], [`PlaintextRootCommitment`], and closed product form-descriptor metadata projections.

use std::cmp::Ordering;

use canonical_codec::field_frame::FieldValue;

use super::interface::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCommitmentError,
    MerkleObjectRole, MerkleRoot, MerkleRootConstructorParams, MerkleRootFromFieldValueParams,
    MerkleRootTryNewReturn, PlaintextRootCommitment, PlaintextRootCommitmentConstructorParams,
    PlaintextRootCommitmentTryNewReturn, PlaintextRootDisclosureMode,
};
use super::interface_products::{
    MerkleCustodyChallengeForm, MerkleOutboardForm, MerkleRootForm, MerkleVerificationSecretForm,
    MerkleVerifiedSliceForm,
};

impl PartialOrd for MerkleRoot {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for MerkleRoot {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.scheme_id.wire_code(), &self.bytes).cmp(&(other.scheme_id.wire_code(), &other.bytes))
    }
}

impl MerkleRoot {
    /// Validates canonical non-zero active bytes and scheme-specific padding to construct a [`MerkleRoot`].
    pub fn try_new(params: MerkleRootConstructorParams) -> MerkleRootTryNewReturn {
        match params.scheme_id {
            CommitmentSchemeId::CtMerkle512_4kV1 => {
                if params.bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
                    return Err(MerkleCommitmentError::AllZeroMerkleRoot {
                        scheme_id: params.scheme_id,
                    });
                }
            }
            CommitmentSchemeId::Blake3Bao1k => {
                if params.bytes[..32] == [0_u8; 32] {
                    return Err(MerkleCommitmentError::AllZeroMerkleRoot {
                        scheme_id: params.scheme_id,
                    });
                }
                if params.bytes[32..] != [0_u8; 32] {
                    return Err(MerkleCommitmentError::NonCanonicalBlake3RootPadding);
                }
            }
        }
        Ok(Self {
            scheme_id: params.scheme_id,
            bytes: params.bytes,
        })
    }

    /// Returns the [`CommitmentSchemeId`] governing this root.
    #[must_use]
    pub const fn scheme_id(&self) -> CommitmentSchemeId {
        self.scheme_id
    }

    /// Borrows the canonical `64`-byte root buffer.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MERKLE_ROOT_BYTE_LENGTH] {
        &self.bytes
    }

    /// Copies the canonical `64`-byte root buffer by value.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; MERKLE_ROOT_BYTE_LENGTH] {
        self.bytes
    }

    /// Projects this root onto [`FieldValue::Bytes64`].
    #[must_use]
    pub const fn to_field_value(&self) -> FieldValue {
        FieldValue::Bytes64(self.bytes)
    }

    /// Admits a [`FieldValue::Bytes64`] under `params.scheme_id` into [`MerkleRoot`].
    pub fn try_from_field_value(
        params: MerkleRootFromFieldValueParams<'_>,
    ) -> MerkleRootTryNewReturn {
        match params.field_value {
            FieldValue::Bytes64(bytes) => Self::try_new(MerkleRootConstructorParams {
                scheme_id: params.scheme_id,
                bytes: *bytes,
            }),
            FieldValue::Uint8(_)
            | FieldValue::Uint16(_)
            | FieldValue::Uint32(_)
            | FieldValue::Uint64(_)
            | FieldValue::Uint256(_)
            | FieldValue::Bool(_)
            | FieldValue::Bytes20(_)
            | FieldValue::Bytes32(_)
            | FieldValue::Bytes(_) => Err(MerkleCommitmentError::UnexpectedRootFieldKind {
                actual_kind: params.field_value.kind(),
            }),
        }
    }
}

impl PlaintextRootCommitment {
    /// Validates Option C1 disclosure-mode rules (`Public` -> `CtMerkle512_4kV1`, `Keyed` -> `deployment_scheme_id`,
    /// `Absent` -> `[0_u8; 64]`).
    pub fn try_new(
        params: PlaintextRootCommitmentConstructorParams,
    ) -> PlaintextRootCommitmentTryNewReturn {
        match params.disclosure_mode {
            PlaintextRootDisclosureMode::Public => {
                let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    bytes: params.root_bytes,
                })?;
                Ok(Self {
                    disclosure_mode: PlaintextRootDisclosureMode::Public,
                    root: Some(root),
                })
            }
            PlaintextRootDisclosureMode::Keyed => {
                let root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id: params.deployment_scheme_id,
                    bytes: params.root_bytes,
                })?;
                Ok(Self {
                    disclosure_mode: PlaintextRootDisclosureMode::Keyed,
                    root: Some(root),
                })
            }
            PlaintextRootDisclosureMode::Absent => {
                if params.root_bytes != [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
                    return Err(MerkleCommitmentError::AbsentPlaintextCarriesNonZeroRoot);
                }
                Ok(Self {
                    disclosure_mode: PlaintextRootDisclosureMode::Absent,
                    root: None,
                })
            }
        }
    }

    /// Returns the [`PlaintextRootDisclosureMode`] of this commitment.
    #[must_use]
    pub const fn disclosure_mode(&self) -> PlaintextRootDisclosureMode {
        self.disclosure_mode
    }

    /// Returns `Some(MerkleRoot)` when `Public` or `Keyed`, or `None` when `Absent`.
    #[must_use]
    pub const fn root(&self) -> Option<MerkleRoot> {
        self.root
    }

    /// Returns the `64`-byte canonical wire representation (`[0_u8; 64]` when `Absent`).
    #[must_use]
    pub const fn wire_root_bytes(&self) -> [u8; MERKLE_ROOT_BYTE_LENGTH] {
        match self.root {
            Some(root) => root.to_bytes(),
            None => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
        }
    }
}

impl MerkleRootForm {
    /// Complete ordered list of all eighteen closed [`MerkleRootForm`] variants.
    pub const ALL: [Self; 18] = [
        Self::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::PlaintextAbsent {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextAbsent {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::ClaimSet {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::ClaimSet {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ];

    /// Projects the closed [`MerkleObjectRole`] for this root form.
    #[must_use]
    pub const fn role(self) -> MerkleObjectRole {
        match self {
            Self::PlaintextPublic { .. }
            | Self::PlaintextKeyed { .. }
            | Self::PlaintextAbsent { .. } => MerkleObjectRole::Plaintext,
            Self::Ciphertext { .. } => MerkleObjectRole::Ciphertext,
            Self::Sidecar { .. } => MerkleObjectRole::Sidecar,
            Self::ClaimSet { .. } => MerkleObjectRole::ClaimSet,
        }
    }

    /// Projects `Some(CommitmentSchemeId)` for root-bearing variants (`CtMerkle512_4kV1` on `PlaintextPublic` and
    /// `ClaimSet`) or `None` on `PlaintextAbsent`.
    #[must_use]
    pub const fn scheme_id(self) -> Option<CommitmentSchemeId> {
        match self {
            Self::PlaintextPublic { .. } | Self::ClaimSet { .. } => {
                Some(CommitmentSchemeId::CtMerkle512_4kV1)
            }
            Self::PlaintextKeyed { scheme_id, .. }
            | Self::Ciphertext { scheme_id, .. }
            | Self::Sidecar { scheme_id, .. } => Some(scheme_id),
            Self::PlaintextAbsent { .. } => None,
        }
    }

    /// Projects `Some(PlaintextRootDisclosureMode)` on plaintext forms or `None` otherwise.
    #[must_use]
    pub const fn disclosure_mode(self) -> Option<PlaintextRootDisclosureMode> {
        match self {
            Self::PlaintextPublic { .. } => Some(PlaintextRootDisclosureMode::Public),
            Self::PlaintextKeyed { .. } => Some(PlaintextRootDisclosureMode::Keyed),
            Self::PlaintextAbsent { .. } => Some(PlaintextRootDisclosureMode::Absent),
            Self::Ciphertext { .. } | Self::Sidecar { .. } | Self::ClaimSet { .. } => None,
        }
    }

    /// Projects the canonical [`MerkleCodecKind`] for this form.
    #[must_use]
    pub const fn codec_kind(self) -> MerkleCodecKind {
        match self {
            Self::PlaintextPublic { codec_kind }
            | Self::PlaintextKeyed { codec_kind, .. }
            | Self::PlaintextAbsent { codec_kind }
            | Self::Ciphertext { codec_kind, .. }
            | Self::Sidecar { codec_kind, .. }
            | Self::ClaimSet { codec_kind } => codec_kind,
        }
    }
}

impl MerkleVerificationSecretForm {
    /// Complete ordered list of all four closed [`MerkleVerificationSecretForm`] combinations.
    pub const ALL: [Self; 4] = [
        Self {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ];
}

impl MerkleOutboardForm {
    /// Complete ordered list of all fourteen closed [`MerkleOutboardForm`] variants.
    pub const ALL: [Self; 14] = [
        Self::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ];

    /// Projects the closed [`MerkleObjectRole`] for this outboard form.
    #[must_use]
    pub const fn role(self) -> MerkleObjectRole {
        match self {
            Self::PlaintextPublic { .. } | Self::PlaintextKeyed { .. } => {
                MerkleObjectRole::Plaintext
            }
            Self::Ciphertext { .. } => MerkleObjectRole::Ciphertext,
            Self::Sidecar { .. } => MerkleObjectRole::Sidecar,
        }
    }

    /// Projects the [`CommitmentSchemeId`] for this outboard form (`CtMerkle512_4kV1` on `PlaintextPublic`).
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::PlaintextPublic { .. } => CommitmentSchemeId::CtMerkle512_4kV1,
            Self::PlaintextKeyed { scheme_id, .. }
            | Self::Ciphertext { scheme_id, .. }
            | Self::Sidecar { scheme_id, .. } => scheme_id,
        }
    }

    /// Projects `Some(PlaintextRootDisclosureMode)` on plaintext forms or `None` otherwise.
    #[must_use]
    pub const fn disclosure_mode(self) -> Option<PlaintextRootDisclosureMode> {
        match self {
            Self::PlaintextPublic { .. } => Some(PlaintextRootDisclosureMode::Public),
            Self::PlaintextKeyed { .. } => Some(PlaintextRootDisclosureMode::Keyed),
            Self::Ciphertext { .. } | Self::Sidecar { .. } => None,
        }
    }

    /// Projects the canonical [`MerkleCodecKind`] for this form.
    #[must_use]
    pub const fn codec_kind(self) -> MerkleCodecKind {
        match self {
            Self::PlaintextPublic { codec_kind }
            | Self::PlaintextKeyed { codec_kind, .. }
            | Self::Ciphertext { codec_kind, .. }
            | Self::Sidecar { codec_kind, .. } => codec_kind,
        }
    }
}

impl MerkleVerifiedSliceForm {
    /// Complete ordered list of all fourteen closed [`MerkleVerifiedSliceForm`] variants.
    pub const ALL: [Self; 14] = [
        Self::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ];

    /// Projects the closed [`MerkleObjectRole`] for this verified-slice form.
    #[must_use]
    pub const fn role(self) -> MerkleObjectRole {
        match self {
            Self::PlaintextPublic { .. } | Self::PlaintextKeyed { .. } => {
                MerkleObjectRole::Plaintext
            }
            Self::Ciphertext { .. } => MerkleObjectRole::Ciphertext,
            Self::Sidecar { .. } => MerkleObjectRole::Sidecar,
        }
    }

    /// Projects the [`CommitmentSchemeId`] for this slice form (`CtMerkle512_4kV1` on `PlaintextPublic`).
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::PlaintextPublic { .. } => CommitmentSchemeId::CtMerkle512_4kV1,
            Self::PlaintextKeyed { scheme_id, .. }
            | Self::Ciphertext { scheme_id, .. }
            | Self::Sidecar { scheme_id, .. } => scheme_id,
        }
    }

    /// Projects `Some(PlaintextRootDisclosureMode)` on plaintext forms or `None` otherwise.
    #[must_use]
    pub const fn disclosure_mode(self) -> Option<PlaintextRootDisclosureMode> {
        match self {
            Self::PlaintextPublic { .. } => Some(PlaintextRootDisclosureMode::Public),
            Self::PlaintextKeyed { .. } => Some(PlaintextRootDisclosureMode::Keyed),
            Self::Ciphertext { .. } | Self::Sidecar { .. } => None,
        }
    }

    /// Projects the canonical [`MerkleCodecKind`] for this form.
    #[must_use]
    pub const fn codec_kind(self) -> MerkleCodecKind {
        match self {
            Self::PlaintextPublic { codec_kind }
            | Self::PlaintextKeyed { codec_kind, .. }
            | Self::Ciphertext { codec_kind, .. }
            | Self::Sidecar { codec_kind, .. } => codec_kind,
        }
    }
}

impl MerkleCustodyChallengeForm {
    /// Complete ordered list of all eight closed [`MerkleCustodyChallengeForm`] variants.
    pub const ALL: [Self; 8] = [
        Self::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Request {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::Request {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::Request {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::AuditPacket {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::AuditPacket {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        Self::AuditPacket {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        Self::AuditPacket {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        },
    ];

    /// Projects the [`CommitmentSchemeId`] for this challenge form.
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::Request { scheme_id, .. } | Self::AuditPacket { scheme_id, .. } => scheme_id,
        }
    }

    /// Projects the canonical [`MerkleCodecKind`] for this challenge form.
    #[must_use]
    pub const fn codec_kind(self) -> MerkleCodecKind {
        match self {
            Self::Request { codec_kind, .. } | Self::AuditPacket { codec_kind, .. } => codec_kind,
        }
    }

    /// Returns `true` when this form is `AuditPacket` and `false` when `Request`.
    #[must_use]
    pub const fn is_audit_packet(self) -> bool {
        matches!(self, Self::AuditPacket { .. })
    }
}
