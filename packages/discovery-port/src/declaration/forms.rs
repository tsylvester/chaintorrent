//! Closed bounded locator-query input form-descriptor `ALL` slice, bijective shared-product conversions, and scope projections for [`super`].

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind, SwarmLocatorScope,
};

use super::interface::{
    DeploymentScopedLocatorForm, DiscoveryLocatorQueryForm, SwarmLocatorFormNarrowing,
};

impl DeploymentScopedLocatorForm {
    /// Complete ordered array of all `16` closed [`DeploymentScopedLocatorForm`] variants in derived `Ord` order.
    pub const ALL: [Self; 16] = [
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
    ];

    /// Widens this deployment-scoped descriptor onto its paired [`SwarmLocatorForm`] (never `RootOnly`).
    #[must_use]
    pub const fn to_swarm_locator_form(self) -> SwarmLocatorForm {
        match self {
            Self::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            } => SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            },
            Self::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            } => SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            },
            Self::DeploymentSidecar {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            } => SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            },
            Self::DeploymentSidecar {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            } => SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            },
        }
    }

    /// Widens this deployment-scoped descriptor onto its paired [`DiscoveryLocatorQueryForm`] (never `RootOnly`).
    #[must_use]
    pub const fn to_discovery_query_form(self) -> DiscoveryLocatorQueryForm {
        match self {
            Self::DeploymentCiphertext {
                locator_kind,
                scheme_id,
                codec_kind,
                deployment_id_form,
            } => DiscoveryLocatorQueryForm::DeploymentCiphertext {
                locator_kind,
                scheme_id,
                codec_kind,
                deployment_id_form,
            },
            Self::DeploymentSidecar {
                locator_kind,
                scheme_id,
                codec_kind,
                deployment_id_form,
                parameter_set_digest_form,
            } => DiscoveryLocatorQueryForm::DeploymentSidecar {
                locator_kind,
                scheme_id,
                codec_kind,
                deployment_id_form,
                parameter_set_digest_form,
            },
        }
    }

    /// Partitions [`SwarmLocatorForm`] in one exhaustive `match` into [`SwarmLocatorFormNarrowing::RootOnly`] (`8` variants) or [`SwarmLocatorFormNarrowing::DeploymentScoped`] (`16` variants).
    #[must_use]
    pub const fn narrow_swarm_locator_form(form: SwarmLocatorForm) -> SwarmLocatorFormNarrowing {
        match form {
            SwarmLocatorForm::BitTorrentV1RootOnly { .. }
            | SwarmLocatorForm::MerkleStreamRootOnly { .. } => {
                SwarmLocatorFormNarrowing::RootOnly(form)
            }
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            } => SwarmLocatorFormNarrowing::DeploymentScoped(Self::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }),
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            } => SwarmLocatorFormNarrowing::DeploymentScoped(Self::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }),
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            } => SwarmLocatorFormNarrowing::DeploymentScoped(Self::DeploymentSidecar {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            }),
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            } => SwarmLocatorFormNarrowing::DeploymentScoped(Self::DeploymentSidecar {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            }),
        }
    }
}

impl DiscoveryLocatorQueryForm {
    /// Complete ordered array of all `24` closed [`DiscoveryLocatorQueryForm`] variants in derived `Ord` order.
    pub const ALL: [Self; 24] = [
        Self::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::RootOnly {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::RootOnly {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::RootOnly {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::RootOnly {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::RootOnly {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentCiphertext {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
        Self::DeploymentSidecar {
            locator_kind: SwarmLocatorKind::MerkleStreamNative,
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        },
    ];

    /// Maps a [`SwarmLocatorForm`] bijectively onto [`DiscoveryLocatorQueryForm`].
    #[must_use]
    pub const fn from_swarm_locator_form(locator_form: SwarmLocatorForm) -> Self {
        match locator_form {
            SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id,
                codec_kind,
            } => Self::RootOnly {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
            },
            SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id,
                codec_kind,
            } => Self::RootOnly {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
            },
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            } => Self::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            } => Self::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            } => Self::DeploymentSidecar {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
            SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            } => Self::DeploymentSidecar {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            },
        }
    }

    /// Maps this query form descriptor bijectively onto [`SwarmLocatorForm`].
    #[must_use]
    pub const fn swarm_locator_form(self) -> SwarmLocatorForm {
        match self {
            Self::RootOnly {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
            } => SwarmLocatorForm::BitTorrentV1RootOnly {
                scheme_id,
                codec_kind,
            },
            Self::RootOnly {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
            } => SwarmLocatorForm::MerkleStreamRootOnly {
                scheme_id,
                codec_kind,
            },
            Self::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            } => SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id,
                codec_kind,
            },
            Self::DeploymentCiphertext {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            } => SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                scheme_id,
                codec_kind,
            },
            Self::DeploymentSidecar {
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            } => SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id,
                codec_kind,
            },
            Self::DeploymentSidecar {
                locator_kind: SwarmLocatorKind::MerkleStreamNative,
                scheme_id,
                codec_kind,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            } => SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                scheme_id,
                codec_kind,
            },
        }
    }

    /// Projects the [`SwarmLocatorScope`] declared by this query form.
    #[must_use]
    pub const fn scope(self) -> SwarmLocatorScope {
        match self {
            Self::RootOnly { .. } => SwarmLocatorScope::RootOnly,
            Self::DeploymentCiphertext { .. } => SwarmLocatorScope::DeploymentCiphertext,
            Self::DeploymentSidecar { .. } => SwarmLocatorScope::DeploymentSidecar,
        }
    }

    /// Projects the [`SwarmLocatorKind`] declared by this query form.
    #[must_use]
    pub const fn locator_kind(self) -> SwarmLocatorKind {
        match self {
            Self::RootOnly { locator_kind, .. }
            | Self::DeploymentCiphertext { locator_kind, .. }
            | Self::DeploymentSidecar { locator_kind, .. } => locator_kind,
        }
    }

    /// Projects the [`CommitmentSchemeId`] declared by this query form.
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::RootOnly { scheme_id, .. }
            | Self::DeploymentCiphertext { scheme_id, .. }
            | Self::DeploymentSidecar { scheme_id, .. } => scheme_id,
        }
    }

    /// Projects the [`SwarmCodecKind`] declared by this query form.
    #[must_use]
    pub const fn codec_kind(self) -> SwarmCodecKind {
        match self {
            Self::RootOnly { codec_kind, .. }
            | Self::DeploymentCiphertext { codec_kind, .. }
            | Self::DeploymentSidecar { codec_kind, .. } => codec_kind,
        }
    }

    /// Returns `Some(deployment_id_form)` on deployment-scoped variants and `None` on `RootOnly`.
    #[must_use]
    pub const fn deployment_id_form(self) -> Option<DeploymentIdFormDescriptor> {
        match self {
            Self::RootOnly { .. } => None,
            Self::DeploymentCiphertext {
                deployment_id_form, ..
            }
            | Self::DeploymentSidecar {
                deployment_id_form, ..
            } => Some(deployment_id_form),
        }
    }

    /// Returns `Some(parameter_set_digest_form)` on `DeploymentSidecar` and `None` otherwise.
    #[must_use]
    pub const fn parameter_set_digest_form(self) -> Option<ParameterSetDigestFormDescriptor> {
        match self {
            Self::RootOnly { .. } | Self::DeploymentCiphertext { .. } => None,
            Self::DeploymentSidecar {
                parameter_set_digest_form,
                ..
            } => Some(parameter_set_digest_form),
        }
    }

    /// Returns `true` when this query form binds to an authenticated deployment identity.
    #[must_use]
    pub const fn is_deployment_scoped(self) -> bool {
        match self {
            Self::RootOnly { .. } => false,
            Self::DeploymentCiphertext { .. } | Self::DeploymentSidecar { .. } => true,
        }
    }
}
