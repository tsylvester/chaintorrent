//! Closed bounded output form-descriptor `ALL` slices, input-slot scheme inheritance, and shared-product `CandidatePeerForm` projections for [`super`].

use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerPolicy, DiscoverySourceId, SwarmCodecKind,
};

use super::interface::{
    DiscoveryAdmittedPeerPolicy, DiscoveryCandidatePeerSetForm, DiscoveryIdentifier,
    DiscoveryInputSlot, DiscoveryLocatorQueryForm, DiscoveryMemberOutputForm,
};

macro_rules! expand_member_output_forms {
    ($($variant:ident),+ $(,)?) => {
        [
            $(
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Local,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Local,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Local,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Local,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Dht,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Dht,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Dht,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Dht,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Pex,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Pex,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Pex,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Pex,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Tracker,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Tracker,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Tracker,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::Tracker,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::SeederMap,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::SeederMap,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::SeederMap,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::FieldFrame,
                },
                DiscoveryMemberOutputForm::$variant {
                    source: DiscoveryIdentifier::SeederMap,
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }
            ),+
        ]
    };
}

impl DiscoveryMemberOutputForm {
    /// Complete ordered array of all `60` closed [`DiscoveryMemberOutputForm`] variants in derived `Ord` order.
    pub const ALL: [Self; 60] =
        expand_member_output_forms!(ObservedUnfiltered, LocalNetwork, GlobalUnicast);

    /// Constructs a member output form descriptor from source identifier, emission policy, inherited `scheme_id`, and `codec_kind`.
    #[must_use]
    pub const fn from_member_policy(
        source: DiscoveryIdentifier,
        policy: CandidatePeerPolicy,
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
    ) -> Self {
        match policy {
            CandidatePeerPolicy::ObservedUnfiltered => Self::ObservedUnfiltered {
                source,
                scheme_id,
                codec_kind,
            },
            CandidatePeerPolicy::LocalNetworkAdmitted => Self::LocalNetwork {
                source,
                scheme_id,
                codec_kind,
            },
            CandidatePeerPolicy::GlobalUnicastAdmitted => Self::GlobalUnicast {
                source,
                scheme_id,
                codec_kind,
            },
        }
    }

    /// Projects the emitting [`DiscoveryIdentifier`].
    #[must_use]
    pub const fn source(self) -> DiscoveryIdentifier {
        match self {
            Self::ObservedUnfiltered { source, .. }
            | Self::LocalNetwork { source, .. }
            | Self::GlobalUnicast { source, .. } => source,
        }
    }

    /// Projects the shared-product [`DiscoverySourceId`] paired with `self.source()`.
    #[must_use]
    pub const fn source_id(self) -> DiscoverySourceId {
        self.source().source_id()
    }

    /// Projects the [`CandidatePeerPolicy`] declared by this member output form.
    #[must_use]
    pub const fn policy(self) -> CandidatePeerPolicy {
        match self {
            Self::ObservedUnfiltered { .. } => CandidatePeerPolicy::ObservedUnfiltered,
            Self::LocalNetwork { .. } => CandidatePeerPolicy::LocalNetworkAdmitted,
            Self::GlobalUnicast { .. } => CandidatePeerPolicy::GlobalUnicastAdmitted,
        }
    }

    /// Projects the [`CommitmentSchemeId`] inherited from [`DiscoveryInputSlot::LocatorQuery`].
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::ObservedUnfiltered { scheme_id, .. }
            | Self::LocalNetwork { scheme_id, .. }
            | Self::GlobalUnicast { scheme_id, .. } => scheme_id,
        }
    }

    /// Projects the [`SwarmCodecKind`] declared by this member output form.
    #[must_use]
    pub const fn codec_kind(self) -> SwarmCodecKind {
        match self {
            Self::ObservedUnfiltered { codec_kind, .. }
            | Self::LocalNetwork { codec_kind, .. }
            | Self::GlobalUnicast { codec_kind, .. } => codec_kind,
        }
    }

    /// Identifies the named input slot ([`DiscoveryInputSlot::LocatorQuery`]) from which `scheme_id` is inherited.
    #[must_use]
    pub const fn inherited_scheme_slot(self) -> DiscoveryInputSlot {
        let _ = self;
        DiscoveryInputSlot::LocatorQuery
    }

    /// Projects the shared-product [`CandidatePeerForm`] governing batch candidate elements.
    #[must_use]
    pub const fn candidate_peer_form(self) -> CandidatePeerForm {
        match self {
            Self::ObservedUnfiltered {
                scheme_id,
                codec_kind,
                ..
            } => CandidatePeerForm::ObservedUnfiltered {
                scheme_id,
                codec_kind,
            },
            Self::LocalNetwork {
                scheme_id,
                codec_kind,
                ..
            } => CandidatePeerForm::LocalNetworkAdmitted {
                scheme_id,
                codec_kind,
            },
            Self::GlobalUnicast {
                scheme_id,
                codec_kind,
                ..
            } => CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id,
                codec_kind,
            },
        }
    }
}

impl DiscoveryCandidatePeerSetForm {
    /// Complete ordered array of all `8` closed [`DiscoveryCandidatePeerSetForm`] variants in derived `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::LocalNetwork {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::LocalNetwork {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::LocalNetwork {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::LocalNetwork {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::GlobalUnicast {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::GlobalUnicast {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        Self::GlobalUnicast {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        Self::GlobalUnicast {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
    ];

    /// Constructs an admitted stage output form descriptor from `admitted_policy`, `scheme_id`, and `codec_kind`.
    #[must_use]
    pub const fn from_admitted_policy(
        admitted_policy: DiscoveryAdmittedPeerPolicy,
        scheme_id: CommitmentSchemeId,
        codec_kind: SwarmCodecKind,
    ) -> Self {
        match admitted_policy {
            DiscoveryAdmittedPeerPolicy::LocalNetwork => Self::LocalNetwork {
                scheme_id,
                codec_kind,
            },
            DiscoveryAdmittedPeerPolicy::GlobalUnicast => Self::GlobalUnicast {
                scheme_id,
                codec_kind,
            },
        }
    }

    /// Constructs an admitted stage output form inheriting `scheme_id` from `query_form` on [`DiscoveryInputSlot::LocatorQuery`].
    #[must_use]
    pub const fn from_stage_and_query(
        admitted_policy: DiscoveryAdmittedPeerPolicy,
        query_form: DiscoveryLocatorQueryForm,
        output_codec_kind: SwarmCodecKind,
    ) -> Self {
        Self::from_admitted_policy(admitted_policy, query_form.scheme_id(), output_codec_kind)
    }

    /// Projects the [`DiscoveryAdmittedPeerPolicy`] declared by this stage output form.
    #[must_use]
    pub const fn admitted_policy(self) -> DiscoveryAdmittedPeerPolicy {
        match self {
            Self::LocalNetwork { .. } => DiscoveryAdmittedPeerPolicy::LocalNetwork,
            Self::GlobalUnicast { .. } => DiscoveryAdmittedPeerPolicy::GlobalUnicast,
        }
    }

    /// Projects the admitted [`CandidatePeerPolicy`] (never `ObservedUnfiltered`).
    #[must_use]
    pub const fn policy(self) -> CandidatePeerPolicy {
        self.admitted_policy().to_candidate_peer_policy()
    }

    /// Projects the [`CommitmentSchemeId`] inherited from [`DiscoveryInputSlot::LocatorQuery`].
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::LocalNetwork { scheme_id, .. } | Self::GlobalUnicast { scheme_id, .. } => {
                scheme_id
            }
        }
    }

    /// Projects the [`SwarmCodecKind`] declared by this stage output form.
    #[must_use]
    pub const fn codec_kind(self) -> SwarmCodecKind {
        match self {
            Self::LocalNetwork { codec_kind, .. } | Self::GlobalUnicast { codec_kind, .. } => {
                codec_kind
            }
        }
    }

    /// Identifies the named input slot ([`DiscoveryInputSlot::LocatorQuery`]) from which `scheme_id` is inherited.
    #[must_use]
    pub const fn inherited_scheme_slot(self) -> DiscoveryInputSlot {
        let _ = self;
        DiscoveryInputSlot::LocatorQuery
    }

    /// Projects the shared-product [`CandidatePeerForm`] governing stage-admitted candidates.
    #[must_use]
    pub const fn candidate_peer_form(self) -> CandidatePeerForm {
        match self {
            Self::LocalNetwork {
                scheme_id,
                codec_kind,
            } => CandidatePeerForm::LocalNetworkAdmitted {
                scheme_id,
                codec_kind,
            },
            Self::GlobalUnicast {
                scheme_id,
                codec_kind,
            } => CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id,
                codec_kind,
            },
        }
    }
}
