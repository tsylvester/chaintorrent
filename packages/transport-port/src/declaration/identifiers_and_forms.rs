//! Closed identifier spellings, nonzero wire codes, boundary admissions, and `ALL` enumerations for [`super`].

use protocol_products::merkle_commitment::MerkleObjectRole;
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmLocatorScope};

use super::interface::{
    TransportCapabilityField, TransportCapabilityFieldAdmissionReturn,
    TransportCrashRepetitionPolicy, TransportCrashRepetitionPolicyAdmissionReturn,
    TransportDialingOperationKind, TransportDialingOperationKindAdmissionReturn,
    TransportDialingOperationNarrowing, TransportDomain, TransportDomainAdmissionReturn,
    TransportFinalityProfile, TransportFinalityProfileAdmissionReturn, TransportIdentifier,
    TransportIdentifierAdmissionReturn, TransportInputSlot, TransportInputSlotAdmissionReturn,
    TransportObjectKind, TransportObjectKindAdmissionReturn, TransportOperationKind,
    TransportOperationKindAdmissionReturn, TransportPeerDialPolicy,
    TransportPeerDialPolicyAdmissionReturn, TransportPieceVerificationAuthority,
    TransportPieceVerificationAuthorityAdmissionReturn, TransportPostAdmissionRefusalCapability,
    TransportPostAdmissionRefusalCapabilityAdmissionReturn, TransportSlotRelation,
    TransportSlotRelationAdmissionReturn,
};
use super::interface_declaration::{InternalAdmissionReturn, TransportDeclarationError};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: TransportDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(TransportDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: TransportDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(TransportDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed variant by scanning [`Self::ALL`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a boundary `u8` wire code into its owning closed variant by scanning [`Self::ALL`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = TransportDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = TransportDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

macro_rules! impl_closed_identifier {
    (
        $ty:ty,
        $ret:ty,
        $domain:expr,
        $count:literal,
        [$(($variant:ident, $name:literal, $code:literal)),+ $(,)?]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in ascending wire-code order.
            pub const ALL: [Self; $count] = [$(Self::$variant),+];

            /// Total canonical lowercase snake-case spelling for this closed identifier.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved outside [`Self::ALL`]).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $(Self::$variant => $code,)+
                }
            }
        }

        impl_closed_identifier_admissions!($ty, $ret, $domain);
    };
}

impl TransportDomain {
    /// Complete ordered array of all thirteen closed [`TransportDomain`] variants.
    pub const ALL: [Self; 13] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::ObjectKind,
        Self::OperationKind,
        Self::InputSlot,
        Self::SlotRelation,
        Self::VerificationAuthority,
        Self::FinalityProfile,
        Self::CrashRepetitionPolicy,
        Self::PostAdmissionRefusalCapability,
        Self::CapabilityField,
        Self::PeerDialPolicy,
        Self::DialingOperationKind,
    ];

    /// Total canonical lowercase snake-case spelling for this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "member_identifier",
            Self::ObjectKind => "object_kind",
            Self::OperationKind => "operation_kind",
            Self::InputSlot => "input_slot",
            Self::SlotRelation => "slot_relation",
            Self::VerificationAuthority => "verification_authority",
            Self::FinalityProfile => "finality_profile",
            Self::CrashRepetitionPolicy => "crash_repetition_policy",
            Self::PostAdmissionRefusalCapability => "post_admission_refusal_capability",
            Self::CapabilityField => "capability_field",
            Self::PeerDialPolicy => "peer_dial_policy",
            Self::DialingOperationKind => "dialing_operation_kind",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=13_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::MemberIdentifier => 2_u8,
            Self::ObjectKind => 3_u8,
            Self::OperationKind => 4_u8,
            Self::InputSlot => 5_u8,
            Self::SlotRelation => 6_u8,
            Self::VerificationAuthority => 7_u8,
            Self::FinalityProfile => 8_u8,
            Self::CrashRepetitionPolicy => 9_u8,
            Self::PostAdmissionRefusalCapability => 10_u8,
            Self::CapabilityField => 11_u8,
            Self::PeerDialPolicy => 12_u8,
            Self::DialingOperationKind => 13_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    TransportDomain,
    TransportDomainAdmissionReturn,
    TransportDomain::Domain
);

impl_closed_identifier!(
    TransportIdentifier,
    TransportIdentifierAdmissionReturn,
    TransportDomain::MemberIdentifier,
    1,
    [(Rqbit, "rqbit", 1_u8)]
);

impl TransportObjectKind {
    /// Complete ordered array of all three closed [`TransportObjectKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::DeploymentCiphertext,
        Self::HeaderSidecar,
        Self::RootScopedCiphertext,
    ];

    /// Total canonical lowercase snake-case spelling for this swarm object kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentCiphertext => "deployment_ciphertext",
            Self::HeaderSidecar => "header_sidecar",
            Self::RootScopedCiphertext => "root_scoped_ciphertext",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeploymentCiphertext => 1_u8,
            Self::HeaderSidecar => 2_u8,
            Self::RootScopedCiphertext => 3_u8,
        }
    }

    /// Projects the [`MerkleObjectRole`] enforced on Merkle commitment products for this object kind.
    #[must_use]
    pub const fn merkle_object_role(self) -> MerkleObjectRole {
        match self {
            Self::DeploymentCiphertext | Self::RootScopedCiphertext => MerkleObjectRole::Ciphertext,
            Self::HeaderSidecar => MerkleObjectRole::Sidecar,
        }
    }

    /// Projects the [`SwarmLocatorScope`] enforced on `SwarmLocatorProduct` bindings for this object kind.
    #[must_use]
    pub const fn locator_scope(self) -> SwarmLocatorScope {
        match self {
            Self::DeploymentCiphertext => SwarmLocatorScope::DeploymentCiphertext,
            Self::HeaderSidecar => SwarmLocatorScope::DeploymentSidecar,
            Self::RootScopedCiphertext => SwarmLocatorScope::RootOnly,
        }
    }
}

impl_closed_identifier_admissions!(
    TransportObjectKind,
    TransportObjectKindAdmissionReturn,
    TransportDomain::ObjectKind
);

impl TransportOperationKind {
    /// Complete ordered array of all three cohesive [`TransportOperationKind`] variants.
    pub const ALL: [Self; 3] = [
        Self::TranslateRootToLocator,
        Self::AcquireVerifiedPieces,
        Self::StageVerifiedObjectForSeeding,
    ];

    /// Total canonical lowercase snake-case spelling for this operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TranslateRootToLocator => "translate_root_to_locator",
            Self::AcquireVerifiedPieces => "acquire_verified_pieces",
            Self::StageVerifiedObjectForSeeding => "stage_verified_object_for_seeding",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TranslateRootToLocator => 1_u8,
            Self::AcquireVerifiedPieces => 2_u8,
            Self::StageVerifiedObjectForSeeding => 3_u8,
        }
    }

    /// Returns whether this transport operation dials or accepts remote network peers.
    #[must_use]
    pub const fn uses_network_peers(self) -> bool {
        match self {
            Self::TranslateRootToLocator => false,
            Self::AcquireVerifiedPieces | Self::StageVerifiedObjectForSeeding => true,
        }
    }
}

impl_closed_identifier_admissions!(
    TransportOperationKind,
    TransportOperationKindAdmissionReturn,
    TransportDomain::OperationKind
);

impl TransportInputSlot {
    /// Complete ordered array of all five closed [`TransportInputSlot`] variants.
    pub const ALL: [Self; 5] = [
        Self::ObjectTarget,
        Self::Outboard,
        Self::VerifiedPieces,
        Self::SwarmLocators,
        Self::CandidatePeers,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ObjectTarget => "object_target",
            Self::Outboard => "outboard",
            Self::VerifiedPieces => "verified_pieces",
            Self::SwarmLocators => "swarm_locators",
            Self::CandidatePeers => "candidate_peers",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ObjectTarget => 1_u8,
            Self::Outboard => 2_u8,
            Self::VerifiedPieces => 3_u8,
            Self::SwarmLocators => 4_u8,
            Self::CandidatePeers => 5_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    TransportInputSlot,
    TransportInputSlotAdmissionReturn,
    TransportDomain::InputSlot
);

impl TransportSlotRelation {
    /// Complete ordered array of all five mandatory [`TransportSlotRelation`] variants.
    pub const ALL: [Self; 5] = [
        Self::TargetAndOutboardShareSchemeAndRoot,
        Self::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent,
        Self::TargetAndLocatorsShareScopeIdentitiesAndRoot,
        Self::TargetAndCandidatePeersShareSchemeAndRoot,
        Self::VerifiedPiecesCoverRequestedGeometrySpans,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TargetAndOutboardShareSchemeAndRoot => {
                "target_and_outboard_share_scheme_and_root"
            }
            Self::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent => {
                "target_and_verified_slices_share_role_scheme_root_and_extent"
            }
            Self::TargetAndLocatorsShareScopeIdentitiesAndRoot => {
                "target_and_locators_share_scope_identities_and_root"
            }
            Self::TargetAndCandidatePeersShareSchemeAndRoot => {
                "target_and_candidate_peers_share_scheme_and_root"
            }
            Self::VerifiedPiecesCoverRequestedGeometrySpans => {
                "verified_pieces_cover_requested_geometry_spans"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TargetAndOutboardShareSchemeAndRoot => 1_u8,
            Self::TargetAndVerifiedSlicesShareRoleSchemeRootAndExtent => 2_u8,
            Self::TargetAndLocatorsShareScopeIdentitiesAndRoot => 3_u8,
            Self::TargetAndCandidatePeersShareSchemeAndRoot => 4_u8,
            Self::VerifiedPiecesCoverRequestedGeometrySpans => 5_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    TransportSlotRelation,
    TransportSlotRelationAdmissionReturn,
    TransportDomain::SlotRelation
);

impl_closed_identifier!(
    TransportPieceVerificationAuthority,
    TransportPieceVerificationAuthorityAdmissionReturn,
    TransportDomain::VerificationAuthority,
    1,
    [(StreamingMerkleRootOnly, "streaming_merkle_root_only", 1_u8)]
);

impl_closed_identifier!(
    TransportFinalityProfile,
    TransportFinalityProfileAdmissionReturn,
    TransportDomain::FinalityProfile,
    1,
    [(NonIrreversible, "non_irreversible", 1_u8)]
);

impl TransportFinalityProfile {
    /// Returns whether `transport-port` performs durable irreversible side effects (`false`).
    #[must_use]
    pub const fn performs_irreversible_side_effect(self) -> bool {
        match self {
            Self::NonIrreversible => false,
        }
    }
}

impl_closed_identifier!(
    TransportCrashRepetitionPolicy,
    TransportCrashRepetitionPolicyAdmissionReturn,
    TransportDomain::CrashRepetitionPolicy,
    1,
    [(
        IdempotentRetryableByPieceWindow,
        "idempotent_retryable_by_piece_window",
        1_u8
    )]
);

impl_closed_identifier!(
    TransportPostAdmissionRefusalCapability,
    TransportPostAdmissionRefusalCapabilityAdmissionReturn,
    TransportDomain::PostAdmissionRefusalCapability,
    1,
    [(
        CanRaiseValueOrPreEffectFailure,
        "can_raise_value_or_pre_effect_failure",
        1_u8
    )]
);

impl TransportPostAdmissionRefusalCapability {
    /// Returns whether an adapter can raise `ValueRefusal` or `PreEffectFailure` after plan admission (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(self) -> bool {
        match self {
            Self::CanRaiseValueOrPreEffectFailure => true,
        }
    }
}

impl TransportCapabilityField {
    /// Complete ordered array of all thirteen closed [`TransportCapabilityField`] variants.
    pub const ALL: [Self; 13] = [
        Self::AllowedOperations,
        Self::AllowedObjectKinds,
        Self::AllowedLocatorKinds,
        Self::AllowedPeerDialPolicies,
        Self::SupportedOperations,
        Self::AcceptedObjectKinds,
        Self::AcceptedCommitmentSchemes,
        Self::AcceptedLocatorKinds,
        Self::AcceptedMerkleCodecs,
        Self::AcceptedSwarmCodecs,
        Self::AcceptedGeometryForms,
        Self::AcceptedPeerDialPolicies,
        Self::RequiredSlotRelations,
    ];

    /// Total canonical lowercase snake-case spelling for this capability-set field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AllowedOperations => "allowed_operations",
            Self::AllowedObjectKinds => "allowed_object_kinds",
            Self::AllowedLocatorKinds => "allowed_locator_kinds",
            Self::AllowedPeerDialPolicies => "allowed_peer_dial_policies",
            Self::SupportedOperations => "supported_operations",
            Self::AcceptedObjectKinds => "accepted_object_kinds",
            Self::AcceptedCommitmentSchemes => "accepted_commitment_schemes",
            Self::AcceptedLocatorKinds => "accepted_locator_kinds",
            Self::AcceptedMerkleCodecs => "accepted_merkle_codecs",
            Self::AcceptedSwarmCodecs => "accepted_swarm_codecs",
            Self::AcceptedGeometryForms => "accepted_geometry_forms",
            Self::AcceptedPeerDialPolicies => "accepted_peer_dial_policies",
            Self::RequiredSlotRelations => "required_slot_relations",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=13_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AllowedOperations => 1_u8,
            Self::AllowedObjectKinds => 2_u8,
            Self::AllowedLocatorKinds => 3_u8,
            Self::AllowedPeerDialPolicies => 4_u8,
            Self::SupportedOperations => 5_u8,
            Self::AcceptedObjectKinds => 6_u8,
            Self::AcceptedCommitmentSchemes => 7_u8,
            Self::AcceptedLocatorKinds => 8_u8,
            Self::AcceptedMerkleCodecs => 9_u8,
            Self::AcceptedSwarmCodecs => 10_u8,
            Self::AcceptedGeometryForms => 11_u8,
            Self::AcceptedPeerDialPolicies => 12_u8,
            Self::RequiredSlotRelations => 13_u8,
        }
    }
}

impl_closed_identifier_admissions!(
    TransportCapabilityField,
    TransportCapabilityFieldAdmissionReturn,
    TransportDomain::CapabilityField
);

impl_closed_identifier!(
    TransportPeerDialPolicy,
    TransportPeerDialPolicyAdmissionReturn,
    TransportDomain::PeerDialPolicy,
    2,
    [
        (LocalNetworkAdmitted, "local_network_admitted", 1_u8),
        (GlobalUnicastAdmitted, "global_unicast_admitted", 2_u8),
    ]
);

impl TransportPeerDialPolicy {
    /// Maps this bogon-filtered transport peer dial policy infallibly onto [`CandidatePeerPolicy`].
    #[must_use]
    pub const fn into_candidate_peer_policy(self) -> CandidatePeerPolicy {
        match self {
            Self::LocalNetworkAdmitted => CandidatePeerPolicy::LocalNetworkAdmitted,
            Self::GlobalUnicastAdmitted => CandidatePeerPolicy::GlobalUnicastAdmitted,
        }
    }
}

impl_closed_identifier!(
    TransportDialingOperationKind,
    TransportDialingOperationKindAdmissionReturn,
    TransportDomain::DialingOperationKind,
    2,
    [
        (AcquireVerifiedPieces, "acquire_verified_pieces", 1_u8),
        (
            StageVerifiedObjectForSeeding,
            "stage_verified_object_for_seeding",
            2_u8
        ),
    ]
);

impl TransportDialingOperationKind {
    /// Maps this dialing operation identifier infallibly onto [`TransportOperationKind`].
    #[must_use]
    pub const fn into_operation_kind(self) -> TransportOperationKind {
        match self {
            Self::AcquireVerifiedPieces => TransportOperationKind::AcquireVerifiedPieces,
            Self::StageVerifiedObjectForSeeding => {
                TransportOperationKind::StageVerifiedObjectForSeeding
            }
        }
    }

    /// Consumes [`TransportOperationKind`] and partitions translation-only from dialing operations in a single exhaustive match.
    #[must_use]
    pub const fn narrow(
        operation_kind: TransportOperationKind,
    ) -> TransportDialingOperationNarrowing {
        match operation_kind {
            TransportOperationKind::TranslateRootToLocator => {
                TransportDialingOperationNarrowing::TranslationOnly(
                    TransportOperationKind::TranslateRootToLocator,
                )
            }
            TransportOperationKind::AcquireVerifiedPieces => {
                TransportDialingOperationNarrowing::Dialing(Self::AcquireVerifiedPieces)
            }
            TransportOperationKind::StageVerifiedObjectForSeeding => {
                TransportDialingOperationNarrowing::Dialing(Self::StageVerifiedObjectForSeeding)
            }
        }
    }
}
