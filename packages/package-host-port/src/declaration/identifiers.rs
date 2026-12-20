//! Implementations for all closed identifiers, release rank, and form descriptors in [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use super::interface::{
    AliasEvidenceKind, AliasEvidenceKindAdmissionReturn, AliasEvidencePolicy,
    AliasEvidencePolicyAdmissionReturn, ClientEvidenceAliasFormDescriptor, DistTagsTrustClass,
    DistTagsTrustClassAdmissionReturn, IntegrityAlgorithmIdentifier,
    IntegrityAlgorithmIdentifierAdmissionReturn, LoopbackHttpMethod,
    LoopbackHttpMethodAdmissionReturn, LoopbackRegistryFormDescriptor, MetadataStorePolicy,
    MetadataStorePolicyAdmissionReturn, NAMESPACE_ID_BYTE_LENGTH, PackageHostAuthorityScope,
    PackageHostAuthorityScopeAdmissionReturn, PackageHostCrashRepetition,
    PackageHostCrashRepetitionAdmissionReturn, PackageHostCrossSlotRelation,
    PackageHostCrossSlotRelationAdmissionReturn, PackageHostDeclarationError, PackageHostDomain,
    PackageHostDomainAdmissionReturn, PackageHostEffectPosture,
    PackageHostEffectPostureAdmissionReturn, PackageHostEncodingVersion,
    PackageHostEncodingVersionAdmissionReturn, PackageHostIdentifier,
    PackageHostIdentifierAdmissionReturn, PackageHostInheritedProperty,
    PackageHostInheritedPropertyAdmissionReturn, PackageHostInnerSelection,
    PackageHostInnerSelectionAdmissionReturn, PackageHostInputSlot,
    PackageHostInputSlotAdmissionReturn, PackageHostOperationKind,
    PackageHostOperationKindAdmissionReturn, PackageHostOutputSlot,
    PackageHostOutputSlotAdmissionReturn, PackageNamespaceIdentifier,
    PackageNamespaceIdentifierAdmissionReturn, PackageVersionReleaseRank,
    PortablePackumentFormDescriptor, UpstreamRegistryAvailability,
    UpstreamRegistryAvailabilityAdmissionReturn,
};

const NPM_NAMESPACE_ID_BYTES32: [u8; NAMESPACE_ID_BYTE_LENGTH] =
    *b"chaintorrent.namespace.npm\0\0\0\0\0\0";

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PackageHostDomain,
    candidate: &str,
) -> Result<T, PackageHostDeclarationError> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(PackageHostDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: PackageHostDomain,
    wire_code: u8,
) -> Result<T, PackageHostDeclarationError> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(PackageHostDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier {
    (
        $ty:ident,
        $ret:ident,
        $domain:expr,
        $count:expr,
        [ $( ($variant:ident, $name:literal, $code:literal) ),+ $(,)? ]
    ) => {
        impl $ty {
            /// Complete ordered array of all closed variants in strictly ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $count] = [ $( Self::$variant ),+ ];

            /// Total canonical lowercase snake-case spelling for this variant.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $name, )+
                }
            }

            /// Boundary text admission mapping a canonical spelling onto its owning variant.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Distinct nonzero `u8` wire code (`0_u8` reserved and refused).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )+
                }
            }

            /// Boundary wire-code admission mapping a nonzero `u8` wire byte onto its owning variant.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = PackageHostDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = PackageHostDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_closed_identifier!(
    PackageHostDomain,
    PackageHostDomainAdmissionReturn,
    PackageHostDomain::Domain,
    20,
    [
        (Domain, "domain", 1_u8),
        (MemberIdentifier, "member_identifier", 2_u8),
        (EncodingVersion, "encoding_version", 3_u8),
        (Namespace, "namespace", 4_u8),
        (HttpMethod, "http_method", 5_u8),
        (AuthorityScope, "authority_scope", 6_u8),
        (AliasEvidencePolicy, "alias_evidence_policy", 7_u8),
        (AliasEvidenceKind, "alias_evidence_kind", 8_u8),
        (MetadataStorePolicy, "metadata_store_policy", 9_u8),
        (DistTagsTrustClass, "dist_tags_trust_class", 10_u8),
        (UpstreamAvailability, "upstream_availability", 11_u8),
        (IntegrityAlgorithm, "integrity_algorithm", 12_u8),
        (OperationKind, "operation_kind", 13_u8),
        (InputSlot, "input_slot", 14_u8),
        (OutputSlot, "output_slot", 15_u8),
        (InheritedProperty, "inherited_property", 16_u8),
        (CrossSlotRelation, "cross_slot_relation", 17_u8),
        (InnerSelection, "inner_selection", 18_u8),
        (EffectPosture, "effect_posture", 19_u8),
        (CrashRepetition, "crash_repetition", 20_u8),
    ]
);

impl_closed_identifier!(
    PackageHostIdentifier,
    PackageHostIdentifierAdmissionReturn,
    PackageHostDomain::MemberIdentifier,
    1,
    [(Npm, "npm", 1_u8)]
);

impl_closed_identifier!(
    PackageHostEncodingVersion,
    PackageHostEncodingVersionAdmissionReturn,
    PackageHostDomain::EncodingVersion,
    1,
    [(V1, "v1", 1_u8)]
);

impl_closed_identifier!(
    PackageNamespaceIdentifier,
    PackageNamespaceIdentifierAdmissionReturn,
    PackageHostDomain::Namespace,
    1,
    [(Npm, "npm", 1_u8)]
);

impl PackageNamespaceIdentifier {
    /// Fixed non-zero `32`-byte domain tag keying append-only ledger `AliasRecord` lookups without deriving asset identity from package names.
    #[must_use]
    pub const fn namespace_id_bytes32(self) -> [u8; NAMESPACE_ID_BYTE_LENGTH] {
        match self {
            Self::Npm => NPM_NAMESPACE_ID_BYTES32,
        }
    }
}

impl_closed_identifier!(
    LoopbackHttpMethod,
    LoopbackHttpMethodAdmissionReturn,
    PackageHostDomain::HttpMethod,
    2,
    [(Get, "get", 1_u8), (Head, "head", 2_u8)]
);

impl_closed_identifier!(
    PackageHostAuthorityScope,
    PackageHostAuthorityScopeAdmissionReturn,
    PackageHostDomain::AuthorityScope,
    1,
    [(
        ReadOnlyResolutionAndCasServe,
        "read_only_resolution_and_cas_serve",
        1_u8
    )]
);

impl_closed_identifier!(
    AliasEvidencePolicy,
    AliasEvidencePolicyAdmissionReturn,
    PackageHostDomain::AliasEvidencePolicy,
    2,
    [
        (
            SignedStatementOrDecryptedIntegrity,
            "signed_statement_or_decrypted_integrity",
            1_u8
        ),
        (SignedStatementOnly, "signed_statement_only", 2_u8),
    ]
);

impl_closed_identifier!(
    AliasEvidenceKind,
    AliasEvidenceKindAdmissionReturn,
    PackageHostDomain::AliasEvidenceKind,
    2,
    [
        (VerifiedSignedStatement, "verified_signed_statement", 1_u8),
        (
            VerifiedDecryptedIntegrity,
            "verified_decrypted_integrity",
            2_u8
        ),
    ]
);

impl AliasEvidenceKind {
    /// Returns `true` when this client-held evidence kind satisfies the declared [`AliasEvidencePolicy`].
    #[must_use]
    pub const fn satisfies_policy(self, policy: AliasEvidencePolicy) -> bool {
        match (self, policy) {
            (
                Self::VerifiedSignedStatement,
                AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity
                | AliasEvidencePolicy::SignedStatementOnly,
            ) => true,
            (
                Self::VerifiedDecryptedIntegrity,
                AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            ) => true,
            (Self::VerifiedDecryptedIntegrity, AliasEvidencePolicy::SignedStatementOnly) => false,
        }
    }
}

impl_closed_identifier!(
    MetadataStorePolicy,
    MetadataStorePolicyAdmissionReturn,
    PackageHostDomain::MetadataStorePolicy,
    1,
    [(ZeroLocalMetadataStore, "zero_local_metadata_store", 1_u8)]
);

impl_closed_identifier!(
    DistTagsTrustClass,
    DistTagsTrustClassAdmissionReturn,
    PackageHostDomain::DistTagsTrustClass,
    1,
    [(
        BestEffortMutableSourceState,
        "best_effort_mutable_source_state",
        1_u8
    )]
);

impl_closed_identifier!(
    UpstreamRegistryAvailability,
    UpstreamRegistryAvailabilityAdmissionReturn,
    PackageHostDomain::UpstreamAvailability,
    2,
    [(Available, "available", 1_u8), (Outage, "outage", 2_u8)]
);

impl_closed_identifier!(
    IntegrityAlgorithmIdentifier,
    IntegrityAlgorithmIdentifierAdmissionReturn,
    PackageHostDomain::IntegrityAlgorithm,
    1,
    [(Sha512, "sha512", 1_u8)]
);

impl_closed_identifier!(
    PackageHostOperationKind,
    PackageHostOperationKindAdmissionReturn,
    PackageHostDomain::OperationKind,
    3,
    [
        (ServeLoopbackRequest, "serve_loopback_request", 1_u8),
        (
            ResolveClientEvidenceAlias,
            "resolve_client_evidence_alias",
            2_u8
        ),
        (
            SynthesizePortablePackument,
            "synthesize_portable_packument",
            3_u8
        ),
    ]
);

impl_closed_identifier!(
    PackageHostInputSlot,
    PackageHostInputSlotAdmissionReturn,
    PackageHostDomain::InputSlot,
    3,
    [
        (LoopbackInboundRequest, "loopback_inbound_request", 1_u8),
        (AliasLookupQuery, "alias_lookup_query", 2_u8),
        (PackumentSynthesisInput, "packument_synthesis_input", 3_u8),
    ]
);

impl PackageHostInputSlot {
    /// Returns `None` for every input slot because `XA-02` forbids single-use secret or nonce authority on package-host stages.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::LoopbackInboundRequest
            | Self::AliasLookupQuery
            | Self::PackumentSynthesisInput => None,
        }
    }
}

impl_closed_identifier!(
    PackageHostOutputSlot,
    PackageHostOutputSlotAdmissionReturn,
    PackageHostDomain::OutputSlot,
    3,
    [
        (LoopbackOutboundResponse, "loopback_outbound_response", 1_u8),
        (AliasResolutionRecord, "alias_resolution_record", 2_u8),
        (
            AssembledPortablePackument,
            "assembled_portable_packument",
            3_u8
        ),
    ]
);

impl_closed_identifier!(
    PackageHostInheritedProperty,
    PackageHostInheritedPropertyAdmissionReturn,
    PackageHostDomain::InheritedProperty,
    8,
    [
        (Namespace, "namespace", 1_u8),
        (AuthorityScope, "authority_scope", 2_u8),
        (EvidencePolicy, "evidence_policy", 3_u8),
        (MetadataStorePolicy, "metadata_store_policy", 4_u8),
        (DistTagsTrustClass, "dist_tags_trust_class", 5_u8),
        (UpstreamAvailability, "upstream_availability", 6_u8),
        (CommitmentScheme, "commitment_scheme", 7_u8),
        (DeploymentIdForm, "deployment_id_form", 8_u8),
    ]
);

impl_closed_identifier!(
    PackageHostCrossSlotRelation,
    PackageHostCrossSlotRelationAdmissionReturn,
    PackageHostDomain::CrossSlotRelation,
    6,
    [
        (NamespaceAgreement, "namespace_agreement", 1_u8),
        (AuthorityScopeAgreement, "authority_scope_agreement", 2_u8),
        (
            PlaintextCtMerkle512CommitmentAgreement,
            "plaintext_ct_merkle_512_commitment_agreement",
            3_u8
        ),
        (
            CanonicalDeploymentIdFormAgreement,
            "canonical_deployment_id_form_agreement",
            4_u8
        ),
        (EvidencePolicyAgreement, "evidence_policy_agreement", 5_u8),
        (
            ZeroMetadataStorePortabilityAgreement,
            "zero_metadata_store_portability_agreement",
            6_u8
        ),
    ]
);

impl_closed_identifier!(
    PackageHostInnerSelection,
    PackageHostInnerSelectionAdmissionReturn,
    PackageHostDomain::InnerSelection,
    3,
    [
        (Hashing, "hashing", 1_u8),
        (Storage, "storage", 2_u8),
        (Cas, "cas", 3_u8),
    ]
);

impl_closed_identifier!(
    PackageHostEffectPosture,
    PackageHostEffectPostureAdmissionReturn,
    PackageHostDomain::EffectPosture,
    1,
    [(ReadOnlyNonIrreversible, "read_only_non_irreversible", 1_u8)]
);

impl PackageHostEffectPosture {
    /// Returns `false` because package-host members perform strictly read-only, non-irreversible work.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::ReadOnlyNonIrreversible => false,
        }
    }
}

impl_closed_identifier!(
    PackageHostCrashRepetition,
    PackageHostCrashRepetitionAdmissionReturn,
    PackageHostDomain::CrashRepetition,
    1,
    [(SafeReadOnlyRepeatable, "safe_read_only_repeatable", 1_u8)]
);

impl PackageVersionReleaseRank {
    /// Complete ordered array of all [`PackageVersionReleaseRank`] variants (`Prerelease < Stable`).
    pub const ALL: [Self; 2] = [Self::Prerelease, Self::Stable];

    /// Total canonical lowercase snake-case spelling for this release rank.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Prerelease => "prerelease",
            Self::Stable => "stable",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Prerelease => 1_u8,
            Self::Stable => 2_u8,
        }
    }
}

impl LoopbackRegistryFormDescriptor {
    /// Distinct nonzero `u8` wire code (`1_u8` for `InboundRequest`, `2_u8` for `OutboundResponse`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InboundRequest { .. } => 1_u8,
            Self::OutboundResponse { .. } => 2_u8,
        }
    }

    /// Declared package namespace for this form descriptor.
    #[must_use]
    pub const fn namespace(self) -> PackageNamespaceIdentifier {
        match self {
            Self::InboundRequest { namespace, .. } | Self::OutboundResponse { namespace, .. } => {
                namespace
            }
        }
    }

    /// Always returns `None` under `XA-02` least-authority isolation.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::InboundRequest { .. } | Self::OutboundResponse { .. } => None,
        }
    }
}

impl ClientEvidenceAliasFormDescriptor {
    /// Distinct nonzero `u8` wire code (`1_u8` for `LookupQuery`, `2_u8` for `ResolutionRecord`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LookupQuery { .. } => 1_u8,
            Self::ResolutionRecord { .. } => 2_u8,
        }
    }

    /// Declared package namespace for this form descriptor.
    #[must_use]
    pub const fn namespace(self) -> PackageNamespaceIdentifier {
        match self {
            Self::LookupQuery { namespace, .. } | Self::ResolutionRecord { namespace, .. } => {
                namespace
            }
        }
    }

    /// Always returns `None` under `XA-02` least-authority isolation.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::LookupQuery { .. } | Self::ResolutionRecord { .. } => None,
        }
    }
}

impl PortablePackumentFormDescriptor {
    /// Distinct nonzero `u8` wire code (`1_u8` for `SynthesisInput`, `2_u8` for `AssembledPackument`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SynthesisInput { .. } => 1_u8,
            Self::AssembledPackument { .. } => 2_u8,
        }
    }

    /// Declared package namespace for this form descriptor.
    #[must_use]
    pub const fn namespace(self) -> PackageNamespaceIdentifier {
        match self {
            Self::SynthesisInput { namespace, .. } | Self::AssembledPackument { namespace, .. } => {
                namespace
            }
        }
    }

    /// Always returns `None` under `XA-02` least-authority isolation.
    #[must_use]
    pub const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::SynthesisInput { .. } | Self::AssembledPackument { .. } => None,
        }
    }
}
