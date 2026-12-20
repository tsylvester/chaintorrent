//! Unit tests covering closed-set ordering, all twenty closed identifiers, and projections for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    AliasEvidenceKind, AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, DistTagsTrustClass,
    IntegrityAlgorithmIdentifier, LoopbackHttpMethod, LoopbackRegistryFormDescriptor,
    MAX_PRE_PARSE_REQUEST_CEILING_BYTES, MIN_PRE_PARSE_REQUEST_CEILING_BYTES, MetadataStorePolicy,
    PackageHostAuthorityScope, PackageHostCrashRepetition, PackageHostCrossSlotRelation,
    PackageHostDeclarationError, PackageHostDomain, PackageHostEffectPosture,
    PackageHostEncodingVersion, PackageHostIdentifier, PackageHostInheritedProperty,
    PackageHostInnerSelection, PackageHostInputSlot, PackageHostOperationKind,
    PackageHostOutputSlot, PackageNamespaceIdentifier, PackageVersionReleaseRank,
    PortablePackumentFormDescriptor, UpstreamRegistryAvailability,
};
use super::mock::{
    PackageHostFormConformanceCheck, PackageHostInputFormBundleOverrides,
    PackageHostOutputFormBundleOverrides, PackageHostOutputInheritanceOverrides,
    PackageHostStagePlanParamsOverrides, PreParseRequestCeilingConstructorParamsOverrides,
    build_package_host_input_form_bundle, build_package_host_output_form_bundle,
    build_package_host_output_inheritance, build_package_host_stage_plan_params,
    build_pre_parse_request_ceiling,
};

macro_rules! assert_closed_identifier_table {
    ($ty:ty, $domain:expr) => {{
        let all = <$ty>::ALL;
        let ordered: Vec<$ty> = all
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(ordered.as_slice(), &all);
        let mut prev_code = 0_u8;
        for variant in all {
            let code = variant.wire_code();
            assert!(code > prev_code);
            prev_code = code;
            assert_eq!(<$ty>::try_from_name(variant.name()), Ok(variant));
            assert_eq!(<$ty>::try_from(variant.name()), Ok(variant));
            assert_eq!(<$ty>::try_from_wire_code(code), Ok(variant));
            assert_eq!(<$ty>::try_from(code), Ok(variant));
        }
        assert_eq!(
            <$ty>::try_from_name("unrecognized_variant"),
            Err(PackageHostDeclarationError::UnknownIdentifierName {
                domain: $domain,
                unrecognized_name: "unrecognized_variant".to_owned(),
            })
        );
        assert_eq!(
            <$ty>::try_from_wire_code(0_u8),
            Err(PackageHostDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: 0_u8,
            })
        );
        assert_eq!(
            <$ty>::try_from_wire_code(u8::MAX),
            Err(PackageHostDeclarationError::UnknownWireCode {
                domain: $domain,
                wire_code: u8::MAX,
            })
        );
    }};
}

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed identifier enum orders identically to ALL with strictly ascending nonzero wire codes, round-trips name/wire admissions, and refuses unknown names and codes.
/// Arrange: all twenty closed identifier enums, PackageVersionReleaseRank, PackageHostFormConformanceCheck, form descriptors, and stage/bundle types.
/// Act: check BTreeSet ordering, name/wire_code round-trips, unknown refusals, and descriptor/bundle comparisons.
/// Assert: all identifier tables round-trip cleanly, reject 0/255 and unknown strings, and descriptors/bundles order deterministically.
#[test]
fn closed_identifiers_and_descriptors_enforce_canonical_order_and_boundary_admissions() {
    // Arrange
    let min_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(MIN_PRE_PARSE_REQUEST_CEILING_BYTES),
        });
    let max_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(MAX_PRE_PARSE_REQUEST_CEILING_BYTES),
        });
    let inbound_min = LoopbackRegistryFormDescriptor::InboundRequest {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        pre_parse_ceiling: min_ceiling,
    };
    let inbound_max = LoopbackRegistryFormDescriptor::InboundRequest {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        pre_parse_ceiling: max_ceiling,
    };
    let outbound = LoopbackRegistryFormDescriptor::OutboundResponse {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
    };
    let plan_serve = build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides {
        operation_kind: Some(PackageHostOperationKind::ServeLoopbackRequest),
        ..PackageHostStagePlanParamsOverrides::default()
    });
    let plan_synth = build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides {
        operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
        ..PackageHostStagePlanParamsOverrides::default()
    });
    let in_bundle_a = build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
        loopback_request: Some(inbound_min),
        ..PackageHostInputFormBundleOverrides::default()
    });
    let in_bundle_b = build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
        loopback_request: Some(inbound_max),
        ..PackageHostInputFormBundleOverrides::default()
    });
    let out_bundle_a =
        build_package_host_output_form_bundle(PackageHostOutputFormBundleOverrides::default());
    let out_bundle_b =
        build_package_host_output_form_bundle(PackageHostOutputFormBundleOverrides {
            assembled_packument: Some(PortablePackumentFormDescriptor::AssembledPackument {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Outage,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }),
            ..PackageHostOutputFormBundleOverrides::default()
        });
    let alias_query_lenient = ClientEvidenceAliasFormDescriptor::LookupQuery {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let alias_query_strict = ClientEvidenceAliasFormDescriptor::LookupQuery {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let alias_resolution = ClientEvidenceAliasFormDescriptor::ResolutionRecord {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let pack_synth_avail = PortablePackumentFormDescriptor::SynthesisInput {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Available,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let pack_synth_outage = PortablePackumentFormDescriptor::SynthesisInput {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Outage,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let pack_assembled = PortablePackumentFormDescriptor::AssembledPackument {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Available,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let inh_a = build_package_host_output_inheritance(PackageHostOutputInheritanceOverrides {
        output_slot: Some(PackageHostOutputSlot::LoopbackOutboundResponse),
        ..PackageHostOutputInheritanceOverrides::default()
    });
    let inh_b = build_package_host_output_inheritance(PackageHostOutputInheritanceOverrides {
        output_slot: Some(PackageHostOutputSlot::AssembledPortablePackument),
        ..PackageHostOutputInheritanceOverrides::default()
    });

    // Act
    let rank_ordered: Vec<PackageVersionReleaseRank> = PackageVersionReleaseRank::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_ordered: Vec<PackageHostFormConformanceCheck> = PackageHostFormConformanceCheck::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let put_refusal = LoopbackHttpMethod::try_from_name("put");

    // Assert
    assert_closed_identifier_table!(PackageHostDomain, PackageHostDomain::Domain);
    assert_closed_identifier_table!(PackageHostIdentifier, PackageHostDomain::MemberIdentifier);
    assert_closed_identifier_table!(
        PackageHostEncodingVersion,
        PackageHostDomain::EncodingVersion
    );
    assert_closed_identifier_table!(PackageNamespaceIdentifier, PackageHostDomain::Namespace);
    assert_closed_identifier_table!(LoopbackHttpMethod, PackageHostDomain::HttpMethod);
    assert_closed_identifier_table!(PackageHostAuthorityScope, PackageHostDomain::AuthorityScope);
    assert_closed_identifier_table!(AliasEvidencePolicy, PackageHostDomain::AliasEvidencePolicy);
    assert_closed_identifier_table!(AliasEvidenceKind, PackageHostDomain::AliasEvidenceKind);
    assert_closed_identifier_table!(MetadataStorePolicy, PackageHostDomain::MetadataStorePolicy);
    assert_closed_identifier_table!(DistTagsTrustClass, PackageHostDomain::DistTagsTrustClass);
    assert_closed_identifier_table!(
        UpstreamRegistryAvailability,
        PackageHostDomain::UpstreamAvailability
    );
    assert_closed_identifier_table!(
        IntegrityAlgorithmIdentifier,
        PackageHostDomain::IntegrityAlgorithm
    );
    assert_closed_identifier_table!(PackageHostOperationKind, PackageHostDomain::OperationKind);
    assert_closed_identifier_table!(PackageHostInputSlot, PackageHostDomain::InputSlot);
    assert_closed_identifier_table!(PackageHostOutputSlot, PackageHostDomain::OutputSlot);
    assert_closed_identifier_table!(
        PackageHostInheritedProperty,
        PackageHostDomain::InheritedProperty
    );
    assert_closed_identifier_table!(
        PackageHostCrossSlotRelation,
        PackageHostDomain::CrossSlotRelation
    );
    assert_closed_identifier_table!(PackageHostInnerSelection, PackageHostDomain::InnerSelection);
    assert_closed_identifier_table!(PackageHostEffectPosture, PackageHostDomain::EffectPosture);
    assert_closed_identifier_table!(
        PackageHostCrashRepetition,
        PackageHostDomain::CrashRepetition
    );

    assert_eq!(rank_ordered, PackageVersionReleaseRank::ALL.to_vec());
    assert_eq!(PackageVersionReleaseRank::Prerelease.name(), "prerelease");
    assert_eq!(PackageVersionReleaseRank::Prerelease.wire_code(), 1_u8);
    assert_eq!(PackageVersionReleaseRank::Stable.name(), "stable");
    assert_eq!(PackageVersionReleaseRank::Stable.wire_code(), 2_u8);
    assert_eq!(check_ordered, PackageHostFormConformanceCheck::ALL.to_vec());

    assert!(inbound_min < inbound_max);
    assert!(inbound_max < outbound);
    assert_eq!(inbound_min.wire_code(), 1_u8);
    assert_eq!(outbound.wire_code(), 2_u8);
    assert!(alias_query_lenient < alias_query_strict);
    assert!(alias_query_strict < alias_resolution);
    assert!(pack_synth_avail < pack_synth_outage);
    assert!(pack_synth_outage < pack_assembled);
    assert!(plan_serve < plan_synth);
    assert!(in_bundle_a < in_bundle_b);
    assert_eq!(out_bundle_a.loopback_response, outbound);
    assert!(out_bundle_a < out_bundle_b);
    assert!(inh_a < inh_b);

    assert_eq!(
        put_refusal,
        Err(PackageHostDeclarationError::UnknownIdentifierName {
            domain: PackageHostDomain::HttpMethod,
            unrecognized_name: "put".to_owned(),
        })
    );
} // closed_identifiers_and_descriptors_enforce_canonical_order_and_boundary_admissions

/// Covers: XA-02, PR-01, PR-02, PR-09, BRANCH-EVIDENCE-KIND-SATISFIES-POLICY, BRANCH-EVIDENCE-KIND-REFUSED-BY-STRICT-POLICY, BRANCH-NAMESPACE-AND-POSTURE-PROJECTIONS
/// Contract: evidence kinds satisfy policies per PR-02 and namespace/posture/descriptor projections return exact fixed non-single-use read-only values.
/// Arrange: AliasEvidenceKind variants, PackageNamespaceIdentifier::Npm, PackageHostInputSlot::ALL, form descriptors, and ReadOnlyNonIrreversible.
/// Act: evaluate satisfies_policy, namespace_id_bytes32, single_use_form_descriptor, namespace, and performs_irreversible_effect.
/// Assert: strict policy refuses VerifiedDecryptedIntegrity while projections match spec constants exactly.
#[test]
fn evidence_policy_and_namespace_posture_projections_match_contract() {
    // Arrange
    let alias_desc = ClientEvidenceAliasFormDescriptor::LookupQuery {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let pack_desc = PortablePackumentFormDescriptor::AssembledPackument {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Outage,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let loopback_desc = LoopbackRegistryFormDescriptor::OutboundResponse {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
    };

    // Act
    let namespace_bytes = PackageNamespaceIdentifier::Npm.namespace_id_bytes32();
    let performs_irreversible =
        PackageHostEffectPosture::ReadOnlyNonIrreversible.performs_irreversible_effect();

    // Assert
    assert!(
        AliasEvidenceKind::VerifiedSignedStatement
            .satisfies_policy(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity)
    );
    assert!(
        AliasEvidenceKind::VerifiedSignedStatement
            .satisfies_policy(AliasEvidencePolicy::SignedStatementOnly)
    );
    assert!(
        AliasEvidenceKind::VerifiedDecryptedIntegrity
            .satisfies_policy(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity)
    );
    assert!(
        !AliasEvidenceKind::VerifiedDecryptedIntegrity
            .satisfies_policy(AliasEvidencePolicy::SignedStatementOnly)
    );
    assert_eq!(namespace_bytes, *b"chaintorrent.namespace.npm\0\0\0\0\0\0");
    for slot in PackageHostInputSlot::ALL {
        assert_eq!(slot.single_use_form_descriptor(), None);
    }
    assert_eq!(loopback_desc.namespace(), PackageNamespaceIdentifier::Npm);
    assert_eq!(loopback_desc.single_use_form_descriptor(), None);
    assert_eq!(alias_desc.namespace(), PackageNamespaceIdentifier::Npm);
    assert_eq!(alias_desc.single_use_form_descriptor(), None);
    assert_eq!(alias_desc.wire_code(), 1_u8);
    assert_eq!(pack_desc.namespace(), PackageNamespaceIdentifier::Npm);
    assert_eq!(pack_desc.single_use_form_descriptor(), None);
    assert_eq!(pack_desc.wire_code(), 2_u8);
    assert!(!performs_irreversible);
} // evidence_policy_and_namespace_posture_projections_match_contract
