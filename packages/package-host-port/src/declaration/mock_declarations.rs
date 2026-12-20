//! `test-support` builders for stage plan parameters, form bundles, output inheritance, and member declarations in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, DistTagsTrustClass,
    LoopbackRegistryFormDescriptor, MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
    MIN_PRE_PARSE_REQUEST_CEILING_BYTES, MetadataStorePolicy, PackageHostAuthorityScope,
    PackageHostCrashRepetition, PackageHostCrossSlotRelation, PackageHostEffectPosture,
    PackageHostIdentifier, PackageHostInheritedProperty, PackageHostInnerSelection,
    PackageHostInputFormBundle, PackageHostInputSlot, PackageHostMemberDeclaration,
    PackageHostMemberDeclarationConstructorParams, PackageHostOperationKind,
    PackageHostOutputFormBundle, PackageHostOutputInheritance, PackageHostOutputSlot,
    PackageHostStagePlanParams, PackageNamespaceIdentifier, PortablePackumentFormDescriptor,
    PreParseRequestCeiling, UpstreamRegistryAvailability,
};
use super::mock_values::{
    PreParseRequestCeilingConstructorParamsOverrides, build_pre_parse_request_ceiling,
};

/// Optional field overrides for [`build_package_host_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageHostStagePlanParamsOverrides {
    /// Optional replacement operation kind.
    pub operation_kind: Option<PackageHostOperationKind>,
    /// Optional replacement namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement authority scope.
    pub authority_scope: Option<PackageHostAuthorityScope>,
    /// Optional replacement pre-parse request ceiling.
    pub pre_parse_ceiling: Option<PreParseRequestCeiling>,
    /// Optional replacement alias evidence policy.
    pub evidence_policy: Option<AliasEvidencePolicy>,
    /// Optional replacement metadata-store policy.
    pub metadata_store_policy: Option<MetadataStorePolicy>,
    /// Optional replacement `dist-tags` trust class.
    pub dist_tags_trust: Option<DistTagsTrustClass>,
    /// Optional replacement upstream availability mode.
    pub upstream_availability: Option<UpstreamRegistryAvailability>,
    /// Optional replacement commitment scheme.
    pub commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement deployment-id form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
}

/// Builds valid [`PackageHostStagePlanParams`].
#[must_use]
pub fn build_package_host_stage_plan_params(
    overrides: PackageHostStagePlanParamsOverrides,
) -> PackageHostStagePlanParams {
    PackageHostStagePlanParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(PackageHostOperationKind::ServeLoopbackRequest),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        authority_scope: overrides
            .authority_scope
            .unwrap_or(PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe),
        pre_parse_ceiling: overrides.pre_parse_ceiling.unwrap_or_else(|| {
            build_pre_parse_request_ceiling(
                PreParseRequestCeilingConstructorParamsOverrides::default(),
            )
        }),
        evidence_policy: overrides
            .evidence_policy
            .unwrap_or(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity),
        metadata_store_policy: overrides
            .metadata_store_policy
            .unwrap_or(MetadataStorePolicy::ZeroLocalMetadataStore),
        dist_tags_trust: overrides
            .dist_tags_trust
            .unwrap_or(DistTagsTrustClass::BestEffortMutableSourceState),
        upstream_availability: overrides
            .upstream_availability
            .unwrap_or(UpstreamRegistryAvailability::Available),
        commitment_scheme: overrides
            .commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
    }
}

/// Optional field overrides for [`build_package_host_input_form_bundle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageHostInputFormBundleOverrides {
    /// Optional replacement loopback inbound form descriptor.
    pub loopback_request: Option<LoopbackRegistryFormDescriptor>,
    /// Optional replacement alias lookup form descriptor.
    pub alias_lookup: Option<ClientEvidenceAliasFormDescriptor>,
    /// Optional replacement packument synthesis input form descriptor.
    pub packument_input: Option<PortablePackumentFormDescriptor>,
}

/// Builds valid [`PackageHostInputFormBundle`].
#[must_use]
pub fn build_package_host_input_form_bundle(
    overrides: PackageHostInputFormBundleOverrides,
) -> PackageHostInputFormBundle {
    PackageHostInputFormBundle {
        loopback_request: overrides.loopback_request.unwrap_or_else(|| {
            LoopbackRegistryFormDescriptor::InboundRequest {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                pre_parse_ceiling: build_pre_parse_request_ceiling(
                    PreParseRequestCeilingConstructorParamsOverrides::default(),
                ),
            }
        }),
        alias_lookup: overrides.alias_lookup.unwrap_or(
            ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
        packument_input: overrides.packument_input.unwrap_or(
            PortablePackumentFormDescriptor::SynthesisInput {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Available,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
    }
}

/// Optional field overrides for [`build_package_host_output_form_bundle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageHostOutputFormBundleOverrides {
    /// Optional replacement loopback outbound form descriptor.
    pub loopback_response: Option<LoopbackRegistryFormDescriptor>,
    /// Optional replacement alias resolution record form descriptor.
    pub alias_resolution: Option<ClientEvidenceAliasFormDescriptor>,
    /// Optional replacement assembled packument form descriptor.
    pub assembled_packument: Option<PortablePackumentFormDescriptor>,
}

/// Builds valid [`PackageHostOutputFormBundle`].
#[must_use]
pub fn build_package_host_output_form_bundle(
    overrides: PackageHostOutputFormBundleOverrides,
) -> PackageHostOutputFormBundle {
    PackageHostOutputFormBundle {
        loopback_response: overrides.loopback_response.unwrap_or(
            LoopbackRegistryFormDescriptor::OutboundResponse {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            },
        ),
        alias_resolution: overrides.alias_resolution.unwrap_or(
            ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
        assembled_packument: overrides.assembled_packument.unwrap_or(
            PortablePackumentFormDescriptor::AssembledPackument {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Available,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        ),
    }
}

/// Optional field overrides for [`build_package_host_output_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackageHostOutputInheritanceOverrides {
    /// Optional replacement target output slot.
    pub output_slot: Option<PackageHostOutputSlot>,
    /// Optional replacement inherited property.
    pub property: Option<PackageHostInheritedProperty>,
    /// Optional replacement source input slot.
    pub source_input_slot: Option<PackageHostInputSlot>,
}

/// Builds valid [`PackageHostOutputInheritance`].
#[must_use]
pub fn build_package_host_output_inheritance(
    overrides: PackageHostOutputInheritanceOverrides,
) -> PackageHostOutputInheritance {
    PackageHostOutputInheritance {
        output_slot: overrides
            .output_slot
            .unwrap_or(PackageHostOutputSlot::LoopbackOutboundResponse),
        property: overrides
            .property
            .unwrap_or(PackageHostInheritedProperty::Namespace),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(PackageHostInputSlot::LoopbackInboundRequest),
    }
}

/// Optional field overrides for [`build_package_host_member_declaration_constructor_params`] and [`build_package_host_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageHostMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<PackageHostIdentifier>,
    /// Optional replacement namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement authority scope.
    pub authority_scope: Option<PackageHostAuthorityScope>,
    /// Optional replacement minimum pre-parse ceiling.
    pub min_pre_parse_ceiling: Option<PreParseRequestCeiling>,
    /// Optional replacement maximum pre-parse ceiling.
    pub max_pre_parse_ceiling: Option<PreParseRequestCeiling>,
    /// Optional replacement admitted evidence policies.
    pub admitted_evidence_policies: Option<BTreeSet<AliasEvidencePolicy>>,
    /// Optional replacement admitted upstream availabilities.
    pub admitted_upstream_availabilities: Option<BTreeSet<UpstreamRegistryAvailability>>,
    /// Optional replacement accepted commitment schemes.
    pub accepted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    /// Optional replacement accepted deployment-id forms.
    pub accepted_deployment_id_forms: Option<BTreeSet<DeploymentIdFormDescriptor>>,
    /// Optional replacement metadata-store policy.
    pub metadata_store_policy: Option<MetadataStorePolicy>,
    /// Optional replacement `dist-tags` trust class.
    pub dist_tags_trust: Option<DistTagsTrustClass>,
    /// Optional replacement single-use slot declaration map.
    pub declared_single_use_slot_forms:
        Option<BTreeMap<PackageHostInputSlot, Option<SingleUseFormDescriptor>>>,
    /// Optional replacement output inheritances.
    pub output_inheritances: Option<BTreeSet<PackageHostOutputInheritance>>,
    /// Optional replacement cross-slot relations.
    pub cross_slot_relations: Option<BTreeSet<PackageHostCrossSlotRelation>>,
    /// Optional replacement fixed inner selections.
    pub fixed_inner_selections: Option<BTreeSet<PackageHostInnerSelection>>,
    /// Optional replacement effect posture.
    pub effect_posture: Option<PackageHostEffectPosture>,
    /// Optional replacement crash repetition posture.
    pub crash_repetition: Option<PackageHostCrashRepetition>,
    /// Optional replacement post-admission refusal flag.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds valid [`PackageHostMemberDeclarationConstructorParams`].
#[must_use]
pub fn build_package_host_member_declaration_constructor_params(
    overrides: PackageHostMemberDeclarationConstructorParamsOverrides,
) -> PackageHostMemberDeclarationConstructorParams {
    let admitted_evidence_policies = overrides
        .admitted_evidence_policies
        .unwrap_or_else(|| AliasEvidencePolicy::ALL.into_iter().collect());
    let admitted_upstream_availabilities = overrides
        .admitted_upstream_availabilities
        .unwrap_or_else(|| UpstreamRegistryAvailability::ALL.into_iter().collect());
    let accepted_commitment_schemes = overrides
        .accepted_commitment_schemes
        .unwrap_or_else(|| [CommitmentSchemeId::CtMerkle512_4kV1].into_iter().collect());
    let accepted_deployment_id_forms =
        overrides.accepted_deployment_id_forms.unwrap_or_else(|| {
            [DeploymentIdFormDescriptor::CanonicalBytes64]
                .into_iter()
                .collect()
        });
    let declared_single_use_slot_forms =
        overrides.declared_single_use_slot_forms.unwrap_or_else(|| {
            PackageHostInputSlot::ALL
                .into_iter()
                .map(|slot| (slot, None))
                .collect()
        });
    let output_inheritances = overrides.output_inheritances.unwrap_or_else(|| {
        [
            build_package_host_output_inheritance(PackageHostOutputInheritanceOverrides::default()),
            build_package_host_output_inheritance(PackageHostOutputInheritanceOverrides {
                output_slot: Some(PackageHostOutputSlot::AliasResolutionRecord),
                property: Some(PackageHostInheritedProperty::EvidencePolicy),
                source_input_slot: Some(PackageHostInputSlot::AliasLookupQuery),
            }),
            build_package_host_output_inheritance(PackageHostOutputInheritanceOverrides {
                output_slot: Some(PackageHostOutputSlot::AssembledPortablePackument),
                property: Some(PackageHostInheritedProperty::UpstreamAvailability),
                source_input_slot: Some(PackageHostInputSlot::PackumentSynthesisInput),
            }),
        ]
        .into_iter()
        .collect()
    });
    let cross_slot_relations = overrides
        .cross_slot_relations
        .unwrap_or_else(|| PackageHostCrossSlotRelation::ALL.into_iter().collect());
    let fixed_inner_selections = overrides
        .fixed_inner_selections
        .unwrap_or_else(|| PackageHostInnerSelection::ALL.into_iter().collect());
    PackageHostMemberDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(PackageHostIdentifier::Npm),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        authority_scope: overrides
            .authority_scope
            .unwrap_or(PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe),
        min_pre_parse_ceiling: overrides.min_pre_parse_ceiling.unwrap_or_else(|| {
            build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
                max_bytes: Some(MIN_PRE_PARSE_REQUEST_CEILING_BYTES),
            })
        }),
        max_pre_parse_ceiling: overrides.max_pre_parse_ceiling.unwrap_or_else(|| {
            build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
                max_bytes: Some(MAX_PRE_PARSE_REQUEST_CEILING_BYTES),
            })
        }),
        admitted_evidence_policies,
        admitted_upstream_availabilities,
        accepted_commitment_schemes,
        accepted_deployment_id_forms,
        metadata_store_policy: overrides
            .metadata_store_policy
            .unwrap_or(MetadataStorePolicy::ZeroLocalMetadataStore),
        dist_tags_trust: overrides
            .dist_tags_trust
            .unwrap_or(DistTagsTrustClass::BestEffortMutableSourceState),
        declared_single_use_slot_forms,
        output_inheritances,
        cross_slot_relations,
        fixed_inner_selections,
        effect_posture: overrides
            .effect_posture
            .unwrap_or(PackageHostEffectPosture::ReadOnlyNonIrreversible),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(PackageHostCrashRepetition::SafeReadOnlyRepeatable),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Builds a valid [`PackageHostMemberDeclaration`] via [`PackageHostMemberDeclaration::try_new`].
#[must_use]
pub fn build_package_host_member_declaration(
    overrides: PackageHostMemberDeclarationConstructorParamsOverrides,
) -> PackageHostMemberDeclaration {
    PackageHostMemberDeclaration::try_new(build_package_host_member_declaration_constructor_params(
        overrides,
    ))
    .expect("built PackageHostMemberDeclarationConstructorParams satisfy declaration invariants")
}
