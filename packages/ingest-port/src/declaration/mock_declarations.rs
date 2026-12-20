//! `test-support` builders for stage plan parameters, form bundles, output inheritance, and [`IngestMemberDeclaration`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, IngestAttestationSchemePolicy,
    IngestCallBudget, IngestCrashRepetition, IngestCrossSlotRelation, IngestEffectPosture,
    IngestIdentifier, IngestInheritedProperty, IngestInnerSelection, IngestInputFormBundle,
    IngestInputSlot, IngestMemberDeclaration, IngestMemberDeclarationConstructorParams,
    IngestOperationKind, IngestOutputFormBundle, IngestOutputInheritance, IngestOutputSlot,
    IngestStagePlanParams, IngestTransientFailureKind, MAX_INGEST_DEADLINE_MILLIS,
    MAX_INGEST_RETRY_ATTEMPTS, MAX_UPSTREAM_TARBALL_CEILING_BYTES, MIN_INGEST_DEADLINE_MILLIS,
    MIN_UPSTREAM_TARBALL_CEILING_BYTES, ReleaseAttestationFormDescriptor, TarballMutabilityPosture,
    UpstreamTarballFormDescriptor, UpstreamTarballSizeCeiling,
};
use super::mock_values::{
    IngestCallBudgetConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_upstream_tarball_size_ceiling,
};

/// Optional field overrides for [`build_ingest_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestStagePlanParamsOverrides {
    /// Optional replacement operation kind.
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement upstream ingest source identifier.
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement target package namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement signature-scheme policy.
    pub scheme_policy: Option<IngestAttestationSchemePolicy>,
    /// Optional replacement upstream tarball byte ceiling.
    pub tarball_ceiling: Option<UpstreamTarballSizeCeiling>,
    /// Optional replacement process-boundary call budget.
    pub call_budget: Option<IngestCallBudget>,
    /// Optional replacement tarball mutability posture.
    pub mutability_posture: Option<TarballMutabilityPosture>,
    /// Optional replacement TLS 1.3 profile form descriptor.
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement Option C1 commitment scheme.
    pub commitment_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement `DeploymentId` form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement `ParameterSetDigest` form descriptor.
    pub parameter_set_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement escrow authority posture.
    pub authority_posture: Option<EscrowAuthorityPosture>,
}

/// Builds valid [`IngestStagePlanParams`].
#[must_use]
pub fn build_ingest_stage_plan_params(
    overrides: IngestStagePlanParamsOverrides,
) -> IngestStagePlanParams {
    IngestStagePlanParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IngestOperationKind::FetchUpstreamTarball),
        source_id: overrides.source_id.unwrap_or(IngestIdentifier::Npm),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        scheme_policy: overrides
            .scheme_policy
            .unwrap_or(IngestAttestationSchemePolicy::EcdsaP256Only),
        tarball_ceiling: overrides.tarball_ceiling.unwrap_or_else(|| {
            build_upstream_tarball_size_ceiling(
                UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
            )
        }),
        call_budget: overrides.call_budget.unwrap_or_else(|| {
            build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides::default())
        }),
        mutability_posture: overrides
            .mutability_posture
            .unwrap_or(TarballMutabilityPosture::ImmutableBytesRequired),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        commitment_scheme: overrides
            .commitment_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        authority_posture: overrides
            .authority_posture
            .unwrap_or(EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant),
    }
}

/// Optional field overrides for [`build_ingest_input_form_bundle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestInputFormBundleOverrides {
    /// Optional replacement tarball fetch request form descriptor.
    pub tarball_fetch: Option<UpstreamTarballFormDescriptor>,
    /// Optional replacement attestation query form descriptor.
    pub attestation_query: Option<ReleaseAttestationFormDescriptor>,
    /// Optional replacement escrow binding input form descriptor.
    pub escrow_binding: Option<EscrowProvenanceFormDescriptor>,
}

/// Builds a valid [`IngestInputFormBundle`].
#[must_use]
pub fn build_ingest_input_form_bundle(
    overrides: IngestInputFormBundleOverrides,
) -> IngestInputFormBundle {
    IngestInputFormBundle {
        tarball_fetch: overrides.tarball_fetch.unwrap_or_else(|| {
            UpstreamTarballFormDescriptor::FetchRequest {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                tarball_ceiling: build_upstream_tarball_size_ceiling(
                    UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
                ),
                call_budget: build_ingest_call_budget(
                    IngestCallBudgetConstructorParamsOverrides::default(),
                ),
                mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            }
        }),
        attestation_query: overrides.attestation_query.unwrap_or(
            ReleaseAttestationFormDescriptor::VerificationQuery {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        escrow_binding: overrides.escrow_binding.unwrap_or(
            EscrowProvenanceFormDescriptor::BindingInput {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            },
        ),
    }
}

/// Optional field overrides for [`build_ingest_output_form_bundle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestOutputFormBundleOverrides {
    /// Optional replacement verified tarball form descriptor.
    pub verified_tarball: Option<UpstreamTarballFormDescriptor>,
    /// Optional replacement validated attestation form descriptor.
    pub validated_attestation: Option<ReleaseAttestationFormDescriptor>,
    /// Optional replacement escrow record form descriptor.
    pub escrow_record: Option<EscrowProvenanceFormDescriptor>,
}

/// Builds a valid [`IngestOutputFormBundle`].
#[must_use]
pub fn build_ingest_output_form_bundle(
    overrides: IngestOutputFormBundleOverrides,
) -> IngestOutputFormBundle {
    IngestOutputFormBundle {
        verified_tarball: overrides.verified_tarball.unwrap_or_else(|| {
            UpstreamTarballFormDescriptor::VerifiedTarball {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                tarball_ceiling: build_upstream_tarball_size_ceiling(
                    UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
                ),
                mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            }
        }),
        validated_attestation: overrides.validated_attestation.unwrap_or(
            ReleaseAttestationFormDescriptor::ValidatedAttestation {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        escrow_record: overrides.escrow_record.unwrap_or(
            EscrowProvenanceFormDescriptor::EscrowRecord {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            },
        ),
    }
}

/// Optional field overrides for [`build_ingest_output_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestOutputInheritanceOverrides {
    /// Optional replacement target output slot.
    pub output_slot: Option<IngestOutputSlot>,
    /// Optional replacement inherited property.
    pub property: Option<IngestInheritedProperty>,
    /// Optional replacement source input slot.
    pub source_input_slot: Option<IngestInputSlot>,
}

/// Builds a valid [`IngestOutputInheritance`].
#[must_use]
pub fn build_ingest_output_inheritance(
    overrides: IngestOutputInheritanceOverrides,
) -> IngestOutputInheritance {
    IngestOutputInheritance {
        output_slot: overrides
            .output_slot
            .unwrap_or(IngestOutputSlot::VerifiedUpstreamTarball),
        property: overrides
            .property
            .unwrap_or(IngestInheritedProperty::TarballCeiling),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(IngestInputSlot::TarballFetchRequest),
    }
}

/// Optional field overrides for [`build_ingest_member_declaration_constructor_params`] and [`build_ingest_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<IngestIdentifier>,
    /// Optional replacement target package namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement admitted signature-scheme policies.
    pub admitted_scheme_policies: Option<BTreeSet<IngestAttestationSchemePolicy>>,
    /// Optional replacement minimum tarball ceiling.
    pub min_tarball_ceiling: Option<UpstreamTarballSizeCeiling>,
    /// Optional replacement maximum tarball ceiling.
    pub max_tarball_ceiling: Option<UpstreamTarballSizeCeiling>,
    /// Optional replacement minimum process-boundary deadline in milliseconds.
    pub min_deadline_millis: Option<u64>,
    /// Optional replacement maximum process-boundary deadline in milliseconds.
    pub max_deadline_millis: Option<u64>,
    /// Optional replacement maximum retry attempts.
    pub max_retry_attempts: Option<u8>,
    /// Optional replacement transient retryable failures set.
    pub transient_retry_failures: Option<BTreeSet<IngestTransientFailureKind>>,
    /// Optional replacement tarball mutability posture.
    pub mutability_posture: Option<TarballMutabilityPosture>,
    /// Optional replacement accepted TLS 1.3 profile forms.
    pub accepted_tls_profile_forms: Option<BTreeSet<TlsProfileDescriptorFormDescriptor>>,
    /// Optional replacement accepted Option C1 commitment schemes.
    pub accepted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    /// Optional replacement accepted `DeploymentId` forms.
    pub accepted_deployment_id_forms: Option<BTreeSet<DeploymentIdFormDescriptor>>,
    /// Optional replacement accepted `ParameterSetDigest` forms.
    pub accepted_parameter_set_forms: Option<BTreeSet<ParameterSetDigestFormDescriptor>>,
    /// Optional replacement escrow authority posture.
    pub authority_posture: Option<EscrowAuthorityPosture>,
    /// Optional replacement single-use slot declaration map.
    pub declared_single_use_slot_forms:
        Option<BTreeMap<IngestInputSlot, Option<SingleUseFormDescriptor>>>,
    /// Optional replacement output-slot inheritances.
    pub output_inheritances: Option<BTreeSet<IngestOutputInheritance>>,
    /// Optional replacement cross-slot relations.
    pub cross_slot_relations: Option<BTreeSet<IngestCrossSlotRelation>>,
    /// Optional replacement acyclic inner family selections.
    pub fixed_inner_selections: Option<BTreeSet<IngestInnerSelection>>,
    /// Optional replacement read-only effect posture.
    pub effect_posture: Option<IngestEffectPosture>,
    /// Optional replacement crash-repetition safety posture.
    pub crash_repetition: Option<IngestCrashRepetition>,
    /// Optional replacement post-admission refusal capability flag.
    pub can_raise_post_admission_refusal: Option<bool>,
}

/// Builds valid [`IngestMemberDeclarationConstructorParams`].
#[must_use]
pub fn build_ingest_member_declaration_constructor_params(
    overrides: IngestMemberDeclarationConstructorParamsOverrides,
) -> IngestMemberDeclarationConstructorParams {
    let declared_single_use_slot_forms =
        overrides.declared_single_use_slot_forms.unwrap_or_else(|| {
            let mut map = BTreeMap::new();
            for slot in IngestInputSlot::ALL {
                map.insert(slot, None);
            }
            map
        });
    IngestMemberDeclarationConstructorParams {
        identifier: overrides.identifier.unwrap_or(IngestIdentifier::Npm),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        admitted_scheme_policies: overrides
            .admitted_scheme_policies
            .unwrap_or_else(|| IngestAttestationSchemePolicy::ALL.into_iter().collect()),
        min_tarball_ceiling: overrides.min_tarball_ceiling.unwrap_or_else(|| {
            build_upstream_tarball_size_ceiling(
                UpstreamTarballSizeCeilingConstructorParamsOverrides {
                    max_bytes: Some(MIN_UPSTREAM_TARBALL_CEILING_BYTES),
                },
            )
        }),
        max_tarball_ceiling: overrides.max_tarball_ceiling.unwrap_or_else(|| {
            build_upstream_tarball_size_ceiling(
                UpstreamTarballSizeCeilingConstructorParamsOverrides {
                    max_bytes: Some(MAX_UPSTREAM_TARBALL_CEILING_BYTES),
                },
            )
        }),
        min_deadline_millis: overrides
            .min_deadline_millis
            .unwrap_or(MIN_INGEST_DEADLINE_MILLIS),
        max_deadline_millis: overrides
            .max_deadline_millis
            .unwrap_or(MAX_INGEST_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(MAX_INGEST_RETRY_ATTEMPTS),
        transient_retry_failures: overrides
            .transient_retry_failures
            .unwrap_or_else(|| IngestTransientFailureKind::ALL.into_iter().collect()),
        mutability_posture: overrides
            .mutability_posture
            .unwrap_or(TarballMutabilityPosture::ImmutableBytesRequired),
        accepted_tls_profile_forms: overrides.accepted_tls_profile_forms.unwrap_or_else(|| {
            [TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint]
                .into_iter()
                .collect()
        }),
        accepted_commitment_schemes: overrides
            .accepted_commitment_schemes
            .unwrap_or_else(|| [CommitmentSchemeId::CtMerkle512_4kV1].into_iter().collect()),
        accepted_deployment_id_forms: overrides.accepted_deployment_id_forms.unwrap_or_else(|| {
            [DeploymentIdFormDescriptor::CanonicalBytes64]
                .into_iter()
                .collect()
        }),
        accepted_parameter_set_forms: overrides.accepted_parameter_set_forms.unwrap_or_else(|| {
            [ParameterSetDigestFormDescriptor::CanonicalBytes64]
                .into_iter()
                .collect()
        }),
        authority_posture: overrides
            .authority_posture
            .unwrap_or(EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant),
        declared_single_use_slot_forms,
        output_inheritances: overrides.output_inheritances.unwrap_or_else(|| {
            [
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides::default()),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    output_slot: Some(IngestOutputSlot::ValidatedReleaseAttestation),
                    property: Some(IngestInheritedProperty::AttestationSchemePolicy),
                    source_input_slot: Some(IngestInputSlot::AttestationVerificationQuery),
                }),
                build_ingest_output_inheritance(IngestOutputInheritanceOverrides {
                    output_slot: Some(IngestOutputSlot::EscrowProvenanceRecord),
                    property: Some(IngestInheritedProperty::AuthorityPosture),
                    source_input_slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
                }),
            ]
            .into_iter()
            .collect()
        }),
        cross_slot_relations: overrides
            .cross_slot_relations
            .unwrap_or_else(|| IngestCrossSlotRelation::ALL.into_iter().collect()),
        fixed_inner_selections: overrides
            .fixed_inner_selections
            .unwrap_or_else(|| IngestInnerSelection::ALL.into_iter().collect()),
        effect_posture: overrides
            .effect_posture
            .unwrap_or(IngestEffectPosture::ReadOnlyNonIrreversible),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(IngestCrashRepetition::SafeReadOnlyRepeatable),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
    }
}

/// Builds a valid [`IngestMemberDeclaration`] via [`IngestMemberDeclaration::try_new`].
#[must_use]
pub fn build_ingest_member_declaration(
    overrides: IngestMemberDeclarationConstructorParamsOverrides,
) -> IngestMemberDeclaration {
    IngestMemberDeclaration::try_new(build_ingest_member_declaration_constructor_params(
        overrides,
    ))
    .expect("built IngestMemberDeclarationConstructorParams satisfy declaration invariants")
}
