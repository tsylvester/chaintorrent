//! Unit tests covering input-slot direction and cross-slot descriptor relation refusals in [`super::accept_package_host`].

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, DistTagsTrustClass,
    LoopbackRegistryFormDescriptor, MetadataStorePolicy, PackageHostAuthorityScope,
    PackageHostCrossSlotRelation, PackageHostInputFormBundleOverrides, PackageHostInputSlot,
    PackageHostMemberDeclarationConstructorParamsOverrides, PackageHostStagePlanParamsOverrides,
    PackageNamespaceIdentifier, PortablePackumentFormDescriptor,
    PreParseRequestCeilingConstructorParamsOverrides, UpstreamRegistryAvailability,
    build_package_host_input_form_bundle, build_package_host_member_declaration,
    build_package_host_stage_plan_params, build_pre_parse_request_ceiling,
};

use super::test_telemetry_harness::capture_telemetry;
use super::{
    PackageHostAcceptanceDepsOverrides, PackageHostAcceptanceParamsOverrides,
    PackageHostAcceptancePayloadOverrides, PackageHostCompositionRefusal,
    PackageHostCompositionRefusalReason, PackageHostRejectedInputForm, accept_package_host,
    build_package_host_acceptance_deps, build_package_host_acceptance_params,
    build_package_host_acceptance_payload,
};

/// Covers: IC-05, XA-01, PR-01, PR-02, PR-09, BRANCH-REFUSE-INVALID-INPUT-SLOT-DIRECTION
/// Contract: accept_package_host refuses output-direction form descriptors in LoopbackInboundRequest, AliasLookupQuery, or PackumentSynthesisInput in ascending slot order and returns InvalidInputSlotFormDirection preserving the intact descriptor.
/// Arrange: four input-form bundles placing OutboundResponse, ResolutionRecord, AssembledPackument, and simultaneous ResolutionRecord + AssembledPackument into input slots.
/// Act: invoke accept_package_host for each invalid bundle under capture_telemetry.
/// Assert: each returns InvalidInputSlotFormDirection with exact slot and PackageHostRejectedInputForm and emits invalid_input_slot_form_direction.
#[test]
fn accept_package_host_refuses_output_direction_form_descriptors_in_input_slots() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let outbound_loopback = LoopbackRegistryFormDescriptor::OutboundResponse {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
    };
    let resolution_record = ClientEvidenceAliasFormDescriptor::ResolutionRecord {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let assembled_packument = PortablePackumentFormDescriptor::AssembledPackument {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Available,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };

    let cases = [
        (
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
                loopback_request: Some(outbound_loopback),
                ..PackageHostInputFormBundleOverrides::default()
            }),
            PackageHostInputSlot::LoopbackInboundRequest,
            PackageHostRejectedInputForm::Loopback(outbound_loopback),
        ),
        (
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
                alias_lookup: Some(resolution_record),
                ..PackageHostInputFormBundleOverrides::default()
            }),
            PackageHostInputSlot::AliasLookupQuery,
            PackageHostRejectedInputForm::ClientEvidenceAlias(resolution_record),
        ),
        (
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
                packument_input: Some(assembled_packument),
                ..PackageHostInputFormBundleOverrides::default()
            }),
            PackageHostInputSlot::PackumentSynthesisInput,
            PackageHostRejectedInputForm::PortablePackument(assembled_packument),
        ),
        (
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
                alias_lookup: Some(resolution_record),
                packument_input: Some(assembled_packument),
                ..PackageHostInputFormBundleOverrides::default()
            }),
            PackageHostInputSlot::AliasLookupQuery,
            PackageHostRejectedInputForm::ClientEvidenceAlias(resolution_record),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(input_forms, expected_slot, expected_rejected)| {
            let params = build_package_host_acceptance_params(
                PackageHostAcceptanceParamsOverrides::default(),
            );
            let payload = build_package_host_acceptance_payload(
                &declaration,
                PackageHostAcceptancePayloadOverrides {
                    input_forms: Some(input_forms),
                    ..PackageHostAcceptancePayloadOverrides::default()
                },
            );
            (
                expected_slot,
                expected_rejected,
                capture_telemetry(|| accept_package_host(&deps, params, payload)),
            )
        })
        .collect();

    // Assert
    for (expected_slot, expected_rejected, captured) in results {
        assert_eq!(
            captured.value,
            Err(
                PackageHostCompositionRefusal::InvalidInputSlotFormDirection {
                    slot: expected_slot,
                    rejected_form: expected_rejected,
                }
            )
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("refusal_reason")
                .map(String::as_str),
            Some(PackageHostCompositionRefusalReason::InvalidInputSlotFormDirection.name())
        );
    }
} // accept_package_host_refuses_output_direction_form_descriptors_in_input_slots

/// Covers: XA-01, PR-01, BRANCH-REFUSE-LOOPBACK-CEILING-MISMATCH
/// Contract: accept_package_host refuses disagreement between InboundRequest.pre_parse_ceiling and plan_params.pre_parse_ceiling.
/// Arrange: plan pre_parse_ceiling of 4096 bytes paired with InboundRequest descriptor ceiling of 2048 bytes (both inside declaration bounds).
/// Act: invoke accept_package_host under capture_telemetry.
/// Assert: returns LoopbackCeilingMismatch carrying both ceilings and emits loopback_ceiling_mismatch.
#[test]
fn accept_package_host_refuses_loopback_ceiling_mismatch() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(4_096),
        });
    let descriptor_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(2_048),
        });
    let params = build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                pre_parse_ceiling: Some(plan_ceiling),
                ..PackageHostStagePlanParamsOverrides::default()
            },
        )),
        ..PackageHostAcceptanceParamsOverrides::default()
    });
    let input_forms = build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
        loopback_request: Some(LoopbackRegistryFormDescriptor::InboundRequest {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            pre_parse_ceiling: descriptor_ceiling,
        }),
        ..PackageHostInputFormBundleOverrides::default()
    });
    let payload = build_package_host_acceptance_payload(
        &declaration,
        PackageHostAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            ..PackageHostAcceptancePayloadOverrides::default()
        },
    );

    // Act
    let captured = capture_telemetry(|| accept_package_host(&deps, params, payload));

    // Assert
    assert_eq!(
        captured.value,
        Err(PackageHostCompositionRefusal::LoopbackCeilingMismatch {
            plan_ceiling,
            descriptor_ceiling,
        })
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("refusal_reason")
            .map(String::as_str),
        Some(PackageHostCompositionRefusalReason::LoopbackCeilingMismatch.name())
    );
} // accept_package_host_refuses_loopback_ceiling_mismatch

/// Covers: IC-05, PR-02, PR-09, BRANCH-REFUSE-SLOT-COMMITMENT-SCHEME-MISMATCH
/// Contract: accept_package_host refuses Blake3Bao1k commitment schemes on AliasLookupQuery (checked first) or PackumentSynthesisInput with SlotCommitmentSchemeMismatch citing PlaintextCtMerkle512CommitmentAgreement.
/// Arrange: three input bundles placing Blake3Bao1k on AliasLookupQuery, on PackumentSynthesisInput, and on both slots simultaneously.
/// Act: invoke accept_package_host for each bundle under capture_telemetry.
/// Assert: returns SlotCommitmentSchemeMismatch on the expected slot (AliasLookupQuery first when both disagree) and emits slot_commitment_scheme_mismatch.
#[test]
fn accept_package_host_refuses_slot_commitment_scheme_mismatch_alias_before_packument() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let wrong_alias = ClientEvidenceAliasFormDescriptor::LookupQuery {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let wrong_packument = PortablePackumentFormDescriptor::SynthesisInput {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Available,
        commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let cases = [
        (
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
                alias_lookup: Some(wrong_alias),
                ..PackageHostInputFormBundleOverrides::default()
            }),
            PackageHostInputSlot::AliasLookupQuery,
        ),
        (
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
                packument_input: Some(wrong_packument),
                ..PackageHostInputFormBundleOverrides::default()
            }),
            PackageHostInputSlot::PackumentSynthesisInput,
        ),
        (
            build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
                alias_lookup: Some(wrong_alias),
                packument_input: Some(wrong_packument),
                ..PackageHostInputFormBundleOverrides::default()
            }),
            PackageHostInputSlot::AliasLookupQuery,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(input_forms, expected_slot)| {
            let params = build_package_host_acceptance_params(
                PackageHostAcceptanceParamsOverrides::default(),
            );
            let payload = build_package_host_acceptance_payload(
                &declaration,
                PackageHostAcceptancePayloadOverrides {
                    input_forms: Some(input_forms),
                    ..PackageHostAcceptancePayloadOverrides::default()
                },
            );
            (
                expected_slot,
                capture_telemetry(|| accept_package_host(&deps, params, payload)),
            )
        })
        .collect();

    // Assert
    for (expected_slot, captured) in results {
        assert_eq!(
            captured.value,
            Err(
                PackageHostCompositionRefusal::SlotCommitmentSchemeMismatch {
                    slot: expected_slot,
                    violated_relation:
                        PackageHostCrossSlotRelation::PlaintextCtMerkle512CommitmentAgreement,
                    expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    actual_scheme: CommitmentSchemeId::Blake3Bao1k,
                }
            )
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("refusal_reason")
                .map(String::as_str),
            Some(PackageHostCompositionRefusalReason::SlotCommitmentSchemeMismatch.name())
        );
    }
} // accept_package_host_refuses_slot_commitment_scheme_mismatch_alias_before_packument

/// Covers: IC-05, PR-02, BRANCH-REFUSE-SLOT-EVIDENCE-POLICY-MISMATCH
/// Contract: accept_package_host refuses LookupQuery.evidence_policy disagreeing with plan_params.evidence_policy citing EvidencePolicyAgreement.
/// Arrange: plan requesting SignedStatementOnly paired with LookupQuery carrying SignedStatementOrDecryptedIntegrity.
/// Act: invoke accept_package_host under capture_telemetry.
/// Assert: returns SlotEvidencePolicyMismatch carrying EvidencePolicyAgreement and both policies and emits slot_evidence_policy_mismatch.
#[test]
fn accept_package_host_refuses_slot_evidence_policy_mismatch() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let params = build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                ..PackageHostStagePlanParamsOverrides::default()
            },
        )),
        ..PackageHostAcceptanceParamsOverrides::default()
    });
    let payload = build_package_host_acceptance_payload(
        &declaration,
        PackageHostAcceptancePayloadOverrides::default(),
    );

    // Act
    let captured = capture_telemetry(|| accept_package_host(&deps, params, payload));

    // Assert
    assert_eq!(
        captured.value,
        Err(PackageHostCompositionRefusal::SlotEvidencePolicyMismatch {
            violated_relation: PackageHostCrossSlotRelation::EvidencePolicyAgreement,
            plan_policy: AliasEvidencePolicy::SignedStatementOnly,
            descriptor_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        })
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("refusal_reason")
            .map(String::as_str),
        Some(PackageHostCompositionRefusalReason::SlotEvidencePolicyMismatch.name())
    );
} // accept_package_host_refuses_slot_evidence_policy_mismatch

/// Covers: IC-05, PR-09, BRANCH-REFUSE-PACKUMENT-AVAILABILITY-MISMATCH
/// Contract: accept_package_host refuses SynthesisInput.upstream_availability disagreeing with plan_params.upstream_availability citing ZeroMetadataStorePortabilityAgreement.
/// Arrange: plan requesting Outage paired with SynthesisInput carrying Available.
/// Act: invoke accept_package_host under capture_telemetry.
/// Assert: returns PackumentAvailabilityMismatch carrying ZeroMetadataStorePortabilityAgreement and both availabilities and emits packument_availability_mismatch.
#[test]
fn accept_package_host_refuses_packument_availability_mismatch() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let params = build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                upstream_availability: Some(UpstreamRegistryAvailability::Outage),
                ..PackageHostStagePlanParamsOverrides::default()
            },
        )),
        ..PackageHostAcceptanceParamsOverrides::default()
    });
    let payload = build_package_host_acceptance_payload(
        &declaration,
        PackageHostAcceptancePayloadOverrides::default(),
    );

    // Act
    let captured = capture_telemetry(|| accept_package_host(&deps, params, payload));

    // Assert
    assert_eq!(
        captured.value,
        Err(
            PackageHostCompositionRefusal::PackumentAvailabilityMismatch {
                violated_relation:
                    PackageHostCrossSlotRelation::ZeroMetadataStorePortabilityAgreement,
                plan_availability: UpstreamRegistryAvailability::Outage,
                descriptor_availability: UpstreamRegistryAvailability::Available,
            }
        )
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("refusal_reason")
            .map(String::as_str),
        Some(PackageHostCompositionRefusalReason::PackumentAvailabilityMismatch.name())
    );
} // accept_package_host_refuses_packument_availability_mismatch
