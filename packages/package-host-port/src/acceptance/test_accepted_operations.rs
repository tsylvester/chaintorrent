//! Unit tests covering accepted output forms, execution-key narrowing, and telemetry across all three operations in [`super::accept_package_host`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, DistTagsTrustClass,
    MetadataStorePolicy, PackageHostInputFormBundleOverrides, PackageHostInputSlot,
    PackageHostMemberDeclarationConstructorParamsOverrides, PackageHostOperationKind,
    PackageHostOutputFormBundleOverrides, PackageHostOutputSlot,
    PackageHostStagePlanParamsOverrides, PackageNamespaceIdentifier,
    PortablePackumentFormDescriptor, UpstreamRegistryAvailability,
    build_package_host_input_form_bundle, build_package_host_member_declaration,
    build_package_host_output_form_bundle, build_package_host_stage_plan_params,
};

use super::test_telemetry_harness::capture_telemetry;
use super::{
    PackageHostAcceptanceDepsOverrides, PackageHostAcceptanceParamsOverrides,
    PackageHostAcceptancePayloadOverrides, PackageHostAcceptedFormsOverrides, accept_package_host,
    build_package_host_acceptance_deps, build_package_host_acceptance_params,
    build_package_host_acceptance_payload, build_package_host_accepted_forms,
};

/// Covers: IC-05, XA-01, PR-01, BRANCH-ACCEPT-SERVE-LOOPBACK-REQUEST
/// Contract: accept_package_host admits ServeLoopbackRequest with pre-fold None key into PackageHostAcceptedForms targeting LoopbackInboundRequest -> LoopbackOutboundResponse and emits structured tracing telemetry.
/// Arrange: default valid declaration, ServeLoopbackRequest params, and matching input_forms with stage_idempotency_key = None.
/// Act: invoke accept_package_host under capture_telemetry.
/// Assert: returns Ok matching build_package_host_accepted_forms defaults, span carries member="npm", operation_kind="serve_loopback_request", execution_scope="pre_fold", and event carries accepted=true with active slot names.
#[test]
fn accept_package_host_admits_serve_loopback_request_pre_fold() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let params =
        build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides::default());
    let payload = build_package_host_acceptance_payload(
        &declaration,
        PackageHostAcceptancePayloadOverrides::default(),
    );
    let expected = build_package_host_accepted_forms(PackageHostAcceptedFormsOverrides::default());

    // Act
    let captured = capture_telemetry(|| accept_package_host(&deps, params, payload));

    // Assert
    assert_eq!(captured.value, Ok(expected));
    assert_eq!(captured.telemetry.spans.len(), 1);
    assert_eq!(
        captured.telemetry.spans[0]
            .fields
            .get("member")
            .map(String::as_str),
        Some("npm")
    );
    assert_eq!(
        captured.telemetry.spans[0]
            .fields
            .get("operation_kind")
            .map(String::as_str),
        Some("serve_loopback_request")
    );
    assert_eq!(
        captured.telemetry.spans[0]
            .fields
            .get("execution_scope")
            .map(String::as_str),
        Some("pre_fold")
    );
    assert_eq!(captured.telemetry.events.len(), 1);
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("accepted")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("active_input_slot")
            .map(String::as_str),
        Some("loopback_inbound_request")
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("active_output_slot")
            .map(String::as_str),
        Some("loopback_outbound_response")
    );
} // accept_package_host_admits_serve_loopback_request_pre_fold

/// Covers: IC-05, XA-01, PR-02, BRANCH-ACCEPT-RESOLVE-CLIENT-EVIDENCE-ALIAS
/// Contract: accept_package_host admits ResolveClientEvidenceAlias with a StageExecution key and SignedStatementOnly policy, inherits SignedStatementOnly into ResolutionRecord, narrows the execution key, and emits structured tracing telemetry.
/// Arrange: valid declaration, ResolveClientEvidenceAlias params with SignedStatementOnly policy, matching LookupQuery input form, and StageExecution StageIdempotencyKey.
/// Act: invoke accept_package_host under capture_telemetry.
/// Assert: returns Ok(PackageHostAcceptedForms) targeting AliasLookupQuery -> AliasResolutionRecord with narrowed StageExecution key and SignedStatementOnly output form, and records span + accepted=true telemetry.
#[test]
fn accept_package_host_admits_resolve_client_evidence_alias_with_stage_execution_key() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let expected_exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );
    let params = build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                ..PackageHostStagePlanParamsOverrides::default()
            },
        )),
        ..PackageHostAcceptanceParamsOverrides::default()
    });
    let input_forms = build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
        alias_lookup: Some(ClientEvidenceAliasFormDescriptor::LookupQuery {
            namespace: PackageNamespaceIdentifier::Npm,
            evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        }),
        ..PackageHostInputFormBundleOverrides::default()
    });
    let payload = build_package_host_acceptance_payload(
        &declaration,
        PackageHostAcceptancePayloadOverrides {
            input_forms: Some(input_forms),
            stage_idempotency_key: Some(Some(stage_key)),
            ..PackageHostAcceptancePayloadOverrides::default()
        },
    );
    let expected = build_package_host_accepted_forms(PackageHostAcceptedFormsOverrides {
        operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
        active_input_slot: Some(PackageHostInputSlot::AliasLookupQuery),
        active_output_slot: Some(PackageHostOutputSlot::AliasResolutionRecord),
        output_forms: Some(build_package_host_output_form_bundle(
            PackageHostOutputFormBundleOverrides {
                alias_resolution: Some(ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                    namespace: PackageNamespaceIdentifier::Npm,
                    evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                }),
                ..PackageHostOutputFormBundleOverrides::default()
            },
        )),
        admitted_execution_key: Some(Some(expected_exec_key)),
        ..PackageHostAcceptedFormsOverrides::default()
    });

    // Act
    let captured = capture_telemetry(|| accept_package_host(&deps, params, payload));

    // Assert
    assert_eq!(captured.value, Ok(expected));
    assert_eq!(
        captured.telemetry.spans[0]
            .fields
            .get("operation_kind")
            .map(String::as_str),
        Some("resolve_client_evidence_alias")
    );
    assert_eq!(
        captured.telemetry.spans[0]
            .fields
            .get("execution_scope")
            .map(String::as_str),
        Some("stage_execution")
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("accepted")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("active_input_slot")
            .map(String::as_str),
        Some("alias_lookup_query")
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("active_output_slot")
            .map(String::as_str),
        Some("alias_resolution_record")
    );
} // accept_package_host_admits_resolve_client_evidence_alias_with_stage_execution_key

/// Covers: IC-05, XA-01, PR-09, BRANCH-ACCEPT-SYNTHESIZE-PORTABLE-PACKUMENT
/// Contract: accept_package_host admits SynthesizePortablePackument across both Available and Outage upstream availabilities with an InnerFamilyCall key, preserving ZeroLocalMetadataStore, BestEffortMutableSourceState, and upstream_availability into AssembledPackument.
/// Arrange: valid declaration, InnerFamilyCall StageIdempotencyKey, and SynthesizePortablePackument plans paired with matching SynthesisInput descriptors for Available and Outage.
/// Act: invoke accept_package_host under capture_telemetry for Available and Outage.
/// Assert: both return exact PackageHostAcceptedForms targeting PackumentSynthesisInput -> AssembledPortablePackument with narrowed InnerFamilyCall key and matching availability, and emit structured tracing telemetry.
#[test]
fn accept_package_host_admits_synthesize_portable_packument_available_and_outage() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let expected_exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
        },
    );

    // Act
    let results: Vec<_> = UpstreamRegistryAvailability::ALL
        .into_iter()
        .map(|availability| {
            let params =
                build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
                    plan_params: Some(build_package_host_stage_plan_params(
                        PackageHostStagePlanParamsOverrides {
                            operation_kind: Some(
                                PackageHostOperationKind::SynthesizePortablePackument,
                            ),
                            upstream_availability: Some(availability),
                            ..PackageHostStagePlanParamsOverrides::default()
                        },
                    )),
                    ..PackageHostAcceptanceParamsOverrides::default()
                });
            let input_forms =
                build_package_host_input_form_bundle(PackageHostInputFormBundleOverrides {
                    packument_input: Some(PortablePackumentFormDescriptor::SynthesisInput {
                        namespace: PackageNamespaceIdentifier::Npm,
                        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                        upstream_availability: availability,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    }),
                    ..PackageHostInputFormBundleOverrides::default()
                });
            let payload = build_package_host_acceptance_payload(
                &declaration,
                PackageHostAcceptancePayloadOverrides {
                    input_forms: Some(input_forms),
                    stage_idempotency_key: Some(Some(stage_key)),
                    ..PackageHostAcceptancePayloadOverrides::default()
                },
            );
            (
                availability,
                capture_telemetry(|| accept_package_host(&deps, params, payload)),
            )
        })
        .collect();

    // Assert
    for (availability, captured) in results {
        let expected = build_package_host_accepted_forms(PackageHostAcceptedFormsOverrides {
            operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
            active_input_slot: Some(PackageHostInputSlot::PackumentSynthesisInput),
            active_output_slot: Some(PackageHostOutputSlot::AssembledPortablePackument),
            output_forms: Some(build_package_host_output_form_bundle(
                PackageHostOutputFormBundleOverrides {
                    assembled_packument: Some(
                        PortablePackumentFormDescriptor::AssembledPackument {
                            namespace: PackageNamespaceIdentifier::Npm,
                            metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                            dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                            upstream_availability: availability,
                            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        },
                    ),
                    ..PackageHostOutputFormBundleOverrides::default()
                },
            )),
            admitted_execution_key: Some(Some(expected_exec_key)),
            ..PackageHostAcceptedFormsOverrides::default()
        });
        assert_eq!(captured.value, Ok(expected));
        assert_eq!(
            captured.telemetry.spans[0]
                .fields
                .get("operation_kind")
                .map(String::as_str),
            Some("synthesize_portable_packument")
        );
        assert_eq!(
            captured.telemetry.spans[0]
                .fields
                .get("execution_scope")
                .map(String::as_str),
            Some("inner_family_call")
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("accepted")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("active_input_slot")
                .map(String::as_str),
            Some("packument_synthesis_input")
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("active_output_slot")
                .map(String::as_str),
            Some("assembled_portable_packument")
        );
    }
} // accept_package_host_admits_synthesize_portable_packument_available_and_outage
