//! Unit tests covering pre-dispatch policy/ceiling and input-receipt-form refusals of [`super::call_package_host`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor,
    ClientEvidenceAliasProductConstructorParamsOverrides, ClientEvidenceAliasView,
    DistTagsTrustClass, LoopbackOutboundResponseView, LoopbackRegistryFormDescriptor,
    LoopbackRegistryProductConstructorParamsOverrides, LoopbackRegistryView, MetadataStorePolicy,
    PackageHostAuthorityScope, PackageHostDeclarationError, PackageHostInputSlot,
    PackageHostMemberDeclarationConstructorParamsOverrides, PackageHostOperationKind,
    PackageHostStagePlanParamsOverrides, PackageNamespaceIdentifier,
    PortablePackumentFormDescriptor, PortablePackumentProductConstructorParamsOverrides,
    PortablePackumentView, PreParseRequestCeilingConstructorParamsOverrides,
    UpstreamRegistryAvailability, build_alias_lookup_query_view,
    build_client_evidence_alias_product, build_loopback_registry_product,
    build_package_host_member_declaration, build_package_host_stage_plan_params,
    build_packument_synthesis_input_view, build_portable_packument_product,
    build_pre_parse_request_ceiling,
};
use crate::error::{
    PackageHostError, PackageHostSlot, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};
use crate::port::PackageHostInput;

use super::call_package_host;
use super::interface::{
    PackageHostCallDeps, PackageHostRegisteredMember, SinglePackageHostMemberDepsParams,
    ValidatedPackageHostRegisteredMemberParams,
};
use super::mock::{
    PackageHostCallParamsOverrides, PackageHostCallPayloadOverrides,
    SinglePackageHostMemberDepsParamsOverrides, build_package_host_call_params,
    build_package_host_call_payload, build_single_package_host_member_deps_params,
};
use super::test_harness::{InMemoryTestPort, capture_telemetry, poll_ready};

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-CALL-PRE-DECODE-POLICY-OR-CEILING-REFUSAL
/// Contract: call_package_host refuses out-of-range pre-parse ceilings (emitting the setting-named bound event), non-CtMerkle512 commitment schemes, and unadmitted alias evidence policies ahead of decoding or port dispatch.
/// Arrange: registered Npm member declaring ceiling [1024, 4096] and SignedStatementOnly policy, plus three plan_params violating ceiling range, commitment scheme (Blake3Bao1k), and evidence policy.
/// Act: invoke call_package_host on all three invalid plans inside capture_telemetry.
/// Assert: ceiling refusal maps to PreParseCeilingOutOfBounds and emits setting = "package_host.pre_parse_request_ceiling_bytes"; Blake3Bao1k maps to UnsupportedCommitmentOrDeploymentForm; unadmitted policy maps to ReceiptFormRefusal on the active input slot.
#[test]
fn call_refuses_ceiling_commitment_and_policy_violations_pre_decode() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let min_c = build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
        max_bytes: Some(1_024),
    });
    let max_c = build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
        max_bytes: Some(4_096),
    });
    let low_c = build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
        max_bytes: Some(512),
    });
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides {
            min_pre_parse_ceiling: Some(min_c),
            max_pre_parse_ceiling: Some(max_c),
            admitted_evidence_policies: Some(BTreeSet::from([
                AliasEvidencePolicy::SignedStatementOnly,
            ])),
            ..Default::default()
        },
    );
    let member =
        PackageHostRegisteredMember::from_validated(ValidatedPackageHostRegisteredMemberParams {
            declaration,
            port: InMemoryTestPort::compliant(),
        });
    let deps =
        PackageHostCallDeps::from_single_member(SinglePackageHostMemberDepsParams { member });

    let ceiling_params = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                pre_parse_ceiling: Some(low_c),
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let scheme_params = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                pre_parse_ceiling: Some(min_c),
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let policy_params = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                pre_parse_ceiling: Some(min_c),
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let ceiling_cap = capture_telemetry(|| {
        poll_ready(call_package_host(
            &deps,
            ceiling_params,
            build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
        ))
    });
    let ceiling_res = ceiling_cap.value?;
    let scheme_res = poll_ready(call_package_host(
        &deps,
        scheme_params,
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))?;
    let policy_res = poll_ready(call_package_host(
        &deps,
        policy_params,
        build_package_host_call_payload(PackageHostCallPayloadOverrides {
            input: Some(PackageHostInput::ResolveClientEvidenceAlias {
                alias_lookup: build_client_evidence_alias_product(Default::default()),
            }),
            ..Default::default()
        }),
    ))?;

    // Assert
    assert_eq!(
        ceiling_res,
        Err(PackageHostError::from_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::Declaration(
                    PackageHostDeclarationError::PreParseCeilingOutOfBounds {
                        attempted_bytes: 512,
                        min_bytes: 1_024,
                        max_bytes: 4_096,
                    },
                ),
                unconsumed_single_use_inputs: BTreeMap::new(),
            },
        ))
    );
    assert!(ceiling_cap.telemetry.events.iter().any(|e| {
        e.fields.get("setting").map(String::as_str)
            == Some("package_host.pre_parse_request_ceiling_bytes")
    }));
    assert_eq!(
        scheme_res,
        Err(PackageHostError::from_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
                    namespace: PackageNamespaceIdentifier::Npm,
                    commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            },
        ))
    );
    assert_eq!(
        policy_res,
        Err(PackageHostError::from_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Input(PackageHostInputSlot::AliasLookupQuery),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            },
        ))
    );
    Ok(())
} // call_refuses_ceiling_commitment_and_policy_violations_pre_decode

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-CALL-INPUT-RECEIPT-FORM-REFUSAL
/// Contract: call_package_host refuses cross-wired operation inputs, output-direction descriptors on input slots, mismatched loopback ceilings, mismatched alias evidence policies, and mismatched packument availabilities with ReceiptFormRefusal naming the expected input slot.
/// Arrange: registered Npm member and five payloads covering cross-wired slot, OutboundResponse on LoopbackInboundRequest, mismatched loopback ceiling, mismatched alias evidence policy, and mismatched packument availability.
/// Act: invoke call_package_host on all five payloads.
/// Assert: every call fails closed with ValueRefusal and ReceiptFormRefusal targeting the exact active PackageHostInputSlot.
#[test]
fn call_refuses_cross_wired_and_mismatched_input_receipt_forms() -> Result<(), Box<dyn Error>> {
    // Arrange
    let deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::compliant(),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));
    let loopback_params = build_package_host_call_params(PackageHostCallParamsOverrides::default());
    let alias_params = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let packument_params = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                upstream_availability: Some(UpstreamRegistryAvailability::Available),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    let cross_wired = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        input: Some(PackageHostInput::ResolveClientEvidenceAlias {
            alias_lookup: build_client_evidence_alias_product(Default::default()),
        }),
        ..Default::default()
    });
    let wrong_dir = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        input: Some(PackageHostInput::ServeLoopbackRequest {
            loopback_request: build_loopback_registry_product(
                LoopbackRegistryProductConstructorParamsOverrides {
                    form_descriptor: Some(LoopbackRegistryFormDescriptor::OutboundResponse {
                        namespace: PackageNamespaceIdentifier::Npm,
                        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                    }),
                    view: Some(LoopbackRegistryView::OutboundResponse(
                        LoopbackOutboundResponseView::ReadinessAck {
                            namespace: PackageNamespaceIdentifier::Npm,
                            authority_scope:
                                PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                        },
                    )),
                },
            ),
        }),
        ..Default::default()
    });
    let other_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(512),
        });
    let ceiling_mismatch = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        input: Some(PackageHostInput::ServeLoopbackRequest {
            loopback_request: build_loopback_registry_product(
                LoopbackRegistryProductConstructorParamsOverrides {
                    form_descriptor: Some(LoopbackRegistryFormDescriptor::InboundRequest {
                        namespace: PackageNamespaceIdentifier::Npm,
                        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                        pre_parse_ceiling: other_ceiling,
                    }),
                    ..Default::default()
                },
            ),
        }),
        ..Default::default()
    });
    let policy_mismatch = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        input: Some(PackageHostInput::ResolveClientEvidenceAlias {
            alias_lookup: build_client_evidence_alias_product(
                ClientEvidenceAliasProductConstructorParamsOverrides {
                    form_descriptor: Some(ClientEvidenceAliasFormDescriptor::LookupQuery {
                        namespace: PackageNamespaceIdentifier::Npm,
                        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    }),
                    view: Some(ClientEvidenceAliasView::LookupQuery(
                        build_alias_lookup_query_view(Default::default()),
                    )),
                },
            ),
        }),
        ..Default::default()
    });
    let avail_mismatch = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        input: Some(PackageHostInput::SynthesizePortablePackument {
            packument_input: build_portable_packument_product(
                PortablePackumentProductConstructorParamsOverrides {
                    form_descriptor: Some(PortablePackumentFormDescriptor::SynthesisInput {
                        namespace: PackageNamespaceIdentifier::Npm,
                        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                        upstream_availability: UpstreamRegistryAvailability::Outage,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    }),
                    view: Some(PortablePackumentView::SynthesisInput(
                        build_packument_synthesis_input_view(Default::default()),
                    )),
                },
            ),
        }),
        ..Default::default()
    });

    // Act
    let r_cross = poll_ready(call_package_host(&deps, loopback_params, cross_wired))?;
    let r_dir = poll_ready(call_package_host(&deps, loopback_params, wrong_dir))?;
    let r_ceil = poll_ready(call_package_host(&deps, loopback_params, ceiling_mismatch))?;
    let r_pol = poll_ready(call_package_host(&deps, alias_params, policy_mismatch))?;
    let r_avail = poll_ready(call_package_host(&deps, packument_params, avail_mismatch))?;

    // Assert
    let expected_slot_err = |slot: PackageHostInputSlot| {
        Err(PackageHostError::from_pre_effect_refusal(
            PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Input(slot),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            },
        ))
    };
    assert_eq!(
        r_cross,
        expected_slot_err(PackageHostInputSlot::LoopbackInboundRequest)
    );
    assert_eq!(
        r_dir,
        expected_slot_err(PackageHostInputSlot::LoopbackInboundRequest)
    );
    assert_eq!(
        r_ceil,
        expected_slot_err(PackageHostInputSlot::LoopbackInboundRequest)
    );
    assert_eq!(
        r_pol,
        expected_slot_err(PackageHostInputSlot::AliasLookupQuery)
    );
    assert_eq!(
        r_avail,
        expected_slot_err(PackageHostInputSlot::PackumentSynthesisInput)
    );
    Ok(())
} // call_refuses_cross_wired_and_mismatched_input_receipt_forms
