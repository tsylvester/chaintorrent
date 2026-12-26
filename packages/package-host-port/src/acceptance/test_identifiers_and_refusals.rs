//! Unit tests covering closed refusal-reason identifiers, ordering, rejected-input-form projections, composition-refusal Display/Error invariants, and mock conformance for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, DistTagsTrustClass,
    LoopbackRegistryFormDescriptor, MetadataStorePolicy, NAMESPACE_ID_BYTE_LENGTH,
    PackageHostAuthorityScope, PackageHostCrossSlotRelation, PackageHostInnerSelection,
    PackageHostInputSlot, PackageHostMemberDeclarationConstructorParamsOverrides,
    PackageHostOperationKind, PackageHostStagePlanParamsOverrides, PackageNamespaceIdentifier,
    PortablePackumentFormDescriptor, PreParseRequestCeilingConstructorParamsOverrides,
    UpstreamRegistryAvailability, build_package_host_member_declaration,
    build_package_host_stage_plan_params, build_pre_parse_request_ceiling,
};

use super::{
    AcceptPackageHostFn, PackageHostAcceptanceDeps, PackageHostAcceptanceDepsOverrides,
    PackageHostAcceptanceParamsOverrides, PackageHostAcceptancePayloadOverrides,
    PackageHostAcceptedFormsOverrides, PackageHostCompositionRefusal,
    PackageHostCompositionRefusalReason, PackageHostRejectedInputForm,
    PackageHostUnknownRefusalReasonError, PackageHostUnknownRefusalReasonErrorOverrides,
    build_package_host_acceptance_deps, build_package_host_acceptance_params,
    build_package_host_acceptance_payload, build_package_host_accepted_forms,
    build_package_host_unknown_refusal_reason_error, mock_accept_package_host,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn sample_all_refusals() -> [PackageHostCompositionRefusal; 12] {
    let ceiling_256 =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(256),
        });
    let ceiling_512 =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(512),
        });
    let ceiling_1024 =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(1_024),
        });
    let secret_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    [
        PackageHostCompositionRefusal::NamespaceBindingMismatch {
            declared_namespace: PackageNamespaceIdentifier::Npm,
            declared_namespace_id: PackageNamespaceIdentifier::Npm.namespace_id_bytes32(),
            expected_namespace_id: [0xAB_u8; NAMESPACE_ID_BYTE_LENGTH],
        },
        PackageHostCompositionRefusal::InnerCollaboratorSetMismatch {
            declared_inner_selections: BTreeSet::from([
                PackageHostInnerSelection::Hashing,
                PackageHostInnerSelection::Cas,
            ]),
            expected_inner_selections: BTreeSet::from([PackageHostInnerSelection::Storage]),
        },
        PackageHostCompositionRefusal::DisallowedSingleUseSlotBinding {
            slot: PackageHostInputSlot::LoopbackInboundRequest,
            offered_form: secret_form,
            payload_kind: SingleUsePayloadKind::Secret,
            secret_custody_class: Some(SecretCustodyClass::MemoryOnly),
        },
        PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope {
            actual_scope: IdempotencyScopeKind::SagaRun,
        },
        PackageHostCompositionRefusal::PreParseCeilingOutsideDeclarationRange {
            requested_ceiling: ceiling_256,
            min_declared_ceiling: ceiling_512,
            max_declared_ceiling: ceiling_1024,
        },
        PackageHostCompositionRefusal::PlaintextCommitmentPolicyViolation {
            disclosure_mode: PlaintextRootDisclosureMode::Keyed,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        PackageHostCompositionRefusal::UnadmittedAliasEvidencePolicy {
            requested_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            admitted_policies: BTreeSet::from([AliasEvidencePolicy::SignedStatementOnly]),
        },
        PackageHostCompositionRefusal::InvalidInputSlotFormDirection {
            slot: PackageHostInputSlot::LoopbackInboundRequest,
            rejected_form: PackageHostRejectedInputForm::Loopback(
                LoopbackRegistryFormDescriptor::OutboundResponse {
                    namespace: PackageNamespaceIdentifier::Npm,
                    authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                },
            ),
        },
        PackageHostCompositionRefusal::LoopbackCeilingMismatch {
            plan_ceiling: ceiling_512,
            descriptor_ceiling: ceiling_1024,
        },
        PackageHostCompositionRefusal::SlotCommitmentSchemeMismatch {
            slot: PackageHostInputSlot::AliasLookupQuery,
            violated_relation:
                PackageHostCrossSlotRelation::PlaintextCtMerkle512CommitmentAgreement,
            expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        },
        PackageHostCompositionRefusal::SlotEvidencePolicyMismatch {
            violated_relation: PackageHostCrossSlotRelation::EvidencePolicyAgreement,
            plan_policy: AliasEvidencePolicy::SignedStatementOnly,
            descriptor_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        },
        PackageHostCompositionRefusal::PackumentAvailabilityMismatch {
            violated_relation: PackageHostCrossSlotRelation::ZeroMetadataStorePortabilityAgreement,
            plan_availability: UpstreamRegistryAvailability::Available,
            descriptor_availability: UpstreamRegistryAvailability::Outage,
        },
    ]
}

/// Covers: IC-05@v3, XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: PackageHostCompositionRefusalReason::ALL ascends strictly by Ord and nonzero tag 1..=12, and PackageHostRejectedInputForm, PackageHostAcceptanceDeps, PackageHostAcceptanceParams, and PackageHostAcceptedForms order deterministically via derived Ord.
/// Arrange: PackageHostCompositionRefusalReason::ALL, all three PackageHostRejectedInputForm variants plus a single-field ClientEvidenceAlias variation, duplicate PackageHostAcceptanceDeps, and single-field variations of PackageHostAcceptanceParams and PackageHostAcceptedForms.
/// Act: compare adjacent pairs, insert into BTreeSet collections, and collect ordered elements.
/// Assert: ALL and BTreeSet orders agree with strictly ascending tags 1..=12, rejected forms order Loopback < ClientEvidenceAlias(SignedStatementOrDecryptedIntegrity) < ClientEvidenceAlias(SignedStatementOnly) < PortablePackument, deps deduplicate, and params/accepted-forms order deterministically by field.
#[test]
fn closed_set_and_bundle_derived_ord_are_deterministic_and_ascending() {
    // Arrange
    let all = PackageHostCompositionRefusalReason::ALL;
    let rejected_loopback =
        PackageHostRejectedInputForm::Loopback(LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        });
    let rejected_alias = PackageHostRejectedInputForm::ClientEvidenceAlias(
        ClientEvidenceAliasFormDescriptor::ResolutionRecord {
            namespace: PackageNamespaceIdentifier::Npm,
            evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    );
    let rejected_alias_strict = PackageHostRejectedInputForm::ClientEvidenceAlias(
        ClientEvidenceAliasFormDescriptor::ResolutionRecord {
            namespace: PackageNamespaceIdentifier::Npm,
            evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    );
    let rejected_packument = PackageHostRejectedInputForm::PortablePackument(
        PortablePackumentFormDescriptor::AssembledPackument {
            namespace: PackageNamespaceIdentifier::Npm,
            metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
            dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
            upstream_availability: UpstreamRegistryAvailability::Available,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    );
    let deps_a = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let deps_b = PackageHostAcceptanceDeps;
    let params_low =
        build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides::default());
    let params_high = build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                ..PackageHostStagePlanParamsOverrides::default()
            },
        )),
        ..PackageHostAcceptanceParamsOverrides::default()
    });
    let accepted_low =
        build_package_host_accepted_forms(PackageHostAcceptedFormsOverrides::default());
    let accepted_high = build_package_host_accepted_forms(PackageHostAcceptedFormsOverrides {
        operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
        ..PackageHostAcceptedFormsOverrides::default()
    });

    // Act
    let reason_set: BTreeSet<PackageHostCompositionRefusalReason> = all.into_iter().collect();
    let tags: Vec<u8> = all.iter().map(|reason| reason.tag()).collect();
    let rejected_set = BTreeSet::from([
        rejected_packument,
        rejected_alias_strict,
        rejected_loopback,
        rejected_alias,
    ]);
    let deps_set = BTreeSet::from([deps_a, deps_b]);
    let params_set = BTreeSet::from([params_high.clone(), params_low.clone()]);
    let accepted_set = BTreeSet::from([accepted_high.clone(), accepted_low.clone()]);

    // Assert
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].tag() < pair[1].tag());
        assert_ne!(pair[0].tag(), 0_u8);
    }
    assert_eq!(tags, (1_u8..=12_u8).collect::<Vec<u8>>());
    assert_eq!(reason_set.into_iter().collect::<Vec<_>>(), all.to_vec());
    assert!(rejected_alias < rejected_alias_strict);
    assert_eq!(
        rejected_set.into_iter().collect::<Vec<_>>(),
        vec![
            rejected_loopback,
            rejected_alias,
            rejected_alias_strict,
            rejected_packument,
        ]
    );
    assert_eq!(deps_set.len(), 1);
    assert_eq!(
        params_set.into_iter().collect::<Vec<_>>(),
        vec![params_low, params_high]
    );
    assert_eq!(
        accepted_set.into_iter().collect::<Vec<_>>(),
        vec![accepted_low, accepted_high]
    );
} // closed_set_and_bundle_derived_ord_are_deterministic_and_ascending

/// Covers: IC-05@v3, BRANCH-REFUSAL-REASON-SPELLING-AND-TAG, BRANCH-REFUSAL-REASON-ADMIT-KNOWN-NAME
/// Contract: every PackageHostCompositionRefusalReason variant maps to its exact canonical snake-case spelling and distinct nonzero u8 tag 1..=12 and round-trips through try_from_name and TryFrom<&str>.
/// Arrange: expected table of all 12 (variant, spelling, tag) triples.
/// Act: evaluate name(), tag(), try_from_name(name), and TryFrom<&str> on every entry.
/// Assert: every name, tag, and admission result matches the expected table with zero duplicates.
#[test]
fn refusal_reason_spellings_tags_and_known_name_admission_match_exact_table() {
    // Arrange
    let expected: [(PackageHostCompositionRefusalReason, &str, u8); 12] = [
        (
            PackageHostCompositionRefusalReason::NamespaceBindingMismatch,
            "namespace_binding_mismatch",
            1_u8,
        ),
        (
            PackageHostCompositionRefusalReason::InnerCollaboratorSetMismatch,
            "inner_collaborator_set_mismatch",
            2_u8,
        ),
        (
            PackageHostCompositionRefusalReason::DisallowedSingleUseSlotBinding,
            "disallowed_single_use_slot_binding",
            3_u8,
        ),
        (
            PackageHostCompositionRefusalReason::DisallowedIdempotencyKeyScope,
            "disallowed_idempotency_key_scope",
            4_u8,
        ),
        (
            PackageHostCompositionRefusalReason::PreParseCeilingOutsideDeclarationRange,
            "pre_parse_ceiling_outside_declaration_range",
            5_u8,
        ),
        (
            PackageHostCompositionRefusalReason::PlaintextCommitmentPolicyViolation,
            "plaintext_commitment_policy_violation",
            6_u8,
        ),
        (
            PackageHostCompositionRefusalReason::UnadmittedAliasEvidencePolicy,
            "unadmitted_alias_evidence_policy",
            7_u8,
        ),
        (
            PackageHostCompositionRefusalReason::InvalidInputSlotFormDirection,
            "invalid_input_slot_form_direction",
            8_u8,
        ),
        (
            PackageHostCompositionRefusalReason::LoopbackCeilingMismatch,
            "loopback_ceiling_mismatch",
            9_u8,
        ),
        (
            PackageHostCompositionRefusalReason::SlotCommitmentSchemeMismatch,
            "slot_commitment_scheme_mismatch",
            10_u8,
        ),
        (
            PackageHostCompositionRefusalReason::SlotEvidencePolicyMismatch,
            "slot_evidence_policy_mismatch",
            11_u8,
        ),
        (
            PackageHostCompositionRefusalReason::PackumentAvailabilityMismatch,
            "packument_availability_mismatch",
            12_u8,
        ),
    ];

    // Act
    let actual: Vec<(PackageHostCompositionRefusalReason, &'static str, u8)> =
        PackageHostCompositionRefusalReason::ALL
            .into_iter()
            .map(|reason| (reason, reason.name(), reason.tag()))
            .collect();

    // Assert
    assert_eq!(actual.as_slice(), &expected);
    for (variant, spelling, _tag) in expected {
        assert_eq!(
            PackageHostCompositionRefusalReason::try_from_name(spelling),
            Ok(variant)
        );
        assert_eq!(
            PackageHostCompositionRefusalReason::try_from(spelling),
            Ok(variant)
        );
    }
} // refusal_reason_spellings_tags_and_known_name_admission_match_exact_table

/// Covers: IC-05@v3, BRANCH-REFUSAL-REASON-REFUSE-UNKNOWN-NAME, BRANCH-UNKNOWN-REASON-ERROR-DISPLAY-AND-SOURCE
/// Contract: unknown refusal-reason spellings fail closed with PackageHostUnknownRefusalReasonError carrying unrecognized_name, secret-free Display text, None Error::source, and Send + Sync + 'static bounds.
/// Arrange: bounded list of invalid spellings ("", "NamespaceBindingMismatch", "namespace_binding_mismatch ", "unknown_reason").
/// Act: invoke try_from_name and TryFrom<&str> on each invalid spelling and inspect Display and Error::source().
/// Assert: every call returns the exact PackageHostUnknownRefusalReasonError matching the builder, Display renders unrecognized_name, source() is None, and the error is Send + Sync + 'static.
#[test]
fn refusal_reason_refuses_unknown_names_with_secret_free_error_and_none_source() {
    // Arrange
    assert_send_sync_static::<PackageHostUnknownRefusalReasonError>();
    let invalid_names = [
        "",
        "NamespaceBindingMismatch",
        "namespace_binding_mismatch ",
        "unknown_reason",
    ];

    // Act
    let results: Vec<_> = invalid_names
        .into_iter()
        .map(|candidate| {
            (
                candidate,
                PackageHostCompositionRefusalReason::try_from_name(candidate),
                PackageHostCompositionRefusalReason::try_from(candidate),
            )
        })
        .collect();

    // Assert
    for (candidate, from_fn, from_trait) in results {
        let expected_err = build_package_host_unknown_refusal_reason_error(
            PackageHostUnknownRefusalReasonErrorOverrides {
                unrecognized_name: Some(candidate.to_owned()),
            },
        );
        assert_eq!(from_fn, Err(expected_err.clone()));
        assert_eq!(from_trait, Err(expected_err.clone()));
        assert_eq!(
            expected_err.to_string(),
            format!("unrecognized package-host composition refusal reason name: {candidate}")
        );
        assert!(expected_err.source().is_none());
    }
} // refusal_reason_refuses_unknown_names_with_secret_free_error_and_none_source

/// Covers: IC-05@v3, XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-REJECTED-INPUT-FORM-PROJECTIONS
/// Contract: PackageHostRejectedInputForm projects Loopback, ClientEvidenceAlias, and PortablePackument onto their corresponding PackageHostInputSlot and delegates wire_code() to the wrapped form descriptor.
/// Arrange: all three PackageHostRejectedInputForm variants wrapping both input-direction (wire_code 1) and output-direction (wire_code 2) form descriptors.
/// Act: read input_slot() and wire_code() across all six wrapped form descriptors.
/// Assert: each variant maps to its exact PackageHostInputSlot and matches the inner descriptor wire_code().
#[test]
fn rejected_input_form_projects_input_slot_and_delegates_wire_code() {
    // Arrange
    let ceiling = build_pre_parse_request_ceiling(
        PreParseRequestCeilingConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            PackageHostRejectedInputForm::Loopback(
                LoopbackRegistryFormDescriptor::InboundRequest {
                    namespace: PackageNamespaceIdentifier::Npm,
                    authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                    pre_parse_ceiling: ceiling,
                },
            ),
            PackageHostInputSlot::LoopbackInboundRequest,
            1_u8,
        ),
        (
            PackageHostRejectedInputForm::Loopback(
                LoopbackRegistryFormDescriptor::OutboundResponse {
                    namespace: PackageNamespaceIdentifier::Npm,
                    authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                },
            ),
            PackageHostInputSlot::LoopbackInboundRequest,
            2_u8,
        ),
        (
            PackageHostRejectedInputForm::ClientEvidenceAlias(
                ClientEvidenceAliasFormDescriptor::LookupQuery {
                    namespace: PackageNamespaceIdentifier::Npm,
                    evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
            ),
            PackageHostInputSlot::AliasLookupQuery,
            1_u8,
        ),
        (
            PackageHostRejectedInputForm::ClientEvidenceAlias(
                ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                    namespace: PackageNamespaceIdentifier::Npm,
                    evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
            ),
            PackageHostInputSlot::AliasLookupQuery,
            2_u8,
        ),
        (
            PackageHostRejectedInputForm::PortablePackument(
                PortablePackumentFormDescriptor::SynthesisInput {
                    namespace: PackageNamespaceIdentifier::Npm,
                    metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                    dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                    upstream_availability: UpstreamRegistryAvailability::Available,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
            ),
            PackageHostInputSlot::PackumentSynthesisInput,
            1_u8,
        ),
        (
            PackageHostRejectedInputForm::PortablePackument(
                PortablePackumentFormDescriptor::AssembledPackument {
                    namespace: PackageNamespaceIdentifier::Npm,
                    metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                    dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                    upstream_availability: UpstreamRegistryAvailability::Outage,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                },
            ),
            PackageHostInputSlot::PackumentSynthesisInput,
            2_u8,
        ),
    ];

    // Act
    let actual: Vec<(PackageHostInputSlot, u8, PackageHostInputSlot, u8)> = cases
        .into_iter()
        .map(|(rejected_form, expected_slot, expected_code)| {
            (
                rejected_form.input_slot(),
                rejected_form.wire_code(),
                expected_slot,
                expected_code,
            )
        })
        .collect();

    // Assert
    for (actual_slot, actual_code, expected_slot, expected_code) in actual {
        assert_eq!(actual_slot, expected_slot);
        assert_eq!(actual_code, expected_code);
    }
} // rejected_input_form_projects_input_slot_and_delegates_wire_code

/// Covers: IC-05@v3, XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-COMPOSITION-REFUSAL-REASON-MAPPING, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-COMPOSITION-REFUSAL-ERROR-SOURCE-NONE
/// Contract: every PackageHostCompositionRefusal variant maps to its matching PackageHostCompositionRefusalReason, formats deterministic secret-free Display text with canonical names, hex namespace tags, ascending BTreeSet spellings, wire codes, and optional custody class, and returns None from Error::source.
/// Arrange: all 12 PackageHostCompositionRefusal variants plus a public single-use DisallowedSingleUseSlotBinding refusal with secret_custody_class = None.
/// Act: evaluate reason(), to_string(), and source() on every refusal variant.
/// Assert: reason() matches PackageHostCompositionRefusalReason::ALL in exact order, Display includes canonical names and formatted fields with zero raw secret bytes, source() is None for every variant, and PackageHostCompositionRefusal is Send + Sync + 'static.
#[test]
fn composition_refusal_maps_reason_renders_secret_free_display_and_reports_none_source() {
    // Arrange
    assert_send_sync_static::<PackageHostCompositionRefusal>();
    let refusals = sample_all_refusals();
    let public_single_use_refusal = PackageHostCompositionRefusal::DisallowedSingleUseSlotBinding {
        slot: PackageHostInputSlot::AliasLookupQuery,
        offered_form: DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor(),
        payload_kind: SingleUsePayloadKind::Public,
        secret_custody_class: None,
    };

    // Act
    let mapped_reasons: Vec<PackageHostCompositionRefusalReason> = refusals
        .iter()
        .map(PackageHostCompositionRefusal::reason)
        .collect();
    let rendered: Vec<String> = refusals.iter().map(ToString::to_string).collect();
    let public_rendered = public_single_use_refusal.to_string();

    // Assert
    assert_eq!(
        mapped_reasons,
        PackageHostCompositionRefusalReason::ALL.to_vec()
    );
    for (refusal, text) in refusals.iter().zip(rendered.iter()) {
        assert!(text.starts_with(refusal.reason().name()));
        assert!(refusal.source().is_none());
    }
    assert!(
        rendered[0].contains("636861696e746f7272656e742e6e616d6573706163652e6e706d000000000000")
    );
    assert!(rendered[0].contains(&"ab".repeat(NAMESPACE_ID_BYTE_LENGTH)));
    assert!(rendered[1].contains("[hashing, cas]"));
    assert!(rendered[1].contains("[storage]"));
    assert!(rendered[2].contains("asset_scope:decrypted_credential:memory_only:32B"));
    assert!(rendered[2].contains("payload_kind=secret"));
    assert!(rendered[2].contains("custody_class=memory_only"));
    assert!(public_rendered.contains("payload_kind=public"));
    assert!(public_rendered.contains("custody_class=none"));
    assert!(rendered[3].contains("saga_run"));
    assert!(rendered[4].contains("256"));
    assert!(rendered[4].contains("512..=1024"));
    assert!(rendered[5].contains("keyed"));
    assert!(rendered[5].contains("blake3_bao_1k"));
    assert!(rendered[6].contains("signed_statement_or_decrypted_integrity"));
    assert!(rendered[6].contains("[signed_statement_only]"));
    assert!(rendered[7].contains("loopback_inbound_request"));
    assert!(rendered[7].contains("wire_code=2"));
    assert!(rendered[8].contains("1024"));
    assert!(rendered[8].contains("512"));
    assert!(rendered[9].contains("plaintext_ct_merkle_512_commitment_agreement"));
    assert!(rendered[9].contains("blake3_bao_1k"));
    assert!(rendered[10].contains("evidence_policy_agreement"));
    assert!(rendered[10].contains("signed_statement_only"));
    assert!(rendered[11].contains("zero_metadata_store_portability_agreement"));
    assert!(rendered[11].contains("outage"));
} // composition_refusal_maps_reason_renders_secret_free_display_and_reports_none_source

/// Covers: IC-05@v3, XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3
/// Contract: mock_accept_package_host conforms to AcceptPackageHostFn with zero extra parameters and returns build_package_host_accepted_forms defaults.
/// Arrange: function pointer typed as AcceptPackageHostFn bound to mock_accept_package_host and default built deps, params, declaration, and payload.
/// Act: invoke the function pointer over built defaults.
/// Assert: returned result equals Ok(build_package_host_accepted_forms(Default::default())).
#[test]
fn mock_accept_package_host_conforms_to_accept_package_host_fn_signature() {
    // Arrange
    let fn_ptr: AcceptPackageHostFn = mock_accept_package_host;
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

    // Act
    let actual = fn_ptr(&deps, params, payload);

    // Assert
    assert_eq!(
        actual,
        Ok(build_package_host_accepted_forms(
            PackageHostAcceptedFormsOverrides::default()
        ))
    );
} // mock_accept_package_host_conforms_to_accept_package_host_fn_signature
