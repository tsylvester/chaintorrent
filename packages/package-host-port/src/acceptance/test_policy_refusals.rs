//! Unit tests covering declaration, boundary-policy, and plan-parameter refusals in [`super::accept_package_host`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    AliasEvidencePolicy, NAMESPACE_ID_BYTE_LENGTH, PackageHostInnerSelection, PackageHostInputSlot,
    PackageHostMemberDeclarationConstructorParamsOverrides, PackageHostStagePlanParamsOverrides,
    PackageNamespaceIdentifier, PreParseRequestCeilingConstructorParamsOverrides,
    build_package_host_member_declaration, build_package_host_stage_plan_params,
    build_pre_parse_request_ceiling,
};

use super::test_telemetry_harness::capture_telemetry;
use super::{
    PackageHostAcceptanceDepsOverrides, PackageHostAcceptanceParamsOverrides,
    PackageHostAcceptancePayloadOverrides, PackageHostCompositionRefusal,
    PackageHostCompositionRefusalReason, accept_package_host, build_package_host_acceptance_deps,
    build_package_host_acceptance_params, build_package_host_acceptance_payload,
};

/// Covers: IC-05, PR-01, PR-02, BRANCH-REFUSE-NAMESPACE-BINDING-MISMATCH
/// Contract: accept_package_host refuses all-zero and mismatched bytes32 expected_namespace_id ahead of slot-form evaluation and emits a structured tracing refusal event.
/// Arrange: valid declaration and payload paired with all-zero expected_namespace_id and non-zero mismatched expected_namespace_id.
/// Act: invoke accept_package_host under capture_telemetry for both invalid namespace tags.
/// Assert: both return NamespaceBindingMismatch carrying exact declared and expected tags and emit tracing span + accepted=false refusal event naming namespace_binding_mismatch.
#[test]
fn accept_package_host_refuses_all_zero_and_mismatched_namespace_binding() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let declared_namespace_id = PackageNamespaceIdentifier::Npm.namespace_id_bytes32();
    let bad_tags = [
        [0_u8; NAMESPACE_ID_BYTE_LENGTH],
        [0x55_u8; NAMESPACE_ID_BYTE_LENGTH],
    ];

    // Act
    let results: Vec<_> = bad_tags
        .into_iter()
        .map(|expected_namespace_id| {
            let params =
                build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
                    expected_namespace_id: Some(expected_namespace_id),
                    ..PackageHostAcceptanceParamsOverrides::default()
                });
            let payload = build_package_host_acceptance_payload(
                &declaration,
                PackageHostAcceptancePayloadOverrides::default(),
            );
            (
                expected_namespace_id,
                capture_telemetry(|| accept_package_host(&deps, params, payload)),
            )
        })
        .collect();

    // Assert
    for (expected_namespace_id, captured) in results {
        assert_eq!(
            captured.value,
            Err(PackageHostCompositionRefusal::NamespaceBindingMismatch {
                declared_namespace: PackageNamespaceIdentifier::Npm,
                declared_namespace_id,
                expected_namespace_id,
            })
        );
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
            Some("false")
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("refusal_reason")
                .map(String::as_str),
            Some(PackageHostCompositionRefusalReason::NamespaceBindingMismatch.name())
        );
    }
} // accept_package_host_refuses_all_zero_and_mismatched_namespace_binding

/// Covers: IC-05, BRANCH-REFUSE-INNER-COLLABORATOR-SET-MISMATCH
/// Contract: accept_package_host refuses any expected_inner_selections set that differs from declaration.fixed_inner_selections() and records inner_collaborator_set_mismatch in tracing telemetry.
/// Arrange: declaration with {Hashing, Storage, Cas} paired with expected_inner_selections omitting Cas.
/// Act: invoke accept_package_host under capture_telemetry.
/// Assert: returns InnerCollaboratorSetMismatch carrying both declared and expected sets and emits accepted=false with inner_collaborator_set_mismatch.
#[test]
fn accept_package_host_refuses_inner_collaborator_set_mismatch() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let expected_inner_selections = BTreeSet::from([
        PackageHostInnerSelection::Hashing,
        PackageHostInnerSelection::Storage,
    ]);
    let params = build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
        expected_inner_selections: Some(expected_inner_selections.clone()),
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
            PackageHostCompositionRefusal::InnerCollaboratorSetMismatch {
                declared_inner_selections: declaration.fixed_inner_selections().clone(),
                expected_inner_selections,
            }
        )
    );
    assert_eq!(captured.telemetry.events.len(), 1);
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("accepted")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("refusal_reason")
            .map(String::as_str),
        Some(PackageHostCompositionRefusalReason::InnerCollaboratorSetMismatch.name())
    );
} // accept_package_host_refuses_inner_collaborator_set_mismatch

/// Covers: IC-05, XA-01, BRANCH-REFUSE-SINGLE-USE-OR-SECRET-SLOT-BINDING
/// Contract: accept_package_host refuses secret-backed CustodyProtected, secret-backed MemoryOnly, and public single-use slot bindings in deterministic ascending PackageHostInputSlot BTreeMap order without reading payload bytes.
/// Arrange: three single-use form cases (CustodyProtected secret on LoopbackInboundRequest, MemoryOnly secret on AliasLookupQuery, and public DeploymentId single-use form on PackumentSynthesisInput) plus a multi-slot map verifying lowest-slot precedence.
/// Act: invoke accept_package_host for each case under capture_telemetry.
/// Assert: each returns DisallowedSingleUseSlotBinding with exact slot, offered_form, payload_kind, and secret_custody_class, and emits disallowed_single_use_slot_binding.
#[test]
fn accept_package_host_refuses_secret_and_public_single_use_slot_bindings_in_ascending_order() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let custody_secret_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        },
    };
    let memory_secret_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
    };
    let public_deployment_form =
        DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();

    let cases = [
        (
            BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                custody_secret_form,
            )]),
            PackageHostInputSlot::LoopbackInboundRequest,
            custody_secret_form,
            SingleUsePayloadKind::Secret,
            Some(SecretCustodyClass::CustodyProtected),
        ),
        (
            BTreeMap::from([(PackageHostInputSlot::AliasLookupQuery, memory_secret_form)]),
            PackageHostInputSlot::AliasLookupQuery,
            memory_secret_form,
            SingleUsePayloadKind::Secret,
            Some(SecretCustodyClass::MemoryOnly),
        ),
        (
            BTreeMap::from([(
                PackageHostInputSlot::PackumentSynthesisInput,
                public_deployment_form,
            )]),
            PackageHostInputSlot::PackumentSynthesisInput,
            public_deployment_form,
            SingleUsePayloadKind::Public,
            None,
        ),
        (
            BTreeMap::from([
                (
                    PackageHostInputSlot::PackumentSynthesisInput,
                    public_deployment_form,
                ),
                (PackageHostInputSlot::AliasLookupQuery, memory_secret_form),
            ]),
            PackageHostInputSlot::AliasLookupQuery,
            memory_secret_form,
            SingleUsePayloadKind::Secret,
            Some(SecretCustodyClass::MemoryOnly),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(offered_map, expected_slot, expected_form, expected_kind, expected_custody)| {
                let params = build_package_host_acceptance_params(
                    PackageHostAcceptanceParamsOverrides::default(),
                );
                let payload = build_package_host_acceptance_payload(
                    &declaration,
                    PackageHostAcceptancePayloadOverrides {
                        offered_single_use_forms: Some(offered_map),
                        ..PackageHostAcceptancePayloadOverrides::default()
                    },
                );
                (
                    expected_slot,
                    expected_form,
                    expected_kind,
                    expected_custody,
                    capture_telemetry(|| accept_package_host(&deps, params, payload)),
                )
            },
        )
        .collect();

    // Assert
    for (expected_slot, expected_form, expected_kind, expected_custody, captured) in results {
        assert_eq!(
            captured.value,
            Err(
                PackageHostCompositionRefusal::DisallowedSingleUseSlotBinding {
                    slot: expected_slot,
                    offered_form: expected_form,
                    payload_kind: expected_kind,
                    secret_custody_class: expected_custody,
                }
            )
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("refusal_reason")
                .map(String::as_str),
            Some(PackageHostCompositionRefusalReason::DisallowedSingleUseSlotBinding.name())
        );
    }
} // accept_package_host_refuses_secret_and_public_single_use_slot_bindings_in_ascending_order

/// Covers: IC-05, XA-01, BRANCH-REFUSE-DISALLOWED-IDEMPOTENCY-KEY-SCOPE
/// Contract: accept_package_host refuses SagaRun, SagaCompensation, and SagaFinalizer StageIdempotencyKey scopes and records execution_scope and disallowed_idempotency_key_scope in tracing telemetry.
/// Arrange: valid declaration and params paired with StageIdempotencyKey instances across SagaRun, SagaCompensation, and SagaFinalizer.
/// Act: invoke accept_package_host under capture_telemetry for each disallowed scope.
/// Assert: each returns DisallowedIdempotencyKeyScope with exact actual_scope, span execution_scope equals actual_scope.name(), and event records disallowed_idempotency_key_scope.
#[test]
fn accept_package_host_refuses_saga_run_compensation_and_finalizer_key_scopes() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let disallowed_scopes = [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];

    // Act
    let results: Vec<_> = disallowed_scopes
        .into_iter()
        .map(|scope| {
            let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            });
            let params = build_package_host_acceptance_params(
                PackageHostAcceptanceParamsOverrides::default(),
            );
            let payload = build_package_host_acceptance_payload(
                &declaration,
                PackageHostAcceptancePayloadOverrides {
                    stage_idempotency_key: Some(Some(key)),
                    ..PackageHostAcceptancePayloadOverrides::default()
                },
            );
            (
                scope,
                capture_telemetry(|| accept_package_host(&deps, params, payload)),
            )
        })
        .collect();

    // Assert
    for (scope, captured) in results {
        assert_eq!(
            captured.value,
            Err(
                PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope {
                    actual_scope: scope,
                }
            )
        );
        assert_eq!(
            captured.telemetry.spans[0]
                .fields
                .get("execution_scope")
                .map(String::as_str),
            Some(scope.name())
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("refusal_reason")
                .map(String::as_str),
            Some(PackageHostCompositionRefusalReason::DisallowedIdempotencyKeyScope.name())
        );
    }
} // accept_package_host_refuses_saga_run_compensation_and_finalizer_key_scopes

/// Covers: IC-05, XA-01, PR-01, BRANCH-REFUSE-PRE-PARSE-CEILING-OUTSIDE-DECLARATION-RANGE
/// Contract: accept_package_host refuses plan_params.pre_parse_ceiling below min_pre_parse_ceiling or above max_pre_parse_ceiling.
/// Arrange: declaration bounded to [1024, 4096] bytes paired with requested ceilings of 512 bytes (below min) and 8192 bytes (above max).
/// Act: invoke accept_package_host for both out-of-range ceilings under capture_telemetry.
/// Assert: both return PreParseCeilingOutsideDeclarationRange carrying exact requested, min, and max ceilings and emit pre_parse_ceiling_outside_declaration_range.
#[test]
fn accept_package_host_refuses_pre_parse_ceiling_below_min_and_above_max() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let min_declared_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(1_024),
        });
    let max_declared_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(4_096),
        });
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides {
            min_pre_parse_ceiling: Some(min_declared_ceiling),
            max_pre_parse_ceiling: Some(max_declared_ceiling),
            ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let out_of_range = [
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(512),
        }),
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(8_192),
        }),
    ];

    // Act
    let results: Vec<_> = out_of_range
        .into_iter()
        .map(|requested_ceiling| {
            let params =
                build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
                    plan_params: Some(build_package_host_stage_plan_params(
                        PackageHostStagePlanParamsOverrides {
                            pre_parse_ceiling: Some(requested_ceiling),
                            ..PackageHostStagePlanParamsOverrides::default()
                        },
                    )),
                    ..PackageHostAcceptanceParamsOverrides::default()
                });
            let payload = build_package_host_acceptance_payload(
                &declaration,
                PackageHostAcceptancePayloadOverrides::default(),
            );
            (
                requested_ceiling,
                capture_telemetry(|| accept_package_host(&deps, params, payload)),
            )
        })
        .collect();

    // Assert
    for (requested_ceiling, captured) in results {
        assert_eq!(
            captured.value,
            Err(
                PackageHostCompositionRefusal::PreParseCeilingOutsideDeclarationRange {
                    requested_ceiling,
                    min_declared_ceiling,
                    max_declared_ceiling,
                }
            )
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("refusal_reason")
                .map(String::as_str),
            Some(
                PackageHostCompositionRefusalReason::PreParseCeilingOutsideDeclarationRange.name()
            )
        );
    }
} // accept_package_host_refuses_pre_parse_ceiling_below_min_and_above_max

/// Covers: IC-05, PR-02, PR-09, BRANCH-REFUSE-PLAINTEXT-COMMITMENT-POLICY-VIOLATION
/// Contract: accept_package_host refuses non-Public PlaintextRootDisclosureMode (Keyed and Absent) and non-CtMerkle512_4kV1 CommitmentSchemeId (Blake3Bao1k).
/// Arrange: valid declaration paired with (Keyed, CtMerkle512_4kV1), (Absent, CtMerkle512_4kV1), and (Public, Blake3Bao1k).
/// Act: invoke accept_package_host for each violating policy pair under capture_telemetry.
/// Assert: each returns PlaintextCommitmentPolicyViolation carrying exact disclosure_mode and commitment_scheme and emits plaintext_commitment_policy_violation.
#[test]
fn accept_package_host_refuses_non_public_disclosure_or_non_ct_merkle_512_scheme() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let violating_pairs = [
        (
            PlaintextRootDisclosureMode::Keyed,
            CommitmentSchemeId::CtMerkle512_4kV1,
        ),
        (
            PlaintextRootDisclosureMode::Absent,
            CommitmentSchemeId::CtMerkle512_4kV1,
        ),
        (
            PlaintextRootDisclosureMode::Public,
            CommitmentSchemeId::Blake3Bao1k,
        ),
    ];

    // Act
    let results: Vec<_> = violating_pairs
        .into_iter()
        .map(|(disclosure_mode, commitment_scheme)| {
            let params =
                build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
                    plan_params: Some(build_package_host_stage_plan_params(
                        PackageHostStagePlanParamsOverrides {
                            commitment_scheme: Some(commitment_scheme),
                            ..PackageHostStagePlanParamsOverrides::default()
                        },
                    )),
                    plaintext_disclosure_mode: Some(disclosure_mode),
                    ..PackageHostAcceptanceParamsOverrides::default()
                });
            let payload = build_package_host_acceptance_payload(
                &declaration,
                PackageHostAcceptancePayloadOverrides::default(),
            );
            (
                disclosure_mode,
                commitment_scheme,
                capture_telemetry(|| accept_package_host(&deps, params, payload)),
            )
        })
        .collect();

    // Assert
    for (disclosure_mode, commitment_scheme, captured) in results {
        assert_eq!(
            captured.value,
            Err(
                PackageHostCompositionRefusal::PlaintextCommitmentPolicyViolation {
                    disclosure_mode,
                    commitment_scheme,
                }
            )
        );
        assert_eq!(
            captured.telemetry.events[0]
                .fields
                .get("refusal_reason")
                .map(String::as_str),
            Some(PackageHostCompositionRefusalReason::PlaintextCommitmentPolicyViolation.name())
        );
    }
} // accept_package_host_refuses_non_public_disclosure_or_non_ct_merkle_512_scheme

/// Covers: IC-05, PR-02, BRANCH-REFUSE-UNADMITTED-EVIDENCE-POLICY
/// Contract: accept_package_host refuses plan_params.evidence_policy absent from declaration.admitted_evidence_policies().
/// Arrange: declaration admitting only SignedStatementOnly paired with plan requesting SignedStatementOrDecryptedIntegrity.
/// Act: invoke accept_package_host under capture_telemetry.
/// Assert: returns UnadmittedAliasEvidencePolicy carrying requested policy and admitted_policies set and emits unadmitted_alias_evidence_policy.
#[test]
fn accept_package_host_refuses_unadmitted_alias_evidence_policy() {
    // Arrange
    let deps = build_package_host_acceptance_deps(PackageHostAcceptanceDepsOverrides);
    let admitted_policies = BTreeSet::from([AliasEvidencePolicy::SignedStatementOnly]);
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides {
            admitted_evidence_policies: Some(admitted_policies.clone()),
            ..PackageHostMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let params = build_package_host_acceptance_params(PackageHostAcceptanceParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity),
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
            PackageHostCompositionRefusal::UnadmittedAliasEvidencePolicy {
                requested_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                admitted_policies,
            }
        )
    );
    assert_eq!(
        captured.telemetry.events[0]
            .fields
            .get("refusal_reason")
            .map(String::as_str),
        Some(PackageHostCompositionRefusalReason::UnadmittedAliasEvidencePolicy.name())
    );
} // accept_package_host_refuses_unadmitted_alias_evidence_policy
