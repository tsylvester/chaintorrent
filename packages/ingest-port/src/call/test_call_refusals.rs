//! Unit tests covering pre-dispatch refusals of [`super::call_ingest`]: unselected identifier, disallowed idempotency scopes, plan/declaration policy refusals, and mismatched input receipt forms.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IngestAttestationSchemePolicy, IngestCallBudgetConstructorParamsOverrides,
    IngestCrossSlotRelation, IngestDeclarationError, IngestIdentifier, IngestInputSlot,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind,
    IngestOutputInheritanceOverrides, IngestOutputSlot, IngestStagePlanParamsOverrides,
    ReleaseAttestationFormDescriptor, ReleaseAttestationProductConstructorParamsOverrides,
    UpstreamTarballFormDescriptor, UpstreamTarballProductConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_call_budget,
    build_ingest_member_declaration, build_ingest_output_inheritance,
    build_ingest_stage_plan_params, build_release_attestation_product,
    build_upstream_tarball_product, build_upstream_tarball_size_ceiling,
};
use crate::error::{
    IngestBoundarySlot, IngestDisposition, IngestError, IngestFailedCapability,
    IngestRecoveryAction, IngestRefusalDetail, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams,
};
use crate::port::{IngestInput, IngestInvocationEnvelope};

use super::call_ingest;
use super::interface::CallIngestFn;
use super::mock::{
    IngestCallDepsOverrides, IngestCallParamsOverrides, IngestCallPayloadOverrides,
    IngestRegisteredMemberOverrides, build_ingest_call_deps, build_ingest_call_params,
    build_ingest_call_payload, build_ingest_registered_member,
};
use super::test_harness::TestIngestPort;
use super::test_telemetry_harness::{poll_send_future, with_captured_call_telemetry};

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: call_ingest refuses dispatch with PreEffectFailure and UnselectedIdentifier when params.identifier is absent from deps.members, emitting secret-free tracing telemetry.
/// Arrange: empty IngestCallDeps, valid IngestCallParams for Npm, and valid IngestCallPayload.
/// Act: invoke call_ingest via CallIngestFn inside with_captured_call_telemetry.
/// Assert: returns exact whole IngestError with PreEffectFailure, FamilyDispatch, CorrectAdmittedPlanSelection, and UnselectedIdentifier, and records the family-call span and refusal event.
#[test]
fn call_ingest_refuses_unselected_identifier_with_telemetry() -> Result<(), String> {
    // Arrange
    let dispatch: CallIngestFn = call_ingest;
    let deps = build_ingest_call_deps(BTreeMap::new(), IngestCallDepsOverrides::default());
    let params = build_ingest_call_params(IngestCallParamsOverrides::default());
    let payload = build_ingest_call_payload(IngestCallPayloadOverrides::default());
    let expected = IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
        source_id: params.identifier,
        operation_kind: params.plan_params.operation_kind,
        stage_idempotency_key: Some(payload.stage_idempotency_key),
        detail: RecoverableIngestRefusalDetail::UnselectedIdentifier {
            identifier: params.identifier,
        },
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let (actual, captured) =
        with_captured_call_telemetry(|| poll_send_future(dispatch(&deps, params, payload)));
    let actual = actual?;

    // Assert
    let Err(actual_err) = actual else {
        return Err("expected UnselectedIdentifier refusal".to_owned());
    };
    assert_eq!(actual_err, expected);
    assert_eq!(
        actual_err.disposition(),
        IngestDisposition::PreEffectFailure
    );
    assert_eq!(
        actual_err.failed_capability(),
        IngestFailedCapability::FamilyDispatch
    );
    assert_eq!(
        actual_err.recovery_action(),
        IngestRecoveryAction::CorrectAdmittedPlanSelection
    );
    assert_eq!(
        actual_err.refusal_detail(),
        Some(&IngestRefusalDetail::UnselectedIdentifier {
            identifier: IngestIdentifier::Npm,
        })
    );
    assert!(!captured.span_names().is_empty());
    assert!(captured.events().iter().any(|ev| {
        ev.fields.get("disposition").map(String::as_str)
            == Some(IngestDisposition::PreEffectFailure.name())
            && ev.fields.get("refusal_detail").map(String::as_str) == Some("unselected_identifier")
    }));
    Ok(())
} // call_ingest_refuses_unselected_identifier_with_telemetry

/// Covers: FF-01, PC-02, BRANCH-CALL-DISALLOWED-IDEMPOTENCY-SCOPE
/// Contract: call_ingest refuses SagaRun, SagaCompensation, and SagaFinalizer keys before invoking the member port with PreEffectFailure and DisallowedIdempotencyScope.
/// Arrange: registered conformant TestIngestPort and payloads carrying SagaRun, SagaCompensation, and SagaFinalizer keys.
/// Act: invoke call_ingest for each disallowed scope.
/// Assert: every call returns exact whole IngestError with PreEffectFailure, FamilyDispatch, CorrectAdmittedPlanSelection, DisallowedIdempotencyScope { scope_kind }, and zero port invocations.
#[test]
fn call_ingest_refuses_disallowed_idempotency_scopes_before_invoke() -> Result<(), String> {
    // Arrange
    let port = Arc::new(TestIngestPort::default_conformant());
    let member =
        build_ingest_registered_member(port.clone(), IngestRegisteredMemberOverrides::default());
    let deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, member)]),
        IngestCallDepsOverrides::default(),
    );
    let params = build_ingest_call_params(IngestCallParamsOverrides::default());
    let disallowed_scopes = [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    let arranged: Vec<(IngestError, super::interface::IngestCallPayload)> = disallowed_scopes
        .into_iter()
        .map(|scope_kind| {
            let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope_kind),
                ..Default::default()
            });
            let payload = build_ingest_call_payload(IngestCallPayloadOverrides {
                stage_idempotency_key: Some(key),
                ..Default::default()
            });
            let expected =
                IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                    source_id: params.identifier,
                    operation_kind: params.plan_params.operation_kind,
                    stage_idempotency_key: Some(key),
                    detail: RecoverableIngestRefusalDetail::DisallowedIdempotencyScope {
                        scope_kind,
                    },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                });
            (expected, payload)
        })
        .collect();

    // Act
    let mut outcomes = Vec::with_capacity(arranged.len());
    for (expected, payload) in arranged {
        let actual = poll_send_future(call_ingest(&deps, params, payload))?;
        outcomes.push((actual, expected));
    }

    // Assert
    for (actual, expected) in outcomes {
        assert_eq!(actual, Err(expected));
    }
    assert_eq!(port.invoke_count(), 0);
    Ok(())
} // call_ingest_refuses_disallowed_idempotency_scopes_before_invoke

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CALL-PLAN-OR-DECLARATION-POLICY-REFUSAL
/// Contract: call_ingest refuses plan and declaration policy violations ahead of IIngestPort::invoke with ValueRefusal, mapped RecoverableIngestRefusalDetail, and setting-named ceiling/deadline/retry tracing events.
/// Arrange: table of policy-violating (declaration_overrides, plan_overrides, expected_detail, expected_setting_name) cases over a conformant TestIngestPort.
/// Act: invoke call_ingest for each case under with_captured_call_telemetry.
/// Assert: every case returns exact ValueRefusal IngestError with zero port invocations and emits the expected setting-named tracing event where a bound is violated.
#[test]
fn call_ingest_refuses_plan_and_declaration_policy_violations() -> Result<(), String> {
    // Arrange
    let min_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(8_192),
        });
    let max_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(16_384),
        });
    let too_small_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(4_096),
        });
    let too_fast_budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        deadline_millis: Some(500),
        max_attempts: Some(1),
        base_backoff_millis: Some(25),
    });
    let too_many_retries_budget =
        build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
            deadline_millis: Some(5_000),
            max_attempts: Some(4),
            base_backoff_millis: Some(50),
        });

    let cases: Vec<(
        IngestMemberDeclarationConstructorParamsOverrides,
        IngestStagePlanParamsOverrides,
        RecoverableIngestRefusalDetail,
        Option<&'static str>,
    )> = vec![
        (
            IngestMemberDeclarationConstructorParamsOverrides {
                admitted_scheme_policies: Some(BTreeSet::from([
                    IngestAttestationSchemePolicy::EcdsaP256Only,
                ])),
                ..Default::default()
            },
            IngestStagePlanParamsOverrides {
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
                ..Default::default()
            },
            RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                scheme_id: SignatureSchemeId::EcdsaP384,
            },
            None,
        ),
        (
            IngestMemberDeclarationConstructorParamsOverrides {
                min_tarball_ceiling: Some(min_ceiling),
                max_tarball_ceiling: Some(max_ceiling),
                ..Default::default()
            },
            IngestStagePlanParamsOverrides {
                tarball_ceiling: Some(too_small_ceiling),
                ..Default::default()
            },
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::TarballCeilingOutOfBounds {
                    attempted_bytes: too_small_ceiling.max_bytes(),
                    min_bytes: min_ceiling.max_bytes(),
                    max_bytes: max_ceiling.max_bytes(),
                },
            },
            Some("tarball_ceiling"),
        ),
        (
            IngestMemberDeclarationConstructorParamsOverrides {
                min_deadline_millis: Some(1_000),
                max_deadline_millis: Some(10_000),
                ..Default::default()
            },
            IngestStagePlanParamsOverrides {
                call_budget: Some(too_fast_budget),
                ..Default::default()
            },
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::DeadlineOutOfBounds {
                    attempted_millis: 500,
                    min_millis: 1_000,
                    max_millis: 10_000,
                },
            },
            Some("deadline_millis"),
        ),
        (
            IngestMemberDeclarationConstructorParamsOverrides {
                max_retry_attempts: Some(2),
                ..Default::default()
            },
            IngestStagePlanParamsOverrides {
                call_budget: Some(too_many_retries_budget),
                ..Default::default()
            },
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::RetryAttemptsOutOfBounds {
                    attempted_count: 4,
                    max_count: 2,
                },
            },
            Some("retry_budget"),
        ),
        (
            IngestMemberDeclarationConstructorParamsOverrides::default(),
            IngestStagePlanParamsOverrides {
                tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                ..Default::default()
            },
            RecoverableIngestRefusalDetail::DisallowedTlsProfile {
                actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            None,
        ),
        (
            IngestMemberDeclarationConstructorParamsOverrides::default(),
            IngestStagePlanParamsOverrides {
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            },
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                    actual_scheme: CommitmentSchemeId::Blake3Bao1k,
                },
            },
            None,
        ),
        (
            IngestMemberDeclarationConstructorParamsOverrides {
                cross_slot_relations: Some(BTreeSet::from([
                    IngestCrossSlotRelation::SourceAndNamespaceAlignment,
                ])),
                ..Default::default()
            },
            IngestStagePlanParamsOverrides::default(),
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::IncompleteMemberDeclaration,
            },
            None,
        ),
        (
            IngestMemberDeclarationConstructorParamsOverrides {
                fixed_inner_selections: Some(BTreeSet::new()),
                ..Default::default()
            },
            IngestStagePlanParamsOverrides::default(),
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::IncompleteMemberDeclaration,
            },
            None,
        ),
        (
            IngestMemberDeclarationConstructorParamsOverrides {
                output_inheritances: Some(BTreeSet::from([build_ingest_output_inheritance(
                    IngestOutputInheritanceOverrides {
                        output_slot: Some(IngestOutputSlot::EscrowProvenanceRecord),
                        property: Some(
                            crate::declaration::IngestInheritedProperty::AuthorityPosture,
                        ),
                        source_input_slot: Some(IngestInputSlot::EscrowProvenanceBindingInput),
                    },
                )])),
                ..Default::default()
            },
            IngestStagePlanParamsOverrides::default(),
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::IncompleteMemberDeclaration,
            },
            None,
        ),
    ];

    // Act
    let mut results = Vec::with_capacity(cases.len());
    for (decl_overrides, plan_overrides, expected_detail, expected_setting) in cases {
        let port = Arc::new(TestIngestPort::default_conformant());
        let member = build_ingest_registered_member(
            port.clone(),
            IngestRegisteredMemberOverrides {
                declaration: Some(build_ingest_member_declaration(decl_overrides)),
            },
        );
        let deps = build_ingest_call_deps(
            BTreeMap::from([(IngestIdentifier::Npm, member)]),
            IngestCallDepsOverrides::default(),
        );
        let params = build_ingest_call_params(IngestCallParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(plan_overrides)),
            ..Default::default()
        });
        let payload = build_ingest_call_payload(IngestCallPayloadOverrides::default());
        let expected_err =
            IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                source_id: params.identifier,
                operation_kind: params.plan_params.operation_kind,
                stage_idempotency_key: Some(payload.stage_idempotency_key),
                detail: expected_detail,
                unconsumed_single_use_inputs: BTreeMap::new(),
            });
        let (actual, captured) =
            with_captured_call_telemetry(|| poll_send_future(call_ingest(&deps, params, payload)));
        let actual = actual?;
        results.push((
            actual,
            expected_err,
            port.invoke_count(),
            captured.into_events(),
            expected_setting,
        ));
    }

    // Assert
    for (actual, expected_err, invoke_count, events, expected_setting) in results {
        assert_eq!(actual, Err(expected_err));
        assert_eq!(invoke_count, 0);
        assert!(events.iter().any(|ev| {
            ev.fields
                .get("refusal_detail")
                .is_some_and(|detail| !detail.is_empty())
        }));
        if let Some(setting_name) = expected_setting {
            assert!(
                events.iter().any(|ev| {
                    ev.fields.get("setting").map(String::as_str) == Some(setting_name)
                })
            );
        }
    }
    Ok(())
} // call_ingest_refuses_plan_and_declaration_policy_violations

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CALL-INPUT-RECEIPT-FORM-REFUSAL
/// Contract: call_ingest refuses operation-slot mismatches, output-arm products on input slots, and disagreed input descriptor parameters ahead of IIngestPort::invoke with ValueRefusal and ReceiptFormRefusal.
/// Arrange: valid declaration and plan parameters paired with cross-wired, output-arm, ceiling-mismatched, budget-mismatched, and policy-mismatched IngestInput payloads.
/// Act: invoke call_ingest for each mismatched payload.
/// Assert: every call returns exact ValueRefusal IngestError carrying ReceiptFormRefusal on the received input slot and zero port invocations.
#[test]
fn call_ingest_refuses_mismatched_input_receipt_forms_before_invoke() -> Result<(), String> {
    // Arrange
    let port = Arc::new(TestIngestPort::default_conformant());
    let member =
        build_ingest_registered_member(port.clone(), IngestRegisteredMemberOverrides::default());
    let deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, member)]),
        IngestCallDepsOverrides::default(),
    );
    let default_plan = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides::default());
    let attest_plan = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
        ..Default::default()
    });
    let other_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(32_768),
        });
    let other_budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        deadline_millis: Some(9_000),
        max_attempts: Some(2),
        base_backoff_millis: Some(50),
    });

    let cases: Vec<(
        crate::declaration::IngestStagePlanParams,
        IngestInput,
        IngestInputSlot,
    )> = vec![
        (
            default_plan,
            IngestInput::AttestationVerificationQuery(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides::default(),
            )),
            IngestInputSlot::AttestationVerificationQuery,
        ),
        (
            default_plan,
            IngestInput::TarballFetchRequest(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides {
                    form_descriptor: Some(UpstreamTarballFormDescriptor::VerifiedTarball {
                        source_id: IngestIdentifier::Npm,
                        namespace: IngestIdentifier::Npm.namespace(),
                        tarball_ceiling: default_plan.tarball_ceiling,
                        mutability_posture: default_plan.mutability_posture,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    }),
                    view: None,
                },
            )),
            IngestInputSlot::TarballFetchRequest,
        ),
        (
            default_plan,
            IngestInput::TarballFetchRequest(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides {
                    form_descriptor: Some(UpstreamTarballFormDescriptor::FetchRequest {
                        source_id: IngestIdentifier::Npm,
                        namespace: IngestIdentifier::Npm.namespace(),
                        tarball_ceiling: other_ceiling,
                        call_budget: default_plan.call_budget,
                        mutability_posture: default_plan.mutability_posture,
                        tls_profile_form: default_plan.tls_profile_form,
                    }),
                    view: None,
                },
            )),
            IngestInputSlot::TarballFetchRequest,
        ),
        (
            default_plan,
            IngestInput::TarballFetchRequest(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides {
                    form_descriptor: Some(UpstreamTarballFormDescriptor::FetchRequest {
                        source_id: IngestIdentifier::Npm,
                        namespace: IngestIdentifier::Npm.namespace(),
                        tarball_ceiling: default_plan.tarball_ceiling,
                        call_budget: other_budget,
                        mutability_posture: default_plan.mutability_posture,
                        tls_profile_form: default_plan.tls_profile_form,
                    }),
                    view: None,
                },
            )),
            IngestInputSlot::TarballFetchRequest,
        ),
        (
            attest_plan,
            IngestInput::AttestationVerificationQuery(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseAttestationFormDescriptor::VerificationQuery {
                        source_id: IngestIdentifier::Npm,
                        namespace: IngestIdentifier::Npm.namespace(),
                        scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    }),
                    view: None,
                },
            )),
            IngestInputSlot::AttestationVerificationQuery,
        ),
    ];

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for (plan_params, bad_input, expected_slot) in cases {
        let params = build_ingest_call_params(IngestCallParamsOverrides {
            plan_params: Some(plan_params),
            ..Default::default()
        });
        let payload = build_ingest_call_payload(IngestCallPayloadOverrides {
            envelope: Some(IngestInvocationEnvelope::Fresh(bad_input)),
            ..Default::default()
        });
        let expected = IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: params.identifier,
            operation_kind: plan_params.operation_kind,
            stage_idempotency_key: Some(payload.stage_idempotency_key),
            detail: RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Input(expected_slot),
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
        let actual = poll_send_future(call_ingest(&deps, params, payload))?;
        outcomes.push((actual, expected));
    }

    // Assert
    for (actual, expected) in outcomes {
        assert_eq!(actual, Err(expected));
    }
    assert_eq!(port.invoke_count(), 0);
    Ok(())
} // call_ingest_refuses_mismatched_input_receipt_forms_before_invoke
