//! Unit tests covering post-dispatch behavior of [`super::call_ingest`]: intact member error propagation, output conformance refusals, verified success across async yields, and secret-free `tracing` telemetry.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::declaration::{
    DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams, DecodeUpstreamTarballParams,
    EscrowProvenanceProductConstructorParamsOverrides, IngestDeclarationError, IngestIdentifier,
    IngestInputFormBundleOverrides, IngestInputSlot,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind, IngestOutputSlot,
    IngestStagePlanParamsOverrides, IngestTransientFailureKind,
    ReleaseAttestationProductConstructorParamsOverrides,
    UpstreamTarballProductConstructorParamsOverrides, build_escrow_provenance_product,
    build_ingest_input_form_bundle, build_ingest_member_declaration,
    build_ingest_stage_plan_params, build_release_attestation_product,
    build_upstream_tarball_product,
};
use crate::error::{
    IngestBoundarySlot, IngestError, IngestFailedCapability, IngestRecoveryAction,
    PreEffectIngestDisposition, PreEffectMemberIngestErrorParams, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams, SyntheticIngestMemberError,
};
use crate::port::{
    IngestInput, IngestInvocationEnvelope, IngestOutput, IngestOutputFormDescriptor,
    IngestPortParams,
};

use super::call_ingest;
use super::mock::{
    IngestCallDepsOverrides, IngestCallParamsOverrides, IngestCallPayloadOverrides,
    IngestRegisteredMemberOverrides, build_ingest_call_deps, build_ingest_call_params,
    build_ingest_call_payload, build_ingest_registered_member,
};
use super::test_harness::{TestIngestPort, TestPortFault};
use super::test_harness_outputs::build_corrupt_output;
use super::test_telemetry_harness::{poll_send_future, with_captured_call_telemetry};

fn extract_corrupt_decode_error(
    output: &IngestOutput,
    expected_form: IngestOutputFormDescriptor,
) -> Result<IngestDeclarationError, String> {
    let res = match (output, expected_form) {
        (
            IngestOutput::VerifiedUpstreamTarball(product),
            IngestOutputFormDescriptor::VerifiedTarball(accepted_form),
        ) => product
            .decode_receipt(DecodeUpstreamTarballParams { accepted_form })
            .map(|_| ()),
        (
            IngestOutput::ValidatedReleaseAttestation(product),
            IngestOutputFormDescriptor::ValidatedAttestation(accepted_form),
        ) => product
            .decode_receipt(DecodeReleaseAttestationParams { accepted_form })
            .map(|_| ()),
        (
            IngestOutput::EscrowProvenanceRecord(product),
            IngestOutputFormDescriptor::EscrowRecord(accepted_form),
        ) => product
            .decode_receipt(DecodeEscrowProvenanceParams { accepted_form })
            .map(|_| ()),
        (
            IngestOutput::VerifiedUpstreamTarball(_)
            | IngestOutput::ValidatedReleaseAttestation(_)
            | IngestOutput::EscrowProvenanceRecord(_),
            IngestOutputFormDescriptor::VerifiedTarball(_)
            | IngestOutputFormDescriptor::ValidatedAttestation(_)
            | IngestOutputFormDescriptor::EscrowRecord(_),
        ) => return Err("corrupt fixture form disagreed with expected output form".to_owned()),
    };
    match res {
        Err(err) => Ok(err),
        Ok(()) => Err("corrupt output fixture unexpectedly decoded cleanly".to_owned()),
    }
}

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CALL-MEMBER-ERROR-PROPAGATED-INTACT
/// Contract: call_ingest surfaces member Err(IngestError) unchanged, preserving opaque MemberSource downcasting and unconsumed SingleUseWrapper custody by move while emitting setting-named bound/retry events.
/// Arrange: TestIngestPort instances configured with ReturnOpaqueMemberError (with SingleUseWrapper), ReturnTransientExhausted, and ReturnTarballBoundViolation.
/// Act: invoke call_ingest against each faulted port inside with_captured_call_telemetry.
/// Assert: whole outer IngestError matches, opaque SyntheticIngestMemberError downcasts with exact detail_code, SingleUseWrapper recovers intact by move with zero secret bytes in logs, and setting-named events record retry_budget and tarball_ceiling.
#[test]
fn call_ingest_propagates_member_errors_intact_and_records_bound_events() -> Result<(), String> {
    // Arrange
    let opaque_port = Arc::new(TestIngestPort::new(
        build_ingest_member_declaration(
            IngestMemberDeclarationConstructorParamsOverrides::default(),
        ),
        TestPortFault::ReturnOpaqueMemberError {
            detail_code: 4242,
            include_single_use: true,
        },
    ));
    let opaque_port_dyn: Arc<dyn crate::port::IIngestPort> = opaque_port.clone();
    let opaque_member =
        build_ingest_registered_member(opaque_port_dyn, IngestRegisteredMemberOverrides::default());
    let deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, opaque_member)]),
        IngestCallDepsOverrides::default(),
    );
    let params = build_ingest_call_params(IngestCallParamsOverrides::default());
    let payload = build_ingest_call_payload(IngestCallPayloadOverrides::default());
    let expected_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let secret_hex: String = expected_wrapper
        .expose_secret_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let expected_opaque_err =
        IngestError::from_pre_effect_member_source(PreEffectMemberIngestErrorParams {
            source_id: params.identifier,
            operation_kind: params.plan_params.operation_kind,
            stage_idempotency_key: Some(payload.stage_idempotency_key),
            disposition: PreEffectIngestDisposition::PreEffectFailure,
            failed_capability: IngestFailedCapability::UpstreamTransport,
            recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            member_source: Box::new(SyntheticIngestMemberError {
                failed_operation: IngestOperationKind::FetchUpstreamTarball,
                detail_code: 4242,
            }),
            unconsumed_single_use_inputs: BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
            )]),
        });
    let bound_payload = build_ingest_call_payload(IngestCallPayloadOverrides::default());
    let bound_cases = [
        (
            TestPortFault::ReturnTransientExhausted,
            "retry_budget",
            "transient_upstream_exhausted",
            IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                source_id: params.identifier,
                operation_kind: params.plan_params.operation_kind,
                stage_idempotency_key: Some(bound_payload.stage_idempotency_key),
                detail: RecoverableIngestRefusalDetail::TransientUpstreamExhausted {
                    last_failure: IngestTransientFailureKind::ConnectTimeout,
                    attempts_made: params.plan_params.call_budget.max_attempts(),
                    budget: params.plan_params.call_budget,
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
        (
            TestPortFault::ReturnTarballBoundViolation,
            "tarball_ceiling",
            "tarball_byte_bound_violation",
            IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                source_id: params.identifier,
                operation_kind: params.plan_params.operation_kind,
                stage_idempotency_key: Some(bound_payload.stage_idempotency_key),
                detail: RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                    actual_bytes: u64::from(params.plan_params.tarball_ceiling.max_bytes())
                        .saturating_add(1),
                    declared_content_length: None,
                    ceiling: params.plan_params.tarball_ceiling,
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
    ];

    // Act
    let (outcome, captured) =
        with_captured_call_telemetry(|| poll_send_future(call_ingest(&deps, params, payload)));
    let outcome = outcome?;
    let mut bound_outcomes = Vec::with_capacity(bound_cases.len());
    for (fault, expected_setting, expected_detail_name, expected_err) in bound_cases {
        let fault_port: Arc<dyn crate::port::IIngestPort> = Arc::new(TestIngestPort::new(
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            ),
            fault,
        ));
        let fault_member =
            build_ingest_registered_member(fault_port, IngestRegisteredMemberOverrides::default());
        let fault_deps = build_ingest_call_deps(
            BTreeMap::from([(IngestIdentifier::Npm, fault_member)]),
            IngestCallDepsOverrides::default(),
        );
        let (res, bound_captured) = with_captured_call_telemetry(|| {
            poll_send_future(call_ingest(&fault_deps, params, bound_payload.clone()))
        });
        let res = res?;
        bound_outcomes.push((
            res,
            expected_err,
            bound_captured.into_events(),
            expected_setting,
            expected_detail_name,
        ));
    }

    // Assert
    let Err(member_err) = outcome else {
        return Err("expected opaque member error".to_owned());
    };
    assert_eq!(member_err, expected_opaque_err);
    let downcast = member_err.downcast_member_source::<SyntheticIngestMemberError>();
    assert_eq!(
        downcast,
        Some(&SyntheticIngestMemberError {
            failed_operation: IngestOperationKind::FetchUpstreamTarball,
            detail_code: 4242,
        })
    );
    assert!(member_err.has_unconsumed_single_use_inputs());
    let recovered = member_err.into_unconsumed_single_use_inputs();
    assert_eq!(
        recovered,
        BTreeMap::from([(IngestInputSlot::TarballFetchRequest, expected_wrapper)])
    );
    assert_eq!(opaque_port.invoke_count(), 1);
    assert!(!secret_hex.is_empty());
    assert!(
        captured
            .events()
            .iter()
            .all(|ev| ev.fields.values().all(|val| !val.contains(&secret_hex)))
    );
    assert!(captured.events().iter().any(|ev| {
        ev.fields.get("refusal_detail").map(String::as_str) == Some("member_source")
    }));
    for (res, expected_err, events, expected_setting, expected_detail_name) in bound_outcomes {
        assert_eq!(res, Err(expected_err));
        assert!(
            events.iter().any(|ev| {
                ev.fields.get("setting").map(String::as_str) == Some(expected_setting)
            })
        );
        assert!(events.iter().any(|ev| {
            ev.fields.get("refusal_detail").map(String::as_str) == Some(expected_detail_name)
        }));
    }
    Ok(())
} // call_ingest_propagates_member_errors_intact_and_records_bound_events

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSAL
/// Contract: call_ingest fails closed at the family exit boundary with ValueRefusal when a member emits a wrong output form descriptor or corrupt canonical bytes failing decode_receipt.
/// Arrange: TestIngestPort with EmitWrongOutputForm and EmitCorruptOutputBytes across all three operation kinds.
/// Act: invoke call_ingest for each faulted member.
/// Assert: EmitWrongOutputForm yields exact ReceiptFormRefusal on Output(output.output_slot()) and EmitCorruptOutputBytes yields exact ValueRefusal IngestError with DeclarationOrProductValidation across all three operations.
#[test]
fn call_ingest_refuses_non_conformant_member_outputs() -> Result<(), String> {
    // Arrange
    let wrong_form_port: Arc<dyn crate::port::IIngestPort> = Arc::new(TestIngestPort::new(
        build_ingest_member_declaration(
            IngestMemberDeclarationConstructorParamsOverrides::default(),
        ),
        TestPortFault::EmitWrongOutputForm,
    ));
    let wrong_member =
        build_ingest_registered_member(wrong_form_port, IngestRegisteredMemberOverrides::default());
    let wrong_deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, wrong_member)]),
        IngestCallDepsOverrides::default(),
    );
    let params = build_ingest_call_params(IngestCallParamsOverrides::default());
    let payload = build_ingest_call_payload(IngestCallPayloadOverrides::default());
    let expected_wrong_form =
        IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: params.identifier,
            operation_kind: params.plan_params.operation_kind,
            stage_idempotency_key: Some(payload.stage_idempotency_key),
            detail: RecoverableIngestRefusalDetail::ReceiptFormRefusal {
                slot: IngestBoundarySlot::Output(IngestOutputSlot::ValidatedReleaseAttestation),
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    let corrupt_port: Arc<dyn crate::port::IIngestPort> = Arc::new(TestIngestPort::new(
        build_ingest_member_declaration(
            IngestMemberDeclarationConstructorParamsOverrides::default(),
        ),
        TestPortFault::EmitCorruptOutputBytes,
    ));
    let corrupt_member =
        build_ingest_registered_member(corrupt_port, IngestRegisteredMemberOverrides::default());
    let corrupt_deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, corrupt_member)]),
        IngestCallDepsOverrides::default(),
    );
    let op_inputs = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            IngestInput::TarballFetchRequest(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides::default(),
            )),
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            IngestInput::AttestationVerificationQuery(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides::default(),
            )),
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            IngestInput::EscrowProvenanceBindingInput(build_escrow_provenance_product(
                EscrowProvenanceProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default())
                            .escrow_binding,
                    ),
                    view: None,
                },
            )),
        ),
    ];

    // Act
    let actual_wrong = poll_send_future(call_ingest(&wrong_deps, params, payload))?;
    let mut corrupt_outcomes = Vec::with_capacity(op_inputs.len());
    for (op, input) in op_inputs {
        let op_params = build_ingest_call_params(IngestCallParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(op),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let port_params = IngestPortParams {
            plan_params: op_params.plan_params,
        };
        let corrupt_sample = build_corrupt_output(port_params);
        let expected_decode_err =
            extract_corrupt_decode_error(&corrupt_sample, port_params.expected_output_form())?;
        let op_payload = build_ingest_call_payload(IngestCallPayloadOverrides {
            envelope: Some(IngestInvocationEnvelope::Fresh(input)),
            ..Default::default()
        });
        let expected_corrupt_err =
            IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
                source_id: op_params.identifier,
                operation_kind: op,
                stage_idempotency_key: Some(op_payload.stage_idempotency_key),
                detail: RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                    error: expected_decode_err,
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            });
        let res = poll_send_future(call_ingest(&corrupt_deps, op_params, op_payload))?;
        corrupt_outcomes.push((res, expected_corrupt_err));
    }

    // Assert
    assert_eq!(actual_wrong, Err(expected_wrong_form));
    for (res, expected_corrupt_err) in corrupt_outcomes {
        assert_eq!(res, Err(expected_corrupt_err));
    }
    Ok(())
} // call_ingest_refuses_non_conformant_member_outputs

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CALL-DISPATCH-AND-OUTPUT-VERIFIED-SUCCESS
/// Contract: call_ingest dispatches valid FetchUpstreamTarball, VerifyReleaseAttestation, and BindEscrowProvenance invocations across async yields without holding non-Send spans across .await and delivers verified IngestOutput directly.
/// Arrange: YieldOnceThenSucceed TestIngestPort registered in IngestCallDeps and valid params/payloads across all three operations and both StageExecution and InnerFamilyCall scopes.
/// Act: invoke call_ingest inside with_captured_call_telemetry and poll the Send future to completion.
/// Assert: every call returns Ok(output) matching expected_output_form() and emits a completion tracing event naming output_slot.
#[test]
fn call_ingest_dispatches_and_verifies_outputs_across_operations_and_yields() -> Result<(), String>
{
    // Arrange
    let port = Arc::new(TestIngestPort::new(
        build_ingest_member_declaration(
            IngestMemberDeclarationConstructorParamsOverrides::default(),
        ),
        TestPortFault::YieldOnceThenSucceed,
    ));
    let port_dyn: Arc<dyn crate::port::IIngestPort> = port.clone();
    let member =
        build_ingest_registered_member(port_dyn, IngestRegisteredMemberOverrides::default());
    let deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, member)]),
        IngestCallDepsOverrides::default(),
    );
    let cases = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            IdempotencyScopeKind::StageExecution,
            IngestInput::TarballFetchRequest(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides::default(),
            )),
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            IdempotencyScopeKind::InnerFamilyCall,
            IngestInput::AttestationVerificationQuery(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides::default(),
            )),
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            IdempotencyScopeKind::StageExecution,
            IngestInput::EscrowProvenanceBindingInput(build_escrow_provenance_product(
                EscrowProvenanceProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default())
                            .escrow_binding,
                    ),
                    view: None,
                },
            )),
        ),
    ];

    // Act
    let mut completed = Vec::with_capacity(cases.len());
    for (op, scope_kind, input) in cases {
        let params = build_ingest_call_params(IngestCallParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(op),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let expected_out = IngestPortParams {
            plan_params: params.plan_params,
        }
        .expected_output_form();
        let payload = build_ingest_call_payload(IngestCallPayloadOverrides {
            stage_idempotency_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(scope_kind),
                    ..Default::default()
                },
            )),
            envelope: Some(IngestInvocationEnvelope::Fresh(input)),
        });
        let (output, captured) =
            with_captured_call_telemetry(|| poll_send_future(call_ingest(&deps, params, payload)));
        let output = output?.map_err(|e| format!("{e}"))?;
        completed.push((output, expected_out, captured.into_events()));
    }

    // Assert
    for (output, expected_out, events) in completed {
        assert_eq!(output.form_descriptor(), expected_out);
        assert!(events.iter().any(|ev| {
            ev.fields.get("output_slot").map(String::as_str) == Some(output.output_slot().name())
        }));
    }
    assert_eq!(port.invoke_count(), 3);
    Ok(())
} // call_ingest_dispatches_and_verifies_outputs_across_operations_and_yields
