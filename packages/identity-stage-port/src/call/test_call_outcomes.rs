//! Unit tests covering post-dispatch success, output-parity mismatch, opaque member-error forwarding, and live-lease conflict handling in [`super::call_identity_stage`].

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use crate::declaration::{
    IdentityStageCallParamsOverrides, IdentityStageInvocationEnvelope,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStageOutputFormDescriptor, IdentityStagePayloadOverrides,
    IdentityStageUnconsumedInputs, build_identity_stage_call_params,
    build_identity_stage_member_declaration, build_identity_stage_payload,
};
use crate::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStageFailedCapability,
    IdentityStagePostEffectMemberErrorParams, IdentityStagePostEffectMemberOutcome,
    IdentityStagePreEffectDisposition, IdentityStagePreEffectMemberErrorParams,
    IdentityStagePreEffectRecoveryAction, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageRecoveryAction,
    IdentityStageSettledOrInFlightRefusalDetail, IdentityStageSettledOrInFlightRefusalParams,
    IdentityStageSettledRecoveryAction, IdentityStageUnconsumedInputForm,
};

use super::call_identity_stage;
use super::interface::IdentityStageCallOutputMismatchError;
use super::test_support::{
    ConfigurableIdentityStagePort, TestMemberError, TestPortFault, build_fresh_input_for_operation,
    build_plan_for_operation, distinct_idempotency_key, poll_ready,
};

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CALL-MEMBER-SUCCESS@v3
/// Contract: call_identity_stage dispatches every valid Fresh operation across all 11 IdentityStageOperationKind arms as well as key-only ResumeByKey, verifying operation and principal-form parity and remaining cancel-safe when dropped before polling.
/// Arrange: wired compliant IdentityStageCallDeps, all 11 Fresh operations with distinct keys, one ResumeByKey invocation for a settled BindIdentity key, and one unpolled future.
/// Act: invoke call_identity_stage across all 11 Fresh operations and ResumeByKey, and construct then drop one future without polling.
/// Assert: every Fresh and ResumeByKey call returns Ok(output) with exact output form descriptor, bundle operation, and expected principal form, and dropping an unpolled future completes cleanly.
#[test]
fn call_identity_stage_succeeds_across_all_operations_resume_and_cancel_drop() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration,
        TestPortFault::None,
    ));

    // Act
    let mut fresh_results = Vec::with_capacity(IdentityStageOperationKind::ALL.len());
    for (idx, &operation) in IdentityStageOperationKind::ALL.iter().enumerate() {
        let key_byte = u8::try_from(idx.saturating_add(10)).unwrap_or(0xFE);
        let plan_params = build_plan_for_operation(operation);
        let expected_principal_form = plan_params.expected_principal_form();
        let params = build_identity_stage_call_params(IdentityStageCallParamsOverrides {
            plan_params: Some(plan_params),
            ..IdentityStageCallParamsOverrides::default()
        });
        let payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
            idempotency_key: Some(distinct_idempotency_key(key_byte)),
            envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
                build_fresh_input_for_operation(operation),
            ))),
        });

        let output = poll_ready(call_identity_stage(&deps, params, payload))
            .expect("compliant member must succeed for every operation");
        fresh_results.push((operation, expected_principal_form, output));
    }

    let resume_params = build_identity_stage_call_params(IdentityStageCallParamsOverrides {
        plan_params: Some(build_plan_for_operation(
            IdentityStageOperationKind::BindIdentity,
        )),
        ..IdentityStageCallParamsOverrides::default()
    });
    let resume_payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
        idempotency_key: Some(distinct_idempotency_key(10)),
        envelope: Some(IdentityStageInvocationEnvelope::ResumeByKey),
    });
    let resumed = poll_ready(call_identity_stage(&deps, resume_params, resume_payload))
        .expect("ResumeByKey must return settled output");

    let dropped_future = call_identity_stage(
        &deps,
        build_identity_stage_call_params(IdentityStageCallParamsOverrides::default()),
        build_identity_stage_payload(IdentityStagePayloadOverrides::default()),
    );
    drop(dropped_future);

    // Assert
    for (operation, expected_principal_form, output) in fresh_results {
        let op_name = operation.name();
        assert_eq!(
            output.form_descriptor().operation_kind(),
            operation,
            "operation {op_name}: output descriptor mismatch"
        );
        assert_eq!(
            output.output_form_bundle().operation_kind(),
            operation,
            "operation {op_name}: bundle operation mismatch"
        );
        assert_eq!(
            output.output_form_bundle().principal_form(),
            expected_principal_form,
            "operation {op_name}: principal form mismatch"
        );
    }
    assert_eq!(
        resumed.form_descriptor(),
        IdentityStageOutputFormDescriptor::BoundIdentity
    );
} // call_identity_stage_succeeds_across_all_operations_resume_and_cancel_drop

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CALL-MEMBER-OUTPUT-MISMATCH@v3
/// Contract: call_identity_stage fails closed on DescriptorOperation, BundleOperation, and PrincipalForm output mismatches after member settlement, wrapping the exact IdentityStageCallOutputMismatchError as a SettledPostEffectFailure member source with InspectSettledOutcomeAndReplan and IdentityStageUnconsumedInputs::None.
/// Arrange: three wired IdentityStageCallDeps configured with WrongOutputDescriptorOperation, WrongOutputBundleOperation, and WrongOutputPrincipalForm faults.
/// Act: invoke call_identity_stage on each faulted member.
/// Assert: each call returns Err matching the whole SettledPostEffectFailure IdentityStageError with downcast_member_source_ref recovering the exact IdentityStageCallOutputMismatchError variant and empty IdentityStageUnconsumedInputs::None.
#[test]
fn call_identity_stage_refuses_settled_output_mismatches_with_typed_source() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            "descriptor_operation",
            TestPortFault::WrongOutputDescriptorOperation,
            IdentityStageCallOutputMismatchError::DescriptorOperation {
                expected_operation: IdentityStageOperationKind::BindIdentity,
                actual_output_form: IdentityStageOutputFormDescriptor::RecoveredIdentity,
            },
        ),
        (
            "bundle_operation",
            TestPortFault::WrongOutputBundleOperation,
            IdentityStageCallOutputMismatchError::BundleOperation {
                expected_operation: IdentityStageOperationKind::BindIdentity,
                actual_bundle_operation: IdentityStageOperationKind::RecoverIdentity,
            },
        ),
        (
            "principal_form",
            TestPortFault::WrongOutputPrincipalForm,
            IdentityStageCallOutputMismatchError::PrincipalForm {
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
    ];

    for (case_name, fault, expected_mismatch) in cases {
        let deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
            declaration.clone(),
            fault,
        ));
        let params = build_identity_stage_call_params(IdentityStageCallParamsOverrides::default());
        let payload = build_identity_stage_payload(IdentityStagePayloadOverrides::default());
        let expected_err = IdentityStageError::from_post_effect_member_source(
            IdentityStagePostEffectMemberErrorParams {
                outcome: IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                    recovery_action:
                        IdentityStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
                },
                failed_capability: IdentityStageFailedCapability::IdentityBinding,
                member_source: Box::new(expected_mismatch),
            },
        );

        // Act
        let err = poll_ready(call_identity_stage(&deps, params, payload))
            .expect_err("output mismatch must fail closed");

        // Assert
        assert_eq!(err, expected_err, "case {case_name}: outer error mismatch");
        assert_eq!(
            err.disposition(),
            IdentityStageDisposition::SettledPostEffectFailure,
            "case {case_name}: disposition mismatch"
        );
        assert_eq!(
            err.recovery_action(),
            IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
            "case {case_name}: recovery action mismatch"
        );
        assert_eq!(
            err.downcast_member_source_ref::<IdentityStageCallOutputMismatchError>(),
            Some(&expected_mismatch),
            "case {case_name}: opaque source downcast mismatch"
        );
        assert!(
            err.into_unconsumed_inputs().is_empty(),
            "case {case_name}: settled post-effect failure must carry no unconsumed inputs"
        );
    }
} // call_identity_stage_refuses_settled_output_mismatches_with_typed_source

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CALL-MEMBER-ERROR@v3
/// Contract: call_identity_stage forwards non-lease-conflict member errors unchanged, preserving opaque member-source downcasting, moved single-use inputs, and secret-free Display/Debug.
/// Arrange: wired IdentityStageCallDeps configured with ReturnMemberPreEffectError, a Fresh BindIdentity payload, expected whole IdentityStageError, and control SignedIntentProduct.
/// Act: invoke call_identity_stage and inspect the returned error, its Display/Debug, its downcast_member_source_ref, and its unconsumed inputs.
/// Assert: returned error equals expected_err whole, downcasts to TestMemberError { code: 77 }, omits TestMemberError text from outer Display/Debug, and recovers the exact SignedIntentProduct.
#[test]
fn call_identity_stage_forwards_member_error_preserving_opaque_source_and_single_use_inputs() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration,
        TestPortFault::ReturnMemberPreEffectError,
    ));
    let params = build_identity_stage_call_params(IdentityStageCallParamsOverrides::default());
    let payload = build_identity_stage_payload(IdentityStagePayloadOverrides::default());
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_member_err = TestMemberError {
        code: 77,
        detail: String::from("simulated_dependency_unavailable"),
    };
    let expected_err = IdentityStageError::from_pre_effect_member_source(
        IdentityStagePreEffectMemberErrorParams {
            disposition: IdentityStagePreEffectDisposition::PreEffectFailure,
            failed_capability: IdentityStageFailedCapability::IdentityBinding,
            recovery_action: IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
            member_source: Box::new(expected_member_err.clone()),
            unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            )),
        },
    );

    // Act
    let err = poll_ready(call_identity_stage(&deps, params, payload))
        .expect_err("member error must propagate");
    let display_text = err.to_string();
    let debug_text = format!("{err:?}");
    let downcast = err.downcast_member_source_ref::<TestMemberError>();

    // Assert
    assert_eq!(err, expected_err);
    assert_eq!(downcast, Some(&expected_member_err));
    assert!(!display_text.contains("simulated_dependency_unavailable"));
    assert!(!debug_text.contains("simulated_dependency_unavailable"));
    match err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
            assert_eq!(*recovered, expected_intent);
        }
        IdentityStageUnconsumedInputs::None
        | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
            panic!("expected SignedIntent unconsumed recovery");
        }
    }
} // call_identity_stage_forwards_member_error_preserving_opaque_source_and_single_use_inputs

/// Covers: IW-02@v3, IW-03@v3, IW-05@v3, LC-13@v3, X33@v3, BRANCH-CALL-MEMBER-ERROR@v3
/// Contract: call_identity_stage forwards LiveLeaseConflict errors unchanged on both Fresh PreEffectFailure (with intact single-use move recovery) and ResumeByKey AmbiguousInFlightFailure (with IdentityStageUnconsumedInputs::None).
/// Arrange: wired IdentityStageCallDeps configured for ReturnLiveLeaseConflictBeforeCustody and ReturnLiveLeaseConflictInFlight alongside matching Fresh and ResumeByKey payloads.
/// Act: invoke call_identity_stage on both lease-conflict scenarios.
/// Assert: Fresh lease conflict equals expected PreEffectFailure LiveLeaseConflict with exact moved SignedIntentProduct; ResumeByKey lease conflict equals expected AmbiguousInFlightFailure LiveLeaseConflict with None unconsumed inputs.
#[test]
fn call_identity_stage_forwards_live_lease_conflicts_on_fresh_and_resume() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let fresh_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration.clone(),
        TestPortFault::ReturnLiveLeaseConflictBeforeCustody,
    ));
    let resume_deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration,
        TestPortFault::ReturnLiveLeaseConflictInFlight,
    ));
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_fresh_err =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody,
            unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            )),
        });
    let expected_resume_err = IdentityStageError::settled_or_in_flight_refusal(
        IdentityStageSettledOrInFlightRefusalParams {
            detail: IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
            failed_capability: IdentityStageFailedCapability::IdentityBinding,
        },
    );

    // Act
    let fresh_err = poll_ready(call_identity_stage(
        &fresh_deps,
        build_identity_stage_call_params(IdentityStageCallParamsOverrides::default()),
        build_identity_stage_payload(IdentityStagePayloadOverrides::default()),
    ))
    .expect_err("fresh lease conflict must propagate");
    let resume_err = poll_ready(call_identity_stage(
        &resume_deps,
        build_identity_stage_call_params(IdentityStageCallParamsOverrides::default()),
        build_identity_stage_payload(IdentityStagePayloadOverrides {
            envelope: Some(IdentityStageInvocationEnvelope::ResumeByKey),
            ..IdentityStagePayloadOverrides::default()
        }),
    ))
    .expect_err("in-flight lease conflict must propagate");

    // Assert
    assert_eq!(fresh_err, expected_fresh_err);
    assert_eq!(
        fresh_err.unconsumed_input_form(),
        IdentityStageUnconsumedInputForm::SignedIntent(expected_intent.form_descriptor())
    );
    match fresh_err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
            assert_eq!(*recovered, expected_intent);
        }
        IdentityStageUnconsumedInputs::None
        | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
            panic!("expected SignedIntent unconsumed recovery on fresh lease conflict");
        }
    }
    assert_eq!(resume_err, expected_resume_err);
    assert!(resume_err.into_unconsumed_inputs().is_empty());
} // call_identity_stage_forwards_live_lease_conflicts_on_fresh_and_resume
