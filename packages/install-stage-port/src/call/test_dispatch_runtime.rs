//! Unit tests covering runtime `Fresh` and `ResumeByKey` port dispatch success and error propagation in [`super::call_install_stage`].

use crate::acceptance::{
    InstallStageAcceptancePlanParams, InstallStageCompositionRefusal, InstallStageInputForms,
    InstallStageOutputForms,
};
use crate::declaration::{
    InstallCheckpointKind, InstallOperationKind, InstallStageIdentifier,
    InstallStageMemberDeclaration, InstallStageOutputSlot, build_install_stage_member_declaration,
};
use crate::error::{
    InstallStageDisposition, InstallStageError, InstallStageMemberRecoveryErrorParams,
    InstallStageRecoveryAction, InstallStageRefusalDetail, TestInstallStageMemberError,
    TestInstallStageMemberErrorOverrides, build_test_install_stage_member_error,
};
use crate::port::{
    InstallStageInvocationEnvelope, InstallStagePortPayloadOverrides, build_install_stage_output,
    build_install_stage_port_payload,
};

use super::call_install_stage;
use super::mock::{
    InstallStageCallDepsOverrides, InstallStageCallParamsOverrides, build_install_stage_call_deps,
    build_install_stage_call_params, build_install_stage_producer_contract_case,
};
use super::test_support::{
    ReferenceInstallStagePort, ScriptedPort, block_on_future, custom_single_use_wrapper,
    live_lease_in_flight_error, pre_effect_member_error, settled_member_error,
    unconsumed_with_fill,
};

/// Covers: SI-01@v3, SI-02@v3, SI-03@v3, SI-04@v3, SI-05@v3, SI-06@v3, SI-07@v3, SI-08@v3, SI-09@v3, SI-10@v3, SI-11@v3, SI-12@v3, SI-13@v3, SI-19@v3, IC-01@v3, IC-02@v3, IC-03@v3, IC-04@v3, IC-05@v3, IC-06@v3, IC-08@v3, BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v3
/// Contract: when member is registered, wrapper parity holds, and admit_composition succeeds, call_install_stage dispatches Fresh to member.port.invoke and returns Ok(InstallStageOutput) directly.
/// Arrange: registered ReferenceInstallStagePort and an admitted Fresh CleanInstall payload.
/// Act: invoke call_install_stage.
/// Assert: port is invoked once, Ok(output) admits protected operations, and all six expected output slots are present.
#[test]
fn call_dispatches_admitted_fresh_payload_and_returns_output() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let case = build_install_stage_producer_contract_case(Default::default());
    let params = build_install_stage_call_params(InstallStageCallParamsOverrides {
        identifier: Some(InstallStageIdentifier::Coordinator),
        acceptance_plan_params: Some(case.acceptance_plan_params),
    });

    // Act
    let result = block_on_future(call_install_stage(&deps, params, case.payload));

    // Assert
    let output = result.expect("admitted Fresh payload must dispatch and succeed");
    assert_eq!(port.invocation_count(), 1_usize);
    assert!(output.admits_protected_operations());
    assert_eq!(
        output.present_slots(),
        InstallStageOutputSlot::ALL.into_iter().collect()
    );
} // call_dispatches_admitted_fresh_payload_and_returns_output

/// Covers: SI-11@v3, SI-15@v3, IC-04@v3, IC-07@v3, BRANCH-CALL-FRESH-DISPATCH-ERROR@v3
/// Contract: when member.port.invoke returns Err(error) on an admitted Fresh payload, call_install_stage propagates Err(error) unchanged preserving opaque member source downcasting and by-move single-use recovery.
/// Arrange: ScriptedPort returning a PreEffectFailure wrapping TestInstallStageMemberError(code=777) and returning the 0xE4 onboarding secret intact.
/// Act: invoke call_install_stage on an admitted Fresh payload carrying 0xE4 secret bytes.
/// Assert: returned error matches exact whole outer error, safe recovery action, downcasted whole concrete member error, and constant-time-equal 0xE4 single-use inputs.
#[test]
fn call_propagates_fresh_port_error_with_opaque_source_and_recovered_inputs() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ScriptedPort {
        handler: |params, payload| {
            Err(pre_effect_member_error(
                777_u32,
                params.plan_params.operation(),
                payload,
            ))
        },
    };
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides::default(),
    );
    let case = build_install_stage_producer_contract_case(Default::default());
    let payload_with_custom_secret = match case.payload.envelope {
        InstallStageInvocationEnvelope::Fresh(mut input) => {
            if let Some(secret) = input.onboarding_secret.as_mut() {
                secret.secret_material = custom_single_use_wrapper(64_usize, 0xE4_u8);
            }
            build_install_stage_port_payload(InstallStagePortPayloadOverrides {
                idempotency_key: Some(case.payload.idempotency_key),
                reclaimed_fencing_token: Some(case.payload.reclaimed_fencing_token),
                envelope: Some(InstallStageInvocationEnvelope::Fresh(input)),
            })
        }
        InstallStageInvocationEnvelope::ResumeByKey => {
            panic!("producer contract case default must be Fresh")
        }
    };
    let params = build_install_stage_call_params(InstallStageCallParamsOverrides {
        identifier: Some(InstallStageIdentifier::Coordinator),
        acceptance_plan_params: Some(case.acceptance_plan_params),
    });

    // Act
    let result = block_on_future(call_install_stage(
        &deps,
        params,
        payload_with_custom_secret,
    ));

    // Assert
    let expected_member =
        build_test_install_stage_member_error(TestInstallStageMemberErrorOverrides {
            code: Some(777_u32),
            detail: Some(String::from("simulated pre-effect port failure")),
        });
    let expected_err =
        InstallStageError::pre_effect_member(InstallStageMemberRecoveryErrorParams {
            member_source: Box::new(expected_member.clone()),
            operation: Some(InstallOperationKind::CleanInstall),
            checkpoint: Some(InstallCheckpointKind::PlatformDetected),
            unconsumed_inputs: unconsumed_with_fill(64_usize, 0xE4_u8),
        });
    let err = result.expect_err("port error must propagate");
    assert_eq!(err, expected_err);
    assert_eq!(err.disposition(), InstallStageDisposition::PreEffectFailure);
    assert_eq!(
        err.safe_recovery_action(),
        InstallStageRecoveryAction::RetryWithRecoveredInputs
    );
    let concrete = err
        .downcast_member_source_ref::<TestInstallStageMemberError>()
        .expect("opaque member source must downcast to TestInstallStageMemberError");
    assert_eq!(concrete, &expected_member);
    assert_eq!(
        err.into_unconsumed_inputs(),
        unconsumed_with_fill(64_usize, 0xE4_u8)
    );
} // call_propagates_fresh_port_error_with_opaque_source_and_recovered_inputs

/// Covers: SI-08@v3, SI-14@v3, SI-15@v3, SI-17@v3, IC-07@v3, BRANCH-CALL-RESUME-DISPATCH-SUCCESS@v3
/// Contract: on ResumeByKey envelopes, call_install_stage bypasses Fresh input-form projection and admit_composition, dispatches directly to member.port.invoke, and returns Ok(output) directly.
/// Arrange: registered ReferenceInstallStagePort paired with an admit_composition function that panics if invoked, and a ResumeByKey payload.
/// Act: invoke call_install_stage.
/// Assert: admit_composition is not called, port is invoked once, and Ok(output) equals the port's output.
#[test]
fn call_dispatches_resume_by_key_bypassing_fresh_acceptance() {
    // Arrange
    fn forbidden_acceptance(
        _declaration: &InstallStageMemberDeclaration,
        _plan_params: InstallStageAcceptancePlanParams,
        _input_forms: InstallStageInputForms,
    ) -> Result<InstallStageOutputForms, InstallStageCompositionRefusal> {
        panic!("admit_composition must not run on ResumeByKey envelopes")
    }
    let declaration = build_install_stage_member_declaration(Default::default());
    let port = ReferenceInstallStagePort::new();
    let deps = build_install_stage_call_deps(
        &declaration,
        &port,
        InstallStageCallDepsOverrides {
            members: None,
            admit_composition: Some(forbidden_acceptance),
        },
    );
    let params = build_install_stage_call_params(Default::default());
    let payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let result = block_on_future(call_install_stage(&deps, params, payload));

    // Assert
    assert_eq!(port.invocation_count(), 1_usize);
    assert_eq!(result, Ok(build_install_stage_output(Default::default())));
} // call_dispatches_resume_by_key_bypassing_fresh_acceptance

/// Covers: SI-08@v3, SI-14@v3, SI-15@v3, SI-17@v3, IC-07@v3, BRANCH-CALL-RESUME-DISPATCH-ERROR@v3
/// Contract: on ResumeByKey envelopes when member.port.invoke returns Err(error), call_install_stage propagates Err(error) unchanged preserving LiveLeaseConflict and opaque member errors.
/// Arrange: two ScriptedPorts on ResumeByKey — one returning LiveLeaseConflict in-flight error and one returning SettledPostEffectFailure wrapping TestInstallStageMemberError(code=888).
/// Act: invoke call_install_stage against both ports.
/// Assert: LiveLeaseConflict matches exact whole-error equality and SettledPostEffectFailure matches exact whole outer error, whole downcasted concrete member error, and empty unconsumed inputs.
#[test]
fn call_propagates_resume_by_key_port_errors_unchanged() {
    // Arrange
    let declaration = build_install_stage_member_declaration(Default::default());
    let lease_port = ScriptedPort {
        handler: |params, _payload| Err(live_lease_in_flight_error(params.plan_params.operation())),
    };
    let settled_port = ScriptedPort {
        handler: |params, _payload| {
            Err(settled_member_error(
                888_u32,
                params.plan_params.operation(),
            ))
        },
    };
    let lease_deps = build_install_stage_call_deps(
        &declaration,
        &lease_port,
        InstallStageCallDepsOverrides::default(),
    );
    let settled_deps = build_install_stage_call_deps(
        &declaration,
        &settled_port,
        InstallStageCallDepsOverrides::default(),
    );
    let params = build_install_stage_call_params(Default::default());
    let lease_payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let settled_payload = build_install_stage_port_payload(InstallStagePortPayloadOverrides {
        envelope: Some(InstallStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let lease_result = block_on_future(call_install_stage(
        &lease_deps,
        params.clone(),
        lease_payload,
    ));
    let settled_result =
        block_on_future(call_install_stage(&settled_deps, params, settled_payload));

    // Assert
    let lease_err = lease_result.expect_err("LiveLeaseConflict must propagate");
    assert_eq!(
        lease_err,
        live_lease_in_flight_error(InstallOperationKind::CleanInstall)
    );
    assert_eq!(
        lease_err.refusal_detail(),
        Some(&InstallStageRefusalDetail::LiveLeaseConflict)
    );

    let expected_settled_member =
        build_test_install_stage_member_error(TestInstallStageMemberErrorOverrides {
            code: Some(888_u32),
            detail: Some(String::from("simulated settled post-effect port failure")),
        });
    let settled_err = settled_result.expect_err("SettledPostEffectFailure must propagate");
    assert_eq!(
        settled_err,
        settled_member_error(888_u32, InstallOperationKind::CleanInstall)
    );
    assert_eq!(
        settled_err.disposition(),
        InstallStageDisposition::SettledPostEffectFailure
    );
    let concrete = settled_err
        .downcast_member_source_ref::<TestInstallStageMemberError>()
        .expect("opaque member error must downcast on ResumeByKey error");
    assert_eq!(concrete, &expected_settled_member);
    assert!(settled_err.into_unconsumed_inputs().is_empty());
} // call_propagates_resume_by_key_port_errors_unchanged
