//! Unit tests for `call_first_finder_stage` dispatch, unselected-identifier refusal, single-use recovery, opaque error propagation, and `Send` future behavior in [`super`].

use crate::declaration::{FirstFinderBootstrapPhase, FirstFinderStageIdentifier};
use crate::error::{
    FirstFinderFailedCapability, FirstFinderPreEffectDisposition, FirstFinderRecoveryAction,
    FirstFinderStageCauseKind, FirstFinderStageDisposition, FirstFinderStageError,
    FirstFinderStageRefusalDetail, FirstFinderValidatedErrorParams,
    FirstFinderValidatedErrorPayload, FirstFinderValueRefusalDetail,
};
use crate::port::{
    BootstrapCheckpointRecordedOutputOverrides, BootstrapCompletedOutputOverrides,
    FirstFinderDurableBootstrapInputOverrides, FirstFinderStageFreshInput,
    FirstFinderStageInvocationEnvelope, FirstFinderStageLifecycleAction, FirstFinderStageOutput,
    FirstFinderStageOutputKind, FirstFinderStagePortParamsOverrides,
    FirstFinderStagePortPayloadOverrides, FirstFinderStageResumeByKeyInputOverrides,
    ForegroundCasServedOutputOverrides, build_bootstrap_checkpoint_recorded_output,
    build_bootstrap_completed_output, build_first_finder_durable_bootstrap_input,
    build_first_finder_stage_port_params, build_first_finder_stage_port_payload,
    build_first_finder_stage_resume_by_key_input, build_foreground_cas_served_output,
};
use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    build_execution_stage_idempotency_key,
};

use super::call_first_finder_stage;
use super::interface::FirstFinderStageCallParams;
use super::mock::{
    FirstFinderStageCallDepsOverrides, FirstFinderStageCallParamsOverrides,
    build_first_finder_stage_call_deps, build_first_finder_stage_call_params,
};
use super::test::{
    ScriptedStagePort, SyntheticMemberError, assert_send, build_deps_with_bootstrap,
    poll_ready_once,
};

/// Covers: FF-01@v3, FF-02@v3, FF-03@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER-WITHOUT-SINGLE-USE@v3
/// Contract: call_first_finder_stage fails closed ahead of port dispatch with ValueRefusal + UnselectedIdentifier and no unconsumed inputs on ForegroundIngest and ResumeByKey envelopes when params.identifier is absent from deps.
/// Arrange: empty FirstFinderStageCallDeps, Bootstrap call params at ForegroundCasServe and EscrowRaceRegistration, and both Fresh(ForegroundIngest) and ResumeByKey payloads.
/// Act: invoke call_first_finder_stage for both payloads, verify Send futures, and poll each to completion.
/// Assert: both resolve to Err matching ValueRefusal, target_phase, StageAdmission, CorrectPlanOrFormDeclaration, RefusalDetail(UnselectedIdentifier { Bootstrap }), has_unconsumed_inputs == false, and into_unconsumed_inputs() == None.
#[test]
fn call_unselected_identifier_without_single_use_fails_closed() {
    // Arrange
    let deps = build_first_finder_stage_call_deps(FirstFinderStageCallDepsOverrides::default());
    let cases = [
        (
            FirstFinderBootstrapPhase::ForegroundCasServe,
            build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides::default()),
        ),
        (
            FirstFinderBootstrapPhase::EscrowRaceRegistration,
            build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
                envelope: Some(FirstFinderStageInvocationEnvelope::ResumeByKey(
                    build_first_finder_stage_resume_by_key_input(
                        FirstFinderStageResumeByKeyInputOverrides::default(),
                    ),
                )),
                ..FirstFinderStagePortPayloadOverrides::default()
            }),
        ),
    ];

    for (phase, payload) in cases {
        let params = build_first_finder_stage_call_params(FirstFinderStageCallParamsOverrides {
            port_params: Some(build_first_finder_stage_port_params(
                FirstFinderStagePortParamsOverrides {
                    target_phase: Some(phase),
                    lifecycle_action: Some(FirstFinderStageLifecycleAction::Execute),
                    ..FirstFinderStagePortParamsOverrides::default()
                },
            )),
            ..FirstFinderStageCallParamsOverrides::default()
        });

        // Act
        let fut = call_first_finder_stage(&deps, params, payload);
        assert_send(&fut);
        let err = poll_ready_once(fut).expect_err("unselected member must fail closed");

        // Assert
        let expected = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase,
            failed_capability: FirstFinderFailedCapability::StageAdmission,
            recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
            payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
                detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
                    identifier: FirstFinderStageIdentifier::Bootstrap,
                },
                unconsumed_inputs: None,
            },
        });
        assert_eq!(err, expected);
        assert_eq!(err.disposition(), FirstFinderStageDisposition::ValueRefusal);
        assert_eq!(err.cause_kind(), FirstFinderStageCauseKind::RefusalDetail);
        assert_eq!(
            err.refusal_detail(),
            Some(&FirstFinderStageRefusalDetail::UnselectedIdentifier {
                identifier: FirstFinderStageIdentifier::Bootstrap,
            })
        );
        assert!(!err.has_unconsumed_inputs());
        assert!(err.unconsumed_inputs_summary().is_none());
        assert!(err.into_unconsumed_inputs().is_none());
    }
} // call_unselected_identifier_without_single_use_fails_closed

/// Covers: FF-04@v3, FF-05@v3, FF-06@v3, FF-07@v3, CR-05@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER-RECOVER-SINGLE-USE@v3
/// Contract: call_first_finder_stage fails closed on unselected member with Fresh(DurableBootstrap) and recovers all eight move-only single-use inputs intact via into_unconsumed_inputs().
/// Arrange: empty FirstFinderStageCallDeps, Bootstrap call params at KemSetupAndEncryption, and a Fresh(DurableBootstrap) payload whose expected single-use forms and expected recovered bundle are built deterministically.
/// Act: invoke call_first_finder_stage, poll the Send future, inspect summary, and extract unconsumed inputs via into_unconsumed_inputs().
/// Assert: whole outer error matches expected ValueRefusal + UnselectedIdentifier at KemSetupAndEncryption with StageAdmission/CorrectPlanOrFormDeclaration, summary reflects all eight slots, and into_unconsumed_inputs() equals the expected eight-slot bundle under test-only constant-time equality with all eight slots intact.
#[test]
fn call_unselected_identifier_recovers_all_eight_durable_single_use_inputs() {
    // Arrange
    let deps = build_first_finder_stage_call_deps(FirstFinderStageCallDepsOverrides::default());
    let params = build_first_finder_stage_call_params(FirstFinderStageCallParamsOverrides {
        port_params: Some(build_first_finder_stage_port_params(
            FirstFinderStagePortParamsOverrides {
                target_phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
                lifecycle_action: Some(FirstFinderStageLifecycleAction::Execute),
                ..FirstFinderStagePortParamsOverrides::default()
            },
        )),
        ..FirstFinderStageCallParamsOverrides::default()
    });
    let durable = build_first_finder_durable_bootstrap_input(
        FirstFinderDurableBootstrapInputOverrides::default(),
    );
    let expected_unconsumed = build_first_finder_durable_bootstrap_input(
        FirstFinderDurableBootstrapInputOverrides::default(),
    )
    .into_unconsumed_inputs();
    let expected_dep_id_form = durable
        .deployment_bootstrap()
        .deployment_id_allocation()
        .form_descriptor();
    let expected_iv_form = durable
        .deployment_bootstrap()
        .payload_cipher_iv()
        .form_descriptor();
    let expected_issuance_form = durable
        .escrow_kem_and_delivery()
        .issuance_secret()
        .form_descriptor();
    let expected_witness_form = durable
        .escrow_kem_and_delivery()
        .mint_reissue_witness()
        .form_descriptor();
    let expected_wrap_coins_form = durable
        .escrow_kem_and_delivery()
        .self_grant_wrap_coins()
        .form_descriptor();
    let expected_group_key_len = durable.deployment_bootstrap().piece_group_keys().len();
    let expected_enc_key_len = durable.escrow_kem_and_delivery().encapsulated_keys().len();
    let expected_intent_len = durable.registration_and_seeding().signed_intents().len();

    let payload = build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
        envelope: Some(FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(Box::new(durable)),
        )),
        ..FirstFinderStagePortPayloadOverrides::default()
    });

    // Act
    let fut = call_first_finder_stage(&deps, params, payload);
    assert_send(&fut);
    let err = poll_ready_once(fut).expect_err("unselected member must fail closed");
    let summary = err
        .unconsumed_inputs_summary()
        .expect("durable bootstrap refusal must carry summary");

    // Assert
    let expected_err = FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
        phase: FirstFinderBootstrapPhase::KemSetupAndEncryption,
        failed_capability: FirstFinderFailedCapability::StageAdmission,
        recovery_action: FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration,
        payload: FirstFinderValidatedErrorPayload::ValueRefusalDetail {
            detail: FirstFinderValueRefusalDetail::UnselectedIdentifier {
                identifier: FirstFinderStageIdentifier::Bootstrap,
            },
            unconsumed_inputs: Some(expected_unconsumed),
        },
    });
    assert_eq!(err, expected_err);
    assert_eq!(err.disposition(), FirstFinderStageDisposition::ValueRefusal);
    assert_eq!(
        err.phase(),
        FirstFinderBootstrapPhase::KemSetupAndEncryption
    );
    assert_eq!(
        err.failed_capability(),
        FirstFinderFailedCapability::StageAdmission
    );
    assert_eq!(
        err.recovery_action(),
        FirstFinderRecoveryAction::CorrectPlanOrFormDeclaration
    );
    assert_eq!(
        err.refusal_detail(),
        Some(&FirstFinderStageRefusalDetail::UnselectedIdentifier {
            identifier: FirstFinderStageIdentifier::Bootstrap,
        })
    );
    assert!(err.has_unconsumed_inputs());
    assert_eq!(summary.deployment_id_allocation, Some(expected_dep_id_form));
    assert_eq!(summary.payload_cipher_iv, Some(expected_iv_form));
    assert_eq!(summary.issuance_secret, Some(expected_issuance_form));
    assert_eq!(summary.mint_reissue_witness, Some(expected_witness_form));
    assert_eq!(
        summary.self_grant_wrap_coins,
        Some(expected_wrap_coins_form)
    );
    assert_eq!(summary.piece_group_keys.len(), expected_group_key_len);
    assert_eq!(summary.encapsulated_keys.len(), expected_enc_key_len);
    assert_eq!(summary.signed_intents.len(), expected_intent_len);

    let recovered = err
        .into_unconsumed_inputs()
        .expect("must recover all eight single-use inputs by move");
    let expected_recovered = expected_err
        .into_unconsumed_inputs()
        .expect("expected error holds eight single-use inputs");
    assert_eq!(recovered, expected_recovered);
    let parts = recovered.into_parts();
    assert!(parts.deployment_id_allocation.is_some());
    assert!(parts.payload_cipher_iv.is_some());
    assert!(parts.issuance_secret.is_some());
    assert!(parts.mint_reissue_witness.is_some());
    assert!(parts.self_grant_wrap_coins.is_some());
    assert_eq!(parts.piece_group_keys.len(), expected_group_key_len);
    assert_eq!(parts.encapsulated_keys.len(), expected_enc_key_len);
    assert_eq!(parts.signed_intents.len(), expected_intent_len);
} // call_unselected_identifier_recovers_all_eight_durable_single_use_inputs

/// Covers: FF-01@v3, FF-02@v3, FF-03@v3, FF-04@v3, FF-05@v3, FF-06@v3, FF-07@v3, FF-08@v3, FF-09@v3, CR-05@v3, BRANCH-CALL-DISPATCH-FRESH-OR-RESUME-SUCCESS@v3
/// Contract: call_first_finder_stage dispatches Fresh(ForegroundIngest), Fresh(DurableBootstrap), and ResumeByKey to the registered dyn IFirstFinderStagePort member and returns Ok(FirstFinderStageOutput) directly and unchanged.
/// Arrange: a scripted IFirstFinderStagePort returning ForegroundCasServed, BootstrapCompleted, and BootstrapCheckpointRecorded across three calls matching each envelope kind.
/// Act: invoke call_first_finder_stage for all three invocations, verify Send futures, and poll each to Ready.
/// Assert: each invocation returns Ok matching the exact emitted FirstFinderStageOutput and FirstFinderStageOutputKind unchanged.
#[test]
fn call_dispatches_fresh_and_resume_invocations_directly_to_registered_member() {
    // Arrange
    let expected_foreground = FirstFinderStageOutput::ForegroundCasServed(Box::new(
        build_foreground_cas_served_output(ForegroundCasServedOutputOverrides::default()),
    ));
    let expected_completed = FirstFinderStageOutput::BootstrapCompleted(Box::new(
        build_bootstrap_completed_output(BootstrapCompletedOutputOverrides::default()),
    ));
    let expected_checkpoint = FirstFinderStageOutput::BootstrapCheckpointRecorded(Box::new(
        build_bootstrap_checkpoint_recorded_output(
            BootstrapCheckpointRecordedOutputOverrides::default(),
        ),
    ));

    let fg_clone = expected_foreground.clone();
    let comp_clone = expected_completed.clone();
    let cp_clone = expected_checkpoint.clone();
    let port = ScriptedStagePort::from_handler(move |_params, payload| match payload.envelope() {
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::ForegroundIngest(_),
        ) => Ok(fg_clone.clone()),
        FirstFinderStageInvocationEnvelope::Fresh(
            FirstFinderStageFreshInput::DurableBootstrap(_),
        ) => Ok(comp_clone.clone()),
        FirstFinderStageInvocationEnvelope::ResumeByKey(_) => Ok(cp_clone.clone()),
    });
    let deps = build_deps_with_bootstrap(port);

    let fg_params =
        build_first_finder_stage_call_params(FirstFinderStageCallParamsOverrides::default());
    let fg_payload =
        build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides::default());

    let durable_params = FirstFinderStageCallParams {
        identifier: FirstFinderStageIdentifier::Bootstrap,
        port_params: build_first_finder_stage_port_params(FirstFinderStagePortParamsOverrides {
            target_phase: Some(FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant),
            lifecycle_action: Some(FirstFinderStageLifecycleAction::Execute),
            ..FirstFinderStagePortParamsOverrides::default()
        }),
    };
    let durable_payload =
        build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
            envelope: Some(FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::DurableBootstrap(Box::new(
                    build_first_finder_durable_bootstrap_input(
                        FirstFinderDurableBootstrapInputOverrides::default(),
                    ),
                )),
            )),
            ..FirstFinderStagePortPayloadOverrides::default()
        });

    let resume_params = FirstFinderStageCallParams {
        identifier: FirstFinderStageIdentifier::Bootstrap,
        port_params: build_first_finder_stage_port_params(FirstFinderStagePortParamsOverrides {
            target_phase: Some(FirstFinderBootstrapPhase::EscrowRaceRegistration),
            lifecycle_action: Some(FirstFinderStageLifecycleAction::Execute),
            ..FirstFinderStagePortParamsOverrides::default()
        }),
    };
    let resume_payload =
        build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
            envelope: Some(FirstFinderStageInvocationEnvelope::ResumeByKey(
                build_first_finder_stage_resume_by_key_input(
                    FirstFinderStageResumeByKeyInputOverrides::default(),
                ),
            )),
            ..FirstFinderStagePortPayloadOverrides::default()
        });

    // Act
    let fg_fut = call_first_finder_stage(&deps, fg_params, fg_payload);
    assert_send(&fg_fut);
    let fg_out = poll_ready_once(fg_fut).expect("foreground serve must succeed");

    let durable_fut = call_first_finder_stage(&deps, durable_params, durable_payload);
    assert_send(&durable_fut);
    let durable_out = poll_ready_once(durable_fut).expect("durable bootstrap must succeed");

    let resume_fut = call_first_finder_stage(&deps, resume_params, resume_payload);
    assert_send(&resume_fut);
    let resume_out = poll_ready_once(resume_fut).expect("resume by key must succeed");

    // Assert
    assert_eq!(
        fg_out.kind(),
        FirstFinderStageOutputKind::ForegroundCasServed
    );
    assert_eq!(fg_out, expected_foreground);
    assert_eq!(
        durable_out.kind(),
        FirstFinderStageOutputKind::BootstrapCompleted
    );
    assert_eq!(durable_out, expected_completed);
    assert_eq!(
        resume_out.kind(),
        FirstFinderStageOutputKind::BootstrapCheckpointRecorded
    );
    assert_eq!(resume_out, expected_checkpoint);
} // call_dispatches_fresh_and_resume_invocations_directly_to_registered_member

/// Covers: FF-03@v3, FF-04@v3, FF-07@v3, CR-05@v3, BRANCH-CALL-DISPATCH-ERROR-PROPAGATION@v3
/// Contract: call_first_finder_stage propagates Err(FirstFinderStageError) from the registered member unchanged, preserving opaque member error sources for typed downcasting, closed refusal details, and moved single-use inputs.
/// Arrange: two scripted ports, one returning PreEffectFailure with SyntheticMemberError(42) and moved DurableBootstrap unconsumed inputs, and one returning PreEffectFailure with LiveLeaseConflict.
/// Act: invoke call_first_finder_stage against both registered ports and inspect disposition, downcast_member_source_ref, refusal_detail, and into_unconsumed_inputs().
/// Assert: whole outer errors match expected errors; member-source error preserves exact SyntheticMemberError(42) downcast and all eight moved single-use inputs under constant-time equality; refusal-detail error preserves exact LiveLeaseConflict key and FencingToken unchanged.
#[test]
fn call_propagates_member_source_and_refusal_detail_errors_unchanged() {
    // Arrange
    let member_err_port = ScriptedStagePort::from_handler(|params, payload| {
        let unconsumed_inputs = match payload.into_parts().envelope {
            FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::DurableBootstrap(durable),
            ) => Some(durable.into_unconsumed_inputs()),
            FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::ForegroundIngest(_),
            )
            | FirstFinderStageInvocationEnvelope::ResumeByKey(_) => None,
        };
        Err(FirstFinderStageError::from_validated(
            FirstFinderValidatedErrorParams {
                phase: params.target_phase(),
                failed_capability: FirstFinderFailedCapability::PayloadEncryptionAndSidecar,
                recovery_action: FirstFinderRecoveryAction::RetryWithFreshInputs,
                payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                    disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                    source: Box::new(SyntheticMemberError { code: 42 }),
                    unconsumed_inputs,
                },
            },
        ))
    });
    let member_deps = build_deps_with_bootstrap(member_err_port);
    let durable_payload =
        build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
            envelope: Some(FirstFinderStageInvocationEnvelope::Fresh(
                FirstFinderStageFreshInput::DurableBootstrap(Box::new(
                    build_first_finder_durable_bootstrap_input(
                        FirstFinderDurableBootstrapInputOverrides::default(),
                    ),
                )),
            )),
            ..FirstFinderStagePortPayloadOverrides::default()
        });
    let member_params = build_first_finder_stage_call_params(FirstFinderStageCallParamsOverrides {
        port_params: Some(build_first_finder_stage_port_params(
            FirstFinderStagePortParamsOverrides {
                target_phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
                ..FirstFinderStagePortParamsOverrides::default()
            },
        )),
        ..FirstFinderStageCallParamsOverrides::default()
    });

    let lease_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let active_token = FencingToken::initial();
    let lease_err_port = ScriptedStagePort::from_handler(move |params, _payload| {
        Err(FirstFinderStageError::from_validated(
            FirstFinderValidatedErrorParams {
                phase: params.target_phase(),
                failed_capability: FirstFinderFailedCapability::DurableJobCustody,
                recovery_action: FirstFinderRecoveryAction::WaitForActiveLeaseOrInspectStore,
                payload: FirstFinderValidatedErrorPayload::LiveLeaseConflict {
                    idempotency_key: lease_key,
                    active_fencing_token: active_token,
                    unconsumed_inputs: None,
                },
            },
        ))
    });
    let lease_deps = build_deps_with_bootstrap(lease_err_port);
    let lease_params = build_first_finder_stage_call_params(FirstFinderStageCallParamsOverrides {
        port_params: Some(build_first_finder_stage_port_params(
            FirstFinderStagePortParamsOverrides {
                target_phase: Some(FirstFinderBootstrapPhase::EscrowRaceRegistration),
                ..FirstFinderStagePortParamsOverrides::default()
            },
        )),
        ..FirstFinderStageCallParamsOverrides::default()
    });
    let resume_payload =
        build_first_finder_stage_port_payload(FirstFinderStagePortPayloadOverrides {
            envelope: Some(FirstFinderStageInvocationEnvelope::ResumeByKey(
                build_first_finder_stage_resume_by_key_input(
                    FirstFinderStageResumeByKeyInputOverrides::default(),
                ),
            )),
            ..FirstFinderStagePortPayloadOverrides::default()
        });

    // Act
    let member_err = poll_ready_once(call_first_finder_stage(
        &member_deps,
        member_params,
        durable_payload,
    ))
    .expect_err("member error must propagate");
    let lease_err = poll_ready_once(call_first_finder_stage(
        &lease_deps,
        lease_params,
        resume_payload,
    ))
    .expect_err("lease conflict error must propagate");

    // Assert
    let expected_member_err =
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase: FirstFinderBootstrapPhase::KemSetupAndEncryption,
            failed_capability: FirstFinderFailedCapability::PayloadEncryptionAndSidecar,
            recovery_action: FirstFinderRecoveryAction::RetryWithFreshInputs,
            payload: FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                source: Box::new(SyntheticMemberError { code: 42 }),
                unconsumed_inputs: Some(
                    build_first_finder_durable_bootstrap_input(
                        FirstFinderDurableBootstrapInputOverrides::default(),
                    )
                    .into_unconsumed_inputs(),
                ),
            },
        });
    assert_eq!(member_err, expected_member_err);
    assert_eq!(
        member_err.disposition(),
        FirstFinderStageDisposition::PreEffectFailure
    );
    assert_eq!(
        member_err.phase(),
        FirstFinderBootstrapPhase::KemSetupAndEncryption
    );
    assert_eq!(
        member_err.failed_capability(),
        FirstFinderFailedCapability::PayloadEncryptionAndSidecar
    );
    assert_eq!(
        member_err.cause_kind(),
        FirstFinderStageCauseKind::MemberSource
    );
    assert_eq!(
        member_err.downcast_member_source_ref::<SyntheticMemberError>(),
        Some(&SyntheticMemberError { code: 42 })
    );
    let recovered = member_err
        .into_unconsumed_inputs()
        .expect("member error must preserve moved single-use inputs");
    let expected_recovered = expected_member_err
        .into_unconsumed_inputs()
        .expect("expected member error holds all eight single-use inputs");
    assert_eq!(recovered, expected_recovered);
    let recovered_parts = recovered.into_parts();
    assert!(recovered_parts.deployment_id_allocation.is_some());
    assert!(recovered_parts.payload_cipher_iv.is_some());
    assert!(recovered_parts.issuance_secret.is_some());
    assert!(recovered_parts.mint_reissue_witness.is_some());
    assert!(recovered_parts.self_grant_wrap_coins.is_some());
    assert!(!recovered_parts.piece_group_keys.is_empty());
    assert!(!recovered_parts.encapsulated_keys.is_empty());
    assert!(!recovered_parts.signed_intents.is_empty());

    let expected_lease_err =
        FirstFinderStageError::from_validated(FirstFinderValidatedErrorParams {
            phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
            failed_capability: FirstFinderFailedCapability::DurableJobCustody,
            recovery_action: FirstFinderRecoveryAction::WaitForActiveLeaseOrInspectStore,
            payload: FirstFinderValidatedErrorPayload::LiveLeaseConflict {
                idempotency_key: lease_key,
                active_fencing_token: active_token,
                unconsumed_inputs: None,
            },
        });
    assert_eq!(lease_err, expected_lease_err);
    assert_eq!(
        lease_err.disposition(),
        FirstFinderStageDisposition::PreEffectFailure
    );
    assert_eq!(
        lease_err.cause_kind(),
        FirstFinderStageCauseKind::RefusalDetail
    );
    assert_eq!(
        lease_err.refusal_detail(),
        Some(&FirstFinderStageRefusalDetail::LiveLeaseConflict {
            idempotency_key: lease_key,
            active_fencing_token: active_token,
        })
    );
    assert!(!lease_err.has_unconsumed_inputs());
} // call_propagates_member_source_and_refusal_detail_errors_unchanged
