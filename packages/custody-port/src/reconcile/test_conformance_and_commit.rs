//! Unit tests for output conformance, `IW-02`/`IW-04`/`IW-05` upgrade and recovery expectations, commit settlement store errors, and end-to-end committed success in [`super::reconcile_custody`].

use std::collections::BTreeSet;
use std::sync::Arc;

use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::IdempotencyStoreDisposition;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteState, TransitionSubstituteStateParams,
    TransitionSubstituteStatePayload,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_principal_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobHeaderOverrides, CustodyBlobVersion, CustodyInputFormDescriptor,
    CustodyOperationKind, CustodyOutputFormDescriptor, CustodyOutputSlot, CustodyRecoveryMode,
    CustodyStagePlanParamsOverrides, DeviceRole, UpgradeVerificationFormConstructorParamsOverrides,
    build_custody_blob_header, build_custody_stage_plan_params,
    build_upgrade_verification_form_descriptor,
};
use crate::error::{CustodyRefusalDetail, CustodyRefusedSlot};
use crate::port::{
    CustodyFamilyOutput, FinalizeVerifiedUpgradeResponseOverrides, ICustodyPort,
    PurgeRevokedDeviceCustodyResponseOverrides, RecoverRootFromHolderSeedResponseOverrides,
    VerifyAndStageInPlaceUpgradeResponseOverrides, build_finalize_verified_upgrade_response,
    build_purge_revoked_device_custody_response, build_recover_root_from_holder_seed_response,
    build_verify_and_stage_in_place_upgrade_response,
};

use super::test_support_ports::{
    ScriptedCustodyPort, SeedStageParams, poll_ready_future, seed_real_store_stage,
};
use super::{
    CustodyEscalationReason, CustodyOutputConformanceViolation, CustodyReconcileError,
    CustodyReconcileParamsOverrides, CustodyReconcilePayloadOverrides,
    CustodyReconcileVerificationExpectation, CustodyUnresolvableCause,
    FinalizeUpgradeReconcileExpectationOverrides, RootRecoveryReconcileExpectationOverrides,
    UpgradeReconcileExpectationOverrides, build_custody_reconcile_params,
    build_custody_reconcile_payload, build_finalize_upgrade_reconcile_expectation,
    build_root_recovery_reconcile_expectation, build_upgrade_reconcile_expectation,
    reconcile_custody,
};

fn alternate_principal() -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0xEE_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid alternate EvmBytes20 principal")
}

/// Covers: XA-03@v3, IW-02@v3, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-UNRESOLVABLE-OUTPUT-OR-EXPECTATION-VIOLATION@v3
/// Contract: reconcile_custody refuses committing outputs that fail form projection, disagree with accepted output form, or violate IW-02/IW-04 upgrade or IW-05 recovery expectations, leaving durable store custody unsettled.
/// Arrange: lapsed stages in real IdempotencyStorePortSubstitute for (a1) wrong operation output (ProjectedForm), (a2) PurgeRevokedDeviceCustody emitting ProtocolBytes64 principal when EvmBytes20 was accepted (ExpectedFormMismatch), (b) VerifyAndStageInPlaceUpgrade failing held-envelope count, (c) FinalizeVerifiedUpgrade with retired_wrapping_key_generation == 0, and (d) RecoverRootFromHolderSeed with mismatched recovered_principal.
/// Act: invoke reconcile_custody for each violation scenario.
/// Assert: each resolves to Err(UnresolvableInFlight) with the exact CustodyOutputConformanceViolation and CustodyEscalationReason while keeping the stage unsettled in the store.
#[test]
fn leaves_custody_unsettled_on_output_conformance_and_expectation_violations() {
    // Arrange — Case A1: ProjectedForm (emits PurgeRevokedDeviceCustody for ProvisionRootAuthority)
    let params_a = build_custody_reconcile_params(CustodyReconcileParamsOverrides::default());
    let mut payload_a =
        build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());
    let fixture_a = seed_real_store_stage(SeedStageParams {
        run_key: payload_a.run_key,
        stage_key: payload_a.stage_key,
        store_params: params_a.store_params.clone(),
        expected_outcome_form: payload_a.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload_a.reconcile_started_at_unix_millis = fixture_a.current_unix_millis;
    let wrong_output_a = CustodyFamilyOutput::PurgeRevokedDeviceCustody(
        build_purge_revoked_device_custody_response(
            PurgeRevokedDeviceCustodyResponseOverrides::default(),
        ),
    );
    let deps_a = fixture_a.build_reconcile_deps(
        ScriptedCustodyPort::from_outcomes(vec![Ok(wrong_output_a)]),
        None,
    );

    // Arrange — Case A2: ExpectedFormMismatch (emits ProtocolBytes64 principal when EvmBytes20 was accepted)
    let params_a2 = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::PurgeRevokedDeviceCustody),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mut payload_a2 = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Root,
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        ..Default::default()
    });
    let fixture_a2 = seed_real_store_stage(SeedStageParams {
        run_key: payload_a2.run_key,
        stage_key: payload_a2.stage_key,
        store_params: params_a2.store_params.clone(),
        expected_outcome_form: payload_a2.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload_a2.reconcile_started_at_unix_millis = fixture_a2.current_unix_millis;
    let proto_header = build_custody_blob_header(CustodyBlobHeaderOverrides {
        principal_id_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let mismatched_form_output_a2 = CustodyFamilyOutput::PurgeRevokedDeviceCustody(
        build_purge_revoked_device_custody_response(PurgeRevokedDeviceCustodyResponseOverrides {
            principal_id: Some(proto_principal),
            purged_blob_headers: Some(BTreeSet::from([proto_header])),
            ..Default::default()
        }),
    );
    let deps_a2 = fixture_a2.build_reconcile_deps(
        ScriptedCustodyPort::from_outcomes(vec![Ok(mismatched_form_output_a2)]),
        None,
    );

    // Arrange — Case B: InPlaceUpgrade expectation mismatch (verified_held_envelope_count < min)
    let params_b = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::VerifyAndStageInPlaceUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let upgrade_form = build_upgrade_verification_form_descriptor(
        UpgradeVerificationFormConstructorParamsOverrides {
            held_envelope_suites: Some(BTreeSet::from([CredentialForm::C12MpCat5Asset])),
            ..Default::default()
        },
    );
    let mut payload_b = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
            upgrade_form,
        )),
        verification_expectation: Some(CustodyReconcileVerificationExpectation::InPlaceUpgrade(
            Box::new(build_upgrade_reconcile_expectation(
                UpgradeReconcileExpectationOverrides {
                    min_verified_held_envelope_count: Some(3),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });
    let fixture_b = seed_real_store_stage(SeedStageParams {
        run_key: payload_b.run_key,
        stage_key: payload_b.stage_key,
        store_params: params_b.store_params.clone(),
        expected_outcome_form: payload_b.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload_b.reconcile_started_at_unix_millis = fixture_b.current_unix_millis;
    let under_verified_upgrade = CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
        build_verify_and_stage_in_place_upgrade_response(
            VerifyAndStageInPlaceUpgradeResponseOverrides {
                verified_held_envelope_count: Some(1),
                ..Default::default()
            },
        ),
    ));
    let deps_b = fixture_b.build_reconcile_deps(
        ScriptedCustodyPort::from_outcomes(vec![Ok(under_verified_upgrade)]),
        None,
    );

    // Arrange — Case C: FinalizeUpgrade with retired_wrapping_key_generation == 0
    let params_c = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mut payload_c = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
            device_role: DeviceRole::Root,
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        verification_expectation: Some(CustodyReconcileVerificationExpectation::FinalizeUpgrade(
            build_finalize_upgrade_reconcile_expectation(
                FinalizeUpgradeReconcileExpectationOverrides::default(),
            ),
        )),
        ..Default::default()
    });
    let fixture_c = seed_real_store_stage(SeedStageParams {
        run_key: payload_c.run_key,
        stage_key: payload_c.stage_key,
        store_params: params_c.store_params.clone(),
        expected_outcome_form: payload_c.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload_c.reconcile_started_at_unix_millis = fixture_c.current_unix_millis;
    let zero_gen_finalize = CustodyFamilyOutput::FinalizeVerifiedUpgrade(
        build_finalize_verified_upgrade_response(FinalizeVerifiedUpgradeResponseOverrides {
            retired_wrapping_key_generation: Some(0),
            ..Default::default()
        }),
    );
    let deps_c = fixture_c.build_reconcile_deps(
        ScriptedCustodyPort::from_outcomes(vec![Ok(zero_gen_finalize)]),
        None,
    );

    // Arrange — Case D: RootRecovery expectation mismatch (principal drift)
    let params_d = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mut payload_d = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
            handshake_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        verification_expectation: Some(CustodyReconcileVerificationExpectation::RootRecovery(
            Box::new(build_root_recovery_reconcile_expectation(
                RootRecoveryReconcileExpectationOverrides {
                    expected_principal: Some(alternate_principal()),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });
    let fixture_d = seed_real_store_stage(SeedStageParams {
        run_key: payload_d.run_key,
        stage_key: payload_d.stage_key,
        store_params: params_d.store_params.clone(),
        expected_outcome_form: payload_d.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload_d.reconcile_started_at_unix_millis = fixture_d.current_unix_millis;
    let mismatched_recovery = CustodyFamilyOutput::RecoverRootFromHolderSeed(Box::new(
        build_recover_root_from_holder_seed_response(
            RecoverRootFromHolderSeedResponseOverrides::default(),
        ),
    ));
    let deps_d = fixture_d.build_reconcile_deps(
        ScriptedCustodyPort::from_outcomes(vec![Ok(mismatched_recovery)]),
        None,
    );

    // Act
    let out_a = poll_ready_future(reconcile_custody(
        &deps_a,
        params_a.clone(),
        payload_a.clone(),
    ));
    let out_a2 = poll_ready_future(reconcile_custody(
        &deps_a2,
        params_a2.clone(),
        payload_a2.clone(),
    ));
    let out_b = poll_ready_future(reconcile_custody(
        &deps_b,
        params_b.clone(),
        payload_b.clone(),
    ));
    let out_c = poll_ready_future(reconcile_custody(
        &deps_c,
        params_c.clone(),
        payload_c.clone(),
    ));
    let out_d = poll_ready_future(reconcile_custody(
        &deps_d,
        params_d.clone(),
        payload_d.clone(),
    ));

    // Assert
    match out_a {
        Err(CustodyReconcileError::UnresolvableInFlight(err)) => {
            assert_eq!(
                err.escalation_reason(),
                CustodyEscalationReason::EmittedOutputFormRejected
            );
            assert_eq!(
                err.cause,
                CustodyUnresolvableCause::OutputConformance(Box::new(
                    CustodyOutputConformanceViolation::ProjectedForm(Box::new(
                        CustodyRefusalDetail::ReceiptFormRefusal {
                            refused_slot: CustodyRefusedSlot::Output(CustodyOutputSlot::BlobHeader),
                            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
                        },
                    )),
                ))
            );
        }
        other => {
            panic!("Case A1 expected UnresolvableInFlight(ProjectedForm), got {other:?}")
        }
    }
    assert!(!fixture_a.is_stage_settled(
        &params_a.store_params,
        payload_a.run_key,
        payload_a.stage_key,
        Vec::new(),
        payload_a.expected_outcome_form,
    ));

    match out_a2 {
        Err(CustodyReconcileError::UnresolvableInFlight(err)) => {
            assert_eq!(
                err.escalation_reason(),
                CustodyEscalationReason::EmittedOutputFormRejected
            );
            assert_eq!(
                err.cause,
                CustodyUnresolvableCause::OutputConformance(Box::new(
                    CustodyOutputConformanceViolation::ExpectedFormMismatch {
                        expected_form: Box::new(
                            CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
                                device_role: DeviceRole::Root,
                                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                            },
                        ),
                        actual_form: Box::new(
                            CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
                                device_role: DeviceRole::Root,
                                principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                            },
                        ),
                    },
                ))
            );
        }
        other => {
            panic!("Case A2 expected UnresolvableInFlight(ExpectedFormMismatch), got {other:?}")
        }
    }
    assert!(!fixture_a2.is_stage_settled(
        &params_a2.store_params,
        payload_a2.run_key,
        payload_a2.stage_key,
        Vec::new(),
        payload_a2.expected_outcome_form,
    ));

    match out_b {
        Err(CustodyReconcileError::UnresolvableInFlight(err)) => {
            assert_eq!(
                err.escalation_reason(),
                CustodyEscalationReason::UpgradeBindingOrEnvelopeMismatch
            );
            assert!(matches!(
                err.cause,
                CustodyUnresolvableCause::OutputConformance(ref v)
                    if matches!(
                        v.as_ref(),
                        CustodyOutputConformanceViolation::UpgradeExpectationMismatch {
                            verified_held_envelope_count: 1,
                            min_expected_count: 3,
                            ..
                        }
                    )
            ));
        }
        other => panic!("Case B expected UpgradeExpectationMismatch, got {other:?}"),
    }
    assert!(!fixture_b.is_stage_settled(
        &params_b.store_params,
        payload_b.run_key,
        payload_b.stage_key,
        Vec::new(),
        payload_b.expected_outcome_form,
    ));

    match out_c {
        Err(CustodyReconcileError::UnresolvableInFlight(err)) => {
            assert_eq!(
                err.escalation_reason(),
                CustodyEscalationReason::UpgradeBindingOrEnvelopeMismatch
            );
            assert!(matches!(
                err.cause,
                CustodyUnresolvableCause::OutputConformance(ref v)
                    if matches!(
                        v.as_ref(),
                        CustodyOutputConformanceViolation::FinalizeExpectationMismatch {
                            retired_wrapping_key_generation: 0,
                            ..
                        }
                    )
            ));
        }
        other => panic!("Case C expected FinalizeExpectationMismatch, got {other:?}"),
    }
    assert!(!fixture_c.is_stage_settled(
        &params_c.store_params,
        payload_c.run_key,
        payload_c.stage_key,
        Vec::new(),
        payload_c.expected_outcome_form,
    ));

    match out_d {
        Err(CustodyReconcileError::UnresolvableInFlight(err)) => {
            assert_eq!(
                err.escalation_reason(),
                CustodyEscalationReason::RecoveryPrincipalOrAnchorMismatch
            );
            assert!(matches!(
                err.cause,
                CustodyUnresolvableCause::OutputConformance(ref v)
                    if matches!(
                        v.as_ref(),
                        CustodyOutputConformanceViolation::RootRecoveryExpectationMismatch { .. }
                    )
            ));
        }
        other => panic!("Case D expected RootRecoveryExpectationMismatch, got {other:?}"),
    }
    assert!(!fixture_d.is_stage_settled(
        &params_d.store_params,
        payload_d.run_key,
        payload_d.stage_key,
        Vec::new(),
        payload_d.expected_outcome_form,
    ));
} // leaves_custody_unsettled_on_output_conformance_and_expectation_violations

/// Covers: XA-03@v3, BRANCH-RECONCILE-PROPAGATE-COMMIT-SETTLEMENT-STORE-ERROR@v3
/// Contract: when SettleStageOutcome fails after custody_output passes all conformance and expectation checks, reconcile_custody surfaces the IdempotencyStoreError unchanged.
/// Arrange: lapsed stage in real IdempotencyStorePortSubstitute whose custody port transitions the substitute to PreCustodyUnavailable before returning a valid FinalizeVerifiedUpgradeResponse.
/// Act: invoke reconcile_custody.
/// Assert: resolves to Err(CustodyReconcileError::IdempotencyStore) with PreEffectFailure disposition, Redb member identifier, SettleStageOutcome operation, and the stage remains unsettled once Healthy.
#[test]
fn propagates_commit_settlement_store_error_unchanged() {
    // Arrange
    struct TransitioningCustodyPort {
        store: Arc<idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute>,
    }

    impl ICustodyPort for TransitioningCustodyPort {
        fn invoke<'a>(
            &'a self,
            _params: crate::port::CustodyPortParams,
            _payload: crate::port::CustodyPortPayload,
        ) -> crate::port::CustodyCallFuture<'a> {
            let _ = self.store.transition_service_state(
                TransitionSubstituteStateParams {
                    target_state: IdempotencyStoreSubstituteState::PreCustodyUnavailable,
                },
                TransitionSubstituteStatePayload,
            );
            Box::pin(std::future::ready(Ok(
                CustodyFamilyOutput::FinalizeVerifiedUpgrade(
                    build_finalize_verified_upgrade_response(
                        FinalizeVerifiedUpgradeResponseOverrides::default(),
                    ),
                ),
            )))
        }
    }

    let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mut payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
            device_role: DeviceRole::Root,
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        verification_expectation: Some(CustodyReconcileVerificationExpectation::FinalizeUpgrade(
            build_finalize_upgrade_reconcile_expectation(
                FinalizeUpgradeReconcileExpectationOverrides::default(),
            ),
        )),
        ..Default::default()
    });
    let fixture = seed_real_store_stage(SeedStageParams {
        run_key: payload.run_key,
        stage_key: payload.stage_key,
        store_params: params.store_params.clone(),
        expected_outcome_form: payload.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    payload.reconcile_started_at_unix_millis = fixture.current_unix_millis;
    let port = Arc::new(TransitioningCustodyPort {
        store: Arc::clone(&fixture.store_substitute),
    });
    let deps = fixture.build_reconcile_deps(port, None);

    // Act
    let outcome = poll_ready_future(reconcile_custody(&deps, params.clone(), payload.clone()));

    // Assert
    match outcome {
        Err(CustodyReconcileError::IdempotencyStore(err)) => {
            assert_eq!(
                err.disposition(),
                IdempotencyStoreDisposition::PreEffectFailure
            );
            assert_eq!(
                err.member_identifier(),
                Some(IdempotencyStoreIdentifier::Redb)
            );
            assert_eq!(
                err.operation_kind(),
                IdempotencyStoreOperationKind::SettleStageOutcome
            );
        }
        other => panic!("expected IdempotencyStore(PreEffectFailure), got {other:?}"),
    }
    let _ = fixture.store_substitute.transition_service_state(
        TransitionSubstituteStateParams {
            target_state: IdempotencyStoreSubstituteState::Healthy,
        },
        TransitionSubstituteStatePayload,
    );
    assert!(!fixture.is_stage_settled(
        &params.store_params,
        payload.run_key,
        payload.stage_key,
        Vec::new(),
        payload.expected_outcome_form,
    ));
} // propagates_commit_settlement_store_error_unchanged
