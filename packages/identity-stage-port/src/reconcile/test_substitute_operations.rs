//! Unit tests exercising stateful [`idempotency_store_port::port_substitute::IdempotencyStorePortSubstitute`] virtual-clock lease expiry across all irreversible identity-stage operations for [`super::reconcile_lapsed_identity_stage_leases`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use idempotency_store_port::declaration::{
    ServiceDeduplicationIdentity, ServiceDeduplicationIdentityConstructorParams,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id, build_intent_nonce,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    IdentityCustodyCapability, IdentityStageFinalityMode, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStageOutput,
    IdentityStageOutputFormBundleConstructorParamsOverrides, IdentityStageOutputFormDescriptor,
    IdentityStagePlanParametersConstructorParamsOverrides,
    PurgedRevokedDeviceOutputConstructorParamsOverrides, RegisteredEnvelopeKeysOutputOverrides,
    RevokedDeviceOutputOverrides, RotatedAuthorityOutputConstructorParamsOverrides,
    RotatedPqKeyCommitmentOutputOverrides, UpgradedCustodyOutputConstructorParamsOverrides,
    build_identity_stage_output_form_bundle, build_identity_stage_plan_parameters,
    build_purge_revoked_device_plan_params, build_purged_revoked_device_output,
    build_register_envelope_keys_plan_params, build_registered_envelope_keys_output,
    build_revoke_device_plan_params, build_revoked_device_output,
    build_rotate_authority_plan_params, build_rotate_pq_key_commitment_plan_params,
    build_rotated_authority_output, build_rotated_pq_key_commitment_output,
    build_upgrade_custody_in_place_plan_params, build_upgraded_custody_output,
};

use super::interface::IdentityStageReconcileEntryOutcome;
use super::mock::{
    IdentityStageReconcileParamsOverrides, IdentityStageReconcilePayloadOverrides,
    build_identity_stage_reconcile_params, build_identity_stage_reconcile_payload,
};
use super::reconcile_lapsed_identity_stage_leases;
use super::test_harness::{
    INITIAL_VIRTUAL_CLOCK_MILLIS, LEASE_EXPIRY_ADVANCE_MILLIS, ScriptedIdentityStagePort,
    advance_substitute_clock, build_healthy_store_substitute, make_stage_key, poll_ready,
    seed_in_flight_stage_lease, wire_reconcile_deps,
};

/// Covers: XA-03@v3, IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, LC-13@v3, X33@v3, BRANCH-RECONCILE-ENTRY-SETTLED-OUTPUT@v3, BRANCH-RECONCILE-BATCH-COMPLETE@v3
/// Contract: `reconcile_lapsed_identity_stage_leases` reconciles lapsed leases via `IdempotencyStorePortSubstitute` and key-only `ResumeByKey` across `RegisterEnvelopeKeys`, `RotatePqKeyCommitment` (`X33`), `RevokeDevice` (`LC-13`), `PurgeRevokedDeviceLocalState` (`EC-04`, `Terminal`), `UpgradeCustodyInPlace` (`IW-02`/`IW-04`, `Compensable`), and `RotateAuthority` (`IW-06`).
/// Arrange: stateful `IdempotencyStorePortSubstitute` with one lapsed lease per operation category advanced past lease expiry via virtual clock.
/// Act: invoke `reconcile_lapsed_identity_stage_leases` for each operation with matching conformant outputs.
/// Assert: every operation resolves `Ok(report)` with `settled_output_count = 1`, exact `finality_mode` (`Resumable`, `Terminal`, `Compensable`), and `ResumeByKey`-only stage invocations.
#[test]
fn reconcile_settles_lapsed_leases_across_irreversible_identity_stage_operations() {
    // Arrange
    let evm_caip2 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(1),
    });
    let chainpq_caip2 = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..Default::default()
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        issued_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS),
        ..Default::default()
    });

    let scenarios = vec![
        (
            "register_envelope_keys_resumable",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::Signing,
                        IdentityCustodyCapability::EnvelopeKey,
                    ])),
                    operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                        build_register_envelope_keys_plan_params(Default::default()),
                    )),
                    ..Default::default()
                },
            ),
            Some(
                ServiceDeduplicationIdentity::try_new(
                    ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                        chain_id: evm_caip2.clone(),
                        acting_principal: evm_principal.clone(),
                        action_kind: IntentActionKind::RegisterEnvelopeKeys,
                        intent_nonce: build_intent_nonce(Default::default()),
                    },
                )
                .expect("valid RegisterEnvelopeKeys dedup"),
            ),
            IdentityStageOutput::RegisteredEnvelopeKeys(build_registered_envelope_keys_output(
                RegisteredEnvelopeKeysOutputOverrides::default(),
            )),
            IdentityStageFinalityMode::Resumable,
        ),
        (
            "rotate_pq_key_commitment_x33_resumable",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    caip2_chain_id: Some(chainpq_caip2),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                            build_rotate_pq_key_commitment_plan_params(Default::default()),
                        ),
                    ),
                    ..Default::default()
                },
            ),
            Some(
                ServiceDeduplicationIdentity::try_new(
                    ServiceDeduplicationIdentityConstructorParams::KeyRotation {
                        acting_principal: pq_principal.clone(),
                        pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        signer_scheme: SignatureSchemeId::MlDsa87,
                        replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
                        rotation_counter: 1,
                    },
                )
                .expect("valid X33 KeyRotation dedup"),
            ),
            IdentityStageOutput::RotatedPqKeyCommitment(build_rotated_pq_key_commitment_output(
                RotatedPqKeyCommitmentOutputOverrides {
                    principal: Some(pq_principal),
                    output_form_bundle: Some(build_identity_stage_output_form_bundle(
                        IdentityStageOutputFormBundleConstructorParamsOverrides {
                            operation_kind: Some(IdentityStageOperationKind::RotatePqKeyCommitment),
                            output_form: Some(
                                IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment,
                            ),
                            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
            IdentityStageFinalityMode::Resumable,
        ),
        (
            "revoke_device_lc13_resumable",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::Signing,
                        IdentityCustodyCapability::MultiDevice,
                        IdentityCustodyCapability::DeviceRole,
                        IdentityCustodyCapability::DeviceAdmission,
                    ])),
                    operation_params: Some(IdentityStageOperationPlanParams::RevokeDevice(
                        build_revoke_device_plan_params(Default::default()),
                    )),
                    ..Default::default()
                },
            ),
            Some(
                ServiceDeduplicationIdentity::try_new(
                    ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                        chain_id: evm_caip2.clone(),
                        acting_principal: evm_principal.clone(),
                        action_kind: IntentActionKind::RevokeDevice,
                        intent_nonce: build_intent_nonce(Default::default()),
                    },
                )
                .expect("valid RevokeDevice dedup"),
            ),
            IdentityStageOutput::RevokedDevice(build_revoked_device_output(
                RevokedDeviceOutputOverrides::default(),
            )),
            IdentityStageFinalityMode::Resumable,
        ),
        (
            "purge_revoked_device_local_state_terminal",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                        IdentityCustodyCapability::DeviceRole,
                    ])),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                            build_purge_revoked_device_plan_params(Default::default()),
                        ),
                    ),
                    ..Default::default()
                },
            ),
            None,
            IdentityStageOutput::PurgedRevokedDevice(build_purged_revoked_device_output(
                PurgedRevokedDeviceOutputConstructorParamsOverrides::default(),
            )),
            IdentityStageFinalityMode::Terminal,
        ),
        (
            "upgrade_custody_in_place_compensable",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                        IdentityCustodyCapability::InPlaceUpgrade,
                    ])),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                            build_upgrade_custody_in_place_plan_params(Default::default()),
                        ),
                    ),
                    ..Default::default()
                },
            ),
            None,
            IdentityStageOutput::UpgradedCustody(build_upgraded_custody_output(
                UpgradedCustodyOutputConstructorParamsOverrides::default(),
            )),
            IdentityStageFinalityMode::Compensable,
        ),
        (
            "rotate_authority_resumable",
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                        build_rotate_authority_plan_params(Default::default()),
                    )),
                    ..Default::default()
                },
            ),
            Some(
                ServiceDeduplicationIdentity::try_new(
                    ServiceDeduplicationIdentityConstructorParams::ChainIntent {
                        chain_id: evm_caip2,
                        acting_principal: evm_principal,
                        action_kind: IntentActionKind::TransferAuthority,
                        intent_nonce: build_intent_nonce(Default::default()),
                    },
                )
                .expect("valid RotateAuthority dedup"),
            ),
            IdentityStageOutput::RotatedAuthority(build_rotated_authority_output(
                RotatedAuthorityOutputConstructorParamsOverrides::default(),
            )),
            IdentityStageFinalityMode::Resumable,
        ),
    ];

    // Act & Assert
    for (idx, (case_name, plan, dedup, output, expected_finality)) in
        scenarios.into_iter().enumerate()
    {
        let substitute = build_healthy_store_substitute();
        let params = build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
            identity_stage_plan_params: Some(plan),
            ..Default::default()
        });
        let stage_key = make_stage_key(
            u8::try_from(idx).expect("idx fits u8").saturating_add(0x50),
            INITIAL_VIRTUAL_CLOCK_MILLIS,
        );
        seed_in_flight_stage_lease(
            &substitute,
            &params.store_plan_params,
            run_key,
            stage_key,
            dedup,
        );
        advance_substitute_clock(&substitute, LEASE_EXPIRY_ADVANCE_MILLIS);
        let stage_port = ScriptedIdentityStagePort::new(vec![Ok(output.clone())]);
        let deps = wire_reconcile_deps(Arc::new(substitute), None, stage_port.clone(), None);
        let payload =
            build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
                execution_context: Some(build_idempotency_call_execution_context(
                    IdempotencyCallExecutionContextOverrides {
                        run_key: Some(run_key),
                        call_started_at_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS + 9_000),
                    },
                )),
                ..Default::default()
            });

        let report = poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps, params, payload,
        ))
        .expect("operation reconciliation succeeds");

        assert_eq!(
            report.finality_mode, expected_finality,
            "finality_mode mismatch for scenario {case_name}"
        );
        assert_eq!(
            report.scanned_count, 1,
            "scanned_count mismatch for scenario {case_name}"
        );
        assert_eq!(
            report.settled_output_count, 1,
            "settled_output_count mismatch for scenario {case_name}"
        );
        assert_eq!(
            report.entries[0].outcome,
            IdentityStageReconcileEntryOutcome::SettledOutput(Box::new(output)),
            "settled outcome mismatch for scenario {case_name}"
        );
        assert_eq!(
            stage_port.recorded_calls().len(),
            1,
            "stage invocation count mismatch for scenario {case_name}"
        );
        assert!(
            stage_port.recorded_calls()[0].was_resume_by_key,
            "expected ResumeByKey for scenario {case_name}"
        );
    }
} // reconcile_settles_lapsed_leases_across_irreversible_identity_stage_operations
