//! Unit tests for end-to-end committed reconciliation success and post-commit settled replay in [`super::reconcile_custody`].

use std::collections::BTreeSet;
use std::sync::Arc;

use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyInputFormDescriptor, CustodyOperationKind, CustodyRecoveryMode,
    CustodyStagePlanParamsOverrides, DeviceRole, RecipientEnvelopeAlgebra,
    UpgradeVerificationFormConstructorParamsOverrides, build_custody_stage_plan_params,
    build_upgrade_verification_form_descriptor,
};
use crate::port::{
    CustodyFamilyOutput, FinalizeVerifiedUpgradeResponseOverrides,
    RecoverRootFromHolderSeedResponseOverrides, VerifyAndStageInPlaceUpgradeResponseOverrides,
    build_finalize_verified_upgrade_response, build_recover_root_from_holder_seed_response,
    build_verify_and_stage_in_place_upgrade_response,
};

use super::test_support_ports::{
    ScriptedCustodyPort, SeedStageParams, poll_ready_future, seed_real_store_stage,
};
use super::{
    CustodyReconcileParamsOverrides, CustodyReconcilePayloadOverrides,
    CustodyReconcileSuccessReturn, CustodyReconcileVerificationExpectation,
    FinalizeUpgradeReconcileExpectationOverrides, RootRecoveryReconcileExpectationOverrides,
    UpgradeReconcileExpectationOverrides, build_custody_reconcile_params,
    build_custody_reconcile_payload, build_finalize_upgrade_reconcile_expectation,
    build_root_recovery_reconcile_expectation, build_upgrade_reconcile_expectation,
    reconcile_custody,
};

/// Covers: XA-03@v3, IW-02@v3, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-COMMITTED-SUCCESS@v3
/// Contract: reconcile_custody reclaims a lapsed lease, verifies form projection, header/product decode_receipt, and IW-02/IW-04/IW-05 expectations, settles PublicMultiUse OutputProducts under the advanced FencingToken, and subsequent calls replay without re-invoking ICustodyPort.
/// Arrange: lapsed stages in real IdempotencyStorePortSubstitute across VerifyAndStageInPlaceUpgrade, FinalizeVerifiedUpgrade, and RecoverRootFromHolderSeed with matching verification expectations.
/// Act: invoke reconcile_custody to commit each stage, then invoke reconcile_custody a second time on the settled RecoverRootFromHolderSeed stage.
/// Assert: each first call returns Ok(ReconciledCommit) with advanced FencingToken and exact CustodyFamilyOutput, store marks each stage settled, and the second call returns Ok(AlreadySettledReplay) with ICustodyPort invoked once total.
#[test]
fn commits_verified_upgrade_finalize_and_recovery_then_replays() {
    // Arrange — VerifyAndStageInPlaceUpgrade
    let upgrade_params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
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
    let mut upgrade_payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
        expected_input_form: Some(CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(
            upgrade_form,
        )),
        verification_expectation: Some(CustodyReconcileVerificationExpectation::InPlaceUpgrade(
            Box::new(build_upgrade_reconcile_expectation(
                UpgradeReconcileExpectationOverrides::default(),
            )),
        )),
        ..Default::default()
    });
    let upgrade_fixture = seed_real_store_stage(SeedStageParams {
        run_key: upgrade_payload.run_key,
        stage_key: upgrade_payload.stage_key,
        store_params: upgrade_params.store_params.clone(),
        expected_outcome_form: upgrade_payload.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    upgrade_payload.reconcile_started_at_unix_millis = upgrade_fixture.current_unix_millis;
    let upgrade_port = ScriptedCustodyPort::from_outcomes(vec![Ok(
        CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
            build_verify_and_stage_in_place_upgrade_response(
                VerifyAndStageInPlaceUpgradeResponseOverrides::default(),
            ),
        )),
    )]);
    let upgrade_deps = upgrade_fixture.build_reconcile_deps(Arc::clone(&upgrade_port), None);

    // Arrange — FinalizeVerifiedUpgrade
    let fin_params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::FinalizeVerifiedUpgrade),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mut fin_payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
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
    let fin_fixture = seed_real_store_stage(SeedStageParams {
        run_key: fin_payload.run_key,
        stage_key: fin_payload.stage_key,
        store_params: fin_params.store_params.clone(),
        expected_outcome_form: fin_payload.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    fin_payload.reconcile_started_at_unix_millis = fin_fixture.current_unix_millis;
    let fin_port = ScriptedCustodyPort::from_outcomes(vec![Ok(
        CustodyFamilyOutput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_response(
            FinalizeVerifiedUpgradeResponseOverrides::default(),
        )),
    )]);
    let fin_deps = fin_fixture.build_reconcile_deps(Arc::clone(&fin_port), None);

    // Arrange — RecoverRootFromHolderSeed
    let rec_params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        custody_plan_params: Some(build_custody_stage_plan_params(
            CustodyStagePlanParamsOverrides {
                device_role: Some(DeviceRole::Root),
                operation_kind: Some(CustodyOperationKind::RecoverRootFromHolderSeed),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mut rec_payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides {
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
                    expected_envelope_algebras: Some(BTreeSet::from([
                        RecipientEnvelopeAlgebra::ModuleLweCat5,
                    ])),
                    ..Default::default()
                },
            )),
        )),
        ..Default::default()
    });
    let rec_fixture = seed_real_store_stage(SeedStageParams {
        run_key: rec_payload.run_key,
        stage_key: rec_payload.stage_key,
        store_params: rec_params.store_params.clone(),
        expected_outcome_form: rec_payload.expected_outcome_form.clone(),
        custody_slots: Vec::new(),
        deduplication_identity: None,
        advance_past_lease: true,
    });
    rec_payload.reconcile_started_at_unix_millis = rec_fixture.current_unix_millis;
    let rec_port = ScriptedCustodyPort::from_outcomes(vec![Ok(
        CustodyFamilyOutput::RecoverRootFromHolderSeed(Box::new(
            build_recover_root_from_holder_seed_response(
                RecoverRootFromHolderSeedResponseOverrides::default(),
            ),
        )),
    )]);
    let rec_deps = rec_fixture.build_reconcile_deps(Arc::clone(&rec_port), None);

    // Act
    let upgrade_out = poll_ready_future(reconcile_custody(
        &upgrade_deps,
        upgrade_params.clone(),
        upgrade_payload.clone(),
    ));
    let fin_out = poll_ready_future(reconcile_custody(
        &fin_deps,
        fin_params.clone(),
        fin_payload.clone(),
    ));
    let rec_out = poll_ready_future(reconcile_custody(
        &rec_deps,
        rec_params.clone(),
        rec_payload.clone(),
    ));
    let rec_replay = poll_ready_future(reconcile_custody(
        &rec_deps,
        rec_params.clone(),
        rec_payload.clone(),
    ));

    // Assert
    let expected_upgrade_output = CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
        build_verify_and_stage_in_place_upgrade_response(
            VerifyAndStageInPlaceUpgradeResponseOverrides::default(),
        ),
    ));
    let expected_fin_output =
        CustodyFamilyOutput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_response(
            FinalizeVerifiedUpgradeResponseOverrides::default(),
        ));
    let expected_rec_output = CustodyFamilyOutput::RecoverRootFromHolderSeed(Box::new(
        build_recover_root_from_holder_seed_response(
            RecoverRootFromHolderSeedResponseOverrides::default(),
        ),
    ));

    match upgrade_out {
        Ok(CustodyReconcileSuccessReturn::ReconciledCommit(commit)) => {
            assert_eq!(commit.stage_key, upgrade_payload.stage_key);
            assert_eq!(commit.previous_lapsed_token, upgrade_fixture.initial_token);
            assert!(commit.settled_fencing_token > commit.previous_lapsed_token);
            assert_eq!(commit.custody_output, expected_upgrade_output);
        }
        other => panic!("expected upgrade ReconciledCommit, got {other:?}"),
    }
    assert!(upgrade_fixture.is_stage_settled(
        &upgrade_params.store_params,
        upgrade_payload.run_key,
        upgrade_payload.stage_key,
        Vec::new(),
        upgrade_payload.expected_outcome_form,
    ));

    match fin_out {
        Ok(CustodyReconcileSuccessReturn::ReconciledCommit(commit)) => {
            assert_eq!(commit.stage_key, fin_payload.stage_key);
            assert_eq!(commit.previous_lapsed_token, fin_fixture.initial_token);
            assert!(commit.settled_fencing_token > commit.previous_lapsed_token);
            assert_eq!(commit.custody_output, expected_fin_output);
        }
        other => panic!("expected finalize ReconciledCommit, got {other:?}"),
    }
    assert!(fin_fixture.is_stage_settled(
        &fin_params.store_params,
        fin_payload.run_key,
        fin_payload.stage_key,
        Vec::new(),
        fin_payload.expected_outcome_form,
    ));

    match rec_out {
        Ok(CustodyReconcileSuccessReturn::ReconciledCommit(commit)) => {
            assert_eq!(commit.stage_key, rec_payload.stage_key);
            assert_eq!(commit.previous_lapsed_token, rec_fixture.initial_token);
            assert!(commit.settled_fencing_token > commit.previous_lapsed_token);
            assert_eq!(commit.custody_output, expected_rec_output);
        }
        other => panic!("expected recovery ReconciledCommit, got {other:?}"),
    }
    assert!(rec_fixture.is_stage_settled(
        &rec_params.store_params,
        rec_payload.run_key,
        rec_payload.stage_key,
        Vec::new(),
        rec_payload.expected_outcome_form,
    ));
    assert!(matches!(
        rec_replay,
        Ok(CustodyReconcileSuccessReturn::AlreadySettledReplay(ref replay))
            if replay.stage_key == rec_payload.stage_key
    ));
    assert_eq!(rec_port.invoke_count(), 1);
    assert_eq!(rec_port.resume_envelope_count(), 1);
} // commits_verified_upgrade_finalize_and_recovery_then_replays
