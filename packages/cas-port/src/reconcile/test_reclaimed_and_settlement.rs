//! Unit tests for `DirectResume` and `ReranAfterUnknownKey` committed settlement and replay in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKeyNarrowing, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES, build_idempotency_store_port_substitute,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootForm, MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    build_ct_merkle_512_root, build_merkle_root_product,
};

use crate::declaration::{CasIdentifier, CasInputSlotFormsOverrides, build_cas_input_slot_forms};
use crate::error::{
    CasDisposition, CasError, CasIrreversibleOperationTarget,
    CasTicketlessIrreversibleErrorParamsOverrides, CasTicketlessIrreversibleRefusalDetail,
    build_cas_ticketless_irreversible_error_params,
};
use crate::port::{
    CasCommitArtifactInputOverrides, CasCommitArtifactOutputOverrides,
    CasCommittedArtifactOverrides, CasInvocationEnvelopeKind, CasOperationInput, CasOutput,
    build_cas_commit_artifact_input, build_cas_commit_artifact_output,
    build_cas_committed_artifact,
};

use super::engine::reconcile_cas;
use super::interface::{
    CasReconcileExecutionPath, CasReconcileRetryMode, CasReconcileSuccessKind, SharedCasPort,
};
use super::mock::{
    CasReconcileDepsOverrides, CasReconcilePayloadOverrides, build_cas_reconcile_deps,
    build_cas_reconcile_params, build_cas_reconcile_payload, build_cas_reconcile_registered_member,
};
use super::test_harness::{
    ScriptedCasPort, TEST_BASE_UNIX_MILLIS, TEST_LEASE_LAPSED_UNIX_MILLIS, poll_ready,
};
use super::test_seed::seed_lapsed_stage_lease;

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-RECONCILE-COMMITTED-SUCCESS@v3, BRANCH-RECONCILE-RERUN-AFTER-UNKNOWN-RESUME-KEY@v3
/// Contract: reconcile_cas reclaims a lapsed lease from IdempotencyStorePortSubstitute, resolves both DirectResume and ReranAfterUnknownKey (with single-use custody ticket re-attached on Fresh re-run), commits OutputProducts to the store, and replays identically on a subsequent reconcile_cas call with zero further CAS invocations.
/// Arrange: stateful IdempotencyStorePortSubstitute seeded with lapsed CommitArtifact leases (one key-only DirectResume, one RerunOnUnknownKey with a public single-use ticket).
/// Act: invoke reconcile_cas for both leases, then invoke reconcile_cas a second time on the first lease.
/// Assert: DirectResume settles under token 2 and replays via SettledOutputReplay with 0 extra CAS calls; ReranAfterUnknownKey probes ResumeByKey first (no ticket), then runs Fresh with the reclaimed ticket under token 2, and settles under ReranAfterUnknownKey.
#[test]
fn reconcile_committed_direct_resume_and_rerun_after_unknown_key_settle_and_replay() {
    // Arrange — DirectResume
    let params = build_cas_reconcile_params(Default::default());
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x61_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let root_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: Some(MerkleRootView::PlaintextPublic {
            root: root.into_merkle_root(),
        }),
    });
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let stage_key_1 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let store_sub = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0x5E_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
                },
            )),
            initial_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
            confined_namespace: Some(Some(params.store_plan_params.namespace().clone())),
            ..Default::default()
        },
    ));
    let seeded_1 =
        seed_lapsed_stage_lease(&store_sub, &params, run_key, stage_key_1, Some(root), None);
    let reclaimed_token = seeded_1.fencing_token.advance().expect("token 2");
    let expected_output = CasOutput::CommitArtifact(build_cas_commit_artifact_output(
        CasCommitArtifactOutputOverrides {
            committed_artifact: Some(build_cas_committed_artifact(
                CasCommittedArtifactOverrides {
                    committed_root: Some(root_product.clone()),
                    verified_root: Some(root),
                    ..Default::default()
                },
            )),
            settled_fencing_token: Some(reclaimed_token),
            ..Default::default()
        },
    ));
    let cas_port = ScriptedCasPort::new(vec![Ok(expected_output.clone())]);
    let store_port_1: Arc<dyn IIdempotencyStorePort> = store_sub;
    let cloned_cas_1 = Arc::clone(&cas_port);
    let shared_cas_1: SharedCasPort = cloned_cas_1;
    let deps = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(store_port_1, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(shared_cas_1, Default::default()),
        )])),
    });
    let direct_payload = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        run_key: Some(run_key),
        stage_key: Some(stage_key_1),
        observed_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
        expected_fingerprint: Some(Some(seeded_1.fingerprint)),
        expected_target_root: Some(Some(root)),
        ..Default::default()
    });

    // Arrange — ReranAfterUnknownKey with custodied public single-use ticket
    let ticket_bytes = b"PUBLIC_TICKET_16";
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: ticket_bytes.len(),
    };
    let ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ticket_form),
        material: Some(SingleUseMaterial::Public(ticket_bytes.to_vec())),
    });
    let stage_key_2 = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some([0x99_u8; 32]),
        ..Default::default()
    });
    let exec_key_2 = match stage_key_2.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(k) => k,
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            panic!("expected execution key")
        }
    };
    let store_sub_2 = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                        declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
                    }),
                    secret_bytes: Some(vec![0x5E_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
                },
            )),
            initial_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
            confined_namespace: Some(Some(params.store_plan_params.namespace().clone())),
            ..Default::default()
        },
    ));
    let seeded_2 = seed_lapsed_stage_lease(
        &store_sub_2,
        &params,
        run_key,
        stage_key_2,
        Some(root),
        Some(ticket),
    );
    let token_2_reclaimed = seeded_2.fencing_token.advance().expect("token 2");
    let unknown_key_err = CasError::from_ticketless_irreversible_refusal(
        build_cas_ticketless_irreversible_error_params(
            CasTicketlessIrreversibleErrorParamsOverrides {
                disposition: Some(CasDisposition::ValueRefusal),
                operation: Some(CasIrreversibleOperationTarget::Primary(
                    crate::declaration::CasPrimaryIrreversibleOperationKind::CommitArtifact,
                )),
                member: Some(Some(CasIdentifier::Filesystem)),
                detail: Some(CasTicketlessIrreversibleRefusalDetail::UnknownResumeKey {
                    idempotency_key: exec_key_2,
                }),
            },
        ),
    );
    let rerun_output = CasOutput::CommitArtifact(build_cas_commit_artifact_output(
        CasCommitArtifactOutputOverrides {
            committed_artifact: Some(build_cas_committed_artifact(
                CasCommittedArtifactOverrides {
                    committed_root: Some(root_product.clone()),
                    verified_root: Some(root),
                    ..Default::default()
                },
            )),
            settled_fencing_token: Some(token_2_reclaimed),
            ..Default::default()
        },
    ));
    let cas_port_2 = ScriptedCasPort::new(vec![Err(unknown_key_err), Ok(rerun_output.clone())]);
    let store_port_2: Arc<dyn IIdempotencyStorePort> = store_sub_2;
    let cloned_cas_2 = Arc::clone(&cas_port_2);
    let shared_cas_2: SharedCasPort = cloned_cas_2;
    let deps_2 = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(store_port_2, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(shared_cas_2, Default::default()),
        )])),
    });
    let rerun_input = build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
        target_root: Some(root_product),
        ..Default::default()
    });
    let rerun_payload = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        stage_key: Some(stage_key_2),
        observed_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            single_use_ticket_form: Some(Some(ticket_form)),
            ..Default::default()
        })),
        expected_target_root: Some(Some(root)),
        retry_mode: Some(CasReconcileRetryMode::RerunOnUnknownKey(Box::new(
            CasOperationInput::CommitArtifact(rerun_input),
        ))),
        ..Default::default()
    });

    // Act
    let direct_res = poll_ready(reconcile_cas(&deps, params.clone(), direct_payload.clone()))
        .expect("DirectResume reconciliation succeeds");
    let replay_res = poll_ready(reconcile_cas(&deps, params.clone(), direct_payload))
        .expect("subsequent reconcile_cas replays settled record");
    let rerun_res = poll_ready(reconcile_cas(&deps_2, params, rerun_payload))
        .expect("ReranAfterUnknownKey settles cleanly");

    // Assert
    assert_eq!(
        direct_res.kind(),
        CasReconcileSuccessKind::ReconciledCommitted
    );
    assert_eq!(direct_res.settled_fencing_token(), reclaimed_token);
    assert_eq!(direct_res.cas_output(), &expected_output);
    assert_eq!(
        replay_res.kind(),
        CasReconcileSuccessKind::SettledOutputReplay
    );
    assert_eq!(replay_res.cas_output(), &expected_output);
    assert_eq!(cas_port.calls().len(), 1);
    assert_eq!(
        cas_port.calls()[0].envelope_kind,
        CasInvocationEnvelopeKind::ResumeByKey
    );
    assert_eq!(
        cas_port.calls()[0].recovery_fencing_token,
        Some(reclaimed_token)
    );

    match rerun_res {
        super::interface::CasReconcileSuccessReturn::ReconciledCommitted(report) => {
            assert_eq!(
                report.execution_path,
                CasReconcileExecutionPath::ReranAfterUnknownKey
            );
            assert_eq!(report.previous_lapsed_token, seeded_2.fencing_token);
            assert_eq!(report.settled_fencing_token, token_2_reclaimed);
            assert_eq!(report.cas_output, rerun_output);
        }
        super::interface::CasReconcileSuccessReturn::SettledOutputReplay(_) => {
            panic!("expected ReconciledCommitted")
        }
    }
    let calls_2 = cas_port_2.calls();
    assert_eq!(calls_2.len(), 2);
    assert_eq!(
        calls_2[0].envelope_kind,
        CasInvocationEnvelopeKind::ResumeByKey
    );
    assert!(!calls_2[0].had_single_use_ticket);
    assert_eq!(calls_2[1].envelope_kind, CasInvocationEnvelopeKind::Fresh);
    assert!(calls_2[1].had_single_use_ticket);
    assert_eq!(calls_2[1].recovery_fencing_token, Some(token_2_reclaimed));
} // reconcile_committed_direct_resume_and_rerun_after_unknown_key_settle_and_replay
