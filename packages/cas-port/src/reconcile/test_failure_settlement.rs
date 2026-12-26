//! Unit tests for unresolved pre-effect/ambiguous CAS failures, definitive CAS refusal/post-effect settlement with single-use ticket release, and post-invoke conformance failures in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementFactKind, StageIdempotencyKeyNarrowing,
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

use crate::declaration::{
    CasFinalityMode, CasIdentifier, CasInputSlotFormsOverrides, CasOperationKind,
    CasStagePlanParamsOverrides, build_cas_input_slot_forms, build_cas_stage_plan_params,
};
use crate::error::{
    CasDisposition, CasError, CasErrorCauseInput, CasErrorConstructorParamsOverrides,
    CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPostCustodyMemberErrorParamsOverrides, CasPreEffectDisposition,
    CasPreEffectMemberErrorParamsOverrides, CasRefusalDetail, CasSampleMemberError,
    CasSampleMemberErrorOverrides, build_cas_error, build_cas_post_custody_member_error_params,
    build_cas_pre_effect_member_error_params, build_cas_sample_member_error,
};
use crate::port::{
    CasCommitArtifactOutputOverrides, CasCommitVisibility, CasCommittedArtifactOverrides,
    CasOutput, build_cas_commit_artifact_output, build_cas_committed_artifact,
    build_cas_compensate_commit_output,
};

use super::engine::reconcile_cas;
use super::interface::{
    CasReconcileError, CasReconcileExecutionPath, CasReconcileUnresolvedCause, SharedCasPort,
};
use super::mock::{
    CasReconcileDepsOverrides, CasReconcileErrorRecoverySplitOverrides,
    CasReconcileParamsOverrides, CasReconcilePayloadOverrides, CasReconcileSettledFailureOverrides,
    CasReconcileUnresolvedFailureOverrides, build_cas_reconcile_deps,
    build_cas_reconcile_error_recovery_split, build_cas_reconcile_params,
    build_cas_reconcile_payload, build_cas_reconcile_registered_member,
    build_cas_reconcile_settled_failure, build_cas_reconcile_unresolved_failure,
};
use super::test_harness::{
    ScriptedCasPort, TEST_BASE_UNIX_MILLIS, TEST_LEASE_LAPSED_UNIX_MILLIS, poll_ready,
};
use super::test_seed::seed_lapsed_stage_lease;

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-RECONCILE-UNRESOLVED-CAS-PRE-EFFECT-OR-AMBIGUOUS-FAILURE@v3, BRANCH-RECONCILE-SETTLE-DEFINITIVE-CAS-REFUSAL-OR-POST-EFFECT-FAILURE@v3, BRANCH-RECONCILE-POST-INVOKE-OUTPUT-OR-SETTLEMENT-FAILURE@v3
/// Contract: pre-effect/ambiguous CAS failures stay UnresolvedInFlight preserving opaque member sources; definitive ValueRefusal settles as NoEffectObserved releasing the single-use ticket once by move while SettledPostEffectFailure settles as RevertedOnServiceState with None ticket; non-conformant Resumable provisional or mismatched-operation output stays UnresolvedInFlight.
/// Arrange: five IdempotencyStorePortSubstitute instances seeded with lapsed leases paired with scripted CAS errors/outputs.
/// Act: invoke reconcile_cas for pre-effect member error, ValueRefusal with custodied ticket, SettledPostEffectFailure member error, provisional Resumable CommitArtifact output, and mismatched-operation output.
/// Assert: each branch matches its whole expected outer CasReconcileError, recovers opaque CasSampleMemberError by reference where applicable, and extracts the constant-time-equal SingleUseWrapper by move on NoEffectObserved.
#[test]
fn reconcile_unresolved_definitive_settled_and_post_invoke_conformance_paths_hold() {
    // Arrange
    let params = build_cas_reconcile_params(Default::default());
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x73_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let root_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: Some(MerkleRootView::PlaintextPublic {
            root: root.into_merkle_root(),
        }),
    });
    let base_payload = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        observed_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
        expected_target_root: Some(Some(root)),
        ..Default::default()
    });
    let exec_stage_key = match base_payload.stage_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(k) => k,
        StageIdempotencyKeyNarrowing::SagaRun(_) => panic!("expected execution stage key"),
    };
    let retention_millis = params
        .store_plan_params
        .timing_policy()
        .retention_duration_millis();

    // 1. Pre-effect opaque member failure -> UnresolvedInFlight with downcastable source
    let store_1 = Arc::new(build_idempotency_store_port_substitute(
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
    let seeded_1 = seed_lapsed_stage_lease(
        &store_1,
        &params,
        base_payload.run_key,
        base_payload.stage_key,
        Some(root),
        None,
    );
    let active_tok_1 = seeded_1.fencing_token.advance().expect("token 2");
    let sample_err =
        build_cas_sample_member_error(CasSampleMemberErrorOverrides { code: Some(503) });
    let transient_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let pre_effect_err = CasError::from_pre_effect_member(
        build_cas_pre_effect_member_error_params(CasPreEffectMemberErrorParamsOverrides {
            disposition: Some(CasPreEffectDisposition::PreEffectFailure),
            operation: Some(CasOperationKind::CommitArtifact),
            member: Some(CasIdentifier::Filesystem),
            source: Some(Box::new(sample_err)),
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(transient_form),
                    material: Some(SingleUseMaterial::Public(b"TRANSIENT_TKT_16".to_vec())),
                },
            ))),
        }),
    );
    let store_port_1: Arc<dyn IIdempotencyStorePort> = store_1;
    let cas_port_1: SharedCasPort = ScriptedCasPort::new(vec![Err(pre_effect_err)]);
    let deps_1 = build_cas_reconcile_deps(CasReconcileDepsOverrides {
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
            build_cas_reconcile_registered_member(cas_port_1, Default::default()),
        )])),
    });

    // 2. Definitive ValueRefusal with custodied ticket -> SettledCasFailure(NoEffectObserved) releasing ticket once by move
    let store_2 = Arc::new(build_idempotency_store_port_substitute(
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
    let recover_bytes = b"RECOVER_ME_16_!!";
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: recover_bytes.len(),
    };
    let ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(ticket_form),
        material: Some(SingleUseMaterial::Public(recover_bytes.to_vec())),
    });
    let expected_recovered_ticket =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Public(recover_bytes.to_vec())),
        });
    let seeded_2 = seed_lapsed_stage_lease(
        &store_2,
        &params,
        base_payload.run_key,
        base_payload.stage_key,
        Some(root),
        Some(ticket),
    );
    let active_tok_2 = seeded_2.fencing_token.advance().expect("token 2");
    let payload_2 = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        observed_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            single_use_ticket_form: Some(Some(ticket_form)),
            ..Default::default()
        })),
        expected_target_root: Some(Some(root)),
        ..Default::default()
    });
    let symlink_refusal = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::SymlinkEntryRejected,
        }),
        unconsumed_single_use_ticket: Some(None),
    });
    let expected_symlink_refusal = build_cas_error(CasErrorConstructorParamsOverrides {
        disposition: Some(CasDisposition::ValueRefusal),
        operation: Some(CasOperationKind::CommitArtifact),
        cause: Some(CasErrorCauseInput::Refusal {
            member: Some(CasIdentifier::Filesystem),
            detail: CasRefusalDetail::SymlinkEntryRejected,
        }),
        unconsumed_single_use_ticket: Some(None),
    });
    let store_port_2: Arc<dyn IIdempotencyStorePort> = store_2;
    let cas_port_2: SharedCasPort = ScriptedCasPort::new(vec![Err(symlink_refusal)]);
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
            build_cas_reconcile_registered_member(cas_port_2, Default::default()),
        )])),
    });

    // 3. SettledPostEffectFailure -> SettledCasFailure(RevertedOnServiceState) with None ticket & escalation
    let store_3 = Arc::new(build_idempotency_store_port_substitute(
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
    let seeded_3 = seed_lapsed_stage_lease(
        &store_3,
        &params,
        base_payload.run_key,
        base_payload.stage_key,
        Some(root),
        None,
    );
    let active_tok_3 = seeded_3.fencing_token.advance().expect("token 2");
    let post_effect_err = CasError::from_post_custody_member(
        build_cas_post_custody_member_error_params(CasPostCustodyMemberErrorParamsOverrides {
            disposition: Some(CasPostCustodyDisposition::SettledPostEffectFailure),
            operation: Some(CasIrreversibleOperationTarget::Primary(
                crate::declaration::CasPrimaryIrreversibleOperationKind::CommitArtifact,
            )),
            member: Some(CasIdentifier::Filesystem),
            source: Some(Box::new(sample_err)),
        }),
    );
    let store_port_3: Arc<dyn IIdempotencyStorePort> = store_3;
    let cas_port_3: SharedCasPort = ScriptedCasPort::new(vec![Err(post_effect_err)]);
    let deps_3 = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(store_port_3, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(cas_port_3, Default::default()),
        )])),
    });

    // 4. Post-invoke output conformance: Resumable CommitArtifact returning ProvisionalAwaitingFinalizer -> UnresolvedInFlight
    let resumable_params = build_cas_reconcile_params(CasReconcileParamsOverrides {
        cas_plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            requested_finality: Some(Some(CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let store_4 = Arc::new(build_idempotency_store_port_substitute(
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
            confined_namespace: Some(Some(resumable_params.store_plan_params.namespace().clone())),
            ..Default::default()
        },
    ));
    let seeded_4 = seed_lapsed_stage_lease(
        &store_4,
        &resumable_params,
        base_payload.run_key,
        base_payload.stage_key,
        Some(root),
        None,
    );
    let tok4_next = seeded_4.fencing_token.advance().expect("token 2");
    let provisional_out = CasOutput::CommitArtifact(build_cas_commit_artifact_output(
        CasCommitArtifactOutputOverrides {
            committed_artifact: Some(build_cas_committed_artifact(
                CasCommittedArtifactOverrides {
                    committed_root: Some(root_product),
                    verified_root: Some(root),
                    commit_visibility: Some(CasCommitVisibility::ProvisionalAwaitingFinalizer),
                    ..Default::default()
                },
            )),
            settled_fencing_token: Some(tok4_next),
            ..Default::default()
        },
    ));
    let store_port_4: Arc<dyn IIdempotencyStorePort> = store_4;
    let cas_port_4: SharedCasPort = ScriptedCasPort::new(vec![Ok(provisional_out)]);
    let deps_4 = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(store_port_4, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(cas_port_4, Default::default()),
        )])),
    });

    // 5. Post-invoke wrong operation output -> EmittedOperationMismatch
    let store_5 = Arc::new(build_idempotency_store_port_substitute(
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
    let seeded_5 = seed_lapsed_stage_lease(
        &store_5,
        &params,
        base_payload.run_key,
        base_payload.stage_key,
        Some(root),
        None,
    );
    let active_tok_5 = seeded_5.fencing_token.advance().expect("token 2");
    let wrong_op_out =
        CasOutput::CompensateCommit(build_cas_compensate_commit_output(Default::default()));
    let store_port_5: Arc<dyn IIdempotencyStorePort> = store_5;
    let cas_port_5: SharedCasPort = ScriptedCasPort::new(vec![Ok(wrong_op_out)]);
    let deps_5 = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(store_port_5, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(cas_port_5, Default::default()),
        )])),
    });

    // Act
    let err_unresolved = poll_ready(reconcile_cas(&deps_1, params.clone(), base_payload.clone()))
        .expect_err("pre-effect failure remains unresolved");
    let err_settled_refusal = poll_ready(reconcile_cas(&deps_2, params.clone(), payload_2))
        .expect_err("definitive ValueRefusal settles as NoEffectObserved");
    let err_post_effect = poll_ready(reconcile_cas(&deps_3, params.clone(), base_payload.clone()))
        .expect_err("SettledPostEffectFailure settles as RevertedOnServiceState");
    let err_provisional = poll_ready(reconcile_cas(
        &deps_4,
        resumable_params,
        base_payload.clone(),
    ))
    .expect_err("Resumable CommitArtifact emitting Provisional must fail");
    let err_wrong_op = poll_ready(reconcile_cas(&deps_5, params, base_payload))
        .expect_err("wrong emitted operation must fail");

    // Assert
    let expected_unresolved = CasReconcileError::UnresolvedInFlight(Box::new(
        build_cas_reconcile_unresolved_failure(CasReconcileUnresolvedFailureOverrides {
            stage_key: Some(exec_stage_key),
            active_fencing_token: Some(active_tok_1),
            execution_path: Some(CasReconcileExecutionPath::DirectResume),
            cause: Some(CasReconcileUnresolvedCause::CasExecution(Box::new(
                CasError::from_pre_effect_member(build_cas_pre_effect_member_error_params(
                    CasPreEffectMemberErrorParamsOverrides {
                        disposition: Some(CasPreEffectDisposition::PreEffectFailure),
                        operation: Some(CasOperationKind::CommitArtifact),
                        member: Some(CasIdentifier::Filesystem),
                        source: Some(Box::new(sample_err)),
                        unconsumed_single_use_ticket: Some(None),
                    },
                )),
            ))),
        }),
    ));
    assert!(!err_unresolved.is_settled_in_store());
    assert!(err_unresolved.requires_operator_escalation());
    assert_eq!(
        err_unresolved.downcast_cas_member_source::<CasSampleMemberError>(),
        Some(&sample_err)
    );
    assert_eq!(err_unresolved, expected_unresolved);

    assert!(err_settled_refusal.is_settled_in_store());
    assert!(!err_settled_refusal.requires_operator_escalation());
    assert_eq!(
        err_settled_refusal.unconsumed_single_use_ticket_form(),
        Some(ticket_form)
    );
    let split = err_settled_refusal.into_recovery_split();
    let expected_split =
        build_cas_reconcile_error_recovery_split(CasReconcileErrorRecoverySplitOverrides {
            error: Some(CasReconcileError::SettledCasFailure(Box::new(
                build_cas_reconcile_settled_failure(CasReconcileSettledFailureOverrides {
                    stage_key: Some(exec_stage_key),
                    active_fencing_token: Some(active_tok_2),
                    observed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
                    settled_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
                    retention_expires_at_unix_millis: Some(
                        TEST_LEASE_LAPSED_UNIX_MILLIS.saturating_add(retention_millis),
                    ),
                    cas_error: Some(expected_symlink_refusal),
                    released_single_use_ticket: Some(None),
                }),
            ))),
            unconsumed_single_use_ticket: Some(Some(expected_recovered_ticket)),
        });
    assert_eq!(split, expected_split);

    let expected_post_effect = CasReconcileError::SettledCasFailure(Box::new(
        build_cas_reconcile_settled_failure(CasReconcileSettledFailureOverrides {
            stage_key: Some(exec_stage_key),
            active_fencing_token: Some(active_tok_3),
            observed_fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            settled_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
            retention_expires_at_unix_millis: Some(
                TEST_LEASE_LAPSED_UNIX_MILLIS.saturating_add(retention_millis),
            ),
            cas_error: Some(CasError::from_post_custody_member(
                build_cas_post_custody_member_error_params(
                    CasPostCustodyMemberErrorParamsOverrides {
                        disposition: Some(CasPostCustodyDisposition::SettledPostEffectFailure),
                        operation: Some(CasIrreversibleOperationTarget::Primary(
                            crate::declaration::CasPrimaryIrreversibleOperationKind::CommitArtifact,
                        )),
                        member: Some(CasIdentifier::Filesystem),
                        source: Some(Box::new(sample_err)),
                    },
                ),
            )),
            released_single_use_ticket: Some(None),
        }),
    ));
    assert!(err_post_effect.is_settled_in_store());
    assert!(err_post_effect.requires_operator_escalation());
    assert_eq!(
        err_post_effect.downcast_cas_member_source::<CasSampleMemberError>(),
        Some(&sample_err)
    );
    assert_eq!(err_post_effect, expected_post_effect);

    assert_eq!(
        err_provisional,
        CasReconcileError::UnresolvedInFlight(Box::new(build_cas_reconcile_unresolved_failure(
            CasReconcileUnresolvedFailureOverrides {
                stage_key: Some(exec_stage_key),
                active_fencing_token: Some(tok4_next),
                execution_path: Some(CasReconcileExecutionPath::DirectResume),
                cause: Some(CasReconcileUnresolvedCause::ResumableCommitRemainsProvisional),
            }
        )))
    );
    assert_eq!(
        err_wrong_op,
        CasReconcileError::UnresolvedInFlight(Box::new(build_cas_reconcile_unresolved_failure(
            CasReconcileUnresolvedFailureOverrides {
                stage_key: Some(exec_stage_key),
                active_fencing_token: Some(active_tok_5),
                execution_path: Some(CasReconcileExecutionPath::DirectResume),
                cause: Some(CasReconcileUnresolvedCause::EmittedOperationMismatch {
                    expected_operation: CasOperationKind::CommitArtifact,
                    actual_operation: CasOperationKind::CompensateCommit,
                }),
            }
        )))
    );
} // reconcile_unresolved_definitive_settled_and_post_invoke_conformance_paths_hold
