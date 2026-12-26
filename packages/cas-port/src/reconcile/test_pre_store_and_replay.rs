//! Unit tests for `reconcile_cas` pre-store validation in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParamsOverrides, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, build_derived_table_plan_params,
};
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

use crate::acceptance::CasCompositionRefusal;
use crate::declaration::{
    CasIdentifier, CasInputSlotFormsOverrides, CasInputSlotName, CasOperationKind,
    CasReadOnlyOperationKind, CasStagePlanParamsOverrides, CasSymlinkPolicyForm,
    build_cas_input_slot_forms, build_cas_stage_plan_params,
};
use crate::error::CasTicketEligibleRefusalDetail;
use crate::port::{
    CasCommitArtifactInputOverrides, CasEnforceQuotaEvictionInputOverrides,
    CasFinalizeCommitInputOverrides, CasOperationInput, build_cas_commit_artifact_input,
    build_cas_enforce_quota_eviction_input, build_cas_finalize_commit_input,
};

use super::engine::reconcile_cas;
use super::interface::{
    CasReconcileError, CasReconcileRetryInputRefusal, CasReconcileRetryMode, SharedCasPort,
};
use super::mock::{
    CasReconcileDepsOverrides, CasReconcileParamsOverrides, CasReconcilePayloadOverrides,
    build_cas_reconcile_deps, build_cas_reconcile_params, build_cas_reconcile_payload,
    build_cas_reconcile_registered_member,
};
use super::test_harness::{ScriptedCasPort, TEST_BASE_UNIX_MILLIS, poll_ready};

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-RECONCILE-UNSELECTED-CAS-MEMBER@v3, BRANCH-RECONCILE-UNSELECTED-STORE-MEMBER@v3, BRANCH-RECONCILE-ZERO-OBSERVATION-TIMESTAMP@v3, BRANCH-RECONCILE-REFUSE-SAGA-RUN-SCOPE@v3, BRANCH-RECONCILE-REFUSE-READ-ONLY-OPERATION@v3, BRANCH-RECONCILE-CAS-ACCEPTANCE-REFUSAL@v3
/// Contract: reconcile_cas refuses unselected CAS or store members, zero observation timestamp, SagaRun keys, read-only operations, and accept_cas_forms refusals ahead of any store or CAS call.
/// Arrange: valid deps/params/payload mutated for each pre-store guard condition.
/// Act: invoke reconcile_cas for each invalid condition and poll synchronously.
/// Assert: each returns the exact expected CasReconcileError variant with zero ICasPort invocations.
#[test]
fn reconcile_pre_store_member_clock_scope_read_only_and_acceptance_guards_hold() {
    // Arrange
    let params = build_cas_reconcile_params(Default::default());
    let payload = build_cas_reconcile_payload(Default::default());
    let cas_port = ScriptedCasPort::new(Vec::new());
    let cloned_cas = Arc::clone(&cas_port);
    let shared_cas: SharedCasPort = cloned_cas;
    let wrapping_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x5E_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
    });
    let store_sub: Arc<dyn IIdempotencyStorePort> =
        Arc::new(build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                wrapping_key: Some(wrapping_key),
                initial_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                confined_namespace: Some(Some(params.store_plan_params.namespace().clone())),
                ..Default::default()
            },
        ));
    let valid_deps = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(store_sub, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(Arc::clone(&shared_cas), Default::default()),
        )])),
    });
    let empty_deps = build_cas_reconcile_deps(Default::default());
    let no_store_deps = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(shared_cas, Default::default()),
        )])),
        ..Default::default()
    });
    let zero_clock_payload = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        observed_at_unix_millis: Some(0),
        ..Default::default()
    });
    let saga_run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let saga_payload = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        stage_key: Some(saga_run_key),
        ..Default::default()
    });
    let read_only_params = build_cas_reconcile_params(CasReconcileParamsOverrides {
        cas_plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::ServeHit),
            requested_finality: Some(None),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let symlink_params = build_cas_reconcile_params(CasReconcileParamsOverrides {
        cas_plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            symlink_policy: Some(CasSymlinkPolicyForm::SymlinksPermitted),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let err_cas = poll_ready(reconcile_cas(&empty_deps, params.clone(), payload.clone()))
        .expect_err("unselected CAS member must fail");
    let err_store = poll_ready(reconcile_cas(
        &no_store_deps,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("unselected store member must fail");
    let err_clock = poll_ready(reconcile_cas(
        &valid_deps,
        params.clone(),
        zero_clock_payload,
    ))
    .expect_err("zero timestamp must fail");
    let err_scope = poll_ready(reconcile_cas(&valid_deps, params, saga_payload))
        .expect_err("SagaRun key must fail");
    let err_ro = poll_ready(reconcile_cas(
        &valid_deps,
        read_only_params,
        payload.clone(),
    ))
    .expect_err("ServeHit reconciliation must fail");
    let err_accept = poll_ready(reconcile_cas(&valid_deps, symlink_params, payload))
        .expect_err("SymlinksPermitted must fail acceptance");

    // Assert
    assert_eq!(
        err_cas,
        CasReconcileError::UnselectedCasMember {
            identifier: CasIdentifier::Filesystem,
        }
    );
    assert_eq!(
        err_store,
        CasReconcileError::UnselectedStoreMember {
            identifier: IdempotencyStoreIdentifier::Redb,
        }
    );
    assert_eq!(err_clock, CasReconcileError::ZeroObservationTimestamp);
    assert_eq!(err_scope, CasReconcileError::SagaRunScopeRejected);
    assert_eq!(
        err_ro,
        CasReconcileError::ReadOnlyOperationRejected {
            operation: CasReadOnlyOperationKind::ServeHit,
        }
    );
    assert_eq!(
        err_accept,
        CasReconcileError::CasAcceptance(Box::new(CasCompositionRefusal::SymlinkPolicyViolation {
            requested_policy: CasSymlinkPolicyForm::SymlinksPermitted,
        }))
    );
    assert!(cas_port.calls().is_empty());
} // reconcile_pre_store_member_clock_scope_read_only_and_acceptance_guards_hold

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-RECONCILE-STORE-PERMISSION-OR-VERSION-MISSING@v3, BRANCH-RECONCILE-RETRY-INPUT-PRE-CHECK-REFUSAL@v3
/// Contract: reconcile_cas refuses missing ResumeStageByKey/SettleStageOutcome permissions, unexpected root on EnforceQuotaEviction, and malformed or mismatched RerunOnUnknownKey inputs ahead of store calls.
/// Arrange: params missing ResumeStageByKey or SettleStageOutcome, EnforceQuotaEviction payload with expected_target_root, and RerunOnUnknownKey payloads with mismatched operation, slot forms, and target root.
/// Act: invoke reconcile_cas across each configuration.
/// Assert: each fails closed with exact StoreHolderPermissionMissing or RetryInputMismatch whole-error equality and zero ICasPort invocations.
#[test]
fn reconcile_pre_store_permission_and_retry_input_checks_fail_closed() {
    // Arrange
    let base_params = build_cas_reconcile_params(Default::default());
    let cas_port = ScriptedCasPort::new(Vec::new());
    let cloned_cas = Arc::clone(&cas_port);
    let shared_cas: SharedCasPort = cloned_cas;
    let wrapping_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x5E_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
    });
    let store_sub: Arc<dyn IIdempotencyStorePort> =
        Arc::new(build_idempotency_store_port_substitute(
            IdempotencyStorePortSubstituteConstructorParamsOverrides {
                wrapping_key: Some(wrapping_key),
                initial_unix_millis: Some(TEST_BASE_UNIX_MILLIS),
                confined_namespace: Some(Some(base_params.store_plan_params.namespace().clone())),
                ..Default::default()
            },
        ));
    let deps = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(store_sub, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(shared_cas, Default::default()),
        )])),
    });

    let missing_resume_plan = IdempotencyStorePlanParams::from_operations(
        build_derived_table_plan_params(DerivedTablePlanParamsOverrides {
            primary_operation: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            ..Default::default()
        }),
    );
    let missing_settle_plan = IdempotencyStorePlanParams::from_operations(
        build_derived_table_plan_params(DerivedTablePlanParamsOverrides {
            primary_operation: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
            ..Default::default()
        }),
    );
    let evict_params = build_cas_reconcile_params(CasReconcileParamsOverrides {
        cas_plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::EnforceQuotaEviction),
            requested_finality: Some(Some(crate::declaration::CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let evict_root_payload = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            target_root_form: Some(None),
            tarball_outboard_form: Some(None),
            tarball_verified_slice_form: Some(None),
            commit_provenance_form: Some(None),
            project_pin_form: Some(None),
            single_use_ticket_form: Some(None),
        })),
        expected_target_root: Some(Some(build_ct_merkle_512_root(
            CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x55_u8; MERKLE_ROOT_BYTE_LENGTH]),
            },
        ))),
        ..Default::default()
    });
    let expected_root_11 = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let other_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xEE_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let rerun_commit_other_root =
        build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
            target_root: Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: Some(MerkleRootView::PlaintextPublic {
                        root: other_root.into_merkle_root(),
                    }),
                },
            )),
            ..Default::default()
        });
    let finalize_params = build_cas_reconcile_params(CasReconcileParamsOverrides {
        cas_plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::FinalizeCommit),
            requested_finality: Some(Some(crate::declaration::CasFinalityMode::Resumable)),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
        ..Default::default()
    });
    let finalize_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaFinalizer),
        ..Default::default()
    });
    let declared_finalize_forms = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
        target_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        })),
        tarball_outboard_form: Some(None),
        tarball_verified_slice_form: Some(None),
        commit_provenance_form: Some(None),
        project_pin_form: Some(None),
        single_use_ticket_form: Some(None),
    });
    let projected_finalize_forms = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
        target_root_form: Some(Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        })),
        tarball_outboard_form: Some(None),
        tarball_verified_slice_form: Some(None),
        commit_provenance_form: Some(None),
        project_pin_form: Some(None),
        single_use_ticket_form: Some(None),
    });
    let root_22 = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x22_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });

    // Act
    let err_no_resume = poll_ready(reconcile_cas(
        &deps,
        build_cas_reconcile_params(CasReconcileParamsOverrides {
            store_plan_params: Some(missing_resume_plan),
            ..Default::default()
        }),
        build_cas_reconcile_payload(Default::default()),
    ))
    .expect_err("missing ResumeStageByKey must fail");
    let err_no_settle = poll_ready(reconcile_cas(
        &deps,
        build_cas_reconcile_params(CasReconcileParamsOverrides {
            store_plan_params: Some(missing_settle_plan),
            ..Default::default()
        }),
        build_cas_reconcile_payload(Default::default()),
    ))
    .expect_err("missing SettleStageOutcome must fail");
    let err_evict_root = poll_ready(reconcile_cas(&deps, evict_params, evict_root_payload))
        .expect_err("EnforceQuotaEviction with target root must fail");
    let err_op_mismatch = poll_ready(reconcile_cas(
        &deps,
        base_params.clone(),
        build_cas_reconcile_payload(CasReconcilePayloadOverrides {
            retry_mode: Some(CasReconcileRetryMode::RerunOnUnknownKey(Box::new(
                CasOperationInput::EnforceQuotaEviction(build_cas_enforce_quota_eviction_input(
                    CasEnforceQuotaEvictionInputOverrides {
                        required_headroom_bytes: Some(512),
                    },
                )),
            ))),
            ..Default::default()
        }),
    ))
    .expect_err("RerunOnUnknownKey op mismatch must fail");
    let err_root_mismatch = poll_ready(reconcile_cas(
        &deps,
        base_params,
        build_cas_reconcile_payload(CasReconcilePayloadOverrides {
            expected_target_root: Some(Some(expected_root_11)),
            retry_mode: Some(CasReconcileRetryMode::RerunOnUnknownKey(Box::new(
                CasOperationInput::CommitArtifact(rerun_commit_other_root),
            ))),
            ..Default::default()
        }),
    ))
    .expect_err("RerunOnUnknownKey target root mismatch must fail");
    let err_slot_mismatch = poll_ready(reconcile_cas(
        &deps,
        finalize_params,
        build_cas_reconcile_payload(CasReconcilePayloadOverrides {
            stage_key: Some(finalize_key),
            input_forms: Some(declared_finalize_forms),
            retry_mode: Some(CasReconcileRetryMode::RerunOnUnknownKey(Box::new(
                CasOperationInput::FinalizeCommit(build_cas_finalize_commit_input(
                    CasFinalizeCommitInputOverrides {
                        target_root: Some(build_merkle_root_product(
                            MerkleRootProductConstructorParamsOverrides {
                                form: Some(MerkleRootForm::PlaintextPublic {
                                    codec_kind: MerkleCodecKind::EvmAbi,
                                }),
                                view: Some(MerkleRootView::PlaintextPublic {
                                    root: root_22.into_merkle_root(),
                                }),
                            },
                        )),
                    },
                )),
            ))),
            ..Default::default()
        }),
    ))
    .expect_err("RerunOnUnknownKey slot forms mismatch must fail");

    // Assert
    assert_eq!(
        err_no_resume,
        CasReconcileError::StoreHolderPermissionMissing {
            missing_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        }
    );
    assert_eq!(
        err_no_settle,
        CasReconcileError::StoreHolderPermissionMissing {
            missing_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
        }
    );
    assert_eq!(
        err_evict_root,
        CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::PreDecodeRefusal(Box::new(
                CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TargetRoot,
                }
            ))
        ))
    );
    assert_eq!(
        err_op_mismatch,
        CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::OperationMismatch {
                expected_operation: CasOperationKind::CommitArtifact,
                actual_operation: CasOperationKind::EnforceQuotaEviction,
            }
        ))
    );
    assert_eq!(
        err_root_mismatch,
        CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::TargetRootMismatch {
                expected_root: Box::new(expected_root_11),
                actual_root: Box::new(other_root),
            }
        ))
    );
    assert_eq!(
        err_slot_mismatch,
        CasReconcileError::RetryInputMismatch(Box::new(
            CasReconcileRetryInputRefusal::SlotFormsMismatch {
                declared_forms: Box::new(declared_finalize_forms),
                projected_forms: Box::new(projected_finalize_forms),
            }
        ))
    );
    assert!(cas_port.calls().is_empty());
} // reconcile_pre_store_permission_and_retry_input_checks_fail_closed
