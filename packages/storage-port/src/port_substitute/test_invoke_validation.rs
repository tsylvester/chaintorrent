//! Unit tests covering `<InMemoryStoragePort as IStoragePort>::invoke` pre-custody byte decoding, header alignment,
//! batch ceiling, `ReadSnapshot` attachment, secret-bearing attachment, and checkpoint schema-scope validation refusals.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, arb_malformed_single_use_deployment_id,
};

use crate::declaration::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageTransactionRequestParams,
    MAX_TRANSACTION_OPERATIONS_U16, StorageCheckpointForm,
    StorageCheckpointInvocationInputsOverrides, StorageCheckpointOperationKind,
    StorageCheckpointRequestConstructorParamsOverrides, StorageCheckpointRequestViewOverrides,
    StorageIdentifier, StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier,
    StorageSchemaVersion, StorageStageOperationPlan, StorageTableSchemaForm,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestViewOverrides,
    arb_malformed_single_use_storage_checkpoint_ticket_for_form,
    arb_malformed_storage_transaction_request_for_form, build_storage_checkpoint_invocation_inputs,
    build_storage_checkpoint_request_product, build_storage_checkpoint_request_view,
    build_storage_plan_params, build_storage_table_operation_view,
    build_storage_transaction_request_product, build_storage_transaction_request_view,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyMemberStorageErrorParams,
    ScopedStorageFailureContextParams, SingleStorageUnconsumedInputParams, StorageError,
    StorageFailedOperationForm, StorageFailureContext, StorageFailureScope,
    StoragePreCustodyDisposition, StorageSingleUseInput, StorageUnconsumedInputs,
    build_checkpoint_ticket_single_use_input, build_deployment_id_single_use_input,
};
use crate::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StoragePayloadOverrides,
    StoragePortParamsOverrides, StorageTransactionInvocationInputsConstructorParamsOverrides,
    build_storage_payload, build_storage_port_params, build_storage_transaction_invocation_inputs,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePortConstructorParamsOverrides, StorageSubstituteMemberError,
    build_in_memory_storage_port,
};

fn assert_pre_custody_value_refusal(
    err: StorageError,
    expected_member: StorageSubstituteMemberError,
    context: Option<StorageFailureContext>,
    expected_outer_inputs: StorageUnconsumedInputs,
    expected_recovered: Vec<StorageSingleUseInput>,
) {
    let expected_outer =
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_member.clone()),
            context,
            unconsumed_single_use_inputs: expected_outer_inputs,
        });
    assert_eq!(err, expected_outer);
    assert_eq!(
        err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_member)
    );
    assert_eq!(err.into_unconsumed_single_use_inputs(), expected_recovered);
}

/// Covers: XA-03@v3, BRANCH-INVOKE-DECODE-OR-PRE-CUSTODY-VALIDATION-REFUSED@v3
/// Contract: invoke refuses malformed request or single-use frames, mismatched payload headers, over-limit batches, non-empty ReadSnapshot attachments, secret-bearing attachments, and out-of-scope checkpoint schemas with ValueRefusal and intact single-use recovery.
/// Arrange: operational InMemoryStoragePort, malformed AtomicWrite and attached SingleUseDeploymentId/SingleUseStorageCheckpointTicket frames, mismatched outer fencing_token, 2-op batch under max_batch_operations = 1, ReadSnapshot with attachment, secret-bearing attachment, and JobStore checkpoint naming CasIndex.
/// Act: poll port.invoke across all eight pre-custody validation violations.
/// Assert: every call returns ValueRefusal downcasting to its exact StorageSubstituteMemberError variant, omits secret bytes from Display/Debug, and recovers all attached single-use inputs by move.
#[test]
fn invoke_decode_or_pre_custody_validation_refuses_invalid_frames_metadata_bounds_and_attachments()
{
    // Arrange
    let port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let write_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x3B_u8; 32]),
    );
    let malformed_tx = arb_malformed_storage_transaction_request_for_form(write_form)
        .new_tree(&mut runner)
        .expect("malformed tx strategy builds tree")
        .current();
    let expected_malformed_tx_decl_err = malformed_tx
        .decode_receipt(DecodeStorageTransactionRequestParams {
            accepted_form: write_form,
        })
        .expect_err("malformed tx must fail decode_receipt");
    let mig_form = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let malformed_ticket_a = arb_malformed_single_use_storage_checkpoint_ticket_for_form(mig_form)
        .new_tree(&mut TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4C_u8; 32]),
        ))
        .expect("malformed ticket strategy builds tree")
        .current();
    let expected_bad_ticket_decl_err = malformed_ticket_a
        .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
            accepted_form: malformed_ticket_a.checkpoint_form(),
        })
        .expect_err("malformed ticket must fail decode_receipt");
    let malformed_ticket_b = arb_malformed_single_use_storage_checkpoint_ticket_for_form(mig_form)
        .new_tree(&mut TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4C_u8; 32]),
        ))
        .expect("malformed ticket strategy builds identical tree")
        .current();
    let malformed_ticket_c = arb_malformed_single_use_storage_checkpoint_ticket_for_form(mig_form)
        .new_tree(&mut TestRunner::new_with_rng(
            Config::default(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4C_u8; 32]),
        ))
        .expect("malformed ticket strategy builds identical tree")
        .current();
    let draw_non_secret_bad_deploy = || {
        for seed_byte in 1_u8..=32_u8 {
            let candidate = arb_malformed_single_use_deployment_id(
                DeploymentIdFormDescriptor::CanonicalBytes64,
            )
            .new_tree(&mut TestRunner::new_with_rng(
                Config::default(),
                TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
            ))
            .expect("malformed deployment id strategy builds tree")
            .current();
            if candidate
                .single_use_form_descriptor()
                .secret_form()
                .is_none()
            {
                return candidate;
            }
        }
        panic!("expected non-secret malformed SingleUseDeploymentId sample");
    };
    let malformed_deploy_a = draw_non_secret_bad_deploy();
    let expected_bad_deploy_id_err = malformed_deploy_a
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: malformed_deploy_a.form_descriptor(),
        })
        .expect_err("malformed deployment id must fail decode_receipt");
    let malformed_deploy_b = draw_non_secret_bad_deploy();
    let malformed_deploy_c = draw_non_secret_bad_deploy();
    let write_params = build_storage_port_params(StoragePortParamsOverrides::default());
    let tight_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: jobs_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: 1,
                }),
            },
        )),
    });
    let read_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: jobs_schema,
                    required_mode: StorageTransactionMode::ReadOnlySnapshot,
                    requires_fencing_token: false,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });
    let valid_write_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: stage_key,
                        input_fingerprint: fp,
                    }),
                    operations: Some(vec![
                        build_storage_table_operation_view(Default::default()),
                        build_storage_table_operation_view(Default::default()),
                    ]),
                },
            )),
        },
    );
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let secret_input_act = StorageSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"TOP_SECRET_16B!!".to_vec()),
                },
            ))),
        },
    ));
    let secret_input_outer = StorageSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"TOP_SECRET_16B!!".to_vec()),
                },
            ))),
        },
    ));
    let secret_input_recovered = StorageSingleUseInput::BoundaryWrapper(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(b"TOP_SECRET_16B!!".to_vec()),
                },
            ))),
        },
    ));
    let cp_form = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let cp_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Checkpoint {
                    target_store_root: StorageRootIdentifier::JobStore,
                    operation_kind: StorageCheckpointOperationKind::CreateConsistentCheckpoint,
                    source_or_active_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                }),
            },
        )),
    });
    let bad_schema_cp = build_storage_checkpoint_request_product(
        StorageCheckpointRequestConstructorParamsOverrides {
            form: Some(cp_form),
            view: Some(build_storage_checkpoint_request_view(
                StorageCheckpointRequestViewOverrides {
                    idempotency_key: Some(stage_key),
                    fencing_token: Some(None),
                    input_fingerprint: Some(fp),
                    table_schemas: Some(BTreeSet::from([cas_schema])),
                    ..StorageCheckpointRequestViewOverrides::default()
                },
            )),
        },
    );

    // Act
    let malformed_err = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(malformed_tx),
                        attached_single_use_inputs: Some(vec![
                            build_deployment_id_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("malformed transaction frame must fail decode_receipt");
    let bad_ticket_err = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(valid_write_req.clone()),
                        attached_single_use_inputs: Some(vec![
                            StorageSingleUseInput::CheckpointTicket(malformed_ticket_a),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("malformed attached SingleUseStorageCheckpointTicket must fail");
    let bad_deploy_err = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(valid_write_req.clone()),
                        attached_single_use_inputs: Some(vec![
                            StorageSingleUseInput::DeploymentId(malformed_deploy_a),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("malformed attached SingleUseDeploymentId must fail");
    let mismatch_err = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(Some(FencingToken::initial())),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(valid_write_req.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect_err("mismatched outer fencing_token on StageIdempotent request must fail");
    let bound_err = poll_ready(port.invoke(
        tight_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(valid_write_req.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect_err("2-op batch exceeding max_batch_operations=1 must fail");
    let read_attach_err = poll_ready(port.invoke(
        read_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(read_form),
                                view: None,
                            },
                        )),
                        attached_single_use_inputs: Some(vec![
                            build_checkpoint_ticket_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("ReadSnapshot carrying attached single-use inputs must fail");
    let secret_err = poll_ready(port.invoke(
        write_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(valid_write_req),
                        attached_single_use_inputs: Some(vec![secret_input_act]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("secret-bearing single-use transaction attachment must fail");
    let schema_err = poll_ready(port.invoke(
        cp_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Checkpoint(
                build_storage_checkpoint_invocation_inputs(
                    StorageCheckpointInvocationInputsOverrides {
                        request: Some(bad_schema_cp),
                        migration_ticket: Some(None),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("JobStore checkpoint naming CasIndex table_schema must fail");

    // Assert
    let write_ctx = Some(StorageFailureContext::from_scope(
        ScopedStorageFailureContextParams {
            scope: StorageFailureScope::Transaction(write_form),
            stage_idempotency_key: Some(stage_key),
            fencing_token: None,
        },
    ));
    assert_pre_custody_value_refusal(
        malformed_err,
        StorageSubstituteMemberError::Declaration(expected_malformed_tx_decl_err),
        write_ctx.clone(),
        StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
            input: build_deployment_id_single_use_input(Default::default()),
        }),
        vec![build_deployment_id_single_use_input(Default::default())],
    );
    assert_pre_custody_value_refusal(
        bad_ticket_err,
        StorageSubstituteMemberError::Declaration(expected_bad_ticket_decl_err),
        write_ctx.clone(),
        StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
            input: StorageSingleUseInput::CheckpointTicket(malformed_ticket_b),
        }),
        vec![StorageSingleUseInput::CheckpointTicket(malformed_ticket_c)],
    );
    assert_pre_custody_value_refusal(
        bad_deploy_err,
        StorageSubstituteMemberError::DeploymentIdentity(expected_bad_deploy_id_err),
        write_ctx.clone(),
        StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
            input: StorageSingleUseInput::DeploymentId(malformed_deploy_b),
        }),
        vec![StorageSingleUseInput::DeploymentId(malformed_deploy_c)],
    );
    assert_pre_custody_value_refusal(
        mismatch_err,
        StorageSubstituteMemberError::PayloadMetadataDisagreesWithRequest {
            operation_form: StorageFailedOperationForm::Transaction(write_form),
        },
        Some(StorageFailureContext::from_scope(
            ScopedStorageFailureContextParams {
                scope: StorageFailureScope::Transaction(write_form),
                stage_idempotency_key: Some(stage_key),
                fencing_token: Some(FencingToken::initial()),
            },
        )),
        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
        Vec::new(),
    );
    assert_pre_custody_value_refusal(
        bound_err,
        StorageSubstituteMemberError::BatchOperationsExceedPlanLimit {
            actual_count: 2,
            max_batch_operations: 1,
        },
        write_ctx.clone(),
        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
        Vec::new(),
    );
    assert_pre_custody_value_refusal(
        read_attach_err,
        StorageSubstituteMemberError::UnexpectedSingleUseOnReadSnapshot { attached_count: 1 },
        Some(StorageFailureContext::from_scope(
            ScopedStorageFailureContextParams {
                scope: StorageFailureScope::Transaction(read_form),
                stage_idempotency_key: Some(stage_key),
                fencing_token: None,
            },
        )),
        StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
            input: build_checkpoint_ticket_single_use_input(Default::default()),
        }),
        vec![build_checkpoint_ticket_single_use_input(Default::default())],
    );
    let secret_rendered = format!("{secret_err} | {secret_err:?}");
    assert!(!secret_rendered.contains("TOP_SECRET_16B"));
    assert_pre_custody_value_refusal(
        secret_err,
        StorageSubstituteMemberError::SecretBearingSingleUseAttachment {
            secret_form,
            custody_class: SecretCustodyClass::CustodyProtected,
        },
        write_ctx,
        StorageUnconsumedInputs::from_single_input(SingleStorageUnconsumedInputParams {
            input: secret_input_outer,
        }),
        vec![secret_input_recovered],
    );
    assert_pre_custody_value_refusal(
        schema_err,
        StorageSubstituteMemberError::UnacceptedCheckpointTableSchema {
            checkpoint_form: cp_form,
            table_schema: cas_schema,
        },
        Some(StorageFailureContext::from_scope(
            ScopedStorageFailureContextParams {
                scope: StorageFailureScope::Checkpoint(cp_form),
                stage_idempotency_key: Some(stage_key),
                fencing_token: None,
            },
        )),
        StorageUnconsumedInputs::from_empty(EmptyStorageUnconsumedInputsParams),
        Vec::new(),
    );
} // invoke_decode_or_pre_custody_validation_refuses_invalid_frames_metadata_bounds_and_attachments
