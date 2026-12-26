//! Unit tests covering `<InMemoryStoragePort as IStoragePort>::invoke` idempotency key-payload mismatch,
//! claim-once single-use output refusal, settled observed-failure replay, unknown `ResumeByKey`, superseded
//! `FencingToken`, and `StorageBudgetDomain` quota exhaustion isolation.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides,
    InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_input_fingerprint, build_observed_service_settlement,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};

use crate::declaration::{
    DecodeStorageTransactionRequestParams, MAX_TRANSACTION_OPERATIONS_U16, StorageBudgetDomain,
    StorageIdentifier, StoragePlanParamsConstructorParamsOverrides, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionFencingView,
    StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestViewOverrides,
    build_storage_plan_params, build_storage_transaction_request_product,
    build_storage_transaction_request_view,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyMemberStorageErrorParams,
    PreCustodyRefusalStorageErrorParams, ScopedStorageFailureContextParams,
    SingleStorageUnconsumedInputParams, StorageDisposition, StorageError,
    StorageFailedOperationForm, StorageFailureContext, StorageFailureScope,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
    StorageZeroRecoveryRefusalDetail, ZeroRecoveryRefusalStorageErrorParams,
    build_checkpoint_ticket_single_use_input, build_deployment_id_single_use_input,
};
use crate::port::{
    IStoragePort, StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayloadOverrides,
    StoragePortParamsOverrides, StorageTransactionInvocationInputsConstructorParamsOverrides,
    build_storage_payload, build_storage_port_params, build_storage_transaction_invocation_inputs,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePortConstructorParamsOverrides, StorageSubstituteMemberError,
    StorageSubstituteServiceState, build_in_memory_storage_port,
};

/// Covers: XA-03@v3, BRANCH-INVOKE-IDEMPOTENCY-KEY-PAYLOAD-MISMATCH@v3, BRANCH-INVOKE-ALREADY-CLAIMED-SINGLE-USE-OUTPUT@v3, BRANCH-INVOKE-SETTLED-REPLAY-FAILURE@v3
/// Contract: invoke refuses divergent InputFingerprint key reuse with KeyPayloadMismatch and single-use recovery, refuses ClaimedSingleUseOutputKey with AlreadyClaimedSingleUseOutput, and replays SeededReplayedFailureKey with data-only ReplayedFailure.
/// Arrange: ClaimedSingleUseOutputKey and SeededReplayedFailureKey InMemoryStoragePort instances sharing Jobs AtomicWrite stage metadata plus a divergent InputFingerprint.
/// Act: poll port.invoke with divergent fingerprint (carrying SingleUseDeploymentId), matching fingerprint on ClaimedSingleUseOutputKey, and matching fingerprint on SeededReplayedFailureKey.
/// Assert: divergent call returns KeyPayloadMismatch recovering the SingleUseDeploymentId, claimed call returns AlreadyClaimedSingleUseOutput with empty recovery, and replayed-failure call returns ReplayedFailure carrying the exact data-only SettlementOutcomeEnvelope.
#[test]
fn invoke_idempotency_key_payload_mismatch_already_claimed_and_settled_replay_failure() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let write_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let op_form = StorageFailedOperationForm::Transaction(write_form);
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xEE_u8; 64]),
        })),
    });
    let claimed_port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::ClaimedSingleUseOutputKey {
                claimed_key: stage_key,
                input_fingerprint: fp_a,
                operation_form: op_form,
                authoritative_fencing_token: None,
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        });
    let replay_fail_port =
        build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            initial_state: Some(StorageSubstituteServiceState::SeededReplayedFailureKey {
                settled_key: stage_key,
                input_fingerprint: fp_a,
                operation_form: op_form,
                record_version: SettlementOutcomeRecordVersion::V1,
                authoritative_fencing_token: FencingToken::initial(),
                observed_fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            }),
            ..InMemoryStoragePortConstructorParamsOverrides::default()
        });
    let params = build_storage_port_params(StoragePortParamsOverrides::default());
    let req_a = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: stage_key,
                        input_fingerprint: fp_a,
                    }),
                    operations: None,
                },
            )),
        },
    );
    let req_b = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: Some(StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: stage_key,
                        input_fingerprint: fp_b,
                    }),
                    operations: None,
                },
            )),
        },
    );

    // Act
    let mismatch_err = poll_ready(claimed_port.invoke(
        params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp_b)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(req_b),
                        attached_single_use_inputs: Some(vec![
                            build_deployment_id_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("divergent fingerprint under existing StageIdempotencyKey must fail");
    let claimed_err = poll_ready(claimed_port.invoke(
        params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp_a)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(req_a.clone()),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect_err("claimed single-use output record must refuse duplicate claim");
    let replay_err = poll_ready(replay_fail_port.invoke(
        params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(stage_key),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp_a)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(req_a),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect_err("seeded observed-failure record must return ReplayedFailure");

    // Assert
    let context = Some(StorageFailureContext::from_scope(
        ScopedStorageFailureContextParams {
            scope: StorageFailureScope::Transaction(write_form),
            stage_idempotency_key: Some(stage_key),
            fencing_token: None,
        },
    ));
    let expected_mismatch =
        StorageError::from_pre_custody_refusal(PreCustodyRefusalStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            detail: StorageRecoverableRefusalDetail::KeyPayloadMismatch,
            context: context.clone(),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                SingleStorageUnconsumedInputParams {
                    input: build_deployment_id_single_use_input(Default::default()),
                },
            ),
        });
    let expected_claimed =
        StorageError::from_zero_recovery_refusal(ZeroRecoveryRefusalStorageErrorParams {
            disposition: StorageDisposition::ValueRefusal,
            detail: StorageZeroRecoveryRefusalDetail::AlreadyClaimedSingleUseOutput,
            context: context.clone(),
        });
    let expected_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(stage_key.issued_at_unix_millis()),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides {
                        fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
                        observed_at_unix_millis: Some(stage_key.issued_at_unix_millis()),
                        observed_fact_bytes: Some(Vec::new()),
                    },
                ),
            )),
        });
    let expected_replay =
        StorageError::from_zero_recovery_refusal(ZeroRecoveryRefusalStorageErrorParams {
            disposition: StorageDisposition::ValueRefusal,
            detail: StorageZeroRecoveryRefusalDetail::ReplayedFailure {
                outcome: expected_outcome,
            },
            context,
        });
    assert_eq!(mismatch_err, expected_mismatch);
    assert_eq!(
        mismatch_err.into_unconsumed_single_use_inputs(),
        vec![build_deployment_id_single_use_input(Default::default())]
    );
    assert_eq!(claimed_err, expected_claimed);
    assert!(claimed_err.into_unconsumed_single_use_inputs().is_empty());
    assert_eq!(replay_err, expected_replay);
    assert!(replay_err.into_unconsumed_single_use_inputs().is_empty());
} // invoke_idempotency_key_payload_mismatch_already_claimed_and_settled_replay_failure

/// Covers: XA-03@v3, BRANCH-INVOKE-UNKNOWN-RESUME-BY-KEY-OR-SUPERSEDED-FENCING-TOKEN@v3, BRANCH-INVOKE-BUDGET-DOMAIN-QUOTA-REFUSED@v3
/// Contract: invoke refuses uncustodied ResumeByKey keys with UnknownResumeIdempotencyKey, refuses stale FencingTokens <= authoritative_floor with SupersededFencingToken, and refuses mutations on an exhausted StorageBudgetDomain while keeping other budget domains operational.
/// Arrange: BudgetDomainQuotaExhausted(PlaintextCas, initial_fencing_floor = Some(3)) InMemoryStoragePort, an absent ResumeByKey call, a LeaseFencedAtomicWrite Jobs call with stale token 2, a CasIndex AtomicWrite call, and an unfenced Jobs AtomicWrite call.
/// Act: poll port.invoke across all four calls.
/// Assert: absent ResumeByKey returns UnknownResumeIdempotencyKey, stale token 2 returns SupersededFencingToken recovering its single-use input, CasIndex write returns BudgetQuotaExhausted(PlaintextCas) recovering its single-use input, and Jobs write (TransactionalMetadata domain) commits with Ok(StorageOutput::Transaction).
#[test]
fn invoke_unknown_resume_by_key_superseded_fencing_token_and_budget_domain_quota_refused() {
    // Arrange
    let floor_3 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(3) });
    let stale_2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let port = build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
        initial_state: Some(StorageSubstituteServiceState::BudgetDomainQuotaExhausted {
            exhausted_domain: StorageBudgetDomain::PlaintextCas,
            initial_fencing_floor: Some(floor_3),
        }),
        ..InMemoryStoragePortConstructorParamsOverrides::default()
    });
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let jobs_write = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let jobs_fenced = StorageTransactionForm::LeaseFencedAtomicWrite {
        table_schema: jobs_schema,
    };
    let cas_write = StorageTransactionForm::AtomicWrite {
        table_schema: cas_schema,
    };
    let key_resume =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let key_stale = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_000_010),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let key_cas = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_000_020),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let key_jobs_ok = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_000_030),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let fp = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let jobs_params = build_storage_port_params(StoragePortParamsOverrides::default());
    let jobs_fenced_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: jobs_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: true,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });
    let cas_params = build_storage_port_params(StoragePortParamsOverrides {
        plan_params: Some(build_storage_plan_params(
            StoragePlanParamsConstructorParamsOverrides {
                operation_plan: Some(StorageStageOperationPlan::Transaction {
                    expected_table_schema: cas_schema,
                    required_mode: StorageTransactionMode::ReadWriteAtomic,
                    requires_fencing_token: false,
                    max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
                }),
            },
        )),
    });

    // Act
    let unknown_resume_err = poll_ready(port.invoke(
        jobs_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_resume),
            fencing_token: Some(None),
            input_fingerprint: Some(None),
            envelope: Some(StorageInvocationEnvelope::ResumeByKey),
        }),
    ))
    .expect_err("absent ResumeByKey key must return UnknownResumeIdempotencyKey");
    let stale_err = poll_ready(port.invoke(
        jobs_fenced_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_stale),
            fencing_token: Some(Some(stale_2)),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(jobs_fenced),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(StorageTransactionFencingView::LeaseFenced {
                                            idempotency_key: key_stale,
                                            fencing_token: stale_2,
                                            input_fingerprint: fp,
                                        }),
                                        operations: None,
                                    },
                                )),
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
    .expect_err("stale fencing token 2 <= floor 3 must fail");
    let cas_seed_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(cas_write),
            view: None,
        },
    );
    let cas_ops = cas_seed_req
        .decode_receipt(DecodeStorageTransactionRequestParams {
            accepted_form: cas_write,
        })
        .expect("cas seed decode")
        .view
        .operations;
    let quota_err = poll_ready(port.invoke(
        cas_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_cas),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(cas_write),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(
                                            StorageTransactionFencingView::StageIdempotent {
                                                idempotency_key: key_cas,
                                                input_fingerprint: fp,
                                            },
                                        ),
                                        operations: Some(cas_ops),
                                    },
                                )),
                            },
                        )),
                        attached_single_use_inputs: Some(vec![
                            build_deployment_id_single_use_input(Default::default()),
                        ]),
                    },
                ),
            ))),
        }),
    ))
    .expect_err("PlaintextCas mutation on exhausted PlaintextCas domain must fail");
    let jobs_ok = poll_ready(port.invoke(
        jobs_params,
        build_storage_payload(StoragePayloadOverrides {
            idempotency_key: Some(key_jobs_ok),
            fencing_token: Some(None),
            input_fingerprint: Some(Some(fp)),
            envelope: Some(StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                build_storage_transaction_invocation_inputs(
                    StorageTransactionInvocationInputsConstructorParamsOverrides {
                        request: Some(build_storage_transaction_request_product(
                            StorageTransactionRequestConstructorParamsOverrides {
                                form: Some(jobs_write),
                                view: Some(build_storage_transaction_request_view(
                                    StorageTransactionRequestViewOverrides {
                                        fencing: Some(
                                            StorageTransactionFencingView::StageIdempotent {
                                                idempotency_key: key_jobs_ok,
                                                input_fingerprint: fp,
                                            },
                                        ),
                                        operations: None,
                                    },
                                )),
                            },
                        )),
                        attached_single_use_inputs: None,
                    },
                ),
            ))),
        }),
    ))
    .expect("TransactionalMetadata write must remain operational while PlaintextCas is exhausted");

    // Assert
    let expected_unknown_member = StorageSubstituteMemberError::UnknownResumeIdempotencyKey {
        operation_form: StorageFailedOperationForm::Transaction(jobs_write),
    };
    let expected_unknown_outer =
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_unknown_member.clone()),
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(jobs_write),
                    stage_idempotency_key: Some(key_resume),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                EmptyStorageUnconsumedInputsParams,
            ),
        });
    let expected_stale_member = StorageSubstituteMemberError::SupersededFencingToken {
        presented: stale_2,
        authoritative_floor: floor_3,
    };
    let expected_stale_outer =
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_stale_member.clone()),
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(jobs_fenced),
                    stage_idempotency_key: Some(key_stale),
                    fencing_token: Some(stale_2),
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                SingleStorageUnconsumedInputParams {
                    input: build_checkpoint_ticket_single_use_input(Default::default()),
                },
            ),
        });
    let expected_quota_member = StorageSubstituteMemberError::BudgetQuotaExhausted {
        budget_domain: StorageBudgetDomain::PlaintextCas,
    };
    let expected_quota_outer =
        StorageError::from_pre_custody_member(PreCustodyMemberStorageErrorParams {
            disposition: StoragePreCustodyDisposition::ValueRefusal,
            member_id: StorageIdentifier::Redb,
            source: Box::new(expected_quota_member.clone()),
            context: Some(StorageFailureContext::from_scope(
                ScopedStorageFailureContextParams {
                    scope: StorageFailureScope::Transaction(cas_write),
                    stage_idempotency_key: Some(key_cas),
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_inputs: StorageUnconsumedInputs::from_single_input(
                SingleStorageUnconsumedInputParams {
                    input: build_deployment_id_single_use_input(Default::default()),
                },
            ),
        });
    assert_eq!(unknown_resume_err, expected_unknown_outer);
    assert_eq!(
        unknown_resume_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_unknown_member)
    );
    assert!(
        unknown_resume_err
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
    assert_eq!(stale_err, expected_stale_outer);
    assert_eq!(
        stale_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_stale_member)
    );
    assert_eq!(
        stale_err.into_unconsumed_single_use_inputs(),
        vec![build_checkpoint_ticket_single_use_input(Default::default())]
    );
    assert_eq!(quota_err, expected_quota_outer);
    assert_eq!(
        quota_err.downcast_member_source::<StorageSubstituteMemberError>(),
        Some(&expected_quota_member)
    );
    assert_eq!(
        quota_err.into_unconsumed_single_use_inputs(),
        vec![build_deployment_id_single_use_input(Default::default())]
    );
    assert!(matches!(jobs_ok, StorageOutput::Transaction(_)));
} // invoke_unknown_resume_by_key_superseded_fencing_token_and_budget_domain_quota_refused
