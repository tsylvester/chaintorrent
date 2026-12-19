//! Unit tests proving [`StorageCallDeps`] construction, duplicate-identifier fail-closed refusal, secret-free
//! diagnostics, and closed-set total ordering across `XA-03@v2`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use crate::declaration::{
    StorageCheckpointForm, StorageDeclarationConstructorParamsOverrides, StorageIdentifier,
    StoragePlanParamsConstructorParamsOverrides, StorageRootIdentifier, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionMode, build_storage_declaration, build_storage_plan_params,
};
use crate::error::{
    PreCustodyRefusalStorageErrorParamsOverrides, StorageError,
    build_pre_custody_refusal_storage_error_params,
};
use crate::port::{IStoragePort, StorageCallFuture, StoragePayload, StoragePortParams};

use super::interface_contract::ConsumerExecutionLeg;
use super::test_support_port::HarnessFaultMode;
use super::{
    SharedStoragePort, StorageCallDeps, StorageCallDepsConstructorParamsOverrides,
    StorageCallDepsError, StorageCallDepsErrorOverrides, StorageCallFn, StorageCallParams,
    StorageCallParamsOverrides, StorageConsumerContractCheck, StorageConsumerContractFn,
    StorageConsumerContractParams, StorageConsumerContractParamsOverrides,
    StorageConsumerContractRegressionCase, StorageConsumerContractRegressionCaseOverrides,
    StorageConsumerContractSubject, StorageConsumerContractSubjectOverrides,
    StorageConsumerContractSuccessReturn, StorageConsumerContractSuccessReturnOverrides,
    StorageProducerContractCheck, StorageProducerContractFn, StorageProducerContractParams,
    StorageProducerContractParamsOverrides, StorageProducerContractRegressionCase,
    StorageProducerContractRegressionCaseOverrides, StorageProducerContractSubject,
    StorageProducerContractSubjectOverrides, StorageProducerContractSuccessReturn,
    StorageProducerContractSuccessReturnOverrides, StorageRegisteredMember,
    StorageRegisteredMemberOverrides, build_storage_call_deps_constructor_params,
    build_storage_call_deps_error, build_storage_call_params,
    build_storage_consumer_contract_params, build_storage_consumer_contract_regression_case,
    build_storage_consumer_contract_subject, build_storage_consumer_contract_success_return,
    build_storage_producer_contract_params, build_storage_producer_contract_regression_case,
    build_storage_producer_contract_subject, build_storage_producer_contract_success_return,
    build_storage_registered_member, mock_call_storage, mock_run_storage_consumer_contract,
    mock_run_storage_producer_contract,
};

struct DummyDepsTestPort {
    internal_marker: &'static str,
}

impl IStoragePort for DummyDepsTestPort {
    fn invoke<'a>(
        &'a self,
        _params: StoragePortParams,
        _payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let _ = self.internal_marker;
        Box::pin(async move {
            Err(StorageError::from_pre_custody_refusal(
                build_pre_custody_refusal_storage_error_params(
                    PreCustodyRefusalStorageErrorParamsOverrides::default(),
                ),
            ))
        })
    }
}

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-03@v2, BRANCH-CALL-DEPS-TRY-NEW-DUPLICATE-IDENTIFIER
/// Contract: given two StorageRegisteredMember entries whose declaration.member_id() values collide on the same StorageIdentifier, StorageCallDeps::try_new refuses construction fail-closed with DuplicateMemberIdentifier.
/// Arrange: two StorageRegisteredMember entries both declaring StorageIdentifier::Redb with distinct store-root scopes and port handles.
/// Act:     StorageCallDeps::try_new over the duplicate-identifier member vector.
/// Assert:  returns Err matching the whole expected StorageCallDepsError::DuplicateMemberIdentifier { identifier: StorageIdentifier::Redb }.
#[test]
fn try_new_refuses_duplicate_member_identifier_fail_closed() {
    // Arrange
    assert_send_sync_static::<StorageRegisteredMember>();
    assert_send_sync_static::<StorageCallDeps>();
    assert_send_sync_static::<StorageCallDepsError>();
    assert_send_sync_static::<StorageCallParams>();

    let first_port: SharedStoragePort = Arc::new(DummyDepsTestPort {
        internal_marker: "PORT_PRIVATE_MARKER_A",
    });
    let second_port: SharedStoragePort = Arc::new(DummyDepsTestPort {
        internal_marker: "PORT_PRIVATE_MARKER_B",
    });
    let first_member =
        build_storage_registered_member(first_port, StorageRegisteredMemberOverrides::default());
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let second_member = build_storage_registered_member(
        second_port,
        StorageRegisteredMemberOverrides {
            declaration: Some(build_storage_declaration(
                StorageDeclarationConstructorParamsOverrides {
                    member_id: Some(StorageIdentifier::Redb),
                    scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
                    accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
                    accepted_transaction_forms: Some(BTreeSet::from([
                        StorageTransactionForm::ReadSnapshot {
                            table_schema: jobs_schema,
                        },
                    ])),
                    accepted_checkpoint_forms: Some(BTreeSet::from([
                        StorageCheckpointForm::CreateCheckpoint {
                            store_root: StorageRootIdentifier::JobStore,
                            schema_version: StorageSchemaVersion::V1,
                        },
                    ])),
                    ..StorageDeclarationConstructorParamsOverrides::default()
                },
            )),
        },
    );
    let params =
        build_storage_call_deps_constructor_params(StorageCallDepsConstructorParamsOverrides {
            members: Some(vec![first_member, second_member]),
        });
    let expected_error = build_storage_call_deps_error(StorageCallDepsErrorOverrides {
        identifier: Some(StorageIdentifier::Redb),
    });

    // Act
    let result = StorageCallDeps::try_new(params);

    // Assert
    let err = result.expect_err("duplicate StorageIdentifier must fail closed");
    assert_eq!(err, expected_error);
} // try_new_refuses_duplicate_member_identifier_fail_closed

/// Covers: XA-03@v2, BRANCH-CALL-DEPS-TRY-NEW-VALID-AND-INSPECT
/// Contract: StorageCallDeps::try_new admits empty and distinct StorageIdentifier collaborator vectors and projects member, members, len, and is_empty accurately.
/// Arrange: empty StorageCallDepsConstructorParams and a single-entry StorageCallDepsConstructorParams registering StorageIdentifier::Redb, plus function-mock typed assignments.
/// Act:     construct empty and single-entry StorageCallDeps instances via try_new and query member, members, len, and is_empty.
/// Assert:  empty deps reports is_empty() == true, len() == 0, empty members(), and member(Redb) == None; populated deps reports is_empty() == false, len() == 1, members().contains_key(&Redb), and member(Redb) matching the registered declaration.
#[test]
fn try_new_admits_empty_and_distinct_registries_and_projects_accessors() {
    // Arrange
    let call_mock: StorageCallFn = mock_call_storage;
    let producer_mock: StorageProducerContractFn = mock_run_storage_producer_contract;
    let consumer_mock: StorageConsumerContractFn = mock_run_storage_consumer_contract;
    let _ = (call_mock, producer_mock, consumer_mock);

    let empty_params =
        build_storage_call_deps_constructor_params(StorageCallDepsConstructorParamsOverrides {
            members: Some(Vec::new()),
        });
    let expected_declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let port: SharedStoragePort = Arc::new(DummyDepsTestPort {
        internal_marker: "PORT_PRIVATE_MARKER_SINGLE",
    });
    let member = build_storage_registered_member(
        port,
        StorageRegisteredMemberOverrides {
            declaration: Some(expected_declaration.clone()),
        },
    );
    let populated_params =
        build_storage_call_deps_constructor_params(StorageCallDepsConstructorParamsOverrides {
            members: Some(vec![member]),
        });

    // Act
    let empty_deps =
        StorageCallDeps::try_new(empty_params).expect("empty member registry must succeed");
    let populated_deps =
        StorageCallDeps::try_new(populated_params).expect("distinct member registry must succeed");

    // Assert
    assert!(empty_deps.is_empty());
    assert_eq!(empty_deps.len(), 0);
    assert!(empty_deps.members().is_empty());
    assert!(empty_deps.member(StorageIdentifier::Redb).is_none());

    assert!(!populated_deps.is_empty());
    assert_eq!(populated_deps.len(), 1);
    assert_eq!(populated_deps.members().len(), 1);
    assert!(
        populated_deps
            .members()
            .contains_key(&StorageIdentifier::Redb)
    );
    let resolved = populated_deps
        .member(StorageIdentifier::Redb)
        .expect("registered Redb member must resolve");
    assert_eq!(resolved.declaration, expected_declaration);
} // try_new_admits_empty_and_distinct_registries_and_projects_accessors

/// Covers: XA-03@v2, BRANCH-CALL-DEPS-DIAGNOSTICS-AND-ERROR-SOURCE
/// Contract: StorageRegisteredMember and StorageCallDeps format opaque "<dyn IStoragePort>" Debug text without leaking concrete port internals, and StorageCallDepsError formats canonical identifier Display text with None Error::source.
/// Arrange: StorageRegisteredMember wrapping DummyDepsTestPort carrying private marker "TOP_SECRET_PORT_STATE_991", a populated StorageCallDeps, and StorageCallDepsError::DuplicateMemberIdentifier { Redb }.
/// Act:     format StorageRegisteredMember and StorageCallDeps via Debug, format StorageCallDepsError via Display, and inspect StorageCallDepsError::source.
/// Assert:  Debug outputs contain "<dyn IStoragePort>" and omit "TOP_SECRET_PORT_STATE_991"; StorageCallDepsError Display names "redb" without raw payload bytes and source() is None.
#[test]
fn registered_member_deps_and_error_format_secret_free_diagnostics_with_none_error_source() {
    // Arrange
    let private_marker = "TOP_SECRET_PORT_STATE_991";
    let port: SharedStoragePort = Arc::new(DummyDepsTestPort {
        internal_marker: private_marker,
    });
    let registered =
        build_storage_registered_member(port, StorageRegisteredMemberOverrides::default());
    let deps = StorageCallDeps::try_new(build_storage_call_deps_constructor_params(
        StorageCallDepsConstructorParamsOverrides {
            members: Some(vec![registered.clone()]),
        },
    ))
    .expect("single registered member must construct StorageCallDeps");
    let dup_error = build_storage_call_deps_error(StorageCallDepsErrorOverrides::default());

    // Act
    let member_debug = format!("{registered:?}");
    let deps_debug = format!("{deps:?}");
    let error_display = dup_error.to_string();
    let error_source = dup_error.source();

    // Assert
    assert!(member_debug.contains("<dyn IStoragePort>"));
    assert!(!member_debug.contains(private_marker));
    assert!(deps_debug.contains("<dyn IStoragePort>"));
    assert!(!deps_debug.contains(private_marker));
    assert!(error_display.contains(StorageIdentifier::Redb.name()));
    assert!(error_source.is_none());
} // registered_member_deps_and_error_format_secret_free_diagnostics_with_none_error_source

/// Covers: XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set identifiers and ordered records in storage_port::call order strictly in declaration order under Ord and collect deterministically into BTreeSet.
/// Arrange: StorageProducerContractCheck::ALL, StorageConsumerContractCheck::ALL, and ascending variant and single-field pairs of every ordered closed-set and record type in call.
/// Act:     compare adjacent ALL entries, parameterized closed-set variants, and single-field-differing pairs via Ord and collect into BTreeSet.
/// Assert:  ALL arrays are strictly ascending under Ord with matching BTreeSet cardinality, parameterized closed-set types order by variant then single carried field, and ordered record types order by single differing field in declaration order.
#[test]
fn closed_sets_and_ordered_records_order_strictly_ascending_under_ord() {
    // Arrange
    let producer_checks = StorageProducerContractCheck::ALL;
    let consumer_checks = StorageConsumerContractCheck::ALL;
    let execution_legs = ConsumerExecutionLeg::ALL;
    let fault_modes = HarnessFaultMode::ALL;

    let read_jobs_plan = build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
        operation_plan: Some(StorageStageOperationPlan::Transaction {
            expected_table_schema: StorageTableSchemaForm::Jobs {
                schema_version: StorageSchemaVersion::V1,
            },
            required_mode: StorageTransactionMode::ReadOnlySnapshot,
            requires_fencing_token: false,
            max_batch_operations: 1,
        }),
    });
    let write_jobs_plan = build_storage_plan_params(StoragePlanParamsConstructorParamsOverrides {
        operation_plan: Some(StorageStageOperationPlan::Transaction {
            expected_table_schema: StorageTableSchemaForm::Jobs {
                schema_version: StorageSchemaVersion::V1,
            },
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: false,
            max_batch_operations: 1,
        }),
    });
    let lower_call_params: StorageCallParams =
        build_storage_call_params(StorageCallParamsOverrides {
            identifier: Some(StorageIdentifier::Redb),
            plan_params: Some(read_jobs_plan),
        });
    let upper_call_params: StorageCallParams =
        build_storage_call_params(StorageCallParamsOverrides {
            identifier: Some(StorageIdentifier::Redb),
            plan_params: Some(write_jobs_plan),
        });
    let deps_err = build_storage_call_deps_error(StorageCallDepsErrorOverrides::default());

    let lower_prod_subject: StorageProducerContractSubject =
        build_storage_producer_contract_subject(StorageProducerContractSubjectOverrides {
            subject: Some(StorageProducerContractSubject::Transaction(
                StorageTransactionForm::ReadSnapshot {
                    table_schema: StorageTableSchemaForm::Jobs {
                        schema_version: StorageSchemaVersion::V1,
                    },
                },
            )),
        });
    let higher_prod_tx_subject: StorageProducerContractSubject =
        build_storage_producer_contract_subject(StorageProducerContractSubjectOverrides {
            subject: Some(StorageProducerContractSubject::Transaction(
                StorageTransactionForm::AtomicWrite {
                    table_schema: StorageTableSchemaForm::Jobs {
                        schema_version: StorageSchemaVersion::V1,
                    },
                },
            )),
        });
    let upper_prod_subject: StorageProducerContractSubject =
        build_storage_producer_contract_subject(StorageProducerContractSubjectOverrides {
            subject: Some(StorageProducerContractSubject::Checkpoint(
                StorageCheckpointForm::CreateCheckpoint {
                    store_root: StorageRootIdentifier::JobStore,
                    schema_version: StorageSchemaVersion::V1,
                },
            )),
        });
    let higher_prod_cp_subject: StorageProducerContractSubject =
        build_storage_producer_contract_subject(StorageProducerContractSubjectOverrides {
            subject: Some(StorageProducerContractSubject::Checkpoint(
                StorageCheckpointForm::VerifyCheckpoint {
                    store_root: StorageRootIdentifier::JobStore,
                    schema_version: StorageSchemaVersion::V1,
                },
            )),
        });
    let lower_prod_params: StorageProducerContractParams =
        build_storage_producer_contract_params(StorageProducerContractParamsOverrides {
            seed: Some(1),
            cases_per_form: Some(1),
            ..StorageProducerContractParamsOverrides::default()
        });
    let upper_prod_params: StorageProducerContractParams =
        build_storage_producer_contract_params(StorageProducerContractParamsOverrides {
            seed: Some(2),
            cases_per_form: Some(1),
            ..StorageProducerContractParamsOverrides::default()
        });
    let lower_prod_reg: StorageProducerContractRegressionCase =
        build_storage_producer_contract_regression_case(
            StorageProducerContractRegressionCaseOverrides {
                check: Some(StorageProducerContractCheck::AcceptedTransactionForm),
                subject: Some(lower_prod_subject),
                sample_seed: Some(1),
                case_index: Some(0),
            },
        );
    let upper_prod_reg: StorageProducerContractRegressionCase =
        build_storage_producer_contract_regression_case(
            StorageProducerContractRegressionCaseOverrides {
                check: Some(StorageProducerContractCheck::AcceptedCheckpointForm),
                subject: Some(lower_prod_subject),
                sample_seed: Some(1),
                case_index: Some(0),
            },
        );
    let lower_prod_ok: StorageProducerContractSuccessReturn =
        build_storage_producer_contract_success_return(
            StorageProducerContractSuccessReturnOverrides {
                cases_verified: Some(1),
            },
        );
    let upper_prod_ok: StorageProducerContractSuccessReturn =
        build_storage_producer_contract_success_return(
            StorageProducerContractSuccessReturnOverrides {
                cases_verified: Some(2),
            },
        );

    let lower_cons_subject: StorageConsumerContractSubject =
        build_storage_consumer_contract_subject(StorageConsumerContractSubjectOverrides {
            subject: Some(StorageConsumerContractSubject::TableSchema(
                StorageTableSchemaForm::Jobs {
                    schema_version: StorageSchemaVersion::V1,
                },
            )),
        });
    let higher_cons_schema_subject: StorageConsumerContractSubject =
        build_storage_consumer_contract_subject(StorageConsumerContractSubjectOverrides {
            subject: Some(StorageConsumerContractSubject::TableSchema(
                StorageTableSchemaForm::Resolutions {
                    schema_version: StorageSchemaVersion::V1,
                },
            )),
        });
    let mid_cons_subject: StorageConsumerContractSubject =
        build_storage_consumer_contract_subject(StorageConsumerContractSubjectOverrides {
            subject: Some(StorageConsumerContractSubject::Transaction(
                StorageTransactionForm::ReadSnapshot {
                    table_schema: StorageTableSchemaForm::Jobs {
                        schema_version: StorageSchemaVersion::V1,
                    },
                },
            )),
        });
    let higher_cons_tx_subject: StorageConsumerContractSubject =
        build_storage_consumer_contract_subject(StorageConsumerContractSubjectOverrides {
            subject: Some(StorageConsumerContractSubject::Transaction(
                StorageTransactionForm::AtomicWrite {
                    table_schema: StorageTableSchemaForm::Jobs {
                        schema_version: StorageSchemaVersion::V1,
                    },
                },
            )),
        });
    let upper_cons_subject: StorageConsumerContractSubject =
        build_storage_consumer_contract_subject(StorageConsumerContractSubjectOverrides {
            subject: Some(StorageConsumerContractSubject::Checkpoint(
                StorageCheckpointForm::CreateCheckpoint {
                    store_root: StorageRootIdentifier::JobStore,
                    schema_version: StorageSchemaVersion::V1,
                },
            )),
        });
    let higher_cons_cp_subject: StorageConsumerContractSubject =
        build_storage_consumer_contract_subject(StorageConsumerContractSubjectOverrides {
            subject: Some(StorageConsumerContractSubject::Checkpoint(
                StorageCheckpointForm::VerifyCheckpoint {
                    store_root: StorageRootIdentifier::JobStore,
                    schema_version: StorageSchemaVersion::V1,
                },
            )),
        });
    let lower_cons_params: StorageConsumerContractParams =
        build_storage_consumer_contract_params(StorageConsumerContractParamsOverrides {
            seed: Some(10),
            cases_per_form: Some(1),
            ..StorageConsumerContractParamsOverrides::default()
        });
    let upper_cons_params: StorageConsumerContractParams =
        build_storage_consumer_contract_params(StorageConsumerContractParamsOverrides {
            seed: Some(11),
            cases_per_form: Some(1),
            ..StorageConsumerContractParamsOverrides::default()
        });
    let lower_cons_reg: StorageConsumerContractRegressionCase =
        build_storage_consumer_contract_regression_case(
            StorageConsumerContractRegressionCaseOverrides {
                check: Some(
                    StorageConsumerContractCheck::AcceptedFormsAndMultiInputCombinationsSucceed,
                ),
                subject: Some(lower_cons_subject),
                sample_seed: Some(1),
                case_index: Some(0),
            },
        );
    let upper_cons_reg: StorageConsumerContractRegressionCase =
        build_storage_consumer_contract_regression_case(
            StorageConsumerContractRegressionCaseOverrides {
                check: Some(StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused),
                subject: Some(lower_cons_subject),
                sample_seed: Some(1),
                case_index: Some(0),
            },
        );
    let lower_cons_ok: StorageConsumerContractSuccessReturn =
        build_storage_consumer_contract_success_return(
            StorageConsumerContractSuccessReturnOverrides {
                cases_verified: Some(3),
            },
        );
    let upper_cons_ok: StorageConsumerContractSuccessReturn =
        build_storage_consumer_contract_success_return(
            StorageConsumerContractSuccessReturnOverrides {
                cases_verified: Some(4),
            },
        );

    // Act
    let producer_set: BTreeSet<StorageProducerContractCheck> =
        producer_checks.into_iter().collect();
    let consumer_set: BTreeSet<StorageConsumerContractCheck> =
        consumer_checks.into_iter().collect();
    let leg_set: BTreeSet<ConsumerExecutionLeg> = execution_legs.into_iter().collect();
    let fault_set: BTreeSet<HarnessFaultMode> = fault_modes.into_iter().collect();
    let deps_err_set = BTreeSet::from([deps_err]);

    // Assert
    for pair in producer_checks.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in consumer_checks.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in execution_legs.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in fault_modes.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(producer_set.len(), producer_checks.len());
    assert_eq!(consumer_set.len(), consumer_checks.len());
    assert_eq!(leg_set.len(), execution_legs.len());
    assert_eq!(fault_set.len(), fault_modes.len());
    assert_eq!(deps_err_set.len(), 1);
    assert!(lower_call_params < upper_call_params);
    assert!(lower_prod_subject < upper_prod_subject);
    assert!(lower_prod_subject < higher_prod_tx_subject);
    assert!(upper_prod_subject < higher_prod_cp_subject);
    assert!(lower_prod_params < upper_prod_params);
    assert!(lower_prod_reg < upper_prod_reg);
    assert!(lower_prod_ok < upper_prod_ok);
    assert!(lower_cons_subject < mid_cons_subject);
    assert!(mid_cons_subject < upper_cons_subject);
    assert!(lower_cons_subject < higher_cons_schema_subject);
    assert!(mid_cons_subject < higher_cons_tx_subject);
    assert!(upper_cons_subject < higher_cons_cp_subject);
    assert!(lower_cons_params < upper_cons_params);
    assert!(lower_cons_reg < upper_cons_reg);
    assert!(lower_cons_ok < upper_cons_ok);
} // closed_sets_and_ordered_records_order_strictly_ascending_under_ord
