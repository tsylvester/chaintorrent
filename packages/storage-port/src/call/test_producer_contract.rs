//! Unit tests proving [`StorageProducerContractCheck`] and [`StorageConsumerContractCheck`] canonical spellings,
//! secret-free contract error formatting, and [`super::run_storage_producer_contract`] validation, violation shrinking
//! and regression replay, and full plus holder-scoped success across `XA-03@v4`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use crate::declaration::{
    StorageCheckpointForm, StorageCrossSlotRelation, StorageDeclarationConstructorParamsOverrides,
    StorageIdentifier, StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm,
    StorageTransactionForm, build_storage_declaration,
};

use super::test_support_port::poll_ready;
use super::test_support_port::{ContractTestStoragePort, HarnessFaultMode};
use super::{
    MAX_CONTRACT_CASES_PER_FORM, SharedStoragePort, StorageCallDepsConstructorParamsOverrides,
    StorageConsumerContractCheck, StorageConsumerContractError,
    StorageConsumerContractErrorOverrides, StorageConsumerContractRegressionCaseOverrides,
    StorageConsumerContractSubject, StorageProducerContractCheck,
    StorageProducerContractDepsOverrides, StorageProducerContractError,
    StorageProducerContractErrorOverrides, StorageProducerContractParamsOverrides,
    StorageProducerContractPayloadOverrides, StorageProducerContractRegressionCaseOverrides,
    StorageProducerContractSubject, StorageRegisteredMemberOverrides, build_storage_call_deps,
    build_storage_consumer_contract_error, build_storage_consumer_contract_regression_case,
    build_storage_producer_contract_deps, build_storage_producer_contract_error,
    build_storage_producer_contract_params, build_storage_producer_contract_payload,
    build_storage_producer_contract_regression_case, build_storage_registered_member,
    run_storage_producer_contract,
};

/// Covers: XA-03@v4, BRANCH-CONTRACT-CHECK-IDENTIFIER-SPELLING-AND-ERROR-DISPLAY
/// Contract: every closed variant of StorageProducerContractCheck and StorageConsumerContractCheck maps to its distinct canonical snake-case spelling, and StorageProducerContractError and StorageConsumerContractError format secret-free Display text with None Error::source.
/// Arrange: StorageProducerContractCheck::ALL, StorageConsumerContractCheck::ALL, and all three variants of StorageProducerContractError and StorageConsumerContractError.
/// Act:     project name() across both ALL slices, format each error variant via Display, and query std::error::Error::source.
/// Assert:  all 3 producer check names and all 4 consumer check names match their canonical snake-case spellings with zero duplicates, Display outputs include canonical check, member, and form-descriptor names, and Error::source returns None on every variant.
#[test]
fn contract_check_spellings_and_error_display_and_source_are_secret_free() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let cp_form = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let producer_errors = [
        build_storage_producer_contract_error(StorageProducerContractErrorOverrides {
            error: Some(StorageProducerContractError::InvalidCasesPerForm {
                cases_per_form: 0,
                max_cases_per_form: MAX_CONTRACT_CASES_PER_FORM,
            }),
        }),
        build_storage_producer_contract_error(StorageProducerContractErrorOverrides {
            error: Some(StorageProducerContractError::UnselectedMember {
                identifier: StorageIdentifier::Redb,
            }),
        }),
        build_storage_producer_contract_error(StorageProducerContractErrorOverrides {
            error: Some(StorageProducerContractError::ContractViolation {
                check: StorageProducerContractCheck::AcceptedTransactionForm,
                subject: StorageProducerContractSubject::Transaction(tx_form),
                detail: String::from("response receipt failed decode_receipt"),
                minimized_regression_case: build_storage_producer_contract_regression_case(
                    StorageProducerContractRegressionCaseOverrides {
                        check: Some(StorageProducerContractCheck::AcceptedTransactionForm),
                        subject: Some(StorageProducerContractSubject::Transaction(tx_form)),
                        sample_seed: Some(7),
                        case_index: Some(0),
                    },
                ),
            }),
        }),
        build_storage_producer_contract_error(StorageProducerContractErrorOverrides {
            error: Some(StorageProducerContractError::ContractViolation {
                check: StorageProducerContractCheck::AcceptedCheckpointForm,
                subject: StorageProducerContractSubject::Checkpoint(cp_form),
                detail: String::from("checkpoint response form disagreed"),
                minimized_regression_case: build_storage_producer_contract_regression_case(
                    StorageProducerContractRegressionCaseOverrides {
                        check: Some(StorageProducerContractCheck::AcceptedCheckpointForm),
                        subject: Some(StorageProducerContractSubject::Checkpoint(cp_form)),
                        sample_seed: Some(9),
                        case_index: Some(0),
                    },
                ),
            }),
        }),
    ];
    let consumer_errors = [
        build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
            error: Some(StorageConsumerContractError::InvalidCasesPerForm {
                cases_per_form: 65,
                max_cases_per_form: MAX_CONTRACT_CASES_PER_FORM,
            }),
        }),
        build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
            error: Some(StorageConsumerContractError::UnselectedMember {
                identifier: StorageIdentifier::Redb,
            }),
        }),
        build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
            error: Some(StorageConsumerContractError::ContractViolation {
                check: StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused,
                subject: StorageConsumerContractSubject::TableSchema(jobs_schema),
                detail: String::from("unaccepted table schema was accepted"),
                minimized_regression_case: build_storage_consumer_contract_regression_case(
                    StorageConsumerContractRegressionCaseOverrides {
                        check: Some(
                            StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused,
                        ),
                        subject: Some(StorageConsumerContractSubject::TableSchema(jobs_schema)),
                        sample_seed: Some(3),
                        case_index: Some(0),
                    },
                ),
            }),
        }),
        build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
            error: Some(StorageConsumerContractError::ContractViolation {
                check: StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
                subject: StorageConsumerContractSubject::Checkpoint(cp_form),
                detail: String::from("malformed checkpoint accepted"),
                minimized_regression_case: build_storage_consumer_contract_regression_case(
                    StorageConsumerContractRegressionCaseOverrides {
                        check: Some(
                            StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
                        ),
                        subject: Some(StorageConsumerContractSubject::Checkpoint(cp_form)),
                        sample_seed: Some(5),
                        case_index: Some(0),
                    },
                ),
            }),
        }),
    ];

    // Act
    let producer_names: Vec<&'static str> = StorageProducerContractCheck::ALL
        .into_iter()
        .map(StorageProducerContractCheck::name)
        .collect();
    let consumer_names: Vec<&'static str> = StorageConsumerContractCheck::ALL
        .into_iter()
        .map(StorageConsumerContractCheck::name)
        .collect();

    // Assert
    assert_eq!(
        producer_names,
        vec![
            "accepted_transaction_form",
            "accepted_checkpoint_form",
            "deterministic_idempotent_replay",
        ]
    );
    assert_eq!(
        consumer_names,
        vec![
            "accepted_forms_and_multi_input_combinations_succeed",
            "unaccepted_closed_form_variants_refused",
            "declared_bounds_admitted_and_out_of_bounds_refused",
            "malformed_encodings_refused_with_single_use_recovery",
        ]
    );
    for err in &producer_errors {
        let text = err.to_string();
        assert!(!text.is_empty());
        assert!(err.source().is_none());
    }
    assert!(
        producer_errors[1]
            .to_string()
            .contains(StorageIdentifier::Redb.name())
    );
    assert!(
        producer_errors[2]
            .to_string()
            .contains(StorageProducerContractCheck::AcceptedTransactionForm.name())
    );
    assert!(producer_errors[2].to_string().contains(tx_form.name()));
    assert!(
        producer_errors[3]
            .to_string()
            .contains(StorageProducerContractCheck::AcceptedCheckpointForm.name())
    );
    assert!(producer_errors[3].to_string().contains(cp_form.name()));
    for err in &consumer_errors {
        let text = err.to_string();
        assert!(!text.is_empty());
        assert!(err.source().is_none());
    }
    assert!(
        consumer_errors[1]
            .to_string()
            .contains(StorageIdentifier::Redb.name())
    );
    assert!(
        consumer_errors[2]
            .to_string()
            .contains(StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused.name())
    );
    assert!(consumer_errors[2].to_string().contains(jobs_schema.name()));
    assert!(consumer_errors[3].to_string().contains(
        StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery.name()
    ));
    assert!(consumer_errors[3].to_string().contains(cp_form.name()));
} // contract_check_spellings_and_error_display_and_source_are_secret_free

/// Covers: XA-03@v4, BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-UNSELECTED-MEMBER
/// Contract: run_storage_producer_contract checks cases_per_form bounds (1..=64) ahead of member lookup and refuses 0, > MAX_CONTRACT_CASES_PER_FORM, and unregistered StorageIdentifier inputs.
/// Arrange: empty StorageProducerContractDeps paired with cases_per_form == 0, cases_per_form == MAX_CONTRACT_CASES_PER_FORM + 1, and valid cases_per_form == 1 against an unregistered Redb identifier.
/// Act:     invoke run_storage_producer_contract on all three invalid parameter configurations.
/// Assert:  zero and oversized cases_per_form return InvalidCasesPerForm ahead of member lookup, and valid cases_per_form against empty deps returns UnselectedMember { Redb }.
#[test]
fn run_storage_producer_contract_refuses_out_of_bounds_cases_and_unselected_member() {
    // Arrange
    let empty_deps =
        build_storage_producer_contract_deps(StorageProducerContractDepsOverrides::default());
    let zero_params =
        build_storage_producer_contract_params(StorageProducerContractParamsOverrides {
            cases_per_form: Some(0),
            ..StorageProducerContractParamsOverrides::default()
        });
    let over_params =
        build_storage_producer_contract_params(StorageProducerContractParamsOverrides {
            cases_per_form: Some(MAX_CONTRACT_CASES_PER_FORM + 1),
            ..StorageProducerContractParamsOverrides::default()
        });
    let unselected_params =
        build_storage_producer_contract_params(StorageProducerContractParamsOverrides {
            cases_per_form: Some(1),
            ..StorageProducerContractParamsOverrides::default()
        });

    // Act
    let zero_res = poll_ready(run_storage_producer_contract(
        &empty_deps,
        zero_params,
        build_storage_producer_contract_payload(StorageProducerContractPayloadOverrides::default()),
    ));
    let over_res = poll_ready(run_storage_producer_contract(
        &empty_deps,
        over_params,
        build_storage_producer_contract_payload(StorageProducerContractPayloadOverrides::default()),
    ));
    let unselected_res = poll_ready(run_storage_producer_contract(
        &empty_deps,
        unselected_params,
        build_storage_producer_contract_payload(StorageProducerContractPayloadOverrides::default()),
    ));

    // Assert
    assert_eq!(
        zero_res,
        Err(StorageProducerContractError::InvalidCasesPerForm {
            cases_per_form: 0,
            max_cases_per_form: MAX_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        over_res,
        Err(StorageProducerContractError::InvalidCasesPerForm {
            cases_per_form: MAX_CONTRACT_CASES_PER_FORM + 1,
            max_cases_per_form: MAX_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        unselected_res,
        Err(StorageProducerContractError::UnselectedMember {
            identifier: StorageIdentifier::Redb,
        })
    );
} // run_storage_producer_contract_refuses_out_of_bounds_cases_and_unselected_member

/// Covers: XA-03@v4, BRANCH-PRODUCER-CONTRACT-VIOLATION
/// Contract: when a storage member emits a cross-domain output, mismatched result form, or non-deterministic idempotent replay, run_storage_producer_contract shrinks the failing sample to a minimized_regression_case that reproduces the violation when replayed in payload.regression_cases.
/// Arrange: three JobStore-scoped ContractTestStoragePort instances injected with EmitCrossDomainTransactionOutput, EmitMismatchedCheckpointResultForm, and CorruptIdempotentReplay faults.
/// Act:     execute run_storage_producer_contract against each faulty member, then replay the returned minimized_regression_case via payload.regression_cases.
/// Assert:  each run fails with the whole expected StorageProducerContractError::ContractViolation across AcceptedTransactionForm, AcceptedCheckpointForm, and DeterministicIdempotentReplay, and replaying minimized_regression_case reproduces the identical whole StorageProducerContractError.
#[test]
fn run_storage_producer_contract_detects_shrinks_and_replays_violations_across_checks() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let cp_form = StorageCheckpointForm::CreateCheckpoint {
        store_root: StorageRootIdentifier::JobStore,
        schema_version: StorageSchemaVersion::V1,
    };
    let scoped_decl = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([tx_form])),
        accepted_checkpoint_forms: Some(BTreeSet::from([cp_form])),
        cross_slot_relations: Some(StorageCrossSlotRelation::ALL.into_iter().collect()),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let cross_domain_reg = build_storage_producer_contract_regression_case(
        StorageProducerContractRegressionCaseOverrides {
            check: Some(StorageProducerContractCheck::AcceptedTransactionForm),
            subject: Some(StorageProducerContractSubject::Transaction(tx_form)),
            sample_seed: Some(0x839F_EACC_1FCE_478E_u64),
            case_index: Some(0),
        },
    );
    let mismatched_cp_reg = build_storage_producer_contract_regression_case(
        StorageProducerContractRegressionCaseOverrides {
            check: Some(StorageProducerContractCheck::AcceptedCheckpointForm),
            subject: Some(StorageProducerContractSubject::Checkpoint(cp_form)),
            sample_seed: Some(0xBAA0_FEF4_5CE8_6D54_u64),
            case_index: Some(0),
        },
    );
    let corrupt_replay_reg = build_storage_producer_contract_regression_case(
        StorageProducerContractRegressionCaseOverrides {
            check: Some(StorageProducerContractCheck::DeterministicIdempotentReplay),
            subject: Some(StorageProducerContractSubject::Transaction(tx_form)),
            sample_seed: Some(0x0250_79A6_5998_1300_u64),
            case_index: Some(0),
        },
    );
    let fault_cases = [
        (
            "BRANCH-PRODUCER-CONTRACT-VIOLATION: cross_domain_transaction_output",
            HarnessFaultMode::EmitCrossDomainTransactionOutput,
            cross_domain_reg,
            build_storage_producer_contract_error(StorageProducerContractErrorOverrides {
                error: Some(StorageProducerContractError::ContractViolation {
                    check: StorageProducerContractCheck::AcceptedTransactionForm,
                    subject: StorageProducerContractSubject::Transaction(tx_form),
                    detail: String::from(
                        "transaction form `atomic_write_jobs_v1` emitted cross-domain Checkpoint output",
                    ),
                    minimized_regression_case: cross_domain_reg,
                }),
            }),
        ),
        (
            "BRANCH-PRODUCER-CONTRACT-VIOLATION: mismatched_checkpoint_result_form",
            HarnessFaultMode::EmitMismatchedCheckpointResultForm,
            mismatched_cp_reg,
            build_storage_producer_contract_error(StorageProducerContractErrorOverrides {
                error: Some(StorageProducerContractError::ContractViolation {
                    check: StorageProducerContractCheck::AcceptedCheckpointForm,
                    subject: StorageProducerContractSubject::Checkpoint(cp_form),
                    detail: String::from(
                        "checkpoint response form `checkpoint_snapshot_receipt_configuration_v1` disagreed with computed `checkpoint_snapshot_receipt_job_store_v1`",
                    ),
                    minimized_regression_case: mismatched_cp_reg,
                }),
            }),
        ),
        (
            "BRANCH-PRODUCER-CONTRACT-VIOLATION: corrupt_idempotent_replay",
            HarnessFaultMode::CorruptIdempotentReplay,
            corrupt_replay_reg,
            build_storage_producer_contract_error(StorageProducerContractErrorOverrides {
                error: Some(StorageProducerContractError::ContractViolation {
                    check: StorageProducerContractCheck::DeterministicIdempotentReplay,
                    subject: StorageProducerContractSubject::Transaction(tx_form),
                    detail: String::from(
                        "Fresh idempotent transaction replay diverged from initial StorageOutput",
                    ),
                    minimized_regression_case: corrupt_replay_reg,
                }),
            }),
        ),
    ];

    // Act & Assert
    for (case_name, fault_mode, expected_reg, expected_error) in fault_cases {
        let port: SharedStoragePort = Arc::new(ContractTestStoragePort::new(
            scoped_decl.clone(),
            fault_mode,
        ));
        let deps = build_storage_producer_contract_deps(StorageProducerContractDepsOverrides {
            call_deps: Some(build_storage_call_deps(
                StorageCallDepsConstructorParamsOverrides {
                    members: Some(vec![build_storage_registered_member(
                        port,
                        StorageRegisteredMemberOverrides {
                            declaration: Some(scoped_decl.clone()),
                        },
                    )]),
                },
            )),
        });
        let params =
            build_storage_producer_contract_params(StorageProducerContractParamsOverrides {
                cases_per_form: Some(2),
                ..StorageProducerContractParamsOverrides::default()
            });

        // Act
        let first_err = poll_ready(run_storage_producer_contract(
            &deps,
            params,
            build_storage_producer_contract_payload(
                StorageProducerContractPayloadOverrides::default(),
            ),
        ))
        .expect_err(case_name);

        // Assert
        assert_eq!(first_err, expected_error, "{case_name}");

        let replay_port: SharedStoragePort = Arc::new(ContractTestStoragePort::new(
            scoped_decl.clone(),
            fault_mode,
        ));
        let replay_deps =
            build_storage_producer_contract_deps(StorageProducerContractDepsOverrides {
                call_deps: Some(build_storage_call_deps(
                    StorageCallDepsConstructorParamsOverrides {
                        members: Some(vec![build_storage_registered_member(
                            replay_port,
                            StorageRegisteredMemberOverrides {
                                declaration: Some(scoped_decl.clone()),
                            },
                        )]),
                    },
                )),
            });
        let replay_err = poll_ready(run_storage_producer_contract(
            &replay_deps,
            params,
            build_storage_producer_contract_payload(StorageProducerContractPayloadOverrides {
                regression_cases: Some(vec![expected_reg]),
            }),
        ))
        .expect_err(case_name);
        assert_eq!(replay_err, expected_error, "{case_name}");
    }
} // run_storage_producer_contract_detects_shrinks_and_replays_violations_across_checks

/// Covers: XA-03@v4, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_storage_producer_contract verifies replayed regressions, all accepted transaction and checkpoint forms (including Temporary root and unseeded checkpoint ValueRefusal recovery when mutating prerequisites are omitted), and stageable mutating Fresh and ResumeByKey replays.
/// Arrange: a compliant full 6-root ContractTestStoragePort declaration and a holder-scoped declaration accepting CommitMigration without PrepareMigration, plus a valid persisted regression case.
/// Act:     execute run_storage_producer_contract over both the full declaration (with regression replay) and the holder-scoped declaration.
/// Assert:  both runs return Ok(StorageProducerContractSuccessReturn) with non-zero cases_verified counts covering every accepted form and replay check.
#[test]
fn run_storage_producer_contract_succeeds_across_full_and_holder_scoped_declarations() {
    // Arrange
    let full_decl =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let full_port: SharedStoragePort = Arc::new(ContractTestStoragePort::new(
        full_decl.clone(),
        HarnessFaultMode::None,
    ));
    let full_deps = build_storage_producer_contract_deps(StorageProducerContractDepsOverrides {
        call_deps: Some(build_storage_call_deps(
            StorageCallDepsConstructorParamsOverrides {
                members: Some(vec![build_storage_registered_member(
                    full_port,
                    StorageRegisteredMemberOverrides {
                        declaration: Some(full_decl),
                    },
                )]),
            },
        )),
    });
    let valid_regression = build_storage_producer_contract_regression_case(
        StorageProducerContractRegressionCaseOverrides::default(),
    );

    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let unseeded_commit_decl =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
            scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
            accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
            accepted_transaction_forms: Some(BTreeSet::from([
                StorageTransactionForm::ReadSnapshot {
                    table_schema: jobs_schema,
                },
            ])),
            accepted_checkpoint_forms: Some(BTreeSet::from([
                StorageCheckpointForm::CommitMigration {
                    store_root: StorageRootIdentifier::JobStore,
                    source_version: StorageSchemaVersion::V1,
                    target_version: StorageSchemaVersion::V1,
                },
            ])),
            cross_slot_relations: Some(StorageCrossSlotRelation::ALL.into_iter().collect()),
            ..StorageDeclarationConstructorParamsOverrides::default()
        });
    let scoped_port: SharedStoragePort = Arc::new(ContractTestStoragePort::new(
        unseeded_commit_decl.clone(),
        HarnessFaultMode::None,
    ));
    let scoped_deps = build_storage_producer_contract_deps(StorageProducerContractDepsOverrides {
        call_deps: Some(build_storage_call_deps(
            StorageCallDepsConstructorParamsOverrides {
                members: Some(vec![build_storage_registered_member(
                    scoped_port,
                    StorageRegisteredMemberOverrides {
                        declaration: Some(unseeded_commit_decl),
                    },
                )]),
            },
        )),
    });
    let params = build_storage_producer_contract_params(StorageProducerContractParamsOverrides {
        cases_per_form: Some(1),
        ..StorageProducerContractParamsOverrides::default()
    });

    // Act
    let full_outcome = poll_ready(run_storage_producer_contract(
        &full_deps,
        params,
        build_storage_producer_contract_payload(StorageProducerContractPayloadOverrides {
            regression_cases: Some(vec![valid_regression]),
        }),
    ));
    let scoped_outcome = poll_ready(run_storage_producer_contract(
        &scoped_deps,
        params,
        build_storage_producer_contract_payload(StorageProducerContractPayloadOverrides::default()),
    ));

    // Assert
    let full_ok = full_outcome.expect("compliant full declaration must pass producer contract");
    assert!(full_ok.cases_verified > 51 + 30 + 34);
    let scoped_ok =
        scoped_outcome.expect("holder-scoped unseeded CommitMigration declaration must pass");
    assert_eq!(scoped_ok.cases_verified, 2);
} // run_storage_producer_contract_succeeds_across_full_and_holder_scoped_declarations
