//! Unit tests proving [`super::run_storage_consumer_contract`] parameter validation, direct-port and family-call
//! violation shrinking and regression replay across all four [`StorageConsumerContractCheck`] variants, and full
//! `SW-05` plus holder-scoped success with single-use move recovery across `XA-03@v4`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    StorageCheckpointForm, StorageCrossSlotRelation, StorageDeclarationConstructorParamsOverrides,
    StorageIdentifier, StorageRootIdentifier, StorageSchemaVersion, StorageTableSchemaForm,
    StorageTransactionForm, build_storage_declaration,
};

use super::test_support_port::poll_ready;
use super::test_support_port::{ContractTestStoragePort, HarnessFaultMode};
use super::{
    MAX_CONTRACT_CASES_PER_FORM, SharedStoragePort, StorageCallDepsConstructorParamsOverrides,
    StorageConsumerContractCheck, StorageConsumerContractDepsOverrides,
    StorageConsumerContractError, StorageConsumerContractErrorOverrides,
    StorageConsumerContractParamsOverrides, StorageConsumerContractPayloadOverrides,
    StorageConsumerContractRegressionCaseOverrides, StorageConsumerContractSubject,
    StorageRegisteredMemberOverrides, build_storage_call_deps,
    build_storage_consumer_contract_deps, build_storage_consumer_contract_error,
    build_storage_consumer_contract_params, build_storage_consumer_contract_payload,
    build_storage_consumer_contract_regression_case, build_storage_registered_member,
    run_storage_consumer_contract,
};

/// Covers: XA-03@v4, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-UNSELECTED-MEMBER
/// Contract: run_storage_consumer_contract checks cases_per_form bounds (1..=64) ahead of member lookup and refuses 0, > MAX_CONTRACT_CASES_PER_FORM, and unregistered StorageIdentifier inputs.
/// Arrange: empty StorageConsumerContractDeps paired with cases_per_form == 0, cases_per_form == MAX_CONTRACT_CASES_PER_FORM + 1, and valid cases_per_form == 1 against an unregistered Redb identifier.
/// Act:     invoke run_storage_consumer_contract on all three invalid parameter configurations.
/// Assert:  zero and oversized cases_per_form return InvalidCasesPerForm ahead of member lookup, and valid cases_per_form against empty deps returns UnselectedMember { Redb }.
#[test]
fn run_storage_consumer_contract_refuses_out_of_bounds_cases_and_unselected_member() {
    // Arrange
    let empty_deps =
        build_storage_consumer_contract_deps(StorageConsumerContractDepsOverrides::default());
    let zero_params =
        build_storage_consumer_contract_params(StorageConsumerContractParamsOverrides {
            cases_per_form: Some(0),
            ..StorageConsumerContractParamsOverrides::default()
        });
    let over_params =
        build_storage_consumer_contract_params(StorageConsumerContractParamsOverrides {
            cases_per_form: Some(MAX_CONTRACT_CASES_PER_FORM + 1),
            ..StorageConsumerContractParamsOverrides::default()
        });
    let unselected_params =
        build_storage_consumer_contract_params(StorageConsumerContractParamsOverrides::default());

    // Act
    let zero_res = poll_ready(run_storage_consumer_contract(
        &empty_deps,
        zero_params,
        build_storage_consumer_contract_payload(StorageConsumerContractPayloadOverrides::default()),
    ));
    let over_res = poll_ready(run_storage_consumer_contract(
        &empty_deps,
        over_params,
        build_storage_consumer_contract_payload(StorageConsumerContractPayloadOverrides::default()),
    ));
    let unselected_res = poll_ready(run_storage_consumer_contract(
        &empty_deps,
        unselected_params,
        build_storage_consumer_contract_payload(StorageConsumerContractPayloadOverrides::default()),
    ));

    // Assert
    assert_eq!(
        zero_res,
        Err(StorageConsumerContractError::InvalidCasesPerForm {
            cases_per_form: 0,
            max_cases_per_form: MAX_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        over_res,
        Err(StorageConsumerContractError::InvalidCasesPerForm {
            cases_per_form: MAX_CONTRACT_CASES_PER_FORM + 1,
            max_cases_per_form: MAX_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        unselected_res,
        Err(StorageConsumerContractError::UnselectedMember {
            identifier: StorageIdentifier::Redb,
        })
    );
} // run_storage_consumer_contract_refuses_out_of_bounds_cases_and_unselected_member

/// Covers: XA-03@v4, BRANCH-CONSUMER-CONTRACT-VIOLATION@v2
/// Contract: when a storage member rejects an accepted form, skips direct-port descriptor acceptance, ignores declared batch bounds, accepts a secret-bearing transaction attachment or non-empty ReadSnapshot attachment, or drops unconsumed single-use inputs on pre-effect refusal, run_storage_consumer_contract shrinks and reports ContractViolation reproducibly on regression replay.
/// Arrange: seven JobStore-scoped ContractTestStoragePort instances injected with RejectAcceptedForm, SkipDirectPortAcceptance, IgnoreBatchCeiling, DropSingleUseOnRefusal, DropSingleUseOnMalformedDecode, AllowSecretBearingAttachment, and AllowReadSnapshotAttachment faults.
/// Act:     execute run_storage_consumer_contract against each faulty member, then replay the returned minimized_regression_case via payload.regression_cases.
/// Assert:  each run fails with the whole expected StorageConsumerContractError::ContractViolation across all four StorageConsumerContractCheck variants (proving direct IStoragePort::invoke is not masked by call_storage), and replaying minimized_regression_case reproduces the identical whole StorageConsumerContractError.
#[test]
fn run_storage_consumer_contract_detects_shrinks_and_replays_violations_across_all_four_checks() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let read_tx_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let unaccepted_ct_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };
    let scoped_decl = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([tx_form])),
        accepted_checkpoint_forms: Some(BTreeSet::from([
            StorageCheckpointForm::CreateCheckpoint {
                store_root: StorageRootIdentifier::JobStore,
                schema_version: StorageSchemaVersion::V1,
            },
        ])),
        max_operations_per_transaction: Some(2),
        cross_slot_relations: Some(StorageCrossSlotRelation::ALL.into_iter().collect()),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let read_only_decl = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([read_tx_form])),
        accepted_checkpoint_forms: Some(BTreeSet::from([
            StorageCheckpointForm::CreateCheckpoint {
                store_root: StorageRootIdentifier::JobStore,
                schema_version: StorageSchemaVersion::V1,
            },
        ])),
        max_operations_per_transaction: Some(2),
        cross_slot_relations: Some(StorageCrossSlotRelation::ALL.into_iter().collect()),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let reject_accepted_reg = build_storage_consumer_contract_regression_case(
        StorageConsumerContractRegressionCaseOverrides {
            check: Some(
                StorageConsumerContractCheck::AcceptedFormsAndMultiInputCombinationsSucceed,
            ),
            subject: Some(StorageConsumerContractSubject::Transaction(tx_form)),
            sample_seed: Some(0xFD12_B50F_40BF_40C8_u64),
            case_index: Some(0),
        },
    );
    let skip_direct_reg = build_storage_consumer_contract_regression_case(
        StorageConsumerContractRegressionCaseOverrides {
            check: Some(StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused),
            subject: Some(StorageConsumerContractSubject::TableSchema(
                unaccepted_ct_schema,
            )),
            sample_seed: Some(0x51A7_C0DE_u64),
            case_index: Some(0),
        },
    );
    let ignore_ceiling_reg = build_storage_consumer_contract_regression_case(
        StorageConsumerContractRegressionCaseOverrides {
            check: Some(StorageConsumerContractCheck::DeclaredBoundsAdmittedAndOutOfBoundsRefused),
            subject: Some(StorageConsumerContractSubject::Transaction(tx_form)),
            sample_seed: Some(0x51A7_C0DE_u64),
            case_index: Some(0),
        },
    );
    let drop_on_malformed_reg = build_storage_consumer_contract_regression_case(
        StorageConsumerContractRegressionCaseOverrides {
            check: Some(
                StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
            ),
            subject: Some(StorageConsumerContractSubject::Transaction(tx_form)),
            sample_seed: Some(0x7BC3_43E9_7A89_0C3A_u64),
            case_index: Some(0),
        },
    );
    let allow_read_snapshot_attachment_reg = build_storage_consumer_contract_regression_case(
        StorageConsumerContractRegressionCaseOverrides {
            check: Some(
                StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
            ),
            subject: Some(StorageConsumerContractSubject::Transaction(read_tx_form)),
            sample_seed: Some(0x99EE_5E7D_3446_DB9F_u64),
            case_index: Some(0),
        },
    );
    let fault_cases = [
        (
            "BRANCH-CONSUMER-CONTRACT-VIOLATION@v2: reject_accepted_form",
            &scoped_decl,
            HarnessFaultMode::RejectAcceptedForm,
            reject_accepted_reg,
            build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
                error: Some(StorageConsumerContractError::ContractViolation {
                    check:
                        StorageConsumerContractCheck::AcceptedFormsAndMultiInputCombinationsSucceed,
                    subject: StorageConsumerContractSubject::Transaction(tx_form),
                    detail: String::from(
                        "leg `direct_port_invoke` rejected accepted tx form `atomic_write_jobs_v1`: storage error (disposition=value_refusal): receipt_form_refusal(expected_slot=transaction_request_slot) [unconsumed_single_use_inputs=[deployment_id(form=deployment_id_bytes64, single_use=unscoped:public:deployment_id:65B), checkpoint_ticket(form=prepare_migration_job_store_v1_to_v1, single_use=unscoped:public:presence_confirmation_nonce:109B), boundary_wrapper(single_use=unscoped:public:signed_intent:32B)]]",
                    ),
                    minimized_regression_case: reject_accepted_reg,
                }),
            }),
        ),
        (
            "BRANCH-CONSUMER-CONTRACT-VIOLATION@v2: skip_direct_port_acceptance",
            &scoped_decl,
            HarnessFaultMode::SkipDirectPortAcceptance,
            skip_direct_reg,
            build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
                error: Some(StorageConsumerContractError::ContractViolation {
                    check: StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused,
                    subject: StorageConsumerContractSubject::TableSchema(unaccepted_ct_schema),
                    detail: String::from(
                        "leg `direct_port_invoke` spuriously accepted `ciphertext_index_v1_ct_merkle_512_4k_v1_bittorrent_v1`",
                    ),
                    minimized_regression_case: skip_direct_reg,
                }),
            }),
        ),
        (
            "BRANCH-CONSUMER-CONTRACT-VIOLATION@v2: ignore_batch_ceiling",
            &scoped_decl,
            HarnessFaultMode::IgnoreBatchCeiling,
            ignore_ceiling_reg,
            build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
                error: Some(StorageConsumerContractError::ContractViolation {
                    check:
                        StorageConsumerContractCheck::DeclaredBoundsAdmittedAndOutOfBoundsRefused,
                    subject: StorageConsumerContractSubject::Transaction(tx_form),
                    detail: String::from(
                        "leg `direct_port_invoke` accepted 2-op batch exceeding max_batch_operations=1 on `atomic_write_jobs_v1`",
                    ),
                    minimized_regression_case: ignore_ceiling_reg,
                }),
            }),
        ),
        (
            "BRANCH-CONSUMER-CONTRACT-VIOLATION@v2: drop_single_use_on_refusal",
            &scoped_decl,
            HarnessFaultMode::DropSingleUseOnRefusal,
            skip_direct_reg,
            build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
                error: Some(StorageConsumerContractError::ContractViolation {
                    check: StorageConsumerContractCheck::UnacceptedClosedFormVariantsRefused,
                    subject: StorageConsumerContractSubject::TableSchema(unaccepted_ct_schema),
                    detail: String::from(
                        "leg `direct_port_invoke` `ciphertext_index_v1_ct_merkle_512_4k_v1_bittorrent_v1` failed single-use move recovery",
                    ),
                    minimized_regression_case: skip_direct_reg,
                }),
            }),
        ),
        (
            "BRANCH-CONSUMER-CONTRACT-VIOLATION@v2: drop_single_use_on_malformed_decode",
            &scoped_decl,
            HarnessFaultMode::DropSingleUseOnMalformedDecode,
            drop_on_malformed_reg,
            build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
                error: Some(StorageConsumerContractError::ContractViolation {
                    check:
                        StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
                    subject: StorageConsumerContractSubject::Transaction(tx_form),
                    detail: String::from(
                        "leg `direct_port_invoke` malformed tx refusal failed ValueRefusal/recovery on `atomic_write_jobs_v1`",
                    ),
                    minimized_regression_case: drop_on_malformed_reg,
                }),
            }),
        ),
        (
            "BRANCH-CONSUMER-CONTRACT-VIOLATION@v2: allow_secret_bearing_attachment",
            &scoped_decl,
            HarnessFaultMode::AllowSecretBearingAttachment,
            drop_on_malformed_reg,
            build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
                error: Some(StorageConsumerContractError::ContractViolation {
                    check:
                        StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
                    subject: StorageConsumerContractSubject::Transaction(tx_form),
                    detail: String::from(
                        "leg `direct_port_invoke` accepted secret-bearing transaction attachment on `atomic_write_jobs_v1`",
                    ),
                    minimized_regression_case: drop_on_malformed_reg,
                }),
            }),
        ),
        (
            "BRANCH-CONSUMER-CONTRACT-VIOLATION@v2: allow_read_snapshot_attachment",
            &read_only_decl,
            HarnessFaultMode::AllowReadSnapshotAttachment,
            allow_read_snapshot_attachment_reg,
            build_storage_consumer_contract_error(StorageConsumerContractErrorOverrides {
                error: Some(StorageConsumerContractError::ContractViolation {
                    check:
                        StorageConsumerContractCheck::MalformedEncodingsRefusedWithSingleUseRecovery,
                    subject: StorageConsumerContractSubject::Transaction(read_tx_form),
                    detail: String::from(
                        "leg `direct_port_invoke` accepted non-empty attached_single_use_inputs on ReadSnapshot `read_snapshot_jobs_v1`",
                    ),
                    minimized_regression_case: allow_read_snapshot_attachment_reg,
                }),
            }),
        ),
    ];

    // Act & Assert
    for (case_name, case_decl, fault_mode, expected_reg, expected_error) in fault_cases {
        let port: SharedStoragePort =
            Arc::new(ContractTestStoragePort::new(case_decl.clone(), fault_mode));
        let deps = build_storage_consumer_contract_deps(StorageConsumerContractDepsOverrides {
            call_deps: Some(build_storage_call_deps(
                StorageCallDepsConstructorParamsOverrides {
                    members: Some(vec![build_storage_registered_member(
                        port,
                        StorageRegisteredMemberOverrides {
                            declaration: Some(case_decl.clone()),
                        },
                    )]),
                },
            )),
        });
        let params =
            build_storage_consumer_contract_params(StorageConsumerContractParamsOverrides {
                cases_per_form: Some(1),
                ..StorageConsumerContractParamsOverrides::default()
            });

        // Act
        let first_err = poll_ready(run_storage_consumer_contract(
            &deps,
            params,
            build_storage_consumer_contract_payload(
                StorageConsumerContractPayloadOverrides::default(),
            ),
        ))
        .expect_err(case_name);

        // Assert
        assert_eq!(first_err, expected_error, "{case_name}");

        let replay_port: SharedStoragePort =
            Arc::new(ContractTestStoragePort::new(case_decl.clone(), fault_mode));
        let replay_deps =
            build_storage_consumer_contract_deps(StorageConsumerContractDepsOverrides {
                call_deps: Some(build_storage_call_deps(
                    StorageCallDepsConstructorParamsOverrides {
                        members: Some(vec![build_storage_registered_member(
                            replay_port,
                            StorageRegisteredMemberOverrides {
                                declaration: Some(case_decl.clone()),
                            },
                        )]),
                    },
                )),
            });
        let replay_err = poll_ready(run_storage_consumer_contract(
            &replay_deps,
            params,
            build_storage_consumer_contract_payload(StorageConsumerContractPayloadOverrides {
                regression_cases: Some(vec![expected_reg]),
            }),
        ))
        .expect_err(case_name);
        assert_eq!(replay_err, expected_error, "{case_name}");
    }
} // run_storage_consumer_contract_detects_shrinks_and_replays_violations_across_all_four_checks

/// Covers: XA-03@v4, BRANCH-CONSUMER-CONTRACT-SUCCESS@v2
/// Contract: run_storage_consumer_contract passes across direct IStoragePort::invoke and call_storage over full SW-05 declarations and holder-scoped declarations, verifying non-secret multi-input mutating combinations, empty ReadSnapshot positive and bound attachments, unaccepted descriptor refusals, in-bound and out-of-bound edges, malformed encodings, secret-bearing and non-empty ReadSnapshot attachment refusals, CAS and unseeded checkpoint conflicts, and constant-time single-use recovery.
/// Arrange: a compliant full 6-root ContractTestStoragePort declaration (covering SW-05 CiphertextIndex, CtMerkle512_4kV1 CasIndex, Entitlements, Settings/ConsentTrace, metadata tables, and migration tickets) and a holder-scoped declaration omitting CreateCheckpoint while accepting VerifyCheckpoint.
/// Act:     execute run_storage_consumer_contract over both the full declaration (with a persisted regression case) and the holder-scoped declaration.
/// Assert:  both runs return Ok(StorageConsumerContractSuccessReturn) with non-zero cases_verified counts across all four StorageConsumerContractCheck variants.
#[test]
fn run_storage_consumer_contract_succeeds_over_sw05_multi_input_and_holder_scoped_declarations() {
    // Arrange
    let full_decl =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let full_port: SharedStoragePort = Arc::new(ContractTestStoragePort::new(
        full_decl.clone(),
        HarnessFaultMode::None,
    ));
    let full_deps = build_storage_consumer_contract_deps(StorageConsumerContractDepsOverrides {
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
    let valid_regression = build_storage_consumer_contract_regression_case(
        StorageConsumerContractRegressionCaseOverrides::default(),
    );

    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let scoped_decl = build_storage_declaration(StorageDeclarationConstructorParamsOverrides {
        scoped_store_roots: Some(BTreeSet::from([StorageRootIdentifier::JobStore])),
        accepted_table_schemas: Some(BTreeSet::from([jobs_schema])),
        accepted_transaction_forms: Some(BTreeSet::from([
            StorageTransactionForm::LeaseFencedAtomicWrite {
                table_schema: jobs_schema,
            },
        ])),
        accepted_checkpoint_forms: Some(BTreeSet::from([
            StorageCheckpointForm::VerifyCheckpoint {
                store_root: StorageRootIdentifier::JobStore,
                schema_version: StorageSchemaVersion::V1,
            },
            StorageCheckpointForm::CommitMigration {
                store_root: StorageRootIdentifier::JobStore,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            },
        ])),
        max_operations_per_transaction: Some(4),
        cross_slot_relations: Some(StorageCrossSlotRelation::ALL.into_iter().collect()),
        ..StorageDeclarationConstructorParamsOverrides::default()
    });
    let scoped_port: SharedStoragePort = Arc::new(ContractTestStoragePort::new(
        scoped_decl.clone(),
        HarnessFaultMode::None,
    ));
    let scoped_deps = build_storage_consumer_contract_deps(StorageConsumerContractDepsOverrides {
        call_deps: Some(build_storage_call_deps(
            StorageCallDepsConstructorParamsOverrides {
                members: Some(vec![build_storage_registered_member(
                    scoped_port,
                    StorageRegisteredMemberOverrides {
                        declaration: Some(scoped_decl),
                    },
                )]),
            },
        )),
    });
    let params = build_storage_consumer_contract_params(StorageConsumerContractParamsOverrides {
        cases_per_form: Some(1),
        ..StorageConsumerContractParamsOverrides::default()
    });

    // Act
    let full_outcome = poll_ready(run_storage_consumer_contract(
        &full_deps,
        params,
        build_storage_consumer_contract_payload(StorageConsumerContractPayloadOverrides {
            regression_cases: Some(vec![valid_regression]),
        }),
    ));
    let scoped_outcome = poll_ready(run_storage_consumer_contract(
        &scoped_deps,
        params,
        build_storage_consumer_contract_payload(StorageConsumerContractPayloadOverrides::default()),
    ));

    // Assert
    let full_ok =
        full_outcome.expect("compliant full SW-05 declaration must pass consumer contract");
    assert!(full_ok.cases_verified > 160);
    let scoped_ok = scoped_outcome.expect("holder-scoped declaration must pass consumer contract");
    assert!(scoped_ok.cases_verified > 80);
} // run_storage_consumer_contract_succeeds_over_sw05_multi_input_and_holder_scoped_declarations
