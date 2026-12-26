//! Unit tests covering `run_storage_port_contract` parameter/member/violation validation, shrinking regression replay,
//! `mock_run_storage_port_contract`, and full `run_storage_port_contract`, `run_storage_producer_contract`, and
//! `run_storage_consumer_contract` execution over `InMemoryStoragePort`.

use std::sync::Arc;

use crate::call::{
    StorageCallDepsConstructorParamsOverrides, StorageConsumerContractDepsOverrides,
    StorageConsumerContractParamsOverrides, StorageConsumerContractPayloadOverrides,
    StorageProducerContractDepsOverrides, StorageProducerContractParamsOverrides,
    StorageProducerContractPayloadOverrides, StorageRegisteredMemberOverrides,
    build_storage_call_deps, build_storage_consumer_contract_deps,
    build_storage_consumer_contract_params, build_storage_consumer_contract_payload,
    build_storage_producer_contract_deps, build_storage_producer_contract_params,
    build_storage_producer_contract_payload, build_storage_registered_member,
    run_storage_consumer_contract, run_storage_producer_contract,
};
use crate::declaration::{
    StorageDeclarationConstructorParamsOverrides, StorageIdentifier,
    StorageTransactionResponseConstructorParamsOverrides, StorageTransactionResponseView,
    StorageTransactionResponseViewOverrides, StorageTransactionResultForm,
    build_storage_declaration, build_storage_transaction_response_product,
    build_storage_transaction_response_view,
};
use crate::error::{
    EmptyStorageUnconsumedInputsParams, PreCustodyRefusalStorageErrorParams, StorageError,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageUnconsumedInputs,
};
use crate::port::{
    IStoragePort, StorageCallFuture, StorageOutput, StoragePayload, StoragePortParams,
};

use super::test::poll_ready;
use super::{
    InMemoryStoragePort, InMemoryStoragePortConstructorParamsOverrides,
    MAX_PORT_CONTRACT_CASES_PER_FORM, StoragePortContractCheck, StoragePortContractDepsOverrides,
    StoragePortContractError, StoragePortContractFn, StoragePortContractParamsOverrides,
    StoragePortContractPayloadOverrides, build_in_memory_storage_port,
    build_storage_port_contract_deps, build_storage_port_contract_params,
    build_storage_port_contract_payload, mock_run_storage_port_contract, run_storage_port_contract,
};

struct DropSnapshotRecordsPort {
    inner: InMemoryStoragePort,
}

impl IStoragePort for DropSnapshotRecordsPort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let outcome = poll_ready(self.inner.invoke(params, payload));
        let mutated = match outcome {
            Ok(StorageOutput::Transaction(resp)) => match resp.form() {
                StorageTransactionResultForm::SnapshotRecords { table_schema } => Ok(
                    StorageOutput::Transaction(build_storage_transaction_response_product(
                        StorageTransactionResponseConstructorParamsOverrides {
                            form: Some(StorageTransactionResultForm::SnapshotRecords {
                                table_schema,
                            }),
                            view: Some(build_storage_transaction_response_view(
                                StorageTransactionResponseViewOverrides {
                                    view: Some(StorageTransactionResponseView::SnapshotRecords {
                                        records: Vec::new(),
                                    }),
                                },
                            )),
                        },
                    )),
                ),
                StorageTransactionResultForm::CommittedWriteReceipt { .. } => {
                    Ok(StorageOutput::Transaction(resp))
                }
            },
            Ok(other) => Ok(other),
            Err(_) => Err(StorageError::from_pre_custody_refusal(
                PreCustodyRefusalStorageErrorParams {
                    disposition: StoragePreCustodyDisposition::ValueRefusal,
                    detail: StorageRecoverableRefusalDetail::LiveLeaseConflict,
                    context: None,
                    unconsumed_single_use_inputs: StorageUnconsumedInputs::from_empty(
                        EmptyStorageUnconsumedInputsParams,
                    ),
                },
            )),
        };
        Box::pin(async move { mutated })
    }
}

/// Covers: XA-03@v3, BRANCH-PORT-CONTRACT-INVALID-PARAMS-OR-UNSELECTED-MEMBER, BRANCH-PORT-CONTRACT-VIOLATION
/// Contract: run_storage_port_contract refuses zero and oversized cases_per_form before member lookup, refuses unregistered StorageIdentifiers with UnselectedMember, and shrinks failing adapters into reproducible ContractViolation regression cases.
/// Arrange: empty StoragePortContractDeps, a faulty DropSnapshotRecordsPort registered under StorageIdentifier::Redb, and mock_run_storage_port_contract typed as StoragePortContractFn.
/// Act: poll run_storage_port_contract with cases_per_form = 0, cases_per_form = 65, empty deps, faulty DropSnapshotRecordsPort, and persisted regression replay, plus mock_run_storage_port_contract.
/// Assert: 0 and 65 return InvalidCasesPerForm, empty deps return UnselectedMember { Redb }, faulty port returns ContractViolation on SnapshotReadWriteAndCanonicalOrdering that reproduces identically on regression replay, and mock_run_storage_port_contract returns cases_verified = 1.
#[test]
fn run_storage_port_contract_rejects_invalid_params_unselected_member_and_contract_violations() {
    // Arrange
    let empty_deps = build_storage_port_contract_deps(StoragePortContractDepsOverrides {
        call_deps: Some(build_storage_call_deps(
            StorageCallDepsConstructorParamsOverrides::default(),
        )),
    });
    let declaration =
        build_storage_declaration(StorageDeclarationConstructorParamsOverrides::default());
    let faulty_port = Arc::new(DropSnapshotRecordsPort {
        inner: build_in_memory_storage_port(InMemoryStoragePortConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: None,
        }),
    });
    let faulty_deps = build_storage_port_contract_deps(StoragePortContractDepsOverrides {
        call_deps: Some(build_storage_call_deps(
            StorageCallDepsConstructorParamsOverrides {
                members: Some(vec![build_storage_registered_member(
                    faulty_port,
                    StorageRegisteredMemberOverrides {
                        declaration: Some(declaration),
                    },
                )]),
            },
        )),
    });
    let mock_fn: StoragePortContractFn = mock_run_storage_port_contract;

    // Act
    let zero_err = poll_ready(run_storage_port_contract(
        &empty_deps,
        build_storage_port_contract_params(StoragePortContractParamsOverrides {
            cases_per_form: Some(0),
            ..StoragePortContractParamsOverrides::default()
        }),
        build_storage_port_contract_payload(StoragePortContractPayloadOverrides::default()),
    ))
    .expect_err("cases_per_form = 0 must fail");
    let over_err = poll_ready(run_storage_port_contract(
        &empty_deps,
        build_storage_port_contract_params(StoragePortContractParamsOverrides {
            cases_per_form: Some(MAX_PORT_CONTRACT_CASES_PER_FORM + 1),
            ..StoragePortContractParamsOverrides::default()
        }),
        build_storage_port_contract_payload(StoragePortContractPayloadOverrides::default()),
    ))
    .expect_err("cases_per_form > MAX_PORT_CONTRACT_CASES_PER_FORM must fail");
    let unselected_err = poll_ready(run_storage_port_contract(
        &empty_deps,
        build_storage_port_contract_params(StoragePortContractParamsOverrides::default()),
        build_storage_port_contract_payload(StoragePortContractPayloadOverrides::default()),
    ))
    .expect_err("empty call_deps must fail with UnselectedMember");
    let violation_err = poll_ready(run_storage_port_contract(
        &faulty_deps,
        build_storage_port_contract_params(StoragePortContractParamsOverrides {
            cases_per_form: Some(2),
            ..StoragePortContractParamsOverrides::default()
        }),
        build_storage_port_contract_payload(StoragePortContractPayloadOverrides::default()),
    ))
    .expect_err("DropSnapshotRecordsPort must violate SnapshotReadWriteAndCanonicalOrdering");
    let mock_res = poll_ready(mock_fn(
        &empty_deps,
        build_storage_port_contract_params(StoragePortContractParamsOverrides::default()),
        build_storage_port_contract_payload(StoragePortContractPayloadOverrides::default()),
    ))
    .expect("mock_run_storage_port_contract must return built default");

    // Assert
    assert_eq!(
        zero_err,
        StoragePortContractError::InvalidCasesPerForm {
            cases_per_form: 0,
            max_cases_per_form: MAX_PORT_CONTRACT_CASES_PER_FORM,
        }
    );
    assert_eq!(
        over_err,
        StoragePortContractError::InvalidCasesPerForm {
            cases_per_form: MAX_PORT_CONTRACT_CASES_PER_FORM + 1,
            max_cases_per_form: MAX_PORT_CONTRACT_CASES_PER_FORM,
        }
    );
    assert_eq!(
        unselected_err,
        StoragePortContractError::UnselectedMember {
            identifier: StorageIdentifier::Redb,
        }
    );
    let StoragePortContractError::ContractViolation {
        check,
        minimized_regression_case,
        ..
    } = &violation_err
    else {
        panic!("expected ContractViolation");
    };
    assert_eq!(
        *check,
        StoragePortContractCheck::SnapshotReadWriteAndCanonicalOrdering
    );
    assert_eq!(minimized_regression_case.case_index, 0);
    let replayed_err = poll_ready(run_storage_port_contract(
        &faulty_deps,
        build_storage_port_contract_params(StoragePortContractParamsOverrides::default()),
        build_storage_port_contract_payload(StoragePortContractPayloadOverrides {
            regression_cases: Some(vec![*minimized_regression_case]),
        }),
    ))
    .expect_err("replaying minimized_regression_case must fail identically");
    assert_eq!(replayed_err, violation_err);
    assert_eq!(mock_res.cases_verified, 1);
} // run_storage_port_contract_rejects_invalid_params_unselected_member_and_contract_violations

/// Covers: XA-03@v3, BRANCH-PORT-CONTRACT-SUCCESS
/// Contract: operational InMemoryStoragePort satisfies run_storage_port_contract, run_storage_producer_contract, and run_storage_consumer_contract across all accepted SW-05 CiphertextIndex, CasIndex, Entitlements, Settings, metadata, and checkpoint/migration forms.
/// Arrange: three isolated full-surface StorageDeclaration operational InMemoryStoragePort instances wired via build_storage_port_contract_deps so each contract runner starts with an unadvanced monotonic FencingToken floor.
/// Act: poll run_storage_port_contract, run_storage_producer_contract, and run_storage_consumer_contract over their respective StorageCallDeps.
/// Assert: all three contract runners resolve to Ok with nonzero cases_verified counts.
#[test]
fn run_storage_port_producer_and_consumer_contracts_succeed_over_in_memory_storage_port() {
    // Arrange
    let port_deps = build_storage_port_contract_deps(StoragePortContractDepsOverrides::default());
    let producer_deps =
        build_storage_producer_contract_deps(StorageProducerContractDepsOverrides {
            call_deps: Some(
                build_storage_port_contract_deps(StoragePortContractDepsOverrides::default())
                    .call_deps,
            ),
        });
    let consumer_deps =
        build_storage_consumer_contract_deps(StorageConsumerContractDepsOverrides {
            call_deps: Some(
                build_storage_port_contract_deps(StoragePortContractDepsOverrides::default())
                    .call_deps,
            ),
        });

    // Act
    let port_summary = poll_ready(run_storage_port_contract(
        &port_deps,
        build_storage_port_contract_params(StoragePortContractParamsOverrides {
            seed: Some(0xABCD_1234),
            cases_per_form: Some(1),
            ..StoragePortContractParamsOverrides::default()
        }),
        build_storage_port_contract_payload(StoragePortContractPayloadOverrides::default()),
    ))
    .expect("InMemoryStoragePort must pass run_storage_port_contract");
    let producer_summary = poll_ready(run_storage_producer_contract(
        &producer_deps,
        build_storage_producer_contract_params(StorageProducerContractParamsOverrides {
            identifier: Some(StorageIdentifier::Redb),
            seed: Some(0xABCD_1234),
            cases_per_form: Some(1),
        }),
        build_storage_producer_contract_payload(StorageProducerContractPayloadOverrides::default()),
    ))
    .expect("InMemoryStoragePort must pass run_storage_producer_contract");
    let consumer_summary = poll_ready(run_storage_consumer_contract(
        &consumer_deps,
        build_storage_consumer_contract_params(StorageConsumerContractParamsOverrides {
            identifier: Some(StorageIdentifier::Redb),
            seed: Some(0xABCD_1234),
            cases_per_form: Some(1),
        }),
        build_storage_consumer_contract_payload(StorageConsumerContractPayloadOverrides::default()),
    ))
    .expect("InMemoryStoragePort must pass run_storage_consumer_contract");

    // Assert
    assert!(port_summary.cases_verified >= 5);
    assert!(producer_summary.cases_verified >= 81);
    assert!(consumer_summary.cases_verified >= 98);
} // run_storage_port_producer_and_consumer_contracts_succeed_over_in_memory_storage_port
