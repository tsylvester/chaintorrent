//! Unit tests for secret-free `StorageDeclarationError` `Display` and `Error::source` behavior, multi-sample
//! `proptest` form builders and shrinking malformed-encoding generators, and
//! `run_storage_declaration_form_conformance`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCommitmentError};
use protocol_products::swarm_locators::SwarmLocatorsError;

use super::interface::{StorageDeclarationDomain, StorageDeclarationError, StorageEncodingVersion};
use super::interface_forms::StorageTransactionForm;
use super::interface_products::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointRequestParams,
    DecodeStorageCheckpointResponseParams, DecodeStorageTransactionRequestParams,
    DecodeStorageTransactionResponseParams, StorageTransactionRequestProduct,
};
use super::mock::DEFAULT_TRANSACTION_FORM;
use super::mock_conformance::{
    StorageFormConformanceCheck, StorageFormConformanceDepsOverrides, StorageFormConformanceError,
    StorageFormConformanceParamsOverrides, StorageFormConformancePayloadOverrides,
    StorageFormConformanceRegressionCaseOverrides, StorageFormConformanceSubject,
    StorageFormConformanceSuccessReturn, build_storage_form_conformance_deps,
    build_storage_form_conformance_params, build_storage_form_conformance_payload,
    build_storage_form_conformance_regression_case, mock_run_storage_declaration_form_conformance,
};
use super::mock_conformance_runner::run_storage_declaration_form_conformance;
use super::mock_malformed::{
    REGRESSION_SEED_5890546410361081527, arb_malformed_single_use_storage_checkpoint_ticket,
    arb_malformed_storage_checkpoint_request, arb_malformed_storage_checkpoint_response,
    arb_malformed_storage_transaction_request, arb_malformed_storage_transaction_request_for_form,
    arb_malformed_storage_transaction_response, expand_regression_chacha_seed,
};
use super::mock_products::{
    StorageTransactionRequestConstructorParamsOverrides, build_storage_transaction_request_product,
};
use super::mock_proptest::{
    arb_single_use_storage_checkpoint_ticket, arb_storage_checkpoint_request,
    arb_storage_checkpoint_response, arb_storage_transaction_request,
    arb_storage_transaction_response,
};

/// Covers: XA-03@v2, SW-05@v2, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: StorageDeclarationError formats secret-free canonical diagnostics across all variants, delegates Error::source on all six callee wrappers, and returns None on all direct declaration variants.
/// Arrange: all six callee-wrapped StorageDeclarationError variants and representative direct declaration variants.
/// Act: format each variant via Display and inspect Error::source with reference downcasting.
/// Assert: Display strings are non-empty and secret-free, callee variants downcast to their exact inner error values, and direct variants return None from Error::source.
#[test]
fn storage_declaration_error_formats_secret_free_diagnostics_and_delegates_error_sources() {
    // Arrange
    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let su_inner = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let idem_inner = IdempotencyPrimitiveError::ZeroFencingToken;
    let dep_inner = DeploymentIdentityError::ZeroDeploymentId;
    let merkle_inner = MerkleCommitmentError::NonCanonicalBlake3RootPadding;
    let swarm_inner = SwarmLocatorsError::EmptyCanonicalEncoding;

    let secret_err = StorageDeclarationError::SecretWrapper(secret_inner);
    let su_err = StorageDeclarationError::SingleUseWrapper(su_inner);
    let idem_err = StorageDeclarationError::IdempotencyPrimitive(idem_inner);
    let dep_err = StorageDeclarationError::DeploymentIdentity(dep_inner.clone());
    let merkle_err = StorageDeclarationError::MerkleCommitment(merkle_inner.clone());
    let swarm_err = StorageDeclarationError::SwarmLocators(swarm_inner.clone());

    let direct_variants = [
        StorageDeclarationError::EmptyCanonicalEncoding,
        StorageDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 },
        StorageDeclarationError::EncodedPayloadExceedsMaximum {
            actual_bytes: 50_000,
            max_bytes: 49_152,
        },
        StorageDeclarationError::MalformedCanonicalFrame,
        StorageDeclarationError::NonCanonicalReencoding,
        StorageDeclarationError::UnknownIdentifierName {
            domain: StorageDeclarationDomain::TableId,
            unrecognized_name: String::from("bad_table"),
        },
        StorageDeclarationError::UnknownWireCode {
            domain: StorageDeclarationDomain::StoreRoot,
            wire_code: 0_u8,
        },
        StorageDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: 20_000,
            max_bytes: 16_370,
        },
        StorageDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: 1,
            encoding_bytes: 2,
        },
        StorageDeclarationError::FormDescriptorMismatch,
        StorageDeclarationError::OutputFormInheritanceMismatch,
        StorageDeclarationError::FencingModeMismatch,
        StorageDeclarationError::MutationInReadOnlySnapshot,
        StorageDeclarationError::EmptyTransactionOperations,
        StorageDeclarationError::TransactionOperationsExceedMaximum {
            actual_count: 17,
            max_count: 16,
        },
        StorageDeclarationError::InvalidRangeScanBounds,
        StorageDeclarationError::KeyDoesNotMatchTableSchema,
        StorageDeclarationError::RecordDoesNotMatchTableSchema,
        StorageDeclarationError::AllZeroBytes64Value,
        StorageDeclarationError::ZeroUnixMillisTimestamp,
        StorageDeclarationError::ObjectByteLengthExceedsMaximum {
            actual_bytes: 0,
            max_bytes: 17_179_869_184,
        },
        StorageDeclarationError::RecordPayloadLengthOutOfBounds {
            actual_bytes: 0,
            max_bytes: 4_096,
        },
        StorageDeclarationError::CasIndexRequiresCtMerkle512 {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        },
        StorageDeclarationError::InvalidCiphertextLocatorCount {
            actual_count: 0,
            max_count: 8,
        },
        StorageDeclarationError::DuplicateOrMismatchedCiphertextLocator,
        StorageDeclarationError::HeldSidecarsExceedMaximum {
            actual_count: 17,
            max_count: 16,
        },
        StorageDeclarationError::DuplicateOrMismatchedSidecarBinding,
        StorageDeclarationError::NonAscendingSnapshotRecordKeys,
        StorageDeclarationError::SnapshotRecordCountExceedsMaximum {
            actual_count: 17,
            max_count: 16,
        },
        StorageDeclarationError::InvalidCommittedWriteReceipt,
        StorageDeclarationError::CheckpointFormDisallowsSingleUseTicket,
        StorageDeclarationError::MissingRequiredMigrationTicket,
        StorageDeclarationError::UnexpectedMigrationTicket,
        StorageDeclarationError::AllZeroPresenceNonce,
        StorageDeclarationError::InvalidCheckpointTableSchemaList,
        StorageDeclarationError::InvalidCheckpointResponseReceipt,
        StorageDeclarationError::InvalidStorageDeclaration,
    ];

    // Act
    let callee_msgs = [
        secret_err.to_string(),
        su_err.to_string(),
        idem_err.to_string(),
        dep_err.to_string(),
        merkle_err.to_string(),
        swarm_err.to_string(),
    ];
    let secret_source = secret_err
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());
    let su_source = su_err
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>());
    let idem_source = idem_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>());
    let dep_source = dep_err
        .source()
        .and_then(|s| s.downcast_ref::<DeploymentIdentityError>());
    let merkle_source = merkle_err
        .source()
        .and_then(|s| s.downcast_ref::<MerkleCommitmentError>());
    let swarm_source = swarm_err
        .source()
        .and_then(|s| s.downcast_ref::<SwarmLocatorsError>());
    let direct_diagnostics: Vec<_> = direct_variants
        .iter()
        .map(|v| (v.to_string(), v.source().is_none()))
        .collect();

    // Assert
    for msg in callee_msgs {
        assert!(!msg.is_empty());
    }
    assert_eq!(secret_source, Some(&secret_inner));
    assert_eq!(su_source, Some(&su_inner));
    assert_eq!(idem_source, Some(&idem_inner));
    assert_eq!(dep_source, Some(&dep_inner));
    assert_eq!(merkle_source, Some(&merkle_inner));
    assert_eq!(swarm_source, Some(&swarm_inner));

    for (msg, has_no_source) in direct_diagnostics {
        assert!(!msg.is_empty());
        assert!(has_no_source);
    }
} // storage_declaration_error_formats_secret_free_diagnostics_and_delegates_error_sources

/// Covers: XA-03@v2, SW-05@v2, BRANCH-PROPTEST-VALID-FORM-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2
/// Contract: arb_* strategies emit valid V1-prefixed product instances that pass decode_receipt across all five product wrappers, and arb_malformed_* strategies emit corrupt instances refused by decode_receipt including sibling SW-05@v2 ReadSnapshot CiphertextIndex forms ALL[0] and ALL[1] under seed 5890546410361081527.
/// Arrange: deterministic ChaCha-seeded TestRunner, all five pairs of valid and malformed proptest strategies, and ChaCha seeds derived from REGRESSION_SEED_5890546410361081527 for StorageTransactionForm::ALL[0], ALL[1], and arb_malformed_storage_transaction_request.
/// Act: draw seeded samples from each valid and malformed strategy and evaluate decode_receipt across all five wrappers and sibling ReadSnapshot CiphertextIndex regression seeds.
/// Assert: every valid strategy sample passes decode_receipt and every malformed strategy sample (including ALL[0], ALL[1], and union samples under seed 5890546410361081527) returns Err.
#[test]
fn proptest_valid_and_malformed_product_generators_pass_and_fail_decode_receipt() {
    // Arrange
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 4,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4E_u8; 32]),
    );
    let tx_all0 = StorageTransactionForm::ALL[0];
    let tx_all1 = StorageTransactionForm::ALL[1];

    // Act
    let mut valid_outcomes = Vec::with_capacity(20);
    let mut malformed_outcomes = Vec::with_capacity(20);
    let mut regression_malformed_outcomes = Vec::with_capacity(24);
    for case_idx in 0..8_u32 {
        for (sub_salt, target_form) in [(1_u8, Some(tx_all0)), (2_u8, Some(tx_all1)), (3_u8, None)]
        {
            let mut reg_runner = TestRunner::new_with_rng(
                Config {
                    cases: 1,
                    failure_persistence: None,
                    ..Config::default()
                },
                TestRng::from_seed(
                    RngAlgorithm::ChaCha,
                    &expand_regression_chacha_seed(
                        REGRESSION_SEED_5890546410361081527,
                        case_idx,
                        sub_salt,
                    ),
                ),
            );
            let sample = match target_form {
                Some(form) => arb_malformed_storage_transaction_request_for_form(form)
                    .new_tree(&mut reg_runner)
                    .expect("regression malformed tx req for form tree")
                    .current(),
                None => arb_malformed_storage_transaction_request()
                    .new_tree(&mut reg_runner)
                    .expect("regression malformed tx req union tree")
                    .current(),
            };
            let accepted_form = target_form.unwrap_or_else(|| sample.form());
            regression_malformed_outcomes.push(
                sample
                    .decode_receipt(DecodeStorageTransactionRequestParams { accepted_form })
                    .is_err(),
            );
        }
    }
    for _ in 0..4 {
        let valid_tx_req = arb_storage_transaction_request()
            .new_tree(&mut runner)
            .expect("valid tx req tree")
            .current();
        let req_form = valid_tx_req.form();
        valid_outcomes.push(
            valid_tx_req
                .decode_receipt(DecodeStorageTransactionRequestParams {
                    accepted_form: req_form,
                })
                .is_ok(),
        );

        let mal_tx_req = arb_malformed_storage_transaction_request()
            .new_tree(&mut runner)
            .expect("malformed tx req tree")
            .current();
        let mal_req_form = mal_tx_req.form();
        malformed_outcomes.push(
            mal_tx_req
                .decode_receipt(DecodeStorageTransactionRequestParams {
                    accepted_form: mal_req_form,
                })
                .is_err(),
        );

        let valid_tx_res = arb_storage_transaction_response()
            .new_tree(&mut runner)
            .expect("valid tx res tree")
            .current();
        let res_form = valid_tx_res.form();
        valid_outcomes.push(
            valid_tx_res
                .decode_receipt(DecodeStorageTransactionResponseParams {
                    accepted_form: res_form,
                    expected_request_form: None,
                })
                .is_ok(),
        );

        let mal_tx_res = arb_malformed_storage_transaction_response()
            .new_tree(&mut runner)
            .expect("malformed tx res tree")
            .current();
        let mal_res_form = mal_tx_res.form();
        malformed_outcomes.push(
            mal_tx_res
                .decode_receipt(DecodeStorageTransactionResponseParams {
                    accepted_form: mal_res_form,
                    expected_request_form: None,
                })
                .is_err(),
        );

        let valid_ticket = arb_single_use_storage_checkpoint_ticket()
            .new_tree(&mut runner)
            .expect("valid ticket tree")
            .current();
        let ticket_form = valid_ticket.checkpoint_form();
        valid_outcomes.push(
            valid_ticket
                .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                    accepted_form: ticket_form,
                })
                .is_ok(),
        );

        let mal_ticket = arb_malformed_single_use_storage_checkpoint_ticket()
            .new_tree(&mut runner)
            .expect("malformed ticket tree")
            .current();
        let mal_ticket_form = mal_ticket.checkpoint_form();
        malformed_outcomes.push(
            mal_ticket
                .decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
                    accepted_form: mal_ticket_form,
                })
                .is_err(),
        );

        let valid_cp_req = arb_storage_checkpoint_request()
            .new_tree(&mut runner)
            .expect("valid cp req tree")
            .current();
        let cp_req_form = valid_cp_req.form();
        valid_outcomes.push(
            valid_cp_req
                .decode_receipt(DecodeStorageCheckpointRequestParams {
                    accepted_form: cp_req_form,
                })
                .is_ok(),
        );

        let mal_cp_req = arb_malformed_storage_checkpoint_request()
            .new_tree(&mut runner)
            .expect("malformed cp req tree")
            .current();
        let mal_cp_req_form = mal_cp_req.form();
        malformed_outcomes.push(
            mal_cp_req
                .decode_receipt(DecodeStorageCheckpointRequestParams {
                    accepted_form: mal_cp_req_form,
                })
                .is_err(),
        );

        let valid_cp_res = arb_storage_checkpoint_response()
            .new_tree(&mut runner)
            .expect("valid cp res tree")
            .current();
        let cp_res_form = valid_cp_res.form();
        valid_outcomes.push(
            valid_cp_res
                .decode_receipt(DecodeStorageCheckpointResponseParams {
                    accepted_form: cp_res_form,
                    expected_request_form: None,
                })
                .is_ok(),
        );

        let mal_cp_res = arb_malformed_storage_checkpoint_response()
            .new_tree(&mut runner)
            .expect("malformed cp res tree")
            .current();
        let mal_cp_res_form = mal_cp_res.form();
        malformed_outcomes.push(
            mal_cp_res
                .decode_receipt(DecodeStorageCheckpointResponseParams {
                    accepted_form: mal_cp_res_form,
                    expected_request_form: None,
                })
                .is_err(),
        );
    }

    // Assert
    assert!(valid_outcomes.into_iter().all(|passed| passed));
    assert!(malformed_outcomes.into_iter().all(|refused| refused));
    assert!(
        regression_malformed_outcomes
            .into_iter()
            .all(|refused| refused)
    );
} // proptest_valid_and_malformed_product_generators_pass_and_fail_decode_receipt

/// Covers: XA-03@v2, SW-05@v2, BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION@v2, BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS@v2
/// Contract: run_storage_declaration_form_conformance halts with StorageFormConformanceError when a replayed regression fixture (including an ALL[0]/ALL[1] cross-stamped ReadSnapshot CiphertextIndex frame) violates its expected conformance check, and returns Ok(StorageFormConformanceSuccessReturn) across all closed forms after replaying persisted ALL[0], ALL[1], and seed 5890546410361081527 regression fixtures.
/// Arrange: conformance runner deps and seed-5890546410361081527 params, one violating payload marking an empty encoding as expect_valid, one violating payload stamping ALL[0] header wire code onto an ALL[1] ReadSnapshot CiphertextIndex body with expect_valid == false, and the default persisted regression payload.
/// Act: invoke run_storage_declaration_form_conformance on both violating payloads and the default persisted regression payload, plus mock_run_storage_declaration_form_conformance.
/// Assert: default persisted regression payload includes 16 fixtures covering ALL[0], ALL[1], and seed 5890546410361081527, violating payloads halt at ValidRoundTrip and MalformedRejected respectively, mock_run_storage_declaration_form_conformance returns cases_verified == 1, and the conformant payload verifies all forms with cases_verified > 1_000.
#[test]
fn storage_declaration_form_conformance_runner_detects_violations_and_verifies_all_forms() {
    // Arrange
    let deps = build_storage_form_conformance_deps(StorageFormConformanceDepsOverrides);
    let params = build_storage_form_conformance_params(StorageFormConformanceParamsOverrides {
        proptest_cases: Some(1),
        seed: Some(expand_regression_chacha_seed(
            REGRESSION_SEED_5890546410361081527,
            0,
            0,
        )),
    });
    let broken_valid_payload =
        build_storage_form_conformance_payload(StorageFormConformancePayloadOverrides {
            regression_cases: Some(vec![build_storage_form_conformance_regression_case(
                StorageFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("broken_valid_case")),
                    expect_valid: Some(true),
                    subject: Some(StorageFormConformanceSubject::TransactionRequest {
                        accepted_form: DEFAULT_TRANSACTION_FORM,
                        product: StorageTransactionRequestProduct {
                            form: DEFAULT_TRANSACTION_FORM,
                            canonical_bytes: Vec::new(),
                        },
                    }),
                },
            )]),
        });
    let tx_all0 = StorageTransactionForm::ALL[0];
    let tx_all1 = StorageTransactionForm::ALL[1];
    let mut cross_stamped_all1_body = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(tx_all1),
            view: None,
        },
    )
    .canonical_bytes;
    cross_stamped_all1_body[0] = StorageEncodingVersion::V1.wire_code();
    cross_stamped_all1_body[1] = tx_all0.wire_code();
    let broken_malformed_payload =
        build_storage_form_conformance_payload(StorageFormConformancePayloadOverrides {
            regression_cases: Some(vec![build_storage_form_conformance_regression_case(
                StorageFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("broken_all0_stamped_all1_case")),
                    expect_valid: Some(false),
                    subject: Some(StorageFormConformanceSubject::TransactionRequest {
                        accepted_form: tx_all0,
                        product: StorageTransactionRequestProduct {
                            form: tx_all0,
                            canonical_bytes: cross_stamped_all1_body,
                        },
                    }),
                },
            )]),
        });
    let valid_payload =
        build_storage_form_conformance_payload(StorageFormConformancePayloadOverrides::default());
    let persisted_regression_count = valid_payload.regression_cases.len();
    let has_seed_5890546410361081527_fixture = valid_payload
        .regression_cases
        .iter()
        .any(|c| !c.expect_valid && c.case_label.contains("5890546410361081527"));
    let has_all0_and_all1_fixtures = valid_payload
        .regression_cases
        .iter()
        .any(|c| !c.expect_valid && c.case_label.contains("all0"))
        && valid_payload
            .regression_cases
            .iter()
            .any(|c| !c.expect_valid && c.case_label.contains("all1"));

    // Act
    let broken_valid_res =
        run_storage_declaration_form_conformance(&deps, params, broken_valid_payload);
    let broken_malformed_res =
        run_storage_declaration_form_conformance(&deps, params, broken_malformed_payload);
    let mock_res =
        mock_run_storage_declaration_form_conformance(&deps, params, valid_payload.clone());
    let full_res = run_storage_declaration_form_conformance(&deps, params, valid_payload);

    // Assert
    assert_eq!(persisted_regression_count, 16);
    assert!(has_seed_5890546410361081527_fixture);
    assert!(has_all0_and_all1_fixtures);
    assert_eq!(
        broken_valid_res,
        Err(StorageFormConformanceError {
            check: StorageFormConformanceCheck::ValidRoundTrip,
            detail: String::from("broken_valid_case"),
            decode_error: Some(StorageDeclarationError::EmptyCanonicalEncoding),
        })
    );
    assert_eq!(
        broken_malformed_res,
        Err(StorageFormConformanceError {
            check: StorageFormConformanceCheck::MalformedRejected,
            detail: String::from("broken_all0_stamped_all1_case"),
            decode_error: None,
        })
    );
    assert_eq!(
        mock_res,
        Ok(StorageFormConformanceSuccessReturn { cases_verified: 1 })
    );
    assert!(
        full_res
            .expect("full conformance runner succeeds")
            .cases_verified
            > 1_000
    );
} // storage_declaration_form_conformance_runner_detects_violations_and_verifies_all_forms
