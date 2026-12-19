//! Persisted regression-fixture builders and move-only single-use ticket replay reconstruction for
//! [`super::run_storage_declaration_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::interface::{
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, StorageDeclarationError, StorageRootIdentifier,
    StorageSchemaVersion,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTransactionForm,
    StorageTransactionResultForm,
};
use super::interface_products::{
    SingleUseStorageCheckpointTicket, SingleUseStorageCheckpointTicketTryNewReturn,
    StorageTransactionRequestProduct, StorageTransactionResponseProduct,
};
use super::mock::{
    DEFAULT_CHECKPOINT_FORM, DEFAULT_MIGRATION_CHECKPOINT_FORM, DEFAULT_TRANSACTION_FORM,
};
use super::mock_conformance::{
    StorageFormConformanceRegressionCase, StorageFormConformanceSubject,
};
use super::mock_malformed::{
    REGRESSION_SEED_5890546410361081527, arb_malformed_storage_transaction_request,
    arb_malformed_storage_transaction_request_for_form,
    build_tx_request_incompatible_fencing_bytes, expand_regression_chacha_seed,
};
use super::mock_products::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides,
    StorageCheckpointRequestConstructorParamsOverrides,
    StorageCheckpointResponseConstructorParamsOverrides,
    StorageTransactionRequestConstructorParamsOverrides,
    StorageTransactionResponseConstructorParamsOverrides,
    build_single_use_storage_checkpoint_ticket, build_storage_checkpoint_request_product,
    build_storage_checkpoint_response_product, build_storage_transaction_request_product,
    build_storage_transaction_response_product,
};

pub(super) fn reconstruct_single_use_ticket_for_replay(
    ticket_checkpoint_form: StorageCheckpointForm,
    single_use_form_descriptor: SingleUseFormDescriptor,
    raw_payload_bytes: &[u8],
) -> SingleUseStorageCheckpointTicketTryNewReturn {
    let material = match single_use_form_descriptor {
        SingleUseFormDescriptor::PublicUnscoped { .. } => {
            SingleUseMaterial::Public(raw_payload_bytes.to_vec())
        }
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => SingleUseMaterial::Secret(
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(raw_payload_bytes.to_vec()),
            }),
        ),
    };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form_descriptor,
        material,
    })
    .map_err(StorageDeclarationError::SingleUseWrapper)?;
    Ok(SingleUseStorageCheckpointTicket {
        checkpoint_form: ticket_checkpoint_form,
        wrapper,
    })
}

fn draw_seeded_malformed_tx_request_regression(
    form: Option<StorageTransactionForm>,
    case_index: u32,
    sub_salt: u8,
) -> StorageTransactionRequestProduct {
    let chacha_seed =
        expand_regression_chacha_seed(REGRESSION_SEED_5890546410361081527, case_index, sub_salt);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &chacha_seed),
    );
    let strategy = match form {
        Some(target_form) => arb_malformed_storage_transaction_request_for_form(target_form),
        None => arb_malformed_storage_transaction_request(),
    };
    strategy
        .new_tree(&mut runner)
        .expect("seeded malformed transaction request regression strategy builds value tree")
        .current()
}

pub(super) fn default_persisted_regression_cases() -> Vec<StorageFormConformanceRegressionCase> {
    let tx_all0 = StorageTransactionForm::ALL[0];
    let tx_all1 = StorageTransactionForm::ALL[1];
    let tx_all0_valid_bytes = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(tx_all0),
            view: None,
        },
    )
    .canonical_bytes;
    let tx_all1_valid_bytes = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(tx_all1),
            view: None,
        },
    )
    .canonical_bytes;
    let seeded_all0_malformed = draw_seeded_malformed_tx_request_regression(Some(tx_all0), 0, 1);
    let seeded_all1_malformed = draw_seeded_malformed_tx_request_regression(Some(tx_all1), 1, 2);
    let seeded_union_malformed = draw_seeded_malformed_tx_request_regression(None, 2, 3);
    let seeded_union_form = seeded_union_malformed.form();

    let tx_result_form = StorageTransactionResultForm::from_request_form(DEFAULT_TRANSACTION_FORM);
    let cp_result_form = StorageCheckpointResultForm::from_request_form(DEFAULT_CHECKPOINT_FORM);
    let valid_ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(DEFAULT_MIGRATION_CHECKPOINT_FORM),
            view: None,
        },
    );
    let valid_ticket_bytes = valid_ticket.wrapper.expose_secret_bytes().to_vec();
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
    let mut bad_ver_ticket_bytes = valid_ticket_bytes.clone();
    bad_ver_ticket_bytes[0] = 2_u8;
    let alt_migration_form = StorageCheckpointForm::CommitMigration {
        store_root: StorageRootIdentifier::Configuration,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };

    vec![
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_tx_request_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: DEFAULT_TRANSACTION_FORM,
                product: build_storage_transaction_request_product(
                    StorageTransactionRequestConstructorParamsOverrides::default(),
                ),
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_tx_request_empty_refusal"),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: DEFAULT_TRANSACTION_FORM,
                product: StorageTransactionRequestProduct {
                    form: DEFAULT_TRANSACTION_FORM,
                    canonical_bytes: Vec::new(),
                },
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from(
                "persisted_tx_request_all0_mismatched_sibling_all1_header_refusal",
            ),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: tx_all0,
                product: StorageTransactionRequestProduct {
                    form: tx_all0,
                    canonical_bytes: tx_all1_valid_bytes,
                },
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from(
                "persisted_tx_request_all1_mismatched_sibling_all0_header_refusal",
            ),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: tx_all1,
                product: StorageTransactionRequestProduct {
                    form: tx_all1,
                    canonical_bytes: tx_all0_valid_bytes,
                },
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from(
                "persisted_tx_request_all0_incompatible_fencing_header_patched_refusal",
            ),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: tx_all0,
                product: StorageTransactionRequestProduct {
                    form: tx_all0,
                    canonical_bytes: build_tx_request_incompatible_fencing_bytes(tx_all0),
                },
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from(
                "persisted_tx_request_all1_incompatible_fencing_header_patched_refusal",
            ),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: tx_all1,
                product: StorageTransactionRequestProduct {
                    form: tx_all1,
                    canonical_bytes: build_tx_request_incompatible_fencing_bytes(tx_all1),
                },
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from(
                "persisted_tx_request_all0_seed_5890546410361081527_malformed_refusal",
            ),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: tx_all0,
                product: seeded_all0_malformed,
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from(
                "persisted_tx_request_all1_seed_5890546410361081527_malformed_refusal",
            ),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: tx_all1,
                product: seeded_all1_malformed,
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from(
                "persisted_tx_request_union_seed_5890546410361081527_malformed_refusal",
            ),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: seeded_union_form,
                product: seeded_union_malformed,
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_tx_response_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::TransactionResponse {
                accepted_form: tx_result_form,
                expected_request_form: Some(DEFAULT_TRANSACTION_FORM),
                product: build_storage_transaction_response_product(
                    StorageTransactionResponseConstructorParamsOverrides::default(),
                ),
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_tx_response_unsupported_version_refusal"),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionResponse {
                accepted_form: tx_result_form,
                expected_request_form: Some(DEFAULT_TRANSACTION_FORM),
                product: StorageTransactionResponseProduct {
                    form: tx_result_form,
                    canonical_bytes: vec![2_u8, 0xAA_u8],
                },
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_single_use_ticket_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::SingleUseCheckpointTicket {
                accepted_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                ticket_checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                single_use_form_descriptor: su_form,
                raw_payload_bytes: valid_ticket_bytes.clone(),
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_single_use_ticket_unsupported_version_refusal"),
            expect_valid: false,
            subject: StorageFormConformanceSubject::SingleUseCheckpointTicket {
                accepted_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                ticket_checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                single_use_form_descriptor: su_form,
                raw_payload_bytes: bad_ver_ticket_bytes,
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_single_use_ticket_form_mismatch_refusal"),
            expect_valid: false,
            subject: StorageFormConformanceSubject::SingleUseCheckpointTicket {
                accepted_form: alt_migration_form,
                ticket_checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                single_use_form_descriptor: su_form,
                raw_payload_bytes: valid_ticket_bytes,
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_checkpoint_request_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::CheckpointRequest {
                accepted_form: DEFAULT_CHECKPOINT_FORM,
                product: build_storage_checkpoint_request_product(
                    StorageCheckpointRequestConstructorParamsOverrides::default(),
                ),
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_checkpoint_response_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::CheckpointResponse {
                accepted_form: cp_result_form,
                expected_request_form: Some(DEFAULT_CHECKPOINT_FORM),
                product: build_storage_checkpoint_response_product(
                    StorageCheckpointResponseConstructorParamsOverrides::default(),
                ),
            },
        },
    ]
}
