//! Reusable `test-support` `Overrides` and `build_*` builders for transaction boundary product wrappers,
//! [`SingleUseStorageCheckpointTicket`], and re-exported checkpoint product builders.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, build_single_use_commit_receipt,
};

use super::interface::{
    STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES, StorageDeclarationError,
    StorageHoldingKind, StorageTableId,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageTransactionForm, StorageTransactionResultForm,
};
use super::interface_products::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageTransactionRequestParams,
    DecodeStorageTransactionRequestSuccessReturn, DecodeStorageTransactionResponseParams,
    DecodeStorageTransactionResponseSuccessReturn, SingleUseCheckpointTicketCommitErrorState,
    SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketCommitError, SingleUseStorageCheckpointTicketCommitOutcome,
    SingleUseStorageCheckpointTicketConstructorParams, StorageKeyedRecordEntryView,
    StorageTableOperationView, StorageTransactionFencingView,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestView, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseProduct, StorageTransactionResponseView,
};
use super::mock::{
    DEFAULT_MIGRATION_CHECKPOINT_FORM, DEFAULT_TRANSACTION_FORM, DEFAULT_UNIX_MILLIS,
    valid_key_for_table_schema, valid_record_for_table_schema,
};

pub use super::mock_checkpoint_products::{
    DecodeStorageCheckpointRequestParamsOverrides,
    DecodeStorageCheckpointRequestSuccessReturnOverrides,
    DecodeStorageCheckpointResponseParamsOverrides,
    DecodeStorageCheckpointResponseSuccessReturnOverrides,
    StorageCheckpointInvocationInputsOverrides, StorageCheckpointRequestConstructorParamsOverrides,
    StorageCheckpointRequestViewOverrides, StorageCheckpointResponseConstructorParamsOverrides,
    StorageCheckpointResponseViewOverrides, ValidatedCheckpointInvocationViewOverrides,
    build_decode_storage_checkpoint_request_params,
    build_decode_storage_checkpoint_request_success_return,
    build_decode_storage_checkpoint_response_params,
    build_decode_storage_checkpoint_response_success_return,
    build_storage_checkpoint_invocation_inputs,
    build_storage_checkpoint_request_constructor_params, build_storage_checkpoint_request_product,
    build_storage_checkpoint_request_view, build_storage_checkpoint_response_constructor_params,
    build_storage_checkpoint_response_product, build_storage_checkpoint_response_view,
    build_validated_checkpoint_invocation_view,
};

pub(super) fn valid_fencing_for_tx_form(
    form: StorageTransactionForm,
) -> StorageTransactionFencingView {
    match form {
        StorageTransactionForm::ReadSnapshot { .. } => StorageTransactionFencingView::ReadOnly,
        StorageTransactionForm::AtomicWrite { .. } => {
            StorageTransactionFencingView::StageIdempotent {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides::default(),
                ),
                input_fingerprint: build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides::default(),
                ),
            }
        }
        StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
            StorageTransactionFencingView::LeaseFenced {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides::default(),
                ),
                fencing_token: build_fencing_token(
                    FencingTokenConstructorParamsOverrides::default(),
                ),
                input_fingerprint: build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides::default(),
                ),
            }
        }
    }
}

pub(super) fn valid_operations_for_tx_form(
    form: StorageTransactionForm,
) -> Vec<StorageTableOperationView> {
    let schema = form.table_schema();
    let key = valid_key_for_table_schema(schema, 0x33_u8);
    match form {
        StorageTransactionForm::ReadSnapshot { .. } => {
            vec![StorageTableOperationView::GetByKey { key }]
        }
        StorageTransactionForm::AtomicWrite { .. }
        | StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
            let record = valid_record_for_table_schema(schema, &key, 0x44_u8);
            vec![StorageTableOperationView::UpsertRecord { key, record }]
        }
    }
}

pub(super) fn valid_response_view_for_tx_result_form(
    form: StorageTransactionResultForm,
) -> StorageTransactionResponseView {
    match form {
        StorageTransactionResultForm::SnapshotRecords { table_schema } => {
            let key = valid_key_for_table_schema(table_schema, 0x35_u8);
            let record = valid_record_for_table_schema(table_schema, &key, 0x46_u8);
            StorageTransactionResponseView::SnapshotRecords {
                records: vec![StorageKeyedRecordEntryView { key, record }],
            }
        }
        StorageTransactionResultForm::CommittedWriteReceipt {
            table_schema,
            fenced,
        } => StorageTransactionResponseView::CommittedWrite {
            applied_operation_count: 1,
            committed_at_unix_millis: DEFAULT_UNIX_MILLIS,
            authoritative_fencing_token: fenced
                .then(|| build_fencing_token(FencingTokenConstructorParamsOverrides::default())),
            retained_holding_kind: (table_schema.table_id() == StorageTableId::CiphertextIndex)
                .then_some(StorageHoldingKind::Obligated),
        },
    }
}

/// Optional field overrides for [`build_storage_transaction_request_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageTransactionRequestViewOverrides {
    /// Optional replacement fencing header.
    pub fencing: Option<StorageTransactionFencingView>,
    /// Optional replacement operation batch.
    pub operations: Option<Vec<StorageTableOperationView>>,
}

/// Builds a valid [`StorageTransactionRequestView`] aligned with [`DEFAULT_TRANSACTION_FORM`] defaults.
pub fn build_storage_transaction_request_view(
    overrides: StorageTransactionRequestViewOverrides,
) -> StorageTransactionRequestView {
    StorageTransactionRequestView {
        fencing: overrides
            .fencing
            .unwrap_or_else(|| valid_fencing_for_tx_form(DEFAULT_TRANSACTION_FORM)),
        operations: overrides
            .operations
            .unwrap_or_else(|| valid_operations_for_tx_form(DEFAULT_TRANSACTION_FORM)),
    }
}

/// Optional field overrides for [`build_storage_transaction_request_constructor_params`] and [`build_storage_transaction_request_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageTransactionRequestConstructorParamsOverrides {
    /// Optional replacement [`StorageTransactionForm`].
    pub form: Option<StorageTransactionForm>,
    /// Optional replacement [`StorageTransactionRequestView`].
    pub view: Option<StorageTransactionRequestView>,
}

/// Builds valid [`StorageTransactionRequestConstructorParams`] aligning default `view` with `form`.
pub fn build_storage_transaction_request_constructor_params(
    overrides: StorageTransactionRequestConstructorParamsOverrides,
) -> StorageTransactionRequestConstructorParams {
    let form = overrides.form.unwrap_or(DEFAULT_TRANSACTION_FORM);
    let view = overrides
        .view
        .unwrap_or_else(|| StorageTransactionRequestView {
            fencing: valid_fencing_for_tx_form(form),
            operations: valid_operations_for_tx_form(form),
        });
    StorageTransactionRequestConstructorParams { form, view }
}

/// Builds a valid real [`StorageTransactionRequestProduct`] via [`StorageTransactionRequestProduct::try_new`].
pub fn build_storage_transaction_request_product(
    overrides: StorageTransactionRequestConstructorParamsOverrides,
) -> StorageTransactionRequestProduct {
    StorageTransactionRequestProduct::try_new(build_storage_transaction_request_constructor_params(
        overrides,
    ))
    .expect(
        "built StorageTransactionRequestConstructorParams satisfy transaction request invariants",
    )
}

/// Optional field overrides for [`build_decode_storage_transaction_request_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeStorageTransactionRequestParamsOverrides {
    /// Optional replacement accepted [`StorageTransactionForm`].
    pub accepted_form: Option<StorageTransactionForm>,
}

/// Builds [`DecodeStorageTransactionRequestParams`].
pub fn build_decode_storage_transaction_request_params(
    overrides: DecodeStorageTransactionRequestParamsOverrides,
) -> DecodeStorageTransactionRequestParams {
    DecodeStorageTransactionRequestParams {
        accepted_form: overrides.accepted_form.unwrap_or(DEFAULT_TRANSACTION_FORM),
    }
}

/// Optional field overrides for [`build_decode_storage_transaction_request_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeStorageTransactionRequestSuccessReturnOverrides {
    /// Optional replacement decoded [`StorageTransactionRequestView`].
    pub view: Option<StorageTransactionRequestView>,
}

/// Builds [`DecodeStorageTransactionRequestSuccessReturn`].
pub fn build_decode_storage_transaction_request_success_return(
    overrides: DecodeStorageTransactionRequestSuccessReturnOverrides,
) -> DecodeStorageTransactionRequestSuccessReturn {
    DecodeStorageTransactionRequestSuccessReturn {
        view:
            overrides.view.unwrap_or_else(|| {
                build_storage_transaction_request_view(
                    StorageTransactionRequestViewOverrides::default(),
                )
            }),
    }
}

/// Optional variant override for [`build_storage_transaction_response_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageTransactionResponseViewOverrides {
    /// Optional replacement [`StorageTransactionResponseView`].
    pub view: Option<StorageTransactionResponseView>,
}

/// Builds a valid [`StorageTransactionResponseView`] aligned with `CommittedWriteReceipt` defaults.
pub fn build_storage_transaction_response_view(
    overrides: StorageTransactionResponseViewOverrides,
) -> StorageTransactionResponseView {
    overrides.view.unwrap_or_else(|| {
        valid_response_view_for_tx_result_form(StorageTransactionResultForm::from_request_form(
            DEFAULT_TRANSACTION_FORM,
        ))
    })
}

/// Optional field overrides for [`build_storage_transaction_response_constructor_params`] and [`build_storage_transaction_response_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageTransactionResponseConstructorParamsOverrides {
    /// Optional replacement [`StorageTransactionResultForm`].
    pub form: Option<StorageTransactionResultForm>,
    /// Optional replacement [`StorageTransactionResponseView`].
    pub view: Option<StorageTransactionResponseView>,
}

/// Builds valid [`StorageTransactionResponseConstructorParams`] aligning default `view` with `form`.
pub fn build_storage_transaction_response_constructor_params(
    overrides: StorageTransactionResponseConstructorParamsOverrides,
) -> StorageTransactionResponseConstructorParams {
    let form = overrides.form.unwrap_or_else(|| {
        StorageTransactionResultForm::from_request_form(DEFAULT_TRANSACTION_FORM)
    });
    let view = overrides
        .view
        .unwrap_or_else(|| valid_response_view_for_tx_result_form(form));
    StorageTransactionResponseConstructorParams { form, view }
}

/// Builds a valid real [`StorageTransactionResponseProduct`] via [`StorageTransactionResponseProduct::try_new`].
pub fn build_storage_transaction_response_product(
    overrides: StorageTransactionResponseConstructorParamsOverrides,
) -> StorageTransactionResponseProduct {
    StorageTransactionResponseProduct::try_new(
        build_storage_transaction_response_constructor_params(overrides),
    )
    .expect("built StorageTransactionResponseConstructorParams satisfy response invariants")
}

/// Optional field overrides for [`build_decode_storage_transaction_response_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeStorageTransactionResponseParamsOverrides {
    /// Optional replacement accepted [`StorageTransactionResultForm`].
    pub accepted_form: Option<StorageTransactionResultForm>,
    /// Optional replacement `expected_request_form`.
    pub expected_request_form: Option<Option<StorageTransactionForm>>,
}

/// Builds [`DecodeStorageTransactionResponseParams`].
pub fn build_decode_storage_transaction_response_params(
    overrides: DecodeStorageTransactionResponseParamsOverrides,
) -> DecodeStorageTransactionResponseParams {
    DecodeStorageTransactionResponseParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            StorageTransactionResultForm::from_request_form(DEFAULT_TRANSACTION_FORM)
        }),
        expected_request_form: overrides
            .expected_request_form
            .unwrap_or(Some(DEFAULT_TRANSACTION_FORM)),
    }
}

/// Optional field overrides for [`build_decode_storage_transaction_response_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeStorageTransactionResponseSuccessReturnOverrides {
    /// Optional replacement decoded [`StorageTransactionResponseView`].
    pub view: Option<StorageTransactionResponseView>,
}

/// Builds [`DecodeStorageTransactionResponseSuccessReturn`].
pub fn build_decode_storage_transaction_response_success_return(
    overrides: DecodeStorageTransactionResponseSuccessReturnOverrides,
) -> DecodeStorageTransactionResponseSuccessReturn {
    DecodeStorageTransactionResponseSuccessReturn {
        view: overrides.view.unwrap_or_else(|| {
            build_storage_transaction_response_view(
                StorageTransactionResponseViewOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_single_use_checkpoint_ticket_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseCheckpointTicketViewOverrides {
    /// Optional replacement `32`-byte `presence_nonce`.
    pub presence_nonce: Option<[u8; STORAGE_PRESENCE_NONCE_BYTES]>,
    /// Optional replacement `64`-byte `migration_target_commitment`.
    pub migration_target_commitment: Option<[u8; STORAGE_BYTES64_WIDTH]>,
    /// Optional replacement `issued_at_unix_millis`.
    pub issued_at_unix_millis: Option<u64>,
}

/// Builds a valid [`SingleUseCheckpointTicketView`].
pub fn build_single_use_checkpoint_ticket_view(
    overrides: SingleUseCheckpointTicketViewOverrides,
) -> SingleUseCheckpointTicketView {
    SingleUseCheckpointTicketView {
        presence_nonce: overrides
            .presence_nonce
            .unwrap_or([0x71_u8; STORAGE_PRESENCE_NONCE_BYTES]),
        migration_target_commitment: overrides
            .migration_target_commitment
            .unwrap_or([0x72_u8; STORAGE_BYTES64_WIDTH]),
        issued_at_unix_millis: overrides
            .issued_at_unix_millis
            .unwrap_or(DEFAULT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_single_use_storage_checkpoint_ticket_constructor_params`] and [`build_single_use_storage_checkpoint_ticket`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseStorageCheckpointTicketConstructorParamsOverrides {
    /// Optional replacement migration [`StorageCheckpointForm`].
    pub checkpoint_form: Option<StorageCheckpointForm>,
    /// Optional replacement [`SingleUseCheckpointTicketView`].
    pub view: Option<SingleUseCheckpointTicketView>,
}

/// Builds valid [`SingleUseStorageCheckpointTicketConstructorParams`].
pub fn build_single_use_storage_checkpoint_ticket_constructor_params(
    overrides: SingleUseStorageCheckpointTicketConstructorParamsOverrides,
) -> SingleUseStorageCheckpointTicketConstructorParams {
    SingleUseStorageCheckpointTicketConstructorParams {
        checkpoint_form: overrides
            .checkpoint_form
            .unwrap_or(DEFAULT_MIGRATION_CHECKPOINT_FORM),
        view: overrides.view.unwrap_or_else(|| {
            build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides::default(),
            )
        }),
    }
}

/// Builds a valid real move-only [`SingleUseStorageCheckpointTicket`] via [`SingleUseStorageCheckpointTicket::try_new`].
pub fn build_single_use_storage_checkpoint_ticket(
    overrides: SingleUseStorageCheckpointTicketConstructorParamsOverrides,
) -> SingleUseStorageCheckpointTicket {
    SingleUseStorageCheckpointTicket::try_new(
        build_single_use_storage_checkpoint_ticket_constructor_params(overrides),
    )
    .expect("built SingleUseStorageCheckpointTicketConstructorParams satisfy ticket invariants")
}

/// Optional field overrides for [`build_decode_single_use_storage_checkpoint_ticket_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeSingleUseStorageCheckpointTicketParamsOverrides {
    /// Optional replacement accepted migration [`StorageCheckpointForm`].
    pub accepted_form: Option<StorageCheckpointForm>,
}

/// Builds [`DecodeSingleUseStorageCheckpointTicketParams`].
pub fn build_decode_single_use_storage_checkpoint_ticket_params(
    overrides: DecodeSingleUseStorageCheckpointTicketParamsOverrides,
) -> DecodeSingleUseStorageCheckpointTicketParams {
    DecodeSingleUseStorageCheckpointTicketParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(DEFAULT_MIGRATION_CHECKPOINT_FORM),
    }
}

/// Optional field overrides for [`build_single_use_storage_checkpoint_ticket_commit_outcome`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SingleUseStorageCheckpointTicketCommitOutcomeOverrides {
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
    /// Optional replacement `checkpoint_form`.
    pub checkpoint_form: Option<StorageCheckpointForm>,
    /// Optional replacement `ticket_view`.
    pub ticket_view: Option<SingleUseCheckpointTicketView>,
}

/// Builds [`SingleUseStorageCheckpointTicketCommitOutcome`].
pub fn build_single_use_storage_checkpoint_ticket_commit_outcome(
    overrides: SingleUseStorageCheckpointTicketCommitOutcomeOverrides,
) -> SingleUseStorageCheckpointTicketCommitOutcome {
    let checkpoint_form = overrides
        .checkpoint_form
        .unwrap_or(DEFAULT_MIGRATION_CHECKPOINT_FORM);
    let default_su_form = checkpoint_form
        .single_use_ticket_form()
        .expect("default migration checkpoint form carries single_use_ticket_form");
    SingleUseStorageCheckpointTicketCommitOutcome {
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(default_su_form),
                commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
            })
        }),
        checkpoint_form,
        ticket_view: overrides.ticket_view.unwrap_or_else(|| {
            build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_single_use_storage_checkpoint_ticket_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SingleUseStorageCheckpointTicketCommitErrorOverrides {
    /// Optional replacement refusal `reason`.
    pub reason: Option<StorageDeclarationError>,
    /// Optional replacement move-only `unconsumed` ticket.
    pub unconsumed: Option<SingleUseStorageCheckpointTicket>,
}

/// Builds a real move-only [`SingleUseStorageCheckpointTicketCommitError`] preserving `unconsumed` intact.
pub fn build_single_use_storage_checkpoint_ticket_commit_error(
    overrides: SingleUseStorageCheckpointTicketCommitErrorOverrides,
) -> SingleUseStorageCheckpointTicketCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_single_use_storage_checkpoint_ticket(
            SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
        )
    });
    match overrides.reason {
        Some(reason) => SingleUseStorageCheckpointTicketCommitError {
            inner: Box::new(SingleUseCheckpointTicketCommitErrorState { reason, unconsumed }),
        },
        None => unconsumed
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            })
            .expect_err(
                "unscoped presence-nonce migration ticket refuses HolderAssistedGrantEmission",
            ),
    }
}
