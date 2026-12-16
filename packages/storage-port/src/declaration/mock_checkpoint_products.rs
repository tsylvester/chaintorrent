//! Reusable `test-support` `Overrides` and `build_*` builders for [`StorageCheckpointRequestProduct`],
//! [`ValidatedCheckpointInvocationView`], [`StorageCheckpointInvocationInputs`], and
//! [`StorageCheckpointResponseProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};

use super::interface::STORAGE_BYTES64_WIDTH;
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTableSchemaForm,
};
use super::interface_products::{
    DecodeStorageCheckpointRequestParams, DecodeStorageCheckpointRequestSuccessReturn,
    DecodeStorageCheckpointResponseParams, DecodeStorageCheckpointResponseSuccessReturn,
    SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicket,
    StorageCheckpointInvocationInputs, StorageCheckpointRequestConstructorParams,
    StorageCheckpointRequestProduct, StorageCheckpointRequestView,
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResponseView, ValidatedCheckpointInvocationView,
};
use super::mock::{DEFAULT_CHECKPOINT_FORM, DEFAULT_TABLE_SCHEMA_FORM, DEFAULT_UNIX_MILLIS};
use super::mock_products::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides,
    build_single_use_storage_checkpoint_ticket,
};

/// Optional field overrides for [`build_storage_checkpoint_request_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageCheckpointRequestViewOverrides {
    /// Optional replacement `idempotency_key`.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `input_fingerprint`.
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `checkpoint_id_bytes64`.
    pub checkpoint_id_bytes64: Option<[u8; STORAGE_BYTES64_WIDTH]>,
    /// Optional replacement `requested_at_unix_millis`.
    pub requested_at_unix_millis: Option<u64>,
    /// Optional replacement `table_schemas`.
    pub table_schemas: Option<BTreeSet<StorageTableSchemaForm>>,
}

/// Builds a valid [`StorageCheckpointRequestView`].
pub fn build_storage_checkpoint_request_view(
    overrides: StorageCheckpointRequestViewOverrides,
) -> StorageCheckpointRequestView {
    StorageCheckpointRequestView {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        checkpoint_id_bytes64: overrides
            .checkpoint_id_bytes64
            .unwrap_or([0x81_u8; STORAGE_BYTES64_WIDTH]),
        requested_at_unix_millis: overrides
            .requested_at_unix_millis
            .unwrap_or(DEFAULT_UNIX_MILLIS),
        table_schemas: overrides
            .table_schemas
            .unwrap_or_else(|| BTreeSet::from([DEFAULT_TABLE_SCHEMA_FORM])),
    }
}

/// Optional field overrides for [`build_storage_checkpoint_request_constructor_params`] and [`build_storage_checkpoint_request_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageCheckpointRequestConstructorParamsOverrides {
    /// Optional replacement [`StorageCheckpointForm`].
    pub form: Option<StorageCheckpointForm>,
    /// Optional replacement [`StorageCheckpointRequestView`].
    pub view: Option<StorageCheckpointRequestView>,
}

/// Builds valid [`StorageCheckpointRequestConstructorParams`] aligning `table_schemas` version with `form`.
pub fn build_storage_checkpoint_request_constructor_params(
    overrides: StorageCheckpointRequestConstructorParamsOverrides,
) -> StorageCheckpointRequestConstructorParams {
    let form = overrides.form.unwrap_or(DEFAULT_CHECKPOINT_FORM);
    let expected_ver = form.source_or_active_version();
    let view = overrides.view.unwrap_or_else(|| {
        let schemas: BTreeSet<StorageTableSchemaForm> = StorageTableSchemaForm::ALL
            .into_iter()
            .filter(|s| s.schema_version() == expected_ver)
            .take(1)
            .collect();
        build_storage_checkpoint_request_view(StorageCheckpointRequestViewOverrides {
            table_schemas: Some(schemas),
            ..StorageCheckpointRequestViewOverrides::default()
        })
    });
    StorageCheckpointRequestConstructorParams { form, view }
}

/// Builds a valid real [`StorageCheckpointRequestProduct`] via [`StorageCheckpointRequestProduct::try_new`].
pub fn build_storage_checkpoint_request_product(
    overrides: StorageCheckpointRequestConstructorParamsOverrides,
) -> StorageCheckpointRequestProduct {
    StorageCheckpointRequestProduct::try_new(build_storage_checkpoint_request_constructor_params(
        overrides,
    ))
    .expect("built StorageCheckpointRequestConstructorParams satisfy checkpoint request invariants")
}

/// Optional field overrides for [`build_decode_storage_checkpoint_request_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeStorageCheckpointRequestParamsOverrides {
    /// Optional replacement accepted [`StorageCheckpointForm`].
    pub accepted_form: Option<StorageCheckpointForm>,
}

/// Builds [`DecodeStorageCheckpointRequestParams`].
pub fn build_decode_storage_checkpoint_request_params(
    overrides: DecodeStorageCheckpointRequestParamsOverrides,
) -> DecodeStorageCheckpointRequestParams {
    DecodeStorageCheckpointRequestParams {
        accepted_form: overrides.accepted_form.unwrap_or(DEFAULT_CHECKPOINT_FORM),
    }
}

/// Optional field overrides for [`build_decode_storage_checkpoint_request_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeStorageCheckpointRequestSuccessReturnOverrides {
    /// Optional replacement decoded [`StorageCheckpointRequestView`].
    pub view: Option<StorageCheckpointRequestView>,
}

/// Builds [`DecodeStorageCheckpointRequestSuccessReturn`].
pub fn build_decode_storage_checkpoint_request_success_return(
    overrides: DecodeStorageCheckpointRequestSuccessReturnOverrides,
) -> DecodeStorageCheckpointRequestSuccessReturn {
    DecodeStorageCheckpointRequestSuccessReturn {
        view: overrides.view.unwrap_or_else(|| {
            build_storage_checkpoint_request_view(StorageCheckpointRequestViewOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_validated_checkpoint_invocation_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedCheckpointInvocationViewOverrides {
    /// Optional replacement `request_view`.
    pub request_view: Option<StorageCheckpointRequestView>,
    /// Optional replacement `ticket_view`.
    pub ticket_view: Option<Option<SingleUseCheckpointTicketView>>,
}

/// Builds [`ValidatedCheckpointInvocationView`].
pub fn build_validated_checkpoint_invocation_view(
    overrides: ValidatedCheckpointInvocationViewOverrides,
) -> ValidatedCheckpointInvocationView {
    ValidatedCheckpointInvocationView {
        request_view: overrides.request_view.unwrap_or_else(|| {
            build_storage_checkpoint_request_view(StorageCheckpointRequestViewOverrides::default())
        }),
        ticket_view: overrides.ticket_view.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_storage_checkpoint_invocation_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StorageCheckpointInvocationInputsOverrides {
    /// Optional replacement `request`.
    pub request: Option<StorageCheckpointRequestProduct>,
    /// Optional replacement `migration_ticket`.
    pub migration_ticket: Option<Option<SingleUseStorageCheckpointTicket>>,
}

/// Builds move-only [`StorageCheckpointInvocationInputs`] aligning default `migration_ticket` presence with `request.form()`.
pub fn build_storage_checkpoint_invocation_inputs(
    overrides: StorageCheckpointInvocationInputsOverrides,
) -> StorageCheckpointInvocationInputs {
    let request = overrides.request.unwrap_or_else(|| {
        build_storage_checkpoint_request_product(
            StorageCheckpointRequestConstructorParamsOverrides::default(),
        )
    });
    let form = request.form();
    let migration_ticket = overrides.migration_ticket.unwrap_or_else(|| {
        form.requires_single_use_ticket().then(|| {
            build_single_use_storage_checkpoint_ticket(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                    checkpoint_form: Some(form),
                    view: None,
                },
            )
        })
    });
    StorageCheckpointInvocationInputs {
        request,
        migration_ticket,
    }
}

/// Optional field overrides for [`build_storage_checkpoint_response_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageCheckpointResponseViewOverrides {
    /// Optional replacement `checkpoint_id_bytes64`.
    pub checkpoint_id_bytes64: Option<[u8; STORAGE_BYTES64_WIDTH]>,
    /// Optional replacement `completed_at_unix_millis`.
    pub completed_at_unix_millis: Option<u64>,
    /// Optional replacement `authoritative_fencing_token`.
    pub authoritative_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `verified_table_count`.
    pub verified_table_count: Option<u16>,
    /// Optional replacement `state_digest_bytes64`.
    pub state_digest_bytes64: Option<[u8; STORAGE_BYTES64_WIDTH]>,
}

/// Builds a valid [`StorageCheckpointResponseView`].
pub fn build_storage_checkpoint_response_view(
    overrides: StorageCheckpointResponseViewOverrides,
) -> StorageCheckpointResponseView {
    StorageCheckpointResponseView {
        checkpoint_id_bytes64: overrides
            .checkpoint_id_bytes64
            .unwrap_or([0x81_u8; STORAGE_BYTES64_WIDTH]),
        completed_at_unix_millis: overrides
            .completed_at_unix_millis
            .unwrap_or(DEFAULT_UNIX_MILLIS),
        authoritative_fencing_token: overrides.authoritative_fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
        verified_table_count: overrides.verified_table_count.unwrap_or(1),
        state_digest_bytes64: overrides
            .state_digest_bytes64
            .unwrap_or([0x82_u8; STORAGE_BYTES64_WIDTH]),
    }
}

/// Optional field overrides for [`build_storage_checkpoint_response_constructor_params`] and [`build_storage_checkpoint_response_product`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageCheckpointResponseConstructorParamsOverrides {
    /// Optional replacement [`StorageCheckpointResultForm`].
    pub form: Option<StorageCheckpointResultForm>,
    /// Optional replacement [`StorageCheckpointResponseView`].
    pub view: Option<StorageCheckpointResponseView>,
}

/// Builds valid [`StorageCheckpointResponseConstructorParams`].
pub fn build_storage_checkpoint_response_constructor_params(
    overrides: StorageCheckpointResponseConstructorParamsOverrides,
) -> StorageCheckpointResponseConstructorParams {
    StorageCheckpointResponseConstructorParams {
        form: overrides.form.unwrap_or_else(|| {
            StorageCheckpointResultForm::from_request_form(DEFAULT_CHECKPOINT_FORM)
        }),
        view:
            overrides.view.unwrap_or_else(|| {
                build_storage_checkpoint_response_view(
                    StorageCheckpointResponseViewOverrides::default(),
                )
            }),
    }
}

/// Builds a valid real [`StorageCheckpointResponseProduct`] via [`StorageCheckpointResponseProduct::try_new`].
pub fn build_storage_checkpoint_response_product(
    overrides: StorageCheckpointResponseConstructorParamsOverrides,
) -> StorageCheckpointResponseProduct {
    StorageCheckpointResponseProduct::try_new(build_storage_checkpoint_response_constructor_params(
        overrides,
    ))
    .expect(
        "built StorageCheckpointResponseConstructorParams satisfy checkpoint response invariants",
    )
}

/// Optional field overrides for [`build_decode_storage_checkpoint_response_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeStorageCheckpointResponseParamsOverrides {
    /// Optional replacement accepted [`StorageCheckpointResultForm`].
    pub accepted_form: Option<StorageCheckpointResultForm>,
    /// Optional replacement `expected_request_form`.
    pub expected_request_form: Option<Option<StorageCheckpointForm>>,
}

/// Builds [`DecodeStorageCheckpointResponseParams`].
pub fn build_decode_storage_checkpoint_response_params(
    overrides: DecodeStorageCheckpointResponseParamsOverrides,
) -> DecodeStorageCheckpointResponseParams {
    DecodeStorageCheckpointResponseParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            StorageCheckpointResultForm::from_request_form(DEFAULT_CHECKPOINT_FORM)
        }),
        expected_request_form: overrides
            .expected_request_form
            .unwrap_or(Some(DEFAULT_CHECKPOINT_FORM)),
    }
}

/// Optional field overrides for [`build_decode_storage_checkpoint_response_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeStorageCheckpointResponseSuccessReturnOverrides {
    /// Optional replacement decoded [`StorageCheckpointResponseView`].
    pub view: Option<StorageCheckpointResponseView>,
}

/// Builds [`DecodeStorageCheckpointResponseSuccessReturn`].
pub fn build_decode_storage_checkpoint_response_success_return(
    overrides: DecodeStorageCheckpointResponseSuccessReturnOverrides,
) -> DecodeStorageCheckpointResponseSuccessReturn {
    DecodeStorageCheckpointResponseSuccessReturn {
        view:
            overrides.view.unwrap_or_else(|| {
                build_storage_checkpoint_response_view(
                    StorageCheckpointResponseViewOverrides::default(),
                )
            }),
    }
}
