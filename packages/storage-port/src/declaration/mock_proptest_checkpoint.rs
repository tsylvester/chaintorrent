//! Multi-sample deterministic seeded `proptest` form builders (`arb_*`) and sample-batch emitters for
//! [`SingleUseStorageCheckpointTicket`], [`StorageCheckpointRequestProduct`], and
//! [`StorageCheckpointResponseProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use proptest::prelude::{BoxedStrategy, Strategy, any};
use proptest::strategy::Union;

use super::interface::{
    MAX_CHECKPOINT_TABLE_SCHEMAS, MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH,
    STORAGE_PRESENCE_NONCE_BYTES,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTableSchemaForm,
};
use super::interface_products::{
    SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketConstructorParams, StorageCheckpointRequestConstructorParams,
    StorageCheckpointRequestProduct, StorageCheckpointRequestView,
    StorageCheckpointResponseConstructorParams, StorageCheckpointResponseProduct,
    StorageCheckpointResponseView,
};
use super::mock::DEFAULT_MIGRATION_CHECKPOINT_FORM;
use super::mock_proptest::{
    StorageFormSampleParams, arb_non_zero_bytes, arb_unix_millis, draw_seeded_samples,
    ticket_bearing_checkpoint_forms,
};

/// Emits valid move-only [`SingleUseStorageCheckpointTicket`] instances for a ticket-bearing migration `checkpoint_form`.
pub fn arb_single_use_storage_checkpoint_ticket_for_form(
    checkpoint_form: StorageCheckpointForm,
) -> BoxedStrategy<SingleUseStorageCheckpointTicket> {
    let target_form = if checkpoint_form.requires_single_use_ticket() {
        checkpoint_form
    } else {
        DEFAULT_MIGRATION_CHECKPOINT_FORM
    };
    (
        arb_non_zero_bytes::<STORAGE_PRESENCE_NONCE_BYTES>(),
        arb_non_zero_bytes::<STORAGE_BYTES64_WIDTH>(),
        arb_unix_millis(),
    )
        .prop_map(
            move |(presence_nonce, migration_target_commitment, issued_at_unix_millis)| {
                SingleUseStorageCheckpointTicket::try_new(
                    SingleUseStorageCheckpointTicketConstructorParams {
                        checkpoint_form: target_form,
                        view: SingleUseCheckpointTicketView {
                            presence_nonce,
                            migration_target_commitment,
                            issued_at_unix_millis,
                        },
                    },
                )
                .expect("arb_single_use_storage_checkpoint_ticket_for_form constructs valid ticket")
            },
        )
        .boxed()
}

/// Emits valid move-only [`SingleUseStorageCheckpointTicket`] instances across all `12` ticket-bearing [`StorageCheckpointForm`] variants.
pub fn arb_single_use_storage_checkpoint_ticket() -> BoxedStrategy<SingleUseStorageCheckpointTicket>
{
    Union::new(
        ticket_bearing_checkpoint_forms()
            .into_iter()
            .map(arb_single_use_storage_checkpoint_ticket_for_form),
    )
    .boxed()
}

/// Emits valid [`StorageCheckpointRequestProduct`] instances for `form` covering `1..=17` table schemas.
pub fn arb_storage_checkpoint_request_for_form(
    form: StorageCheckpointForm,
) -> BoxedStrategy<StorageCheckpointRequestProduct> {
    let expected_ver = form.source_or_active_version();
    let matching_schemas: Vec<StorageTableSchemaForm> = StorageTableSchemaForm::ALL
        .into_iter()
        .filter(|s| s.schema_version() == expected_ver)
        .collect();
    let max_len = matching_schemas.len().min(MAX_CHECKPOINT_TABLE_SCHEMAS);
    (
        1_usize..=max_len,
        arb_non_zero_bytes::<STORAGE_BYTES64_WIDTH>(),
        arb_unix_millis(),
        any::<Option<u64>>(),
    )
        .prop_map(move |(schema_count, checkpoint_id_bytes64, ts, opt_seq)| {
            let table_schemas: BTreeSet<StorageTableSchemaForm> = matching_schemas
                .iter()
                .copied()
                .take(schema_count)
                .collect();
            let fencing_token = opt_seq.map(|raw| {
                build_fencing_token(FencingTokenConstructorParamsOverrides {
                    sequence: Some(raw.max(1)),
                })
            });
            StorageCheckpointRequestProduct::try_new(StorageCheckpointRequestConstructorParams {
                form,
                view: StorageCheckpointRequestView {
                    idempotency_key: build_stage_idempotency_key(
                        StageIdempotencyKeyConstructorParamsOverrides {
                            issued_at_unix_millis: Some(ts),
                            ..StageIdempotencyKeyConstructorParamsOverrides::default()
                        },
                    ),
                    fencing_token,
                    input_fingerprint: build_input_fingerprint(
                        InputFingerprintConstructorParamsOverrides::default(),
                    ),
                    checkpoint_id_bytes64,
                    requested_at_unix_millis: ts,
                    table_schemas,
                },
            })
            .expect("arb_storage_checkpoint_request_for_form constructs valid checkpoint request")
        })
        .boxed()
}

/// Emits valid [`StorageCheckpointRequestProduct`] instances across all `30` [`StorageCheckpointForm::ALL`] variants.
pub fn arb_storage_checkpoint_request() -> BoxedStrategy<StorageCheckpointRequestProduct> {
    Union::new(
        StorageCheckpointForm::ALL
            .into_iter()
            .map(arb_storage_checkpoint_request_for_form),
    )
    .boxed()
}

/// Emits deterministic boundary and seeded [`StorageCheckpointRequestProduct`] samples for `form`.
pub fn build_storage_checkpoint_request_form_samples(
    form: StorageCheckpointForm,
    params: StorageFormSampleParams,
) -> Vec<StorageCheckpointRequestProduct> {
    let expected_ver = form.source_or_active_version();
    let all_matching: BTreeSet<StorageTableSchemaForm> = StorageTableSchemaForm::ALL
        .into_iter()
        .filter(|s| s.schema_version() == expected_ver)
        .collect();
    let single_schema: BTreeSet<StorageTableSchemaForm> =
        all_matching.iter().copied().take(1).collect();
    let mut out = vec![
        StorageCheckpointRequestProduct::try_new(StorageCheckpointRequestConstructorParams {
            form,
            view: StorageCheckpointRequestView {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides::default(),
                ),
                fencing_token: None,
                input_fingerprint: build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides::default(),
                ),
                checkpoint_id_bytes64: [1_u8; STORAGE_BYTES64_WIDTH],
                requested_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                table_schemas: single_schema,
            },
        })
        .expect("min checkpoint request sample succeeds"),
        StorageCheckpointRequestProduct::try_new(StorageCheckpointRequestConstructorParams {
            form,
            view: StorageCheckpointRequestView {
                idempotency_key: build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides::default(),
                ),
                fencing_token: Some(build_fencing_token(
                    FencingTokenConstructorParamsOverrides::default(),
                )),
                input_fingerprint: build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides::default(),
                ),
                checkpoint_id_bytes64: [u8::MAX; STORAGE_BYTES64_WIDTH],
                requested_at_unix_millis: u64::MAX,
                table_schemas: all_matching,
            },
        })
        .expect("max checkpoint request sample succeeds"),
    ];
    out.extend(draw_seeded_samples(
        arb_storage_checkpoint_request_for_form(form),
        params,
        form.wire_code(),
    ));
    out
}

/// Emits valid [`StorageCheckpointResponseProduct`] instances for `form` covering `1..=17` verified tables.
pub fn arb_storage_checkpoint_response_for_form(
    form: StorageCheckpointResultForm,
) -> BoxedStrategy<StorageCheckpointResponseProduct> {
    let max_tables = u16::try_from(MAX_CHECKPOINT_TABLE_SCHEMAS).unwrap_or(17_u16);
    (
        arb_non_zero_bytes::<STORAGE_BYTES64_WIDTH>(),
        arb_unix_millis(),
        any::<Option<u64>>(),
        1_u16..=max_tables,
        arb_non_zero_bytes::<STORAGE_BYTES64_WIDTH>(),
    )
        .prop_map(
            move |(
                checkpoint_id_bytes64,
                completed_at_unix_millis,
                opt_seq,
                count,
                state_digest,
            )| {
                StorageCheckpointResponseProduct::try_new(
                    StorageCheckpointResponseConstructorParams {
                        form,
                        view: StorageCheckpointResponseView {
                            checkpoint_id_bytes64,
                            completed_at_unix_millis,
                            authoritative_fencing_token: opt_seq.map(|raw| {
                                build_fencing_token(FencingTokenConstructorParamsOverrides {
                                    sequence: Some(raw.max(1)),
                                })
                            }),
                            verified_table_count: count,
                            state_digest_bytes64: state_digest,
                        },
                    },
                )
                .expect("arb_storage_checkpoint_response_for_form constructs valid response")
            },
        )
        .boxed()
}

/// Emits valid [`StorageCheckpointResponseProduct`] instances across all `30` [`StorageCheckpointResultForm::ALL`] variants.
pub fn arb_storage_checkpoint_response() -> BoxedStrategy<StorageCheckpointResponseProduct> {
    Union::new(
        StorageCheckpointResultForm::ALL
            .into_iter()
            .map(arb_storage_checkpoint_response_for_form),
    )
    .boxed()
}

/// Emits deterministic boundary and seeded [`StorageCheckpointResponseProduct`] samples for `form`.
pub fn build_storage_checkpoint_response_form_samples(
    form: StorageCheckpointResultForm,
    params: StorageFormSampleParams,
) -> Vec<StorageCheckpointResponseProduct> {
    let max_tables = u16::try_from(MAX_CHECKPOINT_TABLE_SCHEMAS).unwrap_or(17_u16);
    let mut out = vec![
        StorageCheckpointResponseProduct::try_new(StorageCheckpointResponseConstructorParams {
            form,
            view: StorageCheckpointResponseView {
                checkpoint_id_bytes64: [1_u8; STORAGE_BYTES64_WIDTH],
                completed_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                authoritative_fencing_token: None,
                verified_table_count: 1,
                state_digest_bytes64: [2_u8; STORAGE_BYTES64_WIDTH],
            },
        })
        .expect("min checkpoint response sample succeeds"),
        StorageCheckpointResponseProduct::try_new(StorageCheckpointResponseConstructorParams {
            form,
            view: StorageCheckpointResponseView {
                checkpoint_id_bytes64: [u8::MAX; STORAGE_BYTES64_WIDTH],
                completed_at_unix_millis: u64::MAX,
                authoritative_fencing_token: Some(build_fencing_token(
                    FencingTokenConstructorParamsOverrides::default(),
                )),
                verified_table_count: max_tables,
                state_digest_bytes64: [0xFE_u8; STORAGE_BYTES64_WIDTH],
            },
        })
        .expect("max checkpoint response sample succeeds"),
    ];
    out.extend(draw_seeded_samples(
        arb_storage_checkpoint_response_for_form(form),
        params,
        form.wire_code(),
    ));
    out
}
