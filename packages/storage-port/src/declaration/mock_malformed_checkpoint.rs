//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for
//! [`SingleUseStorageCheckpointTicket`], [`StorageCheckpointRequestProduct`], and
//! [`StorageCheckpointResponseProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;

use super::interface::{
    MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES, MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES,
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, STORAGE_BYTES64_WIDTH,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTableSchemaForm,
};
use super::interface_products::{
    SingleUseStorageCheckpointTicket, StorageCheckpointRequestProduct,
    StorageCheckpointResponseProduct,
};
use super::mock::{DEFAULT_MIGRATION_CHECKPOINT_FORM, DEFAULT_UNIX_MILLIS};
use super::mock_malformed::assemble_malformed_versioned_product_strategy;
use super::mock_products::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides,
    StorageCheckpointRequestConstructorParamsOverrides,
    StorageCheckpointResponseConstructorParamsOverrides,
    build_single_use_storage_checkpoint_ticket, build_storage_checkpoint_request_product,
    build_storage_checkpoint_response_product,
};
use super::mock_proptest::ticket_bearing_checkpoint_forms;
use super::wire_codec::FrameWriter;

/// Shrinking malformed-encoding `proptest` generator for [`SingleUseStorageCheckpointTicket`] under `checkpoint_form`.
pub fn arb_malformed_single_use_storage_checkpoint_ticket_for_form(
    checkpoint_form: StorageCheckpointForm,
) -> BoxedStrategy<SingleUseStorageCheckpointTicket> {
    let migration_form = if checkpoint_form.requires_single_use_ticket() {
        checkpoint_form
    } else {
        DEFAULT_MIGRATION_CHECKPOINT_FORM
    };
    let seed_ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(migration_form),
            view: None,
        },
    );
    let valid_bytes = seed_ticket.wrapper.expose_secret_bytes().to_vec();
    let expected_su_form = migration_form
        .single_use_ticket_form()
        .expect("migration form carries single_use_ticket_form");
    let mismatched_migration_form = ticket_bearing_checkpoint_forms()
        .into_iter()
        .find(|candidate| *candidate != migration_form)
        .expect("12 distinct migration checkpoint forms exist");

    let valid_for_bad_ver = valid_bytes.clone();
    let bad_ver_arm = (2_u8..=u8::MAX).prop_map(move |bad_ver| {
        let mut b = valid_for_bad_ver.clone();
        b[0] = bad_ver;
        (0_u8, b)
    });
    let zero_ver_bytes = {
        let mut b = valid_bytes.clone();
        b[0] = 0_u8;
        b
    };
    let bad_hdr_bytes = {
        let mut b = valid_bytes.clone();
        b[1] = 0_u8;
        b
    };
    let mismatched_hdr_bytes = {
        let mut b = valid_bytes.clone();
        b[1] = mismatched_migration_form.wire_code();
        b
    };
    let zero_nonce_bytes = {
        let mut b = valid_bytes.clone();
        b[5..37].fill(0_u8);
        b
    };
    let zero_commit_bytes = {
        let mut b = valid_bytes.clone();
        b[37..101].fill(0_u8);
        b
    };
    let zero_ts_bytes = {
        let mut b = valid_bytes;
        b[101..109].fill(0_u8);
        b
    };

    prop_oneof![
        bad_ver_arm,
        Just((0_u8, zero_ver_bytes)),
        Just((0_u8, bad_hdr_bytes)),
        Just((0_u8, mismatched_hdr_bytes)),
        Just((0_u8, zero_nonce_bytes)),
        Just((0_u8, zero_commit_bytes)),
        Just((0_u8, zero_ts_bytes)),
        Just((1_u8, vec![0x55_u8; 32])),
        Just((
            2_u8,
            vec![0x66_u8; SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES]
        )),
    ]
    .prop_map(move |(mode, payload)| match mode {
        1_u8 => {
            let wrong_len_form = SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: payload.len(),
            };
            SingleUseStorageCheckpointTicket {
                checkpoint_form,
                wrapper: SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: wrong_len_form,
                    material: SingleUseMaterial::Public(payload),
                })
                .expect("wrong-length public single-use wrapper constructs cleanly"),
            }
        }
        2_u8 => {
            let secret_form = SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: payload.len(),
            };
            SingleUseStorageCheckpointTicket {
                checkpoint_form,
                wrapper: SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
                    material: SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(payload),
                        },
                    )),
                })
                .expect("secret-scoped single-use wrapper constructs cleanly"),
            }
        }
        _ => SingleUseStorageCheckpointTicket {
            checkpoint_form,
            wrapper: SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: expected_su_form,
                material: SingleUseMaterial::Public(payload),
            })
            .expect("109-byte public single-use wrapper constructs cleanly"),
        },
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator across all `12` ticket-bearing [`StorageCheckpointForm`] variants.
pub fn arb_malformed_single_use_storage_checkpoint_ticket()
-> BoxedStrategy<SingleUseStorageCheckpointTicket> {
    Union::new(
        ticket_bearing_checkpoint_forms()
            .into_iter()
            .map(arb_malformed_single_use_storage_checkpoint_ticket_for_form),
    )
    .boxed()
}

fn build_cp_request_malformed_body_bytes(
    form: StorageCheckpointForm,
    zero_checkpoint_id: bool,
) -> Vec<u8> {
    let mut writer = FrameWriter::with_v1_header(
        form.wire_code(),
        MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES,
    );
    writer
        .write_stage_idempotency_key(&build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides::default(),
        ))
        .expect("stage idempotency key writes within ceiling");
    writer
        .write_optional_fencing_token(None)
        .expect("optional fencing token writes within ceiling");
    writer
        .write_input_fingerprint(&build_input_fingerprint(
            InputFingerprintConstructorParamsOverrides::default(),
        ))
        .expect("input fingerprint writes within ceiling");
    let cp_id = if zero_checkpoint_id {
        [0_u8; STORAGE_BYTES64_WIDTH]
    } else {
        [0x51_u8; STORAGE_BYTES64_WIDTH]
    };
    writer
        .write_raw_slice(&cp_id)
        .expect("checkpoint id writes within ceiling");
    writer
        .write_u64_be(DEFAULT_UNIX_MILLIS)
        .expect("timestamp writes within ceiling");
    if zero_checkpoint_id {
        writer
            .write_u16_be(1_u16)
            .expect("table count writes within ceiling");
        writer
            .write_u8(StorageTableSchemaForm::ALL[0].wire_code())
            .expect("table schema code writes within ceiling");
    } else {
        writer
            .write_u16_be(2_u16)
            .expect("table count writes within ceiling");
        writer
            .write_u8(StorageTableSchemaForm::ALL[1].wire_code())
            .expect("descending first table schema code writes within ceiling");
        writer
            .write_u8(StorageTableSchemaForm::ALL[0].wire_code())
            .expect("descending second table schema code writes within ceiling");
    }
    writer
        .finish()
        .expect("malformed checkpoint request fits within ceiling")
}

/// Shrinking malformed-encoding `proptest` generator for [`StorageCheckpointRequestProduct`] under `form`.
pub fn arb_malformed_storage_checkpoint_request_for_form(
    form: StorageCheckpointForm,
) -> BoxedStrategy<StorageCheckpointRequestProduct> {
    assemble_malformed_versioned_product_strategy(
        form,
        &StorageCheckpointForm::ALL,
        MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES,
        |candidate| {
            build_storage_checkpoint_request_product(
                StorageCheckpointRequestConstructorParamsOverrides {
                    form: Some(candidate),
                    view: None,
                },
            )
            .canonical_bytes
        },
        vec![
            build_cp_request_malformed_body_bytes(form, true),
            build_cp_request_malformed_body_bytes(form, false),
        ],
        |target_form, canonical_bytes| StorageCheckpointRequestProduct {
            form: target_form,
            canonical_bytes,
        },
    )
}

/// Shrinking malformed-encoding `proptest` generator across all `30` [`StorageCheckpointForm::ALL`] variants.
pub fn arb_malformed_storage_checkpoint_request() -> BoxedStrategy<StorageCheckpointRequestProduct>
{
    Union::new(
        StorageCheckpointForm::ALL
            .into_iter()
            .map(arb_malformed_storage_checkpoint_request_for_form),
    )
    .boxed()
}

fn build_cp_response_domain_violation_bytes(form: StorageCheckpointResultForm) -> Vec<u8> {
    let mut writer = FrameWriter::with_v1_header(
        form.wire_code(),
        MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES,
    );
    writer
        .write_raw_slice(&[0x61_u8; STORAGE_BYTES64_WIDTH])
        .expect("checkpoint id writes within ceiling");
    writer
        .write_u64_be(0_u64)
        .expect("zero timestamp writes within ceiling");
    writer
        .write_optional_fencing_token(None)
        .expect("optional fencing token writes within ceiling");
    writer
        .write_u16_be(0_u16)
        .expect("zero verified_table_count writes within ceiling");
    writer
        .write_raw_slice(&[0x72_u8; STORAGE_BYTES64_WIDTH])
        .expect("state digest writes within ceiling");
    writer
        .finish()
        .expect("domain-violating checkpoint response fits within ceiling")
}

/// Shrinking malformed-encoding `proptest` generator for [`StorageCheckpointResponseProduct`] under `form`.
pub fn arb_malformed_storage_checkpoint_response_for_form(
    form: StorageCheckpointResultForm,
) -> BoxedStrategy<StorageCheckpointResponseProduct> {
    assemble_malformed_versioned_product_strategy(
        form,
        &StorageCheckpointResultForm::ALL,
        MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES,
        |candidate| {
            build_storage_checkpoint_response_product(
                StorageCheckpointResponseConstructorParamsOverrides {
                    form: Some(candidate),
                    view: None,
                },
            )
            .canonical_bytes
        },
        vec![build_cp_response_domain_violation_bytes(form)],
        |target_form, canonical_bytes| StorageCheckpointResponseProduct {
            form: target_form,
            canonical_bytes,
        },
    )
}

/// Shrinking malformed-encoding `proptest` generator across all `30` [`StorageCheckpointResultForm::ALL`] variants.
pub fn arb_malformed_storage_checkpoint_response() -> BoxedStrategy<StorageCheckpointResponseProduct>
{
    Union::new(
        StorageCheckpointResultForm::ALL
            .into_iter()
            .map(arb_malformed_storage_checkpoint_response_for_form),
    )
    .boxed()
}
