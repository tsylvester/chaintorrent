//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) across all five owned storage
//! boundary product wrappers.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use super::interface::{
    InternalCorruptFrameBytesStrategy, MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES,
    MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES, MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
    MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES, SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    StorageEncodingVersion,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTransactionForm,
    StorageTransactionResultForm,
};
use super::interface_products::{
    SingleUseStorageCheckpointTicket, StorageCheckpointRequestProduct,
    StorageCheckpointResponseProduct, StorageTransactionRequestProduct,
    StorageTransactionResponseProduct,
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
use super::mock_proptest::ticket_bearing_checkpoint_forms;

fn arb_corrupt_canonical_frame(
    seed_canonical: Vec<u8>,
    max_encoded_bytes: usize,
) -> InternalCorruptFrameBytesStrategy {
    let empty_arm = Just(Vec::new());
    let tail_for_bad_ver = seed_canonical.get(1..).unwrap_or_default().to_vec();
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |bad_ver| {
        let mut out = Vec::with_capacity(1 + tail_for_bad_ver.len());
        out.push(bad_ver);
        out.extend_from_slice(&tail_for_bad_ver);
        out
    });
    let truncated_len = seed_canonical.len().saturating_sub(1).max(1);
    let seed_for_trunc = seed_canonical.clone();
    let truncated_arm = (1_usize..=truncated_len).prop_map(move |cut| {
        seed_for_trunc[..cut.min(seed_for_trunc.len().saturating_sub(1)).max(1)].to_vec()
    });
    let seed_for_trail = seed_canonical.clone();
    let trailing_arm = collection::vec(any::<u8>(), 1..=8).prop_map(move |extra| {
        let mut out = seed_for_trail.clone();
        out.extend_from_slice(&extra);
        out
    });
    let over_ceiling_arm = Just({
        let mut out = vec![StorageEncodingVersion::V1.wire_code()];
        out.resize(max_encoded_bytes + 1, 0xAA_u8);
        out
    });
    let bad_form_header_arm = Just({
        let mut out = seed_canonical.clone();
        if out.len() >= 2 {
            out[1] = 0_u8;
        }
        out
    });
    let mismatched_form_header_arm = Just({
        let mut out = seed_canonical.clone();
        if out.len() >= 2 {
            out[1] = if out[1] == 1_u8 { 2_u8 } else { 1_u8 };
        }
        out
    });
    let zeroed_body_arm = Just({
        let mut out = vec![StorageEncodingVersion::V1.wire_code()];
        if let Some(&hdr) = seed_canonical.get(1) {
            out.push(hdr);
        }
        out.resize(seed_canonical.len().max(3), 0_u8);
        out
    });
    prop_oneof![
        empty_arm,
        bad_version_arm,
        truncated_arm,
        trailing_arm,
        over_ceiling_arm,
        bad_form_header_arm,
        mismatched_form_header_arm,
        zeroed_body_arm,
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`StorageTransactionRequestProduct`] under `form`.
pub fn arb_malformed_storage_transaction_request_for_form(
    form: StorageTransactionForm,
) -> BoxedStrategy<StorageTransactionRequestProduct> {
    let seed_product = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let other_form = StorageTransactionForm::ALL
        .into_iter()
        .find(|candidate| *candidate != form)
        .unwrap_or(form);
    let other_valid_bytes = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(other_form),
            view: None,
        },
    )
    .canonical_bytes;
    let fencing_or_mutation_corrupt = {
        let mut raw = other_valid_bytes.clone();
        if raw.len() >= 2 {
            raw[1] = form.wire_code();
        }
        raw
    };
    prop_oneof![
        arb_corrupt_canonical_frame(
            seed_product.canonical_bytes,
            MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
        )
        .prop_map(move |canonical_bytes| StorageTransactionRequestProduct {
            form,
            canonical_bytes,
        }),
        Just(StorageTransactionRequestProduct {
            form,
            canonical_bytes: other_valid_bytes,
        }),
        Just(StorageTransactionRequestProduct {
            form,
            canonical_bytes: fencing_or_mutation_corrupt,
        }),
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator across all `51` [`StorageTransactionForm::ALL`] variants.
pub fn arb_malformed_storage_transaction_request() -> BoxedStrategy<StorageTransactionRequestProduct>
{
    Union::new(
        StorageTransactionForm::ALL
            .into_iter()
            .map(arb_malformed_storage_transaction_request_for_form),
    )
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`StorageTransactionResponseProduct`] under `form`.
pub fn arb_malformed_storage_transaction_response_for_form(
    form: StorageTransactionResultForm,
) -> BoxedStrategy<StorageTransactionResponseProduct> {
    let seed_product = build_storage_transaction_response_product(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let other_form = StorageTransactionResultForm::ALL
        .into_iter()
        .find(|candidate| *candidate != form)
        .unwrap_or(form);
    let other_valid_bytes = build_storage_transaction_response_product(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(other_form),
            view: None,
        },
    )
    .canonical_bytes;
    let header_patched_mismatch = {
        let mut raw = other_valid_bytes.clone();
        if raw.len() >= 2 {
            raw[1] = form.wire_code();
        }
        raw
    };
    prop_oneof![
        arb_corrupt_canonical_frame(
            seed_product.canonical_bytes,
            MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES,
        )
        .prop_map(move |canonical_bytes| StorageTransactionResponseProduct {
            form,
            canonical_bytes,
        }),
        Just(StorageTransactionResponseProduct {
            form,
            canonical_bytes: other_valid_bytes,
        }),
        Just(StorageTransactionResponseProduct {
            form,
            canonical_bytes: header_patched_mismatch,
        }),
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator across all `51` [`StorageTransactionResultForm::ALL`] variants.
pub fn arb_malformed_storage_transaction_response()
-> BoxedStrategy<StorageTransactionResponseProduct> {
    Union::new(
        StorageTransactionResultForm::ALL
            .into_iter()
            .map(arb_malformed_storage_transaction_response_for_form),
    )
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`SingleUseStorageCheckpointTicket`] under `checkpoint_form`.
pub fn arb_malformed_single_use_storage_checkpoint_ticket_for_form(
    checkpoint_form: StorageCheckpointForm,
) -> BoxedStrategy<SingleUseStorageCheckpointTicket> {
    let migration_form = if checkpoint_form.requires_single_use_ticket() {
        checkpoint_form
    } else {
        super::mock::DEFAULT_MIGRATION_CHECKPOINT_FORM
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

    let bad_ver_bytes = {
        let mut b = valid_bytes.clone();
        b[0] = 2_u8;
        b
    };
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
        Just((0_u8, bad_ver_bytes)),
        Just((0_u8, zero_ver_bytes)),
        Just((0_u8, bad_hdr_bytes)),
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
                wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_len_form),
                    material: Some(SingleUseMaterial::Public(payload)),
                }),
            }
        }
        2_u8 => {
            let secret_form = SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: payload.len(),
            };
            SingleUseStorageCheckpointTicket {
                checkpoint_form,
                wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(payload),
                        },
                    ))),
                }),
            }
        }
        _ => SingleUseStorageCheckpointTicket {
            checkpoint_form,
            wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(expected_su_form),
                material: Some(SingleUseMaterial::Public(payload)),
            }),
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

/// Shrinking malformed-encoding `proptest` generator for [`StorageCheckpointRequestProduct`] under `form`.
pub fn arb_malformed_storage_checkpoint_request_for_form(
    form: StorageCheckpointForm,
) -> BoxedStrategy<StorageCheckpointRequestProduct> {
    let seed_product = build_storage_checkpoint_request_product(
        StorageCheckpointRequestConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let other_form = StorageCheckpointForm::ALL
        .into_iter()
        .find(|candidate| *candidate != form)
        .unwrap_or(form);
    let other_valid_bytes = build_storage_checkpoint_request_product(
        StorageCheckpointRequestConstructorParamsOverrides {
            form: Some(other_form),
            view: None,
        },
    )
    .canonical_bytes;
    prop_oneof![
        arb_corrupt_canonical_frame(
            seed_product.canonical_bytes,
            MAX_STORAGE_CHECKPOINT_REQUEST_ENCODED_BYTES,
        )
        .prop_map(move |canonical_bytes| StorageCheckpointRequestProduct {
            form,
            canonical_bytes,
        }),
        Just(StorageCheckpointRequestProduct {
            form,
            canonical_bytes: other_valid_bytes,
        }),
    ]
    .boxed()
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

/// Shrinking malformed-encoding `proptest` generator for [`StorageCheckpointResponseProduct`] under `form`.
pub fn arb_malformed_storage_checkpoint_response_for_form(
    form: StorageCheckpointResultForm,
) -> BoxedStrategy<StorageCheckpointResponseProduct> {
    let seed_product = build_storage_checkpoint_response_product(
        StorageCheckpointResponseConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let other_form = StorageCheckpointResultForm::ALL
        .into_iter()
        .find(|candidate| *candidate != form)
        .unwrap_or(form);
    let other_valid_bytes = build_storage_checkpoint_response_product(
        StorageCheckpointResponseConstructorParamsOverrides {
            form: Some(other_form),
            view: None,
        },
    )
    .canonical_bytes;
    prop_oneof![
        arb_corrupt_canonical_frame(
            seed_product.canonical_bytes,
            MAX_STORAGE_CHECKPOINT_RESPONSE_ENCODED_BYTES,
        )
        .prop_map(move |canonical_bytes| StorageCheckpointResponseProduct {
            form,
            canonical_bytes,
        }),
        Just(StorageCheckpointResponseProduct {
            form,
            canonical_bytes: other_valid_bytes,
        }),
    ]
    .boxed()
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
