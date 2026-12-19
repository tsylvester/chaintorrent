//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for transaction products
//! and re-exported checkpoint malformed-encoding generators.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    InternalCorruptFrameBytesStrategy, MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
    MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES, STORAGE_BYTES64_WIDTH, StorageEncodingVersion,
    StorageHoldingKind,
};
use super::interface_forms::{
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionResultForm,
};
use super::interface_products::{
    CiphertextHoldingRecordView, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTransactionRequestProduct, StorageTransactionResponseProduct,
};
use super::mock::{
    build_locator_for_ciphertext, build_merkle_root_for_scheme, valid_key_for_table_schema,
    valid_record_for_table_schema,
};
use super::mock_products::{
    StorageTransactionRequestConstructorParamsOverrides,
    StorageTransactionResponseConstructorParamsOverrides,
    build_storage_transaction_request_product, build_storage_transaction_response_product,
    valid_fencing_for_tx_form,
};
use super::wire_codec::FrameWriter;

pub use super::mock_malformed_checkpoint::{
    arb_malformed_single_use_storage_checkpoint_ticket,
    arb_malformed_single_use_storage_checkpoint_ticket_for_form,
    arb_malformed_storage_checkpoint_request, arb_malformed_storage_checkpoint_request_for_form,
    arb_malformed_storage_checkpoint_response, arb_malformed_storage_checkpoint_response_for_form,
};

pub(super) const REGRESSION_SEED_5890546410361081527: u64 = 5_890_546_410_361_081_527_u64;

pub(super) fn expand_regression_chacha_seed(
    sample_seed: u64,
    case_index: u32,
    sub_salt: u8,
) -> [u8; 32] {
    let mut seed = [0_u8; 32];
    let s0 = sample_seed.to_be_bytes();
    let s1 = u64::from(case_index)
        .wrapping_mul(0xD6E8_FEB8_6659_FD93_u64)
        .to_be_bytes();
    let s2 = (sample_seed ^ u64::from(sub_salt)).to_le_bytes();
    let s3 = sample_seed
        .rotate_left(17)
        .wrapping_add(u64::from(sub_salt))
        .to_be_bytes();
    seed[0..8].copy_from_slice(&s0);
    seed[8..16].copy_from_slice(&s1);
    seed[16..24].copy_from_slice(&s2);
    seed[24..32].copy_from_slice(&s3);
    seed[31] |= 1_u8;
    seed
}

pub(super) fn arb_corrupt_canonical_frame(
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

pub(super) fn assemble_malformed_versioned_product_strategy<F, P, B, W>(
    form: F,
    all_forms: &[F],
    max_encoded_bytes: usize,
    build_valid_canonical_bytes: B,
    extra_malformed_frames: Vec<Vec<u8>>,
    wrap_product: W,
) -> BoxedStrategy<P>
where
    F: Copy + Eq + 'static,
    P: std::fmt::Debug + 'static,
    B: Fn(F) -> Vec<u8>,
    W: Fn(F, Vec<u8>) -> P + Send + Sync + 'static,
{
    let seed_bytes = build_valid_canonical_bytes(form);
    let mismatched_header_form = all_forms
        .iter()
        .copied()
        .find(|candidate| *candidate != form)
        .expect("closed form descriptor slice holds multiple distinct variants");
    let mismatched_header_bytes = build_valid_canonical_bytes(mismatched_header_form);
    let mut arms = Vec::with_capacity(2 + extra_malformed_frames.len());
    arms.push(arb_corrupt_canonical_frame(seed_bytes, max_encoded_bytes));
    arms.push(Just(mismatched_header_bytes).boxed());
    for frame in extra_malformed_frames {
        arms.push(Just(frame).boxed());
    }
    Union::new(arms)
        .prop_map(move |canonical_bytes| wrap_product(form, canonical_bytes))
        .boxed()
}

pub(super) fn build_tx_request_incompatible_fencing_bytes(form: StorageTransactionForm) -> Vec<u8> {
    let incompatible_form = StorageTransactionForm::ALL
        .into_iter()
        .find(|candidate| {
            candidate.table_schema() == form.table_schema()
                && (candidate.mode(), candidate.requires_fencing_token())
                    != (form.mode(), form.requires_fencing_token())
        })
        .or_else(|| {
            StorageTransactionForm::ALL.into_iter().find(|candidate| {
                (candidate.mode(), candidate.requires_fencing_token())
                    != (form.mode(), form.requires_fencing_token())
            })
        })
        .expect("every StorageTransactionForm has an incompatible fencing mode variant");
    let mut raw = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(incompatible_form),
            view: None,
        },
    )
    .canonical_bytes;
    raw[0] = StorageEncodingVersion::V1.wire_code();
    raw[1] = form.wire_code();
    raw
}

fn build_tx_request_domain_violation_bytes(form: StorageTransactionForm) -> Vec<u8> {
    let schema = form.table_schema();
    let bad_op = if !form.mode().mutates_state() {
        StorageTableOperationView::DeleteByKey {
            key: valid_key_for_table_schema(schema, 0x33_u8),
        }
    } else {
        match schema {
            StorageTableSchemaForm::CasIndex { .. } => StorageTableOperationView::DeleteByKey {
                key: StorageTableKeyView::CasAssetRoot(build_merkle_root_for_scheme(
                    CommitmentSchemeId::Blake3Bao1k,
                    0x33_u8,
                )),
            },
            StorageTableSchemaForm::CiphertextIndex {
                scheme_id,
                locator_kind,
                ..
            } => {
                let root = build_merkle_root_for_scheme(scheme_id, 0x33_u8);
                let loc = build_locator_for_ciphertext(scheme_id, locator_kind, root, 0x2B_u8);
                StorageTableOperationView::UpsertRecord {
                    key: StorageTableKeyView::CiphertextRoot(root),
                    record: StorageTableRecordView::CiphertextHolding(Box::new(
                        CiphertextHoldingRecordView {
                            holding_kind: StorageHoldingKind::Obligated,
                            ciphertext_byte_length: 4_096,
                            deployment_id: None,
                            locators: vec![loc.clone(), loc],
                            held_sidecars: Vec::new(),
                        },
                    )),
                }
            }
            StorageTableSchemaForm::Entitlements { .. }
            | StorageTableSchemaForm::Settings { .. }
            | StorageTableSchemaForm::ConsentTrace { .. }
            | StorageTableSchemaForm::Jobs { .. }
            | StorageTableSchemaForm::Resolutions { .. }
            | StorageTableSchemaForm::Requests { .. }
            | StorageTableSchemaForm::Independence { .. }
            | StorageTableSchemaForm::StateViews { .. }
            | StorageTableSchemaForm::Health { .. } => StorageTableOperationView::DeleteByKey {
                key: StorageTableKeyView::Bytes64Key([0_u8; STORAGE_BYTES64_WIDTH]),
            },
        }
    };
    let mut writer = FrameWriter::with_v1_header(
        form.wire_code(),
        MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
    );
    writer
        .write_fencing_view(&valid_fencing_for_tx_form(form))
        .expect("fencing view serializes within request ceiling");
    writer
        .write_u16_be(1_u16)
        .expect("op count serializes within request ceiling");
    writer
        .write_table_operation(&bad_op)
        .expect("domain-violating operation serializes within request ceiling");
    writer
        .finish()
        .expect("domain-violating transaction request fits within ceiling")
}

fn build_tx_request_disjoint_key_bytes(form: StorageTransactionForm) -> Vec<u8> {
    let disjoint_key = match form.table_schema() {
        StorageTableSchemaForm::CiphertextIndex { .. }
        | StorageTableSchemaForm::CasIndex { .. }
        | StorageTableSchemaForm::Entitlements { .. } => {
            StorageTableKeyView::Bytes64Key([0x41_u8; STORAGE_BYTES64_WIDTH])
        }
        StorageTableSchemaForm::Settings { .. }
        | StorageTableSchemaForm::ConsentTrace { .. }
        | StorageTableSchemaForm::Jobs { .. }
        | StorageTableSchemaForm::Resolutions { .. }
        | StorageTableSchemaForm::Requests { .. }
        | StorageTableSchemaForm::Independence { .. }
        | StorageTableSchemaForm::StateViews { .. }
        | StorageTableSchemaForm::Health { .. } => StorageTableKeyView::CasAssetRoot(
            build_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, 0x41_u8),
        ),
    };
    let mut writer = FrameWriter::with_v1_header(
        form.wire_code(),
        MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
    );
    writer
        .write_fencing_view(&valid_fencing_for_tx_form(form))
        .expect("fencing view serializes within request ceiling");
    writer
        .write_u16_be(1_u16)
        .expect("op count serializes within request ceiling");
    writer
        .write_table_operation(&StorageTableOperationView::GetByKey { key: disjoint_key })
        .expect("disjoint key GetByKey serializes within request ceiling");
    writer
        .finish()
        .expect("disjoint key transaction request fits within ceiling")
}

/// Shrinking malformed-encoding `proptest` generator for [`StorageTransactionRequestProduct`] under `form`.
pub fn arb_malformed_storage_transaction_request_for_form(
    form: StorageTransactionForm,
) -> BoxedStrategy<StorageTransactionRequestProduct> {
    assemble_malformed_versioned_product_strategy(
        form,
        &StorageTransactionForm::ALL,
        MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
        |candidate| {
            build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(candidate),
                    view: None,
                },
            )
            .canonical_bytes
        },
        vec![
            build_tx_request_incompatible_fencing_bytes(form),
            build_tx_request_domain_violation_bytes(form),
            build_tx_request_disjoint_key_bytes(form),
        ],
        |target_form, canonical_bytes| StorageTransactionRequestProduct {
            form: target_form,
            canonical_bytes,
        },
    )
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

fn build_tx_response_incompatible_mode_or_fencing_bytes(
    form: StorageTransactionResultForm,
) -> Vec<u8> {
    let incompatible_form = StorageTransactionResultForm::ALL
        .into_iter()
        .find(|candidate| {
            candidate.table_schema() == form.table_schema()
                && (candidate.mode(), candidate.is_fenced()) != (form.mode(), form.is_fenced())
        })
        .or_else(|| {
            StorageTransactionResultForm::ALL
                .into_iter()
                .find(|candidate| {
                    (candidate.mode(), candidate.is_fenced()) != (form.mode(), form.is_fenced())
                })
        })
        .expect("every StorageTransactionResultForm has an incompatible mode or fencing variant");
    let mut raw = build_storage_transaction_response_product(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(incompatible_form),
            view: None,
        },
    )
    .canonical_bytes;
    raw[0] = StorageEncodingVersion::V1.wire_code();
    raw[1] = form.wire_code();
    raw
}

fn build_tx_response_domain_violation_bytes(form: StorageTransactionResultForm) -> Vec<u8> {
    let mut writer = FrameWriter::with_v1_header(
        form.wire_code(),
        MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES,
    );
    match form {
        StorageTransactionResultForm::SnapshotRecords { table_schema } => {
            let key = valid_key_for_table_schema(table_schema, 0x35_u8);
            let record = valid_record_for_table_schema(table_schema, &key, 0x46_u8);
            writer
                .write_u8(1_u8)
                .expect("snapshot arm tag writes within ceiling");
            writer
                .write_u16_be(2_u16)
                .expect("snapshot record count writes within ceiling");
            for _ in 0..2 {
                writer
                    .write_table_key(&key)
                    .expect("duplicate snapshot key writes within ceiling");
                writer
                    .write_table_record(&record)
                    .expect("duplicate snapshot record writes within ceiling");
            }
        }
        StorageTransactionResultForm::CommittedWriteReceipt { fenced, .. } => {
            writer
                .write_u8(2_u8)
                .expect("committed write arm tag writes within ceiling");
            writer
                .write_u16_be(1_u16)
                .expect("applied count writes within ceiling");
            writer
                .write_u64_be(0_u64)
                .expect("zero timestamp writes within ceiling");
            writer
                .write_optional_fencing_token(fenced.then(|| {
                    build_fencing_token(FencingTokenConstructorParamsOverrides::default())
                }))
                .expect("optional fencing token writes within ceiling");
            writer
                .write_bool(false)
                .expect("retained_holding_kind None writes within ceiling");
        }
    }
    writer
        .finish()
        .expect("domain-violating transaction response fits within ceiling")
}

/// Shrinking malformed-encoding `proptest` generator for [`StorageTransactionResponseProduct`] under `form`.
pub fn arb_malformed_storage_transaction_response_for_form(
    form: StorageTransactionResultForm,
) -> BoxedStrategy<StorageTransactionResponseProduct> {
    assemble_malformed_versioned_product_strategy(
        form,
        &StorageTransactionResultForm::ALL,
        MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES,
        |candidate| {
            build_storage_transaction_response_product(
                StorageTransactionResponseConstructorParamsOverrides {
                    form: Some(candidate),
                    view: None,
                },
            )
            .canonical_bytes
        },
        vec![
            build_tx_response_incompatible_mode_or_fencing_bytes(form),
            build_tx_response_domain_violation_bytes(form),
        ],
        |target_form, canonical_bytes| StorageTransactionResponseProduct {
            form: target_form,
            canonical_bytes,
        },
    )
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
