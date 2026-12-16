//! Multi-sample deterministic seeded `proptest` form builders (`arb_*`) and sample-batch emitters
//! (`build_*_form_samples`) for transaction products and re-exported checkpoint form builders.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_stage_idempotency_key,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::{Union, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_deployment_id, build_parameter_set_digest,
    build_parameter_set_digest_view,
};

use super::interface::{
    MAX_HELD_SIDECARS_PER_CIPHERTEXT, MAX_LOCATORS_PER_CIPHERTEXT, MAX_SNAPSHOT_RETURNED_RECORDS,
    MAX_STORED_OBJECT_BYTES, MAX_TABLE_RECORD_VALUE_BYTES, MAX_TRANSACTION_OPERATIONS,
    MAX_TRANSACTION_OPERATIONS_U16, MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH,
    StorageHoldingKind, StorageTableId,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionResultForm,
};
use super::interface_products::{
    CasIndexRecordView, CiphertextHoldingRecordView, HeldSidecarBindingView,
    StorageKeyedRecordEntryView, StorageTableKeyView, StorageTableOperationView,
    StorageTableRecordView, StorageTransactionFencingView,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestView, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseProduct, StorageTransactionResponseView,
};
use super::mock::{
    build_locator_for_ciphertext, build_merkle_root_for_scheme, valid_key_for_table_schema,
    valid_record_for_table_schema,
};

pub use super::mock_proptest_checkpoint::{
    arb_single_use_storage_checkpoint_ticket, arb_single_use_storage_checkpoint_ticket_for_form,
    arb_storage_checkpoint_request, arb_storage_checkpoint_request_for_form,
    arb_storage_checkpoint_response, arb_storage_checkpoint_response_for_form,
    build_storage_checkpoint_request_form_samples, build_storage_checkpoint_response_form_samples,
};

const DEFAULT_FORM_SAMPLE_SEED: [u8; 32] = [0x6A_u8; 32];

/// Seed and interior sample-count parameters for `build_storage_*_form_samples`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StorageFormSampleParams {
    /// Count of deterministic ChaCha-seeded samples emitted after explicit boundary samples.
    pub seeded_cases: u32,
    /// `32`-byte ChaCha RNG seed driving reproducible sample generation.
    pub seed: [u8; 32],
}

/// Optional field overrides for [`build_storage_form_sample_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StorageFormSampleParamsOverrides {
    /// Optional replacement `seeded_cases`.
    pub seeded_cases: Option<u32>,
    /// Optional replacement `32`-byte `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`StorageFormSampleParams`] with documented deterministic defaults (`2` seeded cases).
pub fn build_storage_form_sample_params(
    overrides: StorageFormSampleParamsOverrides,
) -> StorageFormSampleParams {
    StorageFormSampleParams {
        seeded_cases: overrides.seeded_cases.unwrap_or(2),
        seed: overrides.seed.unwrap_or(DEFAULT_FORM_SAMPLE_SEED),
    }
}

pub(super) fn ticket_bearing_checkpoint_forms() -> Vec<StorageCheckpointForm> {
    StorageCheckpointForm::ALL
        .into_iter()
        .filter(|form| form.requires_single_use_ticket())
        .collect()
}

pub(super) fn draw_seeded_samples<T: std::fmt::Debug>(
    strategy: BoxedStrategy<T>,
    params: StorageFormSampleParams,
    salt: u8,
) -> Vec<T> {
    let mut salted_seed = params.seed;
    salted_seed[0] ^= salt;
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: params.seeded_cases,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &salted_seed),
    );
    let mut out = Vec::new();
    for _ in 0..params.seeded_cases {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("valid storage form strategy produces a value tree");
        out.push(tree.current());
    }
    out
}

pub(super) fn arb_non_zero_bytes<const N: usize>() -> BoxedStrategy<[u8; N]> {
    let mut low = [0_u8; N];
    low[N - 1] = 1_u8;
    let high = [u8::MAX; N];
    let interior = (0_usize..N, 1_u8..=u8::MAX, collection::vec(any::<u8>(), N)).prop_map(
        move |(idx, nz, raw)| {
            let mut arr = [0_u8; N];
            arr.copy_from_slice(&raw);
            arr[idx] = nz;
            arr
        },
    );
    prop_oneof![Just(low), Just(high), interior].boxed()
}

pub(super) fn arb_unix_millis() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_STORAGE_UNIX_MILLIS),
        Just(u64::MAX),
        MIN_STORAGE_UNIX_MILLIS..=u64::MAX,
    ]
    .boxed()
}

fn build_distinct_key(schema: StorageTableSchemaForm, slot_idx: u8) -> StorageTableKeyView {
    let fill = slot_idx.saturating_add(1);
    valid_key_for_table_schema(schema, fill)
}

fn build_multi_homed_ciphertext_record(
    schema: StorageTableSchemaForm,
    key: &StorageTableKeyView,
    holding_kind: StorageHoldingKind,
    locator_count: usize,
    sidecar_count: usize,
    object_bytes: u64,
) -> StorageTableRecordView {
    let StorageTableSchemaForm::CiphertextIndex {
        scheme_id,
        locator_kind,
        ..
    } = schema
    else {
        return valid_record_for_table_schema(schema, key, 0x41_u8);
    };
    let root = match key {
        StorageTableKeyView::CiphertextRoot(r) => *r,
        StorageTableKeyView::CasAssetRoot(_)
        | StorageTableKeyView::Entitlement(_)
        | StorageTableKeyView::Bytes64Key(_) => build_merkle_root_for_scheme(scheme_id, 0x31_u8),
    };
    let locators: Vec<_> = (0..locator_count.clamp(1, MAX_LOCATORS_PER_CIPHERTEXT))
        .map(|i| {
            let seed_byte = u8::try_from(i + 1).unwrap_or(1_u8);
            build_locator_for_ciphertext(scheme_id, locator_kind, root, seed_byte)
        })
        .collect();
    let held_sidecars: Vec<_> = (0..sidecar_count.min(MAX_HELD_SIDECARS_PER_CIPHERTEXT))
        .map(|i| {
            let fill = u8::try_from(i + 0x21).unwrap_or(0x21_u8);
            HeldSidecarBindingView {
                parameter_set_digest: build_parameter_set_digest(
                    ParameterSetDigestConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_parameter_set_digest_view(
                            ParameterSetDigestViewOverrides {
                                bytes: Some([fill; STORAGE_BYTES64_WIDTH]),
                            },
                        )),
                    },
                ),
                sidecar_root: build_merkle_root_for_scheme(scheme_id, fill),
            }
        })
        .collect();
    StorageTableRecordView::CiphertextHolding(Box::new(CiphertextHoldingRecordView {
        holding_kind,
        ciphertext_byte_length: object_bytes.clamp(1, MAX_STORED_OBJECT_BYTES),
        deployment_id: Some(build_deployment_id(
            DeploymentIdConstructorParamsOverrides::default(),
        )),
        locators,
        held_sidecars,
    }))
}

/// Emits valid [`StorageTransactionRequestProduct`] instances for `form` covering boundary extremes and interior values.
pub fn arb_storage_transaction_request_for_form(
    form: StorageTransactionForm,
) -> BoxedStrategy<StorageTransactionRequestProduct> {
    let schema = form.table_schema();
    (
        1_usize..=4_usize,
        1_u8..=60_u8,
        arb_unix_millis(),
        any::<bool>(),
    )
        .prop_map(move |(op_count, seed_byte, ts, alt_flag)| {
            let fencing = match form {
                StorageTransactionForm::ReadSnapshot { .. } => {
                    StorageTransactionFencingView::ReadOnly
                }
                StorageTransactionForm::AtomicWrite { .. } => {
                    StorageTransactionFencingView::StageIdempotent {
                        idempotency_key: build_stage_idempotency_key(
                            StageIdempotencyKeyConstructorParamsOverrides {
                                issued_at_unix_millis: Some(ts),
                                ..StageIdempotencyKeyConstructorParamsOverrides::default()
                            },
                        ),
                        input_fingerprint: build_input_fingerprint(
                            InputFingerprintConstructorParamsOverrides::default(),
                        ),
                    }
                }
                StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
                    StorageTransactionFencingView::LeaseFenced {
                        idempotency_key: build_stage_idempotency_key(
                            StageIdempotencyKeyConstructorParamsOverrides {
                                issued_at_unix_millis: Some(ts),
                                ..StageIdempotencyKeyConstructorParamsOverrides::default()
                            },
                        ),
                        fencing_token: build_fencing_token(
                            FencingTokenConstructorParamsOverrides {
                                sequence: Some(u64::from(seed_byte)),
                            },
                        ),
                        input_fingerprint: build_input_fingerprint(
                            InputFingerprintConstructorParamsOverrides::default(),
                        ),
                    }
                }
            };
            let mut operations = Vec::with_capacity(op_count);
            for idx in 0..op_count {
                let idx_u8 = u8::try_from(idx).unwrap_or(0_u8);
                let key = build_distinct_key(schema, seed_byte.saturating_add(idx_u8));
                let op = match form {
                    StorageTransactionForm::ReadSnapshot { .. } => {
                        if alt_flag && idx == 0 {
                            let end_key = build_distinct_key(
                                schema,
                                seed_byte.saturating_add(idx_u8).saturating_add(1),
                            );
                            StorageTableOperationView::RangeScan {
                                start_key_inclusive: key,
                                end_key_inclusive: end_key,
                                max_records: u16::try_from(MAX_SNAPSHOT_RETURNED_RECORDS)
                                    .unwrap_or(16_u16),
                            }
                        } else {
                            StorageTableOperationView::GetByKey { key }
                        }
                    }
                    StorageTransactionForm::AtomicWrite { .. }
                    | StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
                        let record = if schema.table_id() == StorageTableId::CiphertextIndex {
                            let holding = if alt_flag {
                                StorageHoldingKind::Obligated
                            } else {
                                StorageHoldingKind::Voluntary
                            };
                            build_multi_homed_ciphertext_record(
                                schema,
                                &key,
                                holding,
                                if alt_flag { 2 } else { 1 },
                                if alt_flag { 1 } else { 0 },
                                if alt_flag { MAX_STORED_OBJECT_BYTES } else { 1 },
                            )
                        } else if schema.table_id() == StorageTableId::CasIndex {
                            StorageTableRecordView::CasIndex(Box::new(CasIndexRecordView {
                                tarball_byte_length: if alt_flag {
                                    MAX_STORED_OBJECT_BYTES
                                } else {
                                    1
                                },
                                integrity_digest: [seed_byte; STORAGE_BYTES64_WIDTH],
                                resolving_project_count: u32::from(seed_byte),
                                pinned_by_live_project: alt_flag,
                                last_used_unix_millis: ts,
                            }))
                        } else {
                            valid_record_for_table_schema(
                                schema,
                                &key,
                                seed_byte.saturating_add(idx_u8),
                            )
                        };
                        match idx % 3 {
                            0 => StorageTableOperationView::UpsertRecord { key, record },
                            1 => StorageTableOperationView::CompareAndSwapRecord {
                                key,
                                expected_existing: alt_flag.then(|| record.clone()),
                                replacement: record,
                            },
                            _ => StorageTableOperationView::DeleteByKey { key },
                        }
                    }
                };
                operations.push(op);
            }
            StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
                form,
                view: StorageTransactionRequestView {
                    fencing,
                    operations,
                },
            })
            .expect("arb_storage_transaction_request_for_form constructs valid request")
        })
        .boxed()
}

/// Emits valid [`StorageTransactionRequestProduct`] instances across all `51` [`StorageTransactionForm::ALL`] variants.
pub fn arb_storage_transaction_request() -> BoxedStrategy<StorageTransactionRequestProduct> {
    Union::new(
        StorageTransactionForm::ALL
            .into_iter()
            .map(arb_storage_transaction_request_for_form),
    )
    .boxed()
}

/// Emits deterministic boundary and seeded [`StorageTransactionRequestProduct`] samples for `form`.
pub fn build_storage_transaction_request_form_samples(
    form: StorageTransactionForm,
    params: StorageFormSampleParams,
) -> Vec<StorageTransactionRequestProduct> {
    let schema = form.table_schema();
    let fencing = super::mock_products::valid_fencing_for_tx_form(form);
    let single_key = build_distinct_key(schema, 1_u8);
    let min_op = match form {
        StorageTransactionForm::ReadSnapshot { .. } => {
            StorageTableOperationView::GetByKey { key: single_key }
        }
        StorageTransactionForm::AtomicWrite { .. }
        | StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
            let record = if schema.table_id() == StorageTableId::CiphertextIndex {
                build_multi_homed_ciphertext_record(
                    schema,
                    &single_key,
                    StorageHoldingKind::Obligated,
                    MAX_LOCATORS_PER_CIPHERTEXT,
                    2,
                    MAX_STORED_OBJECT_BYTES,
                )
            } else {
                valid_record_for_table_schema(schema, &single_key, 2_u8)
            };
            StorageTableOperationView::UpsertRecord {
                key: single_key,
                record,
            }
        }
    };
    let max_ops: Vec<_> = (0..MAX_TRANSACTION_OPERATIONS)
        .map(|i| {
            let k = build_distinct_key(schema, u8::try_from(i + 1).unwrap_or(1_u8));
            match form {
                StorageTransactionForm::ReadSnapshot { .. } => {
                    StorageTableOperationView::GetByKey { key: k }
                }
                StorageTransactionForm::AtomicWrite { .. }
                | StorageTransactionForm::LeaseFencedAtomicWrite { .. } => {
                    let rec = match valid_record_for_table_schema(schema, &k, 5_u8) {
                        StorageTableRecordView::PrincipalScopedMetadata(mut m) => {
                            m.canonical_data_bytes = vec![
                                0xAB_u8;
                                if i == 0 {
                                    MAX_TABLE_RECORD_VALUE_BYTES
                                } else {
                                    1
                                }
                            ];
                            StorageTableRecordView::PrincipalScopedMetadata(m)
                        }
                        StorageTableRecordView::TransactionalMetadata(mut m) => {
                            m.canonical_data_bytes = vec![
                                0xCD_u8;
                                if i == 0 {
                                    MAX_TABLE_RECORD_VALUE_BYTES
                                } else {
                                    1
                                }
                            ];
                            StorageTableRecordView::TransactionalMetadata(m)
                        }
                        other @ (StorageTableRecordView::CiphertextHolding(_)
                        | StorageTableRecordView::CasIndex(_)
                        | StorageTableRecordView::Entitlement(_)) => other,
                    };
                    StorageTableOperationView::UpsertRecord {
                        key: k,
                        record: rec,
                    }
                }
            }
        })
        .collect();
    let mut out = vec![
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form,
            view: StorageTransactionRequestView {
                fencing,
                operations: vec![min_op],
            },
        })
        .expect("min-batch boundary transaction request succeeds"),
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form,
            view: StorageTransactionRequestView {
                fencing,
                operations: max_ops,
            },
        })
        .expect("max-batch boundary transaction request succeeds"),
    ];
    out.extend(draw_seeded_samples(
        arb_storage_transaction_request_for_form(form),
        params,
        form.wire_code(),
    ));
    out
}

/// Emits valid [`StorageTransactionResponseProduct`] instances for `form` covering boundary extremes and interior values.
pub fn arb_storage_transaction_response_for_form(
    form: StorageTransactionResultForm,
) -> BoxedStrategy<StorageTransactionResponseProduct> {
    match form {
        StorageTransactionResultForm::SnapshotRecords { table_schema } => {
            (0_usize..=4_usize, 1_u8..=40_u8)
                .prop_map(move |(count, base)| {
                    let mut records = Vec::with_capacity(count);
                    for idx in 0..count {
                        let slot = base.saturating_add(u8::try_from(idx).unwrap_or(0_u8));
                        let key = build_distinct_key(table_schema, slot);
                        let record = valid_record_for_table_schema(table_schema, &key, slot);
                        records.push(StorageKeyedRecordEntryView { key, record });
                    }
                    StorageTransactionResponseProduct::try_new(
                        StorageTransactionResponseConstructorParams {
                            form,
                            view: StorageTransactionResponseView::SnapshotRecords { records },
                        },
                    )
                    .expect("ascending snapshot response constructs cleanly")
                })
                .boxed()
        }
        StorageTransactionResultForm::CommittedWriteReceipt {
            table_schema,
            fenced,
        } => (
            1_u16..=MAX_TRANSACTION_OPERATIONS_U16,
            arb_unix_millis(),
            1_u64..=1_000_000_u64,
            0_u8..=2_u8,
        )
            .prop_map(move |(applied, ts, seq, hold_sel)| {
                let retained_holding_kind =
                    if table_schema.table_id() == StorageTableId::CiphertextIndex {
                        match hold_sel {
                            0 => None,
                            1 => Some(StorageHoldingKind::Obligated),
                            _ => Some(StorageHoldingKind::Voluntary),
                        }
                    } else {
                        None
                    };
                StorageTransactionResponseProduct::try_new(
                    StorageTransactionResponseConstructorParams {
                        form,
                        view: StorageTransactionResponseView::CommittedWrite {
                            applied_operation_count: applied,
                            committed_at_unix_millis: ts,
                            authoritative_fencing_token: fenced.then(|| {
                                build_fencing_token(FencingTokenConstructorParamsOverrides {
                                    sequence: Some(seq),
                                })
                            }),
                            retained_holding_kind,
                        },
                    },
                )
                .expect("committed write response constructs cleanly")
            })
            .boxed(),
    }
}

/// Emits valid [`StorageTransactionResponseProduct`] instances across all `51` [`StorageTransactionResultForm::ALL`] variants.
pub fn arb_storage_transaction_response() -> BoxedStrategy<StorageTransactionResponseProduct> {
    Union::new(
        StorageTransactionResultForm::ALL
            .into_iter()
            .map(arb_storage_transaction_response_for_form),
    )
    .boxed()
}

/// Emits deterministic boundary and seeded [`StorageTransactionResponseProduct`] samples for `form`.
pub fn build_storage_transaction_response_form_samples(
    form: StorageTransactionResultForm,
    params: StorageFormSampleParams,
) -> Vec<StorageTransactionResponseProduct> {
    let mut out = match form {
        StorageTransactionResultForm::SnapshotRecords { table_schema } => {
            let max_records: Vec<_> = (0..MAX_SNAPSHOT_RETURNED_RECORDS)
                .map(|i| {
                    let slot = u8::try_from(i + 1).unwrap_or(1_u8);
                    let key = build_distinct_key(table_schema, slot);
                    let record = valid_record_for_table_schema(table_schema, &key, slot);
                    StorageKeyedRecordEntryView { key, record }
                })
                .collect();
            vec![
                StorageTransactionResponseProduct::try_new(
                    StorageTransactionResponseConstructorParams {
                        form,
                        view: StorageTransactionResponseView::SnapshotRecords {
                            records: Vec::new(),
                        },
                    },
                )
                .expect("empty snapshot response succeeds"),
                StorageTransactionResponseProduct::try_new(
                    StorageTransactionResponseConstructorParams {
                        form,
                        view: StorageTransactionResponseView::SnapshotRecords {
                            records: max_records,
                        },
                    },
                )
                .expect("max snapshot response succeeds"),
            ]
        }
        StorageTransactionResultForm::CommittedWriteReceipt {
            table_schema,
            fenced,
        } => {
            let token = fenced
                .then(|| build_fencing_token(FencingTokenConstructorParamsOverrides::default()));
            let is_ct = table_schema.table_id() == StorageTableId::CiphertextIndex;
            vec![
                StorageTransactionResponseProduct::try_new(
                    StorageTransactionResponseConstructorParams {
                        form,
                        view: StorageTransactionResponseView::CommittedWrite {
                            applied_operation_count: 1,
                            committed_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
                            authoritative_fencing_token: token,
                            retained_holding_kind: is_ct.then_some(StorageHoldingKind::Obligated),
                        },
                    },
                )
                .expect("min committed write response succeeds"),
                StorageTransactionResponseProduct::try_new(
                    StorageTransactionResponseConstructorParams {
                        form,
                        view: StorageTransactionResponseView::CommittedWrite {
                            applied_operation_count: MAX_TRANSACTION_OPERATIONS_U16,
                            committed_at_unix_millis: u64::MAX,
                            authoritative_fencing_token: token,
                            retained_holding_kind: is_ct.then_some(StorageHoldingKind::Voluntary),
                        },
                    },
                )
                .expect("max committed write response succeeds"),
            ]
        }
    };
    out.extend(draw_seeded_samples(
        arb_storage_transaction_response_for_form(form),
        params,
        form.wire_code(),
    ));
    out
}
