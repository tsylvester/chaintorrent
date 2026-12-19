//! Unit tests for `StorageTransactionResponseProduct` form encoding and receipt-decoder conformance checks.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, build_fencing_token,
};

use super::interface::{
    MAX_SNAPSHOT_RETURNED_RECORDS, MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES,
    STORAGE_BYTES64_WIDTH, StorageDeclarationError, StorageHoldingKind, StorageSchemaVersion,
};
use super::interface_forms::{
    StorageTableSchemaForm, StorageTransactionForm, StorageTransactionResultForm,
};
use super::interface_products::{
    DecodeStorageTransactionResponseParams, DecodeStorageTransactionResponseSuccessReturn,
    StorageTableKeyView, StorageTransactionResponseProduct, StorageTransactionResponseView,
};
use super::mock::{
    StorageKeyedRecordEntryViewOverrides, build_storage_keyed_record_entry_view,
    valid_record_for_table_schema,
};
use super::mock_products::{
    StorageTransactionResponseConstructorParamsOverrides, StorageTransactionResponseViewOverrides,
    build_storage_transaction_response_constructor_params,
    build_storage_transaction_response_product, build_storage_transaction_response_view,
};

/// Covers: XA-03@v2, SW-05@v2, BRANCH-TX-RESPONSE-ENCODE-VARIANT-OR-INVARIANT-REFUSAL, BRANCH-TX-RESPONSE-ENCODE-VALID, BRANCH-TX-RESPONSE-DECODE-FORM-OR-INHERITANCE-REFUSAL, BRANCH-TX-RESPONSE-DECODE-EMPTY-OVERSIZED-OR-VERSION-REFUSAL, BRANCH-TX-RESPONSE-DECODE-FRAME-OR-INVARIANT-REFUSAL, BRANCH-TX-RESPONSE-DECODE-VALID
/// Contract: StorageTransactionResponseProduct enforces SnapshotRecords vs CommittedWriteReceipt alignment, ascending snapshot keys, write-commit fencing/retention bounds, output-form inheritance on decode, and V1 frame integrity.
/// Arrange: mismatched response arm, unsorted snapshot keys, oversized snapshot list, unfenced receipt carrying fencing token, non-CiphertextIndex receipt carrying retained_holding_kind, valid snapshot & write responses, mismatched expected_request_form, and corrupt frames.
/// Act: evaluate StorageTransactionResponseProduct::try_new and decode_receipt across all cases.
/// Assert: every invalid encode or decode returns its exact StorageDeclarationError variant and valid responses round-trip cleanly.
#[test]
fn tx_response_encode_and_decode_enforce_snapshot_order_inheritance_and_receipt_bounds() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let snap_form = StorageTransactionResultForm::SnapshotRecords {
        table_schema: jobs_schema,
    };
    let unfenced_write_form = StorageTransactionResultForm::CommittedWriteReceipt {
        table_schema: jobs_schema,
        fenced: false,
    };
    let fenced_req_form = StorageTransactionForm::LeaseFencedAtomicWrite {
        table_schema: jobs_schema,
    };
    let unfenced_req_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };

    let low_key = StorageTableKeyView::Bytes64Key([0x10_u8; STORAGE_BYTES64_WIDTH]);
    let high_key = StorageTableKeyView::Bytes64Key([0x20_u8; STORAGE_BYTES64_WIDTH]);
    let rec = valid_record_for_table_schema(jobs_schema, &low_key, 0x33_u8);

    let arm_mismatch = build_storage_transaction_response_constructor_params(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(snap_form),
            view: Some(build_storage_transaction_response_view(
                StorageTransactionResponseViewOverrides {
                    view: Some(StorageTransactionResponseView::CommittedWrite {
                        applied_operation_count: 1,
                        committed_at_unix_millis: 100,
                        authoritative_fencing_token: None,
                        retained_holding_kind: None,
                    }),
                },
            )),
        },
    );
    let non_ascending_snap = build_storage_transaction_response_constructor_params(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(snap_form),
            view: Some(build_storage_transaction_response_view(
                StorageTransactionResponseViewOverrides {
                    view: Some(StorageTransactionResponseView::SnapshotRecords {
                        records: vec![
                            build_storage_keyed_record_entry_view(
                                StorageKeyedRecordEntryViewOverrides {
                                    key: Some(high_key.clone()),
                                    record: Some(rec.clone()),
                                },
                            ),
                            build_storage_keyed_record_entry_view(
                                StorageKeyedRecordEntryViewOverrides {
                                    key: Some(low_key.clone()),
                                    record: Some(rec.clone()),
                                },
                            ),
                        ],
                    }),
                },
            )),
        },
    );
    let too_many_snap = build_storage_transaction_response_constructor_params(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(snap_form),
            view: Some(build_storage_transaction_response_view(
                StorageTransactionResponseViewOverrides {
                    view: Some(StorageTransactionResponseView::SnapshotRecords {
                        records: (0..=MAX_SNAPSHOT_RETURNED_RECORDS)
                            .map(|i| {
                                let fill = u8::try_from(i + 1).unwrap_or(1);
                                build_storage_keyed_record_entry_view(
                                    StorageKeyedRecordEntryViewOverrides {
                                        key: Some(StorageTableKeyView::Bytes64Key(
                                            [fill; STORAGE_BYTES64_WIDTH],
                                        )),
                                        record: Some(rec.clone()),
                                    },
                                )
                            })
                            .collect(),
                    }),
                },
            )),
        },
    );
    let unexpected_fencing = build_storage_transaction_response_constructor_params(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(unfenced_write_form),
            view: Some(build_storage_transaction_response_view(
                StorageTransactionResponseViewOverrides {
                    view: Some(StorageTransactionResponseView::CommittedWrite {
                        applied_operation_count: 1,
                        committed_at_unix_millis: 100,
                        authoritative_fencing_token: Some(build_fencing_token(
                            FencingTokenConstructorParamsOverrides::default(),
                        )),
                        retained_holding_kind: None,
                    }),
                },
            )),
        },
    );
    let illegal_holding_on_jobs = build_storage_transaction_response_constructor_params(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(unfenced_write_form),
            view: Some(build_storage_transaction_response_view(
                StorageTransactionResponseViewOverrides {
                    view: Some(StorageTransactionResponseView::CommittedWrite {
                        applied_operation_count: 1,
                        committed_at_unix_millis: 100,
                        authoritative_fencing_token: None,
                        retained_holding_kind: Some(StorageHoldingKind::Voluntary),
                    }),
                },
            )),
        },
    );

    let snap_req_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let expected_snap_view = StorageTransactionResponseView::SnapshotRecords {
        records: vec![
            build_storage_keyed_record_entry_view(StorageKeyedRecordEntryViewOverrides {
                key: Some(low_key),
                record: Some(rec.clone()),
            }),
            build_storage_keyed_record_entry_view(StorageKeyedRecordEntryViewOverrides {
                key: Some(high_key),
                record: Some(rec),
            }),
        ],
    };
    let valid_snap = build_storage_transaction_response_product(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(snap_form),
            view: Some(expected_snap_view.clone()),
        },
    );
    let valid_write_params = build_storage_transaction_response_constructor_params(
        StorageTransactionResponseConstructorParamsOverrides {
            form: Some(unfenced_write_form),
            view: None,
        },
    );
    let expected_write_view = valid_write_params.view.clone();
    let valid_write = StorageTransactionResponseProduct::try_new(valid_write_params)
        .expect("valid write response parameters construct product");
    let empty_res = StorageTransactionResponseProduct {
        form: unfenced_write_form,
        canonical_bytes: Vec::new(),
    };
    let oversized_res = StorageTransactionResponseProduct {
        form: unfenced_write_form,
        canonical_bytes: vec![1_u8; MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES + 1],
    };
    let bad_ver_res = StorageTransactionResponseProduct {
        form: unfenced_write_form,
        canonical_bytes: vec![0_u8, 1_u8],
    };
    let mut corrupt_bytes = valid_write.canonical_bytes.clone();
    corrupt_bytes.push(0x99_u8);
    let corrupt_res = StorageTransactionResponseProduct {
        form: unfenced_write_form,
        canonical_bytes: corrupt_bytes,
    };

    // Act
    let arm_mismatch_res = StorageTransactionResponseProduct::try_new(arm_mismatch);
    let non_ascending_res = StorageTransactionResponseProduct::try_new(non_ascending_snap);
    let too_many_res = StorageTransactionResponseProduct::try_new(too_many_snap);
    let unexpected_fencing_res = StorageTransactionResponseProduct::try_new(unexpected_fencing);
    let illegal_holding_res = StorageTransactionResponseProduct::try_new(illegal_holding_on_jobs);
    let form_mismatch_decode = valid_write.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: snap_form,
        expected_request_form: None,
    });
    let inheritance_decode = valid_write.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: unfenced_write_form,
        expected_request_form: Some(fenced_req_form),
    });
    let empty_decode = empty_res.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: unfenced_write_form,
        expected_request_form: None,
    });
    let oversized_decode = oversized_res.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: unfenced_write_form,
        expected_request_form: None,
    });
    let bad_ver_decode = bad_ver_res.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: unfenced_write_form,
        expected_request_form: None,
    });
    let corrupt_decode = corrupt_res.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: unfenced_write_form,
        expected_request_form: None,
    });
    let valid_snap_decode = valid_snap.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: snap_form,
        expected_request_form: Some(snap_req_form),
    });
    let valid_decode = valid_write.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form: unfenced_write_form,
        expected_request_form: Some(unfenced_req_form),
    });

    // Assert
    assert_eq!(
        arm_mismatch_res,
        Err(StorageDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(
        non_ascending_res,
        Err(StorageDeclarationError::NonAscendingSnapshotRecordKeys)
    );
    assert_eq!(
        too_many_res,
        Err(StorageDeclarationError::SnapshotRecordCountExceedsMaximum {
            actual_count: MAX_SNAPSHOT_RETURNED_RECORDS + 1,
            max_count: MAX_SNAPSHOT_RETURNED_RECORDS,
        })
    );
    assert_eq!(
        unexpected_fencing_res,
        Err(StorageDeclarationError::InvalidCommittedWriteReceipt)
    );
    assert_eq!(
        illegal_holding_res,
        Err(StorageDeclarationError::InvalidCommittedWriteReceipt)
    );

    assert_eq!(
        form_mismatch_decode,
        Err(StorageDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(
        inheritance_decode,
        Err(StorageDeclarationError::OutputFormInheritanceMismatch)
    );
    assert_eq!(
        empty_decode,
        Err(StorageDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        oversized_decode,
        Err(StorageDeclarationError::EncodedPayloadExceedsMaximum {
            actual_bytes: MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES + 1,
            max_bytes: MAX_STORAGE_TRANSACTION_RESPONSE_ENCODED_BYTES,
        })
    );
    assert_eq!(
        bad_ver_decode,
        Err(StorageDeclarationError::UnsupportedEncodingVersion { wire_code: 0_u8 })
    );
    assert_eq!(
        corrupt_decode,
        Err(StorageDeclarationError::MalformedCanonicalFrame)
    );
    assert_eq!(
        valid_snap_decode,
        Ok(DecodeStorageTransactionResponseSuccessReturn {
            view: expected_snap_view,
        })
    );
    assert_eq!(
        valid_decode,
        Ok(DecodeStorageTransactionResponseSuccessReturn {
            view: expected_write_view,
        })
    );
} // tx_response_encode_and_decode_enforce_snapshot_order_inheritance_and_receipt_bounds
