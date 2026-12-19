//! Unit tests for `StorageTransactionRequestProduct` form encoding and receipt-decoder conformance checks.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::interface::{
    MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES, MAX_STORED_OBJECT_BYTES,
    MAX_TABLE_RECORD_VALUE_BYTES, MAX_TRANSACTION_OPERATIONS, STORAGE_BYTES64_WIDTH,
    StorageDeclarationDomain, StorageDeclarationError, StorageEncodingVersion, StorageHoldingKind,
    StorageSchemaVersion,
};
use super::interface_forms::{StorageTableSchemaForm, StorageTransactionForm};
use super::interface_products::{
    DecodeStorageTransactionRequestParams, DecodeStorageTransactionRequestSuccessReturn,
    StorageTableKeyView, StorageTableOperationView, StorageTableRecordView,
    StorageTransactionFencingView, StorageTransactionRequestProduct,
};
use super::mock::{
    CasIndexRecordViewOverrides, CiphertextHoldingRecordViewOverrides,
    TransactionalMetadataRecordViewOverrides, build_cas_index_record_view,
    build_ciphertext_holding_record_view, build_locator_for_ciphertext,
    build_merkle_root_for_scheme, build_transactional_metadata_record_view,
    valid_key_for_table_schema,
};
use super::mock_products::{
    StorageTransactionRequestConstructorParamsOverrides, StorageTransactionRequestViewOverrides,
    build_storage_transaction_request_constructor_params, build_storage_transaction_request_view,
};

/// Covers: XA-03@v2, BRANCH-TX-REQUEST-ENCODE-FENCING-OR-BATCH-REFUSAL
/// Contract: StorageTransactionRequestProduct::try_new refuses mismatched fencing headers, empty operation batches, and batches exceeding MAX_TRANSACTION_OPERATIONS.
/// Arrange: ReadSnapshot with StageIdempotent fencing, AtomicWrite with zero operations, and AtomicWrite with MAX_TRANSACTION_OPERATIONS + 1 operations.
/// Act: evaluate StorageTransactionRequestProduct::try_new on each invalid request.
/// Assert: returns FencingModeMismatch, EmptyTransactionOperations, and TransactionOperationsExceedMaximum respectively.
#[test]
fn tx_request_try_new_refuses_fencing_mismatch_and_batch_bounds_violations() {
    // Arrange
    let read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        },
    };
    let fencing_mismatch_params = build_storage_transaction_request_constructor_params(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(read_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides::default(),
            )),
        },
    );
    let empty_ops_params = build_storage_transaction_request_constructor_params(
        StorageTransactionRequestConstructorParamsOverrides {
            form: None,
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: None,
                    operations: Some(Vec::new()),
                },
            )),
        },
    );
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let oversized_ops: Vec<_> = (0..=MAX_TRANSACTION_OPERATIONS)
        .map(|i| {
            let key = valid_key_for_table_schema(jobs_schema, u8::try_from(i + 1).unwrap_or(1));
            StorageTableOperationView::DeleteByKey { key }
        })
        .collect();
    let too_many_ops_params = build_storage_transaction_request_constructor_params(
        StorageTransactionRequestConstructorParamsOverrides {
            form: None,
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: None,
                    operations: Some(oversized_ops),
                },
            )),
        },
    );

    // Act
    let fencing_result = StorageTransactionRequestProduct::try_new(fencing_mismatch_params);
    let empty_result = StorageTransactionRequestProduct::try_new(empty_ops_params);
    let too_many_result = StorageTransactionRequestProduct::try_new(too_many_ops_params);

    // Assert
    assert_eq!(
        fencing_result,
        Err(StorageDeclarationError::FencingModeMismatch)
    );
    assert_eq!(
        empty_result,
        Err(StorageDeclarationError::EmptyTransactionOperations)
    );
    assert_eq!(
        too_many_result,
        Err(
            StorageDeclarationError::TransactionOperationsExceedMaximum {
                actual_count: MAX_TRANSACTION_OPERATIONS + 1,
                max_count: MAX_TRANSACTION_OPERATIONS,
            }
        )
    );
} // tx_request_try_new_refuses_fencing_mismatch_and_batch_bounds_violations

/// Covers: XA-03@v2, SW-05@v2, BRANCH-TX-REQUEST-ENCODE-READ-ONLY-MUTATION-OR-RANGE-REFUSAL, BRANCH-TX-REQUEST-ENCODE-SCHEMA-KEY-OR-RECORD-REFUSAL, BRANCH-TX-REQUEST-ENCODE-CIPHERTEXT-OR-CAS-DOMAIN-REFUSAL, BRANCH-TX-REQUEST-ENCODE-VALID
/// Contract: StorageTransactionRequestProduct::try_new refuses mutations in ReadSnapshot, inverted/out-of-bounds RangeScan, mismatched keys/records, zero digests/timestamps, oversized payloads, and SW-05 CAS/CiphertextIndex domain violations, while encoding valid multi-homed SW-05 transactions.
/// Arrange: ReadSnapshot with DeleteByKey, inverted and zero-limit RangeScan, mismatched key/record schemas, zero timestamp, oversized metadata payload, StateViews without settlement_tier, non-Jobs with stage_idempotency_key, Blake3Bao1k and zero-length CasIndex cases, duplicate CiphertextIndex locators, and a valid multi-homed CiphertextIndex upsert.
/// Act: evaluate StorageTransactionRequestProduct::try_new on each invalid case and the valid multi-homed CiphertextIndex case.
/// Assert: each invalid case returns its exact StorageDeclarationError variant and the valid multi-homed CiphertextIndex request encodes cleanly.
#[test]
fn tx_request_try_new_enforces_read_only_range_schema_and_sw05_domain_invariants() {
    // Arrange
    let jobs_schema = StorageTableSchemaForm::Jobs {
        schema_version: StorageSchemaVersion::V1,
    };
    let resolutions_schema = StorageTableSchemaForm::Resolutions {
        schema_version: StorageSchemaVersion::V1,
    };
    let state_views_schema = StorageTableSchemaForm::StateViews {
        schema_version: StorageSchemaVersion::V1,
    };
    let cas_schema = StorageTableSchemaForm::CasIndex {
        schema_version: StorageSchemaVersion::V1,
    };
    let ct_schema = StorageTableSchemaForm::CiphertextIndex {
        schema_version: StorageSchemaVersion::V1,
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
    };

    let read_jobs_form = StorageTransactionForm::ReadSnapshot {
        table_schema: jobs_schema,
    };
    let write_jobs_form = StorageTransactionForm::AtomicWrite {
        table_schema: jobs_schema,
    };
    let write_res_form = StorageTransactionForm::AtomicWrite {
        table_schema: resolutions_schema,
    };
    let write_sv_form = StorageTransactionForm::AtomicWrite {
        table_schema: state_views_schema,
    };
    let write_cas_form = StorageTransactionForm::AtomicWrite {
        table_schema: cas_schema,
    };
    let write_ct_form = StorageTransactionForm::AtomicWrite {
        table_schema: ct_schema,
    };

    let low_key = StorageTableKeyView::Bytes64Key([0x10_u8; STORAGE_BYTES64_WIDTH]);
    let high_key = StorageTableKeyView::Bytes64Key([0x20_u8; STORAGE_BYTES64_WIDTH]);
    let ct_root = build_merkle_root_for_scheme(CommitmentSchemeId::CtMerkle512_4kV1, 0x3A_u8);
    let loc1 = build_locator_for_ciphertext(
        CommitmentSchemeId::CtMerkle512_4kV1,
        SwarmLocatorKind::BitTorrentV1,
        ct_root,
        0x11_u8,
    );
    let loc2 = build_locator_for_ciphertext(
        CommitmentSchemeId::CtMerkle512_4kV1,
        SwarmLocatorKind::BitTorrentV1,
        ct_root,
        0x22_u8,
    );

    let invalid_cases = vec![
        (
            "BRANCH-TX-REQUEST-ENCODE-READ-ONLY-MUTATION-OR-RANGE-REFUSAL: mutation_in_read",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(read_jobs_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: Some(StorageTransactionFencingView::ReadOnly),
                            operations: Some(vec![StorageTableOperationView::DeleteByKey {
                                key: low_key.clone(),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::MutationInReadOnlySnapshot,
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-READ-ONLY-MUTATION-OR-RANGE-REFUSAL: inverted_range",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(read_jobs_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: Some(StorageTransactionFencingView::ReadOnly),
                            operations: Some(vec![StorageTableOperationView::RangeScan {
                                start_key_inclusive: high_key,
                                end_key_inclusive: low_key.clone(),
                                max_records: 4,
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::InvalidRangeScanBounds,
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-READ-ONLY-MUTATION-OR-RANGE-REFUSAL: zero_max_records",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(read_jobs_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: Some(StorageTransactionFencingView::ReadOnly),
                            operations: Some(vec![StorageTableOperationView::RangeScan {
                                start_key_inclusive: low_key.clone(),
                                end_key_inclusive: low_key.clone(),
                                max_records: 0,
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::InvalidRangeScanBounds,
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-SCHEMA-KEY-OR-RECORD-REFUSAL: mismatched_key_for_jobs",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(write_jobs_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: None,
                            operations: Some(vec![StorageTableOperationView::DeleteByKey {
                                key: StorageTableKeyView::CiphertextRoot(ct_root),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::KeyDoesNotMatchTableSchema,
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-SCHEMA-KEY-OR-RECORD-REFUSAL: zero_timestamp_in_jobs",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(write_jobs_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: None,
                            operations: Some(vec![StorageTableOperationView::UpsertRecord {
                                key: low_key.clone(),
                                record: StorageTableRecordView::TransactionalMetadata(Box::new(
                                    build_transactional_metadata_record_view(
                                        TransactionalMetadataRecordViewOverrides {
                                            updated_at_unix_millis: Some(0),
                                            ..TransactionalMetadataRecordViewOverrides::default()
                                        },
                                    ),
                                )),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::ZeroUnixMillisTimestamp,
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-SCHEMA-KEY-OR-RECORD-REFUSAL: oversized_metadata_bytes",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(write_jobs_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: None,
                            operations: Some(vec![StorageTableOperationView::UpsertRecord {
                                key: low_key.clone(),
                                record: StorageTableRecordView::TransactionalMetadata(Box::new(
                                    build_transactional_metadata_record_view(
                                        TransactionalMetadataRecordViewOverrides {
                                            canonical_data_bytes: Some(vec![
                                                0xAA_u8;
                                                MAX_TABLE_RECORD_VALUE_BYTES
                                                    + 1
                                            ]),
                                            ..TransactionalMetadataRecordViewOverrides::default()
                                        },
                                    ),
                                )),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::RecordPayloadLengthOutOfBounds {
                actual_bytes: MAX_TABLE_RECORD_VALUE_BYTES + 1,
                max_bytes: MAX_TABLE_RECORD_VALUE_BYTES,
            },
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-SCHEMA-KEY-OR-RECORD-REFUSAL: state_views_missing_tier",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(write_sv_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: None,
                            operations: Some(vec![StorageTableOperationView::UpsertRecord {
                                key: low_key.clone(),
                                record: StorageTableRecordView::TransactionalMetadata(Box::new(
                                    build_transactional_metadata_record_view(
                                        TransactionalMetadataRecordViewOverrides {
                                            settlement_tier: Some(None),
                                            stage_idempotency_key: Some(None),
                                            ..TransactionalMetadataRecordViewOverrides::default()
                                        },
                                    ),
                                )),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::RecordDoesNotMatchTableSchema,
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-SCHEMA-KEY-OR-RECORD-REFUSAL: non_jobs_with_stage_key",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(write_res_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: None,
                            operations: Some(vec![StorageTableOperationView::UpsertRecord {
                                key: low_key,
                                record: StorageTableRecordView::TransactionalMetadata(Box::new(
                                    build_transactional_metadata_record_view(
                                        TransactionalMetadataRecordViewOverrides::default(),
                                    ),
                                )),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::RecordDoesNotMatchTableSchema,
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-CIPHERTEXT-OR-CAS-DOMAIN-REFUSAL: cas_non_ct512_root",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(write_cas_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: None,
                            operations: Some(vec![StorageTableOperationView::UpsertRecord {
                                key: StorageTableKeyView::CasAssetRoot(
                                    build_merkle_root_for_scheme(
                                        CommitmentSchemeId::Blake3Bao1k,
                                        0x44_u8,
                                    ),
                                ),
                                record: StorageTableRecordView::CasIndex(Box::new(
                                    build_cas_index_record_view(
                                        CasIndexRecordViewOverrides::default(),
                                    ),
                                )),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::CasIndexRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-CIPHERTEXT-OR-CAS-DOMAIN-REFUSAL: cas_zero_tarball_len",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(write_cas_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: None,
                            operations: Some(vec![StorageTableOperationView::UpsertRecord {
                                key: StorageTableKeyView::CasAssetRoot(ct_root),
                                record: StorageTableRecordView::CasIndex(Box::new(
                                    build_cas_index_record_view(CasIndexRecordViewOverrides {
                                        tarball_byte_length: Some(0),
                                        ..CasIndexRecordViewOverrides::default()
                                    }),
                                )),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::ObjectByteLengthExceedsMaximum {
                actual_bytes: 0,
                max_bytes: MAX_STORED_OBJECT_BYTES,
            },
        ),
        (
            "BRANCH-TX-REQUEST-ENCODE-CIPHERTEXT-OR-CAS-DOMAIN-REFUSAL: duplicate_locators",
            build_storage_transaction_request_constructor_params(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(write_ct_form),
                    view: Some(build_storage_transaction_request_view(
                        StorageTransactionRequestViewOverrides {
                            fencing: None,
                            operations: Some(vec![StorageTableOperationView::UpsertRecord {
                                key: StorageTableKeyView::CiphertextRoot(ct_root),
                                record: StorageTableRecordView::CiphertextHolding(Box::new(
                                    build_ciphertext_holding_record_view(
                                        CiphertextHoldingRecordViewOverrides {
                                            locators: Some(vec![loc1.clone(), loc1.clone()]),
                                            ..CiphertextHoldingRecordViewOverrides::default()
                                        },
                                    ),
                                )),
                            }]),
                        },
                    )),
                },
            ),
            StorageDeclarationError::DuplicateOrMismatchedCiphertextLocator,
        ),
    ];

    let valid_multi_homed_params = build_storage_transaction_request_constructor_params(
        StorageTransactionRequestConstructorParamsOverrides {
            form: Some(write_ct_form),
            view: Some(build_storage_transaction_request_view(
                StorageTransactionRequestViewOverrides {
                    fencing: None,
                    operations: Some(vec![StorageTableOperationView::UpsertRecord {
                        key: StorageTableKeyView::CiphertextRoot(ct_root),
                        record: StorageTableRecordView::CiphertextHolding(Box::new(
                            build_ciphertext_holding_record_view(
                                CiphertextHoldingRecordViewOverrides {
                                    holding_kind: Some(StorageHoldingKind::Obligated),
                                    locators: Some(vec![loc1, loc2]),
                                    ..CiphertextHoldingRecordViewOverrides::default()
                                },
                            ),
                        )),
                    }]),
                },
            )),
        },
    );

    // Act
    let invalid_results: Vec<_> = invalid_cases
        .into_iter()
        .map(|(case_name, params, expected_error)| {
            (
                case_name,
                StorageTransactionRequestProduct::try_new(params),
                expected_error,
            )
        })
        .collect();
    let valid_ct_product = StorageTransactionRequestProduct::try_new(valid_multi_homed_params)
        .expect("multi-homed SW-05 ciphertext request encodes cleanly");

    // Assert
    for (case_name, actual_result, expected_error) in invalid_results {
        assert_eq!(
            actual_result,
            Err(expected_error),
            "case {case_name} failed"
        );
    }
    assert_eq!(valid_ct_product.form(), write_ct_form);
} // tx_request_try_new_enforces_read_only_range_schema_and_sw05_domain_invariants

/// Covers: XA-03@v2, BRANCH-TX-REQUEST-DECODE-FORM-MISMATCH, BRANCH-TX-REQUEST-DECODE-EMPTY-OR-OVERSIZED-ENCODING, BRANCH-TX-REQUEST-DECODE-UNSUPPORTED-VERSION, BRANCH-TX-REQUEST-DECODE-FRAME-OR-INVARIANT-REFUSAL, BRANCH-TX-REQUEST-DECODE-VALID
/// Contract: StorageTransactionRequestProduct::decode_receipt refuses mismatched forms, empty/oversized buffers, unsupported versions, and corrupt/trailing frames, and decodes valid V1 frames round-trip.
/// Arrange: valid request product, mismatched accepted_form, empty product, oversized product, version-2 product, trailing-byte product, and zero-header-byte product.
/// Act: evaluate decode_receipt across each product wrapper.
/// Assert: refusals match FormDescriptorMismatch, EmptyCanonicalEncoding, EncodedPayloadExceedsMaximum, UnsupportedEncodingVersion, MalformedCanonicalFrame, and UnknownWireCode, while valid product decodes to its input view.
#[test]
fn tx_request_decode_receipt_enforces_framing_version_and_invariant_checks() {
    // Arrange
    let valid_params = build_storage_transaction_request_constructor_params(
        StorageTransactionRequestConstructorParamsOverrides::default(),
    );
    let expected_view = valid_params.view.clone();
    let valid = StorageTransactionRequestProduct::try_new(valid_params)
        .expect("default transaction request parameters construct valid product");
    let form = valid.form();
    let other_form = StorageTransactionForm::ReadSnapshot {
        table_schema: form.table_schema(),
    };
    let empty_prod = StorageTransactionRequestProduct {
        form,
        canonical_bytes: Vec::new(),
    };
    let oversized_prod = StorageTransactionRequestProduct {
        form,
        canonical_bytes: vec![
            StorageEncodingVersion::V1.wire_code();
            MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES + 1
        ],
    };
    let bad_ver_prod = StorageTransactionRequestProduct {
        form,
        canonical_bytes: vec![2_u8, form.wire_code()],
    };
    let mut trailing_bytes = valid.canonical_bytes.clone();
    trailing_bytes.push(0xFF_u8);
    let trailing_prod = StorageTransactionRequestProduct {
        form,
        canonical_bytes: trailing_bytes,
    };
    let mut unknown_hdr_bytes = valid.canonical_bytes.clone();
    unknown_hdr_bytes[1] = 0_u8;
    let unknown_hdr_prod = StorageTransactionRequestProduct {
        form,
        canonical_bytes: unknown_hdr_bytes,
    };

    // Act
    let form_mismatch_res = valid.decode_receipt(DecodeStorageTransactionRequestParams {
        accepted_form: other_form,
    });
    let empty_res = empty_prod.decode_receipt(DecodeStorageTransactionRequestParams {
        accepted_form: form,
    });
    let oversized_res = oversized_prod.decode_receipt(DecodeStorageTransactionRequestParams {
        accepted_form: form,
    });
    let bad_ver_res = bad_ver_prod.decode_receipt(DecodeStorageTransactionRequestParams {
        accepted_form: form,
    });
    let trailing_res = trailing_prod.decode_receipt(DecodeStorageTransactionRequestParams {
        accepted_form: form,
    });
    let unknown_hdr_res = unknown_hdr_prod.decode_receipt(DecodeStorageTransactionRequestParams {
        accepted_form: form,
    });
    let valid_res = valid.decode_receipt(DecodeStorageTransactionRequestParams {
        accepted_form: form,
    });

    // Assert
    assert_eq!(
        form_mismatch_res,
        Err(StorageDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(
        empty_res,
        Err(StorageDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        oversized_res,
        Err(StorageDeclarationError::EncodedPayloadExceedsMaximum {
            actual_bytes: MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES + 1,
            max_bytes: MAX_STORAGE_TRANSACTION_REQUEST_ENCODED_BYTES,
        })
    );
    assert_eq!(
        bad_ver_res,
        Err(StorageDeclarationError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );
    assert_eq!(
        trailing_res,
        Err(StorageDeclarationError::MalformedCanonicalFrame)
    );
    assert_eq!(
        unknown_hdr_res,
        Err(StorageDeclarationError::UnknownWireCode {
            domain: StorageDeclarationDomain::TransactionForm,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        valid_res,
        Ok(DecodeStorageTransactionRequestSuccessReturn {
            view: expected_view,
        })
    );
} // tx_request_decode_receipt_enforces_framing_version_and_invariant_checks
