//! Unit tests for `SingleUseStorageCheckpointTicket`, `StorageCheckpointInvocationInputs`,
//! `StorageCheckpointRequestProduct`, `StorageCheckpointResponseProduct`, and `keyed_digest`.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError, build_single_use_wrapper,
};

use super::interface::{
    MAX_CHECKPOINT_TABLE_SCHEMAS, MAX_STORAGE_DIGEST_CONTEXT_BYTES,
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, STORAGE_BYTES64_WIDTH,
    STORAGE_PRESENCE_NONCE_BYTES, StorageDeclarationError, StorageRootIdentifier,
    StorageSchemaVersion,
};
use super::interface_forms::StorageCheckpointForm;
use super::interface_products::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointRequestParams,
    DecodeStorageCheckpointRequestSuccessReturn, DecodeStorageCheckpointResponseParams,
    DecodeStorageCheckpointResponseSuccessReturn, SingleUseStorageCheckpointTicket,
    StorageCheckpointRequestProduct, StorageCheckpointResponseProduct,
};
use super::mock::{
    DEFAULT_CHECKPOINT_FORM, DEFAULT_MIGRATION_CHECKPOINT_FORM,
    StorageProductKeyedDigestParamsOverrides, build_storage_product_keyed_digest_params,
};
use super::mock_products::{
    SingleUseCheckpointTicketViewOverrides, SingleUseStorageCheckpointTicketCommitErrorOverrides,
    SingleUseStorageCheckpointTicketConstructorParamsOverrides,
    StorageCheckpointInvocationInputsOverrides, StorageCheckpointRequestConstructorParamsOverrides,
    StorageCheckpointRequestViewOverrides, StorageCheckpointResponseConstructorParamsOverrides,
    StorageCheckpointResponseViewOverrides, StorageTransactionRequestConstructorParamsOverrides,
    StorageTransactionResponseConstructorParamsOverrides, build_single_use_checkpoint_ticket_view,
    build_single_use_storage_checkpoint_ticket,
    build_single_use_storage_checkpoint_ticket_commit_error,
    build_single_use_storage_checkpoint_ticket_constructor_params,
    build_storage_checkpoint_invocation_inputs,
    build_storage_checkpoint_request_constructor_params, build_storage_checkpoint_request_product,
    build_storage_checkpoint_request_view, build_storage_checkpoint_response_constructor_params,
    build_storage_checkpoint_response_product, build_storage_checkpoint_response_view,
    build_storage_transaction_request_product, build_storage_transaction_response_product,
};

/// Covers: XA-03@v2, BRANCH-SINGLE-USE-TICKET-ENCODE-DISALLOWED-FORM-OR-INVALID-VIEW, BRANCH-SINGLE-USE-TICKET-ENCODE-VALID, BRANCH-SINGLE-USE-TICKET-DECODE-VALID
/// Contract: SingleUseStorageCheckpointTicket::try_new refuses non-migration forms and zero nonce/commitment/timestamp fields, and encodes valid 109-byte migration tickets that borrow-decode cleanly.
/// Arrange: CreateCheckpoint form, zero presence_nonce, zero migration_target_commitment, zero issued_at_unix_millis, and valid PrepareMigration parameters.
/// Act: evaluate SingleUseStorageCheckpointTicket::try_new on each input and decode_receipt on the valid ticket.
/// Assert: refusals match CheckpointFormDisallowsSingleUseTicket, AllZeroPresenceNonce, AllZeroBytes64Value, and ZeroUnixMillisTimestamp, while valid ticket decodes to the input view without consuming self.
#[test]
fn single_use_checkpoint_ticket_enforces_form_and_field_bounds_and_round_trips_borrow_decode() {
    // Arrange
    let disallowed_form_params = build_single_use_storage_checkpoint_ticket_constructor_params(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(DEFAULT_CHECKPOINT_FORM),
            view: None,
        },
    );
    let zero_nonce_params = build_single_use_storage_checkpoint_ticket_constructor_params(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: None,
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    presence_nonce: Some([0_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                    ..SingleUseCheckpointTicketViewOverrides::default()
                },
            )),
        },
    );
    let zero_commit_params = build_single_use_storage_checkpoint_ticket_constructor_params(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: None,
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    migration_target_commitment: Some([0_u8; STORAGE_BYTES64_WIDTH]),
                    ..SingleUseCheckpointTicketViewOverrides::default()
                },
            )),
        },
    );
    let zero_ts_params = build_single_use_storage_checkpoint_ticket_constructor_params(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: None,
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    issued_at_unix_millis: Some(0),
                    ..SingleUseCheckpointTicketViewOverrides::default()
                },
            )),
        },
    );
    let valid_params = build_single_use_storage_checkpoint_ticket_constructor_params(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
    );
    let expected_view = valid_params.view;

    // Act
    let disallowed_res = SingleUseStorageCheckpointTicket::try_new(disallowed_form_params);
    let zero_nonce_res = SingleUseStorageCheckpointTicket::try_new(zero_nonce_params);
    let zero_commit_res = SingleUseStorageCheckpointTicket::try_new(zero_commit_params);
    let zero_ts_res = SingleUseStorageCheckpointTicket::try_new(zero_ts_params);
    let valid_ticket =
        SingleUseStorageCheckpointTicket::try_new(valid_params).expect("valid ticket constructs");
    let decoded_view = valid_ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
        accepted_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
    });

    // Assert
    assert_eq!(
        disallowed_res,
        Err(StorageDeclarationError::CheckpointFormDisallowsSingleUseTicket)
    );
    assert_eq!(
        zero_nonce_res,
        Err(StorageDeclarationError::AllZeroPresenceNonce)
    );
    assert_eq!(
        zero_commit_res,
        Err(StorageDeclarationError::AllZeroBytes64Value)
    );
    assert_eq!(
        zero_ts_res,
        Err(StorageDeclarationError::ZeroUnixMillisTimestamp)
    );
    assert_eq!(decoded_view, Ok(expected_view));
} // single_use_checkpoint_ticket_enforces_form_and_field_bounds_and_round_trips_borrow_decode

/// Covers: XA-03@v2, BRANCH-SINGLE-USE-TICKET-DECODE-FORM-OR-WRAPPER-REFUSAL, BRANCH-SINGLE-USE-TICKET-DECODE-VERSION-OR-DOMAIN-REFUSAL, BRANCH-SINGLE-USE-TICKET-COMMIT-PRE-CONSUME-OR-MODE-REFUSAL, BRANCH-SINGLE-USE-TICKET-COMMIT-SUCCESS, BRANCH-SINGLE-USE-TICKET-DIAGNOSTICS-SOURCE-RECOVERY-AND-TEST-CT-EQ
/// Contract: SingleUseStorageCheckpointTicket refuses form/wrapper/version/domain mismatches without consuming self, recovers unconsumed self on pre-commit or HolderAssistedGrantEmission refusal, emits descriptor-only Debug/Display, and supports constant-time equality under test configuration.
/// Arrange: valid ticket carrying recognizable ASCII bytes in presence_nonce, wrapper-mismatched ticket, bad-version ticket, and second identical ticket for constant-time comparison and move recovery.
/// Act: test decode_receipt refusals, Debug/Display secret safety, HolderAssistedGrantEmission commit refusal + into_unconsumed recovery + OutputEmission commit, and pre-commit corrupt ticket recovery.
/// Assert: decode_receipt refuses form, disallowed-checkpoint, wrapper, and version mismatches, Debug/Display omit raw nonce bytes, commit refusal preserves unconsumed ticket equal under ConstantTimeEq, Error::source downcasts to StorageDeclarationError, and recovered ticket commits cleanly under OutputEmission.
#[test]
fn single_use_ticket_decode_refusals_diagnostics_constant_time_eq_and_unconsumed_recovery() {
    // Arrange
    let marker_nonce = *b"PRESENCE_NONCE_MARKER_0123456789";
    let expected_ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(DEFAULT_MIGRATION_CHECKPOINT_FORM),
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    presence_nonce: Some(marker_nonce),
                    ..SingleUseCheckpointTicketViewOverrides::default()
                },
            )),
        },
    );
    let matching_ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(DEFAULT_MIGRATION_CHECKPOINT_FORM),
            view: Some(build_single_use_checkpoint_ticket_view(
                SingleUseCheckpointTicketViewOverrides {
                    presence_nonce: Some(marker_nonce),
                    ..SingleUseCheckpointTicketViewOverrides::default()
                },
            )),
        },
    );
    let wrong_su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
    let wrapper_mismatch_ticket = SingleUseStorageCheckpointTicket {
        checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
        wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(wrong_su_form),
            material: Some(SingleUseMaterial::Public(
                vec![0x11_u8; SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES],
            )),
        }),
    };
    let su_form = DEFAULT_MIGRATION_CHECKPOINT_FORM
        .single_use_ticket_form()
        .expect("migration form has single-use form");
    let mut bad_ver_bytes = expected_ticket.wrapper.expose_secret_bytes().to_vec();
    bad_ver_bytes[0] = 7_u8;
    let expected_pre_consume_err = build_single_use_storage_checkpoint_ticket_commit_error(
        SingleUseStorageCheckpointTicketCommitErrorOverrides {
            reason: Some(StorageDeclarationError::UnsupportedEncodingVersion { wire_code: 7_u8 }),
            unconsumed: Some(SingleUseStorageCheckpointTicket {
                checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Public(bad_ver_bytes.clone())),
                }),
            }),
        },
    );
    let bad_ver_ticket = SingleUseStorageCheckpointTicket {
        checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
        wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(bad_ver_bytes)),
        }),
    };
    let disallowed_form_ticket = SingleUseStorageCheckpointTicket {
        checkpoint_form: DEFAULT_CHECKPOINT_FORM,
        wrapper: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(SingleUseMaterial::Public(
                vec![0x11_u8; SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES],
            )),
        }),
    };
    let other_migration_form = StorageCheckpointForm::CommitMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };

    // Act
    let tickets_equal_before_commit = expected_ticket == matching_ticket;
    let debug_text = format!("{expected_ticket:?}");
    let display_text = format!("{expected_ticket}");
    let form_mismatch =
        expected_ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
            accepted_form: other_migration_form,
        });
    let disallowed_accepted =
        disallowed_form_ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
            accepted_form: DEFAULT_CHECKPOINT_FORM,
        });
    let wrapper_refusal =
        wrapper_mismatch_ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
            accepted_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
        });
    let bad_ver_refusal =
        bad_ver_ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams {
            accepted_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
        });
    let pre_consume_err = bad_ver_ticket
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .expect_err("corrupt version fails pre-commit decode without consuming wrapper");
    let pre_consume_matches_expected = pre_consume_err == expected_pre_consume_err;
    let recovered_bad_ver = pre_consume_err.into_unconsumed();
    let expected_bad_ver_ticket = expected_pre_consume_err.into_unconsumed();
    let grant_err = expected_ticket
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::HolderAssistedGrantEmission,
        })
        .expect_err("unscoped migration ticket refuses HolderAssistedGrantEmission");
    let err_debug = format!("{grant_err:?}");
    let err_display = format!("{grant_err}");
    let grant_reason = grant_err.reason().clone();
    let grant_source_downcast = grant_err
        .source()
        .and_then(|s| s.downcast_ref::<StorageDeclarationError>())
        .cloned();
    let recovered = grant_err.into_unconsumed();
    let recovered_matches = recovered == matching_ticket;
    let committed = recovered
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("recovered ticket commits under OutputEmission");

    // Assert
    assert!(tickets_equal_before_commit);
    assert!(!debug_text.contains("PRESENCE_NONCE_MARKER"));
    assert!(!display_text.contains("PRESENCE_NONCE_MARKER"));
    assert_eq!(
        form_mismatch,
        Err(StorageDeclarationError::FormDescriptorMismatch)
    );
    assert_eq!(
        disallowed_accepted,
        Err(StorageDeclarationError::CheckpointFormDisallowsSingleUseTicket)
    );
    assert_eq!(
        wrapper_refusal,
        Err(StorageDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: su_form,
                actual_form: wrong_su_form,
            }
        ))
    );
    assert_eq!(
        bad_ver_refusal,
        Err(StorageDeclarationError::UnsupportedEncodingVersion { wire_code: 7_u8 })
    );
    assert!(pre_consume_matches_expected);
    assert_eq!(recovered_bad_ver, expected_bad_ver_ticket);
    assert!(!err_debug.contains("PRESENCE_NONCE_MARKER"));
    assert!(!err_display.contains("PRESENCE_NONCE_MARKER"));
    assert_eq!(
        grant_reason,
        StorageDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            }
        )
    );
    assert_eq!(grant_source_downcast, Some(grant_reason));
    assert!(recovered_matches);
    assert_eq!(
        committed.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
} // single_use_ticket_decode_refusals_diagnostics_constant_time_eq_and_unconsumed_recovery

/// Covers: XA-03@v2, BRANCH-CHECKPOINT-INVOCATION-VALIDATE-TICKET-OR-REQUEST-REFUSAL, BRANCH-CHECKPOINT-INVOCATION-VALIDATE-SUCCESS, BRANCH-CHECKPOINT-REQUEST-ENCODE-REFUSAL, BRANCH-CHECKPOINT-REQUEST-ENCODE-VALID, BRANCH-CHECKPOINT-REQUEST-DECODE-REFUSAL, BRANCH-CHECKPOINT-REQUEST-DECODE-VALID, BRANCH-CHECKPOINT-RESPONSE-ENCODE-REFUSAL, BRANCH-CHECKPOINT-RESPONSE-ENCODE-VALID, BRANCH-CHECKPOINT-RESPONSE-DECODE-REFUSAL, BRANCH-CHECKPOINT-RESPONSE-DECODE-VALID
/// Contract: StorageCheckpointRequestProduct, StorageCheckpointInvocationInputs, and StorageCheckpointResponseProduct enforce digest, timestamp, table-schema, migration-ticket presence, output inheritance, and V1 framing invariants without consuming tickets.
/// Arrange: invalid/valid checkpoint requests, invocation bundles missing or unexpectedly carrying migration tickets, valid non-migration and migration bundles, and invalid/valid checkpoint responses.
/// Act: evaluate try_new, decode_receipt, and validate_for_form across each fixture.
/// Assert: refusals return exact StorageDeclarationError variants, StorageCheckpointInvocationInputs formats descriptor-only Debug output, and valid checkpoint products and invocation bundles round-trip without consuming migration_ticket.
#[test]
fn checkpoint_products_and_invocation_inputs_enforce_ticket_table_and_inheritance_contracts() {
    // Arrange
    let zero_id_req = build_storage_checkpoint_request_constructor_params(
        StorageCheckpointRequestConstructorParamsOverrides {
            form: None,
            view: Some(build_storage_checkpoint_request_view(
                StorageCheckpointRequestViewOverrides {
                    checkpoint_id_bytes64: Some([0_u8; STORAGE_BYTES64_WIDTH]),
                    ..StorageCheckpointRequestViewOverrides::default()
                },
            )),
        },
    );
    let empty_tables_req = build_storage_checkpoint_request_constructor_params(
        StorageCheckpointRequestConstructorParamsOverrides {
            form: None,
            view: Some(build_storage_checkpoint_request_view(
                StorageCheckpointRequestViewOverrides {
                    table_schemas: Some(BTreeSet::new()),
                    ..StorageCheckpointRequestViewOverrides::default()
                },
            )),
        },
    );
    let valid_cp_req_params = build_storage_checkpoint_request_constructor_params(
        StorageCheckpointRequestConstructorParamsOverrides::default(),
    );
    let expected_cp_req_view = valid_cp_req_params.view.clone();
    let valid_cp_req = StorageCheckpointRequestProduct::try_new(valid_cp_req_params)
        .expect("valid checkpoint request constructs");
    let bad_cp_req = StorageCheckpointRequestProduct {
        form: DEFAULT_CHECKPOINT_FORM,
        canonical_bytes: vec![2_u8],
    };

    let missing_ticket_inputs =
        build_storage_checkpoint_invocation_inputs(StorageCheckpointInvocationInputsOverrides {
            request: Some(build_storage_checkpoint_request_product(
                StorageCheckpointRequestConstructorParamsOverrides {
                    form: Some(DEFAULT_MIGRATION_CHECKPOINT_FORM),
                    view: None,
                },
            )),
            migration_ticket: Some(None),
        });
    let unexpected_ticket_inputs =
        build_storage_checkpoint_invocation_inputs(StorageCheckpointInvocationInputsOverrides {
            request: Some(valid_cp_req.clone()),
            migration_ticket: Some(Some(build_single_use_storage_checkpoint_ticket(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            ))),
        });
    let valid_non_migration_inputs = build_storage_checkpoint_invocation_inputs(
        StorageCheckpointInvocationInputsOverrides::default(),
    );
    let valid_migration_inputs =
        build_storage_checkpoint_invocation_inputs(StorageCheckpointInvocationInputsOverrides {
            request: Some(build_storage_checkpoint_request_product(
                StorageCheckpointRequestConstructorParamsOverrides {
                    form: Some(DEFAULT_MIGRATION_CHECKPOINT_FORM),
                    view: None,
                },
            )),
            migration_ticket: None,
        });

    let zero_tables_res = build_storage_checkpoint_response_constructor_params(
        StorageCheckpointResponseConstructorParamsOverrides {
            form: None,
            view: Some(build_storage_checkpoint_response_view(
                StorageCheckpointResponseViewOverrides {
                    verified_table_count: Some(0),
                    ..StorageCheckpointResponseViewOverrides::default()
                },
            )),
        },
    );
    let over_tables_res = build_storage_checkpoint_response_constructor_params(
        StorageCheckpointResponseConstructorParamsOverrides {
            form: None,
            view: Some(build_storage_checkpoint_response_view(
                StorageCheckpointResponseViewOverrides {
                    verified_table_count: Some(
                        u16::try_from(MAX_CHECKPOINT_TABLE_SCHEMAS + 1).unwrap_or(18),
                    ),
                    ..StorageCheckpointResponseViewOverrides::default()
                },
            )),
        },
    );
    let valid_cp_res_params = build_storage_checkpoint_response_constructor_params(
        StorageCheckpointResponseConstructorParamsOverrides::default(),
    );
    let expected_cp_res_view = valid_cp_res_params.view;
    let valid_cp_res = StorageCheckpointResponseProduct::try_new(valid_cp_res_params)
        .expect("valid checkpoint response constructs");
    let cp_res_form = valid_cp_res.form();
    let bad_cp_res = StorageCheckpointResponseProduct {
        form: cp_res_form,
        canonical_bytes: Vec::new(),
    };

    // Act
    let zero_id_req_res = StorageCheckpointRequestProduct::try_new(zero_id_req);
    let empty_tables_req_res = StorageCheckpointRequestProduct::try_new(empty_tables_req);
    let bad_cp_req_res = bad_cp_req.decode_receipt(DecodeStorageCheckpointRequestParams {
        accepted_form: DEFAULT_CHECKPOINT_FORM,
    });
    let valid_cp_req_res = valid_cp_req.decode_receipt(DecodeStorageCheckpointRequestParams {
        accepted_form: DEFAULT_CHECKPOINT_FORM,
    });
    let missing_res = missing_ticket_inputs.validate_for_form(DEFAULT_MIGRATION_CHECKPOINT_FORM);
    let unexpected_ticket_res = unexpected_ticket_inputs.validate_for_form(DEFAULT_CHECKPOINT_FORM);
    let non_migration_validated = valid_non_migration_inputs
        .validate_for_form(DEFAULT_CHECKPOINT_FORM)
        .expect("non-migration invocation validates without ticket");
    let inputs_debug = format!("{valid_migration_inputs:?}");
    let validated = valid_migration_inputs
        .validate_for_form(DEFAULT_MIGRATION_CHECKPOINT_FORM)
        .expect("migration invocation validates without consuming ticket");
    let zero_tables_res_out = StorageCheckpointResponseProduct::try_new(zero_tables_res);
    let over_tables_res_out = StorageCheckpointResponseProduct::try_new(over_tables_res);
    let cp_res_inheritance_err =
        valid_cp_res.decode_receipt(DecodeStorageCheckpointResponseParams {
            accepted_form: cp_res_form,
            expected_request_form: Some(DEFAULT_MIGRATION_CHECKPOINT_FORM),
        });
    let bad_cp_res_err = bad_cp_res.decode_receipt(DecodeStorageCheckpointResponseParams {
        accepted_form: cp_res_form,
        expected_request_form: None,
    });
    let valid_cp_res_ok = valid_cp_res.decode_receipt(DecodeStorageCheckpointResponseParams {
        accepted_form: cp_res_form,
        expected_request_form: Some(DEFAULT_CHECKPOINT_FORM),
    });

    // Assert
    assert_eq!(
        zero_id_req_res,
        Err(StorageDeclarationError::AllZeroBytes64Value)
    );
    assert_eq!(
        empty_tables_req_res,
        Err(StorageDeclarationError::InvalidCheckpointTableSchemaList)
    );
    assert_eq!(
        bad_cp_req_res,
        Err(StorageDeclarationError::UnsupportedEncodingVersion { wire_code: 2_u8 })
    );
    assert_eq!(
        valid_cp_req_res,
        Ok(DecodeStorageCheckpointRequestSuccessReturn {
            view: expected_cp_req_view.clone(),
        })
    );

    assert_eq!(
        missing_res,
        Err(StorageDeclarationError::MissingRequiredMigrationTicket)
    );
    assert_eq!(
        unexpected_ticket_res,
        Err(StorageDeclarationError::UnexpectedMigrationTicket)
    );
    assert!(unexpected_ticket_inputs.migration_ticket.is_some());
    assert_eq!(non_migration_validated.request_view, expected_cp_req_view);
    assert!(non_migration_validated.ticket_view.is_none());

    assert!(inputs_debug.contains("StorageCheckpointInvocationInputs"));
    assert!(validated.ticket_view.is_some());
    assert!(valid_migration_inputs.migration_ticket.is_some());

    assert_eq!(
        zero_tables_res_out,
        Err(StorageDeclarationError::InvalidCheckpointResponseReceipt)
    );
    assert_eq!(
        over_tables_res_out,
        Err(StorageDeclarationError::InvalidCheckpointResponseReceipt)
    );
    assert_eq!(
        cp_res_inheritance_err,
        Err(StorageDeclarationError::OutputFormInheritanceMismatch)
    );
    assert_eq!(
        bad_cp_res_err,
        Err(StorageDeclarationError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        valid_cp_res_ok,
        Ok(DecodeStorageCheckpointResponseSuccessReturn {
            view: expected_cp_res_view,
        })
    );
} // checkpoint_products_and_invocation_inputs_enforce_ticket_table_and_inheritance_contracts

/// Covers: XA-03@v2, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS
/// Contract: keyed_digest across all five storage boundary products refuses oversized caller context, checked transcript overflow, and empty/invalid digest keys, and produces deterministic domain-separated 64-byte KMAC256 digests without consuming products.
/// Arrange: all five built storage products, a SecretWrapper, oversized context (> MAX_STORAGE_DIGEST_CONTEXT_BYTES), empty digest key, overflowing transcript dimensions, and valid digest parameters.
/// Act: evaluate keyed_digest across all five products and compute_storage_transcript_dimensions at u32/usize overflow boundaries.
/// Assert: oversized context returns DigestContextExceedsMaximum, overflow returns DigestTranscriptLengthOverflow, empty key propagates SecretWrapper(EmptyDigestKey), and valid calls produce deterministic distinct 64-byte digests across product kinds.
#[test]
fn product_keyed_digest_enforces_context_and_overflow_bounds_and_separates_product_domains() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let tx_req = build_storage_transaction_request_product(
        StorageTransactionRequestConstructorParamsOverrides::default(),
    );
    let tx_res = build_storage_transaction_response_product(
        StorageTransactionResponseConstructorParamsOverrides::default(),
    );
    let ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
    );
    let cp_req = build_storage_checkpoint_request_product(
        StorageCheckpointRequestConstructorParamsOverrides::default(),
    );
    let cp_res = build_storage_checkpoint_response_product(
        StorageCheckpointResponseConstructorParamsOverrides::default(),
    );
    let oversized_ctx = vec![0xAA_u8; MAX_STORAGE_DIGEST_CONTEXT_BYTES + 1];

    // Act
    let over_ctx_res = tx_req.keyed_digest(build_storage_product_keyed_digest_params(
        &secret,
        b"valid-prf-key",
        &oversized_ctx,
        StorageProductKeyedDigestParamsOverrides,
    ));
    let overflow_res = super::wire_codec::compute_storage_transcript_dimensions(usize::MAX, 64);
    let empty_key_res = ticket.keyed_digest(build_storage_product_keyed_digest_params(
        &secret,
        b"",
        b"ctx",
        StorageProductKeyedDigestParamsOverrides,
    ));

    let valid_params = build_storage_product_keyed_digest_params(
        &secret,
        b"valid-prf-key",
        b"stage-slot-0",
        StorageProductKeyedDigestParamsOverrides,
    );
    let d1 = tx_req.keyed_digest(valid_params).expect("tx_req digest");
    let d1_repeat = tx_req
        .keyed_digest(valid_params)
        .expect("tx_req digest repeat");
    let d2 = tx_res.keyed_digest(valid_params).expect("tx_res digest");
    let d3 = ticket.keyed_digest(valid_params).expect("ticket digest");
    let d4 = cp_req.keyed_digest(valid_params).expect("cp_req digest");
    let d5 = cp_res.keyed_digest(valid_params).expect("cp_res digest");

    // Assert
    assert_eq!(
        over_ctx_res,
        Err(StorageDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_STORAGE_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_STORAGE_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        overflow_res,
        Err(StorageDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 64,
        })
    );
    assert_eq!(
        empty_key_res,
        Err(StorageDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey,
        ))
    );
    assert_eq!(d1, d1_repeat);
    assert_ne!(d1, d2);
    assert_ne!(d2, d3);
    assert_ne!(d3, d4);
    assert_ne!(d4, d5);
    assert_eq!(BTreeSet::from([d1, d2, d3, d4, d5]).len(), 5);
} // product_keyed_digest_enforces_context_and_overflow_bounds_and_separates_product_domains
