//! Persisted regression fixtures and per-product verification checks for
//! [`super::run_storage_declaration_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};

use super::interface::{
    InternalAdmissionReturn, SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, StorageDeclarationError,
    StorageEncodingVersion, StorageRootIdentifier, StorageSchemaVersion,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTransactionForm,
    StorageTransactionResultForm,
};
use super::interface_products::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointRequestParams,
    DecodeStorageCheckpointResponseParams, DecodeStorageTransactionRequestParams,
    DecodeStorageTransactionResponseParams, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketConstructorParams,
    SingleUseStorageCheckpointTicketTryNewReturn, StorageCheckpointRequestConstructorParams,
    StorageCheckpointRequestProduct, StorageCheckpointResponseConstructorParams,
    StorageCheckpointResponseProduct, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseProduct,
};
use super::mock::{
    DEFAULT_CHECKPOINT_FORM, DEFAULT_MIGRATION_CHECKPOINT_FORM, DEFAULT_TRANSACTION_FORM,
};
use super::mock_conformance::{
    InternalConformanceStepReturn, StorageFormConformanceCheck, StorageFormConformanceError,
    StorageFormConformanceRegressionCase, StorageFormConformanceSubject,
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

fn reconstruct_single_use_ticket_for_replay(
    ticket_checkpoint_form: StorageCheckpointForm,
    single_use_form_descriptor: SingleUseFormDescriptor,
    raw_payload_bytes: &[u8],
) -> SingleUseStorageCheckpointTicketTryNewReturn {
    let material = match single_use_form_descriptor {
        SingleUseFormDescriptor::PublicUnscoped { .. } => {
            SingleUseMaterial::Public(raw_payload_bytes.to_vec())
        }
        SingleUseFormDescriptor::Unscoped { secret_form }
        | SingleUseFormDescriptor::AssetScoped { secret_form }
        | SingleUseFormDescriptor::EntitlementScoped { secret_form } => SingleUseMaterial::Secret(
            build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(raw_payload_bytes.to_vec()),
            }),
        ),
    };
    let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form_descriptor,
        material,
    })
    .map_err(StorageDeclarationError::SingleUseWrapper)?;
    Ok(SingleUseStorageCheckpointTicket {
        checkpoint_form: ticket_checkpoint_form,
        wrapper,
    })
}

pub(super) fn default_persisted_regression_cases() -> Vec<StorageFormConformanceRegressionCase> {
    let tx_result_form = StorageTransactionResultForm::from_request_form(DEFAULT_TRANSACTION_FORM);
    let cp_result_form = StorageCheckpointResultForm::from_request_form(DEFAULT_CHECKPOINT_FORM);
    let valid_ticket = build_single_use_storage_checkpoint_ticket(
        SingleUseStorageCheckpointTicketConstructorParamsOverrides {
            checkpoint_form: Some(DEFAULT_MIGRATION_CHECKPOINT_FORM),
            view: None,
        },
    );
    let valid_ticket_bytes = valid_ticket.wrapper.expose_secret_bytes().to_vec();
    let su_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
    };
    let mut bad_ver_ticket_bytes = valid_ticket_bytes.clone();
    bad_ver_ticket_bytes[0] = 2_u8;
    let alt_migration_form = StorageCheckpointForm::CommitMigration {
        store_root: StorageRootIdentifier::Configuration,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };

    vec![
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_tx_request_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: DEFAULT_TRANSACTION_FORM,
                product: build_storage_transaction_request_product(
                    StorageTransactionRequestConstructorParamsOverrides::default(),
                ),
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_tx_request_empty_refusal"),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionRequest {
                accepted_form: DEFAULT_TRANSACTION_FORM,
                product: StorageTransactionRequestProduct {
                    form: DEFAULT_TRANSACTION_FORM,
                    canonical_bytes: Vec::new(),
                },
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_tx_response_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::TransactionResponse {
                accepted_form: tx_result_form,
                expected_request_form: Some(DEFAULT_TRANSACTION_FORM),
                product: build_storage_transaction_response_product(
                    StorageTransactionResponseConstructorParamsOverrides::default(),
                ),
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_tx_response_unsupported_version_refusal"),
            expect_valid: false,
            subject: StorageFormConformanceSubject::TransactionResponse {
                accepted_form: tx_result_form,
                expected_request_form: Some(DEFAULT_TRANSACTION_FORM),
                product: StorageTransactionResponseProduct {
                    form: tx_result_form,
                    canonical_bytes: vec![2_u8, 0xAA_u8],
                },
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_single_use_ticket_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::SingleUseCheckpointTicket {
                accepted_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                ticket_checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                single_use_form_descriptor: su_form,
                raw_payload_bytes: valid_ticket_bytes.clone(),
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_single_use_ticket_unsupported_version_refusal"),
            expect_valid: false,
            subject: StorageFormConformanceSubject::SingleUseCheckpointTicket {
                accepted_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                ticket_checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                single_use_form_descriptor: su_form,
                raw_payload_bytes: bad_ver_ticket_bytes,
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_single_use_ticket_form_mismatch_refusal"),
            expect_valid: false,
            subject: StorageFormConformanceSubject::SingleUseCheckpointTicket {
                accepted_form: alt_migration_form,
                ticket_checkpoint_form: DEFAULT_MIGRATION_CHECKPOINT_FORM,
                single_use_form_descriptor: su_form,
                raw_payload_bytes: valid_ticket_bytes,
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_checkpoint_request_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::CheckpointRequest {
                accepted_form: DEFAULT_CHECKPOINT_FORM,
                product: build_storage_checkpoint_request_product(
                    StorageCheckpointRequestConstructorParamsOverrides::default(),
                ),
            },
        },
        StorageFormConformanceRegressionCase {
            case_label: String::from("persisted_checkpoint_response_valid"),
            expect_valid: true,
            subject: StorageFormConformanceSubject::CheckpointResponse {
                accepted_form: cp_result_form,
                expected_request_form: Some(DEFAULT_CHECKPOINT_FORM),
                product: build_storage_checkpoint_response_product(
                    StorageCheckpointResponseConstructorParamsOverrides::default(),
                ),
            },
        },
    ]
}

fn verify_expected_refusal_bytes<T>(
    same_form: bool,
    raw_bytes: &[u8],
    decoded: InternalAdmissionReturn<T>,
    label: &str,
) -> InternalConformanceStepReturn {
    if same_form {
        match raw_bytes.first().copied() {
            None => {
                return match decoded {
                    Err(StorageDeclarationError::EmptyCanonicalEncoding) => Ok(()),
                    Err(other) => Err(StorageFormConformanceError {
                        check: StorageFormConformanceCheck::EmptyEncodingRefused,
                        detail: label.to_owned(),
                        decode_error: Some(other),
                    }),
                    Ok(_) => Err(StorageFormConformanceError {
                        check: StorageFormConformanceCheck::EmptyEncodingRefused,
                        detail: label.to_owned(),
                        decode_error: None,
                    }),
                };
            }
            Some(wire_code) if StorageEncodingVersion::try_from_wire_code(wire_code).is_err() => {
                return match decoded {
                    Err(StorageDeclarationError::UnsupportedEncodingVersion {
                        wire_code: actual_code,
                    }) if actual_code == wire_code => Ok(()),
                    Err(other) => Err(StorageFormConformanceError {
                        check: StorageFormConformanceCheck::UnsupportedVersionRefused,
                        detail: label.to_owned(),
                        decode_error: Some(other),
                    }),
                    Ok(_) => Err(StorageFormConformanceError {
                        check: StorageFormConformanceCheck::UnsupportedVersionRefused,
                        detail: label.to_owned(),
                        decode_error: None,
                    }),
                };
            }
            Some(_) => {}
        }
    }
    match decoded {
        Err(_) => Ok(()),
        Ok(_) => Err(StorageFormConformanceError {
            check: StorageFormConformanceCheck::MalformedRejected,
            detail: label.to_owned(),
            decode_error: None,
        }),
    }
}

pub(super) fn verify_tx_request_case(
    accepted_form: StorageTransactionForm,
    product: &StorageTransactionRequestProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product.decode_receipt(DecodeStorageTransactionRequestParams { accepted_form });
    if !expect_valid {
        return verify_expected_refusal_bytes(
            product.form == accepted_form,
            &product.canonical_bytes,
            decoded,
            label,
        );
    }
    match decoded {
        Ok(success) => {
            let reencoded = StorageTransactionRequestProduct::try_new(
                StorageTransactionRequestConstructorParams {
                    form: accepted_form,
                    view: success.view,
                },
            )
            .map_err(|err| StorageFormConformanceError {
                check: StorageFormConformanceCheck::DeterministicReencode,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(StorageFormConformanceError {
                    check: StorageFormConformanceCheck::DeterministicReencode,
                    detail: format!("{label}: re-encoded transaction request mismatch"),
                    decode_error: None,
                })
            }
        }
        Err(err) => Err(StorageFormConformanceError {
            check: StorageFormConformanceCheck::ValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
    }
}

pub(super) fn verify_tx_response_case(
    accepted_form: StorageTransactionResultForm,
    expected_request_form: Option<StorageTransactionForm>,
    product: &StorageTransactionResponseProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product.decode_receipt(DecodeStorageTransactionResponseParams {
        accepted_form,
        expected_request_form,
    });
    let inheritance_ok = expected_request_form
        .is_none_or(|req| StorageTransactionResultForm::from_request_form(req) == accepted_form);
    if !expect_valid {
        return verify_expected_refusal_bytes(
            product.form == accepted_form && inheritance_ok,
            &product.canonical_bytes,
            decoded,
            label,
        );
    }
    match decoded {
        Ok(success) => {
            let reencoded = StorageTransactionResponseProduct::try_new(
                StorageTransactionResponseConstructorParams {
                    form: accepted_form,
                    view: success.view,
                },
            )
            .map_err(|err| StorageFormConformanceError {
                check: StorageFormConformanceCheck::DeterministicReencode,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(StorageFormConformanceError {
                    check: StorageFormConformanceCheck::DeterministicReencode,
                    detail: format!("{label}: re-encoded transaction response mismatch"),
                    decode_error: None,
                })
            }
        }
        Err(err) => Err(StorageFormConformanceError {
            check: StorageFormConformanceCheck::ValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
    }
}

pub(super) fn verify_single_use_ticket_borrowed(
    accepted_form: StorageCheckpointForm,
    ticket: &SingleUseStorageCheckpointTicket,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded =
        ticket.decode_receipt(DecodeSingleUseStorageCheckpointTicketParams { accepted_form });
    let expected_su = accepted_form.single_use_ticket_form();
    let same_outer = ticket.checkpoint_form == accepted_form
        && Some(ticket.single_use_form_descriptor()) == expected_su;
    if !expect_valid {
        return verify_expected_refusal_bytes(
            same_outer,
            ticket.wrapper.expose_secret_bytes(),
            decoded,
            label,
        );
    }
    match decoded {
        Ok(view) => {
            let reencoded = SingleUseStorageCheckpointTicket::try_new(
                SingleUseStorageCheckpointTicketConstructorParams {
                    checkpoint_form: accepted_form,
                    view,
                },
            )
            .map_err(|err| StorageFormConformanceError {
                check: StorageFormConformanceCheck::DeterministicReencode,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if reencoded.wrapper.expose_secret_bytes() != ticket.wrapper.expose_secret_bytes() {
                return Err(StorageFormConformanceError {
                    check: StorageFormConformanceCheck::DeterministicReencode,
                    detail: format!("{label}: re-encoded single-use ticket mismatch"),
                    decode_error: None,
                });
            }
            reencoded
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::DurableStoreCustody,
                })
                .map_err(|err| StorageFormConformanceError {
                    check: StorageFormConformanceCheck::ValidRoundTrip,
                    detail: label.to_owned(),
                    decode_error: Some(err.reason().clone()),
                })?;
            Ok(())
        }
        Err(err) => Err(StorageFormConformanceError {
            check: StorageFormConformanceCheck::ValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
    }
}

pub(super) fn verify_cp_request_case(
    accepted_form: StorageCheckpointForm,
    product: &StorageCheckpointRequestProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product.decode_receipt(DecodeStorageCheckpointRequestParams { accepted_form });
    if !expect_valid {
        return verify_expected_refusal_bytes(
            product.form == accepted_form,
            &product.canonical_bytes,
            decoded,
            label,
        );
    }
    match decoded {
        Ok(success) => {
            let reencoded = StorageCheckpointRequestProduct::try_new(
                StorageCheckpointRequestConstructorParams {
                    form: accepted_form,
                    view: success.view,
                },
            )
            .map_err(|err| StorageFormConformanceError {
                check: StorageFormConformanceCheck::DeterministicReencode,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(StorageFormConformanceError {
                    check: StorageFormConformanceCheck::DeterministicReencode,
                    detail: format!("{label}: re-encoded checkpoint request mismatch"),
                    decode_error: None,
                })
            }
        }
        Err(err) => Err(StorageFormConformanceError {
            check: StorageFormConformanceCheck::ValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
    }
}

pub(super) fn verify_cp_response_case(
    accepted_form: StorageCheckpointResultForm,
    expected_request_form: Option<StorageCheckpointForm>,
    product: &StorageCheckpointResponseProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product.decode_receipt(DecodeStorageCheckpointResponseParams {
        accepted_form,
        expected_request_form,
    });
    let inheritance_ok = expected_request_form
        .is_none_or(|req| StorageCheckpointResultForm::from_request_form(req) == accepted_form);
    if !expect_valid {
        return verify_expected_refusal_bytes(
            product.form == accepted_form && inheritance_ok,
            &product.canonical_bytes,
            decoded,
            label,
        );
    }
    match decoded {
        Ok(success) => {
            let reencoded = StorageCheckpointResponseProduct::try_new(
                StorageCheckpointResponseConstructorParams {
                    form: accepted_form,
                    view: success.view,
                },
            )
            .map_err(|err| StorageFormConformanceError {
                check: StorageFormConformanceCheck::DeterministicReencode,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(StorageFormConformanceError {
                    check: StorageFormConformanceCheck::DeterministicReencode,
                    detail: format!("{label}: re-encoded checkpoint response mismatch"),
                    decode_error: None,
                })
            }
        }
        Err(err) => Err(StorageFormConformanceError {
            check: StorageFormConformanceCheck::ValidRoundTrip,
            detail: label.to_owned(),
            decode_error: Some(err),
        }),
    }
}

pub(super) fn verify_subject(
    subject: &StorageFormConformanceSubject,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    match subject {
        StorageFormConformanceSubject::TransactionRequest {
            accepted_form,
            product,
        } => verify_tx_request_case(*accepted_form, product, expect_valid, label),
        StorageFormConformanceSubject::TransactionResponse {
            accepted_form,
            expected_request_form,
            product,
        } => verify_tx_response_case(
            *accepted_form,
            *expected_request_form,
            product,
            expect_valid,
            label,
        ),
        StorageFormConformanceSubject::SingleUseCheckpointTicket {
            accepted_form,
            ticket_checkpoint_form,
            single_use_form_descriptor,
            raw_payload_bytes,
        } => {
            match reconstruct_single_use_ticket_for_replay(
                *ticket_checkpoint_form,
                *single_use_form_descriptor,
                raw_payload_bytes,
            ) {
                Ok(ticket) => {
                    verify_single_use_ticket_borrowed(*accepted_form, &ticket, expect_valid, label)
                }
                Err(err) if expect_valid => Err(StorageFormConformanceError {
                    check: StorageFormConformanceCheck::ValidRoundTrip,
                    detail: label.to_owned(),
                    decode_error: Some(err),
                }),
                Err(_) => Ok(()),
            }
        }
        StorageFormConformanceSubject::CheckpointRequest {
            accepted_form,
            product,
        } => verify_cp_request_case(*accepted_form, product, expect_valid, label),
        StorageFormConformanceSubject::CheckpointResponse {
            accepted_form,
            expected_request_form,
            product,
        } => verify_cp_response_case(
            *accepted_form,
            *expected_request_form,
            product,
            expect_valid,
            label,
        ),
    }
}
