//! Per-product verification checks for [`super::run_storage_declaration_form_conformance`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use super::interface::{InternalAdmissionReturn, StorageDeclarationError, StorageEncodingVersion};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTransactionForm,
    StorageTransactionResultForm,
};
use super::interface_products::{
    DecodeSingleUseStorageCheckpointTicketParams, DecodeStorageCheckpointRequestParams,
    DecodeStorageCheckpointResponseParams, DecodeStorageTransactionRequestParams,
    DecodeStorageTransactionResponseParams, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketConstructorParams, StorageCheckpointRequestConstructorParams,
    StorageCheckpointRequestProduct, StorageCheckpointResponseConstructorParams,
    StorageCheckpointResponseProduct, StorageTransactionRequestConstructorParams,
    StorageTransactionRequestProduct, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseProduct,
};
use super::mock_conformance::{
    InternalConformanceStepReturn, StorageFormConformanceCheck, StorageFormConformanceError,
    StorageFormConformanceSubject,
};
use super::mock_conformance_regressions::reconstruct_single_use_ticket_for_replay;

pub(super) use super::mock_conformance_regressions::default_persisted_regression_cases;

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

fn verify_decoded_round_trip<P, V, R>(
    product: &P,
    decoded: InternalAdmissionReturn<V>,
    label: &str,
    mismatch_noun: &str,
    reencode: R,
) -> InternalConformanceStepReturn
where
    P: Eq,
    R: FnOnce(V) -> InternalAdmissionReturn<P>,
{
    match decoded {
        Ok(view) => {
            let reencoded = reencode(view).map_err(|err| StorageFormConformanceError {
                check: StorageFormConformanceCheck::DeterministicReencode,
                detail: label.to_owned(),
                decode_error: Some(err),
            })?;
            if &reencoded == product {
                Ok(())
            } else {
                Err(StorageFormConformanceError {
                    check: StorageFormConformanceCheck::DeterministicReencode,
                    detail: format!("{label}: re-encoded {mismatch_noun} mismatch"),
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

pub(super) fn verify_tx_request_case(
    accepted_form: StorageTransactionForm,
    product: &StorageTransactionRequestProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product
        .decode_receipt(DecodeStorageTransactionRequestParams { accepted_form })
        .map(|success| success.view);
    if !expect_valid {
        return verify_expected_refusal_bytes(
            product.form == accepted_form,
            &product.canonical_bytes,
            decoded,
            label,
        );
    }
    verify_decoded_round_trip(product, decoded, label, "transaction request", |view| {
        StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
            form: accepted_form,
            view,
        })
    })
}

pub(super) fn verify_tx_response_case(
    accepted_form: StorageTransactionResultForm,
    expected_request_form: Option<StorageTransactionForm>,
    product: &StorageTransactionResponseProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product
        .decode_receipt(DecodeStorageTransactionResponseParams {
            accepted_form,
            expected_request_form,
        })
        .map(|success| success.view);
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
    verify_decoded_round_trip(product, decoded, label, "transaction response", |view| {
        StorageTransactionResponseProduct::try_new(StorageTransactionResponseConstructorParams {
            form: accepted_form,
            view,
        })
    })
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
    let decoded = product
        .decode_receipt(DecodeStorageCheckpointRequestParams { accepted_form })
        .map(|success| success.view);
    if !expect_valid {
        return verify_expected_refusal_bytes(
            product.form == accepted_form,
            &product.canonical_bytes,
            decoded,
            label,
        );
    }
    verify_decoded_round_trip(product, decoded, label, "checkpoint request", |view| {
        StorageCheckpointRequestProduct::try_new(StorageCheckpointRequestConstructorParams {
            form: accepted_form,
            view,
        })
    })
}

pub(super) fn verify_cp_response_case(
    accepted_form: StorageCheckpointResultForm,
    expected_request_form: Option<StorageCheckpointForm>,
    product: &StorageCheckpointResponseProduct,
    expect_valid: bool,
    label: &str,
) -> InternalConformanceStepReturn {
    let decoded = product
        .decode_receipt(DecodeStorageCheckpointResponseParams {
            accepted_form,
            expected_request_form,
        })
        .map(|success| success.view);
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
    verify_decoded_round_trip(product, decoded, label, "checkpoint response", |view| {
        StorageCheckpointResponseProduct::try_new(StorageCheckpointResponseConstructorParams {
            form: accepted_form,
            view,
        })
    })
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
