//! Single-sample verification and persisted regression replay helpers for [`super::mock_conformance`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};

use super::interface_forms::LifecycleAuthorizationFormDescriptor;
use super::interface_products::{
    LifecycleAuthorizationReceiptParams, LifecycleCommandProduct,
    LifecycleCommandProductConstructorParams, LifecycleCommandProductReceiptParams,
    LifecycleExpectedCommandRelation, LifecycleOutcomeDecodeFromSlotParams,
    LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams,
    LifecycleOutcomeProductReceiptParams, LifecycleOutcomeToSettledSlotParams,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};
use super::mock_conformance_types::{
    LifecycleDeclarationRegressionCase, LifecycleFormConformanceCheck,
    LifecycleFormConformanceError, LifecycleProductSample,
};
use super::mock_products::wrap_untrusted_single_use_lifecycle_authorization_bytes;

pub(super) fn verify_command_valid(
    product: &LifecycleCommandProduct,
) -> Result<(), LifecycleFormConformanceError> {
    let form = product.form_descriptor();
    let sample = LifecycleProductSample::Command(product.clone());
    let view = product
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: form,
        })
        .map_err(|error| {
            LifecycleFormConformanceError::valid_sample_failed(
                LifecycleFormConformanceCheck::CommandValidRoundTrip,
                LifecycleDeclarationRegressionCase {
                    check: LifecycleFormConformanceCheck::CommandValidRoundTrip,
                    sample: sample.clone(),
                },
                error,
            )
        })?;
    let reencoded = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|error| {
        LifecycleFormConformanceError::valid_sample_failed(
            LifecycleFormConformanceCheck::CommandDeterministicReencode,
            LifecycleDeclarationRegressionCase {
                check: LifecycleFormConformanceCheck::CommandDeterministicReencode,
                sample: sample.clone(),
            },
            error,
        )
    })?;
    if reencoded.encoding != product.encoding {
        return Err(LifecycleFormConformanceError::non_deterministic(
            LifecycleFormConformanceCheck::CommandDeterministicReencode,
            LifecycleDeclarationRegressionCase {
                check: LifecycleFormConformanceCheck::CommandDeterministicReencode,
                sample,
            },
            product.encoding.len(),
            reencoded.encoding.len(),
        ));
    }
    Ok(())
}

pub(super) fn verify_authorization_valid(
    form_descriptor: LifecycleAuthorizationFormDescriptor,
    encoding: &[u8],
) -> Result<(), LifecycleFormConformanceError> {
    let sample = LifecycleProductSample::Authorization {
        form_descriptor,
        encoding: encoding.to_vec(),
    };
    let product =
        wrap_untrusted_single_use_lifecycle_authorization_bytes(form_descriptor, encoding.to_vec());
    let view = product
        .decode_receipt(LifecycleAuthorizationReceiptParams {
            accepted_form: form_descriptor,
            expected_command: None,
        })
        .map_err(|error| {
            LifecycleFormConformanceError::valid_sample_failed(
                LifecycleFormConformanceCheck::AuthorizationValidRoundTrip,
                LifecycleDeclarationRegressionCase {
                    check: LifecycleFormConformanceCheck::AuthorizationValidRoundTrip,
                    sample: sample.clone(),
                },
                error,
            )
        })?;
    let reencoded = SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor,
            view: view.clone(),
        },
    )
    .map_err(|error| {
        LifecycleFormConformanceError::valid_sample_failed(
            LifecycleFormConformanceCheck::AuthorizationValidRoundTrip,
            LifecycleDeclarationRegressionCase {
                check: LifecycleFormConformanceCheck::AuthorizationValidRoundTrip,
                sample: sample.clone(),
            },
            error,
        )
    })?;
    if reencoded.wrapper.expose_secret_bytes() != encoding {
        return Err(LifecycleFormConformanceError::non_deterministic(
            LifecycleFormConformanceCheck::AuthorizationValidRoundTrip,
            LifecycleDeclarationRegressionCase {
                check: LifecycleFormConformanceCheck::AuthorizationValidRoundTrip,
                sample,
            },
            encoding.len(),
            reencoded.wrapper.expose_secret_bytes().len(),
        ));
    }
    let commit_outcome = product
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .map_err(|err| {
            LifecycleFormConformanceError::valid_sample_failed(
                LifecycleFormConformanceCheck::AuthorizationCommitRoundTrip,
                LifecycleDeclarationRegressionCase {
                    check: LifecycleFormConformanceCheck::AuthorizationCommitRoundTrip,
                    sample: sample.clone(),
                },
                err.reason().clone(),
            )
        })?;
    if commit_outcome.authorization_view != view {
        return Err(LifecycleFormConformanceError::non_deterministic(
            LifecycleFormConformanceCheck::AuthorizationCommitRoundTrip,
            LifecycleDeclarationRegressionCase {
                check: LifecycleFormConformanceCheck::AuthorizationCommitRoundTrip,
                sample,
            },
            encoding.len(),
            encoding.len(),
        ));
    }
    Ok(())
}

pub(super) fn verify_outcome_valid(
    product: &LifecycleOutcomeProduct,
) -> Result<(), LifecycleFormConformanceError> {
    let form = product.form_descriptor();
    let sample = LifecycleProductSample::Outcome(product.clone());
    let view = product
        .decode_receipt(LifecycleOutcomeProductReceiptParams {
            accepted_form: form,
        })
        .map_err(|error| {
            LifecycleFormConformanceError::valid_sample_failed(
                LifecycleFormConformanceCheck::OutcomeValidRoundTrip,
                LifecycleDeclarationRegressionCase {
                    check: LifecycleFormConformanceCheck::OutcomeValidRoundTrip,
                    sample: sample.clone(),
                },
                error,
            )
        })?;
    let reencoded = LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|error| {
        LifecycleFormConformanceError::valid_sample_failed(
            LifecycleFormConformanceCheck::OutcomeDeterministicReencode,
            LifecycleDeclarationRegressionCase {
                check: LifecycleFormConformanceCheck::OutcomeDeterministicReencode,
                sample: sample.clone(),
            },
            error,
        )
    })?;
    if reencoded.encoding != product.encoding {
        return Err(LifecycleFormConformanceError::non_deterministic(
            LifecycleFormConformanceCheck::OutcomeDeterministicReencode,
            LifecycleDeclarationRegressionCase {
                check: LifecycleFormConformanceCheck::OutcomeDeterministicReencode,
                sample,
            },
            product.encoding.len(),
            reencoded.encoding.len(),
        ));
    }
    let slot = product
        .to_settled_output_slot(LifecycleOutcomeToSettledSlotParams { slot_index: 0 })
        .map_err(|error| {
            LifecycleFormConformanceError::valid_sample_failed(
                LifecycleFormConformanceCheck::OutcomeSettledSlotRoundTrip,
                LifecycleDeclarationRegressionCase {
                    check: LifecycleFormConformanceCheck::OutcomeSettledSlotRoundTrip,
                    sample: sample.clone(),
                },
                error,
            )
        })?;
    let restored =
        LifecycleOutcomeProduct::decode_from_outcome_slot(LifecycleOutcomeDecodeFromSlotParams {
            slot: &slot,
            accepted_form: form,
        })
        .map_err(|error| {
            LifecycleFormConformanceError::valid_sample_failed(
                LifecycleFormConformanceCheck::OutcomeSettledSlotRoundTrip,
                LifecycleDeclarationRegressionCase {
                    check: LifecycleFormConformanceCheck::OutcomeSettledSlotRoundTrip,
                    sample: sample.clone(),
                },
                error,
            )
        })?;
    if restored != *product {
        return Err(LifecycleFormConformanceError::non_deterministic(
            LifecycleFormConformanceCheck::OutcomeSettledSlotRoundTrip,
            LifecycleDeclarationRegressionCase {
                check: LifecycleFormConformanceCheck::OutcomeSettledSlotRoundTrip,
                sample,
            },
            product.encoding.len(),
            restored.encoding.len(),
        ));
    }
    Ok(())
}

pub(super) fn replay_regression_case(
    case: &LifecycleDeclarationRegressionCase,
) -> Result<(), LifecycleFormConformanceError> {
    match case.check {
        LifecycleFormConformanceCheck::CommandValidRoundTrip
        | LifecycleFormConformanceCheck::CommandDeterministicReencode => match &case.sample {
            LifecycleProductSample::Command(product) => verify_command_valid(product),
            LifecycleProductSample::Authorization { .. }
            | LifecycleProductSample::RelatedPair { .. }
            | LifecycleProductSample::Outcome(_) => Err(
                LifecycleFormConformanceError::incompatible_sample(case.check, case.clone()),
            ),
        },
        LifecycleFormConformanceCheck::CommandMalformedRejected => match &case.sample {
            LifecycleProductSample::Command(product) => {
                if product
                    .decode_receipt(LifecycleCommandProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                    .is_ok()
                {
                    return Err(LifecycleFormConformanceError::malformed_accepted(
                        case.check,
                        case.clone(),
                    ));
                }
                Ok(())
            }
            LifecycleProductSample::Authorization { .. }
            | LifecycleProductSample::RelatedPair { .. }
            | LifecycleProductSample::Outcome(_) => Err(
                LifecycleFormConformanceError::incompatible_sample(case.check, case.clone()),
            ),
        },
        LifecycleFormConformanceCheck::AuthorizationValidRoundTrip
        | LifecycleFormConformanceCheck::AuthorizationCommitRoundTrip => match &case.sample {
            LifecycleProductSample::Authorization {
                form_descriptor,
                encoding,
            } => verify_authorization_valid(*form_descriptor, encoding),
            LifecycleProductSample::Command(_)
            | LifecycleProductSample::RelatedPair { .. }
            | LifecycleProductSample::Outcome(_) => Err(
                LifecycleFormConformanceError::incompatible_sample(case.check, case.clone()),
            ),
        },
        LifecycleFormConformanceCheck::AuthorizationMalformedRejected => match &case.sample {
            LifecycleProductSample::Authorization {
                form_descriptor,
                encoding,
            } => {
                let product = wrap_untrusted_single_use_lifecycle_authorization_bytes(
                    *form_descriptor,
                    encoding.clone(),
                );
                if product
                    .decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: *form_descriptor,
                        expected_command: None,
                    })
                    .is_ok()
                {
                    return Err(LifecycleFormConformanceError::malformed_accepted(
                        case.check,
                        case.clone(),
                    ));
                }
                Ok(())
            }
            LifecycleProductSample::Command(_)
            | LifecycleProductSample::RelatedPair { .. }
            | LifecycleProductSample::Outcome(_) => Err(
                LifecycleFormConformanceError::incompatible_sample(case.check, case.clone()),
            ),
        },
        LifecycleFormConformanceCheck::RelatedPairValidRoundTrip => match &case.sample {
            LifecycleProductSample::RelatedPair {
                command,
                authorization_form,
                authorization_encoding,
            } => {
                let auth = wrap_untrusted_single_use_lifecycle_authorization_bytes(
                    *authorization_form,
                    authorization_encoding.clone(),
                );
                auth.decode_receipt(LifecycleAuthorizationReceiptParams {
                    accepted_form: *authorization_form,
                    expected_command: Some(LifecycleExpectedCommandRelation {
                        command,
                        accepted_command_form: command.form_descriptor(),
                    }),
                })
                .map(|_| ())
                .map_err(|error| {
                    LifecycleFormConformanceError::valid_sample_failed(
                        case.check,
                        case.clone(),
                        error,
                    )
                })
            }
            LifecycleProductSample::Command(_)
            | LifecycleProductSample::Authorization { .. }
            | LifecycleProductSample::Outcome(_) => Err(
                LifecycleFormConformanceError::incompatible_sample(case.check, case.clone()),
            ),
        },
        LifecycleFormConformanceCheck::RelatedPairMismatchRejected => match &case.sample {
            LifecycleProductSample::RelatedPair {
                command,
                authorization_form,
                authorization_encoding,
            } => {
                let auth = wrap_untrusted_single_use_lifecycle_authorization_bytes(
                    *authorization_form,
                    authorization_encoding.clone(),
                );
                if auth
                    .decode_receipt(LifecycleAuthorizationReceiptParams {
                        accepted_form: *authorization_form,
                        expected_command: Some(LifecycleExpectedCommandRelation {
                            command,
                            accepted_command_form: command.form_descriptor(),
                        }),
                    })
                    .is_ok()
                {
                    return Err(LifecycleFormConformanceError::malformed_accepted(
                        case.check,
                        case.clone(),
                    ));
                }
                Ok(())
            }
            LifecycleProductSample::Command(_)
            | LifecycleProductSample::Authorization { .. }
            | LifecycleProductSample::Outcome(_) => Err(
                LifecycleFormConformanceError::incompatible_sample(case.check, case.clone()),
            ),
        },
        LifecycleFormConformanceCheck::OutcomeValidRoundTrip
        | LifecycleFormConformanceCheck::OutcomeDeterministicReencode
        | LifecycleFormConformanceCheck::OutcomeSettledSlotRoundTrip => match &case.sample {
            LifecycleProductSample::Outcome(product) => verify_outcome_valid(product),
            LifecycleProductSample::Command(_)
            | LifecycleProductSample::Authorization { .. }
            | LifecycleProductSample::RelatedPair { .. } => Err(
                LifecycleFormConformanceError::incompatible_sample(case.check, case.clone()),
            ),
        },
        LifecycleFormConformanceCheck::OutcomeMalformedRejected => match &case.sample {
            LifecycleProductSample::Outcome(product) => {
                if product
                    .decode_receipt(LifecycleOutcomeProductReceiptParams {
                        accepted_form: product.form_descriptor(),
                    })
                    .is_ok()
                {
                    return Err(LifecycleFormConformanceError::malformed_accepted(
                        case.check,
                        case.clone(),
                    ));
                }
                Ok(())
            }
            LifecycleProductSample::Command(_)
            | LifecycleProductSample::Authorization { .. }
            | LifecycleProductSample::RelatedPair { .. } => Err(
                LifecycleFormConformanceError::incompatible_sample(case.check, case.clone()),
            ),
        },
    }
}
