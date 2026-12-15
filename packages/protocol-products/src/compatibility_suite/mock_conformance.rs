//! Conformance check identifiers, [`CompatibilitySuiteConformanceError`] `Display`/`Error` implementations, and per-sample regression verification for [`super::run_compatibility_suite_conformance`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface_error::{
    CompatibilitySuiteConformanceCheck, CompatibilitySuiteConformanceError,
    CompatibilitySuiteConformanceReturn, CompatibilitySuiteConformanceSuccessReturn,
    CompatibilitySuiteError, CompatibilitySuiteProductSample, CompatibilitySuiteRegressionCase,
};
use super::interface_hash_card::{
    DeploymentHashCardConstructorParams, DeploymentHashCardProduct, DeploymentHashCardReceiptParams,
};
use super::interface_products::{
    AdmitDeploymentHashCardParams, CompatibilityStatementConstructorParams,
    CompatibilityStatementProduct, CompatibilityStatementReceiptParams,
    ReleaseCompatibilitySetConstructorParams, ReleaseCompatibilitySetProduct,
    ReleaseCompatibilitySetReceiptParams,
};

impl CompatibilitySuiteConformanceCheck {
    /// Complete ordered array of all ten closed [`CompatibilitySuiteConformanceCheck`] variants.
    pub const ALL: [Self; 10] = [
        Self::StatementValidRoundTrip,
        Self::StatementMalformedRefusal,
        Self::ReleaseSetValidRoundTrip,
        Self::ReleaseSetMalformedRefusal,
        Self::HashCardValidRoundTrip,
        Self::HashCardMalformedRefusal,
        Self::EmptyEncodingRefused,
        Self::UnsupportedVersionRefused,
        Self::AdmittedReleasePairValid,
        Self::UnadmittedReleasePairRefused,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StatementValidRoundTrip => "statement_valid_round_trip",
            Self::StatementMalformedRefusal => "statement_malformed_refusal",
            Self::ReleaseSetValidRoundTrip => "release_set_valid_round_trip",
            Self::ReleaseSetMalformedRefusal => "release_set_malformed_refusal",
            Self::HashCardValidRoundTrip => "hash_card_valid_round_trip",
            Self::HashCardMalformedRefusal => "hash_card_malformed_refusal",
            Self::EmptyEncodingRefused => "empty_encoding_refused",
            Self::UnsupportedVersionRefused => "unsupported_version_refused",
            Self::AdmittedReleasePairValid => "admitted_release_pair_valid",
            Self::UnadmittedReleasePairRefused => "unadmitted_release_pair_refused",
        }
    }
}

impl Display for CompatibilitySuiteConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => write!(
                f,
                "conformance check {} failed decode or admission: {error}",
                check.name()
            ),
            Self::NonDeterministicReencode {
                check,
                first_byte_length,
                second_byte_length,
                ..
            } => write!(
                f,
                "conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::EmptyOrUnsupportedVersionAccepted { check, .. } => write!(
                f,
                "conformance check {} failed empty or unsupported encoding-version refusal",
                check.name()
            ),
            Self::MalformedOrUnadmittedSampleAccepted { check, .. } => write!(
                f,
                "conformance check {} accepted malformed or unadmitted sample",
                check.name()
            ),
        }
    }
}

impl Error for CompatibilitySuiteConformanceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ValidSampleDecodeFailed { error, .. } => Some(error),
            Self::NonDeterministicReencode { .. }
            | Self::EmptyOrUnsupportedVersionAccepted { .. }
            | Self::MalformedOrUnadmittedSampleAccepted { .. } => None,
        }
    }
}

fn verify_product_round_trip<V>(
    regression: &CompatibilitySuiteRegressionCase,
    original_bytes: &[u8],
    decode_outcome: Result<V, CompatibilitySuiteError>,
    reencode_fn: impl FnOnce(V) -> Result<Vec<u8>, CompatibilitySuiteError>,
) -> CompatibilitySuiteConformanceReturn {
    let check = regression.check;
    let decoded = decode_outcome.map_err(|error| {
        CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: Box::new(regression.clone()),
            error,
        }
    })?;
    let reencoded_bytes = reencode_fn(decoded).map_err(|error| {
        CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
            check,
            minimized_regression: Box::new(regression.clone()),
            error,
        }
    })?;
    if reencoded_bytes.as_slice() != original_bytes {
        return Err(
            CompatibilitySuiteConformanceError::NonDeterministicReencode {
                check,
                minimized_regression: Box::new(regression.clone()),
                first_byte_length: original_bytes.len(),
                second_byte_length: reencoded_bytes.len(),
            },
        );
    }
    Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
}

fn decode_sample_error(
    sample: &CompatibilitySuiteProductSample,
) -> Option<CompatibilitySuiteError> {
    match sample {
        CompatibilitySuiteProductSample::Statement(product) => product
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: product.form_descriptor(),
            })
            .err(),
        CompatibilitySuiteProductSample::ReleaseSet(product) => product
            .decode_receipt(ReleaseCompatibilitySetReceiptParams {
                accepted_form: product.form_descriptor(),
            })
            .err(),
        CompatibilitySuiteProductSample::HashCard(product) => product
            .decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: product.form_descriptor(),
                admitted_release_set: None,
            })
            .err(),
        CompatibilitySuiteProductSample::ReleaseAndHashCardPair(_) => None,
    }
}

fn verify_malformed_refusal(
    regression: &CompatibilitySuiteRegressionCase,
    sample: &CompatibilitySuiteProductSample,
) -> CompatibilitySuiteConformanceReturn {
    if decode_sample_error(sample).is_some() {
        Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
    } else {
        Err(
            CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                check: regression.check,
                minimized_regression: Box::new(regression.clone()),
            },
        )
    }
}

pub(super) fn verify_regression_case(
    regression: &CompatibilitySuiteRegressionCase,
) -> CompatibilitySuiteConformanceReturn {
    let check = regression.check;
    match (&regression.check, &regression.sample) {
        (
            CompatibilitySuiteConformanceCheck::StatementValidRoundTrip,
            CompatibilitySuiteProductSample::Statement(product),
        ) => {
            let form = product.form_descriptor();
            verify_product_round_trip(
                regression,
                &product.encoding,
                product.decode_receipt(CompatibilityStatementReceiptParams {
                    accepted_form: form,
                }),
                |view| {
                    CompatibilityStatementProduct::try_new(
                        CompatibilityStatementConstructorParams {
                            form_descriptor: form,
                            view,
                        },
                    )
                    .map(|p| p.encoding)
                },
            )
        }
        (
            CompatibilitySuiteConformanceCheck::StatementMalformedRefusal,
            sample @ CompatibilitySuiteProductSample::Statement(_),
        ) => verify_malformed_refusal(regression, sample),
        (
            CompatibilitySuiteConformanceCheck::ReleaseSetValidRoundTrip,
            CompatibilitySuiteProductSample::ReleaseSet(product),
        ) => {
            let form = product.form_descriptor();
            verify_product_round_trip(
                regression,
                &product.encoding,
                product.decode_receipt(ReleaseCompatibilitySetReceiptParams {
                    accepted_form: form,
                }),
                |view| {
                    ReleaseCompatibilitySetProduct::try_new(
                        ReleaseCompatibilitySetConstructorParams {
                            form_descriptor: form,
                            view,
                        },
                    )
                    .map(|p| p.encoding)
                },
            )
        }
        (
            CompatibilitySuiteConformanceCheck::ReleaseSetMalformedRefusal,
            sample @ CompatibilitySuiteProductSample::ReleaseSet(_),
        ) => verify_malformed_refusal(regression, sample),
        (
            CompatibilitySuiteConformanceCheck::HashCardValidRoundTrip,
            CompatibilitySuiteProductSample::HashCard(product),
        ) => {
            let form = product.form_descriptor();
            verify_product_round_trip(
                regression,
                &product.encoding,
                product.decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: form,
                    admitted_release_set: None,
                }),
                |view| {
                    DeploymentHashCardProduct::try_new(DeploymentHashCardConstructorParams {
                        form_descriptor: form,
                        view,
                    })
                    .map(|p| p.encoding)
                },
            )
        }
        (
            CompatibilitySuiteConformanceCheck::HashCardMalformedRefusal,
            sample @ CompatibilitySuiteProductSample::HashCard(_),
        ) => verify_malformed_refusal(regression, sample),
        (CompatibilitySuiteConformanceCheck::EmptyEncodingRefused, sample) => {
            if decode_sample_error(sample) == Some(CompatibilitySuiteError::EmptyProductEncoding) {
                Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
            } else {
                Err(
                    CompatibilitySuiteConformanceError::EmptyOrUnsupportedVersionAccepted {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                    },
                )
            }
        }
        (CompatibilitySuiteConformanceCheck::UnsupportedVersionRefused, sample) => {
            if let Some(CompatibilitySuiteError::UnsupportedEncodingVersion { .. }) =
                decode_sample_error(sample)
            {
                Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
            } else {
                Err(
                    CompatibilitySuiteConformanceError::EmptyOrUnsupportedVersionAccepted {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                    },
                )
            }
        }
        (
            CompatibilitySuiteConformanceCheck::AdmittedReleasePairValid,
            CompatibilitySuiteProductSample::ReleaseAndHashCardPair(pair),
        ) => {
            let hc_form = pair.hash_card.form_descriptor();
            let decoded_via_receipt = pair
                .hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hc_form,
                    admitted_release_set: Some(&pair.release_set),
                })
                .map_err(
                    |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    },
                )?;
            let decoded_via_admit = pair
                .release_set
                .admit_hash_card(AdmitDeploymentHashCardParams {
                    accepted_hash_card_form: hc_form,
                    hash_card: &pair.hash_card,
                })
                .map_err(
                    |error| CompatibilitySuiteConformanceError::ValidSampleDecodeFailed {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        error,
                    },
                )?;
            if decoded_via_receipt != decoded_via_admit {
                return Err(
                    CompatibilitySuiteConformanceError::NonDeterministicReencode {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                        first_byte_length: pair.hash_card.encoding.len(),
                        second_byte_length: pair.release_set.encoding.len(),
                    },
                );
            }
            Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
        }
        (
            CompatibilitySuiteConformanceCheck::UnadmittedReleasePairRefused,
            CompatibilitySuiteProductSample::ReleaseAndHashCardPair(pair),
        ) => {
            let hc_form = pair.hash_card.form_descriptor();
            let receipt_res = pair
                .hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hc_form,
                    admitted_release_set: Some(&pair.release_set),
                });
            let admit_res = pair
                .release_set
                .admit_hash_card(AdmitDeploymentHashCardParams {
                    accepted_hash_card_form: hc_form,
                    hash_card: &pair.hash_card,
                });
            if receipt_res.is_err() && admit_res.is_err() {
                Ok(CompatibilitySuiteConformanceSuccessReturn { cases_verified: 1 })
            } else {
                Err(
                    CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                        check,
                        minimized_regression: Box::new(regression.clone()),
                    },
                )
            }
        }
        (
            CompatibilitySuiteConformanceCheck::StatementValidRoundTrip
            | CompatibilitySuiteConformanceCheck::StatementMalformedRefusal,
            CompatibilitySuiteProductSample::ReleaseSet(_)
            | CompatibilitySuiteProductSample::HashCard(_)
            | CompatibilitySuiteProductSample::ReleaseAndHashCardPair(_),
        )
        | (
            CompatibilitySuiteConformanceCheck::ReleaseSetValidRoundTrip
            | CompatibilitySuiteConformanceCheck::ReleaseSetMalformedRefusal,
            CompatibilitySuiteProductSample::Statement(_)
            | CompatibilitySuiteProductSample::HashCard(_)
            | CompatibilitySuiteProductSample::ReleaseAndHashCardPair(_),
        )
        | (
            CompatibilitySuiteConformanceCheck::HashCardValidRoundTrip
            | CompatibilitySuiteConformanceCheck::HashCardMalformedRefusal,
            CompatibilitySuiteProductSample::Statement(_)
            | CompatibilitySuiteProductSample::ReleaseSet(_)
            | CompatibilitySuiteProductSample::ReleaseAndHashCardPair(_),
        )
        | (
            CompatibilitySuiteConformanceCheck::AdmittedReleasePairValid
            | CompatibilitySuiteConformanceCheck::UnadmittedReleasePairRefused,
            CompatibilitySuiteProductSample::Statement(_)
            | CompatibilitySuiteProductSample::ReleaseSet(_)
            | CompatibilitySuiteProductSample::HashCard(_),
        ) => Err(
            CompatibilitySuiteConformanceError::MalformedOrUnadmittedSampleAccepted {
                check,
                minimized_regression: Box::new(regression.clone()),
            },
        ),
    }
}
