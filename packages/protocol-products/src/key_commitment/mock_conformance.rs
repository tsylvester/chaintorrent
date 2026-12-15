//! Reusable four-slot product-form conformance runner [`run_key_commitment_form_conformance`] with persisted regression replay.

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, MapFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor, InternalAdmissionReturn,
    InternalBytesReturn, PqKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
};
use super::interface_error::{
    KeyCommitmentConformanceCheck, KeyCommitmentConformanceDeps, KeyCommitmentConformanceError,
    KeyCommitmentConformanceParams, KeyCommitmentConformancePayload,
    KeyCommitmentConformanceReturn, KeyCommitmentConformanceSuccessReturn,
    KeyCommitmentProductSample, KeyCommitmentRegressionCase,
};
use super::interface_products::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParams, DidDocumentAnchorReceiptParams,
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentReceiptParams, TlsProfileDescriptor, TlsProfileDescriptorConstructorParams,
    TlsProfileDescriptorReceiptParams,
};
use super::mock::{
    HandshakeKeyCommitmentConstructorParamsOverrides, build_handshake_key_commitment,
};
use super::mock_conformance_fixtures::in_folder_boundary_cases;
use super::mock_malformed::{
    arb_malformed_handshake_key_commitment, arb_malformed_pq_key_commitment,
};
use super::mock_malformed_did_and_tls::{
    arb_malformed_did_document_anchor, arb_malformed_tls_profile_descriptor,
};
use super::mock_proptest::{
    arb_did_document_anchor_for_form, arb_handshake_key_commitment_for_form,
    arb_pq_key_commitment_for_form, arb_tls_profile_descriptor_for_form,
};

impl KeyCommitmentConformanceCheck {
    /// Complete ordered array of all eight closed [`KeyCommitmentConformanceCheck`] variants.
    pub const ALL: [Self; 8] = [
        Self::HandshakeKeyCommitmentValidRoundTrip,
        Self::HandshakeKeyCommitmentMalformedRefusal,
        Self::PqKeyCommitmentValidRoundTrip,
        Self::PqKeyCommitmentMalformedRefusal,
        Self::DidDocumentAnchorValidRoundTrip,
        Self::DidDocumentAnchorMalformedRefusal,
        Self::TlsProfileDescriptorValidRoundTrip,
        Self::TlsProfileDescriptorMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HandshakeKeyCommitmentValidRoundTrip => {
                "handshake_key_commitment_valid_round_trip"
            }
            Self::HandshakeKeyCommitmentMalformedRefusal => {
                "handshake_key_commitment_malformed_refusal"
            }
            Self::PqKeyCommitmentValidRoundTrip => "pq_key_commitment_valid_round_trip",
            Self::PqKeyCommitmentMalformedRefusal => "pq_key_commitment_malformed_refusal",
            Self::DidDocumentAnchorValidRoundTrip => "did_document_anchor_valid_round_trip",
            Self::DidDocumentAnchorMalformedRefusal => "did_document_anchor_malformed_refusal",
            Self::TlsProfileDescriptorValidRoundTrip => "tls_profile_descriptor_valid_round_trip",
            Self::TlsProfileDescriptorMalformedRefusal => {
                "tls_profile_descriptor_malformed_refusal"
            }
        }
    }
}

impl Display for KeyCommitmentConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error, .. } => {
                write!(
                    f,
                    "conformance check {} failed decode: {error}",
                    check.name()
                )
            }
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
            Self::MalformedSampleAccepted { check, .. } => {
                write!(
                    f,
                    "conformance check {} accepted malformed or mismatched sample",
                    check.name()
                )
            }
        }
    }
}

impl Error for KeyCommitmentConformanceError {}

fn round_trip_handshake_commitment(product: &HandshakeKeyCommitment) -> InternalBytesReturn {
    let view = product.decode_receipt(HandshakeKeyCommitmentReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

fn round_trip_pq_commitment(product: &PqKeyCommitment) -> InternalBytesReturn {
    let view = product.decode_receipt(PqKeyCommitmentReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: product.form_descriptor(),
        view,
    })?
    .encoding)
}

fn round_trip_did_document_anchor(product: &DidDocumentAnchor) -> InternalBytesReturn {
    let view = product.decode_receipt(DidDocumentAnchorReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

fn round_trip_tls_profile(product: &TlsProfileDescriptor) -> InternalBytesReturn {
    let view = product.decode_receipt(TlsProfileDescriptorReceiptParams {
        accepted_form: product.form_descriptor(),
    })?;
    Ok(
        TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
            form_descriptor: product.form_descriptor(),
            view,
        })?
        .encoding,
    )
}

fn verify_round_trip_bytes(
    regression: &KeyCommitmentRegressionCase,
    first_bytes: &[u8],
    reencoded: InternalBytesReturn,
) -> KeyCommitmentConformanceReturn {
    let check = regression.check;
    let second_bytes =
        reencoded.map_err(
            |error| KeyCommitmentConformanceError::ValidSampleDecodeFailed {
                check,
                minimized_regression: regression.clone(),
                error,
            },
        )?;
    if first_bytes != second_bytes.as_slice() {
        return Err(KeyCommitmentConformanceError::NonDeterministicReencode {
            check,
            minimized_regression: regression.clone(),
            first_byte_length: first_bytes.len(),
            second_byte_length: second_bytes.len(),
        });
    }
    Ok(KeyCommitmentConformanceSuccessReturn { cases_verified: 1 })
}

fn verify_refusal_outcome<V>(
    regression: &KeyCommitmentRegressionCase,
    decoded: InternalAdmissionReturn<V>,
) -> KeyCommitmentConformanceReturn {
    match decoded {
        Err(_) => Ok(KeyCommitmentConformanceSuccessReturn { cases_verified: 1 }),
        Ok(_) => Err(KeyCommitmentConformanceError::MalformedSampleAccepted {
            check: regression.check,
            minimized_regression: regression.clone(),
        }),
    }
}

fn mismatched_sample_error(
    regression: &KeyCommitmentRegressionCase,
) -> KeyCommitmentConformanceReturn {
    Err(KeyCommitmentConformanceError::MalformedSampleAccepted {
        check: regression.check,
        minimized_regression: regression.clone(),
    })
}

fn verify_regression_case(
    regression: &KeyCommitmentRegressionCase,
) -> KeyCommitmentConformanceReturn {
    match regression.check {
        KeyCommitmentConformanceCheck::HandshakeKeyCommitmentValidRoundTrip => {
            match &regression.sample {
                KeyCommitmentProductSample::HandshakeKeyCommitment(p) => verify_round_trip_bytes(
                    regression,
                    &p.encoding,
                    round_trip_handshake_commitment(p),
                ),
                KeyCommitmentProductSample::PqKeyCommitment(_)
                | KeyCommitmentProductSample::DidDocumentAnchor(_)
                | KeyCommitmentProductSample::TlsProfileDescriptor(_) => {
                    mismatched_sample_error(regression)
                }
            }
        }
        KeyCommitmentConformanceCheck::HandshakeKeyCommitmentMalformedRefusal => {
            match &regression.sample {
                KeyCommitmentProductSample::HandshakeKeyCommitment(p) => {
                    verify_refusal_outcome(regression, round_trip_handshake_commitment(p))
                }
                KeyCommitmentProductSample::PqKeyCommitment(_)
                | KeyCommitmentProductSample::DidDocumentAnchor(_)
                | KeyCommitmentProductSample::TlsProfileDescriptor(_) => {
                    mismatched_sample_error(regression)
                }
            }
        }
        KeyCommitmentConformanceCheck::PqKeyCommitmentValidRoundTrip => match &regression.sample {
            KeyCommitmentProductSample::PqKeyCommitment(p) => {
                verify_round_trip_bytes(regression, &p.encoding, round_trip_pq_commitment(p))
            }
            KeyCommitmentProductSample::HandshakeKeyCommitment(_)
            | KeyCommitmentProductSample::DidDocumentAnchor(_)
            | KeyCommitmentProductSample::TlsProfileDescriptor(_) => {
                mismatched_sample_error(regression)
            }
        },
        KeyCommitmentConformanceCheck::PqKeyCommitmentMalformedRefusal => {
            match &regression.sample {
                KeyCommitmentProductSample::PqKeyCommitment(p) => {
                    verify_refusal_outcome(regression, round_trip_pq_commitment(p))
                }
                KeyCommitmentProductSample::HandshakeKeyCommitment(_)
                | KeyCommitmentProductSample::DidDocumentAnchor(_)
                | KeyCommitmentProductSample::TlsProfileDescriptor(_) => {
                    mismatched_sample_error(regression)
                }
            }
        }
        KeyCommitmentConformanceCheck::DidDocumentAnchorValidRoundTrip => {
            match &regression.sample {
                KeyCommitmentProductSample::DidDocumentAnchor(p) => verify_round_trip_bytes(
                    regression,
                    &p.encoding,
                    round_trip_did_document_anchor(p),
                ),
                KeyCommitmentProductSample::HandshakeKeyCommitment(_)
                | KeyCommitmentProductSample::PqKeyCommitment(_)
                | KeyCommitmentProductSample::TlsProfileDescriptor(_) => {
                    mismatched_sample_error(regression)
                }
            }
        }
        KeyCommitmentConformanceCheck::DidDocumentAnchorMalformedRefusal => {
            match &regression.sample {
                KeyCommitmentProductSample::DidDocumentAnchor(p) => {
                    verify_refusal_outcome(regression, round_trip_did_document_anchor(p))
                }
                KeyCommitmentProductSample::HandshakeKeyCommitment(_)
                | KeyCommitmentProductSample::PqKeyCommitment(_)
                | KeyCommitmentProductSample::TlsProfileDescriptor(_) => {
                    mismatched_sample_error(regression)
                }
            }
        }
        KeyCommitmentConformanceCheck::TlsProfileDescriptorValidRoundTrip => {
            match &regression.sample {
                KeyCommitmentProductSample::TlsProfileDescriptor(p) => {
                    verify_round_trip_bytes(regression, &p.encoding, round_trip_tls_profile(p))
                }
                KeyCommitmentProductSample::HandshakeKeyCommitment(_)
                | KeyCommitmentProductSample::PqKeyCommitment(_)
                | KeyCommitmentProductSample::DidDocumentAnchor(_) => {
                    mismatched_sample_error(regression)
                }
            }
        }
        KeyCommitmentConformanceCheck::TlsProfileDescriptorMalformedRefusal => {
            match &regression.sample {
                KeyCommitmentProductSample::TlsProfileDescriptor(p) => {
                    verify_refusal_outcome(regression, round_trip_tls_profile(p))
                }
                KeyCommitmentProductSample::HandshakeKeyCommitment(_)
                | KeyCommitmentProductSample::PqKeyCommitment(_)
                | KeyCommitmentProductSample::DidDocumentAnchor(_) => {
                    mismatched_sample_error(regression)
                }
            }
        }
    }
}

fn run_seeded_strategy<T: Clone + std::fmt::Debug + 'static>(
    params: KeyCommitmentConformanceParams,
    check: KeyCommitmentConformanceCheck,
    strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> KeyCommitmentProductSample,
) -> KeyCommitmentConformanceReturn {
    let cases_count =
        usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(MapFailurePersistence::default())),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let run_result = runner.run(&strategy, |item| {
        let candidate = KeyCommitmentRegressionCase {
            check,
            sample: wrap_sample(item),
        };
        verify_regression_case(&candidate).map_err(|err| TestCaseError::fail(err.to_string()))?;
        Ok(())
    });
    match run_result {
        Ok(()) => Ok(KeyCommitmentConformanceSuccessReturn {
            cases_verified: cases_count,
        }),
        Err(TestError::Fail(_reason, shrunk_item)) => {
            let shrunk_regression = KeyCommitmentRegressionCase {
                check,
                sample: wrap_sample(shrunk_item),
            };
            verify_regression_case(&shrunk_regression)
        }
        Err(TestError::Abort(_reason)) => {
            let fallback = KeyCommitmentRegressionCase {
                check,
                sample: KeyCommitmentProductSample::HandshakeKeyCommitment(
                    build_handshake_key_commitment(
                        HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                    ),
                ),
            };
            Err(KeyCommitmentConformanceError::MalformedSampleAccepted {
                check,
                minimized_regression: fallback,
            })
        }
    }
}

struct FormStrategyPair<T> {
    valid_check: KeyCommitmentConformanceCheck,
    malformed_check: KeyCommitmentConformanceCheck,
    valid_strategy: BoxedStrategy<T>,
    malformed_strategy: BoxedStrategy<T>,
    wrap_sample: fn(T) -> KeyCommitmentProductSample,
}

fn run_form_pair<T: Clone + std::fmt::Debug + 'static>(
    params: KeyCommitmentConformanceParams,
    pair: FormStrategyPair<T>,
) -> KeyCommitmentConformanceReturn {
    let valid_count = run_seeded_strategy(
        params,
        pair.valid_check,
        pair.valid_strategy,
        pair.wrap_sample,
    )?
    .cases_verified;
    let malformed_count = run_seeded_strategy(
        params,
        pair.malformed_check,
        pair.malformed_strategy,
        pair.wrap_sample,
    )?
    .cases_verified;
    Ok(KeyCommitmentConformanceSuccessReturn {
        cases_verified: valid_count.saturating_add(malformed_count),
    })
}

/// Reusable four-slot product-form conformance runner replaying persisted regressions and deterministic boundary fixtures ahead of seeded `proptest` valid round-trip and shrinking malformed-encoding refusal checks across all four boundary products.
pub fn run_key_commitment_form_conformance(
    _deps: &KeyCommitmentConformanceDeps,
    params: KeyCommitmentConformanceParams,
    payload: KeyCommitmentConformancePayload,
) -> KeyCommitmentConformanceReturn {
    let mut cases_verified: usize = 0;
    for regression in &payload.regression_cases {
        cases_verified =
            cases_verified.saturating_add(verify_regression_case(regression)?.cases_verified);
    }
    for boundary_case in &in_folder_boundary_cases() {
        cases_verified =
            cases_verified.saturating_add(verify_regression_case(boundary_case)?.cases_verified);
    }
    for form in HandshakeKeyCommitmentFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_form_pair(
                params,
                FormStrategyPair {
                    valid_check:
                        KeyCommitmentConformanceCheck::HandshakeKeyCommitmentValidRoundTrip,
                    malformed_check:
                        KeyCommitmentConformanceCheck::HandshakeKeyCommitmentMalformedRefusal,
                    valid_strategy: arb_handshake_key_commitment_for_form(form),
                    malformed_strategy: arb_malformed_handshake_key_commitment(form),
                    wrap_sample: KeyCommitmentProductSample::HandshakeKeyCommitment,
                },
            )?
            .cases_verified,
        );
    }
    for form in PqKeyCommitmentFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_form_pair(
                params,
                FormStrategyPair {
                    valid_check: KeyCommitmentConformanceCheck::PqKeyCommitmentValidRoundTrip,
                    malformed_check: KeyCommitmentConformanceCheck::PqKeyCommitmentMalformedRefusal,
                    valid_strategy: arb_pq_key_commitment_for_form(form),
                    malformed_strategy: arb_malformed_pq_key_commitment(form),
                    wrap_sample: KeyCommitmentProductSample::PqKeyCommitment,
                },
            )?
            .cases_verified,
        );
    }
    for form in DidDocumentAnchorFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_form_pair(
                params,
                FormStrategyPair {
                    valid_check: KeyCommitmentConformanceCheck::DidDocumentAnchorValidRoundTrip,
                    malformed_check:
                        KeyCommitmentConformanceCheck::DidDocumentAnchorMalformedRefusal,
                    valid_strategy: arb_did_document_anchor_for_form(form),
                    malformed_strategy: arb_malformed_did_document_anchor(form),
                    wrap_sample: KeyCommitmentProductSample::DidDocumentAnchor,
                },
            )?
            .cases_verified,
        );
    }
    for form in TlsProfileDescriptorFormDescriptor::ALL {
        cases_verified = cases_verified.saturating_add(
            run_form_pair(
                params,
                FormStrategyPair {
                    valid_check: KeyCommitmentConformanceCheck::TlsProfileDescriptorValidRoundTrip,
                    malformed_check:
                        KeyCommitmentConformanceCheck::TlsProfileDescriptorMalformedRefusal,
                    valid_strategy: arb_tls_profile_descriptor_for_form(form),
                    malformed_strategy: arb_malformed_tls_profile_descriptor(form),
                    wrap_sample: KeyCommitmentProductSample::TlsProfileDescriptor,
                },
            )?
            .cases_verified,
        );
    }
    Ok(KeyCommitmentConformanceSuccessReturn { cases_verified })
}
