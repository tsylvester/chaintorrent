//! Reusable four-slot form conformance runner [`run_submission_declaration_form_conformance`] with persisted regression replay ahead of seeded `proptest` generation.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, IntentNonceConstructorParamsOverrides,
    PqSignedIntentViewOverrides, SignedIntentView, build_evm_signed_intent_view,
    build_intent_nonce, build_pq_signed_intent_view,
};
use protocol_products::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    QuotaAllowance, QuotaAllowanceConstructorParams, QuotaAllowanceReceiptParams,
    SponsorshipEnvelope, SponsorshipEnvelopeConstructorParams, SponsorshipEnvelopeReceiptParams,
    SubmissionDeclarationConformanceCheck, SubmissionDeclarationConformanceDeps,
    SubmissionDeclarationConformanceError, SubmissionDeclarationConformanceParams,
    SubmissionDeclarationConformancePayload, SubmissionDeclarationConformanceReturn,
    SubmissionDeclarationConformanceSuccessReturn, SubmissionDeclarationRegressionCase,
    SubmissionDeclarationSample, SubmissionDeduplicationKey, SubmissionOutcomeRecord,
    SubmissionReceipt, SubmissionReceiptConstructorParams, SubmissionReceiptReceiptParams,
};
use super::mock_proptest::{
    arb_quota_allowance, arb_sponsorship_envelope, arb_submission_outcome_record,
    arb_submission_receipt,
};
use super::mock_proptest_malformed::{
    arb_malformed_quota_allowance, arb_malformed_sponsorship_envelope,
    arb_malformed_submission_outcome_record, arb_malformed_submission_receipt,
};

impl SubmissionDeclarationConformanceCheck {
    /// Complete ordered array of all ten conformance checks in ascending `Ord` order.
    pub const ALL: [Self; 10] = [
        Self::SponsorshipValidRoundTrip,
        Self::SponsorshipUnsignedFrameInvariance,
        Self::SponsorshipMalformedRefusal,
        Self::QuotaValidRoundTrip,
        Self::QuotaMalformedRefusal,
        Self::ReceiptValidRoundTrip,
        Self::ReceiptMalformedRefusal,
        Self::DedupKeySignatureInvariance,
        Self::OutcomeRecordValidRoundTrip,
        Self::OutcomeRecordMalformedRefusal,
    ];

    /// Total canonical lowercase snake-case spelling for this conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SponsorshipValidRoundTrip => "sponsorship_valid_round_trip",
            Self::SponsorshipUnsignedFrameInvariance => "sponsorship_unsigned_frame_invariance",
            Self::SponsorshipMalformedRefusal => "sponsorship_malformed_refusal",
            Self::QuotaValidRoundTrip => "quota_valid_round_trip",
            Self::QuotaMalformedRefusal => "quota_malformed_refusal",
            Self::ReceiptValidRoundTrip => "receipt_valid_round_trip",
            Self::ReceiptMalformedRefusal => "receipt_malformed_refusal",
            Self::DedupKeySignatureInvariance => "dedup_key_signature_invariance",
            Self::OutcomeRecordValidRoundTrip => "outcome_record_valid_round_trip",
            Self::OutcomeRecordMalformedRefusal => "outcome_record_malformed_refusal",
        }
    }
}

impl Display for SubmissionDeclarationConformanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidSampleDecodeFailed { check, error } => {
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
            } => write!(
                f,
                "conformance check {} non-deterministic re-encode ({first_byte_length}B vs {second_byte_length}B)",
                check.name()
            ),
            Self::UnsignedTranscriptMutatedBySignature { check } => write!(
                f,
                "conformance check {} mutated unsigned transcript when signature bytes changed",
                check.name()
            ),
            Self::MalformedSampleAccepted { check, byte_length } => write!(
                f,
                "conformance check {} accepted malformed {byte_length}-byte encoding",
                check.name()
            ),
        }
    }
}

impl Error for SubmissionDeclarationConformanceError {}

fn verify_sponsorship_valid(
    envelope: &SponsorshipEnvelope,
) -> Result<(), SubmissionDeclarationConformanceError> {
    let form = envelope.form_descriptor();
    let view = envelope
        .decode_receipt(SponsorshipEnvelopeReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
                check: SubmissionDeclarationConformanceCheck::SponsorshipValidRoundTrip,
                error,
            },
        )?;
    let reencoded = SponsorshipEnvelope::try_new(SponsorshipEnvelopeConstructorParams {
        form_descriptor: form,
        view: view.clone(),
    })
    .map_err(
        |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::SponsorshipValidRoundTrip,
            error,
        },
    )?;
    if reencoded != *envelope {
        return Err(
            SubmissionDeclarationConformanceError::NonDeterministicReencode {
                check: SubmissionDeclarationConformanceCheck::SponsorshipValidRoundTrip,
                first_byte_length: envelope.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    let unsigned_first = view.encode_unsigned_envelope_frame(form).map_err(|error| {
        SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::SponsorshipUnsignedFrameInvariance,
            error,
        }
    })?;
    let mut mutated_view = view;
    if let Some(first_sig_byte) = mutated_view.sponsor_signature.first_mut() {
        *first_sig_byte = first_sig_byte.wrapping_add(1).max(1);
    }
    mutated_view.sponsor_key_commitment[0] = mutated_view.sponsor_key_commitment[0]
        .wrapping_add(1)
        .max(1);
    let unsigned_second = mutated_view
        .encode_unsigned_envelope_frame(form)
        .map_err(
            |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
                check: SubmissionDeclarationConformanceCheck::SponsorshipUnsignedFrameInvariance,
                error,
            },
        )?;
    if unsigned_first != unsigned_second {
        return Err(
            SubmissionDeclarationConformanceError::UnsignedTranscriptMutatedBySignature {
                check: SubmissionDeclarationConformanceCheck::SponsorshipUnsignedFrameInvariance,
            },
        );
    }
    Ok(())
}

fn verify_sponsorship_malformed(
    envelope: &SponsorshipEnvelope,
) -> Result<(), SubmissionDeclarationConformanceError> {
    let form = envelope.form_descriptor();
    if envelope
        .decode_receipt(SponsorshipEnvelopeReceiptParams {
            accepted_form: form,
        })
        .is_ok()
    {
        return Err(
            SubmissionDeclarationConformanceError::MalformedSampleAccepted {
                check: SubmissionDeclarationConformanceCheck::SponsorshipMalformedRefusal,
                byte_length: envelope.encoding.len(),
            },
        );
    }
    Ok(())
}

fn verify_quota_valid(quota: &QuotaAllowance) -> Result<(), SubmissionDeclarationConformanceError> {
    let form = quota.form_descriptor();
    let view = quota
        .decode_receipt(QuotaAllowanceReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
                check: SubmissionDeclarationConformanceCheck::QuotaValidRoundTrip,
                error,
            },
        )?;
    let reencoded = QuotaAllowance::try_new(QuotaAllowanceConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(
        |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::QuotaValidRoundTrip,
            error,
        },
    )?;
    if reencoded != *quota {
        return Err(
            SubmissionDeclarationConformanceError::NonDeterministicReencode {
                check: SubmissionDeclarationConformanceCheck::QuotaValidRoundTrip,
                first_byte_length: quota.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(())
}

fn verify_quota_malformed(
    quota: &QuotaAllowance,
) -> Result<(), SubmissionDeclarationConformanceError> {
    let form = quota.form_descriptor();
    if quota
        .decode_receipt(QuotaAllowanceReceiptParams {
            accepted_form: form,
        })
        .is_ok()
    {
        return Err(
            SubmissionDeclarationConformanceError::MalformedSampleAccepted {
                check: SubmissionDeclarationConformanceCheck::QuotaMalformedRefusal,
                byte_length: quota.encoding.len(),
            },
        );
    }
    Ok(())
}

fn verify_receipt_valid(
    receipt: &SubmissionReceipt,
) -> Result<(), SubmissionDeclarationConformanceError> {
    let form = receipt.form_descriptor();
    let view = receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
                check: SubmissionDeclarationConformanceCheck::ReceiptValidRoundTrip,
                error,
            },
        )?;
    let reencoded = SubmissionReceipt::try_new(SubmissionReceiptConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(
        |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::ReceiptValidRoundTrip,
            error,
        },
    )?;
    if reencoded != *receipt {
        return Err(
            SubmissionDeclarationConformanceError::NonDeterministicReencode {
                check: SubmissionDeclarationConformanceCheck::ReceiptValidRoundTrip,
                first_byte_length: receipt.encoding.len(),
                second_byte_length: reencoded.encoding.len(),
            },
        );
    }
    Ok(())
}

fn verify_receipt_malformed(
    receipt: &SubmissionReceipt,
) -> Result<(), SubmissionDeclarationConformanceError> {
    let form = receipt.form_descriptor();
    if receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: form,
        })
        .is_ok()
    {
        return Err(
            SubmissionDeclarationConformanceError::MalformedSampleAccepted {
                check: SubmissionDeclarationConformanceCheck::ReceiptMalformedRefusal,
                byte_length: receipt.encoding.len(),
            },
        );
    }
    Ok(())
}

fn verify_outcome_valid(
    record: &SubmissionOutcomeRecord,
) -> Result<(), SubmissionDeclarationConformanceError> {
    let encoded = record.encode_canonical().map_err(|error| {
        SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::OutcomeRecordValidRoundTrip,
            error,
        }
    })?;
    let decoded = SubmissionOutcomeRecord::decode_canonical(&encoded).map_err(|error| {
        SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::OutcomeRecordValidRoundTrip,
            error,
        }
    })?;
    let reencoded = decoded.encode_canonical().map_err(|error| {
        SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::OutcomeRecordValidRoundTrip,
            error,
        }
    })?;
    if decoded != *record || encoded != reencoded {
        return Err(
            SubmissionDeclarationConformanceError::NonDeterministicReencode {
                check: SubmissionDeclarationConformanceCheck::OutcomeRecordValidRoundTrip,
                first_byte_length: encoded.len(),
                second_byte_length: reencoded.len(),
            },
        );
    }
    Ok(())
}

fn verify_outcome_malformed(bytes: &[u8]) -> Result<(), SubmissionDeclarationConformanceError> {
    if SubmissionOutcomeRecord::decode_canonical(bytes).is_ok() {
        return Err(
            SubmissionDeclarationConformanceError::MalformedSampleAccepted {
                check: SubmissionDeclarationConformanceCheck::OutcomeRecordMalformedRefusal,
                byte_length: bytes.len(),
            },
        );
    }
    Ok(())
}

fn verify_dedup_key_signature_invariance() -> Result<(), SubmissionDeclarationConformanceError> {
    let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(42),
        ..Default::default()
    });
    let evm_a = build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
        intent_nonce: Some(nonce),
        ..Default::default()
    });
    let evm_b = build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
        intent_nonce: Some(nonce),
        signer_scheme: Some(SignatureSchemeId::Ed25519),
        signer_key_commitment: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
        signature_bytes: Some(vec![0x77_u8; 64]),
        ..Default::default()
    });

    let key_evm_a =
        SubmissionDeduplicationKey::from_signed_intent_view(&SignedIntentView::EvmEip712(evm_a))
            .map_err(
                |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
                    check: SubmissionDeclarationConformanceCheck::DedupKeySignatureInvariance,
                    error,
                },
            )?;
    let key_evm_b =
        SubmissionDeduplicationKey::from_signed_intent_view(&SignedIntentView::EvmEip712(evm_b))
            .map_err(
                |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
                    check: SubmissionDeclarationConformanceCheck::DedupKeySignatureInvariance,
                    error,
                },
            )?;
    if key_evm_a != key_evm_b {
        return Err(
            SubmissionDeclarationConformanceError::UnsignedTranscriptMutatedBySignature {
                check: SubmissionDeclarationConformanceCheck::DedupKeySignatureInvariance,
            },
        );
    }

    let pq_a = build_pq_signed_intent_view(PqSignedIntentViewOverrides {
        intent_nonce: Some(nonce),
        ..Default::default()
    });
    let pq_b = build_pq_signed_intent_view(PqSignedIntentViewOverrides {
        intent_nonce: Some(nonce),
        signer_key_commitment: Some([0x89_u8; BYTES64_IDENTIFIER_BYTES]),
        signature_bytes: Some(vec![0x78_u8; ML_DSA_87_SIGNATURE_BYTES]),
        ..Default::default()
    });
    let key_pq_a = SubmissionDeduplicationKey::from_signed_intent_view(
        &SignedIntentView::PqNativeMlDsa87(pq_a),
    )
    .map_err(
        |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::DedupKeySignatureInvariance,
            error,
        },
    )?;
    let key_pq_b = SubmissionDeduplicationKey::from_signed_intent_view(
        &SignedIntentView::PqNativeMlDsa87(pq_b),
    )
    .map_err(
        |error| SubmissionDeclarationConformanceError::ValidSampleDecodeFailed {
            check: SubmissionDeclarationConformanceCheck::DedupKeySignatureInvariance,
            error,
        },
    )?;
    if key_pq_a != key_pq_b {
        return Err(
            SubmissionDeclarationConformanceError::UnsignedTranscriptMutatedBySignature {
                check: SubmissionDeclarationConformanceCheck::DedupKeySignatureInvariance,
            },
        );
    }
    Ok(())
}

fn replay_regression_case(
    case: &SubmissionDeclarationRegressionCase,
) -> Result<(), SubmissionDeclarationConformanceError> {
    match case.check {
        SubmissionDeclarationConformanceCheck::SponsorshipValidRoundTrip
        | SubmissionDeclarationConformanceCheck::SponsorshipUnsignedFrameInvariance => {
            if let SubmissionDeclarationSample::SponsorshipEnvelope(env) = &case.sample {
                verify_sponsorship_valid(env)?;
            }
            Ok(())
        }
        SubmissionDeclarationConformanceCheck::SponsorshipMalformedRefusal => {
            if let SubmissionDeclarationSample::SponsorshipEnvelope(env) = &case.sample {
                verify_sponsorship_malformed(env)?;
            }
            Ok(())
        }
        SubmissionDeclarationConformanceCheck::QuotaValidRoundTrip => {
            if let SubmissionDeclarationSample::QuotaAllowance(quota) = &case.sample {
                verify_quota_valid(quota)?;
            }
            Ok(())
        }
        SubmissionDeclarationConformanceCheck::QuotaMalformedRefusal => {
            if let SubmissionDeclarationSample::QuotaAllowance(quota) = &case.sample {
                verify_quota_malformed(quota)?;
            }
            Ok(())
        }
        SubmissionDeclarationConformanceCheck::ReceiptValidRoundTrip => {
            if let SubmissionDeclarationSample::SubmissionReceipt(receipt) = &case.sample {
                verify_receipt_valid(receipt)?;
            }
            Ok(())
        }
        SubmissionDeclarationConformanceCheck::ReceiptMalformedRefusal => {
            if let SubmissionDeclarationSample::SubmissionReceipt(receipt) = &case.sample {
                verify_receipt_malformed(receipt)?;
            }
            Ok(())
        }
        SubmissionDeclarationConformanceCheck::OutcomeRecordValidRoundTrip => {
            if let SubmissionDeclarationSample::SubmissionOutcomeRecord(record) = &case.sample {
                verify_outcome_valid(record)?;
            }
            Ok(())
        }
        SubmissionDeclarationConformanceCheck::OutcomeRecordMalformedRefusal => {
            if let SubmissionDeclarationSample::MalformedOutcomeBytes(bytes) = &case.sample {
                verify_outcome_malformed(bytes)?;
            }
            Ok(())
        }
        SubmissionDeclarationConformanceCheck::DedupKeySignatureInvariance => {
            verify_dedup_key_signature_invariance()
        }
    }
}

/// Reusable four-slot conformance runner replaying persisted regression cases ahead of seeded `proptest` valid and malformed generation.
pub fn run_submission_declaration_form_conformance(
    _deps: &SubmissionDeclarationConformanceDeps,
    params: SubmissionDeclarationConformanceParams,
    payload: SubmissionDeclarationConformancePayload,
) -> SubmissionDeclarationConformanceReturn {
    let mut cases_verified: usize = 0;

    for case in &payload.regression_cases {
        replay_regression_case(case)?;
        cases_verified += 1;
    }

    verify_dedup_key_signature_invariance()?;
    cases_verified += 1;

    let config = Config {
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );

    for _ in 0..params.proptest_cases {
        let valid_env = arb_sponsorship_envelope()
            .new_tree(&mut runner)
            .expect("valid sponsorship envelope strategy generates value")
            .current();
        verify_sponsorship_valid(&valid_env)?;
        cases_verified += 1;

        let bad_env = arb_malformed_sponsorship_envelope()
            .new_tree(&mut runner)
            .expect("malformed sponsorship envelope strategy generates value")
            .current();
        verify_sponsorship_malformed(&bad_env)?;
        cases_verified += 1;

        let valid_quota = arb_quota_allowance()
            .new_tree(&mut runner)
            .expect("valid quota allowance strategy generates value")
            .current();
        verify_quota_valid(&valid_quota)?;
        cases_verified += 1;

        let bad_quota = arb_malformed_quota_allowance()
            .new_tree(&mut runner)
            .expect("malformed quota allowance strategy generates value")
            .current();
        verify_quota_malformed(&bad_quota)?;
        cases_verified += 1;

        let valid_receipt = arb_submission_receipt()
            .new_tree(&mut runner)
            .expect("valid receipt strategy generates value")
            .current();
        verify_receipt_valid(&valid_receipt)?;
        cases_verified += 1;

        let bad_receipt = arb_malformed_submission_receipt()
            .new_tree(&mut runner)
            .expect("malformed receipt strategy generates value")
            .current();
        verify_receipt_malformed(&bad_receipt)?;
        cases_verified += 1;

        let valid_outcome = arb_submission_outcome_record()
            .new_tree(&mut runner)
            .expect("valid outcome strategy generates value")
            .current();
        verify_outcome_valid(&valid_outcome)?;
        cases_verified += 1;

        let bad_outcome = arb_malformed_submission_outcome_record()
            .new_tree(&mut runner)
            .expect("malformed outcome strategy generates value")
            .current();
        verify_outcome_malformed(&bad_outcome)?;
        cases_verified += 1;
    }

    Ok(SubmissionDeclarationConformanceSuccessReturn { cases_verified })
}
