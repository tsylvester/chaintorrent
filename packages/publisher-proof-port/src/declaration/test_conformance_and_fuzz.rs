//! Unit tests for [`run_publisher_proof_declaration_form_conformance`], [`mock_run_publisher_proof_declaration_form_conformance`], and persisted fuzz regression replay in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::{
    ALL_EVIDENCE_FORM_DESCRIPTORS, ALL_VERDICT_FORM_DESCRIPTORS, MalformedEvidenceSampleOverrides,
    MalformedVerdictSampleOverrides, OAuthProviderScope, PackageProvenanceAvailability,
    PublisherProofConformanceCheck, PublisherProofConformanceDepsOverrides,
    PublisherProofConformanceError, PublisherProofConformanceFn,
    PublisherProofConformanceParamsOverrides, PublisherProofConformancePayloadOverrides,
    PublisherProofConformanceRegressionCaseOverrides, PublisherProofConformanceSample,
    PublisherProofCrashRepetitionPolicy, PublisherProofDeclarationError,
    PublisherProofDeclarationFuzzRegressionCaseOverrides, PublisherProofDomain,
    PublisherProofEncodingVersion, PublisherProofEvidenceConstructorParamsOverrides,
    PublisherProofEvidenceReceiptParamsOverrides, PublisherProofFinalityMode,
    PublisherProofIdentifier, PublisherProofInheritedField, PublisherProofInputSlot,
    PublisherProofPurpose, PublisherProofUtf8Field,
    PublisherProofVerdictConstructorParamsOverrides, PublisherProofVerdictReceiptParamsOverrides,
    SigstoreProvenanceEvidenceViewOverrides, SigstoreTransparencyPolicy,
    VerifiedProvenanceVerdictViewOverrides, arb_publisher_proof_evidence_product,
    arb_publisher_proof_verdict_product, build_malformed_evidence_sample,
    build_malformed_verdict_sample, build_publisher_proof_conformance_deps,
    build_publisher_proof_conformance_params, build_publisher_proof_conformance_payload,
    build_publisher_proof_conformance_regression_case,
    build_publisher_proof_declaration_fuzz_regression_case, build_publisher_proof_evidence_product,
    build_publisher_proof_evidence_product_from_secret,
    build_publisher_proof_evidence_receipt_params, build_publisher_proof_verdict_product,
    build_publisher_proof_verdict_product_from_bytes, build_publisher_proof_verdict_receipt_params,
    build_sigstore_provenance_evidence_view, build_verified_provenance_verdict_view,
    mock_run_publisher_proof_declaration_form_conformance,
    run_publisher_proof_declaration_form_conformance,
};

fn assert_wire_admission_invariant<T: Copy>(
    domain: PublisherProofDomain,
    byte: u8,
    admit: fn(u8) -> Result<T, PublisherProofDeclarationError>,
    wire_code: fn(T) -> u8,
) {
    match admit(byte) {
        Ok(variant) => assert_eq!(wire_code(variant), byte),
        Err(err) => assert_eq!(
            err,
            PublisherProofDeclarationError::UnknownU8WireCode {
                domain,
                wire_code: byte,
            }
        ),
    }
}

fn assert_name_admission_invariant<T: Copy>(
    domain: PublisherProofDomain,
    text: &str,
    admit: fn(&str) -> Result<T, PublisherProofDeclarationError>,
    name: fn(T) -> &'static str,
) {
    match admit(text) {
        Ok(variant) => assert_eq!(name(variant), text),
        Err(err) => assert_eq!(
            err,
            PublisherProofDeclarationError::UnknownIdentifierName {
                domain,
                unrecognized_name: text.to_owned(),
            }
        ),
    }
}

/// Covers: PC-01, PC-02, PC-03, BRANCH-CONFORMANCE-RUNNER-PASS
/// Contract: run_publisher_proof_declaration_form_conformance replays persisted valid and malformed regressions ahead of seeded proptest generation across all 8 evidence and 8 verdict forms, the all-form strategies emit decodable samples, and the mock matches PublisherProofConformanceFn.
/// Arrange: valid and malformed evidence/verdict persisted regression fixtures, deterministic seed, and 4 proptest cases per form.
/// Act: invoke run_publisher_proof_declaration_form_conformance, mock_run_publisher_proof_declaration_form_conformance, and decode one seeded sample each from arb_publisher_proof_evidence_product and arb_publisher_proof_verdict_product.
/// Assert: runner succeeds with cases_verified covering all 4 persisted regressions plus all 32*4 generated form samples, mock returns Ok with 1 verified case, and both all-form strategy samples decode cleanly.
#[test]
fn conformance_runner_passes_persisted_regressions_and_all_seeded_forms() {
    // Arrange
    let deps = build_publisher_proof_conformance_deps(PublisherProofConformanceDepsOverrides);
    let params =
        build_publisher_proof_conformance_params(PublisherProofConformanceParamsOverrides {
            proptest_cases: Some(4),
            seed: Some([0x7A_u8; 32]),
        });
    let regressions = vec![
        build_publisher_proof_conformance_regression_case(
            PublisherProofConformanceRegressionCaseOverrides::default(),
        ),
        build_publisher_proof_conformance_regression_case(
            PublisherProofConformanceRegressionCaseOverrides {
                check: Some(PublisherProofConformanceCheck::EvidenceMalformedRefusal),
                sample: Some(PublisherProofConformanceSample::MalformedEvidence(
                    build_malformed_evidence_sample(MalformedEvidenceSampleOverrides::default()),
                )),
            },
        ),
        build_publisher_proof_conformance_regression_case(
            PublisherProofConformanceRegressionCaseOverrides {
                check: Some(PublisherProofConformanceCheck::VerdictValidRoundTrip),
                sample: Some(PublisherProofConformanceSample::ValidVerdict(Box::new(
                    super::PublisherProofVerdictView::Provenance(
                        build_verified_provenance_verdict_view(
                            VerifiedProvenanceVerdictViewOverrides::default(),
                        ),
                    ),
                ))),
            },
        ),
        build_publisher_proof_conformance_regression_case(
            PublisherProofConformanceRegressionCaseOverrides {
                check: Some(PublisherProofConformanceCheck::VerdictMalformedRefusal),
                sample: Some(PublisherProofConformanceSample::MalformedVerdict(
                    build_malformed_verdict_sample(MalformedVerdictSampleOverrides::default()),
                )),
            },
        ),
    ];
    let payload =
        build_publisher_proof_conformance_payload(PublisherProofConformancePayloadOverrides {
            regression_cases: Some(regressions),
        });
    let runner_fn: PublisherProofConformanceFn = run_publisher_proof_declaration_form_conformance;
    let mock_fn: PublisherProofConformanceFn =
        mock_run_publisher_proof_declaration_form_conformance;
    let mut strategy_runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x7A_u8; 32]),
    );

    // Act
    let outcome = runner_fn(&deps, params, payload.clone())
        .expect("all persisted regressions and seeded valid/malformed samples pass");
    let mock_outcome = mock_fn(&deps, params, payload).expect("function mock returns Ok");
    let ev_sample = arb_publisher_proof_evidence_product()
        .new_tree(&mut strategy_runner)
        .expect("seeded all-form evidence strategy generates a sample")
        .current();
    let ev_decoded = ev_sample.decode_receipt(build_publisher_proof_evidence_receipt_params(
        PublisherProofEvidenceReceiptParamsOverrides {
            accepted_form: Some(ev_sample.form_descriptor()),
        },
    ));
    let vd_sample = arb_publisher_proof_verdict_product()
        .new_tree(&mut strategy_runner)
        .expect("seeded all-form verdict strategy generates a sample")
        .current();
    let vd_decoded = vd_sample.decode_receipt(build_publisher_proof_verdict_receipt_params(
        PublisherProofVerdictReceiptParamsOverrides {
            accepted_form: Some(vd_sample.form_descriptor()),
        },
    ));

    // Assert
    assert!(outcome.cases_verified >= 4 + (8 + 8) * 2 * 4);
    assert_eq!(mock_outcome.cases_verified, 1);
    assert!(ev_decoded.is_ok());
    assert!(vd_decoded.is_ok());
} // conformance_runner_passes_persisted_regressions_and_all_seeded_forms

/// Covers: PC-01, PC-02, PC-03, BRANCH-CONFORMANCE-RUNNER-VALID-DECODE-FAILED, BRANCH-CONFORMANCE-RUNNER-MALFORMED-ACCEPTED
/// Contract: run_publisher_proof_declaration_form_conformance halts immediately with ValidSampleDecodeFailed on invalid persisted valid regressions and with MalformedSampleAccepted when a malformed regression encodes a valid canonical product.
/// Arrange: (1) an invalid evidence view under EvidenceValidRoundTrip, (2) an invalid verdict view under VerdictValidRoundTrip, (3) a valid canonical evidence encoding under EvidenceMalformedRefusal, and (4) a valid canonical verdict encoding under VerdictMalformedRefusal.
/// Act: invoke run_publisher_proof_declaration_form_conformance on each failing payload.
/// Assert: each returns the exact PublisherProofConformanceError variant and check tag.
#[test]
fn conformance_runner_reports_valid_decode_failure_and_malformed_acceptance() {
    // Arrange
    let deps = build_publisher_proof_conformance_deps(PublisherProofConformanceDepsOverrides);
    let params =
        build_publisher_proof_conformance_params(PublisherProofConformanceParamsOverrides {
            proptest_cases: Some(1),
            seed: Some([0x11_u8; 32]),
        });
    let bad_valid_ev = build_publisher_proof_conformance_regression_case(
        PublisherProofConformanceRegressionCaseOverrides {
            check: Some(PublisherProofConformanceCheck::EvidenceValidRoundTrip),
            sample: Some(PublisherProofConformanceSample::ValidEvidence(Box::new(
                super::PublisherProofEvidenceView::SigstoreProvenance(
                    build_sigstore_provenance_evidence_view(
                        SigstoreProvenanceEvidenceViewOverrides {
                            presented_at_unix_seconds: Some(0),
                            ..Default::default()
                        },
                    ),
                ),
            ))),
        },
    );
    let bad_valid_vd = build_publisher_proof_conformance_regression_case(
        PublisherProofConformanceRegressionCaseOverrides {
            check: Some(PublisherProofConformanceCheck::VerdictValidRoundTrip),
            sample: Some(PublisherProofConformanceSample::ValidVerdict(Box::new(
                super::PublisherProofVerdictView::Provenance(
                    build_verified_provenance_verdict_view(
                        VerifiedProvenanceVerdictViewOverrides {
                            verified_at_unix_seconds: Some(0),
                            ..Default::default()
                        },
                    ),
                ),
            ))),
        },
    );
    let valid_ev_product = build_publisher_proof_evidence_product(
        PublisherProofEvidenceConstructorParamsOverrides::default(),
    );
    let valid_ev_in_malformed = build_publisher_proof_conformance_regression_case(
        PublisherProofConformanceRegressionCaseOverrides {
            check: Some(PublisherProofConformanceCheck::EvidenceMalformedRefusal),
            sample: Some(PublisherProofConformanceSample::MalformedEvidence(
                build_malformed_evidence_sample(MalformedEvidenceSampleOverrides {
                    form_descriptor: Some(valid_ev_product.form_descriptor()),
                    raw_encoding: Some(valid_ev_product.encoding.expose_secret_bytes().to_vec()),
                }),
            )),
        },
    );
    let valid_vd_product = build_publisher_proof_verdict_product(
        PublisherProofVerdictConstructorParamsOverrides::default(),
    );
    let valid_vd_in_malformed = build_publisher_proof_conformance_regression_case(
        PublisherProofConformanceRegressionCaseOverrides {
            check: Some(PublisherProofConformanceCheck::VerdictMalformedRefusal),
            sample: Some(PublisherProofConformanceSample::MalformedVerdict(
                build_malformed_verdict_sample(MalformedVerdictSampleOverrides {
                    form_descriptor: Some(valid_vd_product.form_descriptor()),
                    raw_encoding: Some(valid_vd_product.encoding.clone()),
                }),
            )),
        },
    );

    // Act
    let ev_fail = run_publisher_proof_declaration_form_conformance(
        &deps,
        params,
        build_publisher_proof_conformance_payload(PublisherProofConformancePayloadOverrides {
            regression_cases: Some(vec![bad_valid_ev]),
        }),
    );
    let vd_fail = run_publisher_proof_declaration_form_conformance(
        &deps,
        params,
        build_publisher_proof_conformance_payload(PublisherProofConformancePayloadOverrides {
            regression_cases: Some(vec![bad_valid_vd]),
        }),
    );
    let ev_accepted = run_publisher_proof_declaration_form_conformance(
        &deps,
        params,
        build_publisher_proof_conformance_payload(PublisherProofConformancePayloadOverrides {
            regression_cases: Some(vec![valid_ev_in_malformed]),
        }),
    );
    let vd_accepted = run_publisher_proof_declaration_form_conformance(
        &deps,
        params,
        build_publisher_proof_conformance_payload(PublisherProofConformancePayloadOverrides {
            regression_cases: Some(vec![valid_vd_in_malformed]),
        }),
    );

    // Assert
    assert_eq!(
        ev_fail,
        Err(PublisherProofConformanceError::ValidSampleDecodeFailed {
            check: PublisherProofConformanceCheck::EvidenceValidRoundTrip,
            error: PublisherProofDeclarationError::ZeroTimestamp,
        })
    );
    assert_eq!(
        vd_fail,
        Err(PublisherProofConformanceError::ValidSampleDecodeFailed {
            check: PublisherProofConformanceCheck::VerdictValidRoundTrip,
            error: PublisherProofDeclarationError::ZeroTimestamp,
        })
    );
    assert_eq!(
        ev_accepted,
        Err(PublisherProofConformanceError::MalformedSampleAccepted {
            check: PublisherProofConformanceCheck::EvidenceMalformedRefusal,
        })
    );
    assert_eq!(
        vd_accepted,
        Err(PublisherProofConformanceError::MalformedSampleAccepted {
            check: PublisherProofConformanceCheck::VerdictMalformedRefusal,
        })
    );
} // conformance_runner_reports_valid_decode_failure_and_malformed_acceptance

/// Covers: PC-01, PC-02, PC-03, BRANCH-CONFORMANCE-RUNNER-NON-DETERMINISTIC-REENCODE
/// Contract: PublisherProofConformanceError::NonDeterministicReencode formats a secret-free diagnostic naming its check and is returned if a valid check receives a mismatched sample variant.
/// Arrange: valid-check regression case carrying a mismatched malformed sample and direct NonDeterministicReencode error values for both valid checks.
/// Act: run conformance on the mismatched sample and format NonDeterministicReencode via Display.
/// Assert: mismatched sample fails closed with NonDeterministicReencode and Display renders the exact check name.
#[test]
fn conformance_runner_handles_non_deterministic_reencode_error_arm() {
    // Arrange
    let deps = build_publisher_proof_conformance_deps(PublisherProofConformanceDepsOverrides);
    let params =
        build_publisher_proof_conformance_params(PublisherProofConformanceParamsOverrides {
            proptest_cases: Some(1),
            seed: Some([0x22_u8; 32]),
        });
    let mismatched_case = build_publisher_proof_conformance_regression_case(
        PublisherProofConformanceRegressionCaseOverrides {
            check: Some(PublisherProofConformanceCheck::EvidenceValidRoundTrip),
            sample: Some(PublisherProofConformanceSample::MalformedEvidence(
                build_malformed_evidence_sample(MalformedEvidenceSampleOverrides::default()),
            )),
        },
    );
    let direct_err = PublisherProofConformanceError::NonDeterministicReencode {
        check: PublisherProofConformanceCheck::VerdictValidRoundTrip,
    };

    // Act
    let outcome = run_publisher_proof_declaration_form_conformance(
        &deps,
        params,
        build_publisher_proof_conformance_payload(PublisherProofConformancePayloadOverrides {
            regression_cases: Some(vec![mismatched_case]),
        }),
    );
    let rendered = direct_err.to_string();

    // Assert
    assert_eq!(
        outcome,
        Err(PublisherProofConformanceError::NonDeterministicReencode {
            check: PublisherProofConformanceCheck::EvidenceValidRoundTrip,
        })
    );
    assert!(rendered.contains("verdict_valid_round_trip"));
} // conformance_runner_handles_non_deterministic_reencode_error_arm

/// Covers: PC-01, PC-02, PC-03, BRANCH-EVIDENCE-DECODE-MALFORMED-FRAME, BRANCH-VERDICT-DECODE-MALFORMED-FRAME, BRANCH-TRY-FROM-NAME-UNKNOWN, BRANCH-TRY-FROM-WIRE-CODE-UNKNOWN
/// Contract: Persisted PublisherProofDeclarationFuzzRegressionCase inputs never panic when replayed against every untrusted decoder and identifier boundary admission, preserving round-trip/refusal invariants.
/// Arrange: persisted fuzz regression cases covering empty, zero-byte, short truncated, UTF-8 garbage, and high-version inputs.
/// Act: replay each case across evidence decode_receipt, verdict decode_receipt, and all 12 identifier try_from_name/try_from_wire_code boundaries.
/// Assert: every decoder refuses the malformed inputs, and every identifier admission either round-trips its exact wire code/name or returns the exact UnknownU8WireCode/UnknownIdentifierName error.
#[test]
fn persisted_fuzz_regression_cases_replay_cleanly_without_panics() {
    // Arrange
    let cases = [
        build_publisher_proof_declaration_fuzz_regression_case(
            PublisherProofDeclarationFuzzRegressionCaseOverrides {
                raw_input: Some(Vec::new()),
            },
        ),
        build_publisher_proof_declaration_fuzz_regression_case(
            PublisherProofDeclarationFuzzRegressionCaseOverrides {
                raw_input: Some(vec![0_u8; 64]),
            },
        ),
        build_publisher_proof_declaration_fuzz_regression_case(
            PublisherProofDeclarationFuzzRegressionCaseOverrides {
                raw_input: Some(vec![1_u8, 1_u8, 1_u8, 1_u8, 1_u8, 0xFF, 0xFE]),
            },
        ),
        build_publisher_proof_declaration_fuzz_regression_case(
            PublisherProofDeclarationFuzzRegressionCaseOverrides {
                raw_input: Some(b"provenance".to_vec()),
            },
        ),
    ];

    // Act
    let mut evidence_outcomes = Vec::new();
    let mut verdict_outcomes = Vec::new();
    for case in &cases {
        if !case.raw_input.is_empty() {
            let secret: SecretWrapper =
                build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: case.raw_input.len(),
                    }),
                    secret_bytes: Some(case.raw_input.clone()),
                });
            for form in ALL_EVIDENCE_FORM_DESCRIPTORS {
                let prod = build_publisher_proof_evidence_product_from_secret(form, secret.clone());
                let receipt = build_publisher_proof_evidence_receipt_params(
                    PublisherProofEvidenceReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                );
                evidence_outcomes.push(prod.decode_receipt(receipt).is_err());
            }
        }
        for form in ALL_VERDICT_FORM_DESCRIPTORS {
            let prod =
                build_publisher_proof_verdict_product_from_bytes(form, case.raw_input.clone());
            let receipt = build_publisher_proof_verdict_receipt_params(
                PublisherProofVerdictReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            );
            verdict_outcomes.push(prod.decode_receipt(receipt).is_err());
        }
    }

    // Assert
    for case in &cases {
        for &byte in case.raw_input.iter().take(8) {
            assert_wire_admission_invariant(
                PublisherProofDomain::Domain,
                byte,
                PublisherProofDomain::try_from_wire_code,
                PublisherProofDomain::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::Utf8Field,
                byte,
                PublisherProofUtf8Field::try_from_wire_code,
                PublisherProofUtf8Field::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::EncodingVersion,
                byte,
                PublisherProofEncodingVersion::try_from_wire_code,
                PublisherProofEncodingVersion::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::MemberIdentifier,
                byte,
                PublisherProofIdentifier::try_from_wire_code,
                PublisherProofIdentifier::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::ProofPurpose,
                byte,
                PublisherProofPurpose::try_from_wire_code,
                PublisherProofPurpose::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::ProvenanceAvailability,
                byte,
                PackageProvenanceAvailability::try_from_wire_code,
                PackageProvenanceAvailability::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::SigstoreTransparencyPolicy,
                byte,
                SigstoreTransparencyPolicy::try_from_wire_code,
                SigstoreTransparencyPolicy::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::OAuthProviderScope,
                byte,
                OAuthProviderScope::try_from_wire_code,
                OAuthProviderScope::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::InputSlot,
                byte,
                PublisherProofInputSlot::try_from_wire_code,
                PublisherProofInputSlot::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::InheritedField,
                byte,
                PublisherProofInheritedField::try_from_wire_code,
                PublisherProofInheritedField::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::FinalityMode,
                byte,
                PublisherProofFinalityMode::try_from_wire_code,
                PublisherProofFinalityMode::wire_code,
            );
            assert_wire_admission_invariant(
                PublisherProofDomain::CrashRepetitionPolicy,
                byte,
                PublisherProofCrashRepetitionPolicy::try_from_wire_code,
                PublisherProofCrashRepetitionPolicy::wire_code,
            );
        }
        if let Ok(text) = std::str::from_utf8(&case.raw_input) {
            assert_name_admission_invariant(
                PublisherProofDomain::Domain,
                text,
                PublisherProofDomain::try_from_name,
                PublisherProofDomain::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::Utf8Field,
                text,
                PublisherProofUtf8Field::try_from_name,
                PublisherProofUtf8Field::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::EncodingVersion,
                text,
                PublisherProofEncodingVersion::try_from_name,
                PublisherProofEncodingVersion::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::MemberIdentifier,
                text,
                PublisherProofIdentifier::try_from_name,
                PublisherProofIdentifier::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::ProofPurpose,
                text,
                PublisherProofPurpose::try_from_name,
                PublisherProofPurpose::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::ProvenanceAvailability,
                text,
                PackageProvenanceAvailability::try_from_name,
                PackageProvenanceAvailability::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::SigstoreTransparencyPolicy,
                text,
                SigstoreTransparencyPolicy::try_from_name,
                SigstoreTransparencyPolicy::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::OAuthProviderScope,
                text,
                OAuthProviderScope::try_from_name,
                OAuthProviderScope::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::InputSlot,
                text,
                PublisherProofInputSlot::try_from_name,
                PublisherProofInputSlot::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::InheritedField,
                text,
                PublisherProofInheritedField::try_from_name,
                PublisherProofInheritedField::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::FinalityMode,
                text,
                PublisherProofFinalityMode::try_from_name,
                PublisherProofFinalityMode::name,
            );
            assert_name_admission_invariant(
                PublisherProofDomain::CrashRepetitionPolicy,
                text,
                PublisherProofCrashRepetitionPolicy::try_from_name,
                PublisherProofCrashRepetitionPolicy::name,
            );
        }
    }
    assert!(evidence_outcomes.iter().all(|&is_err| is_err));
    assert!(verdict_outcomes.iter().all(|&is_err| is_err));
} // persisted_fuzz_regression_cases_replay_cleanly_without_panics
