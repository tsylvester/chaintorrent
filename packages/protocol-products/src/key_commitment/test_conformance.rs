//! Unit and form-conformance tests for `<Product>::keyed_digest`, `arb_*` form builders, `arb_malformed_*` shrinking generators, and `run_key_commitment_form_conformance`.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ProductKeyedDigestParamsOverrides,
    build_product_keyed_digest_params,
};

use super::mock_malformed::prepend_v1_tag;
use super::products_commitments::checked_transcript_dimensions;
use super::{
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    DidDocumentAnchorReceiptParamsOverrides, HANDSHAKE_KEY_COMMITMENT_ABI_BYTES,
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParamsOverrides,
    HandshakeKeyCommitmentViewOverrides, InitialPqKeyCommitmentViewOverrides,
    KeyCommitmentConformanceCheck, KeyCommitmentConformanceDepsOverrides,
    KeyCommitmentConformanceError, KeyCommitmentConformanceFn,
    KeyCommitmentConformanceParamsOverrides, KeyCommitmentConformancePayloadOverrides,
    KeyCommitmentConformanceSuccessReturnOverrides, KeyCommitmentError, KeyCommitmentProductSample,
    KeyCommitmentRegressionCaseOverrides, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParamsOverrides, PqKeyCommitmentView,
    SignatureSchemeId, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParamsOverrides,
    arb_did_document_anchor, arb_handshake_key_commitment, arb_malformed_did_document_anchor,
    arb_malformed_handshake_key_commitment, arb_malformed_pq_key_commitment,
    arb_malformed_tls_profile_descriptor, arb_pq_key_commitment, arb_tls_profile_descriptor,
    build_did_document_anchor, build_did_document_anchor_receipt_params,
    build_handshake_key_commitment, build_handshake_key_commitment_receipt_params,
    build_handshake_key_commitment_view, build_initial_pq_key_commitment_view,
    build_key_commitment_conformance_deps, build_key_commitment_conformance_params,
    build_key_commitment_conformance_payload, build_key_commitment_conformance_success_return,
    build_key_commitment_regression_case, build_pq_key_commitment,
    build_pq_key_commitment_receipt_params, build_tls_profile_descriptor,
    build_tls_profile_descriptor_receipt_params, mock_run_key_commitment_form_conformance,
    run_key_commitment_form_conformance,
};

const CONFORMANCE_TEST_SEED: [u8; 32] = [0x6E_u8; 32];

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX, BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW, BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2, BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS@v2
/// Contract: keyed_digest across all four boundary product wrappers rejects context > MAX_PRODUCT_DIGEST_CONTEXT_BYTES, refuses overflowing transcript dimensions via checked u32::try_from and usize::checked_add, propagates SecretWrapperError key-bound refusals unchanged, and emits deterministic 64-byte KMAC256 digests domain-separated by product tag (1..=4) and form_descriptor.wire_code().
/// Arrange: built SecretWrapper, identical 97-byte V1 payloads on HandshakeKeyCommitment (PostQuantumOrHybridHandshake and LaunchStageHandshake) and PqKeyCommitment (InitialMlDsa87Anchor), plus DidDocumentAnchor and TlsProfileDescriptor, exact 32768B and oversized 32769B contexts, overflowing transcript dimensions, and empty/1025B digest keys.
/// Act: invoke checked_transcript_dimensions on overflowing dimensions and keyed_digest across all four products under valid, oversized-context, and invalid-key parameters.
/// Assert: 32769B context returns DigestContextExceedsMaximum, overflowing dimensions return DigestTranscriptLengthOverflow, empty/1025B keys return SecretWrapper(EmptyDigestKey / DigestKeyExceedsMaximum), 32768B context returns a 64-byte KeyedDigest, PostQuantumOrHybridHandshake and LaunchStageHandshake digests differ by form wire_code, and all four products produce mutually distinct digests.
#[test]
fn product_keyed_digest_enforces_context_and_key_bounds_and_separates_product_and_form_tags() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let shared_bytes = [0x59_u8; BYTES64_IDENTIFIER_BYTES];
    let hs_pq = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        view: Some(build_handshake_key_commitment_view(
            HandshakeKeyCommitmentViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                commitment: Some(shared_bytes),
            },
        )),
    });
    let hs_launch =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some(shared_bytes),
                },
            )),
        });
    let pq_init = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: Some(PqKeyCommitmentView::InitialAnchor(
            build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                commitment: Some(shared_bytes),
            }),
        )),
    });
    let did_anchor =
        build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides::default());
    let tls_profile =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides::default());

    let valid_key = b"key-commitment-kmac-key";
    let valid_ctx = b"stage-fingerprint-ctx";
    let over_ctx_len = MAX_PRODUCT_DIGEST_CONTEXT_BYTES.saturating_add(1);
    let over_key_len = MAX_DIGEST_KEY_BYTE_LENGTH.saturating_add(1);
    let max_ctx = vec![0xAB_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES];
    let over_ctx = vec![0xAB_u8; over_ctx_len];
    let over_key = vec![0xCD_u8; over_key_len];

    // Act
    let over_ctx_err = hs_pq.keyed_digest(build_product_keyed_digest_params(
        &secret,
        valid_key,
        &over_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let transcript_overflow_err = checked_transcript_dimensions(16, usize::MAX);
    let empty_key_err = pq_init.keyed_digest(build_product_keyed_digest_params(
        &secret,
        b"",
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let over_key_err = did_anchor.keyed_digest(build_product_keyed_digest_params(
        &secret,
        &over_key,
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    ));
    let max_ctx_ok = tls_profile
        .keyed_digest(build_product_keyed_digest_params(
            &secret,
            valid_key,
            &max_ctx,
            ProductKeyedDigestParamsOverrides,
        ))
        .expect("exact max context succeeds");

    let params = build_product_keyed_digest_params(
        &secret,
        valid_key,
        valid_ctx,
        ProductKeyedDigestParamsOverrides,
    );
    let d_hs_pq = hs_pq.keyed_digest(params).expect("hs pq digest");
    let d_hs_repeat = hs_pq.keyed_digest(params).expect("hs pq repeat");
    let d_hs_launch = hs_launch.keyed_digest(params).expect("hs launch digest");
    let d_pq_init = pq_init.keyed_digest(params).expect("pq init digest");
    let d_did = did_anchor.keyed_digest(params).expect("did digest");
    let d_tls = tls_profile.keyed_digest(params).expect("tls digest");

    // Assert
    assert_eq!(
        over_ctx_err,
        Err(KeyCommitmentError::DigestContextExceedsMaximum {
            actual_bytes: over_ctx_len,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        transcript_overflow_err,
        Err(KeyCommitmentError::DigestTranscriptLengthOverflow {
            context_bytes: 16,
            encoding_bytes: usize::MAX,
        })
    );
    assert_eq!(
        empty_key_err,
        Err(KeyCommitmentError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        over_key_err,
        Err(KeyCommitmentError::SecretWrapper(
            SecretWrapperError::DigestKeyExceedsMaximum {
                actual_byte_length: over_key_len,
                max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
            }
        ))
    );
    assert_eq!(max_ctx_ok.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
    assert_eq!(d_hs_pq, d_hs_repeat);
    assert_ne!(d_hs_pq, d_hs_launch);
    let distinct: BTreeSet<_> = [d_hs_pq, d_pq_init, d_did, d_tls].into_iter().collect();
    assert_eq!(distinct.len(), 4);
} // product_keyed_digest_enforces_context_and_key_bounds_and_separates_product_and_form_tags

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-PROPTEST-VALID-FORM-BUILDERS@v2
/// Contract: every multi-sample seeded arb_* form builder across all four product wrappers emits instances whose private encoding passes decode_receipt under its own form_descriptor.
/// Arrange: four seeded proptest TestRunner instances (24 cases each) and arb_handshake_key_commitment, arb_pq_key_commitment, arb_did_document_anchor, and arb_tls_profile_descriptor.
/// Act: draw 24 samples from each valid form strategy and invoke decode_receipt under each sample's form_descriptor.
/// Assert: all four TestRunner executions complete Ok(()).
#[test]
fn arb_valid_form_builders_emit_samples_passing_decode_receipt_across_all_four_products() {
    // Arrange
    let config = Config {
        cases: 24,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner_hs = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );
    let mut runner_pq = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );
    let mut runner_did = TestRunner::new_with_rng(
        config.clone(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );
    let mut runner_tls = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
    );

    // Act
    let r_hs = runner_hs.run(&arb_handshake_key_commitment(), |p| {
        p.decode_receipt(build_handshake_key_commitment_receipt_params(
            HandshakeKeyCommitmentReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r_pq = runner_pq.run(&arb_pq_key_commitment(), |p| {
        p.decode_receipt(build_pq_key_commitment_receipt_params(
            PqKeyCommitmentReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r_did = runner_did.run(&arb_did_document_anchor(), |p| {
        p.decode_receipt(build_did_document_anchor_receipt_params(
            DidDocumentAnchorReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let r_tls = runner_tls.run(&arb_tls_profile_descriptor(), |p| {
        p.decode_receipt(build_tls_profile_descriptor_receipt_params(
            TlsProfileDescriptorReceiptParamsOverrides {
                accepted_form: Some(p.form_descriptor()),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });

    // Assert
    assert_eq!(r_hs, Ok(()));
    assert_eq!(r_pq, Ok(()));
    assert_eq!(r_did, Ok(()));
    assert_eq!(r_tls, Ok(()));
} // arb_valid_form_builders_emit_samples_passing_decode_receipt_across_all_four_products

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v2
/// Contract: every shrinking arb_malformed_* generator across all ten closed *FormDescriptor variants emits malformed product instances carrying the target valid form_descriptor that always fail decode_receipt.
/// Arrange: seeded proptest Config (24 cases per form descriptor) over all ten closed *FormDescriptor variants across all four products.
/// Act: draw 24 malformed instances per form variant and pass each to decode_receipt under that exact accepted_form.
/// Assert: every generated malformed instance carries the requested form_descriptor and fails decode_receipt.
#[test]
fn arb_malformed_encoding_generators_always_fail_decode_receipt_across_all_ten_forms() {
    // Arrange
    let config = Config {
        cases: 24,
        failure_persistence: None,
        ..Config::default()
    };

    // Act
    let hs_runs = HandshakeKeyCommitmentFormDescriptor::ALL.map(|form| {
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
        );
        runner.run(&arb_malformed_handshake_key_commitment(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_handshake_key_commitment_receipt_params(
                    HandshakeKeyCommitmentReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed HandshakeKeyCommitment decoded Ok",
                ));
            }
            Ok(())
        })
    });
    let pq_runs = PqKeyCommitmentFormDescriptor::ALL.map(|form| {
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
        );
        runner.run(&arb_malformed_pq_key_commitment(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_pq_key_commitment_receipt_params(
                    PqKeyCommitmentReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail("malformed PqKeyCommitment decoded Ok"));
            }
            Ok(())
        })
    });
    let did_runs = DidDocumentAnchorFormDescriptor::ALL.map(|form| {
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
        );
        runner.run(&arb_malformed_did_document_anchor(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_did_document_anchor_receipt_params(
                    DidDocumentAnchorReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed DidDocumentAnchor decoded Ok",
                ));
            }
            Ok(())
        })
    });
    let tls_runs = TlsProfileDescriptorFormDescriptor::ALL.map(|form| {
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &CONFORMANCE_TEST_SEED),
        );
        runner.run(&arb_malformed_tls_profile_descriptor(form), |p| {
            if p.form_descriptor() != form
                || p.decode_receipt(build_tls_profile_descriptor_receipt_params(
                    TlsProfileDescriptorReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .is_ok()
            {
                return Err(TestCaseError::fail(
                    "malformed TlsProfileDescriptor decoded Ok",
                ));
            }
            Ok(())
        })
    });

    // Assert
    assert_eq!(hs_runs, [Ok(()), Ok(()), Ok(())]);
    assert_eq!(pq_runs, [Ok(()), Ok(())]);
    assert_eq!(did_runs, [Ok(()), Ok(()), Ok(())]);
    assert_eq!(tls_runs, [Ok(()), Ok(())]);
} // arb_malformed_encoding_generators_always_fail_decode_receipt_across_all_ten_forms

/// Covers: IW-03@v2, S42@v2, X33@v2, XA-01@v2, XA-11@v2, BRANCH-FORM-CONFORMANCE-VIOLATION@v2, BRANCH-FORM-CONFORMANCE-SUCCESS@v2
/// Contract: run_key_commitment_form_conformance satisfies KeyCommitmentConformanceFn, replays persisted regressions, verifies all ten closed form descriptors across boundary and seeded proptest cases on valid inputs, and halts with Err(KeyCommitmentConformanceError) naming the violated KeyCommitmentConformanceCheck when a valid sample fails decode or a malformed sample is accepted.
/// Arrange: default conformance deps/params/payload (24 persisted regressions, proptest_cases 16) plus two defective regression payloads (zero-word V1 HandshakeKeyCommitment under HandshakeKeyCommitmentValidRoundTrip and valid HandshakeKeyCommitment under HandshakeKeyCommitmentMalformedRefusal) and mock_run_key_commitment_form_conformance.
/// Act: invoke run_key_commitment_form_conformance and mock_run_key_commitment_form_conformance, and inspect KeyCommitmentConformanceCheck::ALL spellings.
/// Assert: check spellings are 8 distinct names, default run and mock_fn return Ok(cases_verified: 354), and defective payloads return exact ValidSampleDecodeFailed and MalformedSampleAccepted errors.
#[test]
fn run_key_commitment_form_conformance_verifies_all_forms_and_detects_contract_violations() {
    // Arrange
    let runner_fn: KeyCommitmentConformanceFn = run_key_commitment_form_conformance;
    let mock_fn: KeyCommitmentConformanceFn = mock_run_key_commitment_form_conformance;
    let deps = build_key_commitment_conformance_deps(KeyCommitmentConformanceDepsOverrides);
    let params = build_key_commitment_conformance_params(KeyCommitmentConformanceParamsOverrides {
        proptest_cases: Some(16),
        seed: Some(CONFORMANCE_TEST_SEED),
    });
    let default_payload = build_key_commitment_conformance_payload(
        KeyCommitmentConformancePayloadOverrides::default(),
    );

    let zero_hs = HandshakeKeyCommitment {
        form_descriptor: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        encoding: prepend_v1_tag(vec![0_u8; HANDSHAKE_KEY_COMMITMENT_ABI_BYTES]),
    };
    let bad_valid_case =
        build_key_commitment_regression_case(KeyCommitmentRegressionCaseOverrides {
            check: Some(KeyCommitmentConformanceCheck::HandshakeKeyCommitmentValidRoundTrip),
            sample: Some(KeyCommitmentProductSample::HandshakeKeyCommitment(zero_hs)),
        });
    let bad_malformed_case =
        build_key_commitment_regression_case(KeyCommitmentRegressionCaseOverrides {
            check: Some(KeyCommitmentConformanceCheck::HandshakeKeyCommitmentMalformedRefusal),
            sample: Some(KeyCommitmentProductSample::HandshakeKeyCommitment(
                build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                ),
            )),
        });

    // Act
    let check_names: BTreeSet<&'static str> = KeyCommitmentConformanceCheck::ALL
        .into_iter()
        .map(KeyCommitmentConformanceCheck::name)
        .collect();
    let success_outcome = runner_fn(&deps, params, default_payload.clone());
    let mock_outcome = mock_fn(&deps, params, default_payload);
    let valid_fail_outcome = runner_fn(
        &deps,
        params,
        build_key_commitment_conformance_payload(KeyCommitmentConformancePayloadOverrides {
            regression_cases: Some(vec![bad_valid_case.clone()]),
        }),
    );
    let malformed_accept_outcome = runner_fn(
        &deps,
        params,
        build_key_commitment_conformance_payload(KeyCommitmentConformancePayloadOverrides {
            regression_cases: Some(vec![bad_malformed_case.clone()]),
        }),
    );

    // Assert
    assert_eq!(check_names.len(), 8);
    let expected_success = build_key_commitment_conformance_success_return(
        KeyCommitmentConformanceSuccessReturnOverrides {
            cases_verified: Some(354),
        },
    );
    assert_eq!(success_outcome, Ok(expected_success));
    assert_eq!(mock_outcome, Ok(expected_success));
    assert_eq!(
        valid_fail_outcome,
        Err(KeyCommitmentConformanceError::ValidSampleDecodeFailed {
            check: KeyCommitmentConformanceCheck::HandshakeKeyCommitmentValidRoundTrip,
            minimized_regression: bad_valid_case,
            error: KeyCommitmentError::UnknownU16WireCode {
                domain: super::KeyCommitmentDomain::SignatureScheme,
                wire_code: 0,
            },
        })
    );
    assert_eq!(
        malformed_accept_outcome,
        Err(KeyCommitmentConformanceError::MalformedSampleAccepted {
            check: KeyCommitmentConformanceCheck::HandshakeKeyCommitmentMalformedRefusal,
            minimized_regression: bad_malformed_case,
        })
    );
} // run_key_commitment_form_conformance_verifies_all_forms_and_detects_contract_violations
