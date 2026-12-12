//! Unit and product-form conformance tests for [`MerkleCustodyChallengeProduct`], multi-sample `proptest` form
//! builders, shrinking malformed-encoding generators, and [`run_merkle_commitment_form_conformance`].

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::CanonicalCodecError;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleCustodyChallengeParamsOverrides,
    DecodeMerkleRootParamsOverrides, MerkleCodecKind, MerkleCommitmentError,
    MerkleCustodyChallengeAuditPacketViewOverrides, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleCustodyChallengeRequestViewOverrides, MerkleCustodyChallengeView,
    MerkleFormConformanceCaseSubject, MerkleFormConformanceCheck,
    MerkleFormConformanceDepsOverrides, MerkleFormConformanceErrorOverrides,
    MerkleFormConformanceFn, MerkleFormConformanceParamsOverrides,
    MerkleFormConformancePayloadOverrides, MerkleFormConformanceRegressionCaseOverrides,
    MerkleFormSampleParamsOverrides, MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    RelatedCustodyChallengeStrategyParamsOverrides, arb_malformed_merkle_root_product,
    arb_merkle_root_product, arb_mismatched_merkle_custody_challenge_pair,
    arb_related_merkle_custody_challenge_pair, build_decode_merkle_custody_challenge_params,
    build_decode_merkle_root_params, build_merkle_custody_challenge_audit_packet_view,
    build_merkle_custody_challenge_product,
    build_merkle_custody_challenge_product_constructor_params,
    build_merkle_custody_challenge_request_view, build_merkle_form_conformance_deps,
    build_merkle_form_conformance_error, build_merkle_form_conformance_params,
    build_merkle_form_conformance_payload, build_merkle_form_conformance_regression_case,
    build_merkle_form_sample_params, build_merkle_root_form_samples, build_merkle_root_product,
    build_related_custody_challenge_strategy_params, mock_run_merkle_commitment_form_conformance,
    run_merkle_commitment_form_conformance,
};

/// Covers: SW-04, CR-02, BRANCH-CHALLENGE-PRODUCT-VALIDATION-REFUSAL
/// Contract: MerkleCustodyChallengeProduct::try_new refuses phase/scheme mismatch, zero nonce, OOB leaf index, leaf-length mismatch, and path prefix/length errors.
/// Arrange: six invalid Request and AuditPacket constructor fixtures targeting each distinct challenge refusal variant.
/// Act: invoke MerkleCustodyChallengeProduct::try_new on all six fixtures.
/// Assert: exact errors match ViewDoesNotMatchForm, AllZeroChallengeNonce, ChallengeLeafIndexOutOfBounds, ChallengeLeafByteLengthMismatch, ChallengePathLengthPrefixMismatch, and ChallengePathByteLengthMismatch.
#[test]
fn merkle_custody_challenge_product_try_new_refuses_phase_nonce_leaf_and_path_mismatches() {
    // Arrange
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bad_phase = build_merkle_custody_challenge_product_constructor_params(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(req_form),
            view: Some(MerkleCustodyChallengeView::AuditPacket(
                build_merkle_custody_challenge_audit_packet_view(Default::default()),
            )),
        },
    );
    let zero_nonce = build_merkle_custody_challenge_product_constructor_params(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(req_form),
            view: Some(MerkleCustodyChallengeView::Request(
                build_merkle_custody_challenge_request_view(
                    MerkleCustodyChallengeRequestViewOverrides {
                        challenge_nonce: Some([0_u8; CUSTODY_CHALLENGE_NONCE_BYTES]),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let oob_leaf = build_merkle_custody_challenge_product_constructor_params(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(req_form),
            view: Some(MerkleCustodyChallengeView::Request(
                build_merkle_custody_challenge_request_view(
                    MerkleCustodyChallengeRequestViewOverrides {
                        total_byte_length: Some(8_192),
                        challenged_leaf_index: Some(2),
                        expected_leaf_byte_length: Some(4_096),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let bad_leaf_len = build_merkle_custody_challenge_product_constructor_params(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(req_form),
            view: Some(MerkleCustodyChallengeView::Request(
                build_merkle_custody_challenge_request_view(
                    MerkleCustodyChallengeRequestViewOverrides {
                        total_byte_length: Some(4_097),
                        challenged_leaf_index: Some(1),
                        expected_leaf_byte_length: Some(4_096),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let mut wrong_prefix_path = vec![0x44_u8; 8 + 128];
    wrong_prefix_path[..8].copy_from_slice(&1_234_u64.to_le_bytes());
    let bad_path_prefix = build_merkle_custody_challenge_product_constructor_params(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(audit_form),
            view: Some(MerkleCustodyChallengeView::AuditPacket(
                build_merkle_custody_challenge_audit_packet_view(
                    MerkleCustodyChallengeAuditPacketViewOverrides {
                        total_byte_length: Some(8_192),
                        challenged_leaf_index: Some(0),
                        merkle_path_bytes: Some(wrong_prefix_path),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let bad_path_len = build_merkle_custody_challenge_product_constructor_params(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(audit_form),
            view: Some(MerkleCustodyChallengeView::AuditPacket(
                build_merkle_custody_challenge_audit_packet_view(
                    MerkleCustodyChallengeAuditPacketViewOverrides {
                        total_byte_length: Some(8_192),
                        challenged_leaf_index: Some(0),
                        merkle_path_bytes: Some(8_192_u64.to_le_bytes().to_vec()),
                        ..Default::default()
                    },
                ),
            )),
        },
    );

    // Act
    let r_phase = MerkleCustodyChallengeProduct::try_new(bad_phase);
    let r_zero_nonce = MerkleCustodyChallengeProduct::try_new(zero_nonce);
    let r_oob_leaf = MerkleCustodyChallengeProduct::try_new(oob_leaf);
    let r_bad_leaf_len = MerkleCustodyChallengeProduct::try_new(bad_leaf_len);
    let r_bad_path_prefix = MerkleCustodyChallengeProduct::try_new(bad_path_prefix);
    let r_bad_path_len = MerkleCustodyChallengeProduct::try_new(bad_path_len);

    // Assert
    assert_eq!(r_phase, Err(MerkleCommitmentError::ViewDoesNotMatchForm));
    assert_eq!(
        r_zero_nonce,
        Err(MerkleCommitmentError::AllZeroChallengeNonce)
    );
    assert_eq!(
        r_oob_leaf,
        Err(MerkleCommitmentError::ChallengeLeafIndexOutOfBounds {
            total_leaf_count: 2,
            challenged_leaf_index: 2,
        })
    );
    assert_eq!(
        r_bad_leaf_len,
        Err(MerkleCommitmentError::ChallengeLeafByteLengthMismatch {
            expected_leaf_bytes: 1,
            actual_leaf_bytes: 4_096,
        })
    );
    assert_eq!(
        r_bad_path_prefix,
        Err(MerkleCommitmentError::ChallengePathLengthPrefixMismatch {
            declared_total_bytes: 8_192,
            prefix_total_bytes: 1_234,
        })
    );
    assert_eq!(
        r_bad_path_len,
        Err(MerkleCommitmentError::ChallengePathByteLengthMismatch {
            expected_path_bytes: 136,
            actual_path_bytes: 8,
        })
    );
} // merkle_custody_challenge_product_try_new_refuses_phase_nonce_leaf_and_path_mismatches

/// Covers: SW-04, CR-02, XA-01, BRANCH-CHALLENGE-PRODUCT-ENCODE-SUCCESS, BRANCH-CHALLENGE-PRODUCT-DECODE-SUCCESS, BRANCH-CHALLENGE-PRODUCT-DECODE-FORM-CODEC-OR-RELATION-REFUSAL
/// Contract: MerkleCustodyChallengeProduct round-trips all 8 forms (including 5,256B 9-level audit packet and relational matching) and refuses form, codec, and relation mismatches.
/// Arrange: valid products for all 8 challenge forms, a 9-level 512-leaf Request+AuditPacket pair, a nonce-mismatched Request, and a truncated wrapper.
/// Act: round-trip all 8 forms, verify relational decode (matching and mismatched), verify expected_request on a Request form, and decode form-mismatched and truncated wrappers.
/// Assert: 9-level packet totals 5,256B, matching relation succeeds, and mismatches/truncation return CustodyChallengeRelationMismatch, FormDescriptorMismatch, and CanonicalCodec.
#[test]
fn merkle_custody_challenge_product_verifies_5256_byte_packet_and_relational_matching() {
    // Arrange
    let forms = MerkleCustodyChallengeForm::ALL;
    let total_9_level = 512_u64 * 4_096_u64;
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let request = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(req_form),
            view: Some(MerkleCustodyChallengeView::Request(
                build_merkle_custody_challenge_request_view(
                    MerkleCustodyChallengeRequestViewOverrides {
                        total_byte_length: Some(total_9_level),
                        challenged_leaf_index: Some(11),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let audit_packet = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(audit_form),
            view: Some(MerkleCustodyChallengeView::AuditPacket(
                build_merkle_custody_challenge_audit_packet_view(
                    MerkleCustodyChallengeAuditPacketViewOverrides {
                        total_byte_length: Some(total_9_level),
                        challenged_leaf_index: Some(11),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let mismatched_request = build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(req_form),
            view: Some(MerkleCustodyChallengeView::Request(
                build_merkle_custody_challenge_request_view(
                    MerkleCustodyChallengeRequestViewOverrides {
                        challenge_nonce: Some([0x11_u8; CUSTODY_CHALLENGE_NONCE_BYTES]),
                        total_byte_length: Some(total_9_level),
                        challenged_leaf_index: Some(11),
                        ..Default::default()
                    },
                ),
            )),
        },
    );
    let truncated = MerkleCustodyChallengeProduct {
        form: req_form,
        canonical_bytes: vec![0x00_u8],
    };

    // Act & Assert
    for form in forms {
        // Arrange
        let params = build_merkle_custody_challenge_product_constructor_params(
            MerkleCustodyChallengeProductConstructorParamsOverrides {
                form: Some(form),
                view: None,
            },
        );

        // Act
        let product = MerkleCustodyChallengeProduct::try_new(params.clone()).expect("encodes");
        let decoded = product
            .decode_receipt(build_decode_merkle_custody_challenge_params(
                None,
                DecodeMerkleCustodyChallengeParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("decodes");

        // Assert
        assert_eq!(product.form(), form);
        assert_eq!(decoded.view, params.view);
    }

    // Act
    let rel_ok = audit_packet
        .decode_receipt(build_decode_merkle_custody_challenge_params(
            Some(&request),
            DecodeMerkleCustodyChallengeParamsOverrides {
                accepted_form: Some(audit_form),
            },
        ))
        .expect("matching request and audit packet decode");
    let rel_mismatch = audit_packet.decode_receipt(build_decode_merkle_custody_challenge_params(
        Some(&mismatched_request),
        DecodeMerkleCustodyChallengeParamsOverrides {
            accepted_form: Some(audit_form),
        },
    ));
    let req_with_expected = request.decode_receipt(build_decode_merkle_custody_challenge_params(
        Some(&request),
        DecodeMerkleCustodyChallengeParamsOverrides {
            accepted_form: Some(req_form),
        },
    ));
    let form_mismatch = request.decode_receipt(build_decode_merkle_custody_challenge_params(
        None,
        DecodeMerkleCustodyChallengeParamsOverrides {
            accepted_form: Some(audit_form),
        },
    ));
    let codec_err = truncated.decode_receipt(build_decode_merkle_custody_challenge_params(
        None,
        DecodeMerkleCustodyChallengeParamsOverrides {
            accepted_form: Some(req_form),
        },
    ));

    // Assert
    match rel_ok.view {
        MerkleCustodyChallengeView::AuditPacket(pkt) => {
            assert_eq!(pkt.merkle_path_bytes.len() + pkt.leaf_bytes.len(), 5_256);
        }
        MerkleCustodyChallengeView::Request(_) => panic!("expected AuditPacket view"),
    }
    assert_eq!(
        rel_mismatch,
        Err(MerkleCommitmentError::CustodyChallengeRelationMismatch)
    );
    assert_eq!(
        req_with_expected,
        Err(MerkleCommitmentError::CustodyChallengeRelationMismatch)
    );
    assert_eq!(
        form_mismatch,
        Err(MerkleCommitmentError::FormDescriptorMismatch)
    );
    assert_eq!(
        codec_err,
        Err(MerkleCommitmentError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 2,
                actual_bytes: 1,
            }
        ))
    );
} // merkle_custody_challenge_product_verifies_5256_byte_packet_and_relational_matching

/// Covers: CR-02, EC-02, SW-04, XA-01, BRANCH-PROPTEST-VALID-FORM-BUILDERS, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS
/// Contract: proptest valid form builders and sample emitters always pass decode_receipt while shrinking malformed and mismatched generators always fail decode_receipt.
/// Arrange: deterministic seeded TestRunner, MerkleRootForm::PlaintextPublic (EvmAbi), 5-sample root batch, and RelatedCustodyChallengeStrategyParams.
/// Act: decode the 5-sample root batch and run seeded proptest cases over arb_merkle_root_product, arb_malformed_merkle_root_product, arb_related_merkle_custody_challenge_pair, and arb_mismatched_merkle_custody_challenge_pair.
/// Assert: all 5 batch samples, every valid sample, and every related pair pass decode_receipt, and every malformed sample and mismatched pair returns Err.
#[test]
fn proptest_valid_and_malformed_generators_satisfy_conformance_polarity() {
    // Arrange
    let seed = [0x51_u8; 32];
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let rel_params = build_related_custody_challenge_strategy_params(
        RelatedCustodyChallengeStrategyParamsOverrides::default(),
    );
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: rel_params.scheme_id,
        codec_kind: rel_params.audit_packet_codec_kind,
    };
    let sample_batch = build_merkle_root_form_samples(
        root_form,
        build_merkle_form_sample_params(MerkleFormSampleParamsOverrides {
            seeded_cases: Some(3),
            seed: Some(seed),
        }),
    );
    let make_runner = || {
        TestRunner::new_with_rng(
            Config {
                cases: 6,
                failure_persistence: None,
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
        )
    };

    // Act
    let batch_decoded: Vec<_> = sample_batch
        .iter()
        .map(|sample| {
            sample.decode_receipt(build_decode_merkle_root_params(
                DecodeMerkleRootParamsOverrides {
                    accepted_form: Some(root_form),
                },
            ))
        })
        .collect();
    let valid_root_run = make_runner().run(&arb_merkle_root_product(root_form), |p| {
        p.decode_receipt(build_decode_merkle_root_params(
            DecodeMerkleRootParamsOverrides {
                accepted_form: Some(root_form),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let malformed_root_run =
        make_runner().run(&arb_malformed_merkle_root_product(root_form), |p| {
            match p.decode_receipt(build_decode_merkle_root_params(
                DecodeMerkleRootParamsOverrides {
                    accepted_form: Some(root_form),
                },
            )) {
                Err(_) => Ok(()),
                Ok(_) => Err(TestCaseError::fail("malformed root unexpectedly decoded")),
            }
        });
    let related_pair_run = make_runner().run(
        &arb_related_merkle_custody_challenge_pair(rel_params),
        |pair| {
            pair.audit_packet
                .decode_receipt(build_decode_merkle_custody_challenge_params(
                    Some(&pair.request),
                    DecodeMerkleCustodyChallengeParamsOverrides {
                        accepted_form: Some(audit_form),
                    },
                ))
                .map(|_| ())
                .map_err(|e| TestCaseError::fail(e.to_string()))
        },
    );
    let mismatched_pair_run = make_runner().run(
        &arb_mismatched_merkle_custody_challenge_pair(rel_params),
        |pair| match pair
            .audit_packet
            .decode_receipt(build_decode_merkle_custody_challenge_params(
                Some(&pair.request),
                DecodeMerkleCustodyChallengeParamsOverrides {
                    accepted_form: Some(audit_form),
                },
            )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("mismatched pair unexpectedly decoded")),
        },
    );

    // Assert
    assert_eq!(batch_decoded.len(), 5);
    assert!(batch_decoded.iter().all(Result::is_ok));
    assert_eq!(valid_root_run, Ok(()));
    assert_eq!(malformed_root_run, Ok(()));
    assert_eq!(related_pair_run, Ok(()));
    assert_eq!(mismatched_pair_run, Ok(()));
} // proptest_valid_and_malformed_generators_satisfy_conformance_polarity

/// Covers: CR-02, EC-02, SW-04, XA-01, BRANCH-FORM-CONFORMANCE-RUNNER-SUCCESS, BRANCH-FORM-CONFORMANCE-RUNNER-VIOLATION
/// Contract: run_merkle_commitment_form_conformance passes across all closed form variants and halts immediately when a persisted regression case violates polarity.
/// Arrange: default conformance deps/params/payload, an expected-valid regression with wrong accepted_form, and an expected-malformed regression carrying a valid product.
/// Act: invoke run_merkle_commitment_form_conformance on valid payload, both failing regression payloads, and mock_run_merkle_commitment_form_conformance.
/// Assert: valid run returns Ok with cases_verified > 100, failing regressions halt with exact MerkleFormConformanceError, and mock matches MerkleFormConformanceFn.
#[test]
fn run_merkle_commitment_form_conformance_verifies_all_forms_and_halts_on_regression_violation() {
    // Arrange
    let deps = build_merkle_form_conformance_deps(MerkleFormConformanceDepsOverrides);
    let params = build_merkle_form_conformance_params(MerkleFormConformanceParamsOverrides {
        proptest_cases: Some(2),
        seed: Some([0x77_u8; 32]),
    });
    let ok_payload =
        build_merkle_form_conformance_payload(MerkleFormConformancePayloadOverrides::default());
    let pub_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let wrong_form = MerkleRootForm::ClaimSet {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let failing_valid_payload =
        build_merkle_form_conformance_payload(MerkleFormConformancePayloadOverrides {
            regression_cases: Some(vec![build_merkle_form_conformance_regression_case(
                MerkleFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("bad_valid_regression")),
                    expect_valid: Some(true),
                    subject: Some(MerkleFormConformanceCaseSubject::Root {
                        accepted_form: wrong_form,
                        product: build_merkle_root_product(
                            MerkleRootProductConstructorParamsOverrides {
                                form: Some(pub_form),
                                view: None,
                            },
                        ),
                    }),
                },
            )]),
        });
    let failing_malformed_payload =
        build_merkle_form_conformance_payload(MerkleFormConformancePayloadOverrides {
            regression_cases: Some(vec![build_merkle_form_conformance_regression_case(
                MerkleFormConformanceRegressionCaseOverrides {
                    case_label: Some(String::from("unexpectedly_valid_malformed_regression")),
                    expect_valid: Some(false),
                    subject: Some(MerkleFormConformanceCaseSubject::Root {
                        accepted_form: pub_form,
                        product: build_merkle_root_product(
                            MerkleRootProductConstructorParamsOverrides {
                                form: Some(pub_form),
                                view: None,
                            },
                        ),
                    }),
                },
            )]),
        });
    let mock_fn: MerkleFormConformanceFn = mock_run_merkle_commitment_form_conformance;

    // Act
    let ok_outcome = run_merkle_commitment_form_conformance(&deps, params, ok_payload.clone());
    let err_valid = run_merkle_commitment_form_conformance(&deps, params, failing_valid_payload);
    let err_malformed =
        run_merkle_commitment_form_conformance(&deps, params, failing_malformed_payload);
    let mock_outcome = mock_fn(&deps, params, ok_payload);

    // Assert
    assert!(
        ok_outcome
            .expect("full form conformance succeeds")
            .cases_verified
            > 100
    );
    assert_eq!(
        err_valid,
        Err(build_merkle_form_conformance_error(
            MerkleFormConformanceErrorOverrides {
                check: Some(MerkleFormConformanceCheck::RootValidRoundTrip),
                detail: Some(String::from("bad_valid_regression")),
                decode_error: Some(Some(MerkleCommitmentError::FormDescriptorMismatch)),
            }
        ))
    );
    assert_eq!(
        err_malformed,
        Err(build_merkle_form_conformance_error(
            MerkleFormConformanceErrorOverrides {
                check: Some(MerkleFormConformanceCheck::RootMalformedRefusal),
                detail: Some(String::from("unexpectedly_valid_malformed_regression")),
                decode_error: Some(None),
            }
        ))
    );
    assert_eq!(MerkleFormConformanceCheck::ALL.len(), 12);
    assert_eq!(
        mock_outcome
            .expect("mock conformance succeeds")
            .cases_verified,
        1
    );
} // run_merkle_commitment_form_conformance_verifies_all_forms_and_halts_on_regression_violation
