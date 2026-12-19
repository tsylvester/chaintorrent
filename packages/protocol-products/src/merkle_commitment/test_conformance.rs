//! Unit and product-form conformance tests for [`MerkleCustodyChallengeProduct`], multi-sample `proptest` form
//! builders, shrinking malformed-encoding generators, and [`run_merkle_commitment_form_conformance`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, EndianBoundaryError};
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};

use super::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, DecodeMerkleCustodyChallengeParamsOverrides,
    DecodeMerkleRootParamsOverrides, DecodeMerkleVerifiedSliceParamsOverrides, MerkleCodecKind,
    MerkleCommitmentError, MerkleCustodyChallengeAuditPacketViewOverrides,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleCustodyChallengeRequestViewOverrides, MerkleCustodyChallengeView,
    MerkleFormSampleParamsOverrides, MerkleRootForm, MerkleVerifiedSliceForm,
    RelatedCustodyChallengeStrategyParamsOverrides, arb_malformed_merkle_root_product,
    arb_malformed_merkle_verified_slice_product, arb_merkle_root_product,
    arb_merkle_verified_slice_product, arb_mismatched_merkle_custody_challenge_pair,
    arb_related_merkle_custody_challenge_pair, build_decode_merkle_custody_challenge_params,
    build_decode_merkle_root_params, build_decode_merkle_verified_slice_params,
    build_merkle_custody_challenge_audit_packet_view, build_merkle_custody_challenge_product,
    build_merkle_custody_challenge_product_constructor_params,
    build_merkle_custody_challenge_request_view, build_merkle_form_sample_params,
    build_merkle_root_form_samples, build_related_custody_challenge_strategy_params,
};

/// Covers: SW-04@v3, CR-02@v4, BRANCH-CHALLENGE-PRODUCT-VALIDATION-REFUSAL@v2
/// Contract: MerkleCustodyChallengeProduct::try_new refuses phase/scheme mismatch, zero nonce, OOB leaf index, leaf-length mismatch, <8B path header, and path prefix/length errors.
/// Arrange: seven invalid Request and AuditPacket constructor fixtures targeting each distinct challenge refusal variant.
/// Act: invoke MerkleCustodyChallengeProduct::try_new on all seven fixtures.
/// Assert: exact errors match ViewDoesNotMatchForm, AllZeroChallengeNonce, ChallengeLeafIndexOutOfBounds, ChallengeLeafByteLengthMismatch, EndianBoundary, ChallengePathLengthPrefixMismatch, and ChallengePathByteLengthMismatch.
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

    let short_path = build_merkle_custody_challenge_product_constructor_params(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(audit_form),
            view: Some(MerkleCustodyChallengeView::AuditPacket(
                build_merkle_custody_challenge_audit_packet_view(
                    MerkleCustodyChallengeAuditPacketViewOverrides {
                        total_byte_length: Some(8_192),
                        challenged_leaf_index: Some(0),
                        merkle_path_bytes: Some(vec![0x44_u8; 3]),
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
    let r_short_path = MerkleCustodyChallengeProduct::try_new(short_path);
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
        r_short_path,
        Err(MerkleCommitmentError::EndianBoundary(
            EndianBoundaryError::WrongByteWidth {
                expected_bytes: 8,
                actual_bytes: 3,
            }
        ))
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

/// Covers: SW-04@v3, CR-02@v4, XA-01@v4, BRANCH-CHALLENGE-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-CHALLENGE-PRODUCT-DECODE-SUCCESS@v2, BRANCH-CHALLENGE-PRODUCT-DECODE-EMPTY-ENCODING, BRANCH-CHALLENGE-PRODUCT-DECODE-UNSUPPORTED-VERSION@v2, BRANCH-CHALLENGE-PRODUCT-DECODE-FORM-CODEC-OR-RELATION-REFUSAL@v2
/// Contract: MerkleCustodyChallengeProduct round-trips all 8 forms (including 5,256B 9-level audit packet and relational matching) and refuses form, empty, unsupported-version (including V2=2 and 3), codec, and relation mismatches.
/// Arrange: valid products for all 8 challenge forms, a 9-level 512-leaf Request+AuditPacket pair, a nonce-mismatched Request, and empty, unsupported-version (wire tags 2 and 3), and V1-prefixed truncated wrappers.
/// Act: round-trip all 8 forms, verify relational decode (matching and mismatched), verify expected_request on a Request form, and decode form-mismatched, empty, unsupported-version, and truncated wrappers.
/// Assert: all 8 forms round-trip form and view, 9-level packet totals 5,256B, matching relation succeeds, and refusals return CustodyChallengeRelationMismatch, FormDescriptorMismatch, EmptyCanonicalEncoding, UnsupportedEncodingVersion (2 and 3), and CanonicalCodec.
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
    let empty_wrapper = MerkleCustodyChallengeProduct {
        form: req_form,
        canonical_bytes: Vec::new(),
    };
    let bad_v2_version = MerkleCustodyChallengeProduct {
        form: req_form,
        canonical_bytes: vec![2_u8, 0xAA_u8],
    };
    let bad_version = MerkleCustodyChallengeProduct {
        form: req_form,
        canonical_bytes: vec![3_u8, 0xAA_u8],
    };
    let truncated = MerkleCustodyChallengeProduct {
        form: req_form,
        canonical_bytes: vec![1_u8, 0x00_u8],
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
    let empty_err = empty_wrapper.decode_receipt(build_decode_merkle_custody_challenge_params(
        None,
        DecodeMerkleCustodyChallengeParamsOverrides {
            accepted_form: Some(req_form),
        },
    ));
    let v2_ver_err = bad_v2_version.decode_receipt(build_decode_merkle_custody_challenge_params(
        None,
        DecodeMerkleCustodyChallengeParamsOverrides {
            accepted_form: Some(req_form),
        },
    ));
    let ver_err = bad_version.decode_receipt(build_decode_merkle_custody_challenge_params(
        None,
        DecodeMerkleCustodyChallengeParamsOverrides {
            accepted_form: Some(req_form),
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
        empty_err,
        Err(MerkleCommitmentError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        v2_ver_err,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 2_u8,
        })
    );
    assert_eq!(
        ver_err,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 3_u8,
        })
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

/// Covers: CR-02@v4, EC-02@v3, SW-04@v3, XA-01@v4, BRANCH-PROPTEST-VALID-FORM-BUILDERS@v3, BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS@v3
/// Contract: proptest valid form builders and sample emitters always pass decode_receipt while shrinking malformed and mismatched generators always fail decode_receipt.
/// Arrange: deterministic seeded TestRunner, MerkleRootForm::PlaintextPublic (EvmAbi), MerkleVerifiedSliceForm::PlaintextPublic (FieldFrame), 5-sample root batch, and RelatedCustodyChallengeStrategyParams.
/// Act: decode the 5-sample root batch and run seeded proptest cases over arb_merkle_root_product, arb_malformed_merkle_root_product, arb_merkle_verified_slice_product, arb_malformed_merkle_verified_slice_product, arb_related_merkle_custody_challenge_pair, and arb_mismatched_merkle_custody_challenge_pair.
/// Assert: all 5 batch samples, every valid sample, and every related pair pass decode_receipt, and every malformed sample and mismatched pair returns Err.
#[test]
fn proptest_valid_and_malformed_generators_satisfy_conformance_polarity() {
    // Arrange
    let seed = [0x51_u8; 32];
    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let slice_form = MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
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
    let valid_slice_run = make_runner().run(&arb_merkle_verified_slice_product(slice_form), |p| {
        p.decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(slice_form),
            },
        ))
        .map(|_| ())
        .map_err(|e| TestCaseError::fail(e.to_string()))
    });
    let malformed_slice_run = make_runner().run(
        &arb_malformed_merkle_verified_slice_product(slice_form),
        |p| match p.decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(slice_form),
            },
        )) {
            Err(_) => Ok(()),
            Ok(_) => Err(TestCaseError::fail("malformed slice unexpectedly decoded")),
        },
    );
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
    assert_eq!(valid_slice_run, Ok(()));
    assert_eq!(malformed_slice_run, Ok(()));
    assert_eq!(related_pair_run, Ok(()));
    assert_eq!(mismatched_pair_run, Ok(()));
} // proptest_valid_and_malformed_generators_satisfy_conformance_polarity
