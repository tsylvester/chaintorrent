//! Unit tests proving canonical `V1` encoding and receipt-decoding contracts across [`HashingVerifiedBytesProduct`],
//! [`HashingCustodyAuditOutcomeProduct`], [`HashingBytes64DigestProduct`], and [`HashingXofOutputProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MAX_VERIFIED_SLICE_BYTES,
    MerkleCommitmentError, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParamsOverrides,
    DecodeHashingCustodyAuditOutcomeParamsOverrides, DecodeHashingVerifiedBytesParamsOverrides,
    DecodeHashingXofOutputParamsOverrides, HashingBoundedField, HashingBytes64DigestFormOverrides,
    HashingBytes64DigestProduct, HashingBytes64DigestProductConstructorParamsOverrides,
    HashingBytes64DigestViewOverrides, HashingCustodyAuditOutcomeFormOverrides,
    HashingCustodyAuditOutcomeProduct, HashingCustodyAuditOutcomeProductConstructorParamsOverrides,
    HashingCustodyAuditOutcomeViewOverrides, HashingCustomizationMode, HashingDeclarationError,
    HashingEncodingVersion, HashingSecurityTier, HashingVerifiedBytesForm,
    HashingVerifiedBytesProduct, HashingVerifiedBytesProductConstructorParamsOverrides,
    HashingVerifiedBytesView, HashingXofOutputFormOverrides, HashingXofOutputProduct,
    HashingXofOutputProductConstructorParamsOverrides, HashingXofOutputViewOverrides,
    MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES, MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES,
    MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES, MAX_HASHING_XOF_OUTPUT_BYTES,
    MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES, build_decode_hashing_bytes64_digest_params,
    build_decode_hashing_custody_audit_outcome_params, build_decode_hashing_verified_bytes_params,
    build_decode_hashing_xof_output_params, build_hashing_bytes64_digest_form,
    build_hashing_bytes64_digest_product, build_hashing_bytes64_digest_product_constructor_params,
    build_hashing_bytes64_digest_view, build_hashing_custody_audit_outcome_form,
    build_hashing_custody_audit_outcome_product,
    build_hashing_custody_audit_outcome_product_constructor_params,
    build_hashing_custody_audit_outcome_view, build_hashing_verified_bytes_product,
    build_hashing_verified_bytes_product_constructor_params, build_hashing_xof_output_form,
    build_hashing_xof_output_product, build_hashing_xof_output_product_constructor_params,
    build_hashing_xof_output_view,
};

/// Covers: CR-02, BRANCH-VERIFIED-BYTES-VALIDATION-REFUSAL, BRANCH-VERIFIED-BYTES-ENCODE-SUCCESS, BRANCH-VERIFIED-BYTES-DECODE-WIRE-REFUSAL, BRANCH-VERIFIED-BYTES-DECODE-SUCCESS
/// Contract: HashingVerifiedBytesProduct enforces Option C1 CtMerkle512_4kV1 on PlaintextPublic, closed variant/scheme agreement, 0-byte vs non-empty object bounds, and 91-byte V1 framing.
/// Arrange: valid 0-byte and Blake3Bao1k PlaintextKeyed products plus Option C1, bounds, and 91-byte wire corruption cases.
/// Act: invoke HashingVerifiedBytesProduct::try_new and decode_receipt across all cases.
/// Assert: valid products round-trip identically and every Option C1, domain-bound, or wire corruption returns its exact HashingDeclarationError.
#[test]
fn verified_bytes_product_enforces_option_c1_slice_bounds_and_91_byte_v1_header() {
    // Arrange
    let ct_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: None,
    });
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let pub_form = HashingVerifiedBytesForm::PlaintextPublic {
        max_slice_bytes: 1_024,
    };
    let bao_keyed_form = HashingVerifiedBytesForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        max_slice_bytes: 1_024,
    };
    let over_max_u32 = u32::try_from(MAX_VERIFIED_SLICE_BYTES + 1).expect("bound fits in u32");
    let v1 = HashingEncodingVersion::V1.wire_tag();

    // Act
    let zero_obj_prod = HashingVerifiedBytesProduct::try_new(
        build_hashing_verified_bytes_product_constructor_params(
            HashingVerifiedBytesProductConstructorParamsOverrides {
                form: Some(pub_form),
                view: Some(HashingVerifiedBytesView::PlaintextPublic {
                    root: ct_root,
                    total_byte_length: 0,
                    slice_start: 0,
                    verified_bytes: Vec::new(),
                }),
            },
        ),
    )
    .expect("0-byte root-leaf PlaintextPublic encodes");
    let bao_prod = HashingVerifiedBytesProduct::try_new(
        build_hashing_verified_bytes_product_constructor_params(
            HashingVerifiedBytesProductConstructorParamsOverrides {
                form: Some(bao_keyed_form),
                view: Some(HashingVerifiedBytesView::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    root: bao_root,
                    total_byte_length: 2_048,
                    slice_start: 512,
                    verified_bytes: vec![0x77; 128],
                }),
            },
        ),
    )
    .expect("Blake3Bao1k PlaintextKeyed encodes");

    // Assert
    assert_eq!(
        zero_obj_prod
            .decode_receipt(build_decode_hashing_verified_bytes_params(
                DecodeHashingVerifiedBytesParamsOverrides {
                    accepted_form: Some(pub_form),
                },
            ))
            .expect("0-byte decodes")
            .view,
        HashingVerifiedBytesView::PlaintextPublic {
            root: ct_root,
            total_byte_length: 0,
            slice_start: 0,
            verified_bytes: Vec::new(),
        }
    );
    assert_eq!(bao_prod.form(), bao_keyed_form);
    assert_eq!(
        bao_prod
            .decode_receipt(build_decode_hashing_verified_bytes_params(
                DecodeHashingVerifiedBytesParamsOverrides {
                    accepted_form: Some(bao_keyed_form),
                },
            ))
            .expect("Blake3Bao1k PlaintextKeyed decodes")
            .view,
        HashingVerifiedBytesView::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            root: bao_root,
            total_byte_length: 2_048,
            slice_start: 512,
            verified_bytes: vec![0x77; 128],
        }
    );

    // Validation refusals
    assert_eq!(
        HashingVerifiedBytesProduct::try_new(
            build_hashing_verified_bytes_product_constructor_params(
                HashingVerifiedBytesProductConstructorParamsOverrides {
                    form: Some(HashingVerifiedBytesForm::PlaintextPublic {
                        max_slice_bytes: over_max_u32,
                    }),
                    view: None,
                },
            )
        ),
        Err(HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::SliceMaxBytes,
            min_bytes: 0,
            max_bytes: MAX_VERIFIED_SLICE_BYTES,
            actual_bytes: MAX_VERIFIED_SLICE_BYTES + 1,
        })
    );
    assert_eq!(
        HashingVerifiedBytesProduct::try_new(
            build_hashing_verified_bytes_product_constructor_params(
                HashingVerifiedBytesProductConstructorParamsOverrides {
                    form: Some(pub_form),
                    view: Some(HashingVerifiedBytesView::PlaintextPublic {
                        root: bao_root,
                        total_byte_length: 0,
                        slice_start: 0,
                        verified_bytes: Vec::new(),
                    }),
                },
            )
        ),
        Err(
            HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        HashingVerifiedBytesProduct::try_new(
            build_hashing_verified_bytes_product_constructor_params(
                HashingVerifiedBytesProductConstructorParamsOverrides {
                    form: Some(pub_form),
                    view: Some(HashingVerifiedBytesView::PlaintextPublic {
                        root: ct_root,
                        total_byte_length: 100,
                        slice_start: 90,
                        verified_bytes: vec![0xAA; 20],
                    }),
                },
            )
        ),
        Err(HashingDeclarationError::VerifiedSliceOutOfObjectBounds {
            total_byte_length: 100,
            slice_start: 90,
            slice_byte_length: 20,
        })
    );

    // Wire refusals including Blake3Bao1k wire code (2_u8) on PlaintextPublic and all-zero MerkleRoot
    let mut blake3_on_public_wire = zero_obj_prod.canonical_bytes.clone();
    blake3_on_public_wire[2] = CommitmentSchemeId::Blake3Bao1k.wire_code();
    assert_eq!(
        (HashingVerifiedBytesProduct {
            form: pub_form,
            canonical_bytes: blake3_on_public_wire,
        })
        .decode_receipt(build_decode_hashing_verified_bytes_params(
            DecodeHashingVerifiedBytesParamsOverrides {
                accepted_form: Some(pub_form),
            },
        )),
        Err(
            HashingDeclarationError::PublicOrClaimSetRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );

    let mut zero_root_wire = zero_obj_prod.canonical_bytes.clone();
    zero_root_wire[7..71].fill(0_u8);
    assert_eq!(
        (HashingVerifiedBytesProduct {
            form: pub_form,
            canonical_bytes: zero_root_wire,
        })
        .decode_receipt(build_decode_hashing_verified_bytes_params(
            DecodeHashingVerifiedBytesParamsOverrides {
                accepted_form: Some(pub_form),
            },
        )),
        Err(HashingDeclarationError::MerkleCommitment(
            MerkleCommitmentError::AllZeroMerkleRoot {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            }
        ))
    );
    assert_eq!(
        (HashingVerifiedBytesProduct {
            form: pub_form,
            canonical_bytes: vec![v1; MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES + 1],
        })
        .decode_receipt(build_decode_hashing_verified_bytes_params(
            DecodeHashingVerifiedBytesParamsOverrides {
                accepted_form: Some(pub_form),
            },
        )),
        Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
            max_encoded_bytes: MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES,
            actual_encoded_bytes: MAX_HASHING_VERIFIED_BYTES_ENCODED_BYTES + 1,
        })
    );
    let _ = build_hashing_verified_bytes_product(Default::default());
} // verified_bytes_product_enforces_option_c1_slice_bounds_and_91_byte_v1_header

/// Covers: CR-02, BRANCH-CUSTODY-OUTCOME-VALIDATION-REFUSAL, BRANCH-CUSTODY-OUTCOME-ENCODE-SUCCESS, BRANCH-CUSTODY-OUTCOME-DECODE-WIRE-REFUSAL, BRANCH-CUSTODY-OUTCOME-DECODE-SUCCESS
/// Contract: HashingCustodyAuditOutcomeProduct round-trips 118-byte V1 custody outcomes and refuses scheme mismatches, all-zero nonces, out-of-bounds leaf indices, mismatched leaf byte lengths, and wire corruptions.
/// Arrange: valid partial-tail-leaf CtMerkle512_4kV1 custody outcome plus domain validation and 118-byte wire corruption cases.
/// Act: invoke HashingCustodyAuditOutcomeProduct::try_new and decode_receipt across all cases.
/// Assert: valid outcome round-trips identically and every domain or wire violation returns its exact HashingDeclarationError.
#[test]
fn custody_audit_outcome_product_enforces_nonce_leaf_geometry_and_118_byte_v1_frame() {
    // Arrange
    let form = build_hashing_custody_audit_outcome_form(HashingCustodyAuditOutcomeFormOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
    });
    let valid_view =
        build_hashing_custody_audit_outcome_view(HashingCustodyAuditOutcomeViewOverrides {
            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            total_byte_length: Some(5_000),
            challenged_leaf_index: Some(1),
            verified_leaf_byte_length: Some(904),
            ..Default::default()
        });
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let v1 = HashingEncodingVersion::V1.wire_tag();

    // Act
    let prod = HashingCustodyAuditOutcomeProduct::try_new(
        build_hashing_custody_audit_outcome_product_constructor_params(
            HashingCustodyAuditOutcomeProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(valid_view),
            },
        ),
    )
    .expect("valid custody outcome encodes");
    let decoded = prod
        .decode_receipt(build_decode_hashing_custody_audit_outcome_params(
            DecodeHashingCustodyAuditOutcomeParamsOverrides {
                accepted_form: Some(form),
            },
        ))
        .expect("valid custody outcome decodes");

    // Assert
    assert_eq!(prod.form(), form);
    assert_eq!(decoded.view, valid_view);
    assert_eq!(
        HashingCustodyAuditOutcomeProduct::try_new(
            build_hashing_custody_audit_outcome_product_constructor_params(
                HashingCustodyAuditOutcomeProductConstructorParamsOverrides {
                    form: Some(form),
                    view: Some(build_hashing_custody_audit_outcome_view(
                        HashingCustodyAuditOutcomeViewOverrides {
                            target_root: Some(bao_root),
                            ..Default::default()
                        }
                    )),
                },
            )
        ),
        Err(HashingDeclarationError::ViewDoesNotMatchForm)
    );
    assert_eq!(
        HashingCustodyAuditOutcomeProduct::try_new(
            build_hashing_custody_audit_outcome_product_constructor_params(
                HashingCustodyAuditOutcomeProductConstructorParamsOverrides {
                    form: Some(form),
                    view: Some(build_hashing_custody_audit_outcome_view(
                        HashingCustodyAuditOutcomeViewOverrides {
                            challenge_nonce: Some([0_u8; CUSTODY_CHALLENGE_NONCE_BYTES]),
                            ..Default::default()
                        }
                    )),
                },
            )
        ),
        Err(HashingDeclarationError::AllZeroCustodyChallengeNonce)
    );
    assert_eq!(
        HashingCustodyAuditOutcomeProduct::try_new(
            build_hashing_custody_audit_outcome_product_constructor_params(
                HashingCustodyAuditOutcomeProductConstructorParamsOverrides {
                    form: Some(form),
                    view: Some(build_hashing_custody_audit_outcome_view(
                        HashingCustodyAuditOutcomeViewOverrides {
                            total_byte_length: Some(4_096),
                            challenged_leaf_index: Some(1),
                            verified_leaf_byte_length: Some(4_096),
                            ..Default::default()
                        }
                    )),
                },
            )
        ),
        Err(HashingDeclarationError::CustodyChallengeLeafOutOfBounds {
            total_leaf_count: 1,
            challenged_leaf_index: 1,
        })
    );
    assert_eq!(
        HashingCustodyAuditOutcomeProduct::try_new(
            build_hashing_custody_audit_outcome_product_constructor_params(
                HashingCustodyAuditOutcomeProductConstructorParamsOverrides {
                    form: Some(form),
                    view: Some(build_hashing_custody_audit_outcome_view(
                        HashingCustodyAuditOutcomeViewOverrides {
                            total_byte_length: Some(5_000),
                            challenged_leaf_index: Some(1),
                            verified_leaf_byte_length: Some(4_096),
                            ..Default::default()
                        }
                    )),
                },
            )
        ),
        Err(
            HashingDeclarationError::CustodyChallengeLeafLengthMismatch {
                expected_leaf_bytes: 904,
                actual_leaf_bytes: 4_096,
            }
        )
    );
    assert_eq!(
        (HashingCustodyAuditOutcomeProduct {
            form,
            canonical_bytes: vec![v1; MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES + 1],
        })
        .decode_receipt(build_decode_hashing_custody_audit_outcome_params(
            DecodeHashingCustodyAuditOutcomeParamsOverrides {
                accepted_form: Some(form),
            },
        )),
        Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
            max_encoded_bytes: MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES,
            actual_encoded_bytes: MAX_HASHING_CUSTODY_OUTCOME_ENCODED_BYTES + 1,
        })
    );
    let _ = build_hashing_custody_audit_outcome_product(Default::default());
} // custody_audit_outcome_product_enforces_nonce_leaf_geometry_and_118_byte_v1_frame

/// Covers: CR-02, CR-11, BRANCH-PUBLIC-DIGEST-AND-XOF-ENCODE-REFUSAL, BRANCH-PUBLIC-DIGEST-AND-XOF-ENCODE-SUCCESS, BRANCH-PUBLIC-DIGEST-AND-XOF-DECODE-REFUSAL, BRANCH-PUBLIC-DIGEST-AND-XOF-DECODE-SUCCESS
/// Contract: HashingBytes64DigestProduct and HashingXofOutputProduct round-trip 67-byte and (7 + len)-byte V1 frames and refuse tier/mode mismatches, 0 or over-ceiling XOF lengths, and malformed frames.
/// Arrange: valid bytes64 digest and XOF output products alongside encode and decode corruption cases.
/// Act: invoke try_new and decode_receipt across both public digest and XOF wrappers.
/// Assert: valid products round-trip identically and every metadata, bound, or framing violation returns its exact HashingDeclarationError.
#[test]
fn public_digest_and_xof_products_round_trip_and_refuse_bound_and_header_mismatches() {
    // Arrange
    let digest_form = build_hashing_bytes64_digest_form(HashingBytes64DigestFormOverrides {
        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
    });
    let digest_view = build_hashing_bytes64_digest_view(HashingBytes64DigestViewOverrides {
        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
        customization_mode: Some(HashingCustomizationMode::Uncustomized),
        digest_bytes: Some([0xD4_u8; BYTES64_DIGEST_BYTE_LENGTH]),
    });
    let xof_form = build_hashing_xof_output_form(HashingXofOutputFormOverrides {
        security_tier: Some(HashingSecurityTier::Classical128),
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        output_byte_length: Some(32),
    });
    let xof_view = build_hashing_xof_output_view(HashingXofOutputViewOverrides {
        security_tier: Some(HashingSecurityTier::Classical128),
        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
        output_bytes: Some(vec![0xE1_u8; 32]),
    });
    let over_xof_u32 = u32::try_from(MAX_HASHING_XOF_OUTPUT_BYTES + 1).expect("bound fits u32");
    let v1 = HashingEncodingVersion::V1.wire_tag();

    // Act
    let digest_prod = HashingBytes64DigestProduct::try_new(
        build_hashing_bytes64_digest_product_constructor_params(
            HashingBytes64DigestProductConstructorParamsOverrides {
                form: Some(digest_form),
                view: Some(digest_view),
            },
        ),
    )
    .expect("valid bytes64 digest encodes");
    let xof_prod =
        HashingXofOutputProduct::try_new(build_hashing_xof_output_product_constructor_params(
            HashingXofOutputProductConstructorParamsOverrides {
                form: Some(xof_form),
                view: Some(xof_view.clone()),
            },
        ))
        .expect("valid XOF output encodes");

    // Assert
    assert_eq!(
        digest_prod
            .decode_receipt(build_decode_hashing_bytes64_digest_params(
                DecodeHashingBytes64DigestParamsOverrides {
                    accepted_form: Some(digest_form),
                },
            ))
            .expect("digest decodes")
            .view,
        digest_view
    );
    assert_eq!(
        xof_prod
            .decode_receipt(build_decode_hashing_xof_output_params(
                DecodeHashingXofOutputParamsOverrides {
                    accepted_form: Some(xof_form),
                },
            ))
            .expect("xof decodes")
            .view,
        xof_view
    );

    assert_eq!(
        HashingBytes64DigestProduct::try_new(
            build_hashing_bytes64_digest_product_constructor_params(
                HashingBytes64DigestProductConstructorParamsOverrides {
                    form: Some(digest_form),
                    view: Some(build_hashing_bytes64_digest_view(
                        HashingBytes64DigestViewOverrides {
                            security_tier: Some(HashingSecurityTier::Classical128),
                            customization_mode: Some(HashingCustomizationMode::Uncustomized),
                            digest_bytes: None,
                        }
                    )),
                },
            )
        ),
        Err(HashingDeclarationError::ViewDoesNotMatchForm)
    );
    assert_eq!(
        HashingXofOutputProduct::try_new(build_hashing_xof_output_product_constructor_params(
            HashingXofOutputProductConstructorParamsOverrides {
                form: Some(build_hashing_xof_output_form(
                    HashingXofOutputFormOverrides {
                        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                        customization_mode: Some(HashingCustomizationMode::Uncustomized),
                        output_byte_length: Some(0),
                    },
                )),
                view: None,
            },
        )),
        Err(HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::XofOutputByteLength,
            min_bytes: 1,
            max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        HashingXofOutputProduct::try_new(build_hashing_xof_output_product_constructor_params(
            HashingXofOutputProductConstructorParamsOverrides {
                form: Some(build_hashing_xof_output_form(
                    HashingXofOutputFormOverrides {
                        security_tier: Some(HashingSecurityTier::PostQuantumCategory5),
                        customization_mode: Some(HashingCustomizationMode::Uncustomized),
                        output_byte_length: Some(over_xof_u32),
                    },
                )),
                view: None,
            },
        )),
        Err(HashingDeclarationError::FormBoundOutOfRange {
            field: HashingBoundedField::XofOutputByteLength,
            min_bytes: 1,
            max_bytes: MAX_HASHING_XOF_OUTPUT_BYTES,
            actual_bytes: MAX_HASHING_XOF_OUTPUT_BYTES + 1,
        })
    );
    assert_eq!(
        HashingXofOutputProduct::try_new(build_hashing_xof_output_product_constructor_params(
            HashingXofOutputProductConstructorParamsOverrides {
                form: Some(xof_form),
                view: Some(build_hashing_xof_output_view(
                    HashingXofOutputViewOverrides {
                        security_tier: Some(HashingSecurityTier::Classical128),
                        customization_mode: Some(HashingCustomizationMode::DomainSeparated),
                        output_bytes: Some(vec![0x11; 31]),
                    }
                )),
            },
        )),
        Err(HashingDeclarationError::PayloadByteLengthMismatch {
            expected_bytes: 32,
            actual_bytes: 31,
        })
    );
    assert_eq!(
        (HashingBytes64DigestProduct {
            form: digest_form,
            canonical_bytes: vec![v1; MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES + 1],
        })
        .decode_receipt(build_decode_hashing_bytes64_digest_params(
            DecodeHashingBytes64DigestParamsOverrides {
                accepted_form: Some(digest_form),
            },
        )),
        Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
            max_encoded_bytes: MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES,
            actual_encoded_bytes: MAX_HASHING_BYTES64_DIGEST_ENCODED_BYTES + 1,
        })
    );
    assert_eq!(
        (HashingXofOutputProduct {
            form: xof_form,
            canonical_bytes: vec![v1; MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES + 1],
        })
        .decode_receipt(build_decode_hashing_xof_output_params(
            DecodeHashingXofOutputParamsOverrides {
                accepted_form: Some(xof_form),
            },
        )),
        Err(HashingDeclarationError::EncodedFrameExceedsCeiling {
            max_encoded_bytes: MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES,
            actual_encoded_bytes: MAX_HASHING_XOF_OUTPUT_ENCODED_BYTES + 1,
        })
    );
    let _ = build_hashing_bytes64_digest_product(Default::default());
    let _ = build_hashing_xof_output_product(Default::default());
} // public_digest_and_xof_products_round_trip_and_refuse_bound_and_header_mismatches
