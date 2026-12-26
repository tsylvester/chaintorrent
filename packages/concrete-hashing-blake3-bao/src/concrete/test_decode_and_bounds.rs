//! Receipt-decoding refusal and over-ceiling input bound refusal tests for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use hashing_port::declaration::{
    HashingBoundedField, HashingByteInputForm, HashingByteInputRole, HashingCustomizationMode,
    HashingDigestSourceInput, HashingDomainTag, HashingDomainTagConstructorParams, HashingInput,
    HashingOperationKind, HashingOutput, HashingSecurityTier, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
    HashingStagePlanParams, arb_malformed_hashing_byte_input_product,
    arb_malformed_hashing_single_use_input_product, build_hashing_single_use_input_product,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortParams, HashingPortPayload};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES;
use crate::error::{Blake3BaoError, Blake3BaoErrorKind};

use super::test::{
    assert_member_value_refusal, build_test_member, make_byte_input, test_idempotency_key,
};

fn uncustomized_tag() -> HashingDomainTag {
    HashingDomainTag::try_new(HashingDomainTagConstructorParams {
        customization_mode: HashingCustomizationMode::Uncustomized,
        tag_bytes: Vec::new(),
    })
    .expect("valid uncustomized tag")
}

/// Covers: CR-02@v2, BRANCH-INVOKE-DECODE-RECEIPT-REFUSAL@v2
/// Contract: corrupted boundary product encodings that pass accept_hashing_forms are refused at decode_receipt ahead of cryptographic work, preserving upstream HashingDeclarationError on Error::source and moving unconsumed SingleUseWrapper inputs intact.
/// Arrange: corrupted HashingByteInputProduct and corrupted HashingSingleUseInputProduct.
/// Act: invoke CommitMerkle and DigestBytes64 on the corrupted products.
/// Assert: both return ValueRefusal with Blake3BaoErrorKind::HashingDeclaration, non-None Error::source(), and intact single-use recovery.
#[test]
fn decode_receipt_refusals_preserve_upstream_source_and_recover_single_use() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x91_u8; 32]),
    );
    let corrupted_bytes = arb_malformed_hashing_byte_input_product(HashingByteInputForm {
        input_role: HashingByteInputRole::EncryptedPayload,
        max_payload_bytes: 64,
    })
    .new_tree(&mut runner)
    .expect("generates malformed byte input")
    .current();
    let valid_su = build_hashing_single_use_input_product(Default::default());
    let mut su_runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x92_u8; 32]),
    );
    let mut su_expected_runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x92_u8; 32]),
    );
    let corrupted_su = arb_malformed_hashing_single_use_input_product(valid_su.form())
        .new_tree(&mut su_runner)
        .expect("generates malformed single-use input")
        .current();
    let expected_su_wrapper = arb_malformed_hashing_single_use_input_product(valid_su.form())
        .new_tree(&mut su_expected_runner)
        .expect("generates matching expected single-use input")
        .current()
        .into_unconsumed_single_use_wrapper();
    let expected_su_form = expected_su_wrapper.form_descriptor();

    // Act
    let byte_decode_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: false,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: corrupted_bytes,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("corrupted byte input must fail decode_receipt");
    let su_decode_err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier: HashingSecurityTier::Classical128,
                    domain_tag: uncustomized_tag(),
                    secret_output_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: 64,
                    }),
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::SingleUseMaterial(corrupted_su),
                }),
            },
        )
        .expect_err("corrupted single-use header must fail decode_receipt");

    // Assert
    let byte_kind = {
        let byte_member = byte_decode_err
            .downcast_member_source::<Blake3BaoError>()
            .expect("downcasts to Blake3BaoError");
        assert!(matches!(
            byte_member.kind(),
            Blake3BaoErrorKind::HashingDeclaration(_)
        ));
        assert!(byte_member.source().is_some());
        byte_member.kind().clone()
    };
    assert!(
        assert_member_value_refusal(
            byte_decode_err,
            HashingOperationKind::CommitMerkle,
            byte_kind,
            Vec::new(),
        )
        .is_empty()
    );

    let su_kind = {
        let su_member = su_decode_err
            .downcast_member_source::<Blake3BaoError>()
            .expect("downcasts to Blake3BaoError");
        assert!(matches!(
            su_member.kind(),
            Blake3BaoErrorKind::HashingDeclaration(_)
        ));
        assert!(su_member.source().is_some());
        su_member.kind().clone()
    };
    let recovered_su = assert_member_value_refusal(
        su_decode_err,
        HashingOperationKind::DigestBytes64,
        su_kind,
        vec![expected_su_wrapper],
    );
    assert_eq!(recovered_su.len(), 1);
    assert_eq!(recovered_su[0].form_descriptor(), expected_su_form);
} // decode_receipt_refusals_preserve_upstream_source_and_recover_single_use

/// Covers: CR-02@v2, BRANCH-INVOKE-RECEIPT-ACCEPTANCE-MEMBER-REFUSAL@v2
/// Contract: over-ceiling input FormBoundOutOfRange maps to Blake3BaoErrorKind::InputCeilingExceeded.
/// Arrange: Blake3Bao HashingCallMember and ExtractVerifiedSlice with max_slice_bytes above BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES.
/// Act: invoke ExtractVerifiedSlice with over-ceiling max_slice_bytes.
/// Assert: returns ValueRefusal downcasting to Blake3BaoErrorKind::InputCeilingExceeded for SliceMaxBytes.
#[test]
fn over_ceiling_stage_slice_bound_maps_to_input_ceiling_exceeded() {
    // Arrange
    let member = build_test_member();
    let key = test_idempotency_key();
    let obj = make_byte_input(
        HashingByteInputRole::EncryptedPayload,
        16,
        b"hello".to_vec(),
    );
    let commit = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::CommitMerkle {
                    target_root_form: MerkleRootForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    },
                    emit_outboard: true,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                    payload_bytes: obj.clone(),
                    verification_secret: None,
                }),
            },
        )
        .expect("commit succeeds");
    let HashingOutput::CommitMerkle {
        outboard: Some(outboard),
        ..
    } = commit
    else {
        panic!("expected outboard");
    };
    let slice_range =
        HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form: HashingSliceRangeForm {
                max_slice_bytes: 16,
            },
            view: HashingSliceRangeView {
                slice_start: 0,
                slice_byte_length: 5,
            },
        })
        .expect("valid slice range");
    let over_ceiling_u32 =
        u32::try_from(BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES).expect("fits u32") + 1;

    // Act
    let err = member
        .port
        .invoke(
            HashingPortParams {
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: over_ceiling_u32,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: obj,
                    outboard,
                    slice_range,
                    verification_secret: None,
                }),
            },
        )
        .expect_err("over-ceiling max_slice_bytes must be refused");

    // Assert
    assert!(
        assert_member_value_refusal(
            err,
            HashingOperationKind::ExtractVerifiedSlice,
            Blake3BaoErrorKind::InputCeilingExceeded {
                field: HashingBoundedField::SliceMaxBytes,
                ceiling_bytes: BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES,
                actual_bytes: BLAKE3_BAO_MAX_VERIFIED_SLICE_BYTES + 1,
            },
            Vec::new(),
        )
        .is_empty()
    );
} // over_ceiling_stage_slice_bound_maps_to_input_ceiling_exceeded
