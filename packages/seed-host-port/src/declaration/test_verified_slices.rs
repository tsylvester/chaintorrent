//! Unit tests for `@v2` non-leaf-aligned [`protocol_products::merkle_commitment::MerkleVerifiedSliceProduct`] admission, malformed slice receipt refusal with single-use ticket recovery, and boundary-leaf witness `KMAC256` input fingerprinting.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleVerifiedSliceParamsOverrides, MerkleCodecKind,
    MerkleCommitmentError, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    arb_malformed_merkle_verified_slice_product, build_decode_merkle_verified_slice_params,
    build_merkle_verified_slice_product, build_merkle_verified_slice_view,
};

use super::{
    SeedHostDeclarationError, SeedHostFingerprintParamsOverrides, SeedHostInput,
    SeedHostInputConstructorParamsOverrides, SeedHostMoveRecoveryErrorOverrides,
    SeedHostObjectRole, SeedHostOperationPayload, SeedHostPinCustodyRequest,
    SeedHostPinCustodyRequestConstructorParamsOverrides, SeedHostPinCustodyRequestOverrides,
    SeedHostSingleUseTicketOverrides, build_seed_host_fingerprint_params,
    build_seed_host_input_constructor_params, build_seed_host_move_recovery_error,
    build_seed_host_pin_custody_request, build_seed_host_pin_custody_request_constructor_params,
    build_seed_host_single_use_ticket,
};

/// Covers: SW-03@v2, SW-04@v2, BRANCH-PIN-OR-UPDATE-REQUEST-REFUSED-WITH-TICKET-RECOVERY@v2, BRANCH-PIN-AND-UPDATE-REQUESTS-VALID@v2
/// Contract: SeedHostPinCustodyRequest::try_new admits non-leaf-aligned MerkleVerifiedSliceProduct inputs carrying exact leading_leaf_prefix_bytes and trailing_leaf_suffix_bytes without an outboard, and refuses malformed MerkleVerifiedSliceProduct receipts while recovering any handed SeedHostSingleUseTicket intact.
/// Arrange: a valid non-leaf-aligned Ciphertext MerkleVerifiedSliceProduct (total_byte_length 131072, slice_start 1000, 5000-byte slice, 1000-byte leading prefix, 2192-byte trailing suffix) with outboard None, and a seeded malformed Ciphertext MerkleVerifiedSliceProduct paired with a handed SeedHostSingleUseTicket.
/// Act: invoke SeedHostPinCustodyRequest::try_new on both the valid non-leaf-aligned slice request and the malformed slice request, and extract the unconsumed ticket from the refusal.
/// Assert: the valid request succeeds with Ciphertext role, None outboard, and one verified slice; the malformed slice request equals the expected SeedHostMoveRecoveryError, exposes both SeedHostDeclarationError and nested MerkleCommitmentError via Error::source downcasting, and recovers the handed SeedHostSingleUseTicket intact.
#[test]
fn pin_custody_admits_non_leaf_aligned_verified_slices_and_recovers_ticket_on_malformed_slice() {
    // Arrange
    let slice_form = MerkleVerifiedSliceForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let valid_non_aligned_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(slice_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    disclosure_mode: Some(None),
                    total_byte_length: Some(131_072),
                    slice_start: Some(1_000),
                    slice_bytes: Some(vec![0xA5_u8; 5_000]),
                    leading_leaf_prefix_bytes: Some(vec![0x11_u8; 1_000]),
                    trailing_leaf_suffix_bytes: Some(vec![0x22_u8; 2_192]),
                    ..MerkleVerifiedSliceViewOverrides::default()
                },
            )),
        });
    let valid_pin_params = build_seed_host_pin_custody_request_constructor_params(
        SeedHostPinCustodyRequestConstructorParamsOverrides {
            outboard: Some(None),
            verified_slices: Some(vec![valid_non_aligned_slice]),
            ..SeedHostPinCustodyRequestConstructorParamsOverrides::default()
        },
    );

    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5D_u8; 32]),
    );
    let malformed_slice = arb_malformed_merkle_verified_slice_product(slice_form)
        .new_tree(&mut runner)
        .expect("malformed MerkleVerifiedSliceProduct value tree")
        .current();
    let expected_merkle_err = malformed_slice
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(malformed_slice.form()),
            },
        ))
        .expect_err("malformed MerkleVerifiedSliceProduct refuses receipt decode");
    let expected_reason = SeedHostDeclarationError::MerkleCommitment(expected_merkle_err.clone());
    let expected_move_err =
        build_seed_host_move_recovery_error(SeedHostMoveRecoveryErrorOverrides {
            reason: Some(expected_reason.clone()),
            unconsumed_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        });
    let expected_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());
    let malformed_pin_params = build_seed_host_pin_custody_request_constructor_params(
        SeedHostPinCustodyRequestConstructorParamsOverrides {
            outboard: Some(None),
            verified_slices: Some(vec![malformed_slice]),
            single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..SeedHostPinCustodyRequestConstructorParamsOverrides::default()
        },
    );

    // Act
    let admitted = SeedHostPinCustodyRequest::try_new(valid_pin_params)
        .expect("non-leaf-aligned verified slice PinCustody must be admitted");
    let refusal = SeedHostPinCustodyRequest::try_new(malformed_pin_params)
        .expect_err("malformed verified slice PinCustody must refuse and recover ticket");

    // Assert
    assert_eq!(admitted.object_role(), SeedHostObjectRole::Ciphertext);
    assert!(admitted.outboard().is_none());
    assert_eq!(admitted.verified_slices().len(), 1);
    assert_eq!(refusal, expected_move_err);
    assert_eq!(
        refusal
            .source()
            .and_then(|src| src.downcast_ref::<SeedHostDeclarationError>()),
        Some(&expected_reason)
    );
    assert_eq!(
        refusal
            .source()
            .and_then(Error::source)
            .and_then(|src| src.downcast_ref::<MerkleCommitmentError>()),
        Some(&expected_merkle_err)
    );
    assert_eq!(refusal.into_unconsumed_ticket(), Some(expected_ticket));
} // pin_custody_admits_non_leaf_aligned_verified_slices_and_recovers_ticket_on_malformed_slice

/// Covers: SW-03@v2, SW-04@v2, BRANCH-INPUT-FINGERPRINT-SUCCESS@v2
/// Contract: SeedHostInput::compute_input_fingerprint deterministically binds chunk-reduced leading_leaf_prefix_bytes and trailing_leaf_suffix_bytes of carried MerkleVerifiedSliceProduct entries so altering either boundary-leaf witness produces a distinct InputFingerprint.
/// Arrange: three valid slice-only PinCustody SeedHostInput values differing solely in leading_leaf_prefix_bytes (0x11 vs 0x12) or trailing_leaf_suffix_bytes (0x22 vs 0x23), paired with a shared stage key and secret wrapper.
/// Act: compute_input_fingerprint twice on the base input and once each on the altered-prefix and altered-suffix inputs.
/// Assert: the base input projects verified_slice_form with no outboard_form, repeated base fingerprints match, and both the altered-prefix and altered-suffix fingerprints diverge from the base fingerprint and from each other.
#[test]
fn input_fingerprint_binds_verified_slice_leading_prefix_and_trailing_suffix_witnesses() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let fp_params = build_seed_host_fingerprint_params(
        &stage_key,
        &secret,
        SeedHostFingerprintParamsOverrides::default(),
    );
    let slice_form = MerkleVerifiedSliceForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let base_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(slice_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    disclosure_mode: Some(None),
                    total_byte_length: Some(131_072),
                    slice_start: Some(1_000),
                    slice_bytes: Some(vec![0xA5_u8; 5_000]),
                    leading_leaf_prefix_bytes: Some(vec![0x11_u8; 1_000]),
                    trailing_leaf_suffix_bytes: Some(vec![0x22_u8; 2_192]),
                    ..MerkleVerifiedSliceViewOverrides::default()
                },
            )),
        });
    let alt_prefix_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(slice_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    disclosure_mode: Some(None),
                    total_byte_length: Some(131_072),
                    slice_start: Some(1_000),
                    slice_bytes: Some(vec![0xA5_u8; 5_000]),
                    leading_leaf_prefix_bytes: Some(vec![0x12_u8; 1_000]),
                    trailing_leaf_suffix_bytes: Some(vec![0x22_u8; 2_192]),
                    ..MerkleVerifiedSliceViewOverrides::default()
                },
            )),
        });
    let alt_suffix_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(slice_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    disclosure_mode: Some(None),
                    total_byte_length: Some(131_072),
                    slice_start: Some(1_000),
                    slice_bytes: Some(vec![0xA5_u8; 5_000]),
                    leading_leaf_prefix_bytes: Some(vec![0x11_u8; 1_000]),
                    trailing_leaf_suffix_bytes: Some(vec![0x23_u8; 2_192]),
                    ..MerkleVerifiedSliceViewOverrides::default()
                },
            )),
        });
    let base_input = SeedHostInput::try_new(build_seed_host_input_constructor_params(
        SeedHostInputConstructorParamsOverrides {
            payload: Some(SeedHostOperationPayload::PinCustody(
                build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                    outboard: Some(None),
                    verified_slices: Some(vec![base_slice]),
                    ..SeedHostPinCustodyRequestOverrides::default()
                }),
            )),
        },
    ))
    .expect("base slice-only PinCustody input succeeds");
    let alt_prefix_input = SeedHostInput::try_new(build_seed_host_input_constructor_params(
        SeedHostInputConstructorParamsOverrides {
            payload: Some(SeedHostOperationPayload::PinCustody(
                build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                    outboard: Some(None),
                    verified_slices: Some(vec![alt_prefix_slice]),
                    ..SeedHostPinCustodyRequestOverrides::default()
                }),
            )),
        },
    ))
    .expect("altered-prefix slice-only PinCustody input succeeds");
    let alt_suffix_input = SeedHostInput::try_new(build_seed_host_input_constructor_params(
        SeedHostInputConstructorParamsOverrides {
            payload: Some(SeedHostOperationPayload::PinCustody(
                build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                    outboard: Some(None),
                    verified_slices: Some(vec![alt_suffix_slice]),
                    ..SeedHostPinCustodyRequestOverrides::default()
                }),
            )),
        },
    ))
    .expect("altered-suffix slice-only PinCustody input succeeds");

    // Act
    let fp_base = base_input
        .compute_input_fingerprint(fp_params)
        .expect("base verified-slice fingerprint succeeds");
    let fp_base_repeat = base_input
        .compute_input_fingerprint(fp_params)
        .expect("repeated verified-slice fingerprint matches");
    let fp_alt_prefix = alt_prefix_input
        .compute_input_fingerprint(fp_params)
        .expect("altered-prefix verified-slice fingerprint succeeds");
    let fp_alt_suffix = alt_suffix_input
        .compute_input_fingerprint(fp_params)
        .expect("altered-suffix verified-slice fingerprint succeeds");

    // Assert
    assert_eq!(
        base_input.input_form().verified_slice_form(),
        Some(slice_form)
    );
    assert!(base_input.input_form().outboard_form().is_none());
    assert_eq!(fp_base, fp_base_repeat);
    assert_ne!(fp_base, fp_alt_prefix);
    assert_ne!(fp_base, fp_alt_suffix);
    assert_ne!(fp_alt_prefix, fp_alt_suffix);
} // input_fingerprint_binds_verified_slice_leading_prefix_and_trailing_suffix_witnesses
