//! Unit tests proving secret-free `Debug`/`Display` diagnostics and outer `PartialEq`/`Eq` behavior across
//! [`super::HashingErrorCause`], [`super::HashingError`], and [`super::HashingErrorParts`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    build_fencing_token, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{HashingIdentifier, HashingOperationKind};

use super::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingReceiptSlot,
    HashingRecoverableDisposition, HashingRecoverableRefusalDetail, HashingRefusalDetail,
    HashingSlotForm, HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};

/// Covers: CR-02, BRANCH-DIAGNOSTICS-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across HashingRefusalDetail, HashingRecoverableRefusalDetail, HashingErrorCause, HashingError, HashingErrorParts, and HashingSyntheticMemberError render canonical identifiers, data-only SettlementOutcomeEnvelope metadata, and SingleUseWrapper form descriptors without leaking secret or single-use payload bytes.
/// Arrange: recognizable ASCII secret and public single-use payload markers inside SingleUseWrapper values carried by HashingError and HashingErrorParts, all variants of HashingRefusalDetail and HashingRecoverableRefusalDetail, and a HashingSyntheticMemberError.
/// Act: format Debug and Display across every error, cause, parts, and refusal-detail instance.
/// Assert: canonical spellings and SettlementOutcomeEnvelope metadata appear in Display, while zero ASCII secret or single-use payload markers appear in any Debug or Display string.
#[test]
fn debug_and_display_render_secret_free_metadata_across_all_error_and_refusal_types() {
    // Arrange
    let secret_marker = *b"TOP_SECRET_HASHING_KEY_32_BYTES!";
    let public_su_marker = *b"SINGLE_USE_PUBLIC_VOUCHER_BYTES!";
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: secret_marker.len(),
    };
    let su_secret_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let su_public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
        declared_byte_length: public_su_marker.len(),
    };
    let synthetic = build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
        operation: Some(HashingOperationKind::DigestBytes64),
        detail_code: Some(640),
    });
    let slot = HashingReceiptSlot::StageInputEnvelope(HashingOperationKind::CommitMerkle);
    let expected_slot_form = HashingSlotForm::MerkleRoot(MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    });
    let received_slot_form = HashingSlotForm::SecretWrapperDescriptor(secret_form);
    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(12) },
            )),
            settled_at_unix_millis: Some(1_700_000_099_000),
            ..Default::default()
        });
    let refusal_variants = [
        HashingRefusalDetail::ReceiptFormRefusal {
            slot,
            expected_form: Some(expected_slot_form),
            received_form: received_slot_form,
        },
        HashingRefusalDetail::ReceiptFormRefusal {
            slot,
            expected_form: None,
            received_form: received_slot_form,
        },
        HashingRefusalDetail::UnselectedIdentifier {
            identifier: HashingIdentifier::Blake3Bao,
        },
        HashingRefusalDetail::ReplayedFailure { outcome },
        HashingRefusalDetail::LiveLeaseConflict,
        HashingRefusalDetail::KeyPayloadMismatch,
        HashingRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];
    let recoverable_variants = [
        HashingRecoverableRefusalDetail::ReceiptForm {
            slot,
            expected_form: Some(expected_slot_form),
            received_form: received_slot_form,
        },
        HashingRecoverableRefusalDetail::ReceiptForm {
            slot,
            expected_form: None,
            received_form: received_slot_form,
        },
        HashingRecoverableRefusalDetail::UnselectedIdentifier {
            identifier: HashingIdentifier::CtMerkle,
        },
        HashingRecoverableRefusalDetail::LiveLeaseConflict,
        HashingRecoverableRefusalDetail::KeyPayloadMismatch,
    ];
    let error = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(synthetic),
            unconsumed_single_use_inputs: vec![
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_secret_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(secret_marker.to_vec()),
                        },
                    ))),
                }),
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_public_form),
                    material: Some(SingleUseMaterial::Public(public_su_marker.to_vec())),
                }),
            ],
        }),
    });

    // Act
    let synthetic_display = format!("{synthetic}");
    let synthetic_debug = format!("{synthetic:?}");
    let error_display = format!("{error}");
    let error_debug = format!("{error:?}");
    let cause_display = format!("{}", error.cause());
    let cause_debug = format!("{:?}", error.cause());
    let parts = error.into_parts();
    let parts_display = format!("{parts}");
    let parts_debug = format!("{parts:?}");
    let refusal_displays: Vec<String> = refusal_variants.iter().map(|d| format!("{d}")).collect();
    let refusal_debugs: Vec<String> = refusal_variants.iter().map(|d| format!("{d:?}")).collect();
    let recoverable_displays: Vec<String> = recoverable_variants
        .iter()
        .map(|d| format!("{d}"))
        .collect();
    let recoverable_debugs: Vec<String> = recoverable_variants
        .iter()
        .map(|d| format!("{d:?}"))
        .collect();

    // Assert
    assert!(synthetic_display.contains("digest_bytes64"));
    assert!(synthetic_display.contains("640"));
    assert!(error_display.contains("value_refusal"));
    assert!(error_display.contains("ct_merkle"));
    assert!(cause_display.contains("ct_merkle"));
    assert!(parts_display.contains("value_refusal"));
    assert_eq!(
        refusal_displays,
        vec![
            "receipt_form_refusal(slot=stage_input_envelope:commit_merkle, expected=merkle_root(role=plaintext, scheme=ct_merkle_512_4k_v1, disclosure=public, codec=field_frame), received=secret_wrapper_descriptor(verification_secret:memory_only:32B))",
            "receipt_form_refusal(slot=stage_input_envelope:commit_merkle, expected=none, received=secret_wrapper_descriptor(verification_secret:memory_only:32B))",
            "unselected_identifier(identifier=blake3_bao)",
            "replayed_failure(record_version=v1, outcome_kind=output_products, fencing_token=FencingToken(12), settled_at_unix_millis=1700000099000)",
            "live_lease_conflict",
            "key_payload_mismatch",
            "already_claimed_single_use_output",
        ]
    );
    assert_eq!(
        recoverable_displays,
        vec![
            "receipt_form(slot=stage_input_envelope:commit_merkle, expected=merkle_root(role=plaintext, scheme=ct_merkle_512_4k_v1, disclosure=public, codec=field_frame), received=secret_wrapper_descriptor(verification_secret:memory_only:32B))",
            "receipt_form(slot=stage_input_envelope:commit_merkle, expected=none, received=secret_wrapper_descriptor(verification_secret:memory_only:32B))",
            "unselected_identifier(identifier=ct_merkle)",
            "live_lease_conflict",
            "key_payload_mismatch",
        ]
    );

    for text in [
        &synthetic_display,
        &synthetic_debug,
        &error_display,
        &error_debug,
        &cause_display,
        &cause_debug,
        &parts_display,
        &parts_debug,
    ]
    .into_iter()
    .chain(refusal_displays.iter())
    .chain(refusal_debugs.iter())
    .chain(recoverable_displays.iter())
    .chain(recoverable_debugs.iter())
    {
        assert!(!text.contains("TOP_SECRET_HASHING_KEY"));
        assert!(!text.contains("SINGLE_USE_PUBLIC_VOUCHER"));
    }
} // debug_and_display_render_secret_free_metadata_across_all_error_and_refusal_types

/// Covers: CR-02, BRANCH-OUTER-EQ-MEMBER-SOURCE-IGNORES-OPAQUE-PAYLOAD, BRANCH-OUTER-EQ-REFUSAL-DETAIL-MATCH, BRANCH-OUTER-EQ-DISPOSITION-CAUSE-OR-SINGLE-USE-MISMATCH
/// Contract: PartialEq and Eq on HashingErrorCause, HashingError, and HashingErrorParts ignore opaque member source payloads when member_identifier matches, compare HashingRefusalDetail structurally, and return false on any disposition, cause, or single-use input mismatch.
/// Arrange: MemberSource pairs with differing concrete runtime error values, RefusalDetail pairs with matching payloads, and mismatch cases varying disposition, cause variant, member_identifier, refusal detail, wrapper count, wrapper descriptor, and wrapper payload bytes.
/// Act: evaluate == and != across HashingErrorCause, HashingError, and HashingErrorParts pairs.
/// Assert: matching MemberSource (despite distinct opaque errors) and matching RefusalDetail pairs compare equal, and every mismatch case returns false.
#[test]
fn outer_equality_compares_disposition_cause_and_single_use_inputs_while_ignoring_opaque_source() {
    // Arrange
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 8,
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let other_su_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let member_left = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(
                HashingSyntheticMemberErrorOverrides {
                    operation: Some(HashingOperationKind::CommitMerkle),
                    detail_code: Some(10),
                },
            )),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x11_u8; 8]),
                        },
                    ))),
                },
            )],
        }),
    });
    let member_right_different_source =
        build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(build_hashing_synthetic_member_error(
                    HashingSyntheticMemberErrorOverrides {
                        operation: Some(HashingOperationKind::ExpandXof),
                        detail_code: Some(999),
                    },
                )),
                unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(su_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x11_u8; 8]),
                            },
                        ))),
                    },
                )],
            }),
        });
    let refusal_left = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });
    let refusal_right = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });

    let diff_disposition = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x11_u8; 8]),
                        },
                    ))),
                },
            )],
        }),
    });
    let diff_member_id = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::Blake3Bao,
            source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x11_u8; 8]),
                        },
                    ))),
                },
            )],
        }),
    });
    let diff_single_use_descriptor = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(other_su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x11_u8; 8]),
                        },
                    ))),
                },
            )],
        }),
    });
    let diff_single_use_bytes = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(su_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(vec![0x22_u8; 8]),
                        },
                    ))),
                },
            )],
        }),
    });
    let diff_single_use_len = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::ValueRefusal,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(Default::default())),
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });
    let diff_refusal_detail = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectRefusal {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            detail: HashingRecoverableRefusalDetail::KeyPayloadMismatch,
            unconsumed_single_use_inputs: Vec::new(),
        }),
    });

    // Act
    let member_errors_equal = member_left == member_right_different_source;
    let member_causes_equal = member_left.cause() == member_right_different_source.cause();
    let refusal_errors_equal = refusal_left == refusal_right;
    let refusal_causes_equal = refusal_left.cause() == refusal_right.cause();
    let mismatch_outcomes = [
        member_left == diff_disposition,
        member_left == diff_member_id,
        member_left == diff_single_use_descriptor,
        member_left == diff_single_use_bytes,
        member_left == diff_single_use_len,
        member_left == refusal_left,
        refusal_left == member_left,
        refusal_left == diff_refusal_detail,
    ];
    let left_parts = member_left.into_parts();
    let right_parts = member_right_different_source.into_parts();
    let mismatch_parts = diff_single_use_bytes.into_parts();

    // Assert
    assert!(member_errors_equal);
    assert!(member_causes_equal);
    assert!(refusal_errors_equal);
    assert!(refusal_causes_equal);
    assert_eq!(mismatch_outcomes, [false; 8]);
    assert_eq!(left_parts, right_parts);
    assert_ne!(left_parts, mismatch_parts);
} // outer_equality_compares_disposition_cause_and_single_use_inputs_while_ignoring_opaque_source
