//! Unit tests proving `CipherRefusalDetail::from_declaration_error` classification across counter-overflow, alignment, slot-form, custody, carried upstream, and framing `CipherDeclarationError` variants for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, CounterLayout, PieceGeometryError,
};

use crate::declaration::{
    CIPHER_BLOCK_BYTES, CipherDeclarationError, CipherDeclarationInvariantViolation,
    CipherInputSlot, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvSlotFormDescriptor,
    CipherKeyCustodyMode, CipherKeySlotFormDescriptor, CipherOperation, CipherSliceFormDescriptor,
    CipherSlicePayloadKind, MAX_CIPHER_SLICE_BYTES,
};

use super::{
    CipherAlignmentRefusalReason, CipherCounterOverflowReason, CipherReceiptRefusalReason,
    CipherRefusalDetail, ClassifyDeclarationErrorParamsOverrides,
    build_classify_declaration_error_params,
};

/// Covers: CR-01@v2, BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW
/// Contract: CipherRefusalDetail::from_declaration_error maps CounterBlockOverflow, ExtentExceedsMaxAddressableBytes, BlockOffsetOutOfRange, and ArithmeticOverflow onto CipherRefusalDetail::CounterOverflow preserving every layout, block, and byte bound.
/// Arrange: four ClassifyDeclarationErrorParams rows built via build_classify_declaration_error_params for each counter-overflow CipherDeclarationError variant.
/// Act: classify every row through CipherRefusalDetail::from_declaration_error.
/// Assert: each classified CipherRefusalDetail equals the exact expected CipherRefusalDetail::CounterOverflow value.
#[test]
fn from_declaration_error_classifies_all_counter_overflow_variants() {
    // Arrange
    let cases = [
        (
            "counter_block_overflow",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::CounterBlockOverflow {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    starting_block_index: u64::MAX,
                    block_count: 2,
                }),
            }),
            CipherRefusalDetail::CounterOverflow {
                reason: CipherCounterOverflowReason::BlockCounterWraparound {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    starting_block_index: u64::MAX,
                    block_count: 2,
                },
            },
        ),
        (
            "extent_exceeds_max_addressable_bytes",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::PieceGeometry),
                error: Some(CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    max_addressable_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
                    actual_end_byte: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES.saturating_add(16),
                }),
            }),
            CipherRefusalDetail::CounterOverflow {
                reason: CipherCounterOverflowReason::AddressableExtentExceeded {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    max_addressable_bytes: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
                    actual_end_byte: AES_CTR_64_64_MAX_ADDRESSABLE_BYTES.saturating_add(16),
                },
            },
        ),
        (
            "block_offset_out_of_range",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::BlockOffsetOutOfRange {
                    block_offset: 8,
                    block_count: 8,
                }),
            }),
            CipherRefusalDetail::CounterOverflow {
                reason: CipherCounterOverflowReason::BlockOffsetOutOfWindow {
                    block_offset: 8,
                    block_count: 8,
                },
            },
        ),
        (
            "arithmetic_overflow",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::ArithmeticOverflow),
            }),
            CipherRefusalDetail::CounterOverflow {
                reason: CipherCounterOverflowReason::CheckedArithmeticOverflow,
            },
        ),
    ];

    // Act
    let classified: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                CipherRefusalDetail::from_declaration_error(params),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in classified {
        assert_eq!(actual, expected, "case {case_name}");
    }
} // from_declaration_error_classifies_all_counter_overflow_variants

/// Covers: CR-01@v2, BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL
/// Contract: CipherRefusalDetail::from_declaration_error maps all nine 16-byte alignment, group-bound, layout-disagreement, slice-ceiling, and counter-window CipherDeclarationError variants onto CipherRefusalDetail::AlignmentRefusal.
/// Arrange: nine ClassifyDeclarationErrorParams rows built via build_classify_declaration_error_params for every alignment-refusal CipherDeclarationError variant.
/// Act: classify every row through CipherRefusalDetail::from_declaration_error.
/// Assert: each classified CipherRefusalDetail equals the exact expected CipherRefusalDetail::AlignmentRefusal value.
#[test]
fn from_declaration_error_classifies_all_alignment_refusal_variants() {
    // Arrange
    let cases = [
        (
            "counter_layout_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InitializationVector),
                error: Some(CipherDeclarationError::CounterLayoutMismatch {
                    expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                    actual_layout: CounterLayout::NinetySixIvThirtyTwo,
                }),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::CounterLayoutDisagreement {
                    expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                    actual_layout: CounterLayout::NinetySixIvThirtyTwo,
                },
            },
        ),
        (
            "empty_slice_payload",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::EmptySlicePayload),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::EmptySlicePayload,
            },
        ),
        (
            "slice_length_exceeds_maximum",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::SliceLengthExceedsMaximum {
                    max_bytes: MAX_CIPHER_SLICE_BYTES,
                    actual_bytes: 5_000_000,
                }),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::SliceExceedsMaxBytes {
                    max_bytes: MAX_CIPHER_SLICE_BYTES,
                    actual_bytes: 5_000_000,
                },
            },
        ),
        (
            "group_index_out_of_range",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::GroupIndexOutOfRange {
                    group_index: 4,
                    group_count: 2,
                }),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::GroupIndexOutOfBounds {
                    group_index: 4,
                    group_count: 2,
                },
            },
        ),
        (
            "group_offset_not_block_aligned",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::GroupOffsetNotBlockAligned {
                    block_bytes: CIPHER_BLOCK_BYTES,
                    group_byte_offset: 7,
                }),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::UnalignedGroupByteOffset {
                    block_bytes: CIPHER_BLOCK_BYTES,
                    group_byte_offset: 7,
                },
            },
        ),
        (
            "non_terminal_slice_not_block_aligned",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::NonTerminalSliceNotBlockAligned {
                    block_bytes: CIPHER_BLOCK_BYTES,
                    slice_byte_length: 19,
                }),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::UnalignedNonTerminalSlice {
                    block_bytes: CIPHER_BLOCK_BYTES,
                    slice_byte_length: 19,
                },
            },
        ),
        (
            "group_counter_offset_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::GroupCounterOffsetMismatch {
                    group_index: 1,
                    group_byte_offset: 32,
                    starting_block_index: 9,
                }),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::StartingBlockOffsetMismatch {
                    group_index: 1,
                    group_byte_offset: 32,
                    starting_block_index: 9,
                },
            },
        ),
        (
            "slice_exceeds_group_bounds",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::SliceExceedsGroupBounds {
                    group_index: 0,
                    group_byte_length: 16_384,
                    group_byte_offset: 16_368,
                    slice_byte_length: 32,
                }),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::SliceStraddlesGroupBoundary {
                    group_index: 0,
                    group_byte_length: 16_384,
                    group_byte_offset: 16_368,
                    slice_byte_length: 32,
                },
            },
        ),
        (
            "slice_window_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::SliceWindowMismatch {
                    expected_starting_block_index: 10,
                    actual_starting_block_index: 11,
                    expected_byte_length: 32,
                    actual_byte_length: 48,
                    expected_is_final: false,
                    actual_is_final: true,
                }),
            }),
            CipherRefusalDetail::AlignmentRefusal {
                reason: CipherAlignmentRefusalReason::WindowDescriptorDisagreement {
                    expected_starting_block_index: 10,
                    actual_starting_block_index: 11,
                    expected_byte_length: 32,
                    actual_byte_length: 48,
                    expected_is_final: false,
                    actual_is_final: true,
                },
            },
        ),
    ];

    // Act
    let classified: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                CipherRefusalDetail::from_declaration_error(params),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in classified {
        assert_eq!(actual, expected, "case {case_name}");
    }
} // from_declaration_error_classifies_all_alignment_refusal_variants

/// Covers: CR-01@v2, CR-07@v2, BRANCH-CLASSIFY-DECLARATION-RECEIPT-FORM-AND-UPSTREAM-ERRORS
/// Contract: CipherRefusalDetail::from_declaration_error maps slot-form mismatches, custody-mode mismatches, all six carried upstream errors, and remaining framing/declaration errors onto ReceiptFormRefusal tagged with params.slot.
/// Arrange: ClassifyDeclarationErrorParams rows across InitializationVector, PieceGroupKey, PieceGeometry, and InputSlice covering form, custody, upstream, and declaration variants.
/// Act: classify every row through CipherRefusalDetail::from_declaration_error.
/// Assert: each classified CipherRefusalDetail equals the exact expected ReceiptFormRefusal { slot, reason }.
#[test]
fn from_declaration_error_classifies_receipt_forms_custody_upstream_and_framing_errors() {
    // Arrange
    let cases = [
        (
            "iv_form_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InitializationVector),
                error: Some(CipherDeclarationError::IvFormMismatch {
                    expected_form: CipherIvFormDescriptor::SixtyFourBit,
                    actual_form: CipherIvFormDescriptor::NinetySixBit,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InitializationVector,
                reason: CipherReceiptRefusalReason::IvFormUnaccepted {
                    expected_form: CipherIvFormDescriptor::SixtyFourBit,
                    received_form: CipherIvFormDescriptor::NinetySixBit,
                },
            },
        ),
        (
            "iv_slot_form_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InitializationVector),
                error: Some(CipherDeclarationError::IvSlotFormMismatch {
                    expected_form: CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                    actual_form: CipherIvSlotFormDescriptor::SingleUseNinetySixIvThirtyTwo,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InitializationVector,
                reason: CipherReceiptRefusalReason::IvSlotFormUnaccepted {
                    expected_form: CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                    received_form: CipherIvSlotFormDescriptor::SingleUseNinetySixIvThirtyTwo,
                },
            },
        ),
        (
            "key_slot_form_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::PieceGroupKey),
                error: Some(CipherDeclarationError::KeySlotFormMismatch {
                    expected_form: CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
                    actual_form: CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGroupKey,
                reason: CipherReceiptRefusalReason::KeySlotFormUnaccepted {
                    expected_form: CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
                    received_form: CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo,
                },
            },
        ),
        (
            "slice_form_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::SliceFormMismatch {
                    expected_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
                    actual_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InputSlice,
                reason: CipherReceiptRefusalReason::SliceFormUnaccepted {
                    expected_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
                    received_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
                },
            },
        ),
        (
            "iv_custody_mode_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InitializationVector),
                error: Some(CipherDeclarationError::IvCustodyModeMismatch {
                    expected_mode: CipherIvCustodyMode::MultiUseDeployment,
                    actual_mode: CipherIvCustodyMode::SingleUseAllocation,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InitializationVector,
                reason: CipherReceiptRefusalReason::IvCustodyModeMismatch {
                    expected_mode: CipherIvCustodyMode::MultiUseDeployment,
                    received_mode: CipherIvCustodyMode::SingleUseAllocation,
                },
            },
        ),
        (
            "operation_disallows_iv_custody_mode",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InitializationVector),
                error: Some(CipherDeclarationError::OperationDisallowsIvCustodyMode {
                    operation: CipherOperation::Decrypt,
                    custody_mode: CipherIvCustodyMode::SingleUseAllocation,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InitializationVector,
                reason: CipherReceiptRefusalReason::OperationIvCustodyDisallowed {
                    operation: CipherOperation::Decrypt,
                    received_mode: CipherIvCustodyMode::SingleUseAllocation,
                },
            },
        ),
        (
            "key_custody_mode_mismatch",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::PieceGroupKey),
                error: Some(CipherDeclarationError::KeyCustodyModeMismatch {
                    expected_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
                    actual_mode: CipherKeyCustodyMode::MultiUseInMemory,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGroupKey,
                reason: CipherReceiptRefusalReason::KeyCustodyModeMismatch {
                    expected_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
                    received_mode: CipherKeyCustodyMode::MultiUseInMemory,
                },
            },
        ),
        (
            "upstream_secret_wrapper",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::PieceGroupKey),
                error: Some(CipherDeclarationError::SecretWrapper(
                    SecretWrapperError::EmptyDigestKey,
                )),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGroupKey,
                reason: CipherReceiptRefusalReason::SecretWrapper(
                    SecretWrapperError::EmptyDigestKey,
                ),
            },
        ),
        (
            "upstream_single_use_wrapper",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InitializationVector),
                error: Some(CipherDeclarationError::SingleUseWrapper(
                    SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                        scope: SingleUseScope::Unscoped,
                    },
                )),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InitializationVector,
                reason: CipherReceiptRefusalReason::SingleUseWrapper(
                    SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                        scope: SingleUseScope::Unscoped,
                    },
                ),
            },
        ),
        (
            "upstream_deployment_identity",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InitializationVector),
                error: Some(CipherDeclarationError::DeploymentIdentity(
                    DeploymentIdentityError::ZeroDeploymentId,
                )),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InitializationVector,
                reason: CipherReceiptRefusalReason::DeploymentIdentity(
                    DeploymentIdentityError::ZeroDeploymentId,
                ),
            },
        ),
        (
            "upstream_piece_geometry",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::PieceGeometry),
                error: Some(CipherDeclarationError::PieceGeometry(
                    PieceGeometryError::EmptyProductEncoding,
                )),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGeometry,
                reason: CipherReceiptRefusalReason::PieceGeometry(
                    PieceGeometryError::EmptyProductEncoding,
                ),
            },
        ),
        (
            "upstream_capsule_and_key_forms",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::PieceGroupKey),
                error: Some(CipherDeclarationError::CapsuleAndKeyForms(
                    CapsuleAndKeyFormsError::EmptyProductEncoding,
                )),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGroupKey,
                reason: CipherReceiptRefusalReason::CapsuleAndKeyForms(
                    CapsuleAndKeyFormsError::EmptyProductEncoding,
                ),
            },
        ),
        (
            "upstream_compatibility_suite",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::PieceGeometry),
                error: Some(CipherDeclarationError::CompatibilitySuite(
                    CompatibilitySuiteError::EmptyProductEncoding,
                )),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::PieceGeometry,
                reason: CipherReceiptRefusalReason::CompatibilitySuite(
                    CompatibilitySuiteError::EmptyProductEncoding,
                ),
            },
        ),
        (
            "remaining_slice_payload_kind_preserved_as_declaration",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::SlicePayloadKindMismatch {
                    expected_kind: CipherSlicePayloadKind::Plaintext,
                    actual_kind: CipherSlicePayloadKind::Ciphertext,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InputSlice,
                reason: CipherReceiptRefusalReason::Declaration(
                    CipherDeclarationError::SlicePayloadKindMismatch {
                        expected_kind: CipherSlicePayloadKind::Plaintext,
                        actual_kind: CipherSlicePayloadKind::Ciphertext,
                    },
                ),
            },
        ),
        (
            "remaining_framing_and_declaration_variants",
            build_classify_declaration_error_params(ClassifyDeclarationErrorParamsOverrides {
                slot: Some(CipherInputSlot::InputSlice),
                error: Some(CipherDeclarationError::InvalidMemberDeclaration {
                    reason: CipherDeclarationInvariantViolation::EmptyAcceptedForms,
                }),
            }),
            CipherRefusalDetail::ReceiptFormRefusal {
                slot: CipherInputSlot::InputSlice,
                reason: CipherReceiptRefusalReason::Declaration(
                    CipherDeclarationError::InvalidMemberDeclaration {
                        reason: CipherDeclarationInvariantViolation::EmptyAcceptedForms,
                    },
                ),
            },
        ),
    ];

    // Act
    let classified: Vec<_> = cases
        .into_iter()
        .map(|(case_name, params, expected)| {
            (
                case_name,
                CipherRefusalDetail::from_declaration_error(params),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in classified {
        assert_eq!(actual, expected, "case {case_name}");
    }
} // from_declaration_error_classifies_receipt_forms_custody_upstream_and_framing_errors
