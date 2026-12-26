//! Exhaustive unit tests proving `Aes256CtrError::from_declaration_error` across all thirty-eight
//! `CipherDeclarationError` variants with move-only single-use recovery preservation for [`super`]
//! (`CR-01`, `CR-07`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use cipher_port::declaration::{
    CipherDeclarationDomain, CipherDeclarationError, CipherDeclarationInvariantViolation,
    CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherOperation, CipherSliceFormDescriptor,
    CipherSlicePayloadKind,
};
use cipher_port::error::{
    CipherAlignmentRefusalReason, CipherCounterOverflowReason,
    CipherRecoveredSingleUseInputsOverrides, build_cipher_recovered_single_use_inputs,
};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::piece_geometry::CounterLayout;
use protocol_products::piece_geometry::PieceGeometryError;

use crate::declaration::{
    AES_256_CTR_BLOCK_BYTES, AES_256_CTR_COUNTER_LAYOUT, AES_256_CTR_MAX_ADDRESSABLE_BYTES,
    AES_256_CTR_MAX_COUNTER_VALUE, AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES,
};

use super::{
    Aes256CtrDeclarationErrorParamsOverrides, Aes256CtrError, Aes256CtrErrorKind,
    Aes256CtrErrorReason, build_aes_256_ctr_declaration_error_params,
};

/// Covers: CR-01, CR-07@v3, BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW
/// Contract: Aes256CtrError::from_declaration_error maps CounterBlockOverflow, ExtentExceedsMaxAddressableBytes, BlockOffsetOutOfRange, and ArithmeticOverflow onto Aes256CtrErrorReason::CounterOverflow while preserving unconsumed single-use inputs intact by move.
/// Arrange: four Aes256CtrDeclarationErrorParams built via build_aes_256_ctr_declaration_error_params for every counter-overflow CipherDeclarationError variant alongside default populated single-use inputs.
/// Act: classify each row via Aes256CtrError::from_declaration_error, inspect kind/reason/source, and move out unconsumed single-use inputs.
/// Assert: each error has kind CounterOverflow, exact CipherCounterOverflowReason, None Error::source, and recovered single-use inputs matching the builder default in constant time.
#[test]
fn from_declaration_error_classifies_all_four_counter_overflow_variants() {
    // Arrange
    let cases = [
        (
            "BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW:counter_block_overflow",
            CipherDeclarationError::CounterBlockOverflow {
                counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                starting_block_index: AES_256_CTR_MAX_COUNTER_VALUE,
                block_count: 2,
            },
            CipherCounterOverflowReason::BlockCounterWraparound {
                counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                starting_block_index: AES_256_CTR_MAX_COUNTER_VALUE,
                block_count: 2,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW:extent_exceeds_max_addressable_bytes",
            CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
                counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                max_addressable_bytes: AES_256_CTR_MAX_ADDRESSABLE_BYTES,
                actual_end_byte: AES_256_CTR_MAX_ADDRESSABLE_BYTES.saturating_add(16),
            },
            CipherCounterOverflowReason::AddressableExtentExceeded {
                counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                max_addressable_bytes: AES_256_CTR_MAX_ADDRESSABLE_BYTES,
                actual_end_byte: AES_256_CTR_MAX_ADDRESSABLE_BYTES.saturating_add(16),
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW:block_offset_out_of_range",
            CipherDeclarationError::BlockOffsetOutOfRange {
                block_offset: 8,
                block_count: 8,
            },
            CipherCounterOverflowReason::BlockOffsetOutOfWindow {
                block_offset: 8,
                block_count: 8,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW:arithmetic_overflow",
            CipherDeclarationError::ArithmeticOverflow,
            CipherCounterOverflowReason::CheckedArithmeticOverflow,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, decl_error, expected_overflow)| {
            let params = build_aes_256_ctr_declaration_error_params(
                Aes256CtrDeclarationErrorParamsOverrides {
                    error: Some(decl_error),
                    unconsumed_inputs: None,
                },
            );
            let expected_inputs = build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            );
            let actual = Aes256CtrError::from_declaration_error(params);
            let kind = actual.kind();
            let reason = actual.reason().clone();
            let has_source = actual.source().is_some();
            let recovered = actual.into_unconsumed_single_use_inputs();
            (
                case_name,
                kind,
                reason,
                expected_overflow,
                has_source,
                recovered,
                expected_inputs,
            )
        })
        .collect();

    // Assert
    for (case_name, kind, reason, expected_overflow, has_source, recovered, expected_inputs) in
        results
    {
        assert_eq!(
            kind,
            Aes256CtrErrorKind::CounterOverflow,
            "case {case_name}"
        );
        assert_eq!(
            reason,
            Aes256CtrErrorReason::CounterOverflow(expected_overflow),
            "case {case_name}"
        );
        assert!(!has_source, "case {case_name}");
        assert_eq!(recovered, expected_inputs, "case {case_name}");
    }
} // from_declaration_error_classifies_all_four_counter_overflow_variants

/// Covers: CR-01, CR-07@v3, BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL
/// Contract: Aes256CtrError::from_declaration_error maps all nine 16-byte alignment, group-bound, layout-disagreement, slice-ceiling, and counter-window CipherDeclarationError variants onto Aes256CtrErrorReason::AlignmentRefusal while preserving unconsumed single-use inputs intact by move.
/// Arrange: nine Aes256CtrDeclarationErrorParams built via build_aes_256_ctr_declaration_error_params covering every alignment-refusal CipherDeclarationError variant.
/// Act: classify each row via Aes256CtrError::from_declaration_error, inspect kind/reason/source, and move out unconsumed single-use inputs.
/// Assert: each error has kind AlignmentRefusal, exact CipherAlignmentRefusalReason, None Error::source, and recovered single-use inputs matching the builder default in constant time.
#[test]
fn from_declaration_error_classifies_all_nine_alignment_refusal_variants() {
    // Arrange
    let cases = [
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:counter_layout_mismatch",
            CipherDeclarationError::CounterLayoutMismatch {
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
            CipherAlignmentRefusalReason::CounterLayoutDisagreement {
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:empty_slice_payload",
            CipherDeclarationError::EmptySlicePayload,
            CipherAlignmentRefusalReason::EmptySlicePayload,
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:slice_length_exceeds_maximum",
            CipherDeclarationError::SliceLengthExceedsMaximum {
                max_bytes: AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES,
                actual_bytes: 5_000_000,
            },
            CipherAlignmentRefusalReason::SliceExceedsMaxBytes {
                max_bytes: AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES,
                actual_bytes: 5_000_000,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:group_index_out_of_range",
            CipherDeclarationError::GroupIndexOutOfRange {
                group_index: 4,
                group_count: 2,
            },
            CipherAlignmentRefusalReason::GroupIndexOutOfBounds {
                group_index: 4,
                group_count: 2,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:group_offset_not_block_aligned",
            CipherDeclarationError::GroupOffsetNotBlockAligned {
                block_bytes: AES_256_CTR_BLOCK_BYTES,
                group_byte_offset: 7,
            },
            CipherAlignmentRefusalReason::UnalignedGroupByteOffset {
                block_bytes: AES_256_CTR_BLOCK_BYTES,
                group_byte_offset: 7,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:non_terminal_slice_not_block_aligned",
            CipherDeclarationError::NonTerminalSliceNotBlockAligned {
                block_bytes: AES_256_CTR_BLOCK_BYTES,
                slice_byte_length: 19,
            },
            CipherAlignmentRefusalReason::UnalignedNonTerminalSlice {
                block_bytes: AES_256_CTR_BLOCK_BYTES,
                slice_byte_length: 19,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:group_counter_offset_mismatch",
            CipherDeclarationError::GroupCounterOffsetMismatch {
                group_index: 1,
                group_byte_offset: 32,
                starting_block_index: 9,
            },
            CipherAlignmentRefusalReason::StartingBlockOffsetMismatch {
                group_index: 1,
                group_byte_offset: 32,
                starting_block_index: 9,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:slice_exceeds_group_bounds",
            CipherDeclarationError::SliceExceedsGroupBounds {
                group_index: 0,
                group_byte_length: 16_384,
                group_byte_offset: 16_368,
                slice_byte_length: 32,
            },
            CipherAlignmentRefusalReason::SliceStraddlesGroupBoundary {
                group_index: 0,
                group_byte_length: 16_384,
                group_byte_offset: 16_368,
                slice_byte_length: 32,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL:slice_window_mismatch",
            CipherDeclarationError::SliceWindowMismatch {
                expected_starting_block_index: 10,
                actual_starting_block_index: 11,
                expected_byte_length: 32,
                actual_byte_length: 48,
                expected_is_final: false,
                actual_is_final: true,
            },
            CipherAlignmentRefusalReason::WindowDescriptorDisagreement {
                expected_starting_block_index: 10,
                actual_starting_block_index: 11,
                expected_byte_length: 32,
                actual_byte_length: 48,
                expected_is_final: false,
                actual_is_final: true,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, decl_error, expected_alignment)| {
            let params = build_aes_256_ctr_declaration_error_params(
                Aes256CtrDeclarationErrorParamsOverrides {
                    error: Some(decl_error),
                    unconsumed_inputs: None,
                },
            );
            let expected_inputs = build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            );
            let actual = Aes256CtrError::from_declaration_error(params);
            let kind = actual.kind();
            let reason = actual.reason().clone();
            let has_source = actual.source().is_some();
            let recovered = actual.into_unconsumed_single_use_inputs();
            (
                case_name,
                kind,
                reason,
                expected_alignment,
                has_source,
                recovered,
                expected_inputs,
            )
        })
        .collect();

    // Assert
    for (case_name, kind, reason, expected_alignment, has_source, recovered, expected_inputs) in
        results
    {
        assert_eq!(
            kind,
            Aes256CtrErrorKind::AlignmentRefusal,
            "case {case_name}"
        );
        assert_eq!(
            reason,
            Aes256CtrErrorReason::AlignmentRefusal(expected_alignment),
            "case {case_name}"
        );
        assert!(!has_source, "case {case_name}");
        assert_eq!(recovered, expected_inputs, "case {case_name}");
    }
} // from_declaration_error_classifies_all_nine_alignment_refusal_variants

/// Covers: CR-01, CR-07@v3, BRANCH-CLASSIFY-DECLARATION-WRAPPER-CALLEES
/// Contract: Aes256CtrError::from_declaration_error preserves SecretWrapper and SingleUseWrapper callee errors unchanged with intact Error::source and move-only single-use recovery.
/// Arrange: Aes256CtrDeclarationErrorParams for CipherDeclarationError::SecretWrapper and CipherDeclarationError::SingleUseWrapper via build_aes_256_ctr_declaration_error_params.
/// Act: classify both via Aes256CtrError::from_declaration_error, downcast Error::source, and extract unconsumed single-use inputs.
/// Assert: SecretWrapper maps to kind SecretWrapper and downcasts source to SecretWrapperError::EmptyDigestKey, SingleUseWrapper maps to kind SingleUseWrapper and downcasts source to HolderAssistedGrantRefusedForScope, and both preserve single-use inputs intact.
#[test]
fn from_declaration_error_preserves_secret_and_single_use_wrapper_callees() {
    // Arrange
    let secret_inner = SecretWrapperError::EmptyDigestKey;
    let single_use_inner = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let secret_params =
        build_aes_256_ctr_declaration_error_params(Aes256CtrDeclarationErrorParamsOverrides {
            error: Some(CipherDeclarationError::SecretWrapper(secret_inner)),
            unconsumed_inputs: None,
        });
    let single_use_params =
        build_aes_256_ctr_declaration_error_params(Aes256CtrDeclarationErrorParamsOverrides {
            error: Some(CipherDeclarationError::SingleUseWrapper(single_use_inner)),
            unconsumed_inputs: None,
        });
    let expected_secret_inputs = build_cipher_recovered_single_use_inputs(
        CipherRecoveredSingleUseInputsOverrides::default(),
    );
    let expected_single_use_inputs = build_cipher_recovered_single_use_inputs(
        CipherRecoveredSingleUseInputsOverrides::default(),
    );

    // Act
    let secret_err = Aes256CtrError::from_declaration_error(secret_params);
    let single_use_err = Aes256CtrError::from_declaration_error(single_use_params);
    let secret_source = secret_err
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>())
        .copied();
    let single_use_source = single_use_err
        .source()
        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>())
        .copied();

    // Assert
    assert_eq!(secret_err.kind(), Aes256CtrErrorKind::SecretWrapper);
    assert_eq!(
        secret_err.reason(),
        &Aes256CtrErrorReason::SecretWrapper(secret_inner)
    );
    assert_eq!(secret_source, Some(secret_inner));
    assert_eq!(
        secret_err.into_unconsumed_single_use_inputs(),
        expected_secret_inputs
    );

    assert_eq!(single_use_err.kind(), Aes256CtrErrorKind::SingleUseWrapper);
    assert_eq!(
        single_use_err.reason(),
        &Aes256CtrErrorReason::SingleUseWrapper(single_use_inner)
    );
    assert_eq!(single_use_source, Some(single_use_inner));
    assert_eq!(
        single_use_err.into_unconsumed_single_use_inputs(),
        expected_single_use_inputs
    );
} // from_declaration_error_preserves_secret_and_single_use_wrapper_callees

/// Covers: CR-01, CR-07@v3, BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM
/// Contract: Aes256CtrError::from_declaration_error preserves all twenty-three remaining CipherDeclarationError variants unchanged under Aes256CtrErrorReason::CipherDeclaration with intact Error::source and move-only single-use recovery.
/// Arrange: table of all twenty-three remaining CipherDeclarationError variants passed through build_aes_256_ctr_declaration_error_params.
/// Act: classify every row via Aes256CtrError::from_declaration_error, inspect kind/reason/Error::source downcast, and extract unconsumed single-use inputs.
/// Assert: all twenty-three rows produce kind CipherDeclaration, reason CipherDeclaration(err), Error::source downcasting to &err, and intact single-use inputs matching the builder default in constant time.
#[test]
fn from_declaration_error_preserves_all_twenty_three_remaining_declaration_variants() {
    // Arrange
    let cases = [
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:deployment_identity",
            CipherDeclarationError::DeploymentIdentity(DeploymentIdentityError::ZeroDeploymentId),
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:piece_geometry",
            CipherDeclarationError::PieceGeometry(PieceGeometryError::EmptyProductEncoding),
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:capsule_and_key_forms",
            CipherDeclarationError::CapsuleAndKeyForms(
                CapsuleAndKeyFormsError::EmptyProductEncoding,
            ),
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:compatibility_suite",
            CipherDeclarationError::CompatibilitySuite(
                CompatibilitySuiteError::EmptyProductEncoding,
            ),
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:unknown_identifier_name",
            CipherDeclarationError::UnknownIdentifierName {
                domain: CipherDeclarationDomain::Member,
                unrecognized_name: "unknown_cipher".to_owned(),
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:unknown_wire_code",
            CipherDeclarationError::UnknownWireCode {
                domain: CipherDeclarationDomain::IvForm,
                wire_code: 99,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:empty_product_encoding",
            CipherDeclarationError::EmptyProductEncoding,
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:unsupported_encoding_version",
            CipherDeclarationError::UnsupportedEncodingVersion { wire_code: 2 },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:truncated_product_encoding",
            CipherDeclarationError::TruncatedProductEncoding {
                min_bytes: 75,
                actual_bytes: 4,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:product_encoding_exceeds_maximum",
            CipherDeclarationError::ProductEncodingExceedsMaximum {
                max_bytes: 79,
                actual_bytes: 100,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:invalid_product_encoding_length",
            CipherDeclarationError::InvalidProductEncodingLength {
                expected_bytes: 75,
                actual_bytes: 76,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:non_canonical_boolean_flag",
            CipherDeclarationError::NonCanonicalBooleanFlag { wire_byte: 2 },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:iv_form_mismatch",
            CipherDeclarationError::IvFormMismatch {
                expected_form: CipherIvFormDescriptor::SixtyFourBit,
                actual_form: CipherIvFormDescriptor::NinetySixBit,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:iv_slot_form_mismatch",
            CipherDeclarationError::IvSlotFormMismatch {
                expected_form: CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                actual_form: CipherIvSlotFormDescriptor::SingleUseNinetySixIvThirtyTwo,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:key_slot_form_mismatch",
            CipherDeclarationError::KeySlotFormMismatch {
                expected_form: CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                actual_form: CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:slice_form_mismatch",
            CipherDeclarationError::SliceFormMismatch {
                expected_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
                actual_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:slice_payload_kind_mismatch",
            CipherDeclarationError::SlicePayloadKindMismatch {
                expected_kind: CipherSlicePayloadKind::Plaintext,
                actual_kind: CipherSlicePayloadKind::Ciphertext,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:iv_custody_mode_mismatch",
            CipherDeclarationError::IvCustodyModeMismatch {
                expected_mode: CipherIvCustodyMode::MultiUseDeployment,
                actual_mode: CipherIvCustodyMode::SingleUseAllocation,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:operation_disallows_iv_custody_mode",
            CipherDeclarationError::OperationDisallowsIvCustodyMode {
                operation: CipherOperation::Decrypt,
                custody_mode: CipherIvCustodyMode::SingleUseAllocation,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:key_custody_mode_mismatch",
            CipherDeclarationError::KeyCustodyModeMismatch {
                expected_mode: CipherKeyCustodyMode::MultiUseInMemory,
                actual_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:invalid_member_declaration",
            CipherDeclarationError::InvalidMemberDeclaration {
                reason: CipherDeclarationInvariantViolation::SuiteCipherMismatch,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:digest_context_exceeds_maximum",
            CipherDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: 40_000,
                max_bytes: 32_768,
            },
        ),
        (
            "BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM:digest_transcript_length_overflow",
            CipherDeclarationError::DigestTranscriptLengthOverflow {
                context_bytes: 16,
                encoding_bytes: usize::MAX,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, decl_error)| {
            let params = build_aes_256_ctr_declaration_error_params(
                Aes256CtrDeclarationErrorParamsOverrides {
                    error: Some(decl_error.clone()),
                    unconsumed_inputs: None,
                },
            );
            let expected_inputs = build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            );
            let actual = Aes256CtrError::from_declaration_error(params);
            let kind = actual.kind();
            let reason = actual.reason().clone();
            let source_downcast = actual
                .source()
                .and_then(|src| src.downcast_ref::<CipherDeclarationError>())
                .cloned();
            let recovered = actual.into_unconsumed_single_use_inputs();
            (
                case_name,
                decl_error,
                kind,
                reason,
                source_downcast,
                recovered,
                expected_inputs,
            )
        })
        .collect();

    // Assert
    assert_eq!(results.len(), 23);
    for (case_name, decl_error, kind, reason, source_downcast, recovered, expected_inputs) in
        results
    {
        assert_eq!(
            kind,
            Aes256CtrErrorKind::CipherDeclaration,
            "case {case_name}"
        );
        assert_eq!(
            reason,
            Aes256CtrErrorReason::CipherDeclaration(decl_error.clone()),
            "case {case_name}"
        );
        assert_eq!(source_downcast, Some(decl_error), "case {case_name}");
        assert_eq!(recovered, expected_inputs, "case {case_name}");
    }
} // from_declaration_error_preserves_all_twenty_three_remaining_declaration_variants
