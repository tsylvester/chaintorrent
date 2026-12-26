//! Unit tests proving `Aes256CtrErrorKind`, `Aes256CtrErrorReason`, `Aes256CtrError` construction,
//! read-only accessors, and move-only single-use recovery and decomposition for [`super`] (`CR-01`,
//! `CR-07`).

use std::cmp::Ordering;
use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
use cipher_port::declaration::{
    CipherDeclarationError, CipherIdentifier, CipherInputSlot, CipherIvFormDescriptor,
    CipherOperation,
};
use cipher_port::error::{
    CipherAlignmentRefusalReason, CipherCounterOverflowReason, CipherDisposition,
    CipherReceiptRefusalReason, CipherRecoveredSingleUseInputsOverrides,
    build_cipher_recovered_single_use_inputs,
};

use crate::declaration::{
    AES_256_CTR_COUNTER_LAYOUT, AES_256_CTR_IV_BYTES, AES_256_CTR_KEY_BYTES,
    AES_256_CTR_MAX_COUNTER_VALUE,
};

use super::{
    Aes256CtrError, Aes256CtrErrorConstructorParamsOverrides, Aes256CtrErrorKind,
    Aes256CtrErrorPartsOverrides, Aes256CtrErrorReason, build_aes_256_ctr_error_constructor_params,
    build_aes_256_ctr_error_parts,
};

/// Covers: CR-01, CR-07@v3, BRANCH-ERROR-KIND-ORDER-AND-SPELLING
/// Contract: Aes256CtrErrorKind::ALL lists all nine closed variants in strictly ascending derived Ord order matching BTreeSet iteration, and name() plus Display map every variant to its exact distinct lowercase snake-case spelling with zero numeric error codes.
/// Arrange: reversed BTreeSet over Aes256CtrErrorKind::ALL alongside the nine expected snake-case spellings.
/// Act: collect BTreeSet order, compare adjacent pairs via Ord, and evaluate name() and Display for every variant.
/// Assert: BTreeSet matches ALL, every adjacent pair compares Ordering::Less, all nine spellings are distinct lowercase snake-case without digits, and Display equals name().
#[test]
fn error_kind_all_orders_strictly_ascending_and_maps_distinct_names_and_display() {
    // Arrange
    let expected_names = [
        "counter_overflow",
        "alignment_refusal",
        "receipt_refusal",
        "cipher_declaration",
        "secret_wrapper",
        "single_use_wrapper",
        "key_length_mismatch",
        "iv_length_mismatch",
        "keystream_exhausted",
    ];
    let reversed: BTreeSet<Aes256CtrErrorKind> =
        Aes256CtrErrorKind::ALL.into_iter().rev().collect();

    // Act
    let ordered: Vec<Aes256CtrErrorKind> = reversed.into_iter().collect();
    let names: Vec<&'static str> = Aes256CtrErrorKind::ALL
        .into_iter()
        .map(Aes256CtrErrorKind::name)
        .collect();
    let unique_names: BTreeSet<&'static str> = names.iter().copied().collect();
    let displayed: Vec<String> = Aes256CtrErrorKind::ALL
        .iter()
        .map(ToString::to_string)
        .collect();

    // Assert
    assert_eq!(Aes256CtrErrorKind::ALL.len(), 9);
    assert_eq!(ordered.as_slice(), &Aes256CtrErrorKind::ALL);
    for pair in Aes256CtrErrorKind::ALL.windows(2) {
        assert_eq!(pair[0].cmp(&pair[1]), Ordering::Less);
    }
    assert_eq!(names.as_slice(), &expected_names);
    assert_eq!(unique_names.len(), Aes256CtrErrorKind::ALL.len());
    for (name, display) in names.iter().zip(displayed.iter()) {
        assert_eq!(display, name);
        assert!(!name.chars().any(|ch| ch.is_ascii_digit()));
    }
} // error_kind_all_orders_strictly_ascending_and_maps_distinct_names_and_display

/// Covers: CR-01, CR-07@v3, BRANCH-REASON-KIND-PROJECTION, BRANCH-REASON-SOURCE-UPSTREAM, BRANCH-REASON-SOURCE-DIRECT-NONE, BRANCH-REASON-DISPLAY-SECRET-FREE
/// Contract: Aes256CtrErrorReason::kind maps all nine variants 1:1 onto Aes256CtrErrorKind, source() borrows intact upstream errors on upstream variants and returns None on direct variants and direct ReceiptRefusal reasons, and Display emits secret-free non-empty diagnostics.
/// Arrange: ten Aes256CtrErrorReason cases spanning all nine variants plus both upstream-carrying and direct ReceiptRefusal reasons.
/// Act: evaluate kind(), source(), and Display for every case and verify downcast types on upstream sources.
/// Assert: every variant projects its exact Aes256CtrErrorKind, all four upstream cases downcast source() to their exact carried error, all six direct cases return None from source(), and every Display string contains its expected non-secret tokens.
#[test]
fn reason_projects_kind_exposes_upstream_sources_and_renders_secret_free_display() {
    // Arrange
    let cases = [
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-DIRECT-NONE/BRANCH-REASON-DISPLAY-SECRET-FREE:counter_overflow",
            Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::BlockCounterWraparound {
                    counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                    starting_block_index: AES_256_CTR_MAX_COUNTER_VALUE,
                    block_count: 1,
                },
            ),
            Aes256CtrErrorKind::CounterOverflow,
            false,
            "counter overflow",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-DIRECT-NONE/BRANCH-REASON-DISPLAY-SECRET-FREE:alignment_refusal",
            Aes256CtrErrorReason::AlignmentRefusal(CipherAlignmentRefusalReason::EmptySlicePayload),
            Aes256CtrErrorKind::AlignmentRefusal,
            false,
            "alignment refusal",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-UPSTREAM/BRANCH-REASON-DISPLAY-SECRET-FREE:receipt_refusal_direct",
            Aes256CtrErrorReason::ReceiptRefusal {
                slot: CipherInputSlot::InitializationVector,
                reason: CipherReceiptRefusalReason::IvFormUnaccepted {
                    expected_form: CipherIvFormDescriptor::SixtyFourBit,
                    received_form: CipherIvFormDescriptor::NinetySixBit,
                },
            },
            Aes256CtrErrorKind::ReceiptRefusal,
            false,
            "initialization_vector",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-UPSTREAM/BRANCH-REASON-DISPLAY-SECRET-FREE:receipt_refusal_upstream",
            Aes256CtrErrorReason::ReceiptRefusal {
                slot: CipherInputSlot::PieceGroupKey,
                reason: CipherReceiptRefusalReason::SecretWrapper(
                    SecretWrapperError::EmptyDigestKey,
                ),
            },
            Aes256CtrErrorKind::ReceiptRefusal,
            true,
            "piece_group_key",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-UPSTREAM/BRANCH-REASON-DISPLAY-SECRET-FREE:cipher_declaration",
            Aes256CtrErrorReason::CipherDeclaration(CipherDeclarationError::EmptyProductEncoding),
            Aes256CtrErrorKind::CipherDeclaration,
            true,
            "declaration",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-UPSTREAM/BRANCH-REASON-DISPLAY-SECRET-FREE:secret_wrapper",
            Aes256CtrErrorReason::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            Aes256CtrErrorKind::SecretWrapper,
            true,
            "secret wrapper",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-UPSTREAM/BRANCH-REASON-DISPLAY-SECRET-FREE:single_use_wrapper",
            Aes256CtrErrorReason::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                },
            ),
            Aes256CtrErrorKind::SingleUseWrapper,
            true,
            "single-use wrapper",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-DIRECT-NONE/BRANCH-REASON-DISPLAY-SECRET-FREE:key_length_mismatch",
            Aes256CtrErrorReason::KeyLengthMismatch {
                expected_bytes: AES_256_CTR_KEY_BYTES,
                actual_bytes: 16,
            },
            Aes256CtrErrorKind::KeyLengthMismatch,
            false,
            "32",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-DIRECT-NONE/BRANCH-REASON-DISPLAY-SECRET-FREE:iv_length_mismatch",
            Aes256CtrErrorReason::IvLengthMismatch {
                expected_bytes: AES_256_CTR_IV_BYTES,
                actual_bytes: 12,
            },
            Aes256CtrErrorKind::IvLengthMismatch,
            false,
            "12",
        ),
        (
            "BRANCH-REASON-KIND-PROJECTION/BRANCH-REASON-SOURCE-DIRECT-NONE/BRANCH-REASON-DISPLAY-SECRET-FREE:keystream_exhausted",
            Aes256CtrErrorReason::KeystreamExhausted {
                operation: CipherOperation::Decrypt,
                starting_block_index: 99,
                slice_byte_length: 48,
            },
            Aes256CtrErrorKind::KeystreamExhausted,
            false,
            "decrypt",
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(
            |(case_name, reason, expected_kind, expects_source, token)| {
                (
                    *case_name,
                    reason.kind(),
                    *expected_kind,
                    reason.source().is_some(),
                    *expects_source,
                    reason.to_string(),
                    *token,
                )
            },
        )
        .collect();
    let receipt_secret_downcast = cases[3]
        .1
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>())
        .copied();
    let decl_downcast = cases[4]
        .1
        .source()
        .and_then(|src| src.downcast_ref::<CipherDeclarationError>())
        .cloned();
    let secret_downcast = cases[5]
        .1
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>())
        .copied();
    let single_use_downcast = cases[6]
        .1
        .source()
        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>())
        .copied();

    // Assert
    for (case_name, actual_kind, expected_kind, has_source, expects_source, display, token) in
        results
    {
        assert_eq!(actual_kind, expected_kind, "case {case_name}");
        assert_eq!(has_source, expects_source, "case {case_name}");
        assert!(
            display.contains(token),
            "case {case_name}: display `{display}` missing `{token}`"
        );
    }
    assert_eq!(
        receipt_secret_downcast,
        Some(SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        decl_downcast,
        Some(CipherDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(secret_downcast, Some(SecretWrapperError::EmptyDigestKey));
    assert_eq!(
        single_use_downcast,
        Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        })
    );
} // reason_projects_kind_exposes_upstream_sources_and_renders_secret_free_display

/// Covers: CR-01, CR-07@v3, BRANCH-ERROR-CONSTRUCT-WITH-RECOVERY, BRANCH-ERROR-CONSTRUCT-FROM-REASON, BRANCH-ERROR-INSPECT-ACCESSORS, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS, BRANCH-ERROR-DECOMPOSE-INTO-PARTS
/// Contract: Aes256CtrError::new, from_reason, and From preserve all four single-use recovery presence combinations intact across read-only accessors, into_unconsumed_single_use_inputs, and into_parts.
/// Arrange: four presence combinations (neither, key-only, iv-only, both) built through test-support builders plus from_reason and From conversions.
/// Act: construct errors via new, from_reason, and From, inspect every accessor, and consume via into_unconsumed_single_use_inputs and into_parts.
/// Assert: every accessor reports Aes256Ctr, ValueRefusal, exact kind/reason, exact key/IV presence, IV form, and unconsumed_inputs().is_empty(), consumed recovered inputs and parts match expected builders in constant time, and from_reason equals From::from with matching reason and empty unconsumed single-use inputs.
#[test]
fn error_new_from_reason_accessors_and_move_recovery_across_all_presence_combinations() {
    // Arrange
    let reason = Aes256CtrErrorReason::IvLengthMismatch {
        expected_bytes: AES_256_CTR_IV_BYTES,
        actual_bytes: 12,
    };
    let combinations = [
        (
            "BRANCH-ERROR-CONSTRUCT-WITH-RECOVERY/BRANCH-ERROR-INSPECT-ACCESSORS/BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS/BRANCH-ERROR-DECOMPOSE-INTO-PARTS:none",
            false,
            false,
            None,
        ),
        (
            "BRANCH-ERROR-CONSTRUCT-WITH-RECOVERY/BRANCH-ERROR-INSPECT-ACCESSORS/BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS/BRANCH-ERROR-DECOMPOSE-INTO-PARTS:key_only",
            true,
            false,
            None,
        ),
        (
            "BRANCH-ERROR-CONSTRUCT-WITH-RECOVERY/BRANCH-ERROR-INSPECT-ACCESSORS/BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS/BRANCH-ERROR-DECOMPOSE-INTO-PARTS:iv_only",
            false,
            true,
            Some(CipherIvFormDescriptor::SixtyFourBit),
        ),
        (
            "BRANCH-ERROR-CONSTRUCT-WITH-RECOVERY/BRANCH-ERROR-INSPECT-ACCESSORS/BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS/BRANCH-ERROR-DECOMPOSE-INTO-PARTS:both",
            true,
            true,
            Some(CipherIvFormDescriptor::SixtyFourBit),
        ),
    ];

    // Act
    let observations: Vec<_> = combinations
        .into_iter()
        .map(|(case_name, has_key, has_iv, expected_iv_form)| {
            let inputs_for_recover =
                build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
                    piece_group_key: if has_key { None } else { Some(None) },
                    initialization_vector: if has_iv { None } else { Some(None) },
                });
            let expected_recovered =
                build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
                    piece_group_key: if has_key { None } else { Some(None) },
                    initialization_vector: if has_iv { None } else { Some(None) },
                });
            let error_for_recover =
                Aes256CtrError::new(build_aes_256_ctr_error_constructor_params(
                    Aes256CtrErrorConstructorParamsOverrides {
                        reason: Some(reason.clone()),
                        unconsumed_inputs: Some(inputs_for_recover),
                    },
                ));
            let member = error_for_recover.member();
            let disposition = error_for_recover.disposition();
            let kind = error_for_recover.kind();
            let reason_matches = error_for_recover.reason() == &reason;
            let has_any = error_for_recover.has_unconsumed_single_use_inputs();
            let actual_has_key = error_for_recover.has_unconsumed_piece_group_key();
            let actual_has_iv = error_for_recover.has_unconsumed_initialization_vector();
            let actual_iv_form = error_for_recover.unconsumed_initialization_vector_form();
            let inputs_empty = error_for_recover.unconsumed_inputs().is_empty();
            let recovered = error_for_recover.into_unconsumed_single_use_inputs();

            let inputs_for_parts =
                build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
                    piece_group_key: if has_key { None } else { Some(None) },
                    initialization_vector: if has_iv { None } else { Some(None) },
                });
            let expected_parts = build_aes_256_ctr_error_parts(Aes256CtrErrorPartsOverrides {
                reason: Some(reason.clone()),
                unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                    CipherRecoveredSingleUseInputsOverrides {
                        piece_group_key: if has_key { None } else { Some(None) },
                        initialization_vector: if has_iv { None } else { Some(None) },
                    },
                )),
            });
            let actual_parts = Aes256CtrError::new(build_aes_256_ctr_error_constructor_params(
                Aes256CtrErrorConstructorParamsOverrides {
                    reason: Some(reason.clone()),
                    unconsumed_inputs: Some(inputs_for_parts),
                },
            ))
            .into_parts();
            (
                case_name,
                has_key,
                has_iv,
                expected_iv_form,
                member,
                disposition,
                kind,
                reason_matches,
                has_any,
                actual_has_key,
                actual_has_iv,
                actual_iv_form,
                inputs_empty,
                recovered,
                expected_recovered,
                actual_parts,
                expected_parts,
            )
        })
        .collect();
    let from_reason = Aes256CtrError::from_reason(reason.clone());
    let from_trait = Aes256CtrError::from(reason.clone());
    let from_equal = from_reason == from_trait;
    let from_reason_has_inputs = from_reason.has_unconsumed_single_use_inputs();
    let from_reason_matches = from_reason.reason() == &reason;
    let from_trait_recovered_empty = from_trait.into_unconsumed_single_use_inputs().is_empty();

    // Assert
    for (
        case_name,
        has_key,
        has_iv,
        expected_iv_form,
        member,
        disposition,
        kind,
        reason_matches,
        has_any,
        actual_has_key,
        actual_has_iv,
        actual_iv_form,
        inputs_empty,
        recovered,
        expected_recovered,
        actual_parts,
        expected_parts,
    ) in observations
    {
        assert_eq!(member, CipherIdentifier::Aes256Ctr, "case {case_name}");
        assert_eq!(
            disposition,
            CipherDisposition::ValueRefusal,
            "case {case_name}"
        );
        assert_eq!(
            kind,
            Aes256CtrErrorKind::IvLengthMismatch,
            "case {case_name}"
        );
        assert!(reason_matches, "case {case_name}");
        assert_eq!(has_any, has_key || has_iv, "case {case_name}");
        assert_eq!(actual_has_key, has_key, "case {case_name}");
        assert_eq!(actual_has_iv, has_iv, "case {case_name}");
        assert_eq!(actual_iv_form, expected_iv_form, "case {case_name}");
        assert_eq!(inputs_empty, !(has_key || has_iv), "case {case_name}");
        assert_eq!(recovered, expected_recovered, "case {case_name}");
        assert_eq!(actual_parts, expected_parts, "case {case_name}");
    }
    assert!(from_equal);
    assert!(!from_reason_has_inputs);
    assert!(from_reason_matches);
    assert!(from_trait_recovered_empty);
} // error_new_from_reason_accessors_and_move_recovery_across_all_presence_combinations
