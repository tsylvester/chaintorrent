//! Unit tests for `CasOutcomeSlotFrame` fail-closed decoding of malformed outcome-slot byte frames in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;

use crate::declaration::{
    CasDeclarationDomain, CasDeclarationError, CasOperationKind,
    CasProjectPinIdConstructorParamsOverrides, CasReadOnlyOperationKind, build_cas_project_pin_id,
};
use crate::port::{
    CasCommitVisibility, CasOutput, CasPinProjectOutputOverrides, CasPortValidationError,
    MAX_CAS_EVICTION_WARNING_RECORDS, build_cas_compensate_commit_output,
    build_cas_enforce_quota_eviction_output, build_cas_finalize_commit_output,
    build_cas_pin_project_output,
};

use super::interface::{
    CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1, CasOutcomeSlotFrame,
    CasOutcomeSlotFrameConstructorParams, CasOutcomeSlotFrameTryNewReturn, CasOutcomeSlotSource,
    CasReconcileOutcomeCodecError, MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES,
    MAX_CAS_RECONCILE_PINNED_PROJECTS,
};
use super::mock::{
    CasOutcomeSlotFrameOverrides, build_cas_outcome_slot_frame,
    build_cas_outcome_slot_frame_constructor_params,
};

struct MalformedOutcomeDecodeCase<'a> {
    name: &'static str,
    branch: &'static str,
    params: CasOutcomeSlotFrameConstructorParams<'a>,
    expected_error: CasReconcileOutcomeCodecError,
}

struct EvaluatedMalformedOutcomeDecodeCase {
    name: &'static str,
    branch: &'static str,
    actual: CasOutcomeSlotFrameTryNewReturn,
    expected_error: CasReconcileOutcomeCodecError,
}

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-OUTCOME-DECODE-EMPTY-OR-OVERSIZED, BRANCH-OUTCOME-DECODE-UNSUPPORTED-VERSION, BRANCH-OUTCOME-DECODE-OPERATION-INVALID-OR-MISMATCHED, BRANCH-OUTCOME-DECODE-MALFORMED-FRAME-OR-RECEIPT
/// Contract: CasOutcomeSlotFrame::try_new(EncodedSlot) fails closed on empty/oversized slices, unknown versions, read-only/truncated/unknown/mismatched ops, trailing bytes, invalid booleans, zero fencing tokens, excessive or non-canonical pins, excessive eviction warnings, and invalid receipts.
/// Arrange: valid encoded PinProject, CompensateCommit, EnforceQuotaEviction, and FinalizeCommit frames mutated into each malformed class.
/// Act: invoke CasOutcomeSlotFrame::try_new(EncodedSlot) across all malformed byte slices.
/// Assert: each malformed frame returns the exact expected CasReconcileOutcomeCodecError variant.
#[test]
fn outcome_frame_decode_refuses_all_malformed_inputs() {
    // Arrange
    let oversized = vec![
        CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1;
        MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES.saturating_add(1)
    ];
    let base_comp_output =
        CasOutput::CompensateCommit(build_cas_compensate_commit_output(Default::default()));
    let comp_frame = build_cas_outcome_slot_frame(CasOutcomeSlotFrameOverrides {
        cas_output: Some(base_comp_output),
    });
    let comp_bytes = comp_frame.as_encoded_bytes().to_vec();

    let mut comp_trailing = comp_bytes.clone();
    comp_trailing.push(0xFF);
    let mut comp_zero_token = comp_bytes.clone();
    comp_zero_token[2..10].copy_from_slice(&0_u64.to_le_bytes());

    let pin_a = build_cas_project_pin_id(CasProjectPinIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; 64]),
    });
    let pin_b = build_cas_project_pin_id(CasProjectPinIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; 64]),
    });
    let pin_output =
        CasOutput::PinProject(build_cas_pin_project_output(CasPinProjectOutputOverrides {
            project_pin_id: Some(pin_a),
            resolving_projects: Some(BTreeSet::from([pin_a, pin_b])),
            ..Default::default()
        }));
    let pin_frame = build_cas_outcome_slot_frame(CasOutcomeSlotFrameOverrides {
        cas_output: Some(pin_output),
    });
    let mut pin_non_canonical = pin_frame.as_encoded_bytes().to_vec();
    let len = pin_non_canonical.len();
    let second_start = len.saturating_sub(64);
    let first_start = len.saturating_sub(128);
    let first_copy = pin_non_canonical[first_start..second_start].to_vec();
    let second_copy = pin_non_canonical[second_start..len].to_vec();
    pin_non_canonical[first_start..second_start].copy_from_slice(&second_copy);
    pin_non_canonical[second_start..len].copy_from_slice(&first_copy);

    let mut pin_excessive_count = pin_frame.as_encoded_bytes().to_vec();
    let count_offset = first_start.saturating_sub(4);
    pin_excessive_count[count_offset..first_start].copy_from_slice(
        &u32::try_from(MAX_CAS_RECONCILE_PINNED_PROJECTS.saturating_add(1))
            .expect("fits u32")
            .to_le_bytes(),
    );

    let evict_output = CasOutput::EnforceQuotaEviction(build_cas_enforce_quota_eviction_output(
        Default::default(),
    ));
    let evict_frame = build_cas_outcome_slot_frame(CasOutcomeSlotFrameOverrides {
        cas_output: Some(evict_output),
    });
    let mut evict_bad_bool = evict_frame.as_encoded_bytes().to_vec();
    evict_bad_bool[12] = 2_u8;
    let mut evict_too_many_warnings = evict_frame.as_encoded_bytes().to_vec();
    let w_offset = evict_too_many_warnings.len().saturating_sub(4);
    evict_too_many_warnings[w_offset..].copy_from_slice(
        &u32::try_from(MAX_CAS_EVICTION_WARNING_RECORDS.saturating_add(1))
            .expect("fits u32")
            .to_le_bytes(),
    );

    let finalize_output =
        CasOutput::FinalizeCommit(build_cas_finalize_commit_output(Default::default()));
    let finalize_frame = build_cas_outcome_slot_frame(CasOutcomeSlotFrameOverrides {
        cas_output: Some(finalize_output),
    });
    let mut finalize_provisional_bytes = finalize_frame.as_encoded_bytes().to_vec();
    // Offset: 1 (ver) + 1 (op) + 8 (token) + 1 (codec) + 64 (root) + 8 (tarball_byte_length) = 83 (commit_visibility)
    finalize_provisional_bytes[83] = CasCommitVisibility::ProvisionalAwaitingFinalizer.wire_code();

    let cases = [
        MalformedOutcomeDecodeCase {
            name: "empty_payload",
            branch: "BRANCH-OUTCOME-DECODE-EMPTY-OR-OVERSIZED",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::CompensateCommit,
                    encoded_bytes: &[],
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::EmptyOutcomeSlotPayload,
        },
        MalformedOutcomeDecodeCase {
            name: "oversized_payload",
            branch: "BRANCH-OUTCOME-DECODE-EMPTY-OR-OVERSIZED",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::CompensateCommit,
                    encoded_bytes: &oversized,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::OutcomeSlotPayloadExceedsMaximum {
                actual_bytes: MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES.saturating_add(1),
                max_bytes: MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES,
            },
        },
        MalformedOutcomeDecodeCase {
            name: "unsupported_zero_version",
            branch: "BRANCH-OUTCOME-DECODE-UNSUPPORTED-VERSION",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::CompensateCommit,
                    encoded_bytes: &[0_u8, 3_u8],
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::UnsupportedOutcomeEncodingVersion {
                unsupported_wire_code: 0_u8,
            },
        },
        MalformedOutcomeDecodeCase {
            name: "read_only_expected_operation",
            branch: "BRANCH-OUTCOME-DECODE-OPERATION-INVALID-OR-MISMATCHED",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::ServeHit,
                    encoded_bytes: &[1_u8, 4_u8],
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                operation: CasReadOnlyOperationKind::ServeHit,
            },
        },
        MalformedOutcomeDecodeCase {
            name: "truncated_before_operation_code",
            branch: "BRANCH-OUTCOME-DECODE-OPERATION-INVALID-OR-MISMATCHED",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::CompensateCommit,
                    encoded_bytes: &[1_u8],
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::TruncatedOutcomeFrame,
        },
        MalformedOutcomeDecodeCase {
            name: "unknown_operation_wire_code",
            branch: "BRANCH-OUTCOME-DECODE-OPERATION-INVALID-OR-MISMATCHED",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::CompensateCommit,
                    encoded_bytes: &[1_u8, 99_u8],
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::Declaration(Box::new(
                CasDeclarationError::UnknownWireCode {
                    domain: CasDeclarationDomain::OperationKind,
                    wire_code: 99_u8,
                },
            )),
        },
        MalformedOutcomeDecodeCase {
            name: "operation_mismatch",
            branch: "BRANCH-OUTCOME-DECODE-OPERATION-INVALID-OR-MISMATCHED",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::FinalizeCommit,
                    encoded_bytes: &comp_bytes,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::OperationMismatch {
                expected_operation: CasOperationKind::FinalizeCommit,
                decoded_operation: CasOperationKind::CompensateCommit,
            },
        },
        MalformedOutcomeDecodeCase {
            name: "trailing_bytes",
            branch: "BRANCH-OUTCOME-DECODE-MALFORMED-FRAME-OR-RECEIPT",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::CompensateCommit,
                    encoded_bytes: &comp_trailing,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::TrailingOutcomeBytes {
                remaining_bytes: 1,
            },
        },
        MalformedOutcomeDecodeCase {
            name: "zero_fencing_token",
            branch: "BRANCH-OUTCOME-DECODE-MALFORMED-FRAME-OR-RECEIPT",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::CompensateCommit,
                    encoded_bytes: &comp_zero_token,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::IdempotencyPrimitive(Box::new(
                IdempotencyPrimitiveError::ZeroFencingToken,
            )),
        },
        MalformedOutcomeDecodeCase {
            name: "non_canonical_pin_order",
            branch: "BRANCH-OUTCOME-DECODE-MALFORMED-FRAME-OR-RECEIPT",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::PinProject,
                    encoded_bytes: &pin_non_canonical,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::NonCanonicalPinnedProjectOrder,
        },
        MalformedOutcomeDecodeCase {
            name: "excessive_pin_count",
            branch: "BRANCH-OUTCOME-DECODE-MALFORMED-FRAME-OR-RECEIPT",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::PinProject,
                    encoded_bytes: &pin_excessive_count,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::PinnedProjectCountExceedsMaximum {
                actual_count: MAX_CAS_RECONCILE_PINNED_PROJECTS.saturating_add(1),
                max_count: MAX_CAS_RECONCILE_PINNED_PROJECTS,
            },
        },
        MalformedOutcomeDecodeCase {
            name: "invalid_boolean_flag",
            branch: "BRANCH-OUTCOME-DECODE-MALFORMED-FRAME-OR-RECEIPT",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::EnforceQuotaEviction,
                    encoded_bytes: &evict_bad_bool,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::InvalidBooleanFlag { raw_byte: 2_u8 },
        },
        MalformedOutcomeDecodeCase {
            name: "excessive_eviction_warning_count",
            branch: "BRANCH-OUTCOME-DECODE-MALFORMED-FRAME-OR-RECEIPT",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::EnforceQuotaEviction,
                    encoded_bytes: &evict_too_many_warnings,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::EvictionWarningCountExceedsMaximum {
                actual_count: MAX_CAS_EVICTION_WARNING_RECORDS.saturating_add(1),
                max_count: MAX_CAS_EVICTION_WARNING_RECORDS,
            },
        },
        MalformedOutcomeDecodeCase {
            name: "invalid_reconstructed_receipt",
            branch: "BRANCH-OUTCOME-DECODE-MALFORMED-FRAME-OR-RECEIPT",
            params: build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: CasOperationKind::FinalizeCommit,
                    encoded_bytes: &finalize_provisional_bytes,
                },
                Default::default(),
            ),
            expected_error: CasReconcileOutcomeCodecError::PortValidation(Box::new(
                CasPortValidationError::FinalizedCommitRemainsProvisional,
            )),
        },
    ];

    // Act
    let evaluated: Vec<EvaluatedMalformedOutcomeDecodeCase> = cases
        .into_iter()
        .map(|case| EvaluatedMalformedOutcomeDecodeCase {
            name: case.name,
            branch: case.branch,
            actual: CasOutcomeSlotFrame::try_new(case.params),
            expected_error: case.expected_error,
        })
        .collect();

    // Assert
    for case in evaluated {
        assert_eq!(
            case.actual,
            Err(case.expected_error),
            "case {} ({})",
            case.name,
            case.branch
        );
    }
} // outcome_frame_decode_refuses_all_malformed_inputs
