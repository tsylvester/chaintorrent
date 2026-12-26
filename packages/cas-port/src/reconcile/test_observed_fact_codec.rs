//! Unit tests for `CasObservedFactFrame` encoding, decoding, and malformed frame rejection in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCommitmentError, build_ct_merkle_512_root,
};

use crate::declaration::{
    CasDeclarationDomain, CasDeclarationError, CasOperationKind, CasReadOnlyOperationKind,
};
use crate::error::CasIrreversibleOperationTarget;

use super::interface::{
    CasObservedFactFrame, CasObservedFactFrameConstructorParams, CasObservedFactFrameTryNewReturn,
    CasReconcileOutcomeCodecError, CasRootTargetedOperationKind, CasValidObservedFactParams,
    MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES,
};
use super::mock::{
    CasObservedFactFrameConstructorParamsOverrides,
    build_cas_observed_fact_frame_constructor_params,
};

struct MalformedObservedFactCase<'a> {
    name: &'static str,
    branch: &'static str,
    params: CasObservedFactFrameConstructorParams<'a>,
    expected_error: CasReconcileOutcomeCodecError,
}

struct EvaluatedMalformedObservedFactCase {
    name: &'static str,
    branch: &'static str,
    actual: CasObservedFactFrameTryNewReturn,
    expected_error: CasReconcileOutcomeCodecError,
}

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-OBSERVED-FACT-FROM-VALID-AND-ENCODE, BRANCH-OBSERVED-FACT-TRY-NEW
/// Contract: CasObservedFactFrame::from_valid encodes 3-byte rootless and 67-byte root-bearing V1 frames, and try_new decodes valid frames while failing closed on every malformed encoding.
/// Arrange: rootless and root-bearing CasValidObservedFactParams plus malformed byte slices covering empty, > 67, unknown version, read-only op, unknown op, truncated, invalid bool, root on EnforceQuotaEviction, all-zero root, and trailing bytes.
/// Act: encode and decode valid frames and invoke CasObservedFactFrame::try_new across all malformed slices.
/// Assert: valid frames round-trip with exact byte lengths and projections, and every malformed slice returns its exact CasReconcileOutcomeCodecError variant.
#[test]
fn observed_fact_frame_encodes_decodes_and_refuses_malformed_frames() {
    // Arrange
    let root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x4D_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let with_root = CasObservedFactFrame::from_valid(CasValidObservedFactParams::RootTargeted {
        operation: CasRootTargetedOperationKind::PinProject,
        target_root: Some(root),
    });
    let rootless_evict =
        CasObservedFactFrame::from_valid(CasValidObservedFactParams::EnforceQuotaEviction);
    let default_params = build_cas_observed_fact_frame_constructor_params(Default::default());
    let oversized = [1_u8; MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES.saturating_add(1)];
    let mut zero_root_frame = vec![1_u8, CasOperationKind::CommitArtifact.wire_code(), 1_u8];
    zero_root_frame.extend_from_slice(&[0_u8; MERKLE_ROOT_BYTE_LENGTH]);
    let mut root_on_evict = vec![
        1_u8,
        CasOperationKind::EnforceQuotaEviction.wire_code(),
        1_u8,
    ];
    root_on_evict.extend_from_slice(&root.to_bytes());
    let read_only_frame = [1_u8, CasOperationKind::InspectCachePolicy.wire_code(), 0_u8];

    let malformed_cases = [
        MalformedObservedFactCase {
            name: "empty_payload",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&[]),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::EmptyOutcomeSlotPayload,
        },
        MalformedObservedFactCase {
            name: "oversized_payload",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&oversized),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::OutcomeSlotPayloadExceedsMaximum {
                actual_bytes: MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES.saturating_add(1),
                max_bytes: MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES,
            },
        },
        MalformedObservedFactCase {
            name: "unsupported_version",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&[2_u8, 1_u8, 0_u8]),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::UnsupportedOutcomeEncodingVersion {
                unsupported_wire_code: 2_u8,
            },
        },
        MalformedObservedFactCase {
            name: "read_only_operation",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&read_only_frame),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                operation: CasReadOnlyOperationKind::InspectCachePolicy,
            },
        },
        MalformedObservedFactCase {
            name: "unknown_operation_wire_code",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&[1_u8, 88_u8, 0_u8]),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::Declaration(Box::new(
                CasDeclarationError::UnknownWireCode {
                    domain: CasDeclarationDomain::OperationKind,
                    wire_code: 88_u8,
                },
            )),
        },
        MalformedObservedFactCase {
            name: "truncated_before_flag",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&[1_u8, 1_u8]),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::TruncatedOutcomeFrame,
        },
        MalformedObservedFactCase {
            name: "invalid_boolean_flag",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&[1_u8, 1_u8, 3_u8]),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::InvalidBooleanFlag { raw_byte: 3_u8 },
        },
        MalformedObservedFactCase {
            name: "root_on_rootless_eviction",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&root_on_evict),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::UnexpectedTargetRootOnRootlessOperation,
        },
        MalformedObservedFactCase {
            name: "all_zero_target_root",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&zero_root_frame),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::MerkleCommitment(Box::new(
                MerkleCommitmentError::AllZeroMerkleRoot {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                },
            )),
        },
        MalformedObservedFactCase {
            name: "trailing_bytes",
            branch: "BRANCH-OBSERVED-FACT-TRY-NEW",
            params: build_cas_observed_fact_frame_constructor_params(
                CasObservedFactFrameConstructorParamsOverrides {
                    encoded_bytes: Some(&[1_u8, 1_u8, 0_u8, 0xAA]),
                },
            ),
            expected_error: CasReconcileOutcomeCodecError::TrailingOutcomeBytes {
                remaining_bytes: 1,
            },
        },
    ];

    // Act
    let with_root_bytes = with_root.encode_fact_bytes();
    let rootless_bytes = rootless_evict.encode_fact_bytes();
    let decoded_with_root =
        CasObservedFactFrame::try_new(build_cas_observed_fact_frame_constructor_params(
            CasObservedFactFrameConstructorParamsOverrides {
                encoded_bytes: Some(&with_root_bytes),
            },
        ))
        .expect("67-byte observed fact decodes");
    let decoded_rootless =
        CasObservedFactFrame::try_new(build_cas_observed_fact_frame_constructor_params(
            CasObservedFactFrameConstructorParamsOverrides {
                encoded_bytes: Some(&rootless_bytes),
            },
        ))
        .expect("3-byte observed fact decodes");
    let decoded_default = CasObservedFactFrame::try_new(default_params)
        .expect("default builder observed fact decodes");
    let malformed_outcomes: Vec<EvaluatedMalformedObservedFactCase> = malformed_cases
        .into_iter()
        .map(|case| EvaluatedMalformedObservedFactCase {
            name: case.name,
            branch: case.branch,
            actual: CasObservedFactFrame::try_new(case.params),
            expected_error: case.expected_error,
        })
        .collect();

    // Assert
    assert_eq!(with_root_bytes.len(), MAX_CAS_RECONCILE_OBSERVED_FACT_BYTES);
    assert_eq!(rootless_bytes.len(), 3);
    assert_eq!(decoded_with_root, with_root);
    assert_eq!(
        decoded_with_root.operation_kind(),
        CasOperationKind::PinProject
    );
    assert_eq!(decoded_with_root.target_root(), Some(root));
    assert_eq!(decoded_rootless, rootless_evict);
    assert_eq!(
        decoded_rootless.irreversible_target(),
        CasIrreversibleOperationTarget::EnforceQuotaEviction
    );
    assert_eq!(decoded_rootless.target_root(), None);
    assert_eq!(
        decoded_default.operation_kind(),
        CasOperationKind::CommitArtifact
    );
    assert_eq!(decoded_default.target_root(), None);
    for case in malformed_outcomes {
        assert_eq!(
            case.actual,
            Err(case.expected_error),
            "case {} ({})",
            case.name,
            case.branch
        );
    }
} // observed_fact_frame_encodes_decodes_and_refuses_malformed_frames
