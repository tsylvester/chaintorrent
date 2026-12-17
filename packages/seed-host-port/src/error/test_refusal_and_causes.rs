//! Unit tests for [`super::SeedHostRefusalDetail`] and [`super::SeedHostErrorCause`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    SeedHostCapacityQuotaOverrides, SeedHostDeclarationError, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInputSlot, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOutputSlot, build_seed_host_capacity_quota,
};

use super::{
    SampleSeedHostMemberError, SampleSeedHostMemberErrorOverrides, SeedHostBoundaryError,
    SeedHostCustodyChallengeFailureDetailOverrides, SeedHostDisposition, SeedHostErrorCause,
    SeedHostErrorCauseKind, SeedHostHoldingConflictDetailOverrides, SeedHostRefusalDetail,
    SeedHostSlotBoundary, SeedHostValidationError, build_sample_seed_host_member_error,
    build_seed_host_custody_challenge_failure_detail, build_seed_host_holding_conflict_detail,
};

struct RefusalDetailCase<'a> {
    name: &'static str,
    detail: SeedHostRefusalDetail,
    expected_mask: [bool; 4],
    expected_recovery: bool,
    expected_boundary: Option<&'a SeedHostBoundaryError>,
    expected_token: &'static str,
}

struct EvaluatedRefusalDetailCase<'a> {
    name: &'static str,
    actual_mask: [bool; 4],
    actual_recovery: bool,
    actual_boundary: Option<&'a SeedHostBoundaryError>,
    rendered: String,
    expected_mask: [bool; 4],
    expected_recovery: bool,
    expected_boundary: Option<&'a SeedHostBoundaryError>,
    expected_token: &'static str,
}

/// Covers: SW-03, SW-04, BRANCH-REFUSAL-DETAIL-DISPOSITION-AND-RECOVERY-CLASSIFICATION
/// Contract: SeedHostRefusalDetail classifies admits_disposition across all four failure dispositions, returns false from admits_single_use_recovery solely on ReplayedFailure and AlreadyClaimedSingleUseOutput, returns Some(&SeedHostBoundaryError) solely on BoundaryValidation, and formats canonical secret-free Display diagnostics across every variant.
/// Arrange: a 14-row table covering Input and Output ReceiptFormRefusal plus all twelve remaining SeedHostRefusalDetail variants.
/// Act: evaluate admits_disposition across SeedHostDisposition::ALL, admits_single_use_recovery, boundary_error, and Display::to_string on each row.
/// Assert: every row matches its exact [ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure] admissibility mask, single-use recovery flag, boundary_error presence, and canonical Display token.
#[test]
fn refusal_detail_classifies_dispositions_single_use_recovery_boundary_error_and_display() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let boundary_source =
        SeedHostBoundaryError::Declaration(SeedHostDeclarationError::ZeroDeduplicationIdentity);
    let cases: [RefusalDetailCase<'_>; 14] = [
        RefusalDetailCase {
            name: "receipt_form_input",
            detail: SeedHostRefusalDetail::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot),
            },
            expected_mask: [true, false, false, false],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "input:target_root",
        },
        RefusalDetailCase {
            name: "receipt_form_output",
            detail: SeedHostRefusalDetail::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Output(SeedHostOutputSlot::Root),
            },
            expected_mask: [true, true, true, true],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "output:emitted_root",
        },
        RefusalDetailCase {
            name: "boundary_validation",
            detail: SeedHostRefusalDetail::BoundaryValidation {
                slot: Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::Outboard)),
                source: boundary_source.clone(),
            },
            expected_mask: [true, true, true, true],
            expected_recovery: true,
            expected_boundary: Some(&boundary_source),
            expected_token: "input:outboard",
        },
        RefusalDetailCase {
            name: "authority_scope_denied",
            detail: SeedHostRefusalDetail::AuthorityScopeDenied {
                operation: SeedHostOperationKind::EvictVoluntary,
                object_role: Some(SeedHostObjectRole::Ciphertext),
                holding_kind: Some(SeedHostHoldingKind::Voluntary),
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            expected_mask: [true, false, false, false],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "evict_voluntary",
        },
        RefusalDetailCase {
            name: "unselected_identifier",
            detail: SeedHostRefusalDetail::UnselectedIdentifier {
                identifier: SeedHostIdentifier::Rqbit,
            },
            expected_mask: [true, false, false, false],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "rqbit",
        },
        RefusalDetailCase {
            name: "replayed_failure",
            detail: SeedHostRefusalDetail::ReplayedFailure {
                stage_key,
                outcome: build_settlement_outcome_envelope(
                    SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                ),
            },
            expected_mask: [true, false, true, false],
            expected_recovery: false,
            expected_boundary: None,
            expected_token: "replayed",
        },
        RefusalDetailCase {
            name: "live_lease_conflict",
            detail: SeedHostRefusalDetail::LiveLeaseConflict {
                stage_key,
                active_fencing_token: build_fencing_token(
                    FencingTokenConstructorParamsOverrides::default(),
                ),
            },
            expected_mask: [true, true, false, false],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "lease",
        },
        RefusalDetailCase {
            name: "superseded_lease_token",
            detail: SeedHostRefusalDetail::SupersededLeaseToken {
                stage_key,
                presented_token: build_fencing_token(FencingTokenConstructorParamsOverrides {
                    sequence: Some(1_u64),
                }),
                current_grant: build_fencing_token(FencingTokenConstructorParamsOverrides {
                    sequence: Some(2_u64),
                }),
            },
            expected_mask: [false, true, true, true],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "superseded",
        },
        RefusalDetailCase {
            name: "resume_custody_not_found",
            detail: SeedHostRefusalDetail::ResumeCustodyNotFound { stage_key },
            expected_mask: [true, true, false, false],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "resume",
        },
        RefusalDetailCase {
            name: "key_payload_mismatch",
            detail: SeedHostRefusalDetail::KeyPayloadMismatch {
                stage_key,
                recorded_fingerprint: build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides::default(),
                ),
                presented_fingerprint: build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides {
                        digest: Some(build_keyed_digest(KeyedDigestOverrides {
                            bytes: Some([0x3C_u8; KEYED_DIGEST_BYTE_LENGTH]),
                        })),
                    },
                ),
            },
            expected_mask: [true, false, false, false],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "fingerprint",
        },
        RefusalDetailCase {
            name: "already_claimed_output",
            detail: SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput {
                stage_key,
                ticket_form: SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::DeploymentId,
                    declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                },
            },
            expected_mask: [true, false, false, false],
            expected_recovery: false,
            expected_boundary: None,
            expected_token: "deployment_id",
        },
        RefusalDetailCase {
            name: "capacity_quota_exceeded",
            detail: SeedHostRefusalDetail::CapacityQuotaExceeded {
                quota: build_seed_host_capacity_quota(SeedHostCapacityQuotaOverrides::default()),
                obligated_bytes: 512,
                voluntary_bytes: 256,
                requested_additional_bytes: 1_024,
            },
            expected_mask: [true, false, false, false],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "quota",
        },
        RefusalDetailCase {
            name: "holding_state_conflict",
            detail: SeedHostRefusalDetail::HoldingStateConflict(
                build_seed_host_holding_conflict_detail(
                    SeedHostHoldingConflictDetailOverrides::default(),
                ),
            ),
            expected_mask: [true, true, true, true],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "obligated_holding_non_evictable",
        },
        RefusalDetailCase {
            name: "custody_challenge_failed",
            detail: SeedHostRefusalDetail::CustodyChallengeFailed(
                build_seed_host_custody_challenge_failure_detail(
                    SeedHostCustodyChallengeFailureDetailOverrides::default(),
                ),
            ),
            expected_mask: [true, true, true, true],
            expected_recovery: true,
            expected_boundary: None,
            expected_token: "merkle_authentication_invalid",
        },
    ];

    // Act
    let evaluated: Vec<EvaluatedRefusalDetailCase<'_>> = cases
        .iter()
        .map(|case| EvaluatedRefusalDetailCase {
            name: case.name,
            actual_mask: SeedHostDisposition::ALL.map(|d| case.detail.admits_disposition(d)),
            actual_recovery: case.detail.admits_single_use_recovery(),
            actual_boundary: case.detail.boundary_error(),
            rendered: case.detail.to_string(),
            expected_mask: case.expected_mask,
            expected_recovery: case.expected_recovery,
            expected_boundary: case.expected_boundary,
            expected_token: case.expected_token,
        })
        .collect();

    // Assert
    for row in evaluated {
        assert_eq!(
            row.actual_mask, row.expected_mask,
            "{}: disposition mask",
            row.name
        );
        assert_eq!(
            row.actual_recovery, row.expected_recovery,
            "{}: recovery",
            row.name
        );
        assert_eq!(
            row.actual_boundary, row.expected_boundary,
            "{}: boundary_error",
            row.name
        );
        assert!(
            row.rendered.contains(row.expected_token),
            "{}: rendered={}",
            row.name,
            row.rendered
        );
    }
} // refusal_detail_classifies_dispositions_single_use_recovery_boundary_error_and_display

/// Covers: SW-03, BRANCH-CAUSE-OPAQUE-MEMBER-SOURCE-AND-DOWNCAST, BRANCH-CAUSE-REFUSAL-DETAIL-PROJECTION
/// Contract: SeedHostErrorCause::from_member_source boxes thread-safe member errors with downcast_member_source recovery and universal disposition admissibility, while RefusalDetail projects Some(&SeedHostRefusalDetail) and delegates disposition admissibility and Display.
/// Arrange: a SampleSeedHostMemberError wrapped via from_member_source and an UnselectedIdentifier SeedHostRefusalDetail wrapped in SeedHostErrorCause::RefusalDetail.
/// Act: inspect kind, member_source, downcast_member_source::<SampleSeedHostMemberError>, downcast_member_source::<SeedHostValidationError>, refusal_detail, admits_disposition across ALL dispositions, and Display on both causes.
/// Assert: MemberSource projects MemberSource kind, recovers Some(&member_error) on matching type and None on distinct type, returns None refusal_detail, admits all four dispositions, and renders member_error Display; RefusalDetail projects RefusalDetail kind, None member_source/downcast, Some(&detail), admits ValueRefusal alone, and renders detail Display.
#[test]
fn error_cause_projects_opaque_member_source_downcast_and_refusal_detail() {
    // Arrange
    let member_error = build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        detail: Some(String::from("daemon peer stream closed")),
    });
    let detail = SeedHostRefusalDetail::UnselectedIdentifier {
        identifier: SeedHostIdentifier::Rqbit,
    };

    // Act
    let member_cause = SeedHostErrorCause::from_member_source(member_error.clone());
    let detail_cause = SeedHostErrorCause::from_refusal_detail(detail.clone());
    let detail_from_cause = SeedHostErrorCause::from(detail.clone());
    let member_dispositions = SeedHostDisposition::ALL.map(|d| member_cause.admits_disposition(d));
    let detail_dispositions = SeedHostDisposition::ALL.map(|d| detail_cause.admits_disposition(d));

    // Assert
    assert_eq!(member_cause.kind(), SeedHostErrorCauseKind::MemberSource);
    assert!(member_cause.member_source().is_some());
    assert_eq!(
        member_cause.downcast_member_source::<SampleSeedHostMemberError>(),
        Some(&member_error)
    );
    assert_eq!(
        member_cause.downcast_member_source::<SeedHostValidationError>(),
        None
    );
    assert_eq!(member_cause.refusal_detail(), None);
    assert_eq!(member_dispositions, [true, true, true, true]);
    assert_eq!(member_cause.to_string(), member_error.to_string());

    assert_eq!(detail_cause.kind(), SeedHostErrorCauseKind::RefusalDetail);
    assert!(detail_cause.member_source().is_none());
    assert_eq!(
        detail_cause.downcast_member_source::<SampleSeedHostMemberError>(),
        None
    );
    assert_eq!(detail_cause.refusal_detail(), Some(&detail));
    assert_eq!(detail_from_cause.refusal_detail(), Some(&detail));
    assert_eq!(detail_dispositions, [true, false, false, false]);
    assert_eq!(detail_cause.to_string(), detail.to_string());
} // error_cause_projects_opaque_member_source_downcast_and_refusal_detail
