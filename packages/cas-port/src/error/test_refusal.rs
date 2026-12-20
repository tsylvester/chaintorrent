//! Unit tests for refusal subset widening, 21-arm `CasRefusalDetail::into_narrowing`, and `CasRefusalDetail::recovery_action` across all seven recovery branches in [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, build_execution_stage_idempotency_key, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MerkleCodecKind, MerkleRootForm,
    build_ct_merkle_512_root,
};

use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionWarningKind, CasHitAccessBoundaryForm, CasIdentifier,
    CasInputSlotName, CasPinFormDescriptor, CasSymlinkPolicyForm, build_cas_project_pin_id,
    build_cas_quota_bytes, build_cas_tarball_byte_limit,
};

use super::interface::{
    CasPostCustodyEligibleRefusalDetail, CasRecoveryAction, CasRefusalDetail,
    CasRefusalDetailNarrowing, CasTicketEligibleRefusalDetail,
    CasTicketlessIrreversibleRefusalDetail,
};

/// Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-REFUSAL-SUBSET-WIDEN, BRANCH-REFUSAL-NARROW-PARTITION
/// Contract: all 15 CasTicketEligibleRefusalDetail, 3 CasTicketlessIrreversibleRefusalDetail, and 2 CasPostCustodyEligibleRefusalDetail arms widen infallibly to CasRefusalDetail, and all 21 CasRefusalDetail variants partition back cleanly via into_narrowing preserving all carried fields.
/// Arrange: all 15 ticket-eligible variants, all 3 ticketless irreversible variants, post-custody samples, and the remaining 3 direct CasRefusalDetail variants (UnselectedIdentifier, ResumeByKeyRefusedOnReadOnlyOperation, LiveLeaseConflict).
/// Act: widen every subset variant via into_refusal_detail and consume all 21 CasRefusalDetail variants via into_narrowing.
/// Assert: every widened variant preserves all fields and narrows back to its exact CasRefusalDetailNarrowing arm.
#[test]
fn refusal_subsets_widen_and_all_twenty_one_details_narrow_bijectively() {
    // Arrange
    let expected_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x1A_u8; 64]),
    });
    let computed_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x2B_u8; 64]),
    });
    let ticket_eligible = [
        CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
            expected_slot: CasInputSlotName::TarballOutboard,
        },
        CasTicketEligibleRefusalDetail::KeyPayloadMismatch,
        CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
            actual_scope: IdempotencyScopeKind::SagaRun,
        },
        CasTicketEligibleRefusalDetail::MerkleRootMismatch {
            expected_root,
            computed_root,
        },
        CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected {
            actual_form: MerkleRootForm::Ciphertext {
                scheme_id: protocol_products::merkle_commitment::CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
        CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
            declared_total_bytes: 16_384,
            received_bytes: 8_192,
        },
        CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: 134_217_728,
            max_tarball_bytes: build_cas_tarball_byte_limit(Default::default()),
        },
        CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
        CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
            secret_form: SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
        },
        CasTicketEligibleRefusalDetail::DeploymentProvenanceRefusal {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        CasTicketEligibleRefusalDetail::QuotaExceeded {
            quota_ceiling: build_cas_quota_bytes(Default::default()),
            pinned_bytes: 900_000_000,
            required_bytes: 300_000_000,
            available_evictable_bytes: 100_000_000,
        },
        CasTicketEligibleRefusalDetail::NonReauthorizableEvictionRefused {
            candidate_root: expected_root,
            warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
        },
        CasTicketEligibleRefusalDetail::LiveProjectPinConflict {
            target_root: expected_root,
            project_pin_id: build_cas_project_pin_id(Default::default()),
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
        },
        CasTicketEligibleRefusalDetail::PolicyViolation {
            symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
            ciphertext_isolation: CasCiphertextIsolationForm::SharedWithCiphertextStore,
            hit_access_boundary: CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
        },
        CasTicketEligibleRefusalDetail::ArtifactNotFound {
            target_root: expected_root,
        },
    ];
    let ticketless = [
        CasTicketlessIrreversibleRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(Default::default()),
        },
        CasTicketlessIrreversibleRefusalDetail::AlreadyClaimedSingleUseOutput,
        CasTicketlessIrreversibleRefusalDetail::UnknownResumeKey {
            idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        },
    ];
    let unselected = CasRefusalDetail::UnselectedIdentifier {
        identifier: CasIdentifier::Filesystem,
    };
    let read_only_resume = CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation;
    let live_lease = CasPostCustodyEligibleRefusalDetail::LiveLeaseConflict;

    // Act
    let ticket_eligible_results: Vec<(
        CasRefusalDetail,
        CasRefusalDetail,
        CasRefusalDetailNarrowing,
    )> = ticket_eligible
        .iter()
        .map(|&detail| {
            let widened = detail.into_refusal_detail();
            let post_widened =
                CasPostCustodyEligibleRefusalDetail::TicketEligible(detail).into_refusal_detail();
            let narrowed = widened.clone().into_narrowing();
            (widened, post_widened, narrowed)
        })
        .collect();
    let ticketless_narrowed: Vec<CasRefusalDetailNarrowing> = ticketless
        .iter()
        .map(|detail| detail.clone().into_refusal_detail().into_narrowing())
        .collect();
    let unselected_narrowed = unselected.into_narrowing();
    let read_only_narrowed = read_only_resume.into_narrowing();
    let live_lease_widened = live_lease.into_refusal_detail();
    let live_lease_narrowed = live_lease.into_refusal_detail().into_narrowing();

    // Assert
    assert_eq!(ticket_eligible_results.len(), 15);
    for (detail, (widened, post_widened, narrowed)) in
        ticket_eligible.iter().zip(ticket_eligible_results)
    {
        assert_eq!(widened, post_widened);
        assert_eq!(narrowed, CasRefusalDetailNarrowing::TicketEligible(*detail));
    }

    assert_eq!(ticketless_narrowed.len(), 3);
    for (detail, narrowed) in ticketless.iter().zip(ticketless_narrowed) {
        assert_eq!(
            narrowed,
            CasRefusalDetailNarrowing::TicketlessIrreversible(detail.clone())
        );
    }

    assert_eq!(
        unselected_narrowed,
        CasRefusalDetailNarrowing::UnselectedIdentifier {
            identifier: CasIdentifier::Filesystem,
        }
    );
    assert_eq!(
        read_only_narrowed,
        CasRefusalDetailNarrowing::ResumeByKeyRefusedOnReadOnlyOperation
    );
    assert_eq!(live_lease_widened, CasRefusalDetail::LiveLeaseConflict);
    assert_eq!(
        live_lease_narrowed,
        CasRefusalDetailNarrowing::LiveLeaseConflict
    );
} // refusal_subsets_widen_and_all_twenty_one_details_narrow_bijectively

/// Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-REFUSAL-RECOVERY-WIRING-AND-POLICY
/// Contract: UnselectedIdentifier, ReceiptFormRefusal, InvalidIdempotencyScope, ResumeByKeyRefusedOnReadOnlyOperation, PolicyViolation, SecretMaterialForbiddenInPlaintextCas, NonPlaintextPublicRootRejected, and DeploymentProvenanceRefusal map to CasRecoveryAction::VerifyPlanAndMemberWiring.
/// Arrange: all eight wiring and policy refusal variants.
/// Act: evaluate recovery_action() on each variant.
/// Assert: every variant returns CasRecoveryAction::VerifyPlanAndMemberWiring.
#[test]
fn wiring_and_policy_refusals_map_to_verify_plan_and_member_wiring() {
    // Arrange
    let details = [
        CasRefusalDetail::UnselectedIdentifier {
            identifier: CasIdentifier::Filesystem,
        },
        CasRefusalDetail::ReceiptFormRefusal {
            expected_slot: CasInputSlotName::TargetRoot,
        },
        CasRefusalDetail::InvalidIdempotencyScope {
            actual_scope: IdempotencyScopeKind::SagaRun,
        },
        CasRefusalDetail::ResumeByKeyRefusedOnReadOnlyOperation,
        CasRefusalDetail::PolicyViolation {
            symlink_policy: CasSymlinkPolicyForm::SymlinksPermitted,
            ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
            hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        },
        CasRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
            secret_form: SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
        },
        CasRefusalDetail::NonPlaintextPublicRootRejected {
            actual_form: MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        },
        CasRefusalDetail::DeploymentProvenanceRefusal {
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
    ];

    // Act
    let actions: Vec<CasRecoveryAction> = details
        .iter()
        .map(CasRefusalDetail::recovery_action)
        .collect();

    // Assert
    for action in actions {
        assert_eq!(action, CasRecoveryAction::VerifyPlanAndMemberWiring);
    }
} // wiring_and_policy_refusals_map_to_verify_plan_and_member_wiring

/// Covers: PR-04, XA-04, BRANCH-REFUSAL-RECOVERY-DISCARD-AND-REFETCH
/// Contract: MerkleRootMismatch, IncompleteArtifactStream, TarballByteLengthExceedsLimit, and SymlinkEntryRejected map to CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource.
/// Arrange: all four verification and tarball-integrity refusal variants.
/// Act: evaluate recovery_action() on each variant.
/// Assert: every variant returns CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource.
#[test]
fn integrity_and_symlink_refusals_map_to_discard_and_refetch() {
    // Arrange
    let root_a = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x41_u8; 64]),
    });
    let root_b = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x42_u8; 64]),
    });
    let details = [
        CasRefusalDetail::MerkleRootMismatch {
            expected_root: root_a,
            computed_root: root_b,
        },
        CasRefusalDetail::IncompleteArtifactStream {
            declared_total_bytes: 8_192,
            received_bytes: 4_096,
        },
        CasRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: 2_000_000_000,
            max_tarball_bytes: build_cas_tarball_byte_limit(Default::default()),
        },
        CasRefusalDetail::SymlinkEntryRejected,
    ];

    // Act
    let actions: Vec<CasRecoveryAction> = details
        .iter()
        .map(CasRefusalDetail::recovery_action)
        .collect();

    // Assert
    for action in actions {
        assert_eq!(
            action,
            CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource
        );
    }
} // integrity_and_symlink_refusals_map_to_discard_and_refetch

/// Covers: PR-06, XA-04, BRANCH-REFUSAL-RECOVERY-ADVANCE-SOURCE
/// Contract: ArtifactNotFound maps to CasRecoveryAction::AdvanceToNextResolutionSource.
/// Arrange: CasRefusalDetail::ArtifactNotFound carrying a validated CtMerkle512Root.
/// Act: evaluate recovery_action().
/// Assert: returns CasRecoveryAction::AdvanceToNextResolutionSource.
#[test]
fn artifact_not_found_maps_to_advance_to_next_resolution_source() {
    // Arrange
    let detail = CasRefusalDetail::ArtifactNotFound {
        target_root: build_ct_merkle_512_root(Default::default()),
    };

    // Act
    let action = detail.recovery_action();

    // Assert
    assert_eq!(action, CasRecoveryAction::AdvanceToNextResolutionSource);
} // artifact_not_found_maps_to_advance_to_next_resolution_source

/// Covers: PR-05, XA-04, BRANCH-REFUSAL-RECOVERY-QUOTA-AND-PINNING
/// Contract: QuotaExceeded, NonReauthorizableEvictionRefused, and LiveProjectPinConflict map to CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects.
/// Arrange: all three plaintext quota, non-re-authorizable eviction, and live-project pin refusal variants.
/// Act: evaluate recovery_action() on each variant.
/// Assert: every variant returns CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects.
#[test]
fn quota_and_pinning_refusals_map_to_adjust_quota_or_unpin() {
    // Arrange
    let root = build_ct_merkle_512_root(Default::default());
    let details = [
        CasRefusalDetail::QuotaExceeded {
            quota_ceiling: build_cas_quota_bytes(Default::default()),
            pinned_bytes: 512,
            required_bytes: 1_024,
            available_evictable_bytes: 128,
        },
        CasRefusalDetail::NonReauthorizableEvictionRefused {
            candidate_root: root,
            warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
        },
        CasRefusalDetail::LiveProjectPinConflict {
            target_root: root,
            project_pin_id: build_cas_project_pin_id(Default::default()),
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
        },
    ];

    // Act
    let actions: Vec<CasRecoveryAction> = details
        .iter()
        .map(CasRefusalDetail::recovery_action)
        .collect();

    // Assert
    for action in actions {
        assert_eq!(
            action,
            CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects
        );
    }
} // quota_and_pinning_refusals_map_to_adjust_quota_or_unpin

/// Covers: XA-04, BRANCH-REFUSAL-RECOVERY-LEASE-AND-RECONCILE
/// Contract: LiveLeaseConflict and UnknownResumeKey map to CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey.
/// Arrange: CasRefusalDetail::LiveLeaseConflict and CasRefusalDetail::UnknownResumeKey.
/// Act: evaluate recovery_action() on both variants.
/// Assert: both return CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey.
#[test]
fn lease_and_unknown_resume_key_refusals_map_to_await_or_reconcile() {
    // Arrange
    let details = [
        CasRefusalDetail::LiveLeaseConflict,
        CasRefusalDetail::UnknownResumeKey {
            idempotency_key: build_execution_stage_idempotency_key(Default::default()),
        },
    ];

    // Act
    let actions: Vec<CasRecoveryAction> = details
        .iter()
        .map(CasRefusalDetail::recovery_action)
        .collect();

    // Assert
    for action in actions {
        assert_eq!(
            action,
            CasRecoveryAction::AwaitActiveLeaseOrReconcileLapsedKey
        );
    }
} // lease_and_unknown_resume_key_refusals_map_to_await_or_reconcile

/// Covers: XA-04, BRANCH-REFUSAL-RECOVERY-FRESH-IDEMPOTENCY-KEY
/// Contract: KeyPayloadMismatch and AlreadyClaimedSingleUseOutput map to CasRecoveryAction::IssueFreshIdempotencyKeyForDistinctPayload.
/// Arrange: CasRefusalDetail::KeyPayloadMismatch and CasRefusalDetail::AlreadyClaimedSingleUseOutput.
/// Act: evaluate recovery_action() on both variants.
/// Assert: both return CasRecoveryAction::IssueFreshIdempotencyKeyForDistinctPayload.
#[test]
fn key_payload_mismatch_and_claimed_output_map_to_fresh_idempotency_key() {
    // Arrange
    let details = [
        CasRefusalDetail::KeyPayloadMismatch,
        CasRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    let actions: Vec<CasRecoveryAction> = details
        .iter()
        .map(CasRefusalDetail::recovery_action)
        .collect();

    // Assert
    for action in actions {
        assert_eq!(
            action,
            CasRecoveryAction::IssueFreshIdempotencyKeyForDistinctPayload
        );
    }
} // key_payload_mismatch_and_claimed_output_map_to_fresh_idempotency_key

/// Covers: XA-04, BRANCH-REFUSAL-RECOVERY-SETTLED-OUTCOME
/// Contract: ReplayedFailure maps to CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate.
/// Arrange: CasRefusalDetail::ReplayedFailure carrying a data-only ObservedSettlementOutcome.
/// Act: evaluate recovery_action().
/// Assert: returns CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate.
#[test]
fn replayed_failure_maps_to_inspect_settled_outcome_and_compensate_or_escalate() {
    // Arrange
    let detail = CasRefusalDetail::ReplayedFailure {
        outcome: build_observed_settlement_outcome(Default::default()),
    };

    // Act
    let action = detail.recovery_action();

    // Assert
    assert_eq!(
        action,
        CasRecoveryAction::InspectSettledOutcomeAndCompensateOrEscalate
    );
} // replayed_failure_maps_to_inspect_settled_outcome_and_compensate_or_escalate
