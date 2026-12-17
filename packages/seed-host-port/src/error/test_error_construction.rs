//! Unit tests for [`super::SeedHostErrorConstructorParams::from_move_recovery`], `From<SeedHostMoveRecoveryError>`, and [`super::SeedHostError::try_new`] validation and recovery rules.

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_settlement_outcome_envelope,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    SeedHostDeclarationError, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputSlot,
    SeedHostMoveRecoveryErrorOverrides, SeedHostOperationKind, SeedHostOutputSlot,
    SeedHostSingleUseTicketOverrides, build_seed_host_move_recovery_error,
    build_seed_host_single_use_ticket,
};

use super::{
    SampleSeedHostMemberErrorOverrides, SeedHostBoundaryError, SeedHostDisposition, SeedHostError,
    SeedHostErrorCause, SeedHostErrorConstructionErrorOverrides, SeedHostErrorConstructorParams,
    SeedHostErrorConstructorParamsOverrides, SeedHostErrorOverrides,
    SeedHostHoldingConflictDetailOverrides, SeedHostHoldingConflictKind,
    SeedHostMoveRecoveryParamsOverrides, SeedHostRefusalDetail, SeedHostSlotBoundary,
    SeedHostValidationError, build_sample_seed_host_member_error, build_seed_host_error,
    build_seed_host_error_construction_error, build_seed_host_error_constructor_params,
    build_seed_host_holding_conflict_detail, build_seed_host_move_recovery_params,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-03, BRANCH-CONSTRUCTOR-PARAMS-FROM-MOVE-RECOVERY
/// Contract: SeedHostErrorConstructorParams::from_move_recovery and From<SeedHostMoveRecoveryError> convert pre-effect SeedHostMoveRecoveryError values into ValueRefusal BoundaryValidation(Declaration(reason)) constructor parameters while preserving any unconsumed SeedHostSingleUseTicket by move.
/// Arrange: a SeedHostMoveRecoveryParams carrying member_id Some(Owned), operation Some(PinCustody), slot Some(Input(Outboard)), and an unconsumed single-use ticket, plus a bare SeedHostMoveRecoveryError with unconsumed_ticket None.
/// Act: invoke SeedHostErrorConstructorParams::from_move_recovery and SeedHostErrorConstructorParams::from.
/// Assert: from_move_recovery produces ValueRefusal with matching context, Declaration boundary error, and intact ticket; From produces ValueRefusal with None member_id/operation/slot and None ticket.
#[test]
fn constructor_params_from_move_recovery_preserves_reason_context_and_single_use_ticket() {
    // Arrange
    let move_params = build_seed_host_move_recovery_params(SeedHostMoveRecoveryParamsOverrides {
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        slot: Some(Some(SeedHostSlotBoundary::Input(
            SeedHostInputSlot::Outboard,
        ))),
        error: Some(build_seed_host_move_recovery_error(
            SeedHostMoveRecoveryErrorOverrides {
                reason: Some(SeedHostDeclarationError::MissingOutboardAndVerifiedSlices),
                unconsumed_ticket: Some(Some(build_seed_host_single_use_ticket(
                    SeedHostSingleUseTicketOverrides::default(),
                ))),
            },
        )),
    });
    let bare_recovery_err =
        build_seed_host_move_recovery_error(SeedHostMoveRecoveryErrorOverrides {
            reason: Some(SeedHostDeclarationError::ZeroDeduplicationIdentity),
            unconsumed_ticket: Some(None),
        });
    let expected_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());

    // Act
    let converted = SeedHostErrorConstructorParams::from_move_recovery(move_params);
    let converted_from = SeedHostErrorConstructorParams::from(bare_recovery_err);

    // Assert
    assert_eq!(converted.disposition, SeedHostDisposition::ValueRefusal);
    assert_eq!(converted.member_id, Some(SeedHostIdentifier::Owned));
    assert_eq!(converted.operation, Some(SeedHostOperationKind::PinCustody));
    assert_eq!(
        converted.cause.refusal_detail(),
        Some(&SeedHostRefusalDetail::BoundaryValidation {
            slot: Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::Outboard)),
            source: SeedHostBoundaryError::Declaration(
                SeedHostDeclarationError::MissingOutboardAndVerifiedSlices
            ),
        })
    );
    assert_eq!(
        converted.unconsumed_single_use_ticket,
        Some(expected_ticket)
    );

    assert_eq!(
        converted_from.disposition,
        SeedHostDisposition::ValueRefusal
    );
    assert_eq!(converted_from.member_id, None);
    assert_eq!(converted_from.operation, None);
    assert_eq!(
        converted_from.cause.refusal_detail(),
        Some(&SeedHostRefusalDetail::BoundaryValidation {
            slot: None,
            source: SeedHostBoundaryError::Declaration(
                SeedHostDeclarationError::ZeroDeduplicationIdentity
            ),
        })
    );
    assert_eq!(converted_from.unconsumed_single_use_ticket, None);
} // constructor_params_from_move_recovery_preserves_reason_context_and_single_use_ticket

/// Covers: SW-03, BRANCH-ERROR-TRY-NEW-SINGLE-USE-RECOVERY-FORBIDDEN-FOR-DISPOSITION
/// Contract: SeedHostError::try_new refuses unconsumed_single_use_ticket attachment on SettledPostEffectFailure and AmbiguousInFlightFailure while returning the unconsumed ticket intact inside SeedHostErrorConstructionError.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure constructor parameters carrying Some(SeedHostSingleUseTicket).
/// Act: invoke SeedHostError::try_new on both parameter records.
/// Assert: both return Err(SeedHostErrorConstructionError) matching SingleUseRecoveryForbiddenForDisposition and carrying the intact unconsumed single-use ticket.
#[test]
fn error_try_new_refuses_single_use_ticket_on_settled_or_ambiguous_dispositions() {
    // Arrange
    let settled_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::SettledPostEffectFailure),
            cause: Some(SeedHostErrorCause::from_member_source(
                build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides::default()),
            )),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..Default::default()
        });
    let ambiguous_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::AmbiguousInFlightFailure),
            cause: Some(SeedHostErrorCause::from_member_source(
                build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides::default()),
            )),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..Default::default()
        });
    let expected_settled_err =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(
                SeedHostValidationError::SingleUseRecoveryForbiddenForDisposition {
                    disposition: SeedHostDisposition::SettledPostEffectFailure,
                },
            ),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        });
    let expected_ambiguous_err =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(
                SeedHostValidationError::SingleUseRecoveryForbiddenForDisposition {
                    disposition: SeedHostDisposition::AmbiguousInFlightFailure,
                },
            ),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        });

    // Act
    let settled_res = SeedHostError::try_new(settled_params);
    let ambiguous_res = SeedHostError::try_new(ambiguous_params);

    // Assert
    assert_eq!(settled_res.err(), Some(expected_settled_err));
    assert_eq!(ambiguous_res.err(), Some(expected_ambiguous_err));
} // error_try_new_refuses_single_use_ticket_on_settled_or_ambiguous_dispositions

/// Covers: SW-03, BRANCH-ERROR-TRY-NEW-REPLAY-OR-CLAIMED-OUTPUT-CARRIES-TICKET
/// Contract: SeedHostError::try_new refuses single-use ticket attachment on ReplayedFailure and AlreadyClaimedSingleUseOutput even under ValueRefusal while returning the ticket intact inside SeedHostErrorConstructionError.
/// Arrange: ValueRefusal constructor parameters carrying ReplayedFailure and AlreadyClaimedSingleUseOutput causes, each with Some(SeedHostSingleUseTicket).
/// Act: invoke SeedHostError::try_new on both parameter records.
/// Assert: ReplayedFailure fails with ReplayedFailureCarriesSingleUseTicket and AlreadyClaimedSingleUseOutput fails with AlreadyClaimedOutputCarriesSingleUseTicket, both preserving the unconsumed ticket.
#[test]
fn error_try_new_refuses_single_use_ticket_on_replayed_failure_or_already_claimed_output() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let replayed_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::ValueRefusal),
            cause: Some(SeedHostErrorCause::from_refusal_detail(
                SeedHostRefusalDetail::ReplayedFailure {
                    stage_key,
                    outcome: build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                    ),
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..Default::default()
        });
    let claimed_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::ValueRefusal),
            cause: Some(SeedHostErrorCause::from_refusal_detail(
                SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput {
                    stage_key,
                    ticket_form: SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::DeploymentId,
                        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                    },
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..Default::default()
        });
    let expected_replayed =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(SeedHostValidationError::ReplayedFailureCarriesSingleUseTicket),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        });
    let expected_claimed =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(SeedHostValidationError::AlreadyClaimedOutputCarriesSingleUseTicket),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        });

    // Act
    let replayed_res = SeedHostError::try_new(replayed_params);
    let claimed_res = SeedHostError::try_new(claimed_params);

    // Assert
    assert_eq!(replayed_res.err(), Some(expected_replayed));
    assert_eq!(claimed_res.err(), Some(expected_claimed));
} // error_try_new_refuses_single_use_ticket_on_replayed_failure_or_already_claimed_output

/// Covers: SW-03, BRANCH-ERROR-TRY-NEW-MEMBER-ATTRIBUTION-OR-DISPOSITION-REFUSED
/// Contract: SeedHostError::try_new refuses MemberSource without member_id, UnselectedIdentifier with contradictory member_id, and RefusalDetail variants incompatible with disposition, preserving any attached unconsumed single-use ticket.
/// Arrange: three parameter records covering MemberSource with member_id None, UnselectedIdentifier(Rqbit) with member_id Some(Owned), and AuthorityScopeDenied under PreEffectFailure, each carrying Some(SeedHostSingleUseTicket).
/// Act: invoke SeedHostError::try_new on all three records.
/// Assert: returns MissingMemberIdForMemberSource, ContradictoryUnselectedMemberId, and DispositionIncompatibleWithRefusalDetail respectively, each preserving the unconsumed ticket.
#[test]
fn error_try_new_refuses_missing_or_contradictory_member_attribution_and_incompatible_disposition()
{
    // Arrange
    let missing_member_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::PreEffectFailure),
            member_id: Some(None),
            cause: Some(SeedHostErrorCause::from_member_source(
                build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides::default()),
            )),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..Default::default()
        });
    let contradictory_unselected_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::ValueRefusal),
            member_id: Some(Some(SeedHostIdentifier::Owned)),
            cause: Some(SeedHostErrorCause::from_refusal_detail(
                SeedHostRefusalDetail::UnselectedIdentifier {
                    identifier: SeedHostIdentifier::Rqbit,
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..Default::default()
        });
    let incompatible_disp_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::PreEffectFailure),
            cause: Some(SeedHostErrorCause::from_refusal_detail(
                SeedHostRefusalDetail::AuthorityScopeDenied {
                    operation: SeedHostOperationKind::PinCustody,
                    object_role: None,
                    holding_kind: None,
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..Default::default()
        });

    let expected_missing =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(SeedHostValidationError::MissingMemberIdForMemberSource),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        });
    let expected_contradictory =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(SeedHostValidationError::ContradictoryUnselectedMemberId {
                attributed_member_id: SeedHostIdentifier::Owned,
                unselected_identifier: SeedHostIdentifier::Rqbit,
            }),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        });
    let expected_incompatible =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(
                SeedHostValidationError::DispositionIncompatibleWithRefusalDetail {
                    disposition: SeedHostDisposition::PreEffectFailure,
                },
            ),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
        });

    // Act
    let r_missing = SeedHostError::try_new(missing_member_params);
    let r_contradictory = SeedHostError::try_new(contradictory_unselected_params);
    let r_incompatible = SeedHostError::try_new(incompatible_disp_params);

    // Assert
    assert_eq!(r_missing.err(), Some(expected_missing));
    assert_eq!(r_contradictory.err(), Some(expected_contradictory));
    assert_eq!(r_incompatible.err(), Some(expected_incompatible));
} // error_try_new_refuses_missing_or_contradictory_member_attribution_and_incompatible_disposition

/// Covers: SW-03, SW-04, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: SeedHostError::try_new admits valid MemberSource and RefusalDetail causes (including UnselectedIdentifier with None or matching member_id) into thread-safe Send + Sync + 'static fields.
/// Arrange: valid MemberSource PreEffectFailure parameters with a single-use ticket, UnselectedIdentifier(Rqbit) with None member_id, and UnselectedIdentifier(Rqbit) with matching Some(Rqbit) member_id.
/// Act: invoke SeedHostError::try_new on all three records and verify Send + Sync + 'static bounds across owned error types.
/// Assert: all three return Ok with expected disposition, member_id, and ticket presence, and compile-time Send + Sync + 'static bounds hold.
#[test]
fn error_try_new_admits_valid_causes_and_satisfies_send_sync_static() {
    // Arrange
    assert_send_sync_static::<SeedHostError>();
    assert_send_sync_static::<SeedHostErrorCause>();
    assert_send_sync_static::<SeedHostBoundaryError>();
    assert_send_sync_static::<SeedHostValidationError>();

    let member_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::PreEffectFailure),
            member_id: Some(Some(SeedHostIdentifier::Owned)),
            cause: Some(SeedHostErrorCause::from_member_source(
                build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides::default()),
            )),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides::default(),
            ))),
            ..Default::default()
        });
    let unselected_none_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::ValueRefusal),
            member_id: Some(None),
            cause: Some(SeedHostErrorCause::from_refusal_detail(
                SeedHostRefusalDetail::UnselectedIdentifier {
                    identifier: SeedHostIdentifier::Rqbit,
                },
            )),
            ..Default::default()
        });
    let unselected_same_params =
        build_seed_host_error_constructor_params(SeedHostErrorConstructorParamsOverrides {
            disposition: Some(SeedHostDisposition::ValueRefusal),
            member_id: Some(Some(SeedHostIdentifier::Rqbit)),
            cause: Some(SeedHostErrorCause::from_refusal_detail(
                SeedHostRefusalDetail::UnselectedIdentifier {
                    identifier: SeedHostIdentifier::Rqbit,
                },
            )),
            ..Default::default()
        });

    // Act
    let r_member = SeedHostError::try_new(member_params);
    let r_unselected_none = SeedHostError::try_new(unselected_none_params);
    let r_unselected_same = SeedHostError::try_new(unselected_same_params);

    // Assert
    assert_eq!(r_member.as_ref().err(), None);
    assert_eq!(r_unselected_none.as_ref().err(), None);
    assert_eq!(r_unselected_same.as_ref().err(), None);
    let (Ok(e_member), Ok(e_none), Ok(e_same)) = (r_member, r_unselected_none, r_unselected_same)
    else {
        return;
    };
    assert_eq!(
        e_member.disposition(),
        SeedHostDisposition::PreEffectFailure
    );
    assert_eq!(e_member.member_id(), Some(SeedHostIdentifier::Owned));
    assert!(e_member.has_unconsumed_single_use_ticket());
    assert_eq!(e_none.disposition(), SeedHostDisposition::ValueRefusal);
    assert_eq!(e_none.member_id(), None);
    assert!(!e_none.has_unconsumed_single_use_ticket());
    assert_eq!(e_same.disposition(), SeedHostDisposition::ValueRefusal);
    assert_eq!(e_same.member_id(), Some(SeedHostIdentifier::Rqbit));
    assert!(!e_same.has_unconsumed_single_use_ticket());
} // error_try_new_admits_valid_causes_and_satisfies_send_sync_static

/// Covers: SW-03, BRANCH-HOLDING-CONFLICT-DETAIL-TRY-NEW-VALID, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: build_seed_host_holding_conflict_detail and build_seed_host_error construct real instances through try_new and preserve single-field overrides across Voluntary/absent holding states and non-ValueRefusal dispositions without falling back to default fields.
/// Arrange: single-field overrides for Voluntary and None current_holding_kind on SeedHostHoldingConflictDetailOverrides, and SettledPostEffectFailure and AmbiguousInFlightFailure on SeedHostErrorOverrides.
/// Act: invoke build_seed_host_holding_conflict_detail and build_seed_host_error on each single-field override record.
/// Assert: the built holding-conflict details preserve Some(Voluntary) (under InvalidCustodyStateTransition) and None (under HoldingNotFound), and the built family errors preserve SettledPostEffectFailure and AmbiguousInFlightFailure under Output(Root) ReceiptFormRefusal.
#[test]
fn builders_preserve_single_field_overrides_through_try_new() {
    // Arrange
    let voluntary_overrides = SeedHostHoldingConflictDetailOverrides {
        current_holding_kind: Some(Some(SeedHostHoldingKind::Voluntary)),
        ..Default::default()
    };
    let absent_overrides = SeedHostHoldingConflictDetailOverrides {
        current_holding_kind: Some(None),
        ..Default::default()
    };
    let settled_overrides = SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::SettledPostEffectFailure),
        ..Default::default()
    };
    let ambiguous_overrides = SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::AmbiguousInFlightFailure),
        ..Default::default()
    };

    // Act
    let voluntary_detail = build_seed_host_holding_conflict_detail(voluntary_overrides);
    let absent_detail = build_seed_host_holding_conflict_detail(absent_overrides);
    let settled_err = build_seed_host_error(settled_overrides);
    let ambiguous_err = build_seed_host_error(ambiguous_overrides);

    // Assert
    assert_eq!(
        voluntary_detail.current_holding_kind(),
        Some(SeedHostHoldingKind::Voluntary)
    );
    assert_eq!(
        voluntary_detail.conflict_kind(),
        SeedHostHoldingConflictKind::InvalidCustodyStateTransition
    );
    assert_eq!(absent_detail.current_holding_kind(), None);
    assert_eq!(absent_detail.current_custody_state(), None);
    assert_eq!(
        absent_detail.conflict_kind(),
        SeedHostHoldingConflictKind::HoldingNotFound
    );
    assert_eq!(
        settled_err.disposition(),
        SeedHostDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled_err.refusal_detail(),
        Some(&SeedHostRefusalDetail::ReceiptFormRefusal {
            slot: SeedHostSlotBoundary::Output(SeedHostOutputSlot::Root),
        })
    );
    assert_eq!(
        ambiguous_err.disposition(),
        SeedHostDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous_err.refusal_detail(),
        Some(&SeedHostRefusalDetail::ReceiptFormRefusal {
            slot: SeedHostSlotBoundary::Output(SeedHostOutputSlot::Root),
        })
    );
} // builders_preserve_single_field_overrides_through_try_new
