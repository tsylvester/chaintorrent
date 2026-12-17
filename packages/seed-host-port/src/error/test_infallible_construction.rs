//! Unit tests for infallible [`super::SeedHostError::new`] and [`super::SeedHostError::from_move_recovery`] construction.

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_settlement_outcome_envelope, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES;

use crate::declaration::{
    SeedHostDeclarationError, SeedHostIdentifier, SeedHostInputSlot,
    SeedHostMoveRecoveryErrorOverrides, SeedHostOperationKind, SeedHostOutputSlot,
    SeedHostSingleUseTicketOverrides, build_seed_host_move_recovery_error,
    build_seed_host_single_use_ticket,
};

use super::{
    SampleSeedHostMemberError, SampleSeedHostMemberErrorOverrides, SeedHostAnyDispositionRefusal,
    SeedHostBoundaryError, SeedHostDisposition, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorCause, SeedHostErrorOverrides, SeedHostErrorParams, SeedHostErrorParamsOverrides,
    SeedHostInfallibleCause, SeedHostKeyPayloadMismatchOverrides, SeedHostLeaseTokenFailurePhase,
    SeedHostMoveRecoveryParamsOverrides, SeedHostPostOrInFlightDisposition,
    SeedHostPreEffectDisposition, SeedHostPreEffectRefusal, SeedHostRecoverableValueRefusal,
    SeedHostRefusalDetail, SeedHostReplayDisposition, SeedHostSlotBoundary,
    build_sample_seed_host_member_error, build_seed_host_error, build_seed_host_error_params,
    build_seed_host_key_payload_mismatch, build_seed_host_move_recovery_params,
};

struct InfallibleRefusalCase {
    name: &'static str,
    params: SeedHostErrorParams,
    expected: SeedHostError,
}

/// Covers: SW-03, SW-04, BRANCH-ERROR-NEW-INFALLIBLE
/// Contract: SeedHostError::new infallibly constructs valid SeedHostError instances across MemberSource, UnselectedIdentifier, RecoverableValueRefusal, AlreadyClaimedSingleUseOutput, ReplayedFailure, PreEffectRefusal, SupersededLeaseToken, and AnyDispositionRefusal closed-sum arms while preserving opaque downcasting and pre-effect single-use ticket custody.
/// Arrange: typed SeedHostErrorParams instances covering MemberSource PreEffectFailure with a single-use ticket, a 7-row refusal table (UnselectedIdentifier, KeyPayloadMismatch, AlreadyClaimedSingleUseOutput, ReplayedFailure SettledPostEffect, LiveLeaseConflict PreEffectFailure, SupersededLeaseToken AmbiguousInFlight, and AnyDispositionRefusal OutputReceiptForm SettledPostEffect), and two default SeedHostErrorParams instances.
/// Act: construct each SeedHostError via SeedHostError::new, compare SeedHostErrorParams equality, downcast the opaque member error, and recover the single-use ticket.
/// Assert: default SeedHostErrorParams compare equal, every constructed SeedHostError equals its expected whole outer SeedHostError, downcast_member_source recovers the exact SampleSeedHostMemberError, and pre-effect ticket custody recovers intact.
#[test]
fn error_new_constructs_all_closed_sum_causes_dispositions_and_ticket_custody_infallibly() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let member_sample = build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        detail: Some(String::from("delegated stream error")),
    });
    let mismatch_record =
        build_seed_host_key_payload_mismatch(SeedHostKeyPayloadMismatchOverrides::default());
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let token_one = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(1_u64),
    });
    let token_two = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let params_eq_a = build_seed_host_error_params(SeedHostErrorParamsOverrides::default());
    let params_eq_b = build_seed_host_error_params(SeedHostErrorParamsOverrides::default());
    let expected_member_err = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::PreEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Rqbit)),
        operation: Some(Some(SeedHostOperationKind::ChallengeCustody)),
        cause: Some(SeedHostErrorCause::from_member_source(
            member_sample.clone(),
        )),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
    });
    let owned = Some(SeedHostIdentifier::Owned);
    let rqbit = Some(SeedHostIdentifier::Rqbit);
    let detail_unselected =
        SeedHostErrorCause::from_refusal_detail(SeedHostRefusalDetail::UnselectedIdentifier {
            identifier: SeedHostIdentifier::Rqbit,
        });
    let detail_mismatch =
        SeedHostErrorCause::from_refusal_detail(SeedHostRefusalDetail::KeyPayloadMismatch {
            stage_key: mismatch_record.stage_key,
            recorded_fingerprint: mismatch_record.recorded_fingerprint,
            presented_fingerprint: mismatch_record.presented_fingerprint,
        });
    let detail_claimed = SeedHostErrorCause::from_refusal_detail(
        SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput {
            stage_key,
            ticket_form,
        },
    );
    let detail_replay =
        SeedHostErrorCause::from_refusal_detail(SeedHostRefusalDetail::ReplayedFailure {
            stage_key,
            outcome: outcome.clone(),
        });
    let detail_lease =
        SeedHostErrorCause::from_refusal_detail(SeedHostRefusalDetail::LiveLeaseConflict {
            stage_key,
            active_fencing_token: token_two,
        });
    let detail_superseded =
        SeedHostErrorCause::from_refusal_detail(SeedHostRefusalDetail::SupersededLeaseToken {
            stage_key,
            presented_token: token_one,
            current_grant: token_two,
        });
    let detail_output =
        SeedHostErrorCause::from_refusal_detail(SeedHostRefusalDetail::ReceiptFormRefusal {
            slot: SeedHostSlotBoundary::Output(SeedHostOutputSlot::AuditPacket),
        });
    let cause_unselected = SeedHostInfallibleCause::UnselectedIdentifier {
        identifier: SeedHostIdentifier::Rqbit,
        attribute_member_id: true,
        unconsumed_single_use_ticket: None,
    };
    let cause_mismatch = SeedHostInfallibleCause::RecoverableValueRefusal {
        member_id: owned,
        refusal: SeedHostRecoverableValueRefusal::KeyPayloadMismatch(Box::new(mismatch_record)),
        unconsumed_single_use_ticket: None,
    };
    let cause_claimed = SeedHostInfallibleCause::AlreadyClaimedSingleUseOutput {
        member_id: owned,
        stage_key,
        ticket_form,
    };
    let cause_replay = SeedHostInfallibleCause::ReplayedFailure {
        disposition: SeedHostReplayDisposition::SettledPostEffect,
        member_id: owned,
        stage_key,
        outcome: Box::new(outcome),
    };
    let cause_lease = SeedHostInfallibleCause::PreEffectRefusal {
        disposition: SeedHostPreEffectDisposition::PreEffectFailure,
        member_id: owned,
        refusal: SeedHostPreEffectRefusal::LiveLeaseConflict {
            stage_key,
            active_fencing_token: token_two,
        },
        unconsumed_single_use_ticket: None,
    };
    let cause_superseded = SeedHostInfallibleCause::SupersededLeaseToken {
        member_id: owned,
        stage_key,
        presented_token: token_one,
        current_grant: token_two,
        phase: SeedHostLeaseTokenFailurePhase::AmbiguousInFlight,
    };
    let cause_output = SeedHostInfallibleCause::AnyDispositionRefusal {
        member_id: owned,
        refusal: SeedHostAnyDispositionRefusal::OutputReceiptForm {
            slot: SeedHostOutputSlot::AuditPacket,
        },
        custody: SeedHostDispositionCustody::PostOrInFlight {
            disposition: SeedHostPostOrInFlightDisposition::SettledPostEffect,
        },
    };
    let refusal_cases = [
        InfallibleRefusalCase {
            name: "unselected_identifier",
            params: build_seed_host_error_params(SeedHostErrorParamsOverrides {
                cause: Some(cause_unselected),
                ..Default::default()
            }),
            expected: build_seed_host_error(SeedHostErrorOverrides {
                member_id: Some(rqbit),
                cause: Some(detail_unselected),
                ..Default::default()
            }),
        },
        InfallibleRefusalCase {
            name: "key_payload_mismatch",
            params: build_seed_host_error_params(SeedHostErrorParamsOverrides {
                cause: Some(cause_mismatch),
                ..Default::default()
            }),
            expected: build_seed_host_error(SeedHostErrorOverrides {
                cause: Some(detail_mismatch),
                ..Default::default()
            }),
        },
        InfallibleRefusalCase {
            name: "already_claimed_single_use_output",
            params: build_seed_host_error_params(SeedHostErrorParamsOverrides {
                cause: Some(cause_claimed),
                ..Default::default()
            }),
            expected: build_seed_host_error(SeedHostErrorOverrides {
                cause: Some(detail_claimed),
                ..Default::default()
            }),
        },
        InfallibleRefusalCase {
            name: "replayed_failure",
            params: build_seed_host_error_params(SeedHostErrorParamsOverrides {
                cause: Some(cause_replay),
                ..Default::default()
            }),
            expected: build_seed_host_error(SeedHostErrorOverrides {
                disposition: Some(SeedHostDisposition::SettledPostEffectFailure),
                cause: Some(detail_replay),
                ..Default::default()
            }),
        },
        InfallibleRefusalCase {
            name: "live_lease_conflict",
            params: build_seed_host_error_params(SeedHostErrorParamsOverrides {
                cause: Some(cause_lease),
                ..Default::default()
            }),
            expected: build_seed_host_error(SeedHostErrorOverrides {
                disposition: Some(SeedHostDisposition::PreEffectFailure),
                cause: Some(detail_lease),
                ..Default::default()
            }),
        },
        InfallibleRefusalCase {
            name: "superseded_lease_token",
            params: build_seed_host_error_params(SeedHostErrorParamsOverrides {
                cause: Some(cause_superseded),
                ..Default::default()
            }),
            expected: build_seed_host_error(SeedHostErrorOverrides {
                disposition: Some(SeedHostDisposition::AmbiguousInFlightFailure),
                cause: Some(detail_superseded),
                ..Default::default()
            }),
        },
        InfallibleRefusalCase {
            name: "output_receipt_form",
            params: build_seed_host_error_params(SeedHostErrorParamsOverrides {
                cause: Some(cause_output),
                ..Default::default()
            }),
            expected: build_seed_host_error(SeedHostErrorOverrides {
                disposition: Some(SeedHostDisposition::SettledPostEffectFailure),
                cause: Some(detail_output),
                ..Default::default()
            }),
        },
    ];

    // Act
    let params_equal = params_eq_a == params_eq_b;
    let member_err =
        SeedHostError::new(build_seed_host_error_params(SeedHostErrorParamsOverrides {
            operation: Some(Some(SeedHostOperationKind::ChallengeCustody)),
            cause: Some(SeedHostInfallibleCause::from_member_source(
                SeedHostIdentifier::Rqbit,
                member_sample.clone(),
                SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                    unconsumed_single_use_ticket: Some(build_seed_host_single_use_ticket(
                        SeedHostSingleUseTicketOverrides::default(),
                    )),
                },
            )),
        }));
    let evaluated_refusals =
        refusal_cases.map(|case| (case.name, SeedHostError::new(case.params), case.expected));

    // Assert
    assert!(params_equal);
    assert_eq!(member_err, expected_member_err);
    assert_eq!(
        member_err.downcast_member_source::<SampleSeedHostMemberError>(),
        Some(&member_sample)
    );
    assert_eq!(
        member_err.into_unconsumed_single_use_ticket(),
        Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default()
        ))
    );
    for (name, actual, expected) in evaluated_refusals {
        assert_eq!(actual, expected, "{name}");
    }
} // error_new_constructs_all_closed_sum_causes_dispositions_and_ticket_custody_infallibly

/// Covers: SW-03, BRANCH-ERROR-FROM-MOVE-RECOVERY-INFALLIBLE
/// Contract: SeedHostError::from_move_recovery and From<SeedHostMoveRecoveryError> for SeedHostError infallibly construct ValueRefusal BoundaryValidation(Declaration(reason)) errors while preserving any unconsumed SeedHostSingleUseTicket by move.
/// Arrange: a SeedHostMoveRecoveryParams carrying member_id Some(Rqbit), operation Some(PinCustody), slot Some(Input(SingleUseTicket)), and an unconsumed single-use ticket, plus a bare SeedHostMoveRecoveryError without a ticket.
/// Act: invoke SeedHostError::from_move_recovery and SeedHostError::from.
/// Assert: from_move_recovery equals the expected whole outer SeedHostError and yields the unconsumed ticket by move; From yields ValueRefusal BoundaryValidation with None member_id/operation/slot and None ticket.
#[test]
fn error_from_move_recovery_constructs_value_refusal_boundary_validation_infallibly() {
    // Arrange
    let move_params = build_seed_host_move_recovery_params(SeedHostMoveRecoveryParamsOverrides {
        member_id: Some(Some(SeedHostIdentifier::Rqbit)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        slot: Some(Some(SeedHostSlotBoundary::Input(
            SeedHostInputSlot::SingleUseTicket,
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
    let expected_err = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::ValueRefusal),
        member_id: Some(Some(SeedHostIdentifier::Rqbit)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_refusal_detail(
            SeedHostRefusalDetail::BoundaryValidation {
                slot: Some(SeedHostSlotBoundary::Input(
                    SeedHostInputSlot::SingleUseTicket,
                )),
                source: SeedHostBoundaryError::Declaration(
                    SeedHostDeclarationError::MissingOutboardAndVerifiedSlices,
                ),
            },
        )),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
    });

    // Act
    let recovered_err = SeedHostError::from_move_recovery(move_params);
    let converted_err = SeedHostError::from(bare_recovery_err);

    // Assert
    assert_eq!(recovered_err, expected_err);
    assert_eq!(
        recovered_err.into_unconsumed_single_use_ticket(),
        Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default()
        ))
    );
    assert_eq!(
        converted_err.disposition(),
        SeedHostDisposition::ValueRefusal
    );
    assert_eq!(converted_err.member_id(), None);
    assert_eq!(converted_err.operation(), None);
    assert_eq!(
        converted_err.refusal_detail(),
        Some(&SeedHostRefusalDetail::BoundaryValidation {
            slot: None,
            source: SeedHostBoundaryError::Declaration(
                SeedHostDeclarationError::ZeroDeduplicationIdentity,
            ),
        })
    );
    assert_eq!(converted_err.into_unconsumed_single_use_ticket(), None);
} // error_from_move_recovery_constructs_value_refusal_boundary_validation_infallibly
