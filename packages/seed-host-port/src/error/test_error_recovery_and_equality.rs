//! Unit tests for [`super::SeedHostError`] inspection, opaque member-source downcasting, consuming single-use recovery, outer equality, secret-free formatting, `Error::source`, and [`super::SeedHostValidationError`] / [`super::SeedHostErrorConstructionError`] recovery.

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    build_deployment_id_view, build_single_use_deployment_id,
};

use crate::declaration::{
    SeedHostCustodyState, SeedHostDeclarationError, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostInputSlot, SeedHostObjectRole, SeedHostOperationKind, SeedHostSingleUseTicketOverrides,
    SeedHostSingleUseTicketPayload, build_seed_host_single_use_ticket,
};

use super::{
    SampleSeedHostMemberError, SampleSeedHostMemberErrorOverrides, SeedHostBoundaryError,
    SeedHostDisposition, SeedHostErrorCause, SeedHostErrorCauseKind,
    SeedHostErrorConstructionErrorOverrides, SeedHostErrorConstructionErrorPartsOverrides,
    SeedHostErrorDomain, SeedHostErrorOverrides, SeedHostErrorPartsOverrides,
    SeedHostRefusalDetail, SeedHostSlotBoundary, SeedHostValidationError,
    build_sample_seed_host_member_error, build_seed_host_error,
    build_seed_host_error_construction_error, build_seed_host_error_construction_error_parts,
    build_seed_host_error_parts,
};

/// Covers: SW-03, SW-04, BRANCH-ERROR-INSPECTION-AND-OPAQUE-SOURCE-DOWNCAST
/// Contract: SeedHostError non-consuming accessors expose disposition, member_id, operation, cause, cause_kind, refusal_detail, member_source, downcast_member_source::<E>(), has_unconsumed_single_use_ticket, and unconsumed_single_use_ticket_form without consuming self.
/// Arrange: an opaque MemberSource PreEffectFailure SeedHostError carrying an unconsumed single-use ticket, and a RefusalDetail ValueRefusal SeedHostError without a ticket.
/// Act: query every non-consuming accessor and downcast_member_source for matching and non-matching error types across both SeedHostError instances.
/// Assert: MemberSource error reports PreEffectFailure, Rqbit, ChallengeCustody, MemberSource cause_kind, None refusal_detail, Some(&expected_member_error) on SampleSeedHostMemberError downcast, None on SeedHostValidationError downcast, and Some(DeploymentId form); RefusalDetail error reports ValueRefusal, Owned, PinCustody, RefusalDetail cause_kind, None member_source/downcast, Some(&expected_detail), and false/None single-use ticket metadata.
#[test]
fn error_inspection_and_opaque_member_source_downcast_project_all_non_consuming_fields() {
    // Arrange
    let member_error = build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        detail: Some(String::from("audit stream reset")),
    });
    let expected_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let member_host_err = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::PreEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Rqbit)),
        operation: Some(Some(SeedHostOperationKind::ChallengeCustody)),
        cause: Some(SeedHostErrorCause::from_member_source(member_error.clone())),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
    });
    let expected_detail = SeedHostRefusalDetail::ReceiptFormRefusal {
        slot: SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot),
    };
    let detail_host_err = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::ValueRefusal),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_refusal_detail(
            expected_detail.clone(),
        )),
        unconsumed_single_use_ticket: Some(None),
    });

    // Act
    let member_downcast_hit = member_host_err.downcast_member_source::<SampleSeedHostMemberError>();
    let member_downcast_miss = member_host_err.downcast_member_source::<SeedHostValidationError>();
    let detail_downcast_miss =
        detail_host_err.downcast_member_source::<SampleSeedHostMemberError>();

    // Assert
    assert_eq!(
        member_host_err.disposition(),
        SeedHostDisposition::PreEffectFailure
    );
    assert_eq!(member_host_err.member_id(), Some(SeedHostIdentifier::Rqbit));
    assert_eq!(
        member_host_err.operation(),
        Some(SeedHostOperationKind::ChallengeCustody)
    );
    assert_eq!(
        member_host_err.cause().kind(),
        SeedHostErrorCauseKind::MemberSource
    );
    assert_eq!(
        member_host_err.cause_kind(),
        SeedHostErrorCauseKind::MemberSource
    );
    assert_eq!(member_host_err.refusal_detail(), None);
    assert!(member_host_err.member_source().is_some());
    assert_eq!(member_downcast_hit, Some(&member_error));
    assert_eq!(member_downcast_miss, None);
    assert!(member_host_err.has_unconsumed_single_use_ticket());
    assert_eq!(
        member_host_err.unconsumed_single_use_ticket_form(),
        Some(expected_form)
    );

    assert_eq!(
        detail_host_err.disposition(),
        SeedHostDisposition::ValueRefusal
    );
    assert_eq!(detail_host_err.member_id(), Some(SeedHostIdentifier::Owned));
    assert_eq!(
        detail_host_err.operation(),
        Some(SeedHostOperationKind::PinCustody)
    );
    assert_eq!(
        detail_host_err.cause_kind(),
        SeedHostErrorCauseKind::RefusalDetail
    );
    assert_eq!(detail_host_err.refusal_detail(), Some(&expected_detail));
    assert!(detail_host_err.member_source().is_none());
    assert_eq!(detail_downcast_miss, None);
    assert!(!detail_host_err.has_unconsumed_single_use_ticket());
    assert_eq!(detail_host_err.unconsumed_single_use_ticket_form(), None);
} // error_inspection_and_opaque_member_source_downcast_project_all_non_consuming_fields

/// Covers: SW-03, BRANCH-ERROR-CONSUMING-SINGLE-USE-RECOVERY
/// Contract: SeedHostError::into_unconsumed_single_use_ticket and into_parts move any unconsumed SeedHostSingleUseTicket out by value without copying or losing ticket custody.
/// Arrange: two ValueRefusal SeedHostError instances carrying single-use tickets and one SettledPostEffectFailure SeedHostError carrying None.
/// Act: consume the first via into_unconsumed_single_use_ticket, the second via into_parts, and the third via into_unconsumed_single_use_ticket.
/// Assert: the extracted tickets equal an independently constructed expected SeedHostSingleUseTicket under constant-time PartialEq, into_parts preserves disposition/member_id/operation/cause, and the settled error returns None.
#[test]
fn error_consuming_extractors_move_unconsumed_single_use_ticket_and_parts_intact() {
    // Arrange
    let err_with_ticket = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::ValueRefusal),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
        ..Default::default()
    });
    let err_for_parts = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::PreEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Rqbit)),
        operation: Some(Some(SeedHostOperationKind::UpdateHoldingPolicy)),
        cause: Some(SeedHostErrorCause::from_member_source(
            build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
                detail: Some(String::from("lease store unreachable")),
                ..Default::default()
            }),
        )),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
    });
    let err_without_ticket = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::SettledPostEffectFailure),
        cause: Some(SeedHostErrorCause::from_member_source(
            build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides::default()),
        )),
        unconsumed_single_use_ticket: Some(None),
        ..Default::default()
    });
    let expected_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides::default());

    // Act
    let extracted_ticket = err_with_ticket.into_unconsumed_single_use_ticket();
    let parts = err_for_parts.into_parts();
    let absent_ticket = err_without_ticket.into_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(extracted_ticket, Some(expected_ticket));
    assert_eq!(parts.disposition, SeedHostDisposition::PreEffectFailure);
    assert_eq!(parts.member_id, Some(SeedHostIdentifier::Rqbit));
    assert_eq!(
        parts.operation,
        Some(SeedHostOperationKind::UpdateHoldingPolicy)
    );
    assert_eq!(
        parts
            .cause
            .downcast_member_source::<SampleSeedHostMemberError>(),
        Some(&build_sample_seed_host_member_error(
            SampleSeedHostMemberErrorOverrides {
                detail: Some(String::from("lease store unreachable")),
                ..Default::default()
            }
        ))
    );
    assert_eq!(
        parts.unconsumed_single_use_ticket,
        Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default()
        ))
    );
    assert_eq!(absent_ticket, None);
} // error_consuming_extractors_move_unconsumed_single_use_ticket_and_parts_intact

/// Covers: SW-03, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: SeedHostError outer PartialEq equates MemberSource arms regardless of opaque inner error differences while comparing (disposition, member_id, operation), RefusalDetail structural equality, and test-configuration constant-time single-use ticket equality.
/// Arrange: two MemberSource errors with distinct inner SampleSeedHostMemberError messages, matching and distinct-slot RefusalDetail errors, a RefusalDetail error with a distinct member_id, one MemberSource vs RefusalDetail pair, and two errors differing solely in their single-use ticket payload bytes.
/// Act: evaluate PartialEq::eq across each pair while verifying downcast_member_source distinguishes the opaque inner member errors.
/// Assert: MemberSource errors with identical outer metadata and matching RefusalDetail errors compare equal while downcasting distinguishes the opaque inner member errors; distinct RefusalDetail values, distinct cause arms, distinct outer metadata, and distinct ticket payload bytes all compare unequal.
#[test]
fn error_outer_equality_ignores_opaque_inner_differences_and_compares_refusal_and_ticket() {
    // Arrange
    let member_a = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::PreEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_member_source(
            build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
                detail: Some(String::from("first adapter io error")),
                ..Default::default()
            }),
        )),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
    });
    let member_b = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::PreEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_member_source(
            build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
                detail: Some(String::from("distinct second adapter io error")),
                ..Default::default()
            }),
        )),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides::default(),
        ))),
    });
    let member_diff_ticket = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::PreEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_member_source(
            build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides::default()),
        )),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides {
                payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                    build_single_use_deployment_id(
                        SingleUseDeploymentIdConstructorParamsOverrides {
                            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                                bytes: Some([0x9E_u8; BYTES64_IDENTIFIER_BYTES]),
                            })),
                            ..Default::default()
                        },
                    ),
                )),
            },
        ))),
    });
    let detail_a = build_seed_host_error(SeedHostErrorOverrides {
        cause: Some(SeedHostErrorCause::from_refusal_detail(
            SeedHostRefusalDetail::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot),
            },
        )),
        ..Default::default()
    });
    let detail_b = build_seed_host_error(SeedHostErrorOverrides {
        cause: Some(SeedHostErrorCause::from_refusal_detail(
            SeedHostRefusalDetail::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Input(SeedHostInputSlot::Outboard),
            },
        )),
        ..Default::default()
    });
    let detail_diff_member = build_seed_host_error(SeedHostErrorOverrides {
        member_id: Some(Some(SeedHostIdentifier::Rqbit)),
        ..Default::default()
    });
    let member_on_value_refusal = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::ValueRefusal),
        cause: Some(SeedHostErrorCause::from_member_source(
            build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides::default()),
        )),
        ..Default::default()
    });

    // Act
    let outer_member_equal = member_a == member_b;
    let inner_member_equal = member_a.downcast_member_source::<SampleSeedHostMemberError>()
        == member_b.downcast_member_source::<SampleSeedHostMemberError>();

    // Assert
    assert!(outer_member_equal);
    assert!(!inner_member_equal);
    assert_ne!(member_a, member_diff_ticket);
    assert_eq!(
        detail_a,
        build_seed_host_error(SeedHostErrorOverrides::default())
    );
    assert_ne!(detail_a, detail_b);
    assert_ne!(detail_a, detail_diff_member);
    assert_ne!(detail_a, member_on_value_refusal);
} // error_outer_equality_ignores_opaque_inner_differences_and_compares_refusal_and_ticket

/// Covers: SW-03, BRANCH-ERROR-SECRET-FREE-FORMATTING-AND-SOURCE
/// Contract: Debug and Display on SeedHostError and SeedHostErrorParts render canonical identifier spellings and SingleUseFormDescriptor metadata without raw ticket payload bytes, and Error::source returns Some on MemberSource and BoundaryValidation and None on all other refusal details.
/// Arrange: a MemberSource SeedHostError and a SeedHostErrorParts each carrying a 32-byte PresenceConfirmationNonce ticket with ASCII payload "RAW_TICKET_PAYLOAD_MARKER_BYTES!", plus BoundaryValidation and ReceiptFormRefusal SeedHostError instances.
/// Act: format SeedHostError and SeedHostErrorParts via Debug and Display, and query Error::source across MemberSource, BoundaryValidation, and ReceiptFormRefusal.
/// Assert: formatted strings contain canonical spellings and presence_confirmation_nonce metadata while omitting "RAW_TICKET_PAYLOAD"; Error::source downcasts to SampleSeedHostMemberError on MemberSource, SeedHostBoundaryError on BoundaryValidation, and returns None on ReceiptFormRefusal.
#[test]
fn error_and_parts_format_secret_free_diagnostics_and_expose_error_source() {
    // Arrange
    let marker_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let member_error = build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        operation: Some(SeedHostOperationKind::PinCustody),
        detail: Some(String::from("socket broken pipe")),
    });
    let member_host_err = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::PreEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Rqbit)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_member_source(member_error.clone())),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides {
                payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(marker_form),
                        material: Some(SingleUseMaterial::Public(
                            b"RAW_TICKET_PAYLOAD_MARKER_BYTES!".to_vec(),
                        )),
                    }),
                )),
            },
        ))),
    });
    let parts = build_seed_host_error_parts(SeedHostErrorPartsOverrides {
        disposition: Some(SeedHostDisposition::ValueRefusal),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::EvictVoluntary)),
        unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
            SeedHostSingleUseTicketOverrides {
                payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(marker_form),
                        material: Some(SingleUseMaterial::Public(
                            b"RAW_TICKET_PAYLOAD_MARKER_BYTES!".to_vec(),
                        )),
                    }),
                )),
            },
        ))),
        ..Default::default()
    });
    let boundary_err = SeedHostBoundaryError::Declaration(
        SeedHostDeclarationError::ObligatedHoldingEvictionForbidden,
    );
    let boundary_host_err = build_seed_host_error(SeedHostErrorOverrides {
        cause: Some(SeedHostErrorCause::from_refusal_detail(
            SeedHostRefusalDetail::BoundaryValidation {
                slot: None,
                source: boundary_err.clone(),
            },
        )),
        ..Default::default()
    });
    let non_boundary_host_err = build_seed_host_error(SeedHostErrorOverrides::default());

    // Act
    let err_debug = format!("{member_host_err:?}");
    let err_display = format!("{member_host_err}");
    let parts_debug = format!("{parts:?}");
    let parts_display = format!("{parts}");
    let member_src = member_host_err
        .source()
        .and_then(|s| s.downcast_ref::<SampleSeedHostMemberError>());
    let boundary_src = boundary_host_err
        .source()
        .and_then(|s| s.downcast_ref::<SeedHostBoundaryError>());
    let non_boundary_src = non_boundary_host_err.source();

    // Assert
    assert!(err_debug.contains("pre_effect_failure"));
    assert!(err_display.contains("pre_effect_failure"));
    assert!(err_display.contains("rqbit"));
    assert!(err_display.contains("pin_custody"));
    assert!(err_display.contains("presence_confirmation_nonce"));
    assert!(!err_debug.contains("RAW_TICKET_PAYLOAD"));
    assert!(!err_display.contains("RAW_TICKET_PAYLOAD"));

    assert!(parts_debug.contains("value_refusal"));
    assert!(parts_display.contains("evict_voluntary"));
    assert!(parts_display.contains("presence_confirmation_nonce"));
    assert!(!parts_debug.contains("RAW_TICKET_PAYLOAD"));
    assert!(!parts_display.contains("RAW_TICKET_PAYLOAD"));

    assert_eq!(member_src, Some(&member_error));
    assert_eq!(boundary_src, Some(&boundary_err));
    assert!(non_boundary_src.is_none());
} // error_and_parts_format_secret_free_diagnostics_and_expose_error_source

/// Covers: SW-03, SW-04, BRANCH-VALIDATION-AND-CONSTRUCTION-ERROR-RECOVERY
/// Contract: SeedHostValidationError and SeedHostErrorConstructionError format secret-free diagnostics, report None and Some(&reason) from Error::source respectively, compare (reason, unconsumed_single_use_ticket) under test configuration, and recover unconsumed tickets by move via into_unconsumed_single_use_ticket and into_parts.
/// Arrange: all fourteen SeedHostValidationError variants and SeedHostErrorConstructionError instances carrying a 32-byte PresenceConfirmationNonce marker payload and a distinct ticket payload.
/// Act: format Debug/Display, inspect Error::source, reason, and unconsumed_single_use_ticket_form, compare PartialEq, and consume via into_unconsumed_single_use_ticket and into_parts.
/// Assert: every validation variant formats non-empty canonical text with None source; construction error and parts omit raw payload marker bytes, construction error reports reason, unconsumed_single_use_ticket_form, and Some(&reason) source, compares equal on matching tickets and unequal on distinct tickets, and recovers the exact ticket and parts by move.
#[test]
fn validation_and_construction_errors_format_secret_free_and_recover_unconsumed_tickets() {
    // Arrange
    let all_validation_variants = [
        SeedHostValidationError::UnknownIdentifierName {
            domain: SeedHostErrorDomain::Disposition,
            unrecognized_name: String::from("bad_disp"),
        },
        SeedHostValidationError::UnknownWireCode {
            domain: SeedHostErrorDomain::CauseKind,
            wire_code: 99_u8,
        },
        SeedHostValidationError::ChallengeDetailSchemeMismatch {
            root_scheme_id:
                protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
            challenge_form_scheme_id:
                protocol_products::merkle_commitment::CommitmentSchemeId::Blake3Bao1k,
        },
        SeedHostValidationError::UnverifiedChallengeCarriesVerifiedCustodyState {
            custody_state: SeedHostCustodyState::VerifiedSeeding,
        },
        SeedHostValidationError::AbsentHoldingCarriesCurrentState,
        SeedHostValidationError::ObligatedConflictRequiresObligatedHoldingKind {
            actual_holding_kind: Some(SeedHostHoldingKind::Voluntary),
        },
        SeedHostValidationError::ConflictMetadataIncompatibleWithObjectRole {
            object_role: SeedHostObjectRole::Sidecar,
        },
        SeedHostValidationError::ConflictLocatorSchemeMismatch {
            root_scheme_id:
                protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
            locator_scheme_id:
                protocol_products::merkle_commitment::CommitmentSchemeId::Blake3Bao1k,
        },
        SeedHostValidationError::SingleUseRecoveryForbiddenForDisposition {
            disposition: SeedHostDisposition::AmbiguousInFlightFailure,
        },
        SeedHostValidationError::ReplayedFailureCarriesSingleUseTicket,
        SeedHostValidationError::AlreadyClaimedOutputCarriesSingleUseTicket,
        SeedHostValidationError::MissingMemberIdForMemberSource,
        SeedHostValidationError::ContradictoryUnselectedMemberId {
            attributed_member_id: SeedHostIdentifier::Owned,
            unselected_identifier: SeedHostIdentifier::Rqbit,
        },
        SeedHostValidationError::DispositionIncompatibleWithRefusalDetail {
            disposition: SeedHostDisposition::SettledPostEffectFailure,
        },
    ];
    let marker_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let reason = SeedHostValidationError::SingleUseRecoveryForbiddenForDisposition {
        disposition: SeedHostDisposition::AmbiguousInFlightFailure,
    };
    let construct_err_a =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides {
                    payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                        build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(marker_form),
                                material: Some(SingleUseMaterial::Public(
                                    b"RAW_CONSTRUCT_TICKET_BYTES_MARK!".to_vec(),
                                )),
                            },
                        ),
                    )),
                },
            ))),
        });
    let construct_err_same =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides {
                    payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                        build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(marker_form),
                                material: Some(SingleUseMaterial::Public(
                                    b"RAW_CONSTRUCT_TICKET_BYTES_MARK!".to_vec(),
                                )),
                            },
                        ),
                    )),
                },
            ))),
        });
    let construct_err_diff =
        build_seed_host_error_construction_error(SeedHostErrorConstructionErrorOverrides {
            reason: Some(reason.clone()),
            ..Default::default()
        });
    let parts_sample = build_seed_host_error_construction_error_parts(
        SeedHostErrorConstructionErrorPartsOverrides {
            reason: Some(reason.clone()),
            unconsumed_single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                SeedHostSingleUseTicketOverrides {
                    payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                        build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(marker_form),
                                material: Some(SingleUseMaterial::Public(
                                    b"RAW_CONSTRUCT_TICKET_BYTES_MARK!".to_vec(),
                                )),
                            },
                        ),
                    )),
                },
            ))),
        },
    );
    let expected_marker_ticket =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(marker_form),
                    material: Some(SingleUseMaterial::Public(
                        b"RAW_CONSTRUCT_TICKET_BYTES_MARK!".to_vec(),
                    )),
                }),
            )),
        });

    // Act
    let c_debug = format!("{construct_err_a:?}");
    let c_display = format!("{construct_err_a}");
    let p_debug = format!("{parts_sample:?}");
    let p_display = format!("{parts_sample}");
    let c_reason = construct_err_a.reason().clone();
    let c_form = construct_err_a.unconsumed_single_use_ticket_form();
    let c_source_matches = construct_err_a
        .source()
        .and_then(|s| s.downcast_ref::<SeedHostValidationError>())
        == Some(&reason);
    let eq_same = construct_err_a == construct_err_same;
    let eq_diff = construct_err_a == construct_err_diff;
    let recovered_from_err = construct_err_a.into_unconsumed_single_use_ticket();
    let recovered_parts = construct_err_same.into_parts();

    // Assert
    for v in &all_validation_variants {
        assert!(!v.to_string().is_empty());
        assert!(!format!("{v:?}").is_empty());
        assert!(v.source().is_none());
    }
    assert!(c_display.contains("ambiguous_in_flight_failure"));
    assert!(!c_debug.contains("RAW_CONSTRUCT_TICKET"));
    assert!(!c_display.contains("RAW_CONSTRUCT_TICKET"));
    assert!(!p_debug.contains("RAW_CONSTRUCT_TICKET"));
    assert!(!p_display.contains("RAW_CONSTRUCT_TICKET"));
    assert_eq!(c_reason, reason);
    assert_eq!(c_form, Some(marker_form));
    assert!(c_source_matches);
    assert!(eq_same);
    assert!(!eq_diff);
    assert_eq!(recovered_from_err, Some(expected_marker_ticket));
    assert_eq!(recovered_parts, parts_sample);
} // validation_and_construction_errors_format_secret_free_and_recover_unconsumed_tickets
