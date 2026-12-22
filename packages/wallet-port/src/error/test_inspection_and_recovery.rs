//! Unit tests for opaque member-source downcasting, metadata inspection, by-move single-use recovery, and outer equality in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};

use crate::declaration::WalletIdentifier;

use super::test::AlternateWalletMemberError;
use super::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParamsOverrides, PostCustodyWalletDisposition,
    RecoverableMemberWalletErrorParamsOverrides, RecoverableWalletDisposition,
    ReplayedWalletDisposition, SampleWalletMemberError, SampleWalletMemberErrorOverrides,
    ValidatedWalletErrorCause, WalletDisposition, WalletError, WalletErrorCause,
    WalletErrorConstructorParamsOverrides, WalletErrorInvariantErrorConstructorParamsOverrides,
    WalletErrorParts, WalletErrorPartsOverrides, WalletErrorValidationReason,
    WalletFailedCapability, WalletRecoveryAction, WalletRefusalDetail,
    build_live_wallet_refusal_error_params, build_recoverable_member_wallet_error_params,
    build_sample_wallet_member_error, build_wallet_error, build_wallet_error_constructor_params,
    build_wallet_error_invariant_error, build_wallet_error_invariant_error_constructor_params,
    build_wallet_error_parts,
};

/// Covers: IW-07@v2, XA-04@v2, BRANCH-OPAQUE-MEMBER-SOURCE-DOWNCAST
/// Contract: has_member_source, member_source, and downcast_member_source borrow the boxed member error on MemberSource, match only the concrete dynamic type E, and return false/None on RefusalDetail.
/// Arrange: a MemberSource WalletError holding SampleWalletMemberError and a RefusalDetail WalletError.
/// Act: evaluate has_member_source, member_source, downcast_member_source::<SampleWalletMemberError>, and downcast_member_source::<AlternateWalletMemberError> on both errors.
/// Assert: MemberSource downcasts cleanly to SampleWalletMemberError, returns None for AlternateWalletMemberError, and RefusalDetail returns false and None.
#[test]
fn opaque_member_source_borrows_and_downcasts_exact_dynamic_type_only() {
    // Arrange
    let sample = build_sample_wallet_member_error(SampleWalletMemberErrorOverrides {
        member_id: Some(WalletIdentifier::WalletConnect),
        diagnostic_code: Some(777),
    });
    let member_err =
        WalletError::from_recoverable_member_error(build_recoverable_member_wallet_error_params(
            sample.clone(),
            RecoverableMemberWalletErrorParamsOverrides::default(),
        ));
    let refusal_err = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
        LiveWalletRefusalErrorParamsOverrides::default(),
    ));

    // Act
    let member_has = member_err.has_member_source();
    let member_ref = member_err.member_source();
    let member_match = member_err.downcast_member_source::<SampleWalletMemberError>();
    let member_mismatch = member_err.downcast_member_source::<AlternateWalletMemberError>();

    let refusal_has = refusal_err.has_member_source();
    let refusal_ref = refusal_err.member_source();
    let refusal_downcast = refusal_err.downcast_member_source::<SampleWalletMemberError>();

    // Assert
    assert!(member_has);
    assert!(member_ref.is_some());
    assert_eq!(member_match, Some(&sample));
    assert_eq!(member_mismatch, None);
    assert!(!refusal_has);
    assert!(refusal_ref.is_none());
    assert_eq!(refusal_downcast, None);
} // opaque_member_source_borrows_and_downcasts_exact_dynamic_type_only

/// Covers: IW-07@v2, XA-04@v2, BRANCH-REFUSAL-DETAIL-AND-METADATA-INSPECTION
/// Contract: non-consuming accessors project disposition, failed_capability, member_id, recovery_action, refusal_detail, presence ticket borrow/form, and invariant reason accurately.
/// Arrange: a RefusalDetail WalletError with a presence ticket, a MemberSource WalletError without a ticket, and a WalletErrorInvariantError with a ticket.
/// Act: invoke every non-consuming getter on all three values.
/// Assert: every returned value matches the arranged fields without consuming the errors.
#[test]
fn non_consuming_getters_project_metadata_refusal_detail_and_ticket_form() {
    // Arrange
    let ticket_payload = b"INSPECT_TICKET_16";
    let expected_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: ticket_payload.len(),
    };
    let refusal_err = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
        LiveWalletRefusalErrorParamsOverrides {
            disposition: Some(RecoverableWalletDisposition::ValueRefusal),
            failed_capability: Some(WalletFailedCapability::ActiveSessionInspection),
            member_id: Some(Some(WalletIdentifier::WalletConnect)),
            recovery_action: Some(WalletRecoveryAction::SwitchChainOrAccount),
            detail: Some(LiveWalletRefusalDetail::KeyPayloadMismatch),
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(expected_form),
                    material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
                },
            ))),
        },
    ));
    let member_err = build_wallet_error(WalletErrorConstructorParamsOverrides::default());
    let invariant_err =
        build_wallet_error_invariant_error(WalletErrorInvariantErrorConstructorParamsOverrides {
            reason: Some(
                WalletErrorValidationReason::SingleUseTicketForbiddenOnPostCustodyDisposition {
                    disposition: PostCustodyWalletDisposition::AmbiguousInFlight,
                },
            ),
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(expected_form),
                    material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
                },
            ))),
        });

    // Act
    let disp = refusal_err.disposition();
    let cap = refusal_err.failed_capability();
    let mid = refusal_err.member_id();
    let rec = refusal_err.recovery_action();
    let detail = refusal_err.refusal_detail();
    let ticket_ref = refusal_err.unconsumed_presence_ticket();
    let ticket_form = refusal_err.unconsumed_presence_ticket_form();
    let member_detail = member_err.refusal_detail();
    let member_ticket = member_err.unconsumed_presence_ticket();
    let member_ticket_form = member_err.unconsumed_presence_ticket_form();
    let inv_reason = invariant_err.reason();
    let inv_ticket = invariant_err.unconsumed_presence_ticket();

    // Assert
    assert_eq!(disp, WalletDisposition::ValueRefusal);
    assert_eq!(cap, WalletFailedCapability::ActiveSessionInspection);
    assert_eq!(mid, Some(WalletIdentifier::WalletConnect));
    assert_eq!(rec, WalletRecoveryAction::SwitchChainOrAccount);
    assert_eq!(detail, Some(&WalletRefusalDetail::KeyPayloadMismatch));
    assert_eq!(
        ticket_ref,
        Some(&build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(expected_form),
                material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
            }
        ))
    );
    assert_eq!(ticket_form, Some(expected_form));
    assert_eq!(member_detail, None);
    assert_eq!(member_ticket, None);
    assert_eq!(member_ticket_form, None);
    assert_eq!(
        inv_reason,
        &WalletErrorValidationReason::SingleUseTicketForbiddenOnPostCustodyDisposition {
            disposition: PostCustodyWalletDisposition::AmbiguousInFlight,
        }
    );
    assert_eq!(
        inv_ticket,
        Some(&build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(expected_form),
                material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
            }
        ))
    );
} // non_consuming_getters_project_metadata_refusal_detail_and_ticket_form

/// Covers: IW-07@v2, BRANCH-SINGLE-USE-PRESENCE-TICKET-RECOVERY
/// Contract: into_unconsumed_presence_ticket and into_parts move Some(SingleUseWrapper) out intact and return None when absent.
/// Arrange: WalletError instances with and without a presence ticket and WalletErrorInvariantError instances with and without a ticket.
/// Act: consume via into_unconsumed_presence_ticket and into_parts.
/// Assert: every Some(ticket) returns byte-for-byte equal to the original ticket and every absent case returns None alongside complete WalletErrorParts.
#[test]
fn consuming_recovery_moves_single_use_ticket_and_parts_out_intact() {
    // Arrange
    let ticket_payload = b"RECOVERABLE_NONCE_32_BYTES_01234";
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: ticket_payload.len(),
    };
    let with_ticket = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
        LiveWalletRefusalErrorParamsOverrides {
            detail: Some(LiveWalletRefusalDetail::LiveLeaseConflict),
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ticket_form),
                    material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
                },
            ))),
            ..LiveWalletRefusalErrorParamsOverrides::default()
        },
    ));
    let for_parts = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
        LiveWalletRefusalErrorParamsOverrides {
            detail: Some(LiveWalletRefusalDetail::LiveLeaseConflict),
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ticket_form),
                    material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
                },
            ))),
            ..LiveWalletRefusalErrorParamsOverrides::default()
        },
    ));
    let without_ticket = build_wallet_error(WalletErrorConstructorParamsOverrides::default());
    let invariant_with =
        build_wallet_error_invariant_error(WalletErrorInvariantErrorConstructorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ticket_form),
                    material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
                },
            ))),
            ..WalletErrorInvariantErrorConstructorParamsOverrides::default()
        });
    let invariant_without = build_wallet_error_invariant_error(
        WalletErrorInvariantErrorConstructorParamsOverrides::default(),
    );

    // Act
    let extracted = with_ticket.into_unconsumed_presence_ticket();
    let parts = for_parts.into_parts();
    let extracted_none = without_ticket.into_unconsumed_presence_ticket();
    let invariant_extracted = invariant_with.into_unconsumed_presence_ticket();
    let invariant_none = invariant_without.into_unconsumed_presence_ticket();

    // Assert
    assert_eq!(
        extracted,
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ticket_form),
                material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
            }
        ))
    );
    assert_eq!(
        parts,
        WalletErrorParts {
            disposition: WalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            cause: WalletErrorCause::RefusalDetail(WalletRefusalDetail::LiveLeaseConflict),
            unconsumed_presence_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ticket_form),
                    material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
                }
            )),
        }
    );
    assert_eq!(extracted_none, None);
    assert_eq!(
        invariant_extracted,
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ticket_form),
                material: Some(SingleUseMaterial::Public(ticket_payload.to_vec())),
            }
        ))
    );
    assert_eq!(invariant_none, None);
} // consuming_recovery_moves_single_use_ticket_and_parts_out_intact

/// Covers: IW-07@v2, XA-04@v2, BRANCH-OUTER-EQUALITY-OPAQUE-BOUNDARY-AND-TICKET
/// Contract: outer equality compares all metadata and refusal details, treats MemberSource arms as equal across opaque payloads while distinguishing RefusalDetail vs MemberSource, and distinguishes same-descriptor tickets with different bytes under test config.
/// Arrange: pairs of WalletError, ValidatedWalletErrorCause, WalletErrorConstructorParams, LiveWalletRefusalErrorParams, RecoverableMemberWalletErrorParams, WalletErrorParts, WalletErrorInvariantErrorConstructorParams, and WalletErrorInvariantError differing by opaque source, single metadata or refusal-detail fields, cause arm, or same-length ticket payload bytes.
/// Act: compare each pair with PartialEq (== / !=).
/// Assert: matching outer fields with distinct opaque sources compare equal; every single-field metadata, refusal-detail, cause-arm, and ticket payload byte difference compares unequal.
#[test]
fn outer_equality_ignores_opaque_member_sources_and_distinguishes_metadata_and_ticket_bytes() {
    // Arrange
    let form_16 = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let form_10 = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 10,
    };
    let form_15 = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 15,
    };
    let form_11 = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 11,
    };
    let form_12 = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 12,
    };
    let err_m1 =
        WalletError::from_recoverable_member_error(build_recoverable_member_wallet_error_params(
            build_sample_wallet_member_error(SampleWalletMemberErrorOverrides {
                diagnostic_code: Some(10),
                ..SampleWalletMemberErrorOverrides::default()
            }),
            RecoverableMemberWalletErrorParamsOverrides {
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form_16),
                        material: Some(SingleUseMaterial::Public(b"TICKET_PAYLOAD_A".to_vec())),
                    },
                ))),
                ..RecoverableMemberWalletErrorParamsOverrides::default()
            },
        ));
    let err_m2 =
        WalletError::from_recoverable_member_error(build_recoverable_member_wallet_error_params(
            AlternateWalletMemberError { reason_code: 999 },
            RecoverableMemberWalletErrorParamsOverrides {
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form_16),
                        material: Some(SingleUseMaterial::Public(b"TICKET_PAYLOAD_A".to_vec())),
                    },
                ))),
                ..RecoverableMemberWalletErrorParamsOverrides::default()
            },
        ));
    let err_diff_ticket_bytes =
        WalletError::from_recoverable_member_error(build_recoverable_member_wallet_error_params(
            build_sample_wallet_member_error(SampleWalletMemberErrorOverrides {
                diagnostic_code: Some(10),
                ..SampleWalletMemberErrorOverrides::default()
            }),
            RecoverableMemberWalletErrorParamsOverrides {
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(form_16),
                        material: Some(SingleUseMaterial::Public(b"TICKET_PAYLOAD_B".to_vec())),
                    },
                ))),
                ..RecoverableMemberWalletErrorParamsOverrides::default()
            },
        ));
    let err_refusal = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
        LiveWalletRefusalErrorParamsOverrides {
            disposition: Some(RecoverableWalletDisposition::PreEffectFailure),
            failed_capability: Some(WalletFailedCapability::ExplicitNonceIntentSigning),
            member_id: Some(Some(WalletIdentifier::Eip1193)),
            recovery_action: Some(WalletRecoveryAction::RetryPromptOrSelectLocalCustody),
            detail: Some(LiveWalletRefusalDetail::LiveLeaseConflict),
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_16),
                    material: Some(SingleUseMaterial::Public(b"TICKET_PAYLOAD_A".to_vec())),
                },
            ))),
        },
    ));
    let base_err = build_wallet_error(WalletErrorConstructorParamsOverrides::default());
    let single_field_diffs = [
        build_wallet_error(WalletErrorConstructorParamsOverrides {
            disposition: Some(WalletDisposition::ValueRefusal),
            ..WalletErrorConstructorParamsOverrides::default()
        }),
        build_wallet_error(WalletErrorConstructorParamsOverrides {
            failed_capability: Some(WalletFailedCapability::MemberDispatch),
            ..WalletErrorConstructorParamsOverrides::default()
        }),
        build_wallet_error(WalletErrorConstructorParamsOverrides {
            member_id: Some(Some(WalletIdentifier::WalletConnect)),
            ..WalletErrorConstructorParamsOverrides::default()
        }),
        build_wallet_error(WalletErrorConstructorParamsOverrides {
            recovery_action: Some(WalletRecoveryAction::SelectConfiguredMember),
            ..WalletErrorConstructorParamsOverrides::default()
        }),
    ];
    let refusal_base = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
        LiveWalletRefusalErrorParamsOverrides::default(),
    ));
    let refusal_other = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
        LiveWalletRefusalErrorParamsOverrides {
            detail: Some(LiveWalletRefusalDetail::KeyPayloadMismatch),
            ..LiveWalletRefusalErrorParamsOverrides::default()
        },
    ));

    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let v_causes = [
        ValidatedWalletErrorCause::RecoverableRefusal {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            detail: LiveWalletRefusalDetail::LiveLeaseConflict,
            unconsumed_presence_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_10),
                    material: Some(SingleUseMaterial::Public(b"V_TICKET_A".to_vec())),
                },
            )),
        },
        ValidatedWalletErrorCause::PostCustodyRefusal {
            disposition: PostCustodyWalletDisposition::SettledPostEffect,
            detail: LiveWalletRefusalDetail::LiveLeaseConflict,
        },
        ValidatedWalletErrorCause::ReplayedFailure {
            disposition: ReplayedWalletDisposition::SettledPostEffect,
            outcome: Box::new(outcome),
        },
        ValidatedWalletErrorCause::RecoverableMemberSource {
            disposition: RecoverableWalletDisposition::PreEffectFailure,
            source: Box::new(build_sample_wallet_member_error(Default::default())),
            unconsumed_presence_ticket: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_10),
                    material: Some(SingleUseMaterial::Public(b"V_TICKET_A".to_vec())),
                },
            )),
        },
        ValidatedWalletErrorCause::PostCustodyMemberSource {
            disposition: PostCustodyWalletDisposition::AmbiguousInFlight,
            source: Box::new(build_sample_wallet_member_error(Default::default())),
        },
    ];
    let params_a = build_recoverable_member_wallet_error_params(
        build_sample_wallet_member_error(SampleWalletMemberErrorOverrides {
            diagnostic_code: Some(1),
            ..SampleWalletMemberErrorOverrides::default()
        }),
        RecoverableMemberWalletErrorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_15),
                    material: Some(SingleUseMaterial::Public(b"PARAMS_TICKET_1".to_vec())),
                },
            ))),
            ..RecoverableMemberWalletErrorParamsOverrides::default()
        },
    );
    let params_b = build_recoverable_member_wallet_error_params(
        build_sample_wallet_member_error(SampleWalletMemberErrorOverrides {
            diagnostic_code: Some(2),
            ..SampleWalletMemberErrorOverrides::default()
        }),
        RecoverableMemberWalletErrorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_15),
                    material: Some(SingleUseMaterial::Public(b"PARAMS_TICKET_1".to_vec())),
                },
            ))),
            ..RecoverableMemberWalletErrorParamsOverrides::default()
        },
    );
    let inv_a =
        build_wallet_error_invariant_error(WalletErrorInvariantErrorConstructorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_11),
                    material: Some(SingleUseMaterial::Public(b"INV_BYTES_1".to_vec())),
                },
            ))),
            ..WalletErrorInvariantErrorConstructorParamsOverrides::default()
        });
    let inv_b =
        build_wallet_error_invariant_error(WalletErrorInvariantErrorConstructorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_11),
                    material: Some(SingleUseMaterial::Public(b"INV_BYTES_2".to_vec())),
                },
            ))),
            ..WalletErrorInvariantErrorConstructorParamsOverrides::default()
        });
    let inv_params_a = build_wallet_error_invariant_error_constructor_params(
        WalletErrorInvariantErrorConstructorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_11),
                    material: Some(SingleUseMaterial::Public(b"INV_BYTES_1".to_vec())),
                },
            ))),
            ..WalletErrorInvariantErrorConstructorParamsOverrides::default()
        },
    );
    let inv_params_b = build_wallet_error_invariant_error_constructor_params(
        WalletErrorInvariantErrorConstructorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_11),
                    material: Some(SingleUseMaterial::Public(b"INV_BYTES_2".to_vec())),
                },
            ))),
            ..WalletErrorInvariantErrorConstructorParamsOverrides::default()
        },
    );
    let live_params_a =
        build_live_wallet_refusal_error_params(LiveWalletRefusalErrorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_12),
                    material: Some(SingleUseMaterial::Public(b"LIVE_BYTES_1".to_vec())),
                },
            ))),
            ..LiveWalletRefusalErrorParamsOverrides::default()
        });
    let live_params_b =
        build_live_wallet_refusal_error_params(LiveWalletRefusalErrorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(form_12),
                    material: Some(SingleUseMaterial::Public(b"LIVE_BYTES_2".to_vec())),
                },
            ))),
            ..LiveWalletRefusalErrorParamsOverrides::default()
        });
    let parts_a = build_wallet_error_parts(WalletErrorPartsOverrides {
        unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_12),
                material: Some(SingleUseMaterial::Public(b"PART_BYTES_1".to_vec())),
            },
        ))),
        ..WalletErrorPartsOverrides::default()
    });
    let parts_b = build_wallet_error_parts(WalletErrorPartsOverrides {
        unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_12),
                material: Some(SingleUseMaterial::Public(b"PART_BYTES_2".to_vec())),
            },
        ))),
        ..WalletErrorPartsOverrides::default()
    });
    let ctor_a = build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
        unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_12),
                material: Some(SingleUseMaterial::Public(b"CTOR_BYTES_1".to_vec())),
            },
        ))),
        ..WalletErrorConstructorParamsOverrides::default()
    });
    let ctor_b = build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
        unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(form_12),
                material: Some(SingleUseMaterial::Public(b"CTOR_BYTES_2".to_vec())),
            },
        ))),
        ..WalletErrorConstructorParamsOverrides::default()
    });

    // Act
    let m1_eq_m2 = err_m1 == err_m2;
    let m1_eq_diff_bytes = err_m1 == err_diff_ticket_bytes;
    let m1_eq_refusal = err_m1 == err_refusal;
    let single_field_equalities: Vec<bool> =
        single_field_diffs.iter().map(|d| &base_err == d).collect();
    let refusal_diff_detail_eq = refusal_base == refusal_other;
    let params_eq = params_a == params_b;
    let inv_eq = inv_a == inv_b;
    let inv_params_eq = inv_params_a == inv_params_b;
    let live_params_eq = live_params_a == live_params_b;
    let parts_eq = parts_a == parts_b;
    let ctor_eq = ctor_a == ctor_b;
    let post_member_eq = ValidatedWalletErrorCause::PostCustodyMemberSource {
        disposition: PostCustodyWalletDisposition::AmbiguousInFlight,
        source: Box::new(build_sample_wallet_member_error(Default::default())),
    } == ValidatedWalletErrorCause::PostCustodyMemberSource {
        disposition: PostCustodyWalletDisposition::AmbiguousInFlight,
        source: Box::new(AlternateWalletMemberError { reason_code: 5 }),
    };

    // Assert
    assert!(m1_eq_m2);
    assert!(!m1_eq_diff_bytes);
    assert!(!m1_eq_refusal);
    for eq_flag in single_field_equalities {
        assert!(!eq_flag);
    }
    assert!(!refusal_diff_detail_eq);
    assert!(!params_eq);
    assert!(!inv_eq);
    assert!(!inv_params_eq);
    assert!(!live_params_eq);
    assert!(!parts_eq);
    assert!(!ctor_eq);
    assert!(post_member_eq);
    for (idx_a, cause_a) in v_causes.iter().enumerate() {
        for (idx_b, cause_b) in v_causes.iter().enumerate() {
            assert_eq!(cause_a == cause_b, idx_a == idx_b);
        }
    }
} // outer_equality_ignores_opaque_member_sources_and_distinguishes_metadata_and_ticket_bytes
