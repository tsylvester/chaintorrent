//! Unit tests for `LifecycleError` non-consuming projections, opaque-source downcasting, safe recovery-action mapping, consuming extractors, outer equality, secret-free diagnostics, and `Error::source` in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationViewOverrides, LifecycleIdentifier,
    LifecycleOperationKind, SingleUseLifecycleAuthorizationConstructorParamsOverrides,
    build_lifecycle_authorization_view, build_single_use_lifecycle_authorization_product,
};

use super::{
    LIFECYCLE_CAPABILITY_NAME, LifecycleCauseKind, LifecycleDisposition, LifecycleErrorCause,
    LifecycleErrorCauseRef, LifecycleErrorConstructorParamsOverrides, LifecycleErrorDomain,
    LifecycleErrorIdentifierError, LifecycleErrorPartsOverrides, LifecycleReceiptSlot,
    LifecycleRecoveryAction, LifecycleRefusalDetail, SampleLifecycleMemberError,
    SampleLifecycleMemberErrorOverrides, build_lifecycle_error,
    build_lifecycle_error_constructor_params, build_lifecycle_error_parts,
    build_sample_lifecycle_member_error,
};

/// Covers: SI-06, IC-03, XA-04, BRANCH-ERROR-CAUSE-AND-AUTHORIZATION-PROJECTIONS
/// Contract: LifecycleError non-consuming accessors project capability_name, disposition, cause_kind, cause, refusal_detail, member_source, and authorization metadata without consuming single-use custody.
/// Arrange: one MemberSource LifecycleError carrying an authorization and one RefusalDetail LifecycleError without an authorization.
/// Act: invoke every non-consuming projection method on both errors.
/// Assert: every projection returns the exact expected identifier, borrowed reference, or authorization form descriptor.
#[test]
fn lifecycle_error_projects_cause_and_authorization_metadata_non_consumingly() {
    // Arrange
    let member_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::PreEffectFailure),
        ..Default::default()
    });
    let refusal_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::ValueRefusal),
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::UnselectedIdentifier {
                identifier: LifecycleIdentifier::ScheduledTask,
            },
        )),
        unconsumed_authorization: Some(None),
    });
    let expected_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );

    // Act & Assert
    assert_eq!(member_error.capability_name(), LIFECYCLE_CAPABILITY_NAME);
    assert_eq!(
        member_error.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert_eq!(member_error.cause_kind(), LifecycleCauseKind::MemberSource);
    let member_cause_kind = match member_error.cause() {
        LifecycleErrorCauseRef::MemberSource(source) => {
            assert_eq!(
                source.downcast_ref::<SampleLifecycleMemberError>(),
                Some(&build_sample_lifecycle_member_error(
                    SampleLifecycleMemberErrorOverrides::default()
                ))
            );
            LifecycleCauseKind::MemberSource
        }
        LifecycleErrorCauseRef::RefusalDetail(_) => LifecycleCauseKind::RefusalDetail,
    };
    assert_eq!(member_cause_kind, LifecycleCauseKind::MemberSource);
    assert_eq!(member_error.refusal_detail(), None);
    assert!(member_error.member_source().is_some());
    assert!(member_error.has_unconsumed_authorization());
    assert_eq!(
        member_error.unconsumed_authorization_form(),
        Some(expected_auth.form_descriptor())
    );
    assert_eq!(
        member_error.unconsumed_authorization(),
        Some(&expected_auth)
    );

    assert_eq!(refusal_error.capability_name(), LIFECYCLE_CAPABILITY_NAME);
    assert_eq!(
        refusal_error.disposition(),
        LifecycleDisposition::ValueRefusal
    );
    assert_eq!(
        refusal_error.cause_kind(),
        LifecycleCauseKind::RefusalDetail
    );
    let refusal_cause_detail = match refusal_error.cause() {
        LifecycleErrorCauseRef::MemberSource(_) => None,
        LifecycleErrorCauseRef::RefusalDetail(detail) => Some(detail),
    };
    assert_eq!(
        refusal_cause_detail,
        Some(&LifecycleRefusalDetail::UnselectedIdentifier {
            identifier: LifecycleIdentifier::ScheduledTask,
        })
    );
    assert_eq!(
        refusal_error.refusal_detail(),
        Some(&LifecycleRefusalDetail::UnselectedIdentifier {
            identifier: LifecycleIdentifier::ScheduledTask,
        })
    );
    assert!(refusal_error.member_source().is_none());
    assert!(!refusal_error.has_unconsumed_authorization());
    assert_eq!(refusal_error.unconsumed_authorization_form(), None);
    assert_eq!(refusal_error.unconsumed_authorization(), None);
} // lifecycle_error_projects_cause_and_authorization_metadata_non_consumingly

/// Covers: SI-06, IC-03, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH
/// Contract: downcast_member_source::<E> recovers the exact uniquely owned opaque member error by reference when E matches.
/// Arrange: LifecycleError wrapping a SampleLifecycleMemberError for WindowsService / RestartService.
/// Act: call downcast_member_source::<SampleLifecycleMemberError>().
/// Assert: returns Some(&expected_member) matching the exact member error value.
#[test]
fn downcast_member_source_recovers_matching_member_error_by_reference() {
    // Arrange
    let expected_member =
        build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
            adapter: Some(LifecycleIdentifier::WindowsService),
            operation: Some(LifecycleOperationKind::RestartService),
        });
    let error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        cause: Some(LifecycleErrorCause::MemberSource(Box::new(expected_member))),
        ..Default::default()
    });

    // Act
    let recovered = error.downcast_member_source::<SampleLifecycleMemberError>();

    // Assert
    assert_eq!(recovered, Some(&expected_member));
} // downcast_member_source_recovers_matching_member_error_by_reference

/// Covers: SI-06, IC-03, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL
/// Contract: downcast_member_source::<E> returns None when the carried member error has a different concrete type or when the cause is RefusalDetail.
/// Arrange: one MemberSource LifecycleError holding SampleLifecycleMemberError and one RefusalDetail LifecycleError.
/// Act: downcast MemberSource to LifecycleErrorIdentifierError and downcast RefusalDetail to SampleLifecycleMemberError.
/// Assert: both calls return None.
#[test]
fn downcast_member_source_returns_none_on_type_mismatch_or_refusal_detail() {
    // Arrange
    let member_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides::default());
    let refusal_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });

    // Act
    let mismatched = member_error.downcast_member_source::<LifecycleErrorIdentifierError>();
    let from_refusal = refusal_error.downcast_member_source::<SampleLifecycleMemberError>();

    // Assert
    assert_eq!(mismatched, None);
    assert_eq!(from_refusal, None);
} // downcast_member_source_returns_none_on_type_mismatch_or_refusal_detail

/// Covers: XA-04, BRANCH-ERROR-RECOVERY-ACTION-MAPPING
/// Contract: recovery_action() deterministically maps every LifecycleRefusalDetail variant and every MemberSource disposition to its safe closed LifecycleRecoveryAction.
/// Arrange: all six LifecycleRefusalDetail variants and all four LifecycleDisposition variants paired with MemberSource.
/// Act: evaluate recovery_action() on every constructed LifecycleError.
/// Assert: every case returns the exact safe LifecycleRecoveryAction stated by the branch contract.
#[test]
fn recovery_action_maps_every_refusal_detail_and_member_disposition() {
    // Arrange
    let refusal_cases = [
        (
            LifecycleRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Outcome,
            },
            LifecycleRecoveryAction::SupplyAcceptedLifecycleForm,
        ),
        (
            LifecycleRefusalDetail::UnselectedIdentifier {
                identifier: LifecycleIdentifier::Systemd,
            },
            LifecycleRecoveryAction::SelectRegisteredLifecycleMember,
        ),
        (
            LifecycleRefusalDetail::LiveLeaseConflict,
            LifecycleRecoveryAction::AwaitOrReconcileLiveLease,
        ),
        (
            LifecycleRefusalDetail::KeyPayloadMismatch,
            LifecycleRecoveryAction::IssueFreshIdempotencyKey,
        ),
        (
            LifecycleRefusalDetail::AlreadyClaimedSingleUseOutput,
            LifecycleRecoveryAction::IssueFreshIdempotencyKey,
        ),
        (
            LifecycleRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
            },
            LifecycleRecoveryAction::InspectObservedServiceSettlement,
        ),
    ];
    let member_cases = [
        (
            LifecycleDisposition::ValueRefusal,
            LifecycleRecoveryAction::SupplyAcceptedLifecycleForm,
        ),
        (
            LifecycleDisposition::PreEffectFailure,
            LifecycleRecoveryAction::RetryPreEffectLifecycleCall,
        ),
        (
            LifecycleDisposition::SettledPostEffectFailure,
            LifecycleRecoveryAction::InspectObservedServiceSettlement,
        ),
        (
            LifecycleDisposition::AmbiguousInFlightFailure,
            LifecycleRecoveryAction::AwaitOrReconcileLiveLease,
        ),
    ];

    // Act & Assert
    for (detail, expected_action) in refusal_cases {
        let error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::ValueRefusal),
            cause: Some(LifecycleErrorCause::RefusalDetail(detail)),
            ..Default::default()
        });
        assert_eq!(error.recovery_action(), expected_action);
    }
    for (disposition, expected_action) in member_cases {
        let error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(disposition),
            ..Default::default()
        });
        assert_eq!(error.recovery_action(), expected_action);
    }
} // recovery_action_maps_every_refusal_detail_and_member_disposition

/// Covers: IC-03, BRANCH-ERROR-EXTRACT-UNCONSUMED-AUTHORIZATION
/// Contract: into_unconsumed_authorization and into_parts move out the unconsumed SingleUseLifecycleAuthorizationProduct (or None) and decomposed parts intact.
/// Arrange: one pre-custody LifecycleError carrying an authorization, one post-custody LifecycleError without one, and one pre-custody LifecycleError for into_parts.
/// Act: invoke into_unconsumed_authorization on the first two and into_parts on the third.
/// Assert: extracted authorization matches expected constant-time value, post-custody extraction returns None, and into_parts matches build_lifecycle_error_parts.
#[test]
fn consuming_extractors_move_out_unconsumed_authorization_and_parts() {
    // Arrange
    let pre_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::PreEffectFailure),
        ..Default::default()
    });
    let post_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::SettledPostEffectFailure),
        ..Default::default()
    });
    let parts_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::ValueRefusal),
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Authorization,
            },
        )),
        ..Default::default()
    });
    let expected_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
    );
    let expected_parts = build_lifecycle_error_parts(LifecycleErrorPartsOverrides {
        disposition: Some(LifecycleDisposition::ValueRefusal),
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Authorization,
            },
        )),
        ..Default::default()
    });

    // Act
    let extracted_pre = pre_error.into_unconsumed_authorization();
    let extracted_post = post_error.into_unconsumed_authorization();
    let extracted_parts = parts_error.into_parts();

    // Assert
    assert_eq!(extracted_pre, Some(expected_auth));
    assert_eq!(extracted_post, None);
    assert_eq!(extracted_parts, expected_parts);
} // consuming_extractors_move_out_unconsumed_authorization_and_parts

/// Covers: SI-06, IC-03, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: outer PartialEq on LifecycleError, LifecycleErrorConstructorParams, and LifecycleErrorParts ignores opaque MemberSource payloads, compares RefusalDetail structurally, and uses constant-time single-use equality under test configuration.
/// Arrange: pairs with distinct opaque MemberSource values, distinct cause kinds, distinct dispositions, distinct refusal details, and distinct authorization nonces.
/// Act: compare pairs via == and != on LifecycleError, LifecycleErrorConstructorParams, and LifecycleErrorParts.
/// Assert: outer-identical MemberSource errors compare equal while every difference in disposition, cause kind, refusal detail, or single-use nonce compares unequal.
#[test]
fn outer_equality_ignores_opaque_member_payload_and_compares_structured_fields() {
    // Arrange
    let member_a = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        cause: Some(LifecycleErrorCause::MemberSource(Box::new(
            build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
                adapter: Some(LifecycleIdentifier::Systemd),
                operation: Some(LifecycleOperationKind::InstallService),
            }),
        ))),
        ..Default::default()
    });
    let member_b = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        cause: Some(LifecycleErrorCause::MemberSource(Box::new(
            LifecycleErrorIdentifierError::UnknownIdentifierName {
                domain: LifecycleErrorDomain::Disposition,
                unrecognized_name: "other".to_owned(),
            },
        ))),
        ..Default::default()
    });
    let diff_disposition = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::ValueRefusal),
        ..Default::default()
    });
    let diff_cause_kind = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });
    let diff_refusal_detail = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::KeyPayloadMismatch,
        )),
        ..Default::default()
    });
    let diff_nonce = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        unconsumed_authorization: Some(Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some([0x99_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let params_a = build_lifecycle_error_constructor_params(
        LifecycleErrorConstructorParamsOverrides::default(),
    );
    let params_b =
        build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
            cause: Some(LifecycleErrorCause::MemberSource(Box::new(
                build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
                    adapter: Some(LifecycleIdentifier::Launchd),
                    ..Default::default()
                }),
            ))),
            ..Default::default()
        });
    let parts_a = build_lifecycle_error_parts(LifecycleErrorPartsOverrides::default());
    let parts_b = build_lifecycle_error_parts(LifecycleErrorPartsOverrides {
        cause: Some(LifecycleErrorCause::MemberSource(Box::new(
            build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
                adapter: Some(LifecycleIdentifier::WindowsService),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    // Act & Assert
    assert_eq!(member_a, member_b);
    assert_ne!(member_a, diff_disposition);
    assert_ne!(member_a, diff_cause_kind);
    assert_ne!(diff_cause_kind, diff_refusal_detail);
    assert_ne!(member_a, diff_nonce);
    assert_eq!(params_a, params_b);
    assert_eq!(parts_a, parts_b);
} // outer_equality_ignores_opaque_member_payload_and_compares_structured_fields

/// Covers: IC-03, XA-04, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on LifecycleError (and Debug on LifecycleErrorConstructorParams and LifecycleErrorParts) render canonical capability, disposition, cause, recovery_action, and descriptor-only authorization metadata with zero raw nonce bytes.
/// Arrange: MemberSource LifecycleError with sentinel 0xFA nonce bytes, RefusalDetail LifecycleError with None authorization, plus ConstructorParams and Parts carrying sentinel 0xFA nonce bytes.
/// Act: format Debug and Display on the LifecycleError values and Debug on ConstructorParams and Parts.
/// Assert: formatted output includes required canonical fields and omits raw sentinel nonce byte representations.
#[test]
fn debug_and_display_render_canonical_identifiers_without_leaking_nonce_bytes() {
    // Arrange
    let member_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::PreEffectFailure),
        unconsumed_authorization: Some(Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some([0xFA_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let refusal_error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        disposition: Some(LifecycleDisposition::ValueRefusal),
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::LiveLeaseConflict,
        )),
        unconsumed_authorization: Some(None),
    });
    let params =
        build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
            unconsumed_authorization: Some(Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                    view: Some(build_lifecycle_authorization_view(
                        LifecycleAuthorizationViewOverrides {
                            confirmation_nonce: Some([0xFA_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let parts = build_lifecycle_error_parts(LifecycleErrorPartsOverrides {
        unconsumed_authorization: Some(Some(build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some([0xFA_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    // Act
    let member_debug = format!("{member_error:?}");
    let member_display = member_error.to_string();
    let refusal_display = refusal_error.to_string();
    let params_debug = format!("{params:?}");
    let parts_debug = format!("{parts:?}");

    // Assert
    assert!(member_debug.contains("capability: \"lifecycle\""));
    assert!(member_debug.contains("unconsumed_authorization_form: Some("));
    assert!(member_debug.contains("recovery_action: RetryPreEffectLifecycleCall"));
    assert!(!member_debug.contains("250"));
    assert!(!member_debug.contains("fafa"));
    assert!(member_display.contains("capability=lifecycle"));
    assert!(member_display.contains("disposition=pre_effect_failure"));
    assert!(member_display.contains("cause=member_source(sample lifecycle member error"));
    assert!(member_display.contains(
        "unconsumed_authorization=presence_confirmed_mutation:user_persistent:user_principal_single_instance:principal_id_evm_bytes20"
    ));
    assert!(member_display.contains("recovery_action=retry_pre_effect_lifecycle_call"));
    assert!(!member_display.contains("250"));
    assert!(!member_display.contains("fafa"));
    assert!(refusal_display.contains("capability=lifecycle"));
    assert!(refusal_display.contains("disposition=value_refusal"));
    assert!(refusal_display.contains("cause=refusal_detail(live_lease_conflict)"));
    assert!(refusal_display.contains("unconsumed_authorization=none"));
    assert!(refusal_display.contains("recovery_action=await_or_reconcile_live_lease"));
    assert!(params_debug.contains("LifecycleErrorConstructorParams"));
    assert!(params_debug.contains("unconsumed_authorization_form: Some("));
    assert!(!params_debug.contains("250"));
    assert!(!params_debug.contains("fafa"));
    assert!(parts_debug.contains("LifecycleErrorParts"));
    assert!(parts_debug.contains("unconsumed_authorization_form: Some("));
    assert!(!parts_debug.contains("250"));
    assert!(!parts_debug.contains("fafa"));
} // debug_and_display_render_canonical_identifiers_without_leaking_nonce_bytes

/// Covers: SI-06, IC-03, BRANCH-ERROR-STD-SOURCE-MEMBER-DELEGATE
/// Contract: std::error::Error::source returns Some(member_source) unchanged when LifecycleError carries MemberSource.
/// Arrange: LifecycleError carrying a SampleLifecycleMemberError for Launchd / EnableService.
/// Act: invoke std::error::Error::source and downcast the returned reference to SampleLifecycleMemberError.
/// Assert: Error::source returns Some and downcasts to the exact expected SampleLifecycleMemberError.
#[test]
fn std_error_source_delegates_unchanged_member_source() {
    // Arrange
    let expected_member =
        build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides {
            adapter: Some(LifecycleIdentifier::Launchd),
            operation: Some(LifecycleOperationKind::EnableService),
        });
    let error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        cause: Some(LifecycleErrorCause::MemberSource(Box::new(expected_member))),
        ..Default::default()
    });

    // Act
    let source = error.source();
    let downcast = source.and_then(|err| err.downcast_ref::<SampleLifecycleMemberError>());

    // Assert
    assert_eq!(downcast, Some(&expected_member));
} // std_error_source_delegates_unchanged_member_source

/// Covers: SI-06, IC-03, BRANCH-ERROR-STD-SOURCE-REFUSAL-NONE
/// Contract: std::error::Error::source returns None when LifecycleError carries RefusalDetail.
/// Arrange: LifecycleError carrying LifecycleRefusalDetail::AlreadyClaimedSingleUseOutput.
/// Act: invoke std::error::Error::source.
/// Assert: returns None.
#[test]
fn std_error_source_returns_none_for_refusal_detail() {
    // Arrange
    let error = build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
        cause: Some(LifecycleErrorCause::RefusalDetail(
            LifecycleRefusalDetail::AlreadyClaimedSingleUseOutput,
        )),
        ..Default::default()
    });

    // Act
    let source = error.source();

    // Assert
    assert!(source.is_none());
} // std_error_source_returns_none_for_refusal_detail
