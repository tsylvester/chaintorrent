//! Unit tests covering `QuotaAllowance` encoding, receipt decoding, action admission, and checked debit (`LC07`, `RO-01`, `RO-02`).

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use super::interface::{
    MAX_QUOTA_ALLOWANCE_ENCODED_BYTES, MAX_QUOTA_ALLOWANCE_UNITS, MAX_QUOTA_ALLOWED_ACTIONS,
    MAX_QUOTA_PERIOD_DURATION_SECONDS, MIN_QUOTA_ALLOWANCE_ENCODED_BYTES,
    MIN_QUOTA_ALLOWANCE_UNITS, MIN_QUOTA_PERIOD_DURATION_SECONDS, QuotaAllowance,
    QuotaAllowanceFormDescriptor, QuotaAllowanceView, SubmissionDeclarationError,
};
use super::mock::{
    AllowedActionsQuotaViewOverrides, PeriodicAllowedActionsQuotaViewOverrides,
    PeriodicWindowQuotaViewOverrides, QuotaActionCheckParamsOverrides,
    QuotaAllowanceConstructorParamsOverrides, QuotaAllowanceReceiptParamsOverrides,
    QuotaDebitParamsOverrides, QuotaPeriodicWindowOverrides, build_allowed_actions_quota_view,
    build_periodic_allowed_actions_quota_view, build_periodic_window_quota_view,
    build_quota_action_check_params, build_quota_allowance,
    build_quota_allowance_constructor_params, build_quota_allowance_receipt_params,
    build_quota_debit_params, build_quota_periodic_window, default_evm_principal,
    default_pq_principal,
};

/// Covers: LC07, RO-02, BRANCH-QUOTA-FORM-PRINCIPAL-OR-LIMIT-INVALID, BRANCH-QUOTA-WINDOW-OR-ACTIONS-INVALID
/// Contract: QuotaAllowance::try_new refuses form mismatches, granter principal forms foreign to the chain namespace, equal granter/grantee, out-of-bounds limits, remaining>limit, zero expiry, invalid periodic window bounds, empty or over-long allowed_actions, and paid-escrow IntentActionKind::Lock.
/// Arrange: direct builder cases covering each invalid form, principal, limit, expiry, window, and action-list condition.
/// Act: invoke QuotaAllowance::try_new across all invalid cases.
/// Assert: every invalid case returns its exact typed SubmissionDeclarationError variant and MAX_QUOTA_ALLOWED_ACTIONS is 25.
#[test]
fn quota_allowance_try_new_refuses_invalid_limits_windows_and_actions() {
    // Arrange
    let same_pq = default_pq_principal(0xC1);
    let cases = [
        (
            "form_mismatch",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides::default()),
                )),
            }),
            SubmissionDeclarationError::QuotaFormMismatch {
                expected_form: QuotaAllowanceFormDescriptor::AllowedActions,
                actual_form: QuotaAllowanceFormDescriptor::PeriodicWindow,
            },
        ),
        (
            "granter_matches_grantee",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        granter_principal: Some(same_pq.clone()),
                        grantee_principal: Some(same_pq),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::GranterMatchesGrantee,
        ),
        (
            "zero_total_limit",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        total_spend_limit_units: Some(0),
                        remaining_units: Some(0),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::QuotaUnitsOutOfBounds {
                actual_units: 0,
                min_units: MIN_QUOTA_ALLOWANCE_UNITS,
                max_units: MAX_QUOTA_ALLOWANCE_UNITS,
            },
        ),
        (
            "remaining_exceeds_limit",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        total_spend_limit_units: Some(100_000),
                        remaining_units: Some(100_001),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::QuotaRemainingExceedsLimit {
                remaining_units: 100_001,
                limit_units: 100_000,
            },
        ),
        (
            "zero_period_duration",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        periodic_window: Some(build_quota_periodic_window(
                            QuotaPeriodicWindowOverrides {
                                period_duration_seconds: Some(0),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::QuotaPeriodDurationOutOfBounds {
                actual_seconds: 0,
                min_seconds: MIN_QUOTA_PERIOD_DURATION_SECONDS,
                max_seconds: MAX_QUOTA_PERIOD_DURATION_SECONDS,
            },
        ),
        (
            "period_limit_exceeds_total",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        total_spend_limit_units: Some(100_000),
                        periodic_window: Some(build_quota_periodic_window(
                            QuotaPeriodicWindowOverrides {
                                period_spend_limit_units: Some(100_001),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::QuotaPeriodLimitExceedsTotal {
                period_limit_units: 100_001,
                total_limit_units: 100_000,
            },
        ),
        (
            "zero_period_reset",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        periodic_window: Some(build_quota_periodic_window(
                            QuotaPeriodicWindowOverrides {
                                period_reset_at_unix_seconds: Some(0),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::ZeroQuotaPeriodResetTimestamp,
        ),
        (
            "empty_allowed_actions",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
                view: Some(QuotaAllowanceView::AllowedActions(
                    build_allowed_actions_quota_view(AllowedActionsQuotaViewOverrides {
                        allowed_actions: Some(BTreeSet::new()),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::EmptyQuotaAllowedActions,
        ),
        (
            "unsponsorable_lock_action",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
                view: Some(QuotaAllowanceView::AllowedActions(
                    build_allowed_actions_quota_view(AllowedActionsQuotaViewOverrides {
                        allowed_actions: Some(BTreeSet::from([
                            IntentActionKind::Grant,
                            IntentActionKind::Lock,
                        ])),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            },
        ),
        (
            "granter_principal_form_mismatch",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        granter_principal: Some(default_evm_principal(0xC1)),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::PrincipalFormNamespaceMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "zero_expiry",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        expires_at_unix_seconds: Some(0),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::ZeroExpiryTimestamp,
        ),
        (
            "zero_period_spend_limit",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        periodic_window: Some(build_quota_periodic_window(
                            QuotaPeriodicWindowOverrides {
                                period_spend_limit_units: Some(0),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::QuotaUnitsOutOfBounds {
                actual_units: 0,
                min_units: MIN_QUOTA_ALLOWANCE_UNITS,
                max_units: MAX_QUOTA_ALLOWANCE_UNITS,
            },
        ),
        (
            "period_remaining_exceeds_period_limit",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
                view: Some(QuotaAllowanceView::PeriodicWindow(
                    build_periodic_window_quota_view(PeriodicWindowQuotaViewOverrides {
                        periodic_window: Some(build_quota_periodic_window(
                            QuotaPeriodicWindowOverrides {
                                period_remaining_units: Some(10_001),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::QuotaRemainingExceedsLimit {
                remaining_units: 10_001,
                limit_units: 10_000,
            },
        ),
        (
            "allowed_action_count_exceeds_maximum",
            build_quota_allowance_constructor_params(QuotaAllowanceConstructorParamsOverrides {
                form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
                view: Some(QuotaAllowanceView::AllowedActions(
                    build_allowed_actions_quota_view(AllowedActionsQuotaViewOverrides {
                        allowed_actions: Some(BTreeSet::from(IntentActionKind::ALL)),
                        ..Default::default()
                    }),
                )),
            }),
            SubmissionDeclarationError::QuotaAllowedActionCountExceedsMaximum {
                actual_count: IntentActionKind::ALL.len(),
                max_count: MAX_QUOTA_ALLOWED_ACTIONS,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(name, params, expected)| (name, QuotaAllowance::try_new(params), expected))
        .collect();

    // Assert
    for (name, actual, expected) in results {
        assert_eq!(actual, Err(expected), "case {name}");
    }
    assert_eq!(MAX_QUOTA_ALLOWED_ACTIONS, 25);
} // quota_allowance_try_new_refuses_invalid_limits_windows_and_actions

/// Covers: LC07, RO-01, RO-02, BRANCH-QUOTA-ENCODE-VALID, BRANCH-QUOTA-DECODE-REFUSED-OR-VALID, BRANCH-QUOTA-ADMITS-ACTION, BRANCH-QUOTA-CHECKED-DEBIT-REFUSED, BRANCH-QUOTA-CHECKED-DEBIT-SUCCESS
/// Contract: QuotaAllowance encodes within 80..=224 bytes, round-trips via decode_receipt, refuses malformed wire bytes, checks action eligibility, and performs checked_debit decrementing total and periodic balances.
/// Arrange: valid PeriodicWindow, AllowedActions, and PeriodicAllowedActions QuotaAllowance instances plus corrupted wire frames (bad bool flag and non-ascending action wire codes).
/// Act: decode all three forms, invoke admits_action and checked_debit on valid and refusing inputs, and decode corrupted wire frames.
/// Assert: all encoded lengths lie in 80..=224B, every decoded view equals its constructor view, admits_action admits listed or windowed actions, excludes unlisted actions, and refuses Lock, checked_debit decrements both balances or refuses zero-unit, expired, non-admitted, Lock, over-period, and over-total debits, and the bad window flag and non-ascending action codes return their exact typed errors.
#[test]
fn quota_allowance_roundtrips_admits_actions_and_performs_checked_debit() {
    // Arrange
    let periodic_only = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
        view: None,
    });
    let allowed_only = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
        view: None,
    });
    let combined_view = QuotaAllowanceView::PeriodicAllowedActions(
        build_periodic_allowed_actions_quota_view(PeriodicAllowedActionsQuotaViewOverrides {
            total_spend_limit_units: Some(5_000),
            remaining_units: Some(5_000),
            expires_at_unix_seconds: Some(2_000),
            periodic_window: Some(build_quota_periodic_window(QuotaPeriodicWindowOverrides {
                period_spend_limit_units: Some(1_000),
                period_remaining_units: Some(1_000),
                ..Default::default()
            })),
            allowed_actions: Some(BTreeSet::from([IntentActionKind::Grant])),
            ..Default::default()
        }),
    );
    let combined = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
        view: Some(combined_view.clone()),
    });
    let mut bad_bool = combined.encoding.clone();
    bad_bool[165] = 7_u8;
    let mut unsorted_actions = allowed_only.encoding.clone();
    let unsorted_len = unsorted_actions.len();
    unsorted_actions[unsorted_len - 2] = IntentActionKind::Grant.wire_code();
    unsorted_actions[unsorted_len - 1] = IntentActionKind::RequestGrants.wire_code();

    // Act
    let decoded_periodic = periodic_only
        .decode_receipt(build_quota_allowance_receipt_params(
            QuotaAllowanceReceiptParamsOverrides {
                accepted_form: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
            },
        ))
        .expect("decode periodic");
    let decoded_allowed = allowed_only
        .decode_receipt(build_quota_allowance_receipt_params(
            QuotaAllowanceReceiptParamsOverrides {
                accepted_form: Some(QuotaAllowanceFormDescriptor::AllowedActions),
            },
        ))
        .expect("decode allowed");
    let decoded_combined = combined
        .decode_receipt(build_quota_allowance_receipt_params(
            QuotaAllowanceReceiptParamsOverrides {
                accepted_form: Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
            },
        ))
        .expect("decode combined");
    let debited = combined
        .checked_debit(build_quota_debit_params(QuotaDebitParamsOverrides {
            action_kind: Some(IntentActionKind::Grant),
            units: Some(400),
            now_unix_seconds: Some(1_999),
        }))
        .expect("valid debit");
    let debited_view = debited
        .decode_receipt(build_quota_allowance_receipt_params(
            QuotaAllowanceReceiptParamsOverrides {
                accepted_form: Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
            },
        ))
        .expect("decode debited");
    let bad_bool_err = QuotaAllowance {
        form_descriptor: QuotaAllowanceFormDescriptor::PeriodicAllowedActions,
        encoding: bad_bool,
    }
    .decode_receipt(build_quota_allowance_receipt_params(
        QuotaAllowanceReceiptParamsOverrides {
            accepted_form: Some(QuotaAllowanceFormDescriptor::PeriodicAllowedActions),
        },
    ));
    let unsorted_err = QuotaAllowance {
        form_descriptor: QuotaAllowanceFormDescriptor::AllowedActions,
        encoding: unsorted_actions,
    }
    .decode_receipt(build_quota_allowance_receipt_params(
        QuotaAllowanceReceiptParamsOverrides {
            accepted_form: Some(QuotaAllowanceFormDescriptor::AllowedActions),
        },
    ));

    // Assert
    assert!(
        (MIN_QUOTA_ALLOWANCE_ENCODED_BYTES..=MAX_QUOTA_ALLOWANCE_ENCODED_BYTES)
            .contains(&periodic_only.encoding.len())
    );
    assert!(
        (MIN_QUOTA_ALLOWANCE_ENCODED_BYTES..=MAX_QUOTA_ALLOWANCE_ENCODED_BYTES)
            .contains(&allowed_only.encoding.len())
    );
    assert!(
        (MIN_QUOTA_ALLOWANCE_ENCODED_BYTES..=MAX_QUOTA_ALLOWANCE_ENCODED_BYTES)
            .contains(&combined.encoding.len())
    );
    assert_eq!(
        decoded_periodic,
        QuotaAllowanceView::PeriodicWindow(build_periodic_window_quota_view(
            PeriodicWindowQuotaViewOverrides::default()
        ))
    );
    assert_eq!(
        decoded_allowed,
        QuotaAllowanceView::AllowedActions(build_allowed_actions_quota_view(
            AllowedActionsQuotaViewOverrides::default()
        ))
    );
    assert_eq!(decoded_combined, combined_view);
    assert_eq!(
        periodic_only.admits_action(build_quota_action_check_params(
            QuotaActionCheckParamsOverrides {
                action_kind: Some(IntentActionKind::Deliver),
            },
        )),
        Ok(true)
    );
    assert_eq!(
        allowed_only.admits_action(build_quota_action_check_params(
            QuotaActionCheckParamsOverrides {
                action_kind: Some(IntentActionKind::RequestGrants),
            },
        )),
        Ok(true)
    );
    assert_eq!(
        combined.admits_action(build_quota_action_check_params(
            QuotaActionCheckParamsOverrides {
                action_kind: Some(IntentActionKind::Grant),
            },
        )),
        Ok(true)
    );
    assert_eq!(
        combined.admits_action(build_quota_action_check_params(
            QuotaActionCheckParamsOverrides {
                action_kind: Some(IntentActionKind::Deliver),
            },
        )),
        Ok(false)
    );
    assert_eq!(
        combined.admits_action(build_quota_action_check_params(
            QuotaActionCheckParamsOverrides {
                action_kind: Some(IntentActionKind::Lock),
            },
        )),
        Err(SubmissionDeclarationError::UnsponsorableActionRefused {
            action_kind: IntentActionKind::Lock,
        })
    );
    match debited_view {
        QuotaAllowanceView::PeriodicAllowedActions(v) => {
            assert_eq!(v.remaining_units, 4_600);
            assert_eq!(v.periodic_window.period_remaining_units, 600);
        }
        QuotaAllowanceView::PeriodicWindow(_) | QuotaAllowanceView::AllowedActions(_) => {
            panic!("expected PeriodicAllowedActions view");
        }
    }
    assert_eq!(
        combined.checked_debit(build_quota_debit_params(QuotaDebitParamsOverrides {
            action_kind: Some(IntentActionKind::Grant),
            units: Some(0),
            now_unix_seconds: Some(1_000),
        })),
        Err(SubmissionDeclarationError::ZeroQuotaDebitUnits)
    );
    assert_eq!(
        combined.checked_debit(build_quota_debit_params(QuotaDebitParamsOverrides {
            action_kind: Some(IntentActionKind::Grant),
            units: Some(100),
            now_unix_seconds: Some(2_000),
        })),
        Err(SubmissionDeclarationError::QuotaExpired {
            now_unix_seconds: 2_000,
            expires_at_unix_seconds: 2_000,
        })
    );
    assert_eq!(
        combined.checked_debit(build_quota_debit_params(QuotaDebitParamsOverrides {
            action_kind: Some(IntentActionKind::Deliver),
            units: Some(100),
            now_unix_seconds: Some(1_000),
        })),
        Err(SubmissionDeclarationError::ActionNotAdmittedByQuota {
            action_kind: IntentActionKind::Deliver,
        })
    );
    assert_eq!(
        combined.checked_debit(build_quota_debit_params(QuotaDebitParamsOverrides {
            action_kind: Some(IntentActionKind::Grant),
            units: Some(1_001),
            now_unix_seconds: Some(1_000),
        })),
        Err(SubmissionDeclarationError::InsufficientQuotaUnits {
            requested_units: 1_001,
            available_units: 1_000,
        })
    );
    assert_eq!(
        combined.checked_debit(build_quota_debit_params(QuotaDebitParamsOverrides {
            action_kind: Some(IntentActionKind::Grant),
            units: Some(5_001),
            now_unix_seconds: Some(1_000),
        })),
        Err(SubmissionDeclarationError::InsufficientQuotaUnits {
            requested_units: 5_001,
            available_units: 5_000,
        })
    );
    assert_eq!(
        combined.checked_debit(build_quota_debit_params(QuotaDebitParamsOverrides {
            action_kind: Some(IntentActionKind::Lock),
            units: Some(100),
            now_unix_seconds: Some(1_000),
        })),
        Err(SubmissionDeclarationError::UnsponsorableActionRefused {
            action_kind: IntentActionKind::Lock,
        })
    );
    assert_eq!(
        bad_bool_err,
        Err(SubmissionDeclarationError::InvalidBooleanWireByte { byte: 7_u8 })
    );
    assert_eq!(
        unsorted_err,
        Err(
            SubmissionDeclarationError::NonAscendingQuotaActionWireCode {
                previous_wire_code: IntentActionKind::Grant.wire_code(),
                offending_wire_code: IntentActionKind::RequestGrants.wire_code(),
            }
        )
    );
} // quota_allowance_roundtrips_admits_actions_and_performs_checked_debit
