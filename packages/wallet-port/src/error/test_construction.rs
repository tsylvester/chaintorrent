//! Unit tests for `WalletError::try_new` boundary admission, infallible typed constructors, `WalletErrorInvariantError::new`, stack size, and `Send + Sync + 'static` bounds.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::single_use_wrapper::{SingleUseWrapper, build_public_single_use_wrapper};

use crate::declaration::WalletIdentifier;

use super::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParamsOverrides, PostCustodyWalletDisposition,
    RecoverableMemberWalletErrorParamsOverrides, RecoverableWalletDisposition,
    ReplayedWalletDisposition, SampleWalletMemberError, SampleWalletMemberErrorOverrides,
    ValidatedWalletErrorCause, ValidatedWalletErrorParamsOverrides, WalletDisposition, WalletError,
    WalletErrorCause, WalletErrorConstructorParamsOverrides, WalletErrorInvariantError,
    WalletErrorInvariantErrorConstructorParamsOverrides, WalletErrorParts,
    WalletErrorValidationReason, WalletFailedCapability, WalletRecoveryAction, WalletRefusalDetail,
    build_live_wallet_refusal_error_params, build_post_custody_member_wallet_error_params,
    build_recoverable_member_wallet_error_params, build_replayed_wallet_failure_error_params,
    build_sample_wallet_member_error, build_validated_wallet_error_params, build_wallet_error,
    build_wallet_error_constructor_params, build_wallet_error_invariant_error_constructor_params,
    build_wallet_error_parts,
};

const DEFAULT_SAMPLE: SampleWalletMemberError = SampleWalletMemberError {
    member_id: WalletIdentifier::Eip1193,
    diagnostic_code: 1_001,
};
const B_ADMITTED: &str = "BRANCH-TRY-NEW-ADMITTED";
const B_TYPED: &str = "BRANCH-FROM-VALIDATED-AND-TYPED-CONSTRUCTORS";

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_refused(
    name: &str,
    branch: &str,
    err: WalletErrorInvariantError,
    reason: WalletErrorValidationReason,
    expected_err_ticket: Option<SingleUseWrapper>,
    expected_ticket: Option<SingleUseWrapper>,
) {
    assert_eq!(
        err,
        WalletErrorInvariantError {
            reason,
            unconsumed_presence_ticket: expected_err_ticket,
        },
        "{name} ({branch})"
    );
    assert_eq!(
        err.into_unconsumed_presence_ticket(),
        expected_ticket,
        "{name} ({branch})"
    );
}

fn assert_decomposed(
    name: &str,
    branch: &str,
    err: WalletError,
    member: Option<&SampleWalletMemberError>,
    parts: &WalletErrorParts,
) {
    assert_eq!(
        err.downcast_member_source::<SampleWalletMemberError>(),
        member,
        "{name} ({branch})"
    );
    assert_eq!(&err.into_parts(), parts, "{name} ({branch})");
}

fn assert_default_meta_parts(
    name: &str,
    branch: &str,
    err: WalletError,
    disposition: WalletDisposition,
    member: Option<&SampleWalletMemberError>,
    cause: WalletErrorCause,
    unconsumed_presence_ticket: Option<SingleUseWrapper>,
) {
    assert_decomposed(
        name,
        branch,
        err,
        member,
        &WalletErrorParts {
            disposition,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
            cause,
            unconsumed_presence_ticket,
        },
    );
}

/// Covers: IW-07@v2, XA-04@v2, BRANCH-TRY-NEW-POST-CUSTODY-TICKET-REFUSED
/// Contract: WalletError::try_new refuses any unconsumed single-use ticket on SettledPostEffectFailure or AmbiguousInFlightFailure for live causes while preserving the ticket by move.
/// Arrange: post-custody WalletErrorConstructorParams built directly for SettledPostEffectFailure (RefusalDetail) and AmbiguousInFlightFailure (MemberSource), each carrying a presence ticket.
/// Act: invoke WalletError::try_new for each post-custody row.
/// Assert: each row returns Err(WalletErrorInvariantError) carrying SingleUseTicketForbiddenOnPostCustodyDisposition and extracts the exact moved ticket.
#[test]
fn try_new_refuses_single_use_ticket_on_post_custody_dispositions_and_preserves_ticket() {
    // Arrange
    let cases = [
        (
            "settled_post_effect_refusal_with_ticket",
            "BRANCH-TRY-NEW-POST-CUSTODY-TICKET-REFUSED",
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::SettledPostEffectFailure),
                cause: Some(WalletErrorCause::RefusalDetail(
                    WalletRefusalDetail::LiveLeaseConflict,
                )),
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    Default::default(),
                ))),
                ..Default::default()
            }),
            PostCustodyWalletDisposition::SettledPostEffect,
        ),
        (
            "ambiguous_in_flight_member_source_with_ticket",
            "BRANCH-TRY-NEW-POST-CUSTODY-TICKET-REFUSED",
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::AmbiguousInFlightFailure),
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    Default::default(),
                ))),
                ..Default::default()
            }),
            PostCustodyWalletDisposition::AmbiguousInFlight,
        ),
    ];

    // Act
    let results = cases.map(|(n, b, p, d)| (n, b, WalletError::try_new(p).expect_err(n), d));

    // Assert
    for (name, branch, err, disp) in results {
        assert_refused(
            name,
            branch,
            err,
            WalletErrorValidationReason::SingleUseTicketForbiddenOnPostCustodyDisposition {
                disposition: disp,
            },
            Some(build_public_single_use_wrapper(Default::default())),
            Some(build_public_single_use_wrapper(Default::default())),
        );
    }
} // try_new_refuses_single_use_ticket_on_post_custody_dispositions_and_preserves_ticket

/// Covers: IW-07@v2, XA-04@v2, BRANCH-TRY-NEW-REPLAYED-TICKET-OR-DISPOSITION-REFUSED
/// Contract: WalletError::try_new refuses any presence ticket on ReplayedFailure (preserving it by move) and refuses unsettled dispositions PreEffectFailure and AmbiguousInFlightFailure on ReplayedFailure.
/// Arrange: ReplayedFailure WalletErrorConstructorParams built directly with a presence ticket (on ValueRefusal and PreEffectFailure) and without a ticket on PreEffectFailure and AmbiguousInFlightFailure.
/// Act: invoke WalletError::try_new on each invalid replayed row.
/// Assert: ticketed rows return SingleUseTicketForbiddenOnReplayedFailure with the moved ticket; unticketed unsettled rows return InvalidDispositionForReplayedFailure with None ticket.
#[test]
fn try_new_refuses_replayed_failure_with_ticket_or_unsettled_disposition() {
    // Arrange
    let replayed = WalletRefusalDetail::ReplayedFailure {
        outcome: Box::new(build_observed_settlement_outcome(Default::default())),
    };
    let cases = [
        (
            "replayed_value_refusal_with_ticket",
            "BRANCH-TRY-NEW-REPLAYED-TICKET-OR-DISPOSITION-REFUSED",
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::ValueRefusal),
                cause: Some(WalletErrorCause::RefusalDetail(replayed.clone())),
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    Default::default(),
                ))),
                ..Default::default()
            }),
            WalletErrorValidationReason::SingleUseTicketForbiddenOnReplayedFailure,
            true,
        ),
        (
            "replayed_pre_effect_with_ticket",
            "BRANCH-TRY-NEW-REPLAYED-TICKET-OR-DISPOSITION-REFUSED",
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::PreEffectFailure),
                cause: Some(WalletErrorCause::RefusalDetail(replayed.clone())),
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    Default::default(),
                ))),
                ..Default::default()
            }),
            WalletErrorValidationReason::SingleUseTicketForbiddenOnReplayedFailure,
            true,
        ),
        (
            "replayed_pre_effect_without_ticket",
            "BRANCH-TRY-NEW-REPLAYED-TICKET-OR-DISPOSITION-REFUSED",
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::PreEffectFailure),
                cause: Some(WalletErrorCause::RefusalDetail(replayed.clone())),
                ..Default::default()
            }),
            WalletErrorValidationReason::InvalidDispositionForReplayedFailure {
                disposition: WalletDisposition::PreEffectFailure,
            },
            false,
        ),
        (
            "replayed_ambiguous_in_flight_without_ticket",
            "BRANCH-TRY-NEW-REPLAYED-TICKET-OR-DISPOSITION-REFUSED",
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::AmbiguousInFlightFailure),
                cause: Some(WalletErrorCause::RefusalDetail(replayed)),
                ..Default::default()
            }),
            WalletErrorValidationReason::InvalidDispositionForReplayedFailure {
                disposition: WalletDisposition::AmbiguousInFlightFailure,
            },
            false,
        ),
    ];

    // Act
    let results = cases.map(|(n, b, p, r, t)| (n, b, WalletError::try_new(p).expect_err(n), r, t));

    // Assert
    for (name, branch, err, reason, has_ticket) in results {
        assert_refused(
            name,
            branch,
            err,
            reason,
            has_ticket.then(|| build_public_single_use_wrapper(Default::default())),
            has_ticket.then(|| build_public_single_use_wrapper(Default::default())),
        );
    }
} // try_new_refuses_replayed_failure_with_ticket_or_unsettled_disposition

/// Covers: IW-07@v2, XA-04@v2, BS32, BRANCH-TRY-NEW-ADMITTED
/// Contract: WalletError::try_new admits live recoverable errors with or without a ticket, live post-custody errors without a ticket, and settled replayed failures without a ticket.
/// Arrange: valid WalletErrorConstructorParams built directly across all admitted disposition, cause, and ticket combinations.
/// Act: construct WalletError via WalletError::try_new for each admitted row.
/// Assert: every row returns Ok(WalletError) whose reference-downcast member source and into_parts() match the expected parts.
#[test]
fn try_new_admits_all_valid_disposition_cause_and_ticket_combinations() {
    // Arrange
    let replayed = WalletRefusalDetail::ReplayedFailure {
        outcome: Box::new(build_observed_settlement_outcome(Default::default())),
    };
    let custom_p = build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
        disposition: Some(WalletDisposition::ValueRefusal),
        failed_capability: Some(WalletFailedCapability::ReceiptAndIsolationGate),
        member_id: Some(None),
        recovery_action: Some(WalletRecoveryAction::CorrectRequestOrAccessScope),
        cause: Some(WalletErrorCause::RefusalDetail(
            WalletRefusalDetail::KeyPayloadMismatch,
        )),
        unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(Default::default()))),
    });
    let custom_parts = WalletErrorParts {
        disposition: WalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
        member_id: None,
        recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
        cause: WalletErrorCause::RefusalDetail(WalletRefusalDetail::KeyPayloadMismatch),
        unconsumed_presence_ticket: Some(build_public_single_use_wrapper(Default::default())),
    };
    let cases = [
        (
            "live_value_refusal_without_ticket",
            B_ADMITTED,
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::ValueRefusal),
                cause: Some(WalletErrorCause::RefusalDetail(
                    WalletRefusalDetail::KeyPayloadMismatch,
                )),
                ..Default::default()
            }),
            WalletDisposition::ValueRefusal,
            None,
            WalletErrorCause::RefusalDetail(WalletRefusalDetail::KeyPayloadMismatch),
            None,
        ),
        (
            "live_pre_effect_with_ticket",
            B_ADMITTED,
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    Default::default(),
                ))),
                ..Default::default()
            }),
            WalletDisposition::PreEffectFailure,
            Some(DEFAULT_SAMPLE),
            WalletErrorCause::MemberSource(Box::new(DEFAULT_SAMPLE)),
            Some(build_public_single_use_wrapper(Default::default())),
        ),
        (
            "live_pre_effect_without_ticket",
            B_ADMITTED,
            build_wallet_error_constructor_params(Default::default()),
            WalletDisposition::PreEffectFailure,
            Some(DEFAULT_SAMPLE),
            WalletErrorCause::MemberSource(Box::new(DEFAULT_SAMPLE)),
            None,
        ),
        (
            "live_settled_post_effect_without_ticket",
            B_ADMITTED,
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::SettledPostEffectFailure),
                cause: Some(WalletErrorCause::RefusalDetail(
                    WalletRefusalDetail::LiveLeaseConflict,
                )),
                ..Default::default()
            }),
            WalletDisposition::SettledPostEffectFailure,
            None,
            WalletErrorCause::RefusalDetail(WalletRefusalDetail::LiveLeaseConflict),
            None,
        ),
        (
            "live_ambiguous_in_flight_without_ticket",
            B_ADMITTED,
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::AmbiguousInFlightFailure),
                ..Default::default()
            }),
            WalletDisposition::AmbiguousInFlightFailure,
            Some(DEFAULT_SAMPLE),
            WalletErrorCause::MemberSource(Box::new(DEFAULT_SAMPLE)),
            None,
        ),
        (
            "replayed_value_refusal_without_ticket",
            B_ADMITTED,
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::ValueRefusal),
                cause: Some(WalletErrorCause::RefusalDetail(replayed.clone())),
                ..Default::default()
            }),
            WalletDisposition::ValueRefusal,
            None,
            WalletErrorCause::RefusalDetail(replayed.clone()),
            None,
        ),
        (
            "replayed_settled_post_effect_without_ticket",
            B_ADMITTED,
            build_wallet_error_constructor_params(WalletErrorConstructorParamsOverrides {
                disposition: Some(WalletDisposition::SettledPostEffectFailure),
                cause: Some(WalletErrorCause::RefusalDetail(replayed.clone())),
                ..Default::default()
            }),
            WalletDisposition::SettledPostEffectFailure,
            None,
            WalletErrorCause::RefusalDetail(replayed),
            None,
        ),
    ];

    // Act
    let custom_err = WalletError::try_new(custom_p).expect("live_value_refusal_with_ticket");
    let results =
        cases.map(|(n, b, p, d, m, c, t)| (n, b, WalletError::try_new(p).expect(n), d, m, c, t));

    // Assert
    assert_decomposed(
        "live_value_refusal_with_ticket",
        B_ADMITTED,
        custom_err,
        None,
        &custom_parts,
    );
    for (name, branch, err, disp, member, cause, ticket) in results {
        assert_default_meta_parts(name, branch, err, disp, member.as_ref(), cause, ticket);
    }
} // try_new_admits_all_valid_disposition_cause_and_ticket_combinations

/// Covers: IW-07@v2, XA-04@v2, BS32, BRANCH-FROM-VALIDATED-AND-TYPED-CONSTRUCTORS
/// Contract: all five infallible WalletError constructors, WalletErrorInvariantError::new, and default WalletError/WalletErrorParts mock builders produce invariant-preserving thread-safe values within stack size bounds.
/// Arrange: built parameter objects for from_validated (all 5 ValidatedWalletErrorCause arms), from_live_refusal, from_replayed_failure, from_recoverable_member_error, from_post_custody_member_error, and ticketed WalletErrorInvariantError::new.
/// Act: verify static Send + Sync + 'static bounds and WalletError stack size, invoke each infallible constructor, and invoke default build_wallet_error and build_wallet_error_parts.
/// Assert: size_of::<WalletError>() stays strictly below 128 bytes, every constructed or built WalletError downcasts its member source and decomposes to exact independent WalletErrorParts, build_wallet_error_parts matches those independent parts, and WalletErrorInvariantError::new matches whole error equality and extracts its moved ticket.
#[test]
fn infallible_constructors_and_mock_builders_preserve_invariants_and_bounds() {
    // Arrange
    let sample_err = build_sample_wallet_member_error(SampleWalletMemberErrorOverrides {
        member_id: Some(WalletIdentifier::WalletConnect),
        diagnostic_code: Some(4_004),
    });
    let outcome = build_observed_settlement_outcome(Default::default());
    let v0 = build_validated_wallet_error_params(ValidatedWalletErrorParamsOverrides {
        cause: Some(ValidatedWalletErrorCause::RecoverableRefusal {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            detail: LiveWalletRefusalDetail::AlreadyClaimedSingleUseOutput,
            unconsumed_presence_ticket: Some(build_public_single_use_wrapper(Default::default())),
        }),
        ..Default::default()
    });
    let v1 = build_validated_wallet_error_params(ValidatedWalletErrorParamsOverrides {
        failed_capability: Some(WalletFailedCapability::MemberDispatch),
        member_id: Some(None),
        recovery_action: Some(WalletRecoveryAction::SelectConfiguredMember),
        cause: Some(ValidatedWalletErrorCause::PostCustodyRefusal {
            disposition: PostCustodyWalletDisposition::SettledPostEffect,
            detail: LiveWalletRefusalDetail::UnselectedIdentifier {
                identifier: WalletIdentifier::Eip1193,
            },
        }),
    });
    let v2 = build_validated_wallet_error_params(ValidatedWalletErrorParamsOverrides {
        cause: Some(ValidatedWalletErrorCause::ReplayedFailure {
            disposition: ReplayedWalletDisposition::ValueRefusal,
            outcome: Box::new(outcome.clone()),
        }),
        ..Default::default()
    });
    let v3 = build_validated_wallet_error_params(Default::default());
    let v4 = build_validated_wallet_error_params(ValidatedWalletErrorParamsOverrides {
        cause: Some(ValidatedWalletErrorCause::PostCustodyMemberSource {
            disposition: PostCustodyWalletDisposition::AmbiguousInFlight,
            source: Box::new(sample_err.clone()),
        }),
        ..Default::default()
    });
    let lp = build_live_wallet_refusal_error_params(LiveWalletRefusalErrorParamsOverrides {
        unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(Default::default()))),
        ..Default::default()
    });
    let rp = build_replayed_wallet_failure_error_params(Default::default());
    let rec_params = build_recoverable_member_wallet_error_params(
        sample_err.clone(),
        RecoverableMemberWalletErrorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                Default::default(),
            ))),
            ..Default::default()
        },
    );
    let post_p =
        build_post_custody_member_wallet_error_params(sample_err.clone(), Default::default());
    let inv_params = build_wallet_error_invariant_error_constructor_params(
        WalletErrorInvariantErrorConstructorParamsOverrides {
            unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                Default::default(),
            ))),
            ..Default::default()
        },
    );

    // Act
    assert_send_sync_static::<(WalletError, WalletErrorInvariantError, WalletErrorCause)>();
    assert_send_sync_static::<(ValidatedWalletErrorCause, WalletErrorParts)>();
    assert_send_sync_static::<SampleWalletMemberError>();
    let wallet_error_bytes = std::mem::size_of::<WalletError>();
    let v_rec_refusal = WalletError::from_validated(v0);
    let v_post_refusal = WalletError::from_validated(v1);
    let v_replayed = WalletError::from_validated(v2);
    let v_rec_member = WalletError::from_validated(v3);
    let v_post_member = WalletError::from_validated(v4);
    let live_err = WalletError::from_live_refusal(lp);
    let replayed_err = WalletError::from_replayed_failure(rp);
    let rec_member_err = WalletError::from_recoverable_member_error(rec_params);
    let post_member_err = WalletError::from_post_custody_member_error(post_p);
    let built_default = build_wallet_error(Default::default());
    let built_parts = build_wallet_error_parts(Default::default());
    let invariant_err = WalletErrorInvariantError::new(inv_params);

    // Assert
    assert!(wallet_error_bytes < 128);
    let default_parts = WalletErrorParts {
        disposition: WalletDisposition::PreEffectFailure,
        failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
        member_id: Some(WalletIdentifier::Eip1193),
        recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
        cause: WalletErrorCause::MemberSource(Box::new(DEFAULT_SAMPLE)),
        unconsumed_presence_ticket: None,
    };
    let expected_replayed = WalletRefusalDetail::ReplayedFailure {
        outcome: Box::new(outcome),
    };
    assert_default_meta_parts(
        "from_validated_recoverable_refusal",
        B_TYPED,
        v_rec_refusal,
        WalletDisposition::ValueRefusal,
        None,
        WalletErrorCause::RefusalDetail(WalletRefusalDetail::AlreadyClaimedSingleUseOutput),
        Some(build_public_single_use_wrapper(Default::default())),
    );
    assert_default_meta_parts(
        "from_validated_replayed_failure",
        B_TYPED,
        v_replayed,
        WalletDisposition::ValueRefusal,
        None,
        WalletErrorCause::RefusalDetail(expected_replayed.clone()),
        None,
    );
    assert_default_meta_parts(
        "from_validated_post_custody_member_source",
        B_TYPED,
        v_post_member,
        WalletDisposition::AmbiguousInFlightFailure,
        Some(&sample_err),
        WalletErrorCause::MemberSource(Box::new(sample_err.clone())),
        None,
    );
    assert_decomposed(
        "from_validated_post_custody_refusal",
        B_TYPED,
        v_post_refusal,
        None,
        &WalletErrorParts {
            disposition: WalletDisposition::SettledPostEffectFailure,
            failed_capability: WalletFailedCapability::MemberDispatch,
            member_id: None,
            recovery_action: WalletRecoveryAction::SelectConfiguredMember,
            cause: WalletErrorCause::RefusalDetail(WalletRefusalDetail::UnselectedIdentifier {
                identifier: WalletIdentifier::Eip1193,
            }),
            unconsumed_presence_ticket: None,
        },
    );
    assert_decomposed(
        "from_live_refusal",
        B_TYPED,
        live_err,
        None,
        &WalletErrorParts {
            disposition: WalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            cause: WalletErrorCause::RefusalDetail(WalletRefusalDetail::LiveLeaseConflict),
            unconsumed_presence_ticket: Some(build_public_single_use_wrapper(Default::default())),
        },
    );
    assert_decomposed(
        "from_replayed_failure",
        B_TYPED,
        replayed_err,
        None,
        &WalletErrorParts {
            disposition: WalletDisposition::SettledPostEffectFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::WalletConnect),
            recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            cause: WalletErrorCause::RefusalDetail(expected_replayed),
            unconsumed_presence_ticket: None,
        },
    );
    assert_decomposed(
        "from_recoverable_member_error",
        B_TYPED,
        rec_member_err,
        Some(&sample_err),
        &WalletErrorParts {
            disposition: WalletDisposition::PreEffectFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::WalletConnect),
            recovery_action: WalletRecoveryAction::RetryPromptOrSelectLocalCustody,
            cause: WalletErrorCause::MemberSource(Box::new(sample_err.clone())),
            unconsumed_presence_ticket: Some(build_public_single_use_wrapper(Default::default())),
        },
    );
    assert_decomposed(
        "from_post_custody_member_error",
        B_TYPED,
        post_member_err,
        Some(&sample_err),
        &WalletErrorParts {
            disposition: WalletDisposition::AmbiguousInFlightFailure,
            failed_capability: WalletFailedCapability::ExplicitNonceIntentSigning,
            member_id: Some(WalletIdentifier::WalletConnect),
            recovery_action: WalletRecoveryAction::InspectTransportOrReconcileKey,
            cause: WalletErrorCause::MemberSource(Box::new(sample_err.clone())),
            unconsumed_presence_ticket: None,
        },
    );
    for (name, err) in [
        ("from_validated_recoverable_member_source", v_rec_member),
        ("build_wallet_error_default", built_default),
    ] {
        assert_decomposed(name, B_TYPED, err, Some(&DEFAULT_SAMPLE), &default_parts);
    }
    assert_eq!(built_parts, default_parts);
    assert_refused(
        "wallet_error_invariant_error_new",
        B_TYPED,
        invariant_err,
        WalletErrorValidationReason::SingleUseTicketForbiddenOnReplayedFailure,
        Some(build_public_single_use_wrapper(Default::default())),
        Some(build_public_single_use_wrapper(Default::default())),
    );
} // infallible_constructors_and_mock_builders_preserve_invariants_and_bounds
