//! Unit tests for [`FirewallError`] fallible and infallible constructors, disposition/refusal/member-source inspection, recovery-action classification, and thread-safety bounds.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FirewallDeclarationError, FirewallIdentifier,
    FirewallPresenceNonceConstructorParamsOverrides, build_firewall_presence_nonce,
};

use super::interface::{
    FirewallCauseKind, FirewallDisposition, FirewallError, FirewallErrorCause,
    FirewallErrorConstructionError, FirewallPostCustodyDisposition, FirewallPreEffectDisposition,
    FirewallPreEffectRefusalDetail, FirewallReceiptSlot, FirewallRecoveryAction,
    FirewallRefusalDetail, FirewallRefusalKind,
};
use super::mock::{
    FirewallErrorConstructorParamsOverrides, FirewallPostCustodyMemberParamsOverrides,
    FirewallPostCustodyRefusalParamsOverrides, FirewallPreEffectMemberParamsOverrides,
    FirewallPreEffectRefusalParamsOverrides, FirewallReplayedFailureParamsOverrides,
    SampleFirewallMemberError, SampleFirewallMemberErrorOverrides,
    build_boxed_firewall_member_error, build_firewall_error,
    build_firewall_error_constructor_params, build_firewall_post_custody_member_params,
    build_firewall_post_custody_refusal_params, build_firewall_pre_effect_member_params,
    build_firewall_pre_effect_refusal_params, build_firewall_replayed_failure_params,
    build_sample_firewall_member_error,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-PRESENCE-REFUSED
/// Contract: FirewallError::try_new refuses unconsumed single-use presence material on both SettledPostEffectFailure and AmbiguousInFlightFailure, dropping the nonce and returning UnconsumedPresenceOnPostCustodyDisposition.
/// Arrange: constructor params for both post-custody dispositions carrying an explicit Some(FirewallPresenceNonce) across member-source and replayed-failure causes.
/// Act: call FirewallError::try_new on each post-custody params fixture.
/// Assert: each call fails with the exact whole UnconsumedPresenceOnPostCustodyDisposition error naming the narrowed post-custody disposition.
#[test]
fn try_new_refuses_unconsumed_presence_nonce_on_post_custody_dispositions() {
    // Arrange
    let cases = [
        (
            FirewallDisposition::SettledPostEffectFailure,
            FirewallPostCustodyDisposition::SettledPostEffectFailure,
            FirewallErrorCause::MemberSource(build_boxed_firewall_member_error(Default::default())),
        ),
        (
            FirewallDisposition::AmbiguousInFlightFailure,
            FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            FirewallErrorCause::RefusalDetail(FirewallRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(Default::default()),
            }),
        ),
    ];

    for (disposition, expected_post_disposition, cause) in cases {
        let params =
            build_firewall_error_constructor_params(FirewallErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                cause: Some(cause),
                unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                    Default::default(),
                ))),
            });

        // Act
        let result = FirewallError::try_new(params);

        // Assert
        assert_eq!(
            result,
            Err(
                FirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                    disposition: expected_post_disposition,
                }
            )
        );
    }
} // try_new_refuses_unconsumed_presence_nonce_on_post_custody_dispositions

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-WITH-PRESENCE-REFUSED
/// Contract: FirewallError::try_new refuses unconsumed single-use presence material on a pre-effect ReplayedFailure refusal, dropping the nonce and returning UnconsumedPresenceOnReplayedFailure.
/// Arrange: constructor params with ValueRefusal and PreEffectFailure dispositions paired with ReplayedFailure and Some(FirewallPresenceNonce).
/// Act: invoke FirewallError::try_new for each pre-effect ReplayedFailure fixture.
/// Assert: every call fails with the exact whole FirewallErrorConstructionError::UnconsumedPresenceOnReplayedFailure error.
#[test]
fn try_new_refuses_unconsumed_presence_nonce_on_replayed_failure() {
    // Arrange
    let dispositions = [
        FirewallDisposition::ValueRefusal,
        FirewallDisposition::PreEffectFailure,
    ];

    for disposition in dispositions {
        let params =
            build_firewall_error_constructor_params(FirewallErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                cause: Some(FirewallErrorCause::RefusalDetail(
                    FirewallRefusalDetail::ReplayedFailure {
                        outcome: build_observed_settlement_outcome(Default::default()),
                    },
                )),
                unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                    Default::default(),
                ))),
            });

        // Act
        let result = FirewallError::try_new(params);

        // Assert
        assert_eq!(
            result,
            Err(FirewallErrorConstructionError::UnconsumedPresenceOnReplayedFailure)
        );
    }
} // try_new_refuses_unconsumed_presence_nonce_on_replayed_failure

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-ERROR-TRY-NEW-VALID@v2, BRANCH-ERROR-FROM-PRE-EFFECT-MEMBER@v2, BRANCH-ERROR-FROM-POST-CUSTODY-MEMBER@v2, BRANCH-ERROR-FROM-PRE-EFFECT-REFUSAL@v2, BRANCH-ERROR-FROM-POST-CUSTODY-REFUSAL@v2, BRANCH-ERROR-FROM-REPLAYED-FAILURE@v2
/// Contract: FirewallError::try_new routes all valid combinations into boxed private storage matching the five infallible constructors (from_pre_effect_member, from_post_custody_member, from_pre_effect_refusal, from_post_custody_refusal, and from_replayed_failure), keeping FirewallError pointer-sized (< 128 bytes) and Send + Sync + 'static.
/// Arrange: six valid FirewallErrorConstructorParams covering all five storage states (including both pre-effect and post-custody ReplayedFailure) alongside matching infallible constructor parameter fixtures built directly from mock builders.
/// Act: inspect std::mem::size_of::<FirewallError>() and Result<(), FirewallError>, construct each FirewallError via try_new and via its corresponding infallible constructor, and verify Send + Sync + 'static bounds.
/// Assert: FirewallError equals size_of::<usize>() strictly below 128 bytes, each infallible-constructed error independently reports its exact disposition, cause kind, refusal detail or member source, and presence status, and every try_new result equals Ok(infallible_constructed_error) with whole-error equality.
#[test]
fn try_new_matches_all_five_infallible_constructors_and_thread_safety_bounds() {
    // Arrange
    assert_send_sync_static::<FirewallError>();
    assert_send_sync_static::<FirewallErrorCause>();
    assert_send_sync_static::<FirewallErrorConstructionError>();

    let nonce_bytes = vec![0x3C_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let pre_member_try_params =
        build_firewall_error_constructor_params(FirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::PreEffectFailure),
            cause: Some(FirewallErrorCause::MemberSource(
                build_boxed_firewall_member_error(Default::default()),
            )),
            unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(nonce_bytes.clone()),
                    ..Default::default()
                },
            ))),
        });
    let pre_member_expected = FirewallError::from_pre_effect_member(
        build_firewall_pre_effect_member_params(FirewallPreEffectMemberParamsOverrides {
            disposition: Some(FirewallPreEffectDisposition::PreEffectFailure),
            unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(nonce_bytes.clone()),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        }),
    );

    let post_member_try_params =
        build_firewall_error_constructor_params(FirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::AmbiguousInFlightFailure),
            cause: Some(FirewallErrorCause::MemberSource(
                build_boxed_firewall_member_error(Default::default()),
            )),
            unconsumed_presence_nonce: Some(None),
        });
    let post_member_expected = FirewallError::from_post_custody_member(
        build_firewall_post_custody_member_params(FirewallPostCustodyMemberParamsOverrides {
            disposition: Some(FirewallPostCustodyDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        }),
    );

    let pre_refusal_try_params =
        build_firewall_error_constructor_params(FirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::ValueRefusal),
            cause: Some(FirewallErrorCause::RefusalDetail(
                FirewallRefusalDetail::UnselectedIdentifier {
                    identifier: FirewallIdentifier::Linux,
                },
            )),
            unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(nonce_bytes.clone()),
                    ..Default::default()
                },
            ))),
        });
    let pre_refusal_expected = FirewallError::from_pre_effect_refusal(
        build_firewall_pre_effect_refusal_params(FirewallPreEffectRefusalParamsOverrides {
            disposition: Some(FirewallPreEffectDisposition::ValueRefusal),
            detail: Some(FirewallPreEffectRefusalDetail::UnselectedIdentifier {
                identifier: FirewallIdentifier::Linux,
            }),
            unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
                FirewallPresenceNonceConstructorParamsOverrides {
                    nonce_bytes: Some(nonce_bytes),
                    ..Default::default()
                },
            ))),
        }),
    );

    let post_refusal_try_params =
        build_firewall_error_constructor_params(FirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::SettledPostEffectFailure),
            cause: Some(FirewallErrorCause::RefusalDetail(
                FirewallRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            unconsumed_presence_nonce: Some(None),
        });
    let post_refusal_expected = FirewallError::from_post_custody_refusal(
        build_firewall_post_custody_refusal_params(FirewallPostCustodyRefusalParamsOverrides {
            disposition: Some(FirewallPostCustodyDisposition::SettledPostEffectFailure),
            detail: Some(FirewallPreEffectRefusalDetail::AlreadyClaimedSingleUseOutput),
        }),
    );

    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            settled_at_unix_millis: Some(1_700_000_009_000),
            ..Default::default()
        });
    let replayed_try_params =
        build_firewall_error_constructor_params(FirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::ValueRefusal),
            cause: Some(FirewallErrorCause::RefusalDetail(
                FirewallRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            )),
            unconsumed_presence_nonce: Some(None),
        });
    let replayed_expected = FirewallError::from_replayed_failure(
        build_firewall_replayed_failure_params(FirewallReplayedFailureParamsOverrides {
            disposition: Some(FirewallDisposition::ValueRefusal),
            outcome: Some(outcome.clone()),
        }),
    );
    let post_replayed_try_params =
        build_firewall_error_constructor_params(FirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::SettledPostEffectFailure),
            cause: Some(FirewallErrorCause::RefusalDetail(
                FirewallRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            )),
            unconsumed_presence_nonce: Some(None),
        });
    let post_replayed_expected = FirewallError::from_replayed_failure(
        build_firewall_replayed_failure_params(FirewallReplayedFailureParamsOverrides {
            disposition: Some(FirewallDisposition::SettledPostEffectFailure),
            outcome: Some(outcome.clone()),
        }),
    );

    // Act
    let error_size = std::mem::size_of::<FirewallError>();
    let result_size = std::mem::size_of::<Result<(), FirewallError>>();
    let pre_member_actual = FirewallError::try_new(pre_member_try_params);
    let post_member_actual = FirewallError::try_new(post_member_try_params);
    let pre_refusal_actual = FirewallError::try_new(pre_refusal_try_params);
    let post_refusal_actual = FirewallError::try_new(post_refusal_try_params);
    let replayed_actual = FirewallError::try_new(replayed_try_params);
    let post_replayed_actual = FirewallError::try_new(post_replayed_try_params);

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert!(result_size < 128);
    assert_eq!(
        pre_member_expected.disposition(),
        FirewallDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_member_expected.cause_kind(),
        FirewallCauseKind::MemberSource
    );
    assert!(pre_member_expected.member_source().is_some());
    assert!(pre_member_expected.has_unconsumed_presence_nonce());

    assert_eq!(
        post_member_expected.disposition(),
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_member_expected.cause_kind(),
        FirewallCauseKind::MemberSource
    );
    assert!(post_member_expected.member_source().is_some());
    assert!(!post_member_expected.has_unconsumed_presence_nonce());

    assert_eq!(
        pre_refusal_expected.disposition(),
        FirewallDisposition::ValueRefusal
    );
    assert_eq!(
        pre_refusal_expected.cause_kind(),
        FirewallCauseKind::RefusalDetail
    );
    assert_eq!(
        pre_refusal_expected.refusal_detail(),
        Some(&FirewallRefusalDetail::UnselectedIdentifier {
            identifier: FirewallIdentifier::Linux,
        })
    );
    assert!(pre_refusal_expected.has_unconsumed_presence_nonce());

    assert_eq!(
        post_refusal_expected.disposition(),
        FirewallDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_refusal_expected.cause_kind(),
        FirewallCauseKind::RefusalDetail
    );
    assert_eq!(
        post_refusal_expected.refusal_detail(),
        Some(&FirewallRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(!post_refusal_expected.has_unconsumed_presence_nonce());

    assert_eq!(
        replayed_expected.disposition(),
        FirewallDisposition::ValueRefusal
    );
    assert_eq!(
        replayed_expected.cause_kind(),
        FirewallCauseKind::RefusalDetail
    );
    assert_eq!(
        replayed_expected.refusal_detail(),
        Some(&FirewallRefusalDetail::ReplayedFailure {
            outcome: outcome.clone(),
        })
    );
    assert!(!replayed_expected.has_unconsumed_presence_nonce());

    assert_eq!(
        post_replayed_expected.disposition(),
        FirewallDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_replayed_expected.cause_kind(),
        FirewallCauseKind::RefusalDetail
    );
    assert_eq!(
        post_replayed_expected.refusal_detail(),
        Some(&FirewallRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(!post_replayed_expected.has_unconsumed_presence_nonce());

    assert_eq!(pre_member_actual, Ok(pre_member_expected));
    assert_eq!(post_member_actual, Ok(post_member_expected));
    assert_eq!(pre_refusal_actual, Ok(pre_refusal_expected));
    assert_eq!(post_refusal_actual, Ok(post_refusal_expected));
    assert_eq!(replayed_actual, Ok(replayed_expected));
    assert_eq!(post_replayed_actual, Ok(post_replayed_expected));
} // try_new_matches_all_five_infallible_constructors_and_thread_safety_bounds

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-AND-DOWNCAST, BRANCH-ERROR-INSPECT-REFUSAL-DETAIL
/// Contract: FirewallError projects exact disposition, cause kind, refusal detail/kind, member_source, std::error::Error::source, and typed member-source downcasting across member-source and refusal-detail arms.
/// Arrange: one pre-effect MemberSource FirewallError, one post-custody MemberSource FirewallError, and one RefusalDetail FirewallError built directly via mock builders.
/// Act: inspect disposition, cause_kind, refusal_detail, refusal_kind, member_source, Error::source, and downcast_member_source for matching and mismatched concrete error types.
/// Assert: member-source errors expose their concrete SampleFirewallMemberError via downcast_member_source and Error::source while returning None for refusal detail/kind, and refusal errors return exact detail/kind and None for all source queries.
#[test]
fn error_inspection_downcasts_member_sources_and_projects_refusal_details() {
    // Arrange
    let expected_pre_member =
        build_sample_firewall_member_error(SampleFirewallMemberErrorOverrides {
            reason_code: Some(401),
            detail_label: Some("local_consent_cancelled".to_owned()),
        });
    let pre_member_error = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::ValueRefusal),
        cause: Some(FirewallErrorCause::MemberSource(
            build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides {
                reason_code: Some(401),
                detail_label: Some("local_consent_cancelled".to_owned()),
            }),
        )),
        ..Default::default()
    });
    let expected_post_member =
        build_sample_firewall_member_error(SampleFirewallMemberErrorOverrides {
            reason_code: Some(503),
            detail_label: Some("pfctl_commit_interrupted".to_owned()),
        });
    let post_member_error = FirewallError::from_post_custody_member(
        build_firewall_post_custody_member_params(FirewallPostCustodyMemberParamsOverrides {
            disposition: Some(FirewallPostCustodyDisposition::AmbiguousInFlightFailure),
            member_source: Some(build_boxed_firewall_member_error(
                SampleFirewallMemberErrorOverrides {
                    reason_code: Some(503),
                    detail_label: Some("pfctl_commit_interrupted".to_owned()),
                },
            )),
        }),
    );
    let expected_detail = FirewallRefusalDetail::ReceiptFormRefusal {
        slot: FirewallReceiptSlot::PresenceAuthorization,
    };
    let refusal_error = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::ValueRefusal),
        cause: Some(FirewallErrorCause::RefusalDetail(expected_detail.clone())),
        unconsumed_presence_nonce: Some(None),
    });

    // Act
    let pre_downcast = pre_member_error.downcast_member_source::<SampleFirewallMemberError>();
    let pre_wrong_downcast = pre_member_error.downcast_member_source::<FirewallDeclarationError>();
    let post_downcast = post_member_error.downcast_member_source::<SampleFirewallMemberError>();
    let refusal_downcast = refusal_error.downcast_member_source::<SampleFirewallMemberError>();

    // Assert
    assert_eq!(
        pre_member_error.disposition(),
        FirewallDisposition::ValueRefusal
    );
    assert_eq!(
        pre_member_error.cause_kind(),
        FirewallCauseKind::MemberSource
    );
    assert_eq!(pre_member_error.refusal_detail(), None);
    assert_eq!(pre_member_error.refusal_kind(), None);
    assert!(pre_member_error.member_source().is_some());
    assert!(pre_member_error.source().is_some());
    assert_eq!(pre_downcast, Some(&expected_pre_member));
    assert_eq!(pre_wrong_downcast, None);

    assert_eq!(
        post_member_error.disposition(),
        FirewallDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_member_error.cause_kind(),
        FirewallCauseKind::MemberSource
    );
    assert_eq!(post_member_error.refusal_detail(), None);
    assert_eq!(post_member_error.refusal_kind(), None);
    assert!(post_member_error.member_source().is_some());
    assert!(post_member_error.source().is_some());
    assert_eq!(post_downcast, Some(&expected_post_member));

    assert_eq!(
        refusal_error.disposition(),
        FirewallDisposition::ValueRefusal
    );
    assert_eq!(refusal_error.cause_kind(), FirewallCauseKind::RefusalDetail);
    assert_eq!(refusal_error.refusal_detail(), Some(&expected_detail));
    assert_eq!(
        refusal_error.refusal_kind(),
        Some(FirewallRefusalKind::ReceiptFormRefusal)
    );
    assert!(refusal_error.member_source().is_none());
    assert!(refusal_error.source().is_none());
    assert_eq!(refusal_downcast, None);
} // error_inspection_downcasts_member_sources_and_projects_refusal_details

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-RECOVERY-ACTION-CLASSIFICATION
/// Contract: FirewallError::recovery_action deterministically classifies every refusal kind and every member-source disposition onto its consent-preserving FirewallRecoveryAction.
/// Arrange: ten FirewallError fixtures spanning all six FirewallRefusalKind variants and all four FirewallDisposition member-source arms.
/// Act: evaluate recovery_action() on each fixture.
/// Assert: every fixture maps to the exact expected consent-preserving FirewallRecoveryAction.
#[test]
fn recovery_action_classifies_every_refusal_kind_and_member_disposition() {
    // Arrange
    let cases = [
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::ValueRefusal),
                cause: Some(FirewallErrorCause::RefusalDetail(
                    FirewallRefusalDetail::ReceiptFormRefusal {
                        slot: FirewallReceiptSlot::RuleSpec,
                    },
                )),
                ..Default::default()
            }),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::ValueRefusal),
                cause: Some(FirewallErrorCause::RefusalDetail(
                    FirewallRefusalDetail::KeyPayloadMismatch,
                )),
                ..Default::default()
            }),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::ValueRefusal),
                cause: Some(FirewallErrorCause::MemberSource(
                    build_boxed_firewall_member_error(Default::default()),
                )),
                ..Default::default()
            }),
            FirewallRecoveryAction::ReverifyConsentedRuleInput,
        ),
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::PreEffectFailure),
                cause: Some(FirewallErrorCause::RefusalDetail(
                    FirewallRefusalDetail::UnselectedIdentifier {
                        identifier: FirewallIdentifier::Windows,
                    },
                )),
                ..Default::default()
            }),
            FirewallRecoveryAction::CheckConfiguredAdapterSelection,
        ),
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::PreEffectFailure),
                cause: Some(FirewallErrorCause::MemberSource(
                    build_boxed_firewall_member_error(Default::default()),
                )),
                ..Default::default()
            }),
            FirewallRecoveryAction::RetryPreEffectWithRecoveredInputs,
        ),
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::PreEffectFailure),
                cause: Some(FirewallErrorCause::RefusalDetail(
                    FirewallRefusalDetail::LiveLeaseConflict,
                )),
                ..Default::default()
            }),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::AmbiguousInFlightFailure),
                cause: Some(FirewallErrorCause::MemberSource(
                    build_boxed_firewall_member_error(Default::default()),
                )),
                ..Default::default()
            }),
            FirewallRecoveryAction::AwaitActiveLeaseOrReconcile,
        ),
        (
            FirewallError::from_replayed_failure(build_firewall_replayed_failure_params(
                Default::default(),
            )),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            FirewallError::from_post_custody_refusal(build_firewall_post_custody_refusal_params(
                FirewallPostCustodyRefusalParamsOverrides {
                    detail: Some(FirewallPreEffectRefusalDetail::AlreadyClaimedSingleUseOutput),
                    ..Default::default()
                },
            )),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::SettledPostEffectFailure),
                cause: Some(FirewallErrorCause::MemberSource(
                    build_boxed_firewall_member_error(Default::default()),
                )),
                ..Default::default()
            }),
            FirewallRecoveryAction::InspectSettledOutcomeOrCompensate,
        ),
    ];

    for (error, expected_action) in cases {
        // Act
        let actual_action = error.recovery_action();

        // Assert
        assert_eq!(actual_action, expected_action);
    }
} // recovery_action_classifies_every_refusal_kind_and_member_disposition
