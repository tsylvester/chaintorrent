//! Unit tests for [`super::RedirectError::try_new`], infallible constructors, and [`super::RedirectErrorValidationError`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitErrorOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_public_single_use_wrapper, build_single_use_commit_error,
};

use crate::declaration::{RedirectDeclarationError, RedirectIdentifier};

use super::interface::{
    RedirectDisposition, RedirectError, RedirectErrorCause, RedirectErrorValidationError,
    RedirectLiveRefusalDetail, RedirectPostCustodyDisposition, RedirectPreEffectDisposition,
    RedirectReceiptSlot, RedirectRefusalDetail, RedirectReplayDisposition,
};
use super::mock::{
    RedirectErrorConstructorParamsOverrides, RedirectPostCustodyMemberErrorParamsOverrides,
    RedirectPostCustodyRefusalDetailParamsOverrides, RedirectPreEffectMemberErrorParamsOverrides,
    RedirectPreEffectRefusalDetailParamsOverrides, RedirectReplayedFailureParamsOverrides,
    RedirectSingleUseCommitErrorParamsOverrides, SampleRedirectMemberError,
    SampleRedirectMemberErrorOverrides, build_redirect_error_constructor_params,
    build_redirect_post_custody_member_error_params,
    build_redirect_post_custody_refusal_detail_params,
    build_redirect_pre_effect_member_error_params, build_redirect_pre_effect_refusal_detail_params,
    build_redirect_replayed_failure_params, build_redirect_single_use_commit_error_params,
    build_sample_redirect_member_error,
};

const PRESENCE_NONCE_FORM_24: SingleUseFormDescriptor = SingleUseFormDescriptor::PublicUnscoped {
    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
    declared_byte_length: 24,
};

/// Covers: SI-07, IC-06, XA-04, BRANCH-TRY-NEW-POST-CUSTODY-SINGLE-USE-REFUSED, BRANCH-VALIDATION-ERROR-SINGLE-USE-SOME
/// Contract: RedirectError::try_new refuses unconsumed SingleUseWrapper attachment on SettledPostEffectFailure and AmbiguousInFlightFailure for both MemberSource and live RefusalDetail, returning the wrapper intact inside PostCustodyCarriesSingleUse.
/// Arrange: all four combinations of post-custody disposition x {MemberSource, live RefusalDetail}, each paired with a 24-byte PresenceConfirmationNonce SingleUseWrapper.
/// Act: call RedirectError::try_new and inspect has_unconsumed_single_use(), unconsumed_single_use_form(), and into_unconsumed_single_use() on the returned RedirectErrorValidationError.
/// Assert: each call returns Err(PostCustodyCarriesSingleUse) matching the exact disposition and intact SingleUseWrapper bytes.
#[test]
fn try_new_refuses_single_use_on_post_custody_dispositions_and_preserves_wrapper() {
    // Arrange
    let expected_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 24,
    };
    let dispositions = [
        RedirectDisposition::SettledPostEffectFailure,
        RedirectDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let mut outcomes = Vec::new();
    for disposition in dispositions {
        let member_cause = RedirectErrorCause::MemberSource(Box::new(
            build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides::default()),
        ));
        let live_cause =
            RedirectErrorCause::RefusalDetail(RedirectRefusalDetail::LiveLeaseConflict);
        for cause in [member_cause, live_cause] {
            let params =
                build_redirect_error_constructor_params(RedirectErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    cause: Some(cause),
                    unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                            material: Some(SingleUseMaterial::Public(vec![0x41_u8; 24])),
                        },
                    ))),
                });
            outcomes.push((disposition, RedirectError::try_new(params)));
        }
    }

    // Assert
    for (disposition, result) in outcomes {
        let expected_err = RedirectErrorValidationError::PostCustodyCarriesSingleUse {
            disposition,
            unconsumed_single_use: build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                    material: Some(SingleUseMaterial::Public(vec![0x41_u8; 24])),
                },
            ),
        };
        assert_eq!(result, Err(expected_err));
        let err = result.expect_err("post-custody with single-use wrapper must return Err");
        assert!(err.has_unconsumed_single_use());
        assert_eq!(err.unconsumed_single_use_form(), Some(expected_form));
        assert_eq!(
            err.into_unconsumed_single_use(),
            Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                    material: Some(SingleUseMaterial::Public(vec![0x41_u8; 24])),
                },
            ))
        );
    }
} // try_new_refuses_single_use_on_post_custody_dispositions_and_preserves_wrapper

/// Covers: IC-06, XA-04, BRANCH-TRY-NEW-REPLAYED-FAILURE-SINGLE-USE-REFUSED, BRANCH-VALIDATION-ERROR-SINGLE-USE-SOME
/// Contract: RedirectError::try_new refuses unconsumed SingleUseWrapper attachment on ReplayedFailure ahead of disposition admission across every RedirectDisposition and preserves the wrapper by move.
/// Arrange: ReplayedFailure cause paired with a 24-byte SingleUseWrapper across all four RedirectDisposition variants.
/// Act: invoke RedirectError::try_new on each combination and recover the wrapper via into_unconsumed_single_use().
/// Assert: every call returns Err(ReplayedFailureCarriesSingleUse) carrying the exact unconsumed wrapper intact.
#[test]
fn try_new_refuses_single_use_on_replayed_failure_ahead_of_disposition_check() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let expected_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 24,
    };

    // Act
    let results: Vec<_> = RedirectDisposition::ALL
        .into_iter()
        .map(|disposition| {
            RedirectError::try_new(build_redirect_error_constructor_params(
                RedirectErrorConstructorParamsOverrides {
                    disposition: Some(disposition),
                    cause: Some(RedirectErrorCause::RefusalDetail(
                        RedirectRefusalDetail::ReplayedFailure {
                            outcome: outcome.clone(),
                        },
                    )),
                    unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                            material: Some(SingleUseMaterial::Public(vec![0x6B_u8; 24])),
                        },
                    ))),
                },
            ))
        })
        .collect();

    // Assert
    for result in results {
        assert_eq!(
            result,
            Err(
                RedirectErrorValidationError::ReplayedFailureCarriesSingleUse {
                    unconsumed_single_use: build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                            material: Some(SingleUseMaterial::Public(vec![0x6B_u8; 24])),
                        },
                    ),
                }
            )
        );
        let err = result.expect_err("replayed failure with single-use wrapper must return Err");
        assert!(err.has_unconsumed_single_use());
        assert_eq!(err.unconsumed_single_use_form(), Some(expected_form));
        assert_eq!(
            err.into_unconsumed_single_use(),
            Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                    material: Some(SingleUseMaterial::Public(vec![0x6B_u8; 24])),
                },
            ))
        );
    }
} // try_new_refuses_single_use_on_replayed_failure_ahead_of_disposition_check

/// Covers: IC-06, XA-04, BRANCH-TRY-NEW-REPLAYED-FAILURE-DISPOSITION-REFUSED, BRANCH-VALIDATION-ERROR-SINGLE-USE-NONE
/// Contract: RedirectError::try_new refuses ReplayedFailure paired with PreEffectFailure or AmbiguousInFlightFailure when unconsumed_single_use is None, and InvalidReplayedFailureDisposition reports zero unconsumed single-use wrapper.
/// Arrange: ReplayedFailure cause with unconsumed_single_use == None under PreEffectFailure and AmbiguousInFlightFailure.
/// Act: invoke RedirectError::try_new and inspect has_unconsumed_single_use(), unconsumed_single_use_form(), and into_unconsumed_single_use().
/// Assert: both calls return Err(InvalidReplayedFailureDisposition { disposition }) with (false, None, None) single-use inspection results.
#[test]
fn try_new_refuses_non_replay_dispositions_for_replayed_failure() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let disallowed = [
        RedirectDisposition::PreEffectFailure,
        RedirectDisposition::AmbiguousInFlightFailure,
    ];

    // Act
    let results: Vec<_> = disallowed
        .into_iter()
        .map(|disposition| {
            (
                disposition,
                RedirectError::try_new(build_redirect_error_constructor_params(
                    RedirectErrorConstructorParamsOverrides {
                        disposition: Some(disposition),
                        cause: Some(RedirectErrorCause::RefusalDetail(
                            RedirectRefusalDetail::ReplayedFailure {
                                outcome: outcome.clone(),
                            },
                        )),
                        unconsumed_single_use: Some(None),
                    },
                )),
            )
        })
        .collect();

    // Assert
    for (disposition, result) in results {
        assert_eq!(
            result,
            Err(RedirectErrorValidationError::InvalidReplayedFailureDisposition { disposition })
        );
        let err = result.expect_err("non-replay disposition on replayed failure must return Err");
        assert!(!err.has_unconsumed_single_use());
        assert_eq!(err.unconsumed_single_use_form(), None);
        assert_eq!(err.into_unconsumed_single_use(), None);
    }
} // try_new_refuses_non_replay_dispositions_for_replayed_failure

/// Covers: SI-07, IC-06, XA-04, BRANCH-TRY-NEW-VALID-DELEGATES-INFALLIBLE
/// Contract: RedirectError::try_new admits every valid (disposition, cause, unconsumed_single_use) tuple and produces the exact same RedirectError as the matching infallible constructor.
/// Arrange: valid parameter sets spanning pre-effect member (Some/None), post-custody member, pre-effect live refusal (Some/None), post-custody live refusal, and ReplayedFailure under ValueRefusal and SettledPostEffectFailure.
/// Act: build each error via RedirectError::try_new and via its corresponding infallible constructor.
/// Assert: every try_new call succeeds and matches the infallible constructor output by whole-error constant-time equality and downcast member error equality.
#[test]
fn try_new_admits_all_valid_combinations_matching_infallible_constructors() {
    // Arrange
    let member_fixture = build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides {
        code: Some(77_u16),
        message: Some("pre_custody_drift".to_owned()),
    });
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );

    // Act
    let pre_member_with_su = RedirectError::try_new(build_redirect_error_constructor_params(
        RedirectErrorConstructorParamsOverrides {
            disposition: Some(RedirectDisposition::PreEffectFailure),
            cause: Some(RedirectErrorCause::MemberSource(Box::new(
                member_fixture.clone(),
            ))),
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                    material: Some(SingleUseMaterial::Public(vec![0x12_u8; 24])),
                },
            ))),
        },
    ))
    .expect("pre-effect member with single-use wrapper is valid");
    let expected_pre_member_with_su =
        RedirectError::from_pre_effect_member(build_redirect_pre_effect_member_error_params(
            RedirectPreEffectMemberErrorParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
                member_source: Some(Box::new(member_fixture.clone())),
                unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                        material: Some(SingleUseMaterial::Public(vec![0x12_u8; 24])),
                    },
                ))),
            },
        ));

    let post_member = RedirectError::try_new(build_redirect_error_constructor_params(
        RedirectErrorConstructorParamsOverrides {
            disposition: Some(RedirectDisposition::AmbiguousInFlightFailure),
            cause: Some(RedirectErrorCause::MemberSource(Box::new(
                member_fixture.clone(),
            ))),
            unconsumed_single_use: Some(None),
        },
    ))
    .expect("post-custody member without single-use wrapper is valid");
    let expected_post_member =
        RedirectError::from_post_custody_member(build_redirect_post_custody_member_error_params(
            RedirectPostCustodyMemberErrorParamsOverrides {
                disposition: Some(RedirectPostCustodyDisposition::AmbiguousInFlightFailure),
                member_source: Some(Box::new(member_fixture.clone())),
            },
        ));

    let pre_refusal = RedirectError::try_new(build_redirect_error_constructor_params(
        RedirectErrorConstructorParamsOverrides {
            disposition: Some(RedirectDisposition::ValueRefusal),
            cause: Some(RedirectErrorCause::RefusalDetail(
                RedirectRefusalDetail::UnselectedIdentifier {
                    identifier: RedirectIdentifier::Npm,
                },
            )),
            unconsumed_single_use: Some(None),
        },
    ))
    .expect("pre-effect refusal without single-use wrapper is valid");
    let expected_pre_refusal = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::UnselectedIdentifier {
                    identifier: RedirectIdentifier::Npm,
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );

    let post_refusal = RedirectError::try_new(build_redirect_error_constructor_params(
        RedirectErrorConstructorParamsOverrides {
            disposition: Some(RedirectDisposition::SettledPostEffectFailure),
            cause: Some(RedirectErrorCause::RefusalDetail(
                RedirectRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            unconsumed_single_use: Some(None),
        },
    ))
    .expect("post-custody refusal without single-use wrapper is valid");
    let expected_post_refusal = RedirectError::from_post_custody_refusal_detail(
        build_redirect_post_custody_refusal_detail_params(
            RedirectPostCustodyRefusalDetailParamsOverrides {
                disposition: Some(RedirectPostCustodyDisposition::SettledPostEffectFailure),
                detail: Some(RedirectLiveRefusalDetail::AlreadyClaimedSingleUseOutput),
            },
        ),
    );

    let replay_value = RedirectError::try_new(build_redirect_error_constructor_params(
        RedirectErrorConstructorParamsOverrides {
            disposition: Some(RedirectDisposition::ValueRefusal),
            cause: Some(RedirectErrorCause::RefusalDetail(
                RedirectRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            )),
            unconsumed_single_use: Some(None),
        },
    ))
    .expect("replayed failure under ValueRefusal is valid");
    let expected_replay_value = RedirectError::from_replayed_failure(
        build_redirect_replayed_failure_params(RedirectReplayedFailureParamsOverrides {
            disposition: Some(RedirectReplayDisposition::ValueRefusal),
            outcome: Some(outcome.clone()),
        }),
    );

    let replay_settled = RedirectError::try_new(build_redirect_error_constructor_params(
        RedirectErrorConstructorParamsOverrides {
            disposition: Some(RedirectDisposition::SettledPostEffectFailure),
            cause: Some(RedirectErrorCause::RefusalDetail(
                RedirectRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            )),
            unconsumed_single_use: Some(None),
        },
    ))
    .expect("replayed failure under SettledPostEffectFailure is valid");
    let expected_replay_settled = RedirectError::from_replayed_failure(
        build_redirect_replayed_failure_params(RedirectReplayedFailureParamsOverrides {
            disposition: Some(RedirectReplayDisposition::SettledPostEffectFailure),
            outcome: Some(outcome),
        }),
    );

    // Assert
    assert_eq!(pre_member_with_su, expected_pre_member_with_su);
    assert_eq!(
        pre_member_with_su.downcast_member_source::<SampleRedirectMemberError>(),
        Some(&member_fixture)
    );
    assert_eq!(post_member, expected_post_member);
    assert_eq!(
        post_member.downcast_member_source::<SampleRedirectMemberError>(),
        Some(&member_fixture)
    );
    assert_eq!(pre_refusal, expected_pre_refusal);
    assert_eq!(post_refusal, expected_post_refusal);
    assert_eq!(replay_value, expected_replay_value);
    assert_eq!(replay_settled, expected_replay_settled);
} // try_new_admits_all_valid_combinations_matching_infallible_constructors

/// Covers: SI-07, IC-06, XA-04, BRANCH-INFALLIBLE-PRE-EFFECT-CONSTRUCTORS
/// Contract: from_pre_effect_member, from_pre_effect_refusal_detail, and from_single_use_commit_error widen disposition and preserve member source, refusal detail, and unconsumed SingleUseWrapper (mapping commit_error.reason into ReceiptFormRefusal on InputConsentNonce).
/// Arrange: typed parameter structs built via mock builders including a SingleUseCommitError carrying HolderAssistedGrantRefusedForScope { scope: Unscoped } and a 24-byte presence wrapper.
/// Act: construct RedirectError values via all three infallible pre-effect constructors.
/// Assert: dispositions, causes, declaration_error, opaque member downcast, and recovered SingleUseWrapper bytes match expected contracts exactly.
#[test]
fn infallible_pre_effect_constructors_preserve_cause_and_single_use_wrapper() {
    // Arrange
    let member_fixture = build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides {
        code: Some(301_u16),
        message: Some("pre_effect_permission_error".to_owned()),
    });
    let commit_reason = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::Unscoped,
    };
    let commit_error = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(commit_reason),
        unconsumed: Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                material: Some(SingleUseMaterial::Public(vec![0x7E_u8; 24])),
            },
        )),
    });

    // Act
    let from_member =
        RedirectError::from_pre_effect_member(build_redirect_pre_effect_member_error_params(
            RedirectPreEffectMemberErrorParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                member_source: Some(Box::new(member_fixture.clone())),
                unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                        material: Some(SingleUseMaterial::Public(vec![0x21_u8; 24])),
                    },
                ))),
            },
        ));
    let from_detail = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
                detail: Some(RedirectLiveRefusalDetail::KeyPayloadMismatch),
                unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                        material: Some(SingleUseMaterial::Public(vec![0x22_u8; 24])),
                    },
                ))),
            },
        ),
    );
    let from_commit =
        RedirectError::from_single_use_commit_error(build_redirect_single_use_commit_error_params(
            RedirectSingleUseCommitErrorParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                commit_error: Some(commit_error),
            },
        ));

    // Assert
    assert_eq!(from_member.disposition(), RedirectDisposition::ValueRefusal);
    assert_eq!(
        from_member.downcast_member_source::<SampleRedirectMemberError>(),
        Some(&member_fixture)
    );
    assert_eq!(
        from_member.into_unconsumed_single_use(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                material: Some(SingleUseMaterial::Public(vec![0x21_u8; 24])),
            },
        ))
    );

    assert_eq!(
        from_detail.disposition(),
        RedirectDisposition::PreEffectFailure
    );
    assert_eq!(
        from_detail.refusal_detail(),
        Some(&RedirectRefusalDetail::KeyPayloadMismatch)
    );
    assert_eq!(
        from_detail.into_unconsumed_single_use(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                material: Some(SingleUseMaterial::Public(vec![0x22_u8; 24])),
            },
        ))
    );

    assert_eq!(from_commit.disposition(), RedirectDisposition::ValueRefusal);
    assert_eq!(
        from_commit.refusal_detail(),
        Some(&RedirectRefusalDetail::ReceiptFormRefusal {
            expected_slot: RedirectReceiptSlot::InputConsentNonce,
            declaration_error: Some(RedirectDeclarationError::SingleUseWrapper(commit_reason)),
        })
    );
    assert_eq!(
        from_commit.declaration_error(),
        Some(&RedirectDeclarationError::SingleUseWrapper(commit_reason))
    );
    assert_eq!(
        from_commit.into_unconsumed_single_use(),
        Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(PRESENCE_NONCE_FORM_24),
                material: Some(SingleUseMaterial::Public(vec![0x7E_u8; 24])),
            },
        ))
    );
} // infallible_pre_effect_constructors_preserve_cause_and_single_use_wrapper

/// Covers: SI-07, IC-06, XA-04, BRANCH-INFALLIBLE-POST-CUSTODY-AND-REPLAY-CONSTRUCTORS
/// Contract: from_post_custody_member, from_post_custody_refusal_detail, and from_replayed_failure widen disposition, store the expected cause, and always leave unconsumed_single_use == None.
/// Arrange: typed parameter structs for all three post-custody / replay constructors built via mock builders.
/// Act: construct RedirectError values via from_post_custody_member, from_post_custody_refusal_detail, and from_replayed_failure.
/// Assert: each error carries the widened disposition, matching cause/downcast, and zero unconsumed single-use wrapper.
#[test]
fn infallible_post_custody_and_replay_constructors_forbid_single_use_attachment() {
    // Arrange
    let member_fixture = build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides {
        code: Some(509_u16),
        message: Some("settled_rollback_drift".to_owned()),
    });
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );

    // Act
    let post_member =
        RedirectError::from_post_custody_member(build_redirect_post_custody_member_error_params(
            RedirectPostCustodyMemberErrorParamsOverrides {
                disposition: Some(RedirectPostCustodyDisposition::SettledPostEffectFailure),
                member_source: Some(Box::new(member_fixture.clone())),
            },
        ));
    let post_refusal = RedirectError::from_post_custody_refusal_detail(
        build_redirect_post_custody_refusal_detail_params(
            RedirectPostCustodyRefusalDetailParamsOverrides {
                disposition: Some(RedirectPostCustodyDisposition::AmbiguousInFlightFailure),
                detail: Some(RedirectLiveRefusalDetail::LiveLeaseConflict),
            },
        ),
    );
    let replayed = RedirectError::from_replayed_failure(build_redirect_replayed_failure_params(
        RedirectReplayedFailureParamsOverrides {
            disposition: Some(RedirectReplayDisposition::SettledPostEffectFailure),
            outcome: Some(outcome.clone()),
        },
    ));

    // Assert
    assert_eq!(
        post_member.disposition(),
        RedirectDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_member.downcast_member_source::<SampleRedirectMemberError>(),
        Some(&member_fixture)
    );
    assert!(!post_member.has_unconsumed_single_use());

    assert_eq!(
        post_refusal.disposition(),
        RedirectDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_refusal.refusal_detail(),
        Some(&RedirectRefusalDetail::LiveLeaseConflict)
    );
    assert!(!post_refusal.has_unconsumed_single_use());

    assert_eq!(
        replayed.disposition(),
        RedirectDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replayed.refusal_detail(),
        Some(&RedirectRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(!replayed.has_unconsumed_single_use());
} // infallible_post_custody_and_replay_constructors_forbid_single_use_attachment
