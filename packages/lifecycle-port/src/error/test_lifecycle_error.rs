//! Unit tests for `LifecycleError` verified and boundary construction and `LifecycleErrorConstructionError` recovery and diagnostics in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};

use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationKind,
    LifecycleAuthorizationViewOverrides, LifecycleIdentifier, LifecycleLockScope,
    LifecycleOperationKind, LifecyclePrivilegeScope,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides, build_lifecycle_authorization_view,
    build_single_use_lifecycle_authorization_product,
};

use super::{
    LifecycleDisposition, LifecycleError, LifecycleErrorCause, LifecycleErrorConstructionError,
    LifecycleErrorConstructionErrorOverrides, LifecycleErrorConstructorParams,
    LifecycleErrorConstructorParamsOverrides, LifecycleErrorIdentifierError,
    LifecycleErrorInvariantViolation, LifecycleErrorParts, LifecycleErrorSpec,
    LifecycleErrorVerifiedParamsOverrides, LifecyclePostCustodyDisposition,
    LifecyclePreCustodyDisposition, LifecycleReceiptSlot, LifecycleRefusalDetail,
    LifecycleVerifiedPreCustodyRefusalDetail, SampleLifecycleMemberError,
    SampleLifecycleMemberErrorOverrides, build_lifecycle_error,
    build_lifecycle_error_construction_error, build_lifecycle_error_constructor_params,
    build_lifecycle_error_verified_params, build_sample_lifecycle_member_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-06, IC-03, XA-04, BRANCH-ERROR-NEW-VERIFIED
/// Contract: LifecycleError::new maps all five closed LifecycleErrorSpec variants into sealed thread-safe LifecycleError values preserving single-use custody on pre-custody arms and omitting it on post-custody and ReplayedFailure arms.
/// Arrange: five LifecycleErrorVerifiedParams fixtures covering PreCustodyMemberSource, PostCustodyMemberSource, PreCustodyRefusal, PostCustodyRefusal, and ReplayedFailure.
/// Act: invoke LifecycleError::new on each specification.
/// Assert: each resulting LifecycleError equals its whole expected outer error, thread-safety bounds hold, and single-use authorization presence matches the arm contract.
#[test]
fn lifecycle_error_new_maps_all_verified_spec_variants() {
    // Arrange
    assert_send_sync_static::<LifecycleError>();
    assert_send_sync_static::<LifecycleErrorConstructionError>();
    assert_send_sync_static::<LifecycleErrorIdentifierError>();
    assert_send_sync_static::<LifecycleErrorCause>();
    assert_send_sync_static::<LifecycleErrorSpec>();
    assert_send_sync_static::<LifecycleErrorConstructorParams>();
    assert_send_sync_static::<LifecycleErrorParts>();

    let pre_member_params =
        build_lifecycle_error_verified_params(LifecycleErrorVerifiedParamsOverrides {
            spec: Some(LifecycleErrorSpec::PreCustodyMemberSource {
                disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                member_source: Box::new(build_sample_lifecycle_member_error(
                    SampleLifecycleMemberErrorOverrides {
                        adapter: Some(LifecycleIdentifier::Launchd),
                        operation: Some(LifecycleOperationKind::StartService),
                    },
                )),
                unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
                )),
            }),
        });
    let post_member_params =
        build_lifecycle_error_verified_params(LifecycleErrorVerifiedParamsOverrides {
            spec: Some(LifecycleErrorSpec::PostCustodyMemberSource {
                disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
                member_source: Box::new(build_sample_lifecycle_member_error(
                    SampleLifecycleMemberErrorOverrides::default(),
                )),
            }),
        });
    let pre_refusal_params =
        build_lifecycle_error_verified_params(LifecycleErrorVerifiedParamsOverrides::default());
    let post_refusal_params =
        build_lifecycle_error_verified_params(LifecycleErrorVerifiedParamsOverrides {
            spec: Some(LifecycleErrorSpec::PostCustodyRefusal {
                disposition: LifecyclePostCustodyDisposition::AmbiguousInFlight,
                detail: LifecycleVerifiedPreCustodyRefusalDetail::LiveLeaseConflict,
            }),
        });
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed_params =
        build_lifecycle_error_verified_params(LifecycleErrorVerifiedParamsOverrides {
            spec: Some(LifecycleErrorSpec::ReplayedFailure {
                disposition: LifecycleDisposition::ValueRefusal,
                outcome: outcome.clone(),
            }),
        });

    // Act
    let pre_member = LifecycleError::new(pre_member_params);
    let post_member = LifecycleError::new(post_member_params);
    let pre_refusal = LifecycleError::new(pre_refusal_params);
    let post_refusal = LifecycleError::new(post_refusal_params);
    let replayed = LifecycleError::new(replayed_params);

    // Assert
    assert_eq!(
        pre_member,
        build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::PreEffectFailure),
            ..Default::default()
        })
    );
    assert_eq!(
        pre_member.downcast_member_source::<SampleLifecycleMemberError>(),
        Some(&build_sample_lifecycle_member_error(
            SampleLifecycleMemberErrorOverrides {
                adapter: Some(LifecycleIdentifier::Launchd),
                operation: Some(LifecycleOperationKind::StartService),
            }
        ))
    );
    assert_eq!(
        post_member,
        build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::SettledPostEffectFailure),
            ..Default::default()
        })
    );
    assert!(!post_member.has_unconsumed_authorization());
    assert_eq!(
        pre_refusal,
        build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::ValueRefusal),
            cause: Some(LifecycleErrorCause::RefusalDetail(
                LifecycleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: LifecycleReceiptSlot::Command,
                },
            )),
            ..Default::default()
        })
    );
    assert!(pre_refusal.has_unconsumed_authorization());
    assert_eq!(
        post_refusal,
        build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::AmbiguousInFlightFailure),
            cause: Some(LifecycleErrorCause::RefusalDetail(
                LifecycleRefusalDetail::LiveLeaseConflict,
            )),
            ..Default::default()
        })
    );
    assert!(!post_refusal.has_unconsumed_authorization());
    assert_eq!(
        replayed,
        build_lifecycle_error(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::ValueRefusal),
            cause: Some(LifecycleErrorCause::RefusalDetail(
                LifecycleRefusalDetail::ReplayedFailure { outcome },
            )),
            ..Default::default()
        })
    );
    assert!(!replayed.has_unconsumed_authorization());
} // lifecycle_error_new_maps_all_verified_spec_variants

/// Covers: IC-03, XA-04, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-AUTHORIZATION-REFUSED
/// Contract: LifecycleError::try_new refuses unconsumed authorization attachment on SettledPostEffectFailure and AmbiguousInFlightFailure and returns the unconsumed authorization inside LifecycleErrorConstructionError.
/// Arrange: constructor params for both post-custody dispositions paired with Some(authorization).
/// Act: invoke LifecycleError::try_new for each post-custody disposition.
/// Assert: each returns Err matching the whole expected LifecycleErrorConstructionError and moves out the exact unconsumed authorization intact.
#[test]
fn try_new_refuses_unconsumed_authorization_on_post_custody_dispositions() {
    // Arrange
    let cases = [
        (
            LifecycleDisposition::SettledPostEffectFailure,
            LifecyclePostCustodyDisposition::SettledPostEffect,
        ),
        (
            LifecycleDisposition::AmbiguousInFlightFailure,
            LifecyclePostCustodyDisposition::AmbiguousInFlight,
        ),
    ];

    // Act & Assert
    for (disposition, expected_post) in cases {
        let auth = build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some([0x77_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let expected_auth = build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some([0x77_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let expected_err =
            build_lifecycle_error_construction_error(LifecycleErrorConstructionErrorOverrides {
                reason: Some(LifecycleErrorInvariantViolation::PostCustodyDisposition {
                    disposition: expected_post,
                }),
                unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                        view: Some(build_lifecycle_authorization_view(
                            LifecycleAuthorizationViewOverrides {
                                confirmation_nonce: Some(
                                    [0x77_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                                ),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
            });
        let params =
            build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                unconsumed_authorization: Some(Some(auth)),
                ..Default::default()
            });

        let result = LifecycleError::try_new(params);

        let err = result.expect_err("post-custody disposition with authorization must fail");
        assert_eq!(err, expected_err);
        assert_eq!(err.into_unconsumed_authorization(), expected_auth);
    }
} // try_new_refuses_unconsumed_authorization_on_post_custody_dispositions

/// Covers: IC-03, XA-04, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-AUTHORIZATION-REFUSED
/// Contract: LifecycleError::try_new refuses unconsumed authorization attachment on pre-custody ReplayedFailure and preserves the unconsumed authorization by move.
/// Arrange: constructor params for ValueRefusal and PreEffectFailure paired with ReplayedFailure and Some(authorization).
/// Act: invoke LifecycleError::try_new for each pre-custody disposition.
/// Assert: each returns Err matching the whole expected LifecycleErrorConstructionError with ReplayedFailure reason and returns the exact authorization intact.
#[test]
fn try_new_refuses_unconsumed_authorization_on_replayed_failure() {
    // Arrange
    let cases = [
        (
            LifecycleDisposition::ValueRefusal,
            LifecyclePreCustodyDisposition::ValueRefusal,
        ),
        (
            LifecycleDisposition::PreEffectFailure,
            LifecyclePreCustodyDisposition::PreEffectFailure,
        ),
    ];

    // Act & Assert
    for (disposition, expected_pre) in cases {
        let auth = build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some([0x88_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let expected_auth = build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                view: Some(build_lifecycle_authorization_view(
                    LifecycleAuthorizationViewOverrides {
                        confirmation_nonce: Some([0x88_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        );
        let expected_err =
            build_lifecycle_error_construction_error(LifecycleErrorConstructionErrorOverrides {
                reason: Some(LifecycleErrorInvariantViolation::ReplayedFailure {
                    disposition: expected_pre,
                }),
                unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                    SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                        view: Some(build_lifecycle_authorization_view(
                            LifecycleAuthorizationViewOverrides {
                                confirmation_nonce: Some(
                                    [0x88_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                                ),
                                ..Default::default()
                            },
                        )),
                        ..Default::default()
                    },
                )),
            });
        let params =
            build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
                disposition: Some(disposition),
                cause: Some(LifecycleErrorCause::RefusalDetail(
                    LifecycleRefusalDetail::ReplayedFailure {
                        outcome: build_observed_settlement_outcome(
                            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                        ),
                    },
                )),
                unconsumed_authorization: Some(Some(auth)),
            });

        let result = LifecycleError::try_new(params);

        let err = result.expect_err("replayed failure with authorization must fail");
        assert_eq!(err, expected_err);
        assert_eq!(err.into_unconsumed_authorization(), expected_auth);
    }
} // try_new_refuses_unconsumed_authorization_on_replayed_failure

/// Covers: SI-06, IC-03, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: LifecycleError::try_new admits valid pre-custody combinations (with or without authorization) and authorization-free post-custody or replayed combinations.
/// Arrange: valid constructor params across pre-custody member source with authorization, pre-custody refusal without authorization, post-custody without authorization, and replayed failure without authorization.
/// Act: call LifecycleError::try_new on each valid parameter set.
/// Assert: every call returns Ok(LifecycleError) preserving exact disposition, cause, and authorization presence.
#[test]
fn try_new_admits_valid_pre_and_post_custody_combinations() {
    // Arrange
    let pre_with_auth =
        build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::PreEffectFailure),
            ..Default::default()
        });
    let pre_without_auth =
        build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::ValueRefusal),
            cause: Some(LifecycleErrorCause::RefusalDetail(
                LifecycleRefusalDetail::KeyPayloadMismatch,
            )),
            unconsumed_authorization: Some(None),
        });
    let post_without_auth =
        build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::SettledPostEffectFailure),
            ..Default::default()
        });
    let replayed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed_without_auth =
        build_lifecycle_error_constructor_params(LifecycleErrorConstructorParamsOverrides {
            disposition: Some(LifecycleDisposition::PreEffectFailure),
            cause: Some(LifecycleErrorCause::RefusalDetail(
                LifecycleRefusalDetail::ReplayedFailure {
                    outcome: replayed_outcome.clone(),
                },
            )),
            ..Default::default()
        });
    let expected_default_member =
        build_sample_lifecycle_member_error(SampleLifecycleMemberErrorOverrides::default());

    // Act
    let ok_pre_with_auth =
        LifecycleError::try_new(pre_with_auth).expect("pre-custody with auth must succeed");
    let ok_pre_without_auth =
        LifecycleError::try_new(pre_without_auth).expect("pre-custody without auth must succeed");
    let ok_post_without_auth =
        LifecycleError::try_new(post_without_auth).expect("post-custody without auth must succeed");
    let ok_replayed_without_auth = LifecycleError::try_new(replayed_without_auth)
        .expect("replayed failure without auth must succeed");

    // Assert
    assert_eq!(
        ok_pre_with_auth.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert_eq!(
        ok_pre_with_auth.downcast_member_source::<SampleLifecycleMemberError>(),
        Some(&expected_default_member)
    );
    assert!(ok_pre_with_auth.has_unconsumed_authorization());
    assert_eq!(
        ok_pre_without_auth.disposition(),
        LifecycleDisposition::ValueRefusal
    );
    assert_eq!(
        ok_pre_without_auth.refusal_detail(),
        Some(&LifecycleRefusalDetail::KeyPayloadMismatch)
    );
    assert!(!ok_pre_without_auth.has_unconsumed_authorization());
    assert_eq!(
        ok_post_without_auth.disposition(),
        LifecycleDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        ok_post_without_auth.downcast_member_source::<SampleLifecycleMemberError>(),
        Some(&expected_default_member)
    );
    assert!(!ok_post_without_auth.has_unconsumed_authorization());
    assert_eq!(
        ok_replayed_without_auth.disposition(),
        LifecycleDisposition::PreEffectFailure
    );
    assert_eq!(
        ok_replayed_without_auth.refusal_detail(),
        Some(&LifecycleRefusalDetail::ReplayedFailure {
            outcome: replayed_outcome,
        })
    );
    assert!(!ok_replayed_without_auth.has_unconsumed_authorization());
} // try_new_admits_valid_pre_and_post_custody_combinations

/// Covers: IC-03, XA-04, BRANCH-CONSTRUCTION-ERROR-RECOVERY-AND-DIAGNOSTICS
/// Contract: LifecycleErrorConstructionError exposes reason, form descriptor, None Error::source, descriptor-only Debug, canonical identifier Display without raw nonce bytes, constant-time test equality, and consuming authorization extraction.
/// Arrange: two LifecycleErrorConstructionError values carrying distinct sentinel nonce bytes (0xE1 vs 0xE2) and distinct invariant violation reasons.
/// Act: inspect reason(), unconsumed_authorization_form(), Error::source(), Debug, Display, PartialEq, and into_unconsumed_authorization().
/// Assert: metadata, None source, descriptor-only diagnostics omitting raw nonce bytes, test equality, and extracted authorization match exact contract.
#[test]
fn construction_error_exposes_diagnostics_equality_and_consuming_recovery() {
    // Arrange
    let auth_a = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    authorization_kind: Some(LifecycleAuthorizationKind::LockLeaseRelease),
                    privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
                    lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
                    confirmation_nonce: Some([0xE1_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let expected_form = auth_a.form_descriptor();
    let err_post =
        build_lifecycle_error_construction_error(LifecycleErrorConstructionErrorOverrides {
            reason: Some(LifecycleErrorInvariantViolation::PostCustodyDisposition {
                disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
            }),
            unconsumed_authorization: Some(auth_a),
        });
    let err_same_reason_diff_nonce =
        build_lifecycle_error_construction_error(LifecycleErrorConstructionErrorOverrides {
            reason: Some(LifecycleErrorInvariantViolation::PostCustodyDisposition {
                disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
            }),
            unconsumed_authorization: Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides {
                    view: Some(build_lifecycle_authorization_view(
                        LifecycleAuthorizationViewOverrides {
                            authorization_kind: Some(LifecycleAuthorizationKind::LockLeaseRelease),
                            privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
                            lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
                            confirmation_nonce: Some([0xE2_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            )),
        });
    let err_replayed =
        build_lifecycle_error_construction_error(LifecycleErrorConstructionErrorOverrides {
            reason: Some(LifecycleErrorInvariantViolation::ReplayedFailure {
                disposition: LifecyclePreCustodyDisposition::ValueRefusal,
            }),
            ..Default::default()
        });

    // Act
    let post_debug = format!("{err_post:?}");
    let post_display = err_post.to_string();
    let replayed_display = err_replayed.to_string();

    // Assert
    assert_eq!(
        err_post.reason(),
        LifecycleErrorInvariantViolation::PostCustodyDisposition {
            disposition: LifecyclePostCustodyDisposition::SettledPostEffect,
        }
    );
    assert_eq!(err_post.unconsumed_authorization_form(), expected_form);
    assert!(err_post.source().is_none());
    assert_ne!(err_post, err_same_reason_diff_nonce);
    assert_ne!(err_post, err_replayed);
    assert!(post_debug.contains("LifecycleErrorConstructionError"));
    assert!(post_debug.contains("unconsumed_authorization_form"));
    assert!(!post_debug.contains("225"));
    assert!(!post_debug.contains("e1e1"));
    assert!(post_display.contains("settled_post_effect_failure"));
    assert!(post_display.contains(
        "lock_lease_release:system_elevated:machine_single_instance:principal_id_evm_bytes20"
    ));
    assert!(replayed_display.contains("value_refusal"));
    let expected_recovered_auth = build_single_use_lifecycle_authorization_product(
        SingleUseLifecycleAuthorizationConstructorParamsOverrides {
            view: Some(build_lifecycle_authorization_view(
                LifecycleAuthorizationViewOverrides {
                    authorization_kind: Some(LifecycleAuthorizationKind::LockLeaseRelease),
                    privilege_scope: Some(LifecyclePrivilegeScope::SystemElevated),
                    lock_scope: Some(LifecycleLockScope::MachineSingleInstance),
                    confirmation_nonce: Some([0xE1_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES]),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let recovered = err_post.into_unconsumed_authorization();
    assert_eq!(recovered, expected_recovered_auth);
    assert_eq!(recovered.form_descriptor(), expected_form);
} // construction_error_exposes_diagnostics_equality_and_consuming_recovery
