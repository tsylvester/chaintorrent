//! Unit tests for lifting [`super::C12MpCat5Error`] into [`kem_port::error::KemError`] and typed reference recovery via [`super::C12MpCat5Error::recover_from_kem_error`].

use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use kem_port::declaration::KemOperation;
use kem_port::error::{
    KemDisposition, KemError, KemErrorCause, KemErrorOverrides, KemRefusalDetail,
    KemSingleUseProductKind, SampleKemMemberError, build_kem_error,
    build_kem_unconsumed_input_for_kind,
};

use super::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

/// Covers: CR-08, BRANCH-ERROR-INTO-KEM-ERROR-VALUE-REFUSAL, BRANCH-ERROR-RECOVER-FROM-KEM-ERROR-MATCH
/// Contract: into_kem_error on a ValueRefusal C12MpCat5Error lifts into KemError::ValueRefusal preserving any unconsumed KemUnconsumedInput by move and admitting typed reference recovery via recover_from_kem_error.
/// Arrange: two ValueRefusal C12MpCat5Error values paired with None and Some(IssuanceSecret) KemUnconsumedInput.
/// Act: lift both via into_kem_error.
/// Assert: both equal their whole expected outer KemError, recover_from_kem_error returns Some(&expected_member_err) on both, and into_unconsumed_single_use returns the whole expected IssuanceSecret wrapper by move.
#[test]
fn into_kem_error_lifts_value_refusal_preserving_single_use_and_typed_recovery() {
    // Arrange
    let detail = C12MpCat5RefusalDetail::AlgebraicInvariant {
        operation: KemOperation::Decapsulate,
        reason: C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch,
    };
    let without_single_use = C12MpCat5Error::from(detail);
    let with_single_use = C12MpCat5Error::from(detail);
    let unconsumed = build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::IssuanceSecret);

    // Act
    let lifted_none = without_single_use.into_kem_error(None);
    let lifted_some = with_single_use.into_kem_error(Some(unconsumed));

    // Assert
    let expected_member = C12MpCat5Error::from(detail);
    assert_eq!(
        lifted_none,
        build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::ValueRefusal),
            cause: Some(KemErrorCause::from_member_error(C12MpCat5Error::from(
                detail
            ))),
            unconsumed_single_use: Some(None),
        })
    );
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&lifted_none),
        Some(&expected_member)
    );
    assert_eq!(
        lifted_some,
        build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::ValueRefusal),
            cause: Some(KemErrorCause::from_member_error(C12MpCat5Error::from(
                detail
            ))),
            unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
                KemSingleUseProductKind::IssuanceSecret,
            ))),
        })
    );
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&lifted_some),
        Some(&expected_member)
    );
    assert_eq!(
        lifted_some.into_unconsumed_single_use(),
        Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::IssuanceSecret,
        ))
    );
} // into_kem_error_lifts_value_refusal_preserving_single_use_and_typed_recovery

/// Covers: CR-08, BRANCH-ERROR-INTO-KEM-ERROR-PRE-EFFECT, BRANCH-ERROR-RECOVER-FROM-KEM-ERROR-MATCH
/// Contract: into_kem_error on a PreEffectFailure C12MpCat5Error lifts into KemError::PreEffectFailure preserving any unconsumed KemUnconsumedInput by move and admitting typed reference recovery.
/// Arrange: two PreEffectFailure C12MpCat5Error values paired with None and Some(Credential) KemUnconsumedInput.
/// Act: lift both via into_kem_error.
/// Assert: both equal their whole expected outer KemError, recover_from_kem_error returns Some(&expected_member_err) on both, and into_unconsumed_single_use returns the whole expected Credential wrapper by move.
#[test]
fn into_kem_error_lifts_pre_effect_failure_preserving_single_use_and_typed_recovery() {
    // Arrange
    let detail = C12MpCat5RefusalDetail::SingleUseCustody {
        operation: KemOperation::Reissue,
        product_kind: KemSingleUseProductKind::Credential,
    };
    let without_single_use = C12MpCat5Error::from(detail);
    let with_single_use = C12MpCat5Error::from(detail);
    let unconsumed = build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::Credential);

    // Act
    let lifted_none = without_single_use.into_kem_error(None);
    let lifted_some = with_single_use.into_kem_error(Some(unconsumed));

    // Assert
    let expected_member = C12MpCat5Error::from(detail);
    assert_eq!(
        lifted_none,
        build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::PreEffectFailure),
            cause: Some(KemErrorCause::from_member_error(C12MpCat5Error::from(
                detail
            ))),
            unconsumed_single_use: Some(None),
        })
    );
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&lifted_none),
        Some(&expected_member)
    );
    assert_eq!(
        lifted_some,
        build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::PreEffectFailure),
            cause: Some(KemErrorCause::from_member_error(C12MpCat5Error::from(
                detail
            ))),
            unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
                KemSingleUseProductKind::Credential,
            ))),
        })
    );
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&lifted_some),
        Some(&expected_member)
    );
    assert_eq!(
        lifted_some.into_unconsumed_single_use(),
        Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        ))
    );
} // into_kem_error_lifts_pre_effect_failure_preserving_single_use_and_typed_recovery

/// Covers: CR-08, BRANCH-ERROR-INTO-KEM-ERROR-POST-CUSTODY-WITHOUT-SINGLE-USE, BRANCH-ERROR-RECOVER-FROM-KEM-ERROR-MATCH
/// Contract: into_kem_error(self, None) on a SettledPostEffectFailure or AmbiguousInFlightFailure inner collaborator error lifts into the matching post-custody KemError variant with has_unconsumed_single_use() == false and &C12MpCat5Error recoverable.
/// Arrange: C12MpCat5Error instances wrapping SettledPostEffectFailure and AmbiguousInFlightFailure EntropyError values.
/// Act: lift each with unconsumed_single_use = None via into_kem_error.
/// Assert: each lifted KemError equals its whole expected post-custody KemError with has_unconsumed_single_use() == false and recover_from_kem_error returns Some(&expected_member_err) preserving the inner EntropyError intact.
#[test]
fn into_kem_error_preserves_post_custody_dispositions_when_no_single_use_input_is_held() {
    // Arrange
    let cases = [
        (
            "settled_post_effect_none [BRANCH-ERROR-INTO-KEM-ERROR-POST-CUSTODY-WITHOUT-SINGLE-USE]",
            EntropyDisposition::SettledPostEffectFailure,
            KemDisposition::SettledPostEffectFailure,
        ),
        (
            "ambiguous_in_flight_none [BRANCH-ERROR-INTO-KEM-ERROR-POST-CUSTODY-WITHOUT-SINGLE-USE]",
            EntropyDisposition::AmbiguousInFlightFailure,
            KemDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let lifted_cases: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, entropy_disposition, expected_kem_disposition)| {
                let err = C12MpCat5Error::from(build_entropy_error(
                    EntropyErrorConstructorParamsOverrides {
                        disposition: Some(entropy_disposition),
                        ..EntropyErrorConstructorParamsOverrides::default()
                    },
                ));
                let lifted = err.into_kem_error(None);
                (
                    case_name,
                    entropy_disposition,
                    expected_kem_disposition,
                    lifted,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, entropy_disposition, expected_kem_disposition, lifted) in lifted_cases {
        let expected_member = C12MpCat5Error::from(build_entropy_error(
            EntropyErrorConstructorParamsOverrides {
                disposition: Some(entropy_disposition),
                ..EntropyErrorConstructorParamsOverrides::default()
            },
        ));
        let expected_kem = build_kem_error(KemErrorOverrides {
            disposition: Some(expected_kem_disposition),
            cause: Some(KemErrorCause::from_member_error(C12MpCat5Error::from(
                build_entropy_error(EntropyErrorConstructorParamsOverrides {
                    disposition: Some(entropy_disposition),
                    ..EntropyErrorConstructorParamsOverrides::default()
                }),
            ))),
            unconsumed_single_use: Some(None),
        });

        assert_eq!(lifted, expected_kem, "{case_name}");
        assert!(!lifted.has_unconsumed_single_use(), "{case_name}");
        assert_eq!(
            C12MpCat5Error::recover_from_kem_error(&lifted),
            Some(&expected_member),
            "{case_name}"
        );
    }
} // into_kem_error_preserves_post_custody_dispositions_when_no_single_use_input_is_held

/// Covers: CR-08, BRANCH-ERROR-INTO-KEM-ERROR-POST-CUSTODY-PRESERVING-SINGLE-USE, BRANCH-ERROR-RECOVER-FROM-KEM-ERROR-MATCH
/// Contract: into_kem_error(self, Some(unconsumed)) on a SettledPostEffectFailure or AmbiguousInFlightFailure inner error lifts through KemError::from_pre_effect_member so unconsumed single-use custody is never dropped while the exact inner post-custody disposition remains recoverable on &C12MpCat5Error.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure C12MpCat5Error values paired with Some(IssuanceSecret) and Some(ReissueWitness) KemUnconsumedInput.
/// Act: lift each with Some(unconsumed) via into_kem_error.
/// Assert: each lifted KemError equals its whole expected PreEffectFailure KemError carrying the unconsumed wrapper, recover_from_kem_error returns Some(&expected_member_err) preserving the inner post-custody disposition, and into_unconsumed_single_use returns the whole expected wrapper by move.
#[test]
fn into_kem_error_routes_post_custody_with_single_use_through_pre_effect_member() {
    // Arrange
    let cases = [
        (
            "settled_post_effect_with_single_use [BRANCH-ERROR-INTO-KEM-ERROR-POST-CUSTODY-PRESERVING-SINGLE-USE]",
            EntropyDisposition::SettledPostEffectFailure,
            KemDisposition::SettledPostEffectFailure,
            KemSingleUseProductKind::IssuanceSecret,
        ),
        (
            "ambiguous_in_flight_with_single_use [BRANCH-ERROR-INTO-KEM-ERROR-POST-CUSTODY-PRESERVING-SINGLE-USE]",
            EntropyDisposition::AmbiguousInFlightFailure,
            KemDisposition::AmbiguousInFlightFailure,
            KemSingleUseProductKind::ReissueWitness,
        ),
    ];

    // Act
    let lifted_cases: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, entropy_disposition, expected_inner_disposition, product_kind)| {
                let err = C12MpCat5Error::from(build_entropy_error(
                    EntropyErrorConstructorParamsOverrides {
                        disposition: Some(entropy_disposition),
                        ..EntropyErrorConstructorParamsOverrides::default()
                    },
                ));
                let unconsumed = build_kem_unconsumed_input_for_kind(product_kind);
                let lifted = err.into_kem_error(Some(unconsumed));
                (
                    case_name,
                    entropy_disposition,
                    expected_inner_disposition,
                    product_kind,
                    lifted,
                )
            },
        )
        .collect();

    // Assert
    for (case_name, entropy_disposition, expected_inner_disposition, product_kind, lifted) in
        lifted_cases
    {
        let expected_member = C12MpCat5Error::from(build_entropy_error(
            EntropyErrorConstructorParamsOverrides {
                disposition: Some(entropy_disposition),
                ..EntropyErrorConstructorParamsOverrides::default()
            },
        ));
        let expected_kem = build_kem_error(KemErrorOverrides {
            disposition: Some(KemDisposition::PreEffectFailure),
            cause: Some(KemErrorCause::from_member_error(C12MpCat5Error::from(
                build_entropy_error(EntropyErrorConstructorParamsOverrides {
                    disposition: Some(entropy_disposition),
                    ..EntropyErrorConstructorParamsOverrides::default()
                }),
            ))),
            unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(product_kind))),
        });

        assert_eq!(lifted, expected_kem, "{case_name}");
        let recovered = C12MpCat5Error::recover_from_kem_error(&lifted);
        assert_eq!(recovered, Some(&expected_member), "{case_name}");
        assert_eq!(
            recovered.map(C12MpCat5Error::kem_disposition),
            Some(expected_inner_disposition),
            "{case_name}"
        );
        assert_eq!(
            lifted.into_unconsumed_single_use(),
            Some(build_kem_unconsumed_input_for_kind(product_kind)),
            "{case_name}"
        );
    }
} // into_kem_error_routes_post_custody_with_single_use_through_pre_effect_member

/// Covers: CR-08, BRANCH-ERROR-RECOVER-FROM-KEM-ERROR-MISMATCH-OR-REFUSAL
/// Contract: recover_from_kem_error returns None without altering KemError when the error carries a KemRefusalDetail or a foreign concrete member error.
/// Arrange: a KemError wrapping KemRefusalDetail::LiveLeaseConflict and a KemError wrapping SampleKemMemberError.
/// Act: invoke C12MpCat5Error::recover_from_kem_error on both KemError values.
/// Assert: both probes return None while leaving both KemError values intact and inspectable.
#[test]
fn recover_from_kem_error_returns_none_for_refusal_detail_and_foreign_member_error() {
    // Arrange
    let refusal_kem_err: KemError = build_kem_error(KemErrorOverrides {
        disposition: Some(KemDisposition::PreEffectFailure),
        cause: Some(KemErrorCause::RefusalDetail(
            KemRefusalDetail::LiveLeaseConflict,
        )),
        unconsumed_single_use: Some(None),
    });
    let foreign_kem_err: KemError = build_kem_error(KemErrorOverrides {
        disposition: Some(KemDisposition::ValueRefusal),
        cause: Some(KemErrorCause::from_member_error(
            SampleKemMemberError::InnerCollaboratorFailure,
        )),
        unconsumed_single_use: Some(None),
    });

    // Act
    let from_refusal = C12MpCat5Error::recover_from_kem_error(&refusal_kem_err);
    let from_foreign = C12MpCat5Error::recover_from_kem_error(&foreign_kem_err);

    // Assert
    assert!(from_refusal.is_none());
    assert!(from_foreign.is_none());
    assert_eq!(
        refusal_kem_err.refusal_detail(),
        Some(&KemRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        foreign_kem_err.downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::InnerCollaboratorFailure)
    );
} // recover_from_kem_error_returns_none_for_refusal_detail_and_foreign_member_error
