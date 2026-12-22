//! Unit tests proving `PublishStageError::try_new` validation refusals and move-preserving failure recovery for incompatible dispositions and forbidden single-use inputs for [`super`].

use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use super::interface::{
    PublishStageDisposition, PublishStageError, PublishStageErrorCause,
    PublishStageErrorValidationError, PublishStageRefusalDetail, PublishStageRefusalDetailKind,
    PublishStageSingleUseInput,
};
use super::mock::{
    PublishStageErrorBuildErrorOverrides, PublishStageErrorConstructorParamsOverrides,
    build_publish_stage_error_build_error, build_publish_stage_error_constructor_params,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct SampleMemberError {
    code: u16,
}

impl Display for SampleMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "sample member error {}", self.code)
    }
}

impl std::error::Error for SampleMemberError {}

/// Covers: PC-01, PC-02, PC-03, CR-05, LC-03, LI-01, BRANCH-ERROR-TRY-NEW-INCOMPATIBLE-DISPOSITION
/// Contract: `PublishStageError::try_new` refuses any `(disposition, detail)` pair where `!detail.admits_disposition(disposition)` and returns moved single-use inputs intact with `returned_source: None`.
/// Arrange: a `SettledPostEffectFailure` parameter bundle carrying `ReceiptFormRefusal` and one moved `RawSingleUse` input, plus an `AmbiguousInFlightFailure` bundle carrying `AlreadyClaimedSingleUseOutput`.
/// Act: call `PublishStageError::try_new` on both incompatible bundles.
/// Assert: both fail with whole-error equality against the expected `PublishStageErrorBuildError`, report `!has_returned_source()`, and return the exact moved single-use inputs equal in constant time.
#[test]
fn try_new_refuses_incompatible_disposition_and_preserves_moved_inputs() {
    // Arrange
    let moved_seed = PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(vec![0x7C; 32]),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    ));
    let expected_seed = PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(vec![0x7C; 32]),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    ));
    let params_settled_receipt =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            disposition: Some(PublishStageDisposition::SettledPostEffectFailure),
            unconsumed_single_use_inputs: Some(vec![moved_seed]),
            ..Default::default()
        });
    let params_ambiguous_claimed =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            disposition: Some(PublishStageDisposition::AmbiguousInFlightFailure),
            cause: Some(PublishStageErrorCause::Refusal(
                PublishStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            ..Default::default()
        });
    let expected_err_one =
        build_publish_stage_error_build_error(PublishStageErrorBuildErrorOverrides {
            reason: Some(
                PublishStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
                    disposition: PublishStageDisposition::SettledPostEffectFailure,
                    detail_kind: PublishStageRefusalDetailKind::ReceiptFormRefusal,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let expected_err_two =
        build_publish_stage_error_build_error(PublishStageErrorBuildErrorOverrides {
            reason: Some(
                PublishStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
                    disposition: PublishStageDisposition::AmbiguousInFlightFailure,
                    detail_kind: PublishStageRefusalDetailKind::AlreadyClaimedSingleUseOutput,
                },
            ),
            ..Default::default()
        });

    // Act
    let err_one = PublishStageError::try_new(params_settled_receipt)
        .expect_err("SettledPostEffectFailure rejects ReceiptFormRefusal");
    let err_two = PublishStageError::try_new(params_ambiguous_claimed)
        .expect_err("AmbiguousInFlightFailure rejects AlreadyClaimedSingleUseOutput");

    // Assert
    assert_eq!(err_one, expected_err_one);
    assert!(!err_one.has_returned_source());
    assert_eq!(
        err_one.into_unconsumed_single_use_inputs(),
        vec![expected_seed]
    );

    assert_eq!(err_two, expected_err_two);
    assert!(!err_two.has_returned_source());
    assert!(err_two.into_unconsumed_single_use_inputs().is_empty());
} // try_new_refuses_incompatible_disposition_and_preserves_moved_inputs

/// Covers: PC-01, PC-02, PC-03, CR-05, XA-04, BRANCH-ERROR-TRY-NEW-SINGLE-USE-FORBIDDEN
/// Contract: `PublishStageError::try_new` refuses non-empty single-use inputs on `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` (both `Refusal` and `MemberSource`), returning moved inputs and any opaque source intact.
/// Arrange: four parameter bundles carrying non-empty single-use inputs for `ValueRefusal + ReplayedFailure`, `ValueRefusal + AlreadyClaimedSingleUseOutput`, `AmbiguousInFlightFailure + LiveLeaseConflict`, and `SettledPostEffectFailure + MemberSource`.
/// Act: invoke `PublishStageError::try_new` on all four bundles.
/// Assert: every call fails with whole-error equality against the expected `PublishStageErrorBuildError`, preserves moved inputs verbatim, reports `!has_returned_source()` on refusal cases, and returns `Some(SampleMemberError)` exclusively on the `MemberSource` refusal.
#[test]
fn try_new_refuses_forbidden_single_use_inputs_for_refusals_and_member_sources() {
    // Arrange
    let outcome = build_observed_settlement_outcome(Default::default());
    let replay_params =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            disposition: Some(PublishStageDisposition::ValueRefusal),
            cause: Some(PublishStageErrorCause::Refusal(
                PublishStageRefusalDetail::ReplayedFailure { outcome },
            )),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x10; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let claimed_params =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            disposition: Some(PublishStageDisposition::ValueRefusal),
            cause: Some(PublishStageErrorCause::Refusal(
                PublishStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x20; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let ambiguous_params =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            disposition: Some(PublishStageDisposition::AmbiguousInFlightFailure),
            cause: Some(PublishStageErrorCause::Refusal(
                PublishStageRefusalDetail::LiveLeaseConflict,
            )),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x30; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let member_settled_params =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            disposition: Some(PublishStageDisposition::SettledPostEffectFailure),
            cause: Some(PublishStageErrorCause::MemberSource(Box::new(
                SampleMemberError { code: 505 },
            ))),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x40; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });

    let expected_replay =
        build_publish_stage_error_build_error(PublishStageErrorBuildErrorOverrides {
            reason: Some(
                PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                    disposition: PublishStageDisposition::ValueRefusal,
                    detail_kind: Some(PublishStageRefusalDetailKind::ReplayedFailure),
                },
            ),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let expected_claimed =
        build_publish_stage_error_build_error(PublishStageErrorBuildErrorOverrides {
            reason: Some(
                PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                    disposition: PublishStageDisposition::ValueRefusal,
                    detail_kind: Some(PublishStageRefusalDetailKind::AlreadyClaimedSingleUseOutput),
                },
            ),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let expected_ambiguous =
        build_publish_stage_error_build_error(PublishStageErrorBuildErrorOverrides {
            reason: Some(
                PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                    disposition: PublishStageDisposition::AmbiguousInFlightFailure,
                    detail_kind: Some(PublishStageRefusalDetailKind::LiveLeaseConflict),
                },
            ),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            ..Default::default()
        });
    let expected_member_settled =
        build_publish_stage_error_build_error(PublishStageErrorBuildErrorOverrides {
            reason: Some(
                PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                    disposition: PublishStageDisposition::SettledPostEffectFailure,
                    detail_kind: None,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(Default::default()),
            )]),
            returned_source: Some(Some(Box::new(SampleMemberError { code: 505 }))),
        });

    // Act
    let replay =
        PublishStageError::try_new(replay_params).expect_err("ReplayedFailure forbids inputs");
    let claimed = PublishStageError::try_new(claimed_params)
        .expect_err("AlreadyClaimedSingleUseOutput forbids inputs");
    let ambiguous = PublishStageError::try_new(ambiguous_params)
        .expect_err("AmbiguousInFlightFailure forbids inputs");
    let member_settled = PublishStageError::try_new(member_settled_params)
        .expect_err("SettledPostEffectFailure MemberSource forbids inputs");

    // Assert
    assert_eq!(replay, expected_replay);
    assert!(!replay.has_returned_source());
    assert_eq!(
        replay.into_unconsumed_single_use_inputs(),
        vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x10; 32]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
        )]
    );

    assert_eq!(claimed, expected_claimed);
    assert!(!claimed.has_returned_source());
    assert_eq!(
        claimed.into_unconsumed_single_use_inputs(),
        vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x20; 32]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
        )]
    );

    assert_eq!(ambiguous, expected_ambiguous);
    assert!(!ambiguous.has_returned_source());
    assert_eq!(
        ambiguous.into_unconsumed_single_use_inputs(),
        vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x30; 32]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
        )]
    );

    assert_eq!(member_settled, expected_member_settled);
    assert!(member_settled.has_returned_source());
    assert_eq!(
        member_settled.downcast_returned_source::<SampleMemberError>(),
        Some(&SampleMemberError { code: 505 })
    );
    let parts = member_settled.into_parts();
    assert_eq!(
        parts.unconsumed_single_use_inputs,
        vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x40; 32]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            })
        )]
    );
    let returned = parts
        .returned_source
        .expect("member source must be returned intact");
    assert_eq!(
        returned.downcast_ref::<SampleMemberError>(),
        Some(&SampleMemberError { code: 505 })
    );
} // try_new_refuses_forbidden_single_use_inputs_for_refusals_and_member_sources
