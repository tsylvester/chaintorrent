//! Unit tests proving secret-free `Debug` and `Display` formatting across all fifteen formatted error, cause, parameter, single-use, validation, and build-error types in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::build_observed_settlement_outcome;
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use super::interface::{
    PublishStageDisposition, PublishStageErrorCause, PublishStageErrorDomain,
    PublishStageErrorValidationError, PublishStagePreEffectRefusalDetail,
    PublishStageRecoveryAction, PublishStageRefusalDetail, PublishStageRefusalDetailKind,
    PublishStageSettledRefusalDetail, PublishStageSingleUseInput,
};
use super::mock::{
    PreEffectMemberErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    PublishStageErrorBuildErrorOverrides, PublishStageErrorBuildErrorPartsOverrides,
    PublishStageErrorConstructorParamsOverrides, build_ambiguous_live_lease_conflict_error_params,
    build_post_effect_member_error_params, build_pre_effect_member_error_params,
    build_pre_effect_refusal_error_params, build_publish_stage_error_build_error,
    build_publish_stage_error_build_error_parts, build_publish_stage_error_constructor_params,
    build_publish_stage_member_error, build_publish_stage_refusal_error,
    build_settled_refusal_error_params,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct AlphaMemberError {
    detail: &'static str,
}

impl Display for AlphaMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "alpha member error: {}", self.detail)
    }
}

impl Error for AlphaMemberError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BetaMemberError {
    id: u32,
}

impl Display for BetaMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "beta member error: {}", self.id)
    }
}

impl Error for BetaMemberError {}

/// Covers: CR-05, LC-03, LI-01, PC-01, PC-02, PC-03, XA-04, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: `Debug` and `Display` across all fifteen formatted error, cause, parameter, single-use, validation, and build-error types render concrete-independent metadata and guidance while never leaking raw secret canary bytes.
/// Arrange: instances of all fifteen formatted types carrying a 32-byte ASCII secret canary `"SECRET_PUBLISH_CANARY_DO_NOT_LOG"` inside single-use secret wrappers.
/// Act: format both `Display` (`{}`) and `Debug` (`{:?}`) on every instance.
/// Assert: every formatted output is non-empty, omits the secret canary string completely, and `PublishStageError` outputs include disposition, operation, capability, recovery action, and guidance message.
#[test]
fn debug_and_display_across_all_fifteen_types_are_secret_free_and_actionable() {
    // Arrange
    let canary = *b"SECRET_PUBLISH_CANARY_DO_NOT_LOG";
    let canary_str = "SECRET_PUBLISH_CANARY_DO_NOT_LOG";
    let outcome = build_observed_settlement_outcome(Default::default());

    let single_use = PublishStageSingleUseInput::RawSingleUse(build_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(canary.to_vec()),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
    ));
    let refusal_detail = PublishStageRefusalDetail::EscrowMaintainerCommitmentForbidden;
    let pre_refusal_detail =
        PublishStagePreEffectRefusalDetail::EscrowMaintainerCommitmentForbidden;
    let settled_detail = PublishStageSettledRefusalDetail::ReplayedFailure { outcome };
    let cause_refusal = PublishStageErrorCause::Refusal(refusal_detail.clone());
    let cause_member = PublishStageErrorCause::MemberSource(Box::new(AlphaMemberError {
        detail: "diagnostic-text",
    }));
    let pre_refusal_params =
        build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(canary.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let settled_params = build_settled_refusal_error_params(Default::default());
    let ambiguous_params = build_ambiguous_live_lease_conflict_error_params(Default::default());
    let pre_member_params = build_pre_effect_member_error_params(
        Box::new(AlphaMemberError { detail: "seed-err" }),
        PreEffectMemberErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(canary.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
    );
    let post_member_params = build_post_effect_member_error_params(
        Box::new(BetaMemberError { id: 7 }),
        Default::default(),
    );
    let ctor_params =
        build_publish_stage_error_constructor_params(PublishStageErrorConstructorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(canary.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let validation_unknown = PublishStageErrorValidationError::UnknownIdentifierName {
        domain: PublishStageErrorDomain::FailedCapability,
        unrecognized_name: String::from("bad_cap"),
    };
    let validation_incompat =
        PublishStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
            disposition: PublishStageDisposition::SettledPostEffectFailure,
            detail_kind: PublishStageRefusalDetailKind::CatalogPolicyRefused,
        };
    let validation_forbidden_refusal =
        PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: PublishStageDisposition::ValueRefusal,
            detail_kind: Some(PublishStageRefusalDetailKind::ReplayedFailure),
        };
    let validation_forbidden_member =
        PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            disposition: PublishStageDisposition::AmbiguousInFlightFailure,
            detail_kind: None,
        };
    let build_parts =
        build_publish_stage_error_build_error_parts(PublishStageErrorBuildErrorPartsOverrides {
            reason: Some(validation_forbidden_member.clone()),
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(canary.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            returned_source: Some(Some(Box::new(AlphaMemberError { detail: "ret" }))),
        });
    let build_err = build_publish_stage_error_build_error(PublishStageErrorBuildErrorOverrides {
        reason: Some(validation_incompat.clone()),
        unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(canary.to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        )]),
        ..Default::default()
    });
    let err_refusal = build_publish_stage_refusal_error(PreEffectRefusalErrorParamsOverrides {
        unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(canary.to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        )]),
        ..Default::default()
    });
    let err_member = build_publish_stage_member_error(
        Box::new(AlphaMemberError {
            detail: "member-ok",
        }),
        PreEffectMemberErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![PublishStageSingleUseInput::RawSingleUse(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(canary.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
    );

    // Act
    let outputs = [
        (format!("{single_use}"), format!("{single_use:?}")),
        (format!("{refusal_detail}"), format!("{refusal_detail:?}")),
        (
            format!("{pre_refusal_detail}"),
            format!("{pre_refusal_detail:?}"),
        ),
        (format!("{settled_detail}"), format!("{settled_detail:?}")),
        (format!("{cause_refusal}"), format!("{cause_refusal:?}")),
        (format!("{cause_member}"), format!("{cause_member:?}")),
        (
            format!("{pre_refusal_params}"),
            format!("{pre_refusal_params:?}"),
        ),
        (format!("{settled_params}"), format!("{settled_params:?}")),
        (
            format!("{ambiguous_params}"),
            format!("{ambiguous_params:?}"),
        ),
        (
            format!("{pre_member_params}"),
            format!("{pre_member_params:?}"),
        ),
        (
            format!("{post_member_params}"),
            format!("{post_member_params:?}"),
        ),
        (format!("{ctor_params}"), format!("{ctor_params:?}")),
        (
            format!("{validation_unknown}"),
            format!("{validation_unknown:?}"),
        ),
        (
            format!("{validation_incompat}"),
            format!("{validation_incompat:?}"),
        ),
        (
            format!("{validation_forbidden_refusal}"),
            format!("{validation_forbidden_refusal:?}"),
        ),
        (
            format!("{validation_forbidden_member}"),
            format!("{validation_forbidden_member:?}"),
        ),
        (format!("{build_parts}"), format!("{build_parts:?}")),
        (format!("{build_err}"), format!("{build_err:?}")),
        (format!("{err_refusal}"), format!("{err_refusal:?}")),
        (format!("{err_member}"), format!("{err_member:?}")),
    ];

    // Assert
    for (display_text, debug_text) in &outputs {
        assert!(!display_text.is_empty());
        assert!(!debug_text.is_empty());
        assert!(!display_text.contains(canary_str));
        assert!(!debug_text.contains(canary_str));
    }
    let (refusal_display, refusal_debug) = &outputs[18];
    assert!(refusal_display.contains("value_refusal"));
    assert!(refusal_display.contains("publish_deployment"));
    assert!(refusal_display.contains("receipt_validation"));
    assert!(refusal_display.contains("align_plan_declaration_and_retry"));
    assert!(
        refusal_display
            .contains(PublishStageRecoveryAction::AlignPlanDeclarationAndRetry.guidance_message())
    );
    assert!(refusal_debug.contains("raw_single_use("));
    assert!(refusal_debug.contains("value_refusal"));
    assert!(
        refusal_debug
            .contains(PublishStageRecoveryAction::AlignPlanDeclarationAndRetry.guidance_message())
    );
    let (member_display, _) = &outputs[19];
    assert!(member_display.contains("member-ok"));
    assert!(member_display.contains(
        PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate.guidance_message()
    ));
} // debug_and_display_across_all_fifteen_types_are_secret_free_and_actionable
